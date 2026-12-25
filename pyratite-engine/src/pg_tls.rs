//! TLS for PostgreSQL connections.
//!
//! `sslmode=require` in the database URL encrypts the connection and checks
//! the server's certificate and host name, against the bundled public roots
//! or, with `sslrootcert=<PEM file>`, against that file alone. Any other
//! `sslmode` connects without TLS.

use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;

use diesel::{ConnectionError, ConnectionResult};
use diesel_async::AsyncConnection;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use rustls::{ClientConfig, RootCertStore};
use tokio_postgres::Config;
use tokio_postgres::config::{Host, SslMode, SslNegotiation};
use tokio_postgres_rustls::MakeRustlsConnect;

use crate::db::DbConn;

/// Opens connections to one database, with TLS when its URL requires it.
#[derive(Clone)]
pub(crate) struct Connector {
    database_url: String,
    tls: Option<(Config, MakeRustlsConnect)>,
}

impl Connector {
    /// Reads the TLS settings of `database_url`. A URL that does not parse is
    /// left for [`Connector::connect`] to report, as a connection error.
    pub(crate) fn new(database_url: &str) -> Result<Self, anyhow::Error> {
        let (url, root_cert) = split_root_cert(database_url);
        let config = Config::from_str(&url).ok();
        let tls = match config {
            Some(config) if config.get_ssl_mode() == SslMode::Require => {
                let tls = tls_connector(root_cert.as_deref(), config.get_ssl_negotiation())?;
                Some((config, tls))
            }
            _ if root_cert.is_some() => {
                anyhow::bail!("sslrootcert in DATABASE_URL needs sslmode=require")
            }
            _ => None,
        };
        Ok(Self {
            database_url: url,
            tls,
        })
    }

    /// Warns when the connection is not encrypted and leaves this machine.
    pub(crate) fn report_plaintext(&self) {
        if let Some(host) = self.plaintext_remote_host() {
            tracing::warn!(
                host,
                "the PostgreSQL connection is not encrypted; add sslmode=require to \
                 DATABASE_URL unless the network to this host is trusted"
            );
        }
    }

    /// The first host other than this machine that is reached without TLS.
    fn plaintext_remote_host(&self) -> Option<String> {
        if self.tls.is_some() {
            return None;
        }
        let config = Config::from_str(&self.database_url).ok()?;
        // As in tokio-postgres, `hostaddr` is where a connection goes, and
        // `host` then only names the server.
        if !config.get_hostaddrs().is_empty() {
            let mut addresses = config.get_hostaddrs().iter();
            return addresses.find(|a| !a.is_loopback()).map(IpAddr::to_string);
        }
        config.get_hosts().iter().find_map(|host| match host {
            Host::Tcp(name) => {
                let local = name.eq_ignore_ascii_case("localhost")
                    || name.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
                (!local).then(|| name.clone())
            }
            #[cfg(unix)]
            Host::Unix(_) => None,
        })
    }

    pub(crate) async fn connect(&self) -> ConnectionResult<DbConn> {
        let Some((config, tls)) = &self.tls else {
            return DbConn::establish(&self.database_url).await;
        };
        let (client, connection) = config.connect(tls.clone()).await.map_err(|error| {
            // tokio-postgres names the step that failed and keeps the reason
            // (an unknown issuer, another host name) as the source.
            let reason = std::error::Error::source(&error)
                .map(|source| format!(": {source}"))
                .unwrap_or_default();
            ConnectionError::BadConnection(format!("{error}{reason}"))
        })?;
        DbConn::try_from_client_and_connection(client, connection).await
    }
}

fn tls_connector(
    root_cert: Option<&str>,
    negotiation: SslNegotiation,
) -> Result<MakeRustlsConnect, anyhow::Error> {
    let mut roots = RootCertStore::empty();
    match root_cert {
        Some(path) => {
            let read = |error| anyhow::anyhow!("cannot read sslrootcert {path}: {error}");
            for cert in CertificateDer::pem_file_iter(path).map_err(read)? {
                roots.add(cert.map_err(read)?)?;
            }
            if roots.is_empty() {
                anyhow::bail!("sslrootcert {path} contains no PEM certificate");
            }
        }
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    // The provider is named here so that this does not depend on, or set, the
    // process-wide default of an embedding application.
    let mut config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    if negotiation == SslNegotiation::Direct {
        config.alpn_protocols.push(b"postgresql".to_vec());
    }
    Ok(MakeRustlsConnect::new(config))
}

/// Takes `sslrootcert` out of a `postgres://` URL. It is libpq's name for the
/// setting, which tokio-postgres does not know and would refuse.
fn split_root_cert(database_url: &str) -> (String, Option<String>) {
    let unchanged = || (database_url.to_owned(), None);
    if !database_url.contains("://") {
        return unchanged();
    }
    // A password may contain a bare `?`; the query starts after the host.
    let host = database_url.find('@').map_or(0, |at| at + 1);
    let Some(query) = database_url[host..].find('?').map(|i| host + i + 1) else {
        return unchanged();
    };
    let mut root_cert = None;
    let kept: Vec<_> = database_url[query..]
        .split('&')
        .filter(|pair| match pair.strip_prefix("sslrootcert=") {
            Some(value) => {
                // `+` stands for itself, as in the other parameters.
                let pair = format!("v={}", value.replace('+', "%2B"));
                root_cert = url::form_urlencoded::parse(pair.as_bytes())
                    .next()
                    .map(|(_, value)| value.into_owned());
                false
            }
            None => true,
        })
        .collect();
    if root_cert.is_none() {
        return unchanged();
    }
    let base = &database_url[..query - 1];
    let url = if kept.is_empty() {
        base.to_owned()
    } else {
        format!("{base}?{}", kept.join("&"))
    };
    (url, root_cert)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Creates a CA and a server certificate for `name`, and writes the CA
    /// certificate to a file.
    fn certificates(name: &str) -> (rustls::ServerConfig, std::path::PathBuf) {
        let mut ca = CertificateParams::new(Vec::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec![name.to_owned()])
            .unwrap()
            .signed_by(&key, &ca)
            .unwrap();
        let path =
            std::env::temp_dir().join(format!("pyratite-ca-{}.pem", uuid::Uuid::new_v4().simple()));
        std::fs::write(&path, ca.pem()).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
        (config, path)
    }

    /// Accepts one connection the way PostgreSQL does, up to the startup
    /// message, and returns the user it names. `None` declines TLS.
    async fn server(tls: Option<rustls::ServerConfig>) -> (u16, tokio::task::JoinHandle<Option<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 8];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(request, [0, 0, 0, 8, 4, 210, 22, 47], "an SSLRequest");
            let Some(tls) = tls else {
                stream.write_all(b"N").await.unwrap();
                let mut rest = Vec::new();
                let _ = stream.read_to_end(&mut rest).await;
                assert!(rest.is_empty(), "nothing is sent in plaintext");
                return None;
            };
            stream.write_all(b"S").await.unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
            let mut stream = acceptor.accept(stream).await.ok()?;
            let length = stream.read_u32().await.ok()?;
            let mut startup = vec![0; length as usize - 4];
            stream.read_exact(&mut startup).await.ok()?;
            let mut fields = startup[4..].split(|b| *b == 0);
            fields.find(|field| *field == b"user")?;
            Some(String::from_utf8(fields.next()?.to_vec()).unwrap())
        });
        (port, task)
    }

    async fn connect(url: &str) -> String {
        match Connector::new(url).unwrap().connect().await {
            Ok(_) => panic!("the test server never completes a session"),
            Err(error) => error.to_string(),
        }
    }

    #[tokio::test]
    async fn direct_tls_negotiates_postgresql() {
        let (mut config, ca) = certificates("localhost");
        config.alpn_protocols.push(b"postgresql".to_vec());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
            let stream = acceptor.accept(stream).await.unwrap();
            assert_eq!(stream.get_ref().1.alpn_protocol(), Some(&b"postgresql"[..]));
        });
        connect(&format!(
            "postgres://alice@localhost:{port}/db?hostaddr=127.0.0.1&sslmode=require&sslnegotiation=direct&sslrootcert={}",
            ca.display()
        ))
        .await;
        let _ = std::fs::remove_file(ca);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn require_encrypts_and_checks_the_certificate() {
        let (config, ca) = certificates("localhost");
        let (port, task) = server(Some(config.clone())).await;
        let ca = ca.to_str().unwrap();
        connect(&format!(
            "postgres://alice@localhost:{port}/db?hostaddr=127.0.0.1&sslmode=require&sslrootcert={ca}"
        ))
        .await;
        assert_eq!(task.await.unwrap().as_deref(), Some("alice"));

        // An issuer outside the public roots needs sslrootcert.
        let (port, task) = server(Some(config.clone())).await;
        let error = connect(&format!(
            "postgres://alice@localhost:{port}/db?hostaddr=127.0.0.1&sslmode=require"
        ))
        .await;
        assert!(error.contains("UnknownIssuer"), "{error}");
        assert_eq!(task.await.unwrap(), None);

        // A certificate for another host name.
        let (port, task) = server(Some(config)).await;
        let error = connect(&format!(
            "postgres://alice@db.example:{port}/db?hostaddr=127.0.0.1&sslmode=require&sslrootcert={ca}"
        ))
        .await;
        assert!(error.contains("not valid for"), "{error}");
        assert_eq!(task.await.unwrap(), None);
        let _ = std::fs::remove_file(ca);
    }

    #[tokio::test]
    async fn require_refuses_a_server_without_tls() {
        let (port, task) = server(None).await;
        let error = connect(&format!("postgres://alice@127.0.0.1:{port}/db?sslmode=require")).await;
        assert!(error.contains("does not support TLS"), "{error}");
        task.await.unwrap();
    }

    #[test]
    fn unencrypted_connections_to_other_hosts_are_noticed() {
        for (url, expected) in [
            ("postgres://u:p@db/x", Some("db")),
            ("postgres://u:p@db/x?sslmode=prefer", Some("db")),
            ("postgres://u:p@db/x?sslmode=disable", Some("db")),
            ("postgres://u:p@localhost,10.0.0.5/x", Some("10.0.0.5")),
            ("postgres://u:p@localhost/x?hostaddr=10.0.0.5", Some("10.0.0.5")),
            ("host=db user=u password=p", Some("db")),
            ("postgres://u:p@db/x?sslmode=require", None),
            ("postgres://u:p@localhost/x", None),
            ("postgres://u:p@127.0.0.1:5433/x", None),
            ("postgres://u:p@db/x?hostaddr=127.0.0.1", None),
            ("host=/run/postgresql user=u", None),
        ] {
            let connector = Connector::new(url).unwrap();
            assert_eq!(connector.plaintext_remote_host().as_deref(), expected, "{url}");
        }
    }

    #[test]
    fn root_certificate_setting_is_taken_out_of_the_url() {
        for (url, rest, path) in [
            ("postgres://u:p?w@h/d", "postgres://u:p?w@h/d", None),
            ("host=h user=u", "host=h user=u", None),
            ("postgres://h/d?sslrootcert=/a%20b+c.pem", "postgres://h/d", Some("/a b+c.pem")),
            (
                "postgres://u:p?w@h/d?sslmode=require&sslrootcert=/ca.pem&connect_timeout=5",
                "postgres://u:p?w@h/d?sslmode=require&connect_timeout=5",
                Some("/ca.pem"),
            ),
        ] {
            assert_eq!(split_root_cert(url), (rest.into(), path.map(Into::into)));
        }
        for url in ["postgres://h/d?sslrootcert=/ca.pem", "postgres://h/d?sslmode=require&sslrootcert=/none"] {
            assert!(Connector::new(url).is_err(), "{url}");
        }
    }
}
