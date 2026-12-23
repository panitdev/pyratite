use std::time::Duration;

use secrecy::SecretString;
use pyratite::EmbeddedConfig;
use pyratite::router::{FactorPolicy, TrustedProxies};

pub struct ServerConfig {
    pub database_url: SecretString,
    pub pepper: SecretString,
    pub bind_addr: String,
    pub cookie_domain: String,
    pub auth_ui_origin: String,
    pub browser_public_origin: Option<String>,
    /// Reverse proxies whose `X-Forwarded-For` names the client
    /// (`PYRATITE_TRUSTED_PROXIES`). Empty trusts none.
    pub trusted_proxies: TrustedProxies,
    pub session_ttl_hours: u64,
    /// Defaults to the seeded directory; an empty value disables bare names.
    pub bare_identifier_directory: Option<uuid::Uuid>,
    /// Soft, server-wide factor-enrollment recommendation (`PYRATITE_FACTOR_POLICY`).
    /// Never blocks login/registration; surfaced to the frontend so it can
    /// prompt for enrollment.
    pub factor_policy: FactorPolicy,
    /// Non-empty enables the opt-in browser->Pyratite session-management CORS
    /// zone (credentialed, over this union). Empty keeps the narrow,
    /// same-origin-only default.
    pub session_cors_origins: Vec<String>,
    /// Explicit operator acknowledgment of served+inline (architecture.md
    /// §6): this deployment is served (standalone, not embedded), so
    /// enabling content-negotiated flow-init on `GET /login` means
    /// credential entry gets proxied through a consuming service's origin.
    /// Defaults to `false` — a served deployment stays redirect-only until
    /// this is set.
    pub allow_served_inline: bool,
    pub multi_account: bool,
    /// Opt-in native OAuth 2.1 / OIDC authorization server
    /// (internal/oauth-as.md). Enabled by setting `PYRATITE_OAUTH_ISSUER`.
    pub oauth_as: Option<OauthAsSettings>,
    /// Started by `pyratite-server dev`: development defaults
    /// (`pyratite::dev`) for whatever the environment leaves unset.
    pub dev: bool,
}

/// The values a setting takes when its environment variable is unset.
struct Defaults {
    database_url: &'static str,
    /// `None`: `PYRATITE_PEPPER` is required.
    pepper: Option<&'static str>,
    bind: &'static str,
    /// `None`: `PYRATITE_COOKIE_DOMAIN` is required.
    cookie_domain: Option<&'static str>,
    auth_ui_origin: AuthUi,
    allow_inline: bool,
    dev: bool,
}

enum AuthUi {
    /// `PYRATITE_AUTH_UI_ORIGIN` is required.
    Required,
    /// The server's own origin, `http://localhost:<port>`.
    Local,
    /// Nothing reads it.
    Unused,
}

impl Defaults {
    /// `pyratite-server serve`.
    const SERVE: Self = Self {
        database_url: DEFAULT_DATABASE_URL,
        pepper: None,
        bind: "0.0.0.0:3000",
        cookie_domain: None,
        auth_ui_origin: AuthUi::Required,
        allow_inline: false,
        dev: false,
    };

    /// The administration commands, which serve no browser.
    const COMMAND: Self = Self {
        cookie_domain: Some(""),
        auth_ui_origin: AuthUi::Unused,
        ..Self::SERVE
    };

    /// `pyratite-server dev`: one machine, plain HTTP on localhost.
    const DEV: Self = Self {
        database_url: pyratite::dev::DATABASE_URL,
        pepper: Some(pyratite::dev::PEPPER),
        bind: pyratite::dev::BIND,
        cookie_domain: Some(pyratite::dev::COOKIE_DOMAIN),
        auth_ui_origin: AuthUi::Local,
        allow_inline: pyratite::dev::ALLOW_INLINE,
        dev: true,
    };
}

const DEFAULT_ACCESS_TTL_SECS: u64 = 600;

/// §8's table, parsed. Every default here is the MCP-correct one, and two of
/// them are security parameters rather than preferences: `access_ttl` is the
/// revocation window for any resource server verifying offline, and
/// `allow_dynamic_registration` opens an unauthenticated endpoint.
pub struct OauthAsSettings {
    pub issuer: String,
    pub access_ttl: Duration,
    pub refresh_ttl: Duration,
    pub key_rotation: Duration,
    pub allow_dynamic_registration: bool,
    pub require_resource: bool,
    pub default_resource: Option<String>,
    pub dcr_ttl: Duration,
    pub enable_oidc: bool,
    /// Replaces the HTTPS document fetcher for client-ID metadata documents.
    /// Not configurable from the environment: production always uses the
    /// SSRF-hardened fetcher, and this exists so tests can serve documents
    /// without the network.
    pub cimd_fetcher: Option<std::sync::Arc<dyn pyratite::router::CimdDocumentFetcher>>,
}

/// The value of `PYRATITE_X` under its name from before the rename, `SURGE_X`.
/// Read only when `PYRATITE_X` is unset; an empty `PYRATITE_X` counts as set.
fn surge_fallback(get: impl Fn(&str) -> Option<String>, key: &str) -> Option<String> {
    let old = format!("SURGE_{}", key.strip_prefix("PYRATITE_")?);
    let value = get(&old)?;
    tracing::warn!("{old} is deprecated; set {key} instead");
    Some(value)
}

const SECOND: Duration = Duration::from_secs(1);
const HOUR: Duration = Duration::from_secs(3600);
const DAY: Duration = Duration::from_secs(86_400);
/// Far beyond any use, and small enough to add to a date.
const LONGEST_DURATION: Duration = Duration::from_secs(100 * 365 * 86_400);

/// `value`, the number of `unit`s set for `key`. Unset and empty mean
/// `default`.
fn parse_duration(
    key: &str,
    value: Option<String>,
    unit: Duration,
    default: u64,
) -> anyhow::Result<Duration> {
    let max = LONGEST_DURATION.as_secs() / unit.as_secs();
    let count = match value.as_deref() {
        None | Some("") => default,
        Some(value) => value
            .parse()
            .ok()
            .filter(|count| (1..=max).contains(count))
            .ok_or_else(|| {
                anyhow::anyhow!("{key} must be a whole number from 1 to {max}, not {value:?}")
            })?,
    };
    Ok(Duration::from_secs(count * unit.as_secs()))
}

/// The flag `value` set for `key`. Unset and empty mean `default`.
///
/// `yes` and `on` are refused rather than read as true: they used to mean
/// false, and must not turn something on in an existing deployment.
fn parse_flag(key: &str, value: Option<String>, default: bool) -> anyhow::Result<bool> {
    let value = value.unwrap_or_default();
    match value.to_ascii_lowercase().as_str() {
        "" => Ok(default),
        "1" | "true" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => anyhow::bail!("{key} must be 1 or true, or 0, false, no or off, not {value:?}"),
    }
}

impl ServerConfig {
    /// The access-token lifetime this process is configured with, if the
    /// authorization server is enabled. Deleting a resource reserves its URI
    /// for the longer of this and the persisted high-water mark of every
    /// lifetime ever configured.
    pub fn oauth_access_ttl(&self) -> Option<Duration> {
        self.oauth_as.as_ref().map(|o| o.access_ttl)
    }

    /// The configuration of `pyratite-server serve`.
    pub fn from_env() -> anyhow::Result<Self> {
        Self::from_lookup(|key| std::env::var(key).ok(), &Defaults::SERVE)
    }

    /// The configuration of the administration commands: that of `serve`,
    /// except that `cookie_domain` and `auth_ui_origin` may be unset, and are
    /// then empty.
    pub fn command_from_env() -> anyhow::Result<Self> {
        Self::from_lookup(|key| std::env::var(key).ok(), &Defaults::COMMAND)
    }

    /// The configuration of `pyratite-server dev`: the environment, with
    /// development defaults (`pyratite::dev`) for what it leaves unset.
    /// `lookup` is the environment as the command sees it, flags included.
    pub fn dev_from_lookup(lookup: impl Fn(&str) -> Option<String>) -> anyhow::Result<Self> {
        Self::from_lookup(lookup, &Defaults::DEV)
    }

    fn from_lookup(
        get: impl Fn(&str) -> Option<String>,
        defaults: &Defaults,
    ) -> anyhow::Result<Self> {
        let get = |key: &str| get(key).or_else(|| surge_fallback(&get, key));
        let duration = |key, unit, default| parse_duration(key, get(key), unit, default);
        let flag = |key, default| parse_flag(key, get(key), default);
        let database_url = SecretString::from(database_url(
            get("DATABASE_URL").unwrap_or_else(|| defaults.database_url.to_string()),
        )?);
        let pepper = get("PYRATITE_PEPPER")
            .or_else(|| defaults.pepper.map(str::to_string))
            .map(SecretString::from)
            .ok_or_else(|| {
                anyhow::anyhow!("PYRATITE_PEPPER is required; set it to a long random secret")
            })?;
        pyratite::check_pepper(&pepper, defaults.dev)
            .map_err(|problem| anyhow::anyhow!("PYRATITE_PEPPER {problem}"))?;
        let bind_addr = get("PYRATITE_BIND").unwrap_or_else(|| defaults.bind.to_string());
        let cookie_domain = get("PYRATITE_COOKIE_DOMAIN")
            .or_else(|| defaults.cookie_domain.map(str::to_string))
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "PYRATITE_COOKIE_DOMAIN is required; set it to the domain your \
                     applications and this server share, such as .example.com, or to an \
                     empty value for cookies that only this server's host receives"
                )
            })?;
        let auth_ui_origin = match (get("PYRATITE_AUTH_UI_ORIGIN"), &defaults.auth_ui_origin) {
            (Some(origin), AuthUi::Required) if origin.is_empty() => None,
            (Some(origin), _) => Some(origin),
            (None, AuthUi::Required) => None,
            (None, AuthUi::Local) => Some(pyratite::dev::local_origin(&bind_addr)?),
            (None, AuthUi::Unused) => Some(String::new()),
        }
        .ok_or_else(|| {
            anyhow::anyhow!(
                "PYRATITE_AUTH_UI_ORIGIN is required; set it to the origin of your sign-in \
                 UI, such as https://auth.example.com"
            )
        })?;
        let session_ttl_hours =
            duration("PYRATITE_SESSION_TTL_HOURS", HOUR, 72)?.as_secs() / HOUR.as_secs();
        let factor_policy = match get("PYRATITE_FACTOR_POLICY").unwrap_or_default().as_str() {
            "" | "none" => FactorPolicy::None,
            "totp" => FactorPolicy::Totp,
            "passphrase" => FactorPolicy::Passphrase,
            "both" => FactorPolicy::Both,
            other => anyhow::bail!(
                "PYRATITE_FACTOR_POLICY must be none, totp, passphrase or both, not {other:?}"
            ),
        };
        let session_cors_origins = get("PYRATITE_SESSION_CORS_ORIGINS")
            .map(|v| {
                v.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let allow_served_inline = flag("PYRATITE_ALLOW_SERVED_INLINE", defaults.allow_inline)?;

        let oauth_as = match get("PYRATITE_OAUTH_ISSUER") {
            Some(issuer) => {
                let issuer = validate_issuer(&issuer, &bind_addr)?;
                Some(OauthAsSettings {
                    issuer,
                    access_ttl: duration(
                        "PYRATITE_OAUTH_ACCESS_TTL_SECS",
                        SECOND,
                        DEFAULT_ACCESS_TTL_SECS,
                    )?,
                    refresh_ttl: duration("PYRATITE_OAUTH_REFRESH_TTL_DAYS", DAY, 30)?,
                    key_rotation: duration("PYRATITE_OAUTH_KEY_ROTATION_DAYS", DAY, 90)?,
                    allow_dynamic_registration: flag(
                        "PYRATITE_OAUTH_ALLOW_DYNAMIC_REGISTRATION",
                        false,
                    )?,
                    require_resource: flag("PYRATITE_OAUTH_REQUIRE_RESOURCE", true)?,
                    default_resource: get("PYRATITE_OAUTH_DEFAULT_RESOURCE"),
                    dcr_ttl: duration("PYRATITE_OAUTH_DCR_TTL_DAYS", DAY, 30)?,
                    enable_oidc: flag("PYRATITE_OAUTH_ENABLE_OIDC", true)?,
                    cimd_fetcher: None,
                })
            }
            None => None,
        };

        Ok(Self {
            database_url,
            pepper,
            bind_addr,
            cookie_domain,
            auth_ui_origin,
            browser_public_origin: get("PYRATITE_BROWSER_PUBLIC_ORIGIN"),
            trusted_proxies: get("PYRATITE_TRUSTED_PROXIES")
                .unwrap_or_default()
                .parse()
                .map_err(|e| anyhow::anyhow!("PYRATITE_TRUSTED_PROXIES: {e}"))?,
            session_ttl_hours,
            bare_identifier_directory: parse_bare_identifier_directory(
                get("PYRATITE_BARE_IDENTIFIER_DIRECTORY").as_deref(),
            )?,
            factor_policy,
            session_cors_origins,
            allow_served_inline,
            multi_account: flag("PYRATITE_MULTI_ACCOUNT", false)?,
            oauth_as,
            dev: defaults.dev,
        })
    }

    pub fn embedded_config(&self) -> EmbeddedConfig {
        EmbeddedConfig {
            database_url: self.database_url.clone(),
            pepper: self.pepper.clone(),
            session_ttl: self.session_ttl(),
            bare_identifier_directory: self.bare_identifier_directory,
            dev: self.dev,
        }
    }

    pub fn session_ttl(&self) -> Duration {
        Duration::from_secs(self.session_ttl_hours * 3600)
    }
}

impl ServerConfig {
    /// Whether the open-registration warning applies. A method rather than a
    /// field read so the condition lives next to nothing else that could
    /// drift from it.
    pub fn allow_dynamic_registration_warning(&self) -> bool {
        self.oauth_as
            .as_ref()
            .is_some_and(|o| o.allow_dynamic_registration)
    }
}

/// `DATABASE_URL` when unset: a local PostgreSQL database on a PostgreSQL
/// build, `pyratite.db` in the working directory on a SQLite build.
#[cfg(feature = "postgres")]
pub const DEFAULT_DATABASE_URL: &str = "postgres://localhost/pyratite";

/// `DATABASE_URL` when unset: a local PostgreSQL database on a PostgreSQL
/// build, `pyratite.db` in the working directory on a SQLite build.
#[cfg(feature = "sqlite")]
pub const DEFAULT_DATABASE_URL: &str = "sqlite://./pyratite.db";

/// The configured `DATABASE_URL`, or the default, checked against the
/// backend this binary was compiled for so that a mismatch stops startup with
/// a message naming that backend.
fn database_url(url: String) -> anyhow::Result<String> {
    pyratite_engine::db::check_database_url(&url)?;
    Ok(url)
}

/// Validate `PYRATITE_OAUTH_ISSUER` and return its canonical (slash-less) form.
///
/// The issuer must be a bare origin. RFC 8414 §3.1 puts a path-ful issuer's
/// metadata at `/.well-known/oauth-authorization-server/<path>` and its
/// endpoints under `<path>`, but Pyratite mounts both at the origin root, and
/// return-origin matching compares origins only. A path-ful issuer would
/// therefore advertise endpoints that do not exist, so it is refused here
/// rather than half-supported. RFC 8414 §2 forbids a query or fragment.
fn validate_issuer(issuer: &str, bind_addr: &str) -> anyhow::Result<String> {
    let parsed = url::Url::parse(issuer)
        .map_err(|e| anyhow::anyhow!("PYRATITE_OAUTH_ISSUER is not a valid URL: {e}"))?;
    // Loopback is the one case where a plaintext issuer is legitimate,
    // because nothing leaves the machine.
    if parsed.scheme() != "https" && !pyratite::dev::is_loopback(bind_addr) {
        anyhow::bail!(
            "PYRATITE_OAUTH_ISSUER ({issuer}) is not https and this server is not bound \
             to loopback; an issuer reachable over plaintext makes every token it \
             signs interceptable in transit"
        );
    }
    if parsed.path() != "/" || parsed.query().is_some() || parsed.fragment().is_some() {
        anyhow::bail!(
            "PYRATITE_OAUTH_ISSUER ({issuer}) must be a bare origin such as \
             https://auth.example.com, with no path, query or fragment; the OAuth \
             endpoints and metadata are served at the origin root"
        );
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        anyhow::bail!("PYRATITE_OAUTH_ISSUER ({issuer}) must not contain credentials");
    }
    Ok(issuer.trim_end_matches('/').to_string())
}

#[cfg(test)]
mod tests {
    use super::validate_issuer;

    const PUBLIC: &str = "0.0.0.0:8080";

    #[test]
    fn bare_origin_issuers_are_accepted_and_canonicalized() {
        assert_eq!(
            validate_issuer("https://auth.example.com", PUBLIC).unwrap(),
            "https://auth.example.com"
        );
        assert_eq!(
            validate_issuer("https://auth.example.com/", PUBLIC).unwrap(),
            "https://auth.example.com"
        );
        assert_eq!(
            validate_issuer("https://auth.example.com:8443", PUBLIC).unwrap(),
            "https://auth.example.com:8443"
        );
    }

    #[test]
    fn path_ful_issuers_are_rejected() {
        for issuer in ["https://host/idp", "https://host/idp/", "https://host//"] {
            let err = validate_issuer(issuer, PUBLIC).unwrap_err().to_string();
            assert!(err.contains("bare origin"), "{issuer}: {err}");
        }
    }

    #[test]
    fn query_fragment_and_credentials_are_rejected() {
        for issuer in [
            "https://host?x=1",
            "https://host/#frag",
            "https://user:pw@host",
        ] {
            assert!(
                validate_issuer(issuer, PUBLIC).is_err(),
                "{issuer} accepted"
            );
        }
    }

    #[test]
    fn plaintext_issuer_needs_a_loopback_bind() {
        assert!(validate_issuer("http://127.0.0.1:8080", PUBLIC).is_err());
        assert_eq!(
            validate_issuer("http://127.0.0.1:8080", "127.0.0.1:8080").unwrap(),
            "http://127.0.0.1:8080"
        );
    }
}

fn parse_bare_identifier_directory(value: Option<&str>) -> anyhow::Result<Option<uuid::Uuid>> {
    match value {
        None => Ok(Some(pyratite_engine::DEFAULT_DIRECTORY_ID)),
        Some("") => Ok(None),
        Some(value) => value.parse().map(Some).map_err(|e| {
            anyhow::anyhow!(
                "PYRATITE_BARE_IDENTIFIER_DIRECTORY must be a directory UUID or empty: {e}"
            )
        }),
    }
}

#[cfg(test)]
mod identifier_config_tests {
    use super::parse_bare_identifier_directory;

    #[test]
    fn bare_names_default_to_seed_and_can_be_disabled() {
        assert_eq!(
            parse_bare_identifier_directory(None).unwrap(),
            Some(pyratite_engine::DEFAULT_DIRECTORY_ID)
        );
        assert_eq!(parse_bare_identifier_directory(Some("")).unwrap(), None);
        let id = uuid::Uuid::now_v7();
        assert_eq!(
            parse_bare_identifier_directory(Some(&id.to_string())).unwrap(),
            Some(id)
        );
        for invalid in ["default", "not-a-uuid"] {
            assert!(parse_bare_identifier_directory(Some(invalid)).is_err());
        }
    }
}

#[cfg(test)]
mod database_url_tests {
    use super::{DEFAULT_DATABASE_URL, database_url};

    fn err(url: &str) -> String {
        database_url(url.to_string()).unwrap_err().to_string()
    }

    #[test]
    fn the_default_matches_the_build() {
        assert_eq!(database_url(DEFAULT_DATABASE_URL.into()).unwrap(), DEFAULT_DATABASE_URL);
    }

    #[cfg(feature = "postgres")]
    #[test]
    fn postgres_builds_take_postgres_urls_only() {
        for url in [
            "postgres://localhost/pyratite",
            "postgresql://u:p@db:5432/pyratite?sslmode=require",
            "host=localhost dbname=pyratite",
        ] {
            assert_eq!(database_url(url.to_string()).unwrap(), url);
        }
        for url in [
            "sqlite:///data/pyratite.db",
            "sqlite:pyratite.db",
            "./pyratite.db",
            "pyratite.db",
        ] {
            let e = err(url);
            assert!(
                e.contains("SQLite") && e.contains("supports PostgreSQL only"),
                "{url}: {e}"
            );
        }
        assert!(err("mysql://localhost/pyratite").contains("unsupported scheme `mysql:`"));
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_builds_take_sqlite_urls_and_paths_only() {
        let dir = std::env::temp_dir();
        let file = dir.join("pyratite-config-test.db");
        let file = file.to_str().unwrap();
        for url in [
            format!("sqlite://{file}"),
            format!("sqlite:{file}"),
            file.to_string(),
            "sqlite://./pyratite.db".to_string(),
            "pyratite.db".to_string(),
            ":memory:".to_string(),
        ] {
            assert_eq!(database_url(url.clone()).unwrap(), url);
        }
        for url in ["postgres://localhost/pyratite", "postgresql://db/pyratite"] {
            let e = err(url);
            assert!(
                e.contains("PostgreSQL database") && e.contains("supports SQLite only"),
                "{url}: {e}"
            );
        }
        assert!(err("mysql://localhost/pyratite").contains("unsupported scheme `mysql:`"));
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn a_missing_sqlite_directory_fails_instead_of_being_created() {
        let missing =
            std::env::temp_dir().join(format!("pyratite-missing-{}", uuid::Uuid::new_v4().simple()));
        let url = format!("sqlite://{}/pyratite.db", missing.display());
        assert!(err(&url).contains("does not exist"), "{}", err(&url));
        assert!(!missing.exists());
        let dir = std::env::temp_dir();
        assert!(err(&format!("sqlite://{}", dir.display())).contains("directory"));
    }
}

#[cfg(test)]
mod dev_tests {
    use std::collections::HashMap;

    use secrecy::ExposeSecret;

    use super::ServerConfig;

    fn dev(vars: &[(&str, &str)]) -> ServerConfig {
        let vars: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        ServerConfig::dev_from_lookup(|key| vars.get(key).cloned()).unwrap()
    }

    /// The settings `serve` needs, besides the pepper.
    const COOKIE_DOMAIN: (&str, &str) = ("PYRATITE_COOKIE_DOMAIN", ".example.com");
    const AUTH_UI: (&str, &str) = ("PYRATITE_AUTH_UI_ORIGIN", "https://auth.example.com");

    /// `serve` with `vars` on top of [`COOKIE_DOMAIN`] and [`AUTH_UI`].
    fn serve(vars: &[(&str, &str)]) -> anyhow::Result<ServerConfig> {
        serve_exactly(&[&[COOKIE_DOMAIN, AUTH_UI], vars].concat())
    }

    fn serve_exactly(vars: &[(&str, &str)]) -> anyhow::Result<ServerConfig> {
        let vars: HashMap<&str, &str> = vars.iter().copied().collect();
        ServerConfig::from_lookup(
            |key| vars.get(key).map(|v| v.to_string()),
            &super::Defaults::SERVE,
        )
    }

    /// The database URL every test passes: the build's default only parses
    /// on SQLite builds without touching a server, which these tests never
    /// open.
    const DB: (&str, &str) = ("DATABASE_URL", pyratite::dev::DATABASE_URL);

    #[test]
    fn dev_defaults_come_from_the_pyratite_crate() {
        let config = dev(&[DB]);
        assert!(config.dev);
        assert_eq!(config.bind_addr, pyratite::dev::BIND);
        assert_eq!(config.cookie_domain, "", "host-only cookies");
        assert_eq!(config.auth_ui_origin, "http://localhost:3000");
        assert_eq!(config.pepper.expose_secret(), pyratite::dev::PEPPER);
        assert_eq!(config.database_url.expose_secret(), pyratite::dev::DATABASE_URL);
        assert!(config.allow_served_inline);
        assert!(config.session_cors_origins.is_empty());
        assert!(config.oauth_as.is_none());
        assert_eq!(
            config.bare_identifier_directory,
            Some(pyratite_engine::DEFAULT_DIRECTORY_ID)
        );
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn dev_needs_no_environment_on_sqlite() {
        let config = ServerConfig::dev_from_lookup(|_| None).unwrap();
        assert_eq!(config.database_url.expose_secret(), "sqlite://./pyratite.db");
    }

    #[test]
    fn the_auth_ui_follows_the_bind_port() {
        let config = dev(&[DB, ("PYRATITE_BIND", "127.0.0.1:4100")]);
        assert_eq!(config.auth_ui_origin, "http://localhost:4100");
    }

    #[test]
    fn the_environment_overrides_dev_defaults() {
        let config = dev(&[
            DB,
            ("PYRATITE_BIND", "[::1]:4200"),
            ("PYRATITE_AUTH_UI_ORIGIN", "http://localhost:5173"),
            ("PYRATITE_COOKIE_DOMAIN", "dev.test"),
            ("PYRATITE_PEPPER", "mine"),
            ("PYRATITE_ALLOW_SERVED_INLINE", "0"),
            ("PYRATITE_SESSION_CORS_ORIGINS", "http://localhost:5173"),
        ]);
        assert_eq!(config.bind_addr, "[::1]:4200");
        assert_eq!(config.auth_ui_origin, "http://localhost:5173");
        assert_eq!(config.cookie_domain, "dev.test");
        assert_eq!(config.pepper.expose_secret(), "mine");
        assert!(!config.allow_served_inline);
        assert_eq!(config.session_cors_origins, ["http://localhost:5173"]);
    }

    #[test]
    fn surge_names_fill_in_for_unset_variables() {
        let config = dev(&[
            DB,
            ("SURGE_PEPPER", "old"),
            ("SURGE_MULTI_ACCOUNT", "1"),
            ("SURGE_OAUTH_ISSUER", "https://auth.example.com"),
            ("SURGE_OAUTH_ACCESS_TTL_SECS", "120"),
            ("SURGE_BIND", "127.0.0.1:4300"),
            ("PYRATITE_BIND", "127.0.0.1:4400"),
            ("SURGE_BARE_IDENTIFIER_DIRECTORY", "not-a-uuid"),
            ("PYRATITE_BARE_IDENTIFIER_DIRECTORY", ""),
        ]);
        assert_eq!(config.pepper.expose_secret(), "old");
        assert!(config.multi_account);
        assert_eq!(config.oauth_access_ttl().unwrap().as_secs(), 120);
        assert_eq!(config.bind_addr, "127.0.0.1:4400");
        assert_eq!(config.bare_identifier_directory, None, "set but empty");
    }

    #[test]
    fn serve_needs_a_cookie_domain_and_an_auth_ui() {
        let pepper = ("PYRATITE_PEPPER", "mine");
        let error = |vars: &[_]| serve_exactly(vars).err().unwrap().to_string();
        let missing = error(&[DB, pepper, AUTH_UI]);
        assert!(missing.contains("PYRATITE_COOKIE_DOMAIN is required"), "{missing}");
        let missing = error(&[DB, pepper, COOKIE_DOMAIN]);
        assert!(missing.contains("PYRATITE_AUTH_UI_ORIGIN is required"), "{missing}");
        let empty = error(&[DB, pepper, COOKIE_DOMAIN, ("PYRATITE_AUTH_UI_ORIGIN", "")]);
        assert!(empty.contains("PYRATITE_AUTH_UI_ORIGIN is required"), "{empty}");

        // Empty is the setting for host-only cookies.
        let config = serve(&[DB, pepper, ("PYRATITE_COOKIE_DOMAIN", "")]).unwrap();
        assert_eq!(config.cookie_domain, "");
        let old_names = [
            ("SURGE_COOKIE_DOMAIN", ".old.test"),
            ("SURGE_AUTH_UI_ORIGIN", "https://auth.old.test"),
        ];
        let config = serve_exactly(&[&[DB, pepper][..], &old_names].concat()).unwrap();
        assert_eq!(config.cookie_domain, ".old.test");
        assert_eq!(config.auth_ui_origin, "https://auth.old.test");
    }

    #[test]
    fn serve_defaults() {
        let config = serve(&[DB, ("PYRATITE_PEPPER", "mine")]).unwrap();
        assert!(!config.dev);
        assert_eq!(config.bind_addr, "0.0.0.0:3000");
        assert_eq!(config.cookie_domain, ".example.com");
        assert_eq!(config.auth_ui_origin, "https://auth.example.com");
        assert_eq!(config.pepper.expose_secret(), "mine");
        assert!(!config.embedded_config().dev);
        assert!(!config.allow_served_inline);
    }

    const ISSUER: (&str, &str) = ("PYRATITE_OAUTH_ISSUER", "https://auth.example.com");

    fn serve_with(vars: &[(&str, &str)]) -> anyhow::Result<ServerConfig> {
        let base = [DB, ("PYRATITE_PEPPER", "mine"), ISSUER];
        serve(&[&base, vars].concat())
    }

    /// `PYRATITE_X` and `SURGE_X`.
    fn both_names(key: &str) -> [String; 2] {
        [key.to_string(), key.replace("PYRATITE_", "SURGE_")]
    }

    #[test]
    fn flags_accept_known_spellings_and_refuse_others() {
        type Read = fn(&ServerConfig) -> bool;
        let flags: [(&str, bool, Read); 5] = [
            ("PYRATITE_MULTI_ACCOUNT", false, |c| c.multi_account),
            ("PYRATITE_ALLOW_SERVED_INLINE", false, |c| c.allow_served_inline),
            ("PYRATITE_OAUTH_ALLOW_DYNAMIC_REGISTRATION", false, |c| {
                c.oauth_as.as_ref().unwrap().allow_dynamic_registration
            }),
            ("PYRATITE_OAUTH_REQUIRE_RESOURCE", true, |c| {
                c.oauth_as.as_ref().unwrap().require_resource
            }),
            ("PYRATITE_OAUTH_ENABLE_OIDC", true, |c| c.oauth_as.as_ref().unwrap().enable_oidc),
        ];
        for (key, default, read) in flags {
            assert_eq!(read(&serve_with(&[]).unwrap()), default, "{key}");
            for name in both_names(key) {
                for (value, expected) in [
                    ("1", true),
                    ("true", true),
                    ("TRUE", true),
                    ("0", false),
                    ("false", false),
                    ("False", false),
                    ("no", false),
                    ("off", false),
                    ("", default),
                ] {
                    let config = serve_with(&[(&name, value)]).unwrap();
                    assert_eq!(read(&config), expected, "{name}={value}");
                }
                for value in ["yes", "on", "ture", "2"] {
                    let error = serve_with(&[(&name, value)]).err().unwrap().to_string();
                    assert!(error.contains(key) && error.contains(value), "{error}");
                }
            }
        }
    }

    #[test]
    fn durations_are_whole_numbers_in_range() {
        type Read = fn(&ServerConfig) -> u64;
        let durations: [(&str, u64, Read); 5] = [
            ("PYRATITE_SESSION_TTL_HOURS", 3600, |c| c.session_ttl().as_secs()),
            ("PYRATITE_OAUTH_ACCESS_TTL_SECS", 1, |c| {
                c.oauth_as.as_ref().unwrap().access_ttl.as_secs()
            }),
            ("PYRATITE_OAUTH_REFRESH_TTL_DAYS", 86_400, |c| {
                c.oauth_as.as_ref().unwrap().refresh_ttl.as_secs()
            }),
            ("PYRATITE_OAUTH_KEY_ROTATION_DAYS", 86_400, |c| {
                c.oauth_as.as_ref().unwrap().key_rotation.as_secs()
            }),
            ("PYRATITE_OAUTH_DCR_TTL_DAYS", 86_400, |c| {
                c.oauth_as.as_ref().unwrap().dcr_ttl.as_secs()
            }),
        ];
        for (key, unit, read) in durations {
            let default = read(&serve_with(&[]).unwrap());
            for name in both_names(key) {
                assert_eq!(read(&serve_with(&[(&name, "7")]).unwrap()), 7 * unit, "{name}");
                assert_eq!(read(&serve_with(&[(&name, "")]).unwrap()), default, "{name}");
                for value in ["72h", "-1", "1.5", "0", "18446744073709551615"] {
                    let error = serve_with(&[(&name, value)]).err().unwrap().to_string();
                    assert!(error.contains(key) && error.contains(value), "{error}");
                }
            }
        }
    }

    #[test]
    fn the_factor_policy_is_one_of_four() {
        use pyratite::router::FactorPolicy::*;
        for name in both_names("PYRATITE_FACTOR_POLICY") {
            let with = |value| serve_with(&[(&name, value)]);
            assert!(matches!(with("").unwrap().factor_policy, None));
            assert!(matches!(with("none").unwrap().factor_policy, None));
            assert!(matches!(with("totp").unwrap().factor_policy, Totp));
            assert!(matches!(with("passphrase").unwrap().factor_policy, Passphrase));
            assert!(matches!(with("both").unwrap().factor_policy, Both));
            for value in ["TOTP", "required"] {
                let error = with(value).err().unwrap().to_string();
                assert!(error.contains("PYRATITE_FACTOR_POLICY"), "{error}");
                assert!(error.contains(value), "{error}");
            }
        }
    }

    #[test]
    fn trusted_proxies_default_to_none_and_must_parse() {
        let with = |proxies| {
            let mut vars = vec![DB, ("PYRATITE_PEPPER", "mine")];
            vars.extend(proxies);
            serve(&vars)
        };
        assert_eq!(with(None).unwrap().trusted_proxies, Default::default());
        for name in ["PYRATITE_TRUSTED_PROXIES", "SURGE_TRUSTED_PROXIES"] {
            let config = with(Some((name, "172.18.0.0/16"))).unwrap();
            assert_eq!(config.trusted_proxies, "172.18.0.0/16".parse().unwrap());
            for bad in ["traefik", "0.0.0.0/0"] {
                let error = with(Some((name, bad))).err().unwrap().to_string();
                assert!(error.contains("PYRATITE_TRUSTED_PROXIES"), "{error}");
            }
        }
    }

    #[test]
    fn serve_needs_a_pepper_of_its_own() {
        let error = |vars: &[(&str, &str)]| serve(vars).err().unwrap().to_string();
        assert!(error(&[DB]).contains("PYRATITE_PEPPER is required"));
        for empty in ["", "  \n"] {
            let error = error(&[DB, ("PYRATITE_PEPPER", empty), ("SURGE_PEPPER", "old")]);
            assert!(error.contains("PYRATITE_PEPPER must not be empty"), "{error}");
        }
        for name in ["PYRATITE_PEPPER", "SURGE_PEPPER"] {
            for public in ["dev-pepper-change-me", pyratite::dev::PEPPER] {
                let error = error(&[DB, (name, public)]);
                assert!(error.contains("PYRATITE_PEPPER is a published"), "{error}");
                assert!(!error.contains(public), "{error}");
            }
        }
    }

    #[test]
    fn dev_refuses_only_an_empty_pepper() {
        let lookup = |pepper: &'static str| {
            ServerConfig::dev_from_lookup(move |key| match key {
                "DATABASE_URL" => Some(DB.1.to_string()),
                "PYRATITE_PEPPER" => Some(pepper.to_string()),
                _ => None,
            })
        };
        assert!(lookup(" ").is_err());
        assert!(lookup(pyratite::dev::PEPPER).unwrap().embedded_config().dev);
    }
}
