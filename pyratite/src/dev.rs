//! Development defaults: one local machine, plain HTTP on `localhost`, no
//! configuration. `pyratite-server dev` and `@pyratite/node` both start from
//! these values, so the two never drift.
//!
//! What differs from a deployment, and why:
//!
//! - **Loopback bind** ([`BIND`]): nothing outside the machine can reach a
//!   server running with a well-known pepper.
//! - **Host-only cookies** ([`COOKIE_DOMAIN`] is empty): a `Domain` attribute
//!   naming a production domain is rejected on `localhost`, and
//!   `Domain=localhost` is not reliable across browsers. A host-only cookie
//!   is sent back to the host that set it, which is all one machine needs.
//! - **The auth UI is the server's own origin** ([`local_origin`]), unless
//!   one is configured: a local UI (a Vite dev server using
//!   `@pyratite/auth-react`, say) sets its own origin instead.
//! - **Inline flow start** ([`ALLOW_INLINE`]): `GET /v1/login` with
//!   `Accept: application/json` returns the flow instead of redirecting, so a
//!   page or a script can sign up and sign in without any auth UI.
//! - **SQLite in the working directory** ([`DATABASE_URL`] on SQLite builds),
//!   migrated on start like every embedded provider.
//!
//! Cookies keep `Secure`: browsers treat `http://localhost` as a secure
//! context and accept them there, but not on other plain-HTTP hosts such as
//! a LAN address, which is one more reason to stay on loopback.
//!
//! Never use these values in production. [`PEPPER`] is published here.

use std::time::Duration;

/// Where the development server listens: loopback only.
pub const BIND: &str = "127.0.0.1:3000";

/// The password pepper of development databases. Public, so a database
/// created with it must never hold real credentials.
pub const PEPPER: &str = "pyratite-dev-pepper-not-secret";

/// Empty: cookies are host-only, with no `Domain` attribute.
pub const COOKIE_DOMAIN: &str = "";

/// Whether `GET /v1/login` may start a flow inline (JSON) rather than only
/// by redirect.
pub const ALLOW_INLINE: bool = true;

/// How long a development session lasts.
pub const SESSION_TTL: Duration = Duration::from_secs(72 * 3600);

/// The development database: `pyratite.db` in the working directory.
#[cfg(feature = "sqlite")]
pub const DATABASE_URL: &str = "sqlite://./pyratite.db";

/// The development database: a local PostgreSQL database named `pyratite`.
/// PostgreSQL builds cannot create it; SQLite builds need nothing.
#[cfg(feature = "postgres")]
pub const DATABASE_URL: &str = "postgres://localhost/pyratite";

/// The browser-facing origin of a server bound to `bind`:
/// `http://localhost:<port>`. `localhost` rather than the bound IP, because
/// it is what people type and what local UIs are configured with; a page on
/// `http://127.0.0.1:<port>` is a different origin.
pub fn local_origin(bind: &str) -> anyhow::Result<String> {
    let port = bind
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse::<u16>().ok())
        .ok_or_else(|| anyhow::anyhow!("bind address {bind} has no port"))?;
    Ok(format!("http://localhost:{port}"))
}

/// Whether `bind` names a loopback interface.
pub fn is_loopback(bind: &str) -> bool {
    let host = bind.rsplit_once(':').map(|(host, _)| host).unwrap_or(bind);
    matches!(host.trim_matches(['[', ']']), "127.0.0.1" | "::1" | "localhost")
}

#[cfg(feature = "embedded")]
impl crate::EmbeddedConfig {
    /// The embedded provider's development configuration: [`DATABASE_URL`],
    /// [`PEPPER`], [`SESSION_TTL`], and bare names in the default directory,
    /// whose seeded policy is open self-service sign-up. Marked as
    /// development, which is what lets the provider accept [`PEPPER`].
    pub fn dev() -> Self {
        Self {
            database_url: DATABASE_URL.to_string().into(),
            pepper: PEPPER.to_string().into(),
            session_ttl: SESSION_TTL,
            bare_identifier_directory: Some(pyratite_engine::DEFAULT_DIRECTORY_ID),
            dev: true,
        }
    }
}

#[cfg(all(feature = "embedded", feature = "router"))]
impl crate::router::BrowserRouterConfig {
    /// The browser router's development configuration, for a server whose
    /// pages and API share `origin` (from [`local_origin`]): host-only
    /// cookies, `origin` as the auth UI and the only return origin, inline
    /// flow start, and the default rate limits over `provider`'s database.
    pub fn dev(origin: impl Into<String>, provider: &crate::EmbeddedProvider) -> Self {
        let origin = origin.into();
        Self {
            cookie_domain: COOKIE_DOMAIN.to_string(),
            session_ttl: SESSION_TTL,
            auth_ui_origin: origin.clone(),
            session_cors_origins: Vec::new(),
            browser_public_origin: Some(origin.clone()),
            trusted_proxies: Default::default(),
            rate_limiter: Some(std::sync::Arc::new(crate::router::EngineRateLimiter::new(
                provider.engine(),
                crate::router::RateLimitConfig::default(),
            ))),
            return_origins: Some(vec![origin]),
            bare_identifier_directory: Some(pyratite_engine::DEFAULT_DIRECTORY_ID),
            factor_policy: None,
            allow_inline: Some(ALLOW_INLINE),
            multi_account: false,
            #[cfg(feature = "oauth-as")]
            oauth_as: None,
            maintenance_interval: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_local_origin_is_localhost_on_the_bound_port() {
        assert_eq!(local_origin(BIND).unwrap(), "http://localhost:3000");
        assert_eq!(local_origin("[::1]:4100").unwrap(), "http://localhost:4100");
        assert_eq!(local_origin("0.0.0.0:8080").unwrap(), "http://localhost:8080");
        assert!(local_origin("localhost").is_err());
        assert!(local_origin("127.0.0.1:http").is_err());
    }

    #[test]
    fn the_defaults_stay_on_this_machine() {
        assert!(is_loopback(BIND));
        assert!(is_loopback("[::1]:3000"));
        assert!(is_loopback("localhost:3000"));
        assert!(!is_loopback("0.0.0.0:3000"));
        assert!(!is_loopback("192.168.0.2:3000"));
        assert!(COOKIE_DOMAIN.is_empty(), "development cookies are host-only");
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_builds_default_to_a_file_in_the_working_directory() {
        assert_eq!(DATABASE_URL, "sqlite://./pyratite.db");
        pyratite_engine::db::check_database_url(DATABASE_URL).unwrap();
    }

    #[cfg(feature = "embedded")]
    #[test]
    fn the_embedded_config_uses_the_shared_values() {
        use secrecy::ExposeSecret;
        let config = crate::EmbeddedConfig::dev();
        assert_eq!(config.database_url.expose_secret(), DATABASE_URL);
        assert_eq!(config.pepper.expose_secret(), PEPPER);
        assert!(config.dev, "the published pepper needs the development marker");
        assert_eq!(config.session_ttl, SESSION_TTL);
        assert_eq!(
            config.bare_identifier_directory,
            Some(pyratite_engine::DEFAULT_DIRECTORY_ID)
        );
    }
}
