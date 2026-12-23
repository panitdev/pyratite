//! The JS configuration object, mapped to [`EmbeddedConfig`] and
//! [`BrowserRouterConfig`].
//!
//! With `dev: true` the mapping starts from `pyratite::dev`, the defaults
//! `pyratite-server dev` uses, and the object only overrides them. JS keeps
//! no copy of those values. Without it, the settings a deployment cannot do
//! without (`databaseUrl`, `pepper`, `authUiOrigin`) are required.

use std::sync::Arc;
use std::time::Duration;

use napi_derive::napi;
use pyratite::router::{
    BrowserRouterConfig, DEFAULT_MAINTENANCE_INTERVAL, FactorPolicy, EngineRateLimiter,
    RateLimitConfig, TrustedProxies,
};
use pyratite::{EmbeddedConfig, EmbeddedProvider};
use secrecy::SecretString;

use crate::error::NodeError;

/// How to open the embedded provider and its browser router.
#[napi(object)]
#[derive(Default)]
pub struct PyratiteConfig {
    /// Start from the development defaults (`pyratite::dev`): a local
    /// database, the published development pepper, host-only cookies and
    /// `http://localhost:3000` as the auth UI. Never in production.
    pub dev: Option<bool>,
    /// `postgres://...` or `sqlite://...`, matching the backend this addon
    /// was built for.
    pub database_url: Option<String>,
    /// The password pepper: a long random secret. Required outside dev mode,
    /// which is also the only place published example values are accepted.
    pub pepper: Option<String>,
    /// Session lifetime in seconds. Defaults to 72 hours.
    pub session_ttl_seconds: Option<u32>,
    /// The directory bare names (no `@domain`) resolve in, as a UUID, or
    /// `"default"` for the seeded default directory. Unset disables bare
    /// names outside dev mode; dev mode uses the default directory.
    pub bare_identifier_directory: Option<String>,
    /// The browser-facing origin the app serves the router on, such as
    /// `http://localhost:5173`. In dev mode it is also the auth UI and the
    /// only return origin, and defaults to `http://localhost:3000`.
    pub origin: Option<String>,
    /// `Domain` of the session cookies. Empty or unset leaves them host-only.
    pub cookie_domain: Option<String>,
    /// Origin the auth UI is served from. Required outside dev mode.
    pub auth_ui_origin: Option<String>,
    /// Reverse proxies in front of the app, as IP addresses or CIDR ranges.
    /// When `remoteAddress` is one of them, the client address comes from
    /// `X-Forwarded-For`. Unset trusts none.
    pub trusted_proxies: Option<Vec<String>>,
    /// Origins allowed to call the session-management routes with
    /// credentials. Empty restricts them to `authUiOrigin`.
    pub session_cors_origins: Option<Vec<String>>,
    /// Origins `return_to` may target on `GET /v1/login`.
    pub return_origins: Option<Vec<String>>,
    /// Whether `GET /v1/login` may answer `Accept: application/json` with
    /// the flow inline.
    pub allow_inline: Option<bool>,
    /// Issue browser memberships, so one browser can hold several accounts.
    pub multi_account: Option<bool>,
    /// `"none"`, `"totp"`, `"passphrase"` or `"both"`: the second factors
    /// the frontend is told to ask for. Never blocks a sign-in.
    pub factor_policy: Option<String>,
    /// Seconds between maintenance sweeps (session GC, flow expiry). `0`
    /// runs none. Defaults to 15 minutes.
    pub maintenance_interval_seconds: Option<u32>,
}

/// Everything about the router that does not need the provider yet: the
/// rate limiter shares the provider's pool, so the router config is built
/// once the provider is open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouterPlan {
    pub cookie_domain: String,
    pub session_ttl: Duration,
    pub auth_ui_origin: String,
    pub session_cors_origins: Vec<String>,
    pub browser_public_origin: Option<String>,
    pub trusted_proxies: TrustedProxies,
    pub return_origins: Vec<String>,
    pub bare_identifier_directory: Option<uuid::Uuid>,
    pub factor_policy: Option<FactorPolicy>,
    pub allow_inline: bool,
    pub multi_account: bool,
    /// The addon runs the sweep itself, so `close()` can stop it.
    pub maintenance_interval: Duration,
}

impl RouterPlan {
    pub fn router_config(&self, provider: &EmbeddedProvider) -> BrowserRouterConfig {
        // Built from `dev()` and then overwritten field by field, rather than
        // as a literal: the struct gains fields with pyratite's features
        // (`oauth_as`), which a workspace build may turn on, and every such
        // field defaults to off there.
        let mut config = BrowserRouterConfig::dev(self.auth_ui_origin.clone(), provider);
        config.cookie_domain = self.cookie_domain.clone();
        config.session_ttl = self.session_ttl;
        config.auth_ui_origin = self.auth_ui_origin.clone();
        config.session_cors_origins = self.session_cors_origins.clone();
        config.browser_public_origin = self.browser_public_origin.clone();
        config.trusted_proxies = self.trusted_proxies.clone();
        config.rate_limiter = Some(Arc::new(EngineRateLimiter::new(
            provider.engine(),
            RateLimitConfig::default(),
        )));
        config.return_origins = Some(self.return_origins.clone());
        config.bare_identifier_directory = self.bare_identifier_directory;
        config.factor_policy = self.factor_policy;
        config.allow_inline = Some(self.allow_inline);
        config.multi_account = self.multi_account;
        // Zero: the router starts no sweep of its own. The instance runs
        // `spawn_maintenance` and keeps the handle, so `close()` can stop it.
        config.maintenance_interval = Some(Duration::ZERO);
        config
    }
}

/// The provider's and the router's settings, from the JS object.
pub fn map_config(config: PyratiteConfig) -> Result<(EmbeddedConfig, RouterPlan), NodeError> {
    let dev = config.dev.unwrap_or(false);
    let session_ttl = config
        .session_ttl_seconds
        .map(|s| Duration::from_secs(s.into()))
        .unwrap_or(pyratite::dev::SESSION_TTL);
    if session_ttl.is_zero() {
        return Err(NodeError::config("sessionTtlSeconds must be positive"));
    }

    let database_url = match (config.database_url, dev) {
        (Some(url), _) => url,
        (None, true) => pyratite::dev::DATABASE_URL.to_string(),
        (None, false) => return Err(NodeError::config("databaseUrl is required")),
    };
    // The secret leaves JS here and is a `SecretString` from now on.
    let pepper: SecretString = match (config.pepper, dev) {
        (Some(pepper), _) => pepper.into(),
        (None, true) => pyratite::dev::PEPPER.to_string().into(),
        (None, false) => return Err(NodeError::config("pepper is required")),
    };
    pyratite::check_pepper(&pepper, dev)
        .map_err(|problem| NodeError::config(format!("pepper {problem}")))?;

    let bare_identifier_directory = match config.bare_identifier_directory.as_deref() {
        Some("default") => Some(pyratite_default_directory()),
        Some(raw) => Some(uuid::Uuid::parse_str(raw).map_err(|_| {
            NodeError::config(format!(
                "bareIdentifierDirectory must be a UUID or \"default\", not {raw:?}"
            ))
        })?),
        None if dev => Some(pyratite_default_directory()),
        None => None,
    };

    let origin = match config.origin {
        Some(origin) => Some(check_origin("origin", origin)?),
        None if dev => Some(
            pyratite::dev::local_origin(pyratite::dev::BIND)
                .map_err(|e| NodeError::config(e.to_string()))?,
        ),
        None => None,
    };
    let auth_ui_origin = match (config.auth_ui_origin, &origin) {
        (Some(ui), _) => check_origin("authUiOrigin", ui)?,
        (None, Some(origin)) if dev => origin.clone(),
        _ => return Err(NodeError::config("authUiOrigin is required")),
    };
    let session_cors_origins = config
        .session_cors_origins
        .unwrap_or_default()
        .into_iter()
        .map(|o| check_origin("sessionCorsOrigins", o))
        .collect::<Result<_, _>>()?;
    let return_origins = match (config.return_origins, &origin) {
        (Some(origins), _) => origins
            .into_iter()
            .map(|o| check_origin("returnOrigins", o))
            .collect::<Result<_, _>>()?,
        (None, Some(origin)) if dev => vec![origin.clone()],
        _ => Vec::new(),
    };
    let trusted_proxies = config
        .trusted_proxies
        .unwrap_or_default()
        .join(",")
        .parse()
        .map_err(|e| NodeError::config(format!("trustedProxies: {e}")))?;
    let factor_policy = config
        .factor_policy
        .as_deref()
        .map(parse_factor_policy)
        .transpose()?;

    let embedded = EmbeddedConfig {
        database_url: database_url.into(),
        pepper,
        session_ttl,
        bare_identifier_directory,
        dev,
    };
    let plan = RouterPlan {
        cookie_domain: config.cookie_domain.unwrap_or_else(|| {
            // Host-only outside dev too: a deployment names its domain.
            pyratite::dev::COOKIE_DOMAIN.to_string()
        }),
        session_ttl,
        auth_ui_origin,
        session_cors_origins,
        browser_public_origin: origin,
        trusted_proxies,
        return_origins,
        bare_identifier_directory,
        factor_policy,
        allow_inline: config
            .allow_inline
            .unwrap_or(dev && pyratite::dev::ALLOW_INLINE),
        multi_account: config.multi_account.unwrap_or(false),
        maintenance_interval: config
            .maintenance_interval_seconds
            .map(|s| Duration::from_secs(s.into()))
            .unwrap_or(DEFAULT_MAINTENANCE_INTERVAL),
    };
    Ok((embedded, plan))
}

fn pyratite_default_directory() -> uuid::Uuid {
    pyratite_engine::DEFAULT_DIRECTORY_ID
}

/// An origin is a scheme, host and optional port, nothing more: CORS and
/// `return_to` compare them as exact strings.
fn check_origin(field: &str, raw: String) -> Result<String, NodeError> {
    let url = url::Url::parse(&raw)
        .map_err(|_| NodeError::config(format!("{field}: {raw:?} is not an origin")))?;
    let origin = url.origin().ascii_serialization();
    if origin == "null" || origin != raw.trim_end_matches('/') {
        return Err(NodeError::config(format!(
            "{field}: {raw:?} is not an origin (scheme://host[:port], no path)"
        )));
    }
    Ok(origin)
}

fn parse_factor_policy(raw: &str) -> Result<FactorPolicy, NodeError> {
    Ok(match raw {
        "none" => FactorPolicy::None,
        "totp" => FactorPolicy::Totp,
        "passphrase" => FactorPolicy::Passphrase,
        "both" => FactorPolicy::Both,
        other => {
            return Err(NodeError::config(format!(
                "factorPolicy must be none, totp, passphrase or both, not {other:?}"
            )));
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    #[test]
    fn dev_mode_takes_every_default_from_pyratite_dev() {
        let (embedded, plan) = map_config(PyratiteConfig {
            dev: Some(true),
            ..Default::default()
        })
        .unwrap();

        let shared = EmbeddedConfig::dev();
        assert_eq!(
            embedded.database_url.expose_secret(),
            shared.database_url.expose_secret()
        );
        assert_eq!(embedded.pepper.expose_secret(), shared.pepper.expose_secret());
        assert_eq!(embedded.session_ttl, shared.session_ttl);
        assert!(embedded.dev);
        assert_eq!(
            embedded.bare_identifier_directory,
            shared.bare_identifier_directory
        );

        let origin = pyratite::dev::local_origin(pyratite::dev::BIND).unwrap();
        assert_eq!(plan.cookie_domain, pyratite::dev::COOKIE_DOMAIN);
        assert_eq!(plan.auth_ui_origin, origin);
        assert_eq!(plan.browser_public_origin.as_deref(), Some(origin.as_str()));
        assert_eq!(plan.return_origins, vec![origin]);
        assert_eq!(plan.allow_inline, pyratite::dev::ALLOW_INLINE);
        assert_eq!(plan.session_ttl, pyratite::dev::SESSION_TTL);
        assert_eq!(plan.maintenance_interval, DEFAULT_MAINTENANCE_INTERVAL);
    }

    #[test]
    fn dev_mode_follows_the_app_origin() {
        let (_, plan) = map_config(PyratiteConfig {
            dev: Some(true),
            origin: Some("http://localhost:5173".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(plan.auth_ui_origin, "http://localhost:5173");
        assert_eq!(plan.return_origins, vec!["http://localhost:5173".to_string()]);
    }

    #[test]
    fn a_deployment_must_name_its_database_pepper_and_auth_ui() {
        let full = || PyratiteConfig {
            database_url: Some("postgres://db/pyratite".into()),
            pepper: Some("pepper".into()),
            auth_ui_origin: Some("https://auth.example.com".into()),
            ..Default::default()
        };
        let (embedded, plan) = map_config(full()).unwrap();
        assert_eq!(embedded.pepper.expose_secret(), "pepper");
        assert_eq!(embedded.bare_identifier_directory, None);
        assert!(!embedded.dev);
        assert!(!plan.allow_inline);
        assert!(plan.return_origins.is_empty());

        for (strip, field) in [
            (
                (|c: &mut PyratiteConfig| c.database_url = None) as fn(&mut PyratiteConfig),
                "databaseUrl",
            ),
            (|c| c.pepper = None, "pepper"),
            (|c| c.pepper = Some(" ".into()), "pepper"),
            (|c| c.pepper = Some(pyratite::dev::PEPPER.into()), "pepper"),
            (|c| c.auth_ui_origin = None, "authUiOrigin"),
        ] {
            let mut config = full();
            strip(&mut config);
            let error = map_config(config).err().expect("missing setting accepted");
            assert_eq!(error.code, "invalid_config");
            assert!(error.message.contains(field), "{}", error.message);
        }
    }

    #[test]
    fn overrides_are_parsed_and_checked() {
        let directory = uuid::Uuid::new_v4();
        let (embedded, plan) = map_config(PyratiteConfig {
            dev: Some(true),
            session_ttl_seconds: Some(60),
            bare_identifier_directory: Some(directory.to_string()),
            cookie_domain: Some(".example.com".into()),
            session_cors_origins: Some(vec!["https://app.example.com/".into()]),
            trusted_proxies: Some(vec!["10.0.0.5".into(), "172.18.0.0/16".into()]),
            factor_policy: Some("totp".into()),
            multi_account: Some(true),
            allow_inline: Some(false),
            maintenance_interval_seconds: Some(0),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(embedded.session_ttl, Duration::from_secs(60));
        assert_eq!(plan.session_ttl, Duration::from_secs(60));
        assert_eq!(embedded.bare_identifier_directory, Some(directory));
        assert_eq!(plan.cookie_domain, ".example.com");
        assert_eq!(plan.session_cors_origins, vec!["https://app.example.com"]);
        assert_eq!(plan.trusted_proxies, "10.0.0.5,172.18.0.0/16".parse().unwrap());
        assert_eq!(plan.factor_policy, Some(FactorPolicy::Totp));
        assert!(plan.multi_account);
        assert!(!plan.allow_inline);
        assert!(plan.maintenance_interval.is_zero());

        let (embedded, _) = map_config(PyratiteConfig {
            database_url: Some("postgres://db/pyratite".into()),
            pepper: Some("pepper".into()),
            auth_ui_origin: Some("https://auth.example.com".into()),
            bare_identifier_directory: Some("default".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            embedded.bare_identifier_directory,
            Some(pyratite_default_directory())
        );
    }

    #[test]
    fn bad_values_are_config_errors() {
        let dev = || PyratiteConfig {
            dev: Some(true),
            ..Default::default()
        };
        let cases: Vec<(PyratiteConfig, &str)> = vec![
            (
                PyratiteConfig {
                    origin: Some("http://localhost:5173/app".into()),
                    ..dev()
                },
                "origin",
            ),
            (
                PyratiteConfig {
                    auth_ui_origin: Some("not a url".into()),
                    ..dev()
                },
                "authUiOrigin",
            ),
            (
                PyratiteConfig {
                    bare_identifier_directory: Some("nope".into()),
                    ..dev()
                },
                "bareIdentifierDirectory",
            ),
            (
                PyratiteConfig {
                    factor_policy: Some("sms".into()),
                    ..dev()
                },
                "factorPolicy",
            ),
            (
                PyratiteConfig {
                    trusted_proxies: Some(vec!["0.0.0.0/0".into()]),
                    ..dev()
                },
                "trustedProxies",
            ),
            (
                PyratiteConfig {
                    session_ttl_seconds: Some(0),
                    ..dev()
                },
                "sessionTtlSeconds",
            ),
            (
                PyratiteConfig {
                    pepper: Some(String::new()),
                    ..dev()
                },
                "pepper",
            ),
        ];
        for (config, field) in cases {
            let error = map_config(config).err().expect("bad value accepted");
            assert_eq!(error.code, "invalid_config");
            assert!(error.message.contains(field), "{}", error.message);
        }
    }

    #[test]
    fn config_errors_never_quote_the_pepper() {
        let error = map_config(PyratiteConfig {
            dev: Some(true),
            pepper: Some("hunter2-pepper".into()),
            origin: Some("bad".into()),
            ..Default::default()
        })
        .err()
        .unwrap();
        assert!(!error.message.contains("hunter2-pepper"));
    }
}
