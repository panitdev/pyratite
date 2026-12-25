//! `AuthError` as a JS error with a stable `code`.
//!
//! The codes are the service API's (`pyratite::router`'s `ApiError`), so they
//! match `@pyratite/client`'s `PyratiteErrorCode` where the two overlap. Codes
//! of the addon's own (`invalid_config`, `closed`) cover what only an
//! in-process instance can fail at.

use napi::bindgen_prelude::{JsObjectValue, JsValue, Object};
use napi::{Env, Property, PropertyAttributes, Status};
use pyratite::AuthError;

use crate::types::PendingLogin;

/// A failure on its way to JS: `code` is what callers branch on, `message`
/// is for people.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeError {
    pub code: &'static str,
    pub message: String,
    /// Seconds until a retry may succeed, on `rate_limited`.
    pub retry_after: Option<u64>,
    /// What completes the login, on `totp_required`.
    pub pending_login: Option<PendingLogin>,
}

impl NodeError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            retry_after: None,
            pending_login: None,
        }
    }

    /// The configuration object could not be turned into a provider.
    pub fn config(message: impl Into<String>) -> Self {
        Self::new("invalid_config", message)
    }

    /// The instance was closed and holds no database pool any more.
    pub fn closed() -> Self {
        Self::new("closed", "this Pyratite instance is closed")
    }

    /// Builds the JS `Error`, with `code` (and `retryAfter`) set, and wraps
    /// it so a promise rejects with that object itself.
    pub fn into_napi(self, env: &Env) -> napi::Error {
        match self.to_js(env) {
            Ok(object) => napi::Error::from(object.to_unknown()),
            Err(e) => e,
        }
    }

    fn to_js<'env>(&self, env: &'env Env) -> napi::Result<Object<'env>> {
        let mut error = env.create_error(napi::Error::new(Status::GenericFailure, &self.message))?;
        error.set_named_property("code", self.code)?;
        if let Some(seconds) = self.retry_after {
            error.set_named_property("retryAfter", seconds as f64)?;
        }
        if let Some(login) = &self.pending_login {
            // Keep the login token out of serialized errors.
            error.define_properties(&[Property::new()
                .with_utf8_name("pendingLogin")?
                .with_property_attributes(
                    PropertyAttributes::Writable | PropertyAttributes::Configurable,
                )
                .with_napi_value(env, login.clone())?])?;
        }
        Ok(error)
    }
}

impl From<AuthError> for NodeError {
    fn from(error: AuthError) -> Self {
        let code = match &error {
            AuthError::InvalidToken => "invalid_token",
            AuthError::SessionExpired => "session_expired",
            AuthError::IdentityDisabled => "identity_disabled",
            AuthError::InvalidCredentials => "invalid_credentials",
            AuthError::TotpRequired(_) => "totp_required",
            AuthError::RateLimited { .. } => "rate_limited",
            AuthError::SignupNotAllowed => "signup_not_allowed",
            AuthError::UsernameTaken => "username_taken",
            AuthError::ResourceAlreadyRegistered => "resource_already_registered",
            AuthError::ResourceReserved(_) => "resource_reserved",
            AuthError::ConsentRequired => "consent_required",
            AuthError::PreconditionFailed => "precondition_failed",
            AuthError::Validation(_) => "validation_error",
            AuthError::NotFound => "not_found",
            AuthError::Forbidden => "forbidden",
            AuthError::ScopeNotGranted => "scope_not_granted",
            AuthError::TargetNotGranted => "target_not_granted",
            AuthError::Unavailable => "unavailable",
            AuthError::Timeout => "timeout",
            AuthError::Internal(_) => "internal_error",
            #[allow(unreachable_patterns)]
            _ => "internal_error",
        };
        // An internal error's chain can quote a driver message, so it stays
        // out of JS, as it stays out of the service API's response body.
        let message = match &error {
            AuthError::Internal(_) => "internal error".to_string(),
            other => other.to_string(),
        };
        let retry_after = match &error {
            AuthError::RateLimited { retry_after } => Some(retry_after.as_secs()),
            _ => None,
        };
        let pending_login = match &error {
            AuthError::TotpRequired(login) => Some(login.into()),
            _ => None,
        };
        Self {
            code,
            message,
            retry_after,
            pending_login,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// The codes `@pyratite/client` declares in `PyratiteErrorCode` that an
    /// `AuthError` can produce. An in-process caller and a remote one branch
    /// on the same strings.
    #[test]
    fn codes_match_the_client_where_they_overlap() {
        let cases: Vec<(AuthError, &str)> = vec![
            (AuthError::InvalidToken, "invalid_token"),
            (AuthError::SessionExpired, "session_expired"),
            (AuthError::IdentityDisabled, "identity_disabled"),
            (AuthError::InvalidCredentials, "invalid_credentials"),
            (
                AuthError::RateLimited {
                    retry_after: Duration::from_secs(1),
                },
                "rate_limited",
            ),
            (AuthError::SignupNotAllowed, "signup_not_allowed"),
            (AuthError::UsernameTaken, "username_taken"),
            (
                AuthError::Validation(pyratite::ValidationError::Field {
                    field: "x",
                    message: "bad".into(),
                }),
                "validation_error",
            ),
            (AuthError::NotFound, "not_found"),
            (AuthError::Forbidden, "forbidden"),
            (AuthError::Unavailable, "unavailable"),
            (AuthError::Timeout, "timeout"),
        ];
        for (error, code) in cases {
            assert_eq!(NodeError::from(error).code, code);
        }
    }

    #[test]
    fn rate_limits_carry_the_retry_delay() {
        let error = NodeError::from(AuthError::RateLimited {
            retry_after: Duration::from_secs(42),
        });
        assert_eq!(error.retry_after, Some(42));
        assert_eq!(NodeError::from(AuthError::NotFound).retry_after, None);
    }

    #[test]
    fn a_login_waiting_for_a_code_carries_its_token() {
        let login = pyratite::PendingLogin {
            token: pyratite::PendingLoginToken::generate(),
            expires_at: "2026-12-23T00:00:00Z".parse().unwrap(),
        };
        let error = NodeError::from(AuthError::TotpRequired(login.clone()));
        assert_eq!(error.code, "totp_required");
        let pending = error.pending_login.unwrap();
        assert_eq!(pending.login_token, login.token.expose_secret());
        assert_eq!(pending.expires_at, "2026-12-23T00:00:00.000000Z");
        assert!(!error.message.contains(login.token.expose_secret()));
        assert!(!format!("{pending:?}").contains(login.token.expose_secret()));
    }

    #[test]
    fn validation_messages_reach_js_but_internal_detail_does_not() {
        let validation = NodeError::from(AuthError::Validation(pyratite::ValidationError::Field {
            field: "display_name",
            message: "too long".into(),
        }));
        assert_eq!(validation.message, "validation error: display_name: too long");

        let internal = NodeError::from(AuthError::Internal(anyhow::anyhow!(
            "connection to postgres://user:secret@db failed"
        )));
        assert_eq!(internal.code, "internal_error");
        assert_eq!(internal.message, "internal error");
    }
}
