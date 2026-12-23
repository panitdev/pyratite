use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use secrecy::{ExposeSecret, SecretString};
use pyratite_engine::{DirectCaller, Engine, EngineConfig, PepperConfig};

use crate::traits::AuthProvider;
use crate::*;

pub struct EmbeddedConfig {
    pub database_url: SecretString,
    /// A long random secret, required outside development. Password hashes,
    /// TOTP seeds and stored OAuth signing keys depend on it, so changing it
    /// on an existing database makes them unusable.
    pub pepper: SecretString,
    pub session_ttl: Duration,
    /// The directory a bare identifier (no `@domain`) resolves in, like
    /// pyratite-server's `PYRATITE_BARE_IDENTIFIER_DIRECTORY`. `None` disables bare
    /// identifiers: only `local@domain` on a verified domain resolves.
    pub bare_identifier_directory: Option<uuid::Uuid>,
    /// Development only; `false` in every deployment. Allows published
    /// peppers such as [`crate::dev::PEPPER`], which
    /// [`EmbeddedProvider::new`] otherwise refuses. Set by
    /// [`EmbeddedConfig::dev`].
    pub dev: bool,
}

/// Peppers printed in this repository or its documentation, now or in the
/// past. Anyone can read them, so they protect nothing.
const PUBLISHED_PEPPERS: &[&str] = &[
    crate::dev::PEPPER,
    "dev-pepper-change-me",
    "local-demo-pepper-change-me",
    "replace-with-a-long-random-secret",
    "replace-this-for-real-use",
    "change-me-to-a-long-random-secret",
    "base64-encoded-pepper-value",
    "aGVsbG8gd29ybGQgdGhpcyBpcyBhIHNlY3JldA==",
];

/// What is wrong with `pepper`, worded to follow the name of the setting it
/// came from. Never includes the value.
///
/// Shared with `pyratite-server` and `@pyratite/node`, which name their own
/// setting in the error; not part of the public API.
#[doc(hidden)]
pub fn check_pepper(pepper: &SecretString, dev: bool) -> Result<(), &'static str> {
    let pepper = pepper.expose_secret().trim();
    if pepper.is_empty() {
        return Err("must not be empty; set it to a long random secret");
    }
    if !dev && PUBLISHED_PEPPERS.contains(&pepper) {
        return Err(
            "is a published example value, allowed only in development; \
             set it to a long random secret",
        );
    }
    Ok(())
}

pub struct EmbeddedProvider {
    engine: Arc<Engine>,
    bare_identifier_directory: Option<uuid::Uuid>,
}

impl EmbeddedProvider {
    /// Opens the database and migrates it. Refuses an empty pepper, and
    /// outside development ([`EmbeddedConfig::dev`]) a published one, before
    /// touching the database.
    pub async fn new(config: EmbeddedConfig) -> Result<Self, anyhow::Error> {
        check_pepper(&config.pepper, config.dev)
            .map_err(|problem| anyhow::anyhow!("EmbeddedConfig::pepper {problem}"))?;

        let mut peppers = HashMap::new();
        peppers.insert(1u8, config.pepper);

        let engine = Engine::new(EngineConfig {
            database_url: config.database_url,
            pepper: PepperConfig {
                current_version: 1,
                peppers,
            },
            session_ttl: config.session_ttl,
        })
        .await?;

        engine.run_migrations().await?;

        Ok(Self {
            engine: Arc::new(engine),
            bare_identifier_directory: config.bare_identifier_directory,
        })
    }

    /// Access to the underlying engine, shared with anything that needs to
    /// sit at the perimeter alongside this provider — a `RateLimiter`
    /// backed by the same pool, or `pyratite::router::browser`'s flow state
    /// and `spawn_maintenance()`. Not part of `AuthProvider`: flows and the
    /// counter store are router/perimeter concerns, not trusted-primitive
    /// ones.
    pub fn engine(&self) -> Arc<Engine> {
        Arc::clone(&self.engine)
    }

    /// An audit entry for a call by the application that embeds this provider.
    /// It cannot say who asked, so the entry names the identity concerned, as
    /// this provider's other entries do, and marks the call.
    async fn audit_call(
        &self,
        id: IdentityId,
        action: &str,
        subject: serde_json::Value,
        detail: Option<(&str, serde_json::Value)>,
    ) -> Result<(), AuthError> {
        let mut details = serde_json::json!({ "caller": "provider" });
        if let Some((key, value)) = detail {
            details[key] = value;
        }
        let actor = pyratite_engine::audit::AuditActor::Identity { id: id.to_string() };
        self.engine.audit(actor, action, subject, Some(details)).await
    }

    /// Resolve a registration identifier to its directory and username. An
    /// unknown or unverified domain, or a bare name with bare identifiers
    /// disabled, is `NotFound`, as in the service API.
    async fn resolve_registration(
        &self,
        req: RegisterRequest,
    ) -> Result<(uuid::Uuid, pyratite_engine::RegisterRequest), AuthError> {
        let (directory_id, username) = self
            .engine
            .resolve_registration_identifier(&req.identifier, self.bare_identifier_directory)
            .await?
            .ok_or(AuthError::NotFound)?;
        Ok((
            directory_id,
            pyratite_engine::RegisterRequest {
                username,
                password: req.password,
                display_name: req.display_name,
            },
        ))
    }
}

#[async_trait]
impl AuthProvider for EmbeddedProvider {
    async fn verify_session(&self, token: Option<SessionToken>) -> Result<Session, AuthError> {
        let token = token.ok_or(AuthError::InvalidToken)?;
        self.engine.verify_session(&token).await
    }

    async fn resolve_browser_session(
        &self,
        token: &BrowserSessionToken,
        selector: Option<uuid::Uuid>,
    ) -> Result<(uuid::Uuid, Session), AuthError> {
        self.engine.resolve_browser_session(token, selector).await
    }

    async fn revoke_session(&self, token: &SessionToken) -> Result<(), AuthError> {
        if let Some((session, identity)) = self.engine.end_session(token).await? {
            let subject = serde_json::json!({
                "session_id": session.to_string(),
                "identity_id": identity.to_string(),
            });
            self.audit_call(identity, "revoke_session", subject, None).await?;
        }
        Ok(())
    }

    async fn revoke_all_sessions(&self, id: IdentityId) -> Result<u64, AuthError> {
        let revoked = self.engine.revoke_all_sessions(id).await?;
        self.audit_call(
            id,
            "revoke_all_sessions",
            serde_json::json!({ "identity_id": id.to_string() }),
            Some(("sessions_revoked", revoked.into())),
        )
        .await?;
        Ok(revoked)
    }

    async fn identity(&self, id: IdentityId) -> Result<Identity, AuthError> {
        self.engine.get_identity(id).await
    }

    async fn identity_by_identifier(&self, identifier: &str) -> Result<Identity, AuthError> {
        let target = self
            .engine
            .resolve_identifier(identifier, self.bare_identifier_directory)
            .await?
            .ok_or(AuthError::NotFound)?;
        self.engine.get_identity(target.identity_id).await
    }

    async fn update_profile(
        &self,
        id: IdentityId,
        patch: ProfilePatch,
    ) -> Result<Identity, AuthError> {
        let identity = self.engine.update_profile(id, &patch).await?;
        self.audit_call(
            id,
            "update_profile",
            serde_json::json!({ "identity_id": id.to_string() }),
            Some(("fields", patch.fields().into())),
        )
        .await?;
        Ok(identity)
    }

    async fn register(&self, req: RegisterRequest) -> Result<Identity, AuthError> {
        let (directory_id, req) = self.resolve_registration(req).await?;
        let identity = self
            .engine
            .create_identity_with_password(directory_id, req)
            .await?;

        self.engine
            .audit(
                pyratite_engine::audit::AuditActor::Identity {
                    id: identity.id.to_string(),
                },
                "register",
                serde_json::json!({ "identity_id": identity.id.to_string() }),
                None,
            )
            .await?;

        Ok(identity)
    }

    async fn register_and_authenticate(
        &self,
        req: RegisterRequest,
    ) -> Result<IssuedSession, AuthError> {
        let (directory_id, req) = self.resolve_registration(req).await?;
        let issued = self
            .engine
            .create_identity_and_session_in_directory(directory_id, req)
            .await?;

        self.engine
            .audit(
                pyratite_engine::audit::AuditActor::Identity {
                    id: issued.session.identity.id.to_string(),
                },
                "register_and_authenticate",
                serde_json::json!({ "session_id": issued.session.id.to_string() }),
                None,
            )
            .await?;

        Ok(issued)
    }

    async fn authenticate_password(
        &self,
        identifier: &str,
        password: &Password,
    ) -> Result<IssuedSession, AuthError> {
        let target = self
            .engine
            .resolve_identifier(identifier, self.bare_identifier_directory)
            .await?;
        // A miss still does the verifier's dummy Argon2 work in no directory,
        // so an unknown identifier fails like a wrong password.
        let (directory_id, username) = match target {
            Some(target) => (Some(target.directory_id), target.username),
            None => (None, Username::new("unknown").expect("valid dummy username")),
        };
        self.engine
            .authenticate_password_direct(DirectCaller::Provider, directory_id, &username, password)
            .await
    }

    async fn authenticate_totp(
        &self,
        login: &PendingLoginToken,
        code: &str,
    ) -> Result<IssuedSession, AuthError> {
        self.engine
            .authenticate_totp_direct(DirectCaller::Provider, login, code)
            .await
    }

    async fn authenticate_by_link(
        &self,
        provider: &str,
        subject: &str,
        seed: &LinkSeed,
    ) -> Result<LinkAuth, AuthError> {
        let auth = self
            .engine
            .authenticate_by_link_identifier(
                provider,
                subject,
                &seed.identifier,
                &seed.display_name,
                self.bare_identifier_directory,
            )
            .await?;

        self.engine
            .audit(
                pyratite_engine::audit::AuditActor::Identity {
                    id: auth.issued.session.identity.id.to_string(),
                },
                if auth.created {
                    "register_by_link"
                } else {
                    "authenticate_by_link"
                },
                serde_json::json!({
                    "session_id": auth.issued.session.id.to_string(),
                    "provider": provider,
                }),
                None,
            )
            .await?;

        Ok(auth)
    }

    async fn link_identity(
        &self,
        identity_id: IdentityId,
        provider: &str,
        subject: &str,
        verified: bool,
    ) -> Result<IdentityLink, AuthError> {
        let link = self
            .engine
            .link_identity(identity_id, provider, subject, verified)
            .await?;

        self.engine
            .audit(
                pyratite_engine::audit::AuditActor::Identity {
                    id: identity_id.to_string(),
                },
                "link_identity",
                serde_json::json!({
                    "provider": provider,
                    "subject": subject,
                    "verified": link.is_verified(),
                }),
                None,
            )
            .await?;

        Ok(link)
    }

    async fn identity_links(
        &self,
        identity_id: IdentityId,
    ) -> Result<Vec<IdentityLink>, AuthError> {
        self.engine.identity_links(identity_id).await
    }

    async fn unlink_identity(
        &self,
        identity_id: IdentityId,
        provider: &str,
        subject: &str,
    ) -> Result<(), AuthError> {
        self.engine
            .unlink_identity(identity_id, provider, subject)
            .await?;

        self.engine
            .audit(
                pyratite_engine::audit::AuditActor::Identity {
                    id: identity_id.to_string(),
                },
                "unlink_identity",
                serde_json::json!({
                    "provider": provider,
                    "subject": subject,
                }),
                None,
            )
            .await?;

        Ok(())
    }

    async fn run_maintenance(&self) -> Result<(), AuthError> {
        self.engine.gc_expired_sessions().await?;
        self.engine.gc_expired_login_flows().await?;
        self.engine.gc_expired_rate_limits().await?;
        Ok(())
    }

    #[cfg(feature = "router")]
    fn browser_router(self: Arc<Self>, config: crate::router::BrowserRouterConfig) -> axum::Router {
        let engine = self.engine();
        crate::router::embedded_browser_router(engine, self as Arc<dyn AuthProvider>, config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(pepper: &str, dev: bool) -> EmbeddedConfig {
        EmbeddedConfig {
            // Never opened: the pepper is checked first, and a database error
            // would not mention it.
            database_url: "unsupported://nowhere".to_string().into(),
            pepper: pepper.to_string().into(),
            session_ttl: Duration::from_secs(60),
            bare_identifier_directory: None,
            dev,
        }
    }

    async fn error(config: EmbeddedConfig) -> String {
        EmbeddedProvider::new(config).await.err().unwrap().to_string()
    }

    #[tokio::test]
    async fn an_empty_pepper_is_refused_everywhere() {
        for pepper in ["", " ", "\t\n "] {
            for dev in [false, true] {
                let error = error(config(pepper, dev)).await;
                assert!(
                    error.contains("EmbeddedConfig::pepper must not be empty"),
                    "{error}"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_published_pepper_is_refused_outside_development() {
        for pepper in PUBLISHED_PEPPERS {
            for value in [pepper.to_string(), format!(" {pepper}\n")] {
                let error = error(config(&value, false)).await;
                assert!(error.contains("EmbeddedConfig::pepper is a published"), "{error}");
                assert!(!error.contains(pepper), "{error}");
                assert!(check_pepper(&value.into(), true).is_ok());
            }
        }
    }

    #[test]
    fn other_peppers_are_accepted_whatever_their_strength() {
        for pepper in ["test-pepper", "x", "a proper secret"] {
            assert!(check_pepper(&pepper.to_string().into(), false).is_ok());
        }
    }
}
