use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use secrecy::SecretString;
use pyratite_engine::{Engine, EngineConfig, PepperConfig};

use crate::traits::AuthProvider;
use crate::*;

pub struct EmbeddedConfig {
    pub database_url: SecretString,
    pub pepper: SecretString,
    pub session_ttl: Duration,
    /// The directory a bare identifier (no `@domain`) resolves in, like
    /// pyratite-server's `PYRATITE_BARE_IDENTIFIER_DIRECTORY`. `None` disables bare
    /// identifiers: only `local@domain` on a verified domain resolves.
    pub bare_identifier_directory: Option<uuid::Uuid>,
}

pub struct EmbeddedProvider {
    engine: Arc<Engine>,
    bare_identifier_directory: Option<uuid::Uuid>,
}

impl EmbeddedProvider {
    pub async fn new(config: EmbeddedConfig) -> Result<Self, anyhow::Error> {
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
        self.engine.revoke_session(token).await
    }

    async fn revoke_all_sessions(&self, id: IdentityId) -> Result<u64, AuthError> {
        self.engine.revoke_all_sessions(id).await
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
        self.engine.update_profile(id, &patch).await
    }

    async fn register(&self, req: RegisterRequest) -> Result<Identity, AuthError> {
        let (directory_id, req) = self.resolve_registration(req).await?;
        let identity = self
            .engine
            .create_identity(directory_id, &req.username, &req.display_name)
            .await?;
        self.engine.set_password(identity.id, &req.password).await?;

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
        let (identity, _) = self
            .engine
            .verify_login_password_in_directory(directory_id, &username, password)
            .await?;
        let issued = self
            .engine
            .mint_session(identity.id, AuthMethod::Password)
            .await?;

        self.engine
            .audit(
                pyratite_engine::audit::AuditActor::Identity {
                    id: identity.id.to_string(),
                },
                "authenticate",
                serde_json::json!({ "session_id": issued.session.id.to_string() }),
                None,
            )
            .await?;

        Ok(issued)
    }

    async fn authenticate_by_link(
        &self,
        provider: &str,
        subject: &str,
        seed: &LinkSeed,
    ) -> Result<LinkAuth, AuthError> {
        let auth = match self
            .engine
            .authenticate_existing_link(provider, subject)
            .await?
        {
            Some(issued) => LinkAuth::new(issued, false),
            None => {
                let (directory_id, username) = self
                    .engine
                    .resolve_registration_identifier(
                        &seed.identifier,
                        self.bare_identifier_directory,
                    )
                    .await?
                    .ok_or(AuthError::NotFound)?;
                let seed = pyratite_engine::LinkSeed {
                    directory_id,
                    username,
                    display_name: seed.display_name.clone(),
                };
                self.engine
                    .authenticate_by_link(provider, subject, &seed)
                    .await?
            }
        };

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
