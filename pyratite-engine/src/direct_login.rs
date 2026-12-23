//! Password sign-in without a browser flow, for trusted callers: the
//! embedded provider and the service API.
//!
//! An identity with a confirmed TOTP gets no session from its password. The
//! caller receives [`AuthError::TotpRequired`] and completes the login with a
//! code. The pending login is a `login_flow` row in the state the browser
//! flow uses for the same step, marked with the caller that may complete it.

use chrono::{DateTime, Duration, Utc};
use diesel::prelude::*;
use diesel_async::{RunQueryDsl, scoped_futures::ScopedFutureExt};
use serde_json::json;
use uuid::Uuid;

use crate::db::ToDb;
use crate::flow::{FLOW_MAX_ATTEMPTS, FLOW_TTL_MINUTES};
use crate::login_completion::credential_version;
use crate::models::{IdentityRow, LoginFlowRow};
use crate::schema::{address, credential_password, credential_totp, identity, login_flow};
use crate::*;

/// Who starts a direct login. Only the same caller can complete it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectCaller {
    /// The process that embeds the engine.
    Provider,
    /// A service API token's service.
    Service(Uuid),
}

impl DirectCaller {
    fn key(&self) -> String {
        match self {
            Self::Provider => "provider".into(),
            Self::Service(id) => format!("service:{id}"),
        }
    }
}

impl Engine {
    /// Verify a password and mint a session, or fail with
    /// [`AuthError::TotpRequired`] when the identity has a confirmed TOTP.
    /// `directory_id: None` does the verifier's dummy work and fails like a
    /// wrong password.
    pub async fn authenticate_password_direct(
        &self,
        caller: DirectCaller,
        directory_id: Option<Uuid>,
        username: &Username,
        password: &Password,
    ) -> Result<IssuedSession, AuthError> {
        let (_, proof) = self
            .verify_login_password_in_directory(directory_id, username, password)
            .await?;
        let id = proof.id;
        let ttl = self.session_ttl;

        // The outcome is decided under the same locks as the write, so a
        // password change or a TOTP confirmation since the check above counts.
        let outcome = crate::db::transaction(&mut *self.conn().await?, |conn| {
            async move {
                let row = crate::db::lock!(for_update, identity::table
                    .inner_join(address::table)
                    .filter(identity::id.eq(id.as_uuid().db()))
                    .select(IdentityRow::as_select())
                    )
                    .first(conn)
                    .await?;
                let identity = crate::identity::row_to_identity(row)?;
                if identity.state != IdentityState::Active {
                    return Err(AuthError::IdentityDisabled);
                }
                let hash = crate::db::lock!(for_share, credential_password::table
                    .find(id.as_uuid().db())
                    .select(credential_password::hash)
                    )
                    .first::<String>(conn)
                    .await
                    .optional()?
                    .ok_or(AuthError::InvalidCredentials)?;
                if credential_version(&hash) != proof.version {
                    return Err(AuthError::InvalidCredentials);
                }
                let totp = crate::db::lock!(for_share, credential_totp::table
                    .find(id.as_uuid().db())
                    .select(credential_totp::confirmed_at)
                    )
                    .first::<Option<DateTime<Utc>>>(conn)
                    .await
                    .optional()?
                    .flatten();

                if totp.is_some() {
                    let token = PendingLoginToken::generate();
                    let now = Utc::now();
                    let expires_at = now + Duration::minutes(FLOW_TTL_MINUTES);
                    diesel::insert_into(login_flow::table)
                        .values((
                            login_flow::id.eq(token.expose_secret()),
                            login_flow::csrf_token.eq(FlowId::generate().as_str()),
                            login_flow::state.eq("awaiting_totp"),
                            login_flow::attempts.eq(0),
                            login_flow::login_intent.eq("legacy"),
                            login_flow::identity_id.eq(id.as_uuid().db()),
                            login_flow::password_version.eq(proof.version),
                            login_flow::directory_id.eq(identity.directory_id.db()),
                            login_flow::username.eq(identity.username.as_str()),
                            login_flow::direct_caller.eq(caller.key()),
                            login_flow::created_at.eq(now),
                            login_flow::expires_at.eq(expires_at),
                        ))
                        .execute(conn)
                        .await?;
                    return Ok(Err(PendingLogin { token, expires_at }));
                }

                let issued =
                    crate::session::mint_session_conn(conn, identity, AuthMethod::Password, ttl)
                        .await?;
                crate::audit::audit_conn(
                    conn,
                    crate::audit::AuditActor::Identity { id: id.to_string() },
                    "authenticate",
                    json!({ "session_id": issued.session.id.to_string() }),
                    Some(json!({ "factors": ["password"] })),
                )
                .await?;
                Ok(Ok(issued))
            }
            .scope_boxed()
        })
        .await?;
        outcome.map_err(AuthError::TotpRequired)
    }

    /// Complete a login that [`Engine::authenticate_password_direct`] left
    /// pending for the same `caller`.
    ///
    /// A wrong or replayed code, or a password changed since, is
    /// `InvalidCredentials` and leaves the login pending. An unknown or
    /// completed login, or one started by another caller, is `InvalidToken`;
    /// one that is too old or had too many wrong codes is `SessionExpired`.
    pub async fn authenticate_totp_direct(
        &self,
        caller: DirectCaller,
        token: &PendingLoginToken,
        code: &str,
    ) -> Result<IssuedSession, AuthError> {
        let id = token.expose_secret();
        let flow: LoginFlowRow = login_flow::table
            .find(id)
            .filter(login_flow::direct_caller.eq(caller.key()))
            .filter(login_flow::state.eq("awaiting_totp"))
            .select(LoginFlowRow::as_select())
            .first(&mut self.conn().await?)
            .await
            .optional()?
            .ok_or(AuthError::InvalidToken)?;
        if flow.expires_at <= Utc::now() || flow.attempts >= FLOW_MAX_ATTEMPTS {
            return Err(AuthError::SessionExpired);
        }
        let identity_id = flow
            .identity_id
            .map(IdentityId::from_uuid)
            .ok_or(AuthError::InvalidToken)?;

        self.check_totp_budget(identity_id).await?;
        let result = self
            .finish_login_flow(
                id,
                &flow.csrf_token,
                None,
                None,
                false,
                VerifiedLogin::Totp(identity_id, code.to_owned()),
                "authenticate",
                Some(json!({ "factors": ["password", "totp"] })),
            )
            .await;
        if matches!(result, Err(AuthError::InvalidCredentials)) {
            self.record_flow_error(id, "invalid_totp").await?;
        }
        Ok(result?.issued)
    }
}
