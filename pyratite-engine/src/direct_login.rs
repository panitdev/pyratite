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

use crate::audit::{AuditActor, audit_conn};
use crate::db::ToDb;
use crate::flow::{FLOW_MAX_ATTEMPTS, FLOW_TTL_MINUTES};
use crate::login_completion::credential_version;
use crate::models::{IdentityRow, LoginFlowRow};
use crate::schema::{
    address, credential_password, credential_totp, identity, login_flow, service,
};
use crate::*;

/// Who starts a direct login. Only the same caller can complete it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectCaller {
    /// The process that embeds the engine.
    Provider,
    /// A service API token's service.
    Service(Uuid),
}

/// Audit entries for failed logins that one service can add per window. The
/// attempts come from anyone who can reach its login form, for any name.
const FAILED_LOGIN_ENTRIES: u32 = 500;
const FAILED_LOGIN_WINDOW: std::time::Duration = std::time::Duration::from_secs(900);

/// Starts per caller and identity in one rolling flow lifetime. Completing
/// a login or exhausting its code attempts does not refund the start.
const DIRECT_LOGIN_STARTS: i64 = 10;

const SERVICE_PREFIX: &str = "service:";

impl DirectCaller {
    /// Record a trusted API operation using the connection that made the change.
    pub(crate) async fn record(
        caller: Option<Self>,
        conn: &mut crate::db::DbConn,
        identity: IdentityId,
        action: &str,
        mut subject: serde_json::Value,
        mut detail: Option<serde_json::Value>,
    ) -> Result<(), AuthError> {
        let Some(caller) = caller else { return Ok(()) };
        let actor = match caller {
            Self::Provider => {
                if matches!(
                    action,
                    "revoke_session" | "revoke_all_sessions" | "update_profile"
                ) {
                    detail.get_or_insert_with(|| json!({}))["caller"] = json!("provider");
                }
                AuditActor::Identity {
                    id: identity.to_string(),
                }
            }
            Self::Service(id) => {
                subject["identity_id"] = json!(identity);
                service_actor(conn, id).await?
            }
        };
        audit_conn(conn, actor, action, subject, detail).await
    }

    fn key(&self) -> String {
        match self {
            Self::Provider => "provider".into(),
            Self::Service(id) => format!("{SERVICE_PREFIX}{id}"),
        }
    }
}

/// Who a login is recorded under: the service that carried it out, or the
/// user. `caller` is [`DirectCaller::key`], `None` for a browser flow.
pub(crate) async fn login_actor(
    conn: &mut crate::db::DbConn,
    caller: Option<&str>,
    identity: IdentityId,
) -> Result<AuditActor, AuthError> {
    match caller.and_then(|key| key.strip_prefix(SERVICE_PREFIX)?.parse().ok()) {
        Some(id) => service_actor(conn, id).await,
        None => Ok(AuditActor::Identity { id: identity.to_string() }),
    }
}

async fn service_actor(conn: &mut crate::db::DbConn, id: Uuid) -> Result<AuditActor, AuthError> {
    let name = service::table
        .find(id.db())
        .select(service::name)
        .first::<String>(conn)
        .await?;
    Ok(AuditActor::Service { id: id.to_string(), name })
}

impl Engine {
    /// Verify a password and mint a session, or fail with
    /// [`AuthError::TotpRequired`] when the identity has a confirmed TOTP.
    /// `directory_id: None` does the verifier's dummy work and fails like a
    /// wrong password.
    ///
    /// Each caller can start ten pending logins per identity in ten minutes.
    /// Further starts return [`AuthError::RateLimited`] until the oldest expires.
    ///
    /// A failure through a service is recorded in the audit log, see
    /// [`Engine::audit_failed_login`].
    pub async fn authenticate_password_direct(
        &self,
        caller: DirectCaller,
        directory_id: Option<Uuid>,
        username: &Username,
        password: &Password,
    ) -> Result<IssuedSession, AuthError> {
        let result = self
            .password_login(caller, directory_id, username, password)
            .await;
        if let (Err(error), DirectCaller::Service(_)) = (&result, caller) {
            // Looked up whether or not it exists, so both take as long.
            let identity = identity::table
                .inner_join(address::table)
                .filter(identity::directory_id.nullable().eq(directory_id))
                .filter(address::local_part.eq(username.as_str()))
                .select(identity::id)
                .first::<Uuid>(&mut self.conn().await?)
                .await
                .optional()?
                .map(IdentityId::from_uuid);
            self.audit_failed_login(caller, identity, "password", error).await?;
        }
        result
    }

    async fn password_login(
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
                crate::factor::lock_totp_flows(conn, id).await?;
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
                    // The identity lock serializes starts. Count the rows themselves
                    // so the limit and the insert commit or roll back together.
                    let caller_key = caller.key();
                    let now = Utc::now();
                    let limit_expires = login_flow::table
                        .filter(login_flow::identity_id.eq(id.as_uuid().db()))
                        .filter(login_flow::direct_caller.eq(&caller_key))
                        .filter(login_flow::expires_at.gt(now))
                        .order(login_flow::expires_at.desc())
                        .offset(DIRECT_LOGIN_STARTS - 1)
                        .select(login_flow::expires_at)
                        .first::<DateTime<Utc>>(conn)
                        .await
                        .optional()?;
                    if let Some(until) = limit_expires {
                        let millis = (until - now).num_milliseconds().max(1) as u64;
                        return Err(AuthError::RateLimited {
                            retry_after: std::time::Duration::from_secs(millis.div_ceil(1000)),
                        });
                    }
                    let token = PendingLoginToken::generate();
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
                            login_flow::direct_caller.eq(caller_key),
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
                let actor = login_actor(conn, Some(&caller.key()), id).await?;
                audit_conn(
                    conn,
                    actor,
                    "authenticate",
                    json!({
                        "session_id": issued.session.id.to_string(),
                        "identity_id": id.to_string(),
                    }),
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
        let flow: Option<LoginFlowRow> = login_flow::table
            .find(token.expose_secret())
            .filter(login_flow::direct_caller.eq(caller.key()))
            .filter(login_flow::state.eq("awaiting_totp"))
            .select(LoginFlowRow::as_select())
            .first(&mut self.conn().await?)
            .await
            .optional()?;
        let identity = flow
            .as_ref()
            .and_then(|flow| flow.identity_id)
            .map(IdentityId::from_uuid);
        let result = match flow {
            Some(flow) => self.totp_login(token.expose_secret(), flow, code).await,
            None => Err(AuthError::InvalidToken),
        };
        if let Err(error) = &result {
            self.audit_failed_login(caller, identity, "totp", error).await?;
        }
        result
    }

    /// Records a login that failed through a service: `authenticate_failed`,
    /// with the service as the actor and the account, if there is one. Never
    /// the name as typed, which may be a password in the wrong field. Does
    /// nothing for a login pending its code, an attempt refused by a rate
    /// limit, an internal error, or another caller.
    ///
    /// A service gets 500 entries in 15 minutes, whichever accounts they are
    /// for. The last one says that the limit was reached; failures after it
    /// are not recorded until the window ends.
    pub async fn audit_failed_login(
        &self,
        caller: DirectCaller,
        identity: Option<IdentityId>,
        factor: &str,
        error: &AuthError,
    ) -> Result<(), AuthError> {
        let DirectCaller::Service(service) = caller else {
            return Ok(());
        };
        let reason = match error {
            AuthError::InvalidCredentials => "invalid_credentials",
            AuthError::IdentityDisabled => "identity_disabled",
            AuthError::InvalidToken => "unknown_login",
            AuthError::SessionExpired => "expired_login",
            _ => return Ok(()),
        };
        let count = self
            .bump_and_count(&format!("audit|failed_login|{service}"), FAILED_LOGIN_WINDOW)
            .await?
            .count;
        if count > FAILED_LOGIN_ENTRIES {
            return Ok(());
        }
        let mut detail = json!({ "factor": factor, "reason": reason });
        if count == FAILED_LOGIN_ENTRIES {
            detail["limit_reached"] = json!(true);
        }
        let mut conn = self.conn().await?;
        let actor = service_actor(&mut conn, service).await?;
        audit_conn(
            &mut conn,
            actor,
            "authenticate_failed",
            json!({ "identity_id": identity.map(|id| id.to_string()) }),
            Some(detail),
        )
        .await
    }

    async fn totp_login(
        &self,
        id: &str,
        flow: LoginFlowRow,
        code: &str,
    ) -> Result<IssuedSession, AuthError> {
        if flow.expires_at <= Utc::now() || flow.attempts >= FLOW_MAX_ATTEMPTS {
            return Err(AuthError::SessionExpired);
        }
        let identity_id = flow
            .identity_id
            .map(IdentityId::from_uuid)
            .ok_or(AuthError::InvalidToken)?;

        self.check_totp_budget(identity_id).await?;
        let completed = self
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
            .await?;
        Ok(completed.issued)
    }
}
