use chrono::{Duration, Utc};
use crate::db::ToDb;
use diesel::prelude::*;
use diesel_async::RunQueryDsl;

use crate::models::{LoginFlowRow, NewLoginFlow};
use crate::schema::login_flow;
use crate::types::*;
use crate::Engine;

pub const FLOW_TTL_MINUTES: i64 = 10;
pub(crate) const FLOW_MAX_ATTEMPTS: i32 = 5;

pub struct FlowInfo {
    pub id: String,
    pub return_to: Option<String>,
    pub csrf_token: String,
    pub state: String,
    pub attempts: i32,
    pub error: Option<String>,
    /// The password-verified identity, set when the flow transitions to
    /// `awaiting_totp` (the mandatory second-factor step). `None` otherwise.
    pub identity_id: Option<IdentityId>,
    /// None for unresolved domains as well as flows not yet identified.
    pub directory_id: Option<uuid::Uuid>,
    /// Some marks an immutable identifier binding, including a failed resolution.
    pub username: Option<String>,
    /// For the flow's cookie. Set only on the flow just created.
    pub token: Option<FlowToken>,
}

impl Engine {
    pub async fn create_login_flow(&self, return_to: Option<&str>) -> Result<FlowInfo, AuthError> {
        self.insert_login_flow(return_to, "legacy", None, None)
            .await
    }

    /// Starts a login in the browser session `token` belongs to. A plain
    /// sign-in with a token that belongs to none starts outside any; adding an
    /// account with one is `InvalidToken`.
    pub async fn create_browser_login_flow(
        &self,
        return_to: Option<&str>,
        add_account: bool,
        token: Option<&BrowserSessionToken>,
        legacy: Option<&SessionToken>,
    ) -> Result<FlowInfo, AuthError> {
        let bound = match token {
            Some(token) => {
                crate::browser_session::live_browser(&mut *self.conn().await?, token).await?
            }
            None => None,
        };
        if add_account && token.is_some() && bound.is_none() {
            return Err(AuthError::InvalidToken);
        }
        let legacy_id = if add_account && bound.is_none() {
            let session = self
                .verify_session(legacy.ok_or(AuthError::InvalidToken)?)
                .await?;
            Some(*session.id.as_uuid())
        } else {
            None
        };
        self.insert_login_flow(
            return_to,
            if add_account {
                "add_account"
            } else {
                "sign_in"
            },
            bound,
            legacy_id,
        )
        .await
    }

    async fn insert_login_flow(
        &self,
        return_to: Option<&str>,
        login_intent: &str,
        bound_browser_id: Option<uuid::Uuid>,
        bound_legacy_id: Option<uuid::Uuid>,
    ) -> Result<FlowInfo, AuthError> {
        let mut conn = self.conn().await?;
        Self::insert_login_flow_conn(
            &mut conn, return_to, login_intent, bound_browser_id, bound_legacy_id,
        ).await
    }

    pub(crate) async fn insert_login_flow_conn(
        conn: &mut crate::db::DbConn,
        return_to: Option<&str>,
        login_intent: &str,
        bound_browser_id: Option<uuid::Uuid>,
        bound_legacy_id: Option<uuid::Uuid>,
    ) -> Result<FlowInfo, AuthError> {
        let flow_id = FlowId::generate();
        let csrf = FlowId::generate();
        let token = FlowToken::generate();
        let now = Utc::now();
        let expires = now + Duration::minutes(FLOW_TTL_MINUTES);

        let new = NewLoginFlow {
            login_intent,
            bound_browser_id,
            bound_legacy_id,
            id: flow_id.as_str(),
            return_to,
            csrf_token: csrf.as_str(),
            state: "created",
            attempts: 0,
            error: None,
            expires_at: expires,
            created_at: now,
            flow_token_hash: token.hash(),
        };

        diesel::insert_into(login_flow::table)
            .values(new)
            .execute(conn)
            .await
            .map_err(|e| AuthError::Internal(e.into()))?;

        Ok(FlowInfo {
            id: flow_id.as_str().to_string(),
            return_to: return_to.map(|s| s.to_string()),
            csrf_token: csrf.as_str().to_string(),
            state: "created".to_string(),
            attempts: 0,
            error: None,
            identity_id: None,
            directory_id: None,
            username: None,
            token: Some(token),
        })
    }

    pub async fn get_login_flow(&self, id: &str) -> Result<FlowInfo, AuthError> {
        self.get_browser_login_flow(id, &[], None, None).await
    }

    /// The flow, for a request that carries `flow_tokens`. The first request
    /// with the flow's own token makes it required: from then on a request
    /// without it is `InvalidToken` and changes nothing. A token of another
    /// flow counts as none.
    pub async fn get_browser_login_flow(
        &self,
        id: &str,
        flow_tokens: &[FlowToken],
        token: Option<&BrowserSessionToken>,
        legacy: Option<&SessionToken>,
    ) -> Result<FlowInfo, AuthError> {
        use crate::schema::browser_session as browser;
        let mut conn = self.conn().await?;
        let now = Utc::now();

        let row: LoginFlowRow = login_flow::table
            .find(id)
            .select(LoginFlowRow::as_select())
            .first(&mut conn)
            .await
            .map_err(|e| match e {
                diesel::result::Error::NotFound => AuthError::NotFound,
                other => AuthError::Internal(other.into()),
            })?;
        // A direct login has no browser: only its own caller completes it.
        if row.direct_caller.is_some() {
            return Err(AuthError::NotFound);
        }

        let has_flow_token = row
            .flow_token_hash
            .as_ref()
            .is_some_and(|hash| flow_tokens.iter().any(|token| token.hash() == *hash));
        if row.flow_token_required && !has_flow_token {
            return Err(AuthError::InvalidToken);
        }

        let token = crate::browser_session::flow_token(&mut conn, &row, token).await?;
        match (row.bound_browser_id, token) {
            (Some(bound), Some(token)) => {
                browser::table
                    .find(bound.db())
                    .filter(browser::token_hash.eq(token.hash()))
                    .filter(browser::revoked_at.is_null())
                    .filter(browser::expires_at.gt(now))
                    .select(browser::id)
                    .first::<uuid::Uuid>(&mut conn)
                    .await
                    .optional()?
                    .ok_or(AuthError::InvalidToken)?;
            }
            (None, None) if row.bound_legacy_id.is_some() => {
                let session = crate::session::verify_session_conn(
                    &mut conn,
                    legacy.ok_or(AuthError::InvalidToken)?,
                )
                .await?;
                if row.bound_legacy_id != Some(*session.id.as_uuid()) {
                    return Err(AuthError::InvalidToken);
                }
            }
            (None, None) => {}
            _ => return Err(AuthError::InvalidToken),
        }
        if row.expires_at < now || row.attempts >= FLOW_MAX_ATTEMPTS {
            if row.state == "created" {
                diesel::update(login_flow::table.find(id))
                    .set(login_flow::state.eq("expired"))
                    .execute(&mut conn)
                    .await
                    .map_err(|e| AuthError::Internal(e.into()))?;
            }
            return Err(AuthError::SessionExpired);
        }

        // Before the CSRF token is handed out. Only ever set, so concurrent
        // first requests agree.
        if has_flow_token && !row.flow_token_required {
            diesel::update(login_flow::table.find(id))
                .set(login_flow::flow_token_required.eq(true))
                .execute(&mut conn)
                .await?;
        }

        Ok(FlowInfo {
            id: row.id,
            return_to: row.return_to,
            csrf_token: row.csrf_token,
            state: row.state,
            attempts: row.attempts,
            error: row.error,
            identity_id: row.identity_id.map(IdentityId::from_uuid),
            directory_id: row.directory_id,
            username: row.username,
            token: None,
        })
    }

    /// Transition a `created` flow to `awaiting_totp`, recording the
    /// password-verified identity so the subsequent `POST /flows/{id}/totp`
    /// step knows whom to challenge. No session is minted until that step.
    pub async fn set_flow_awaiting_totp(
        &self,
        id: &str,
        proof: crate::PasswordProof,
    ) -> Result<(), AuthError> {
        use crate::schema::credential_totp;
        use diesel_async::scoped_futures::ScopedFutureExt;

        crate::db::transaction(&mut *self.conn().await?, |conn| {
            async move {
                crate::factor::lock_totp_flows(conn, proof.id).await?;
                // Removal may have committed since the browser checked has_totp.
                let confirmed = credential_totp::table
                    .find(proof.id.as_uuid().db())
                    .filter(credential_totp::confirmed_at.is_not_null());
                if !diesel::select(diesel::dsl::exists(confirmed))
                    .get_result::<bool>(conn)
                    .await?
                {
                    return Err(AuthError::InvalidToken);
                }
                let changed = diesel::update(
                    login_flow::table
                        .find(id)
                        .filter(login_flow::state.eq("created")),
                )
                .set((
                    login_flow::state.eq("awaiting_totp"),
                    login_flow::identity_id.eq(proof.id.as_uuid().db()),
                    login_flow::password_version.eq(proof.version),
                ))
                .execute(conn)
                .await?;
                if changed == 0 {
                    return Err(AuthError::InvalidToken);
                }
                Ok(())
            }
            .scope_boxed()
        })
        .await
    }

    pub async fn record_flow_error(&self, id: &str, error: &str) -> Result<(), AuthError> {
        Self::record_flow_error_conn(&mut *self.conn().await?, id, error).await
    }

    pub(crate) async fn record_flow_error_conn(
        conn: &mut crate::db::DbConn,
        id: &str,
        error: &str,
    ) -> Result<(), AuthError> {
        diesel::update(login_flow::table.find(id))
            .set((
                login_flow::attempts.eq(login_flow::attempts + 1),
                login_flow::error.eq(error),
            ))
            .execute(conn)
            .await
            .map_err(|e| AuthError::Internal(e.into()))?;

        Ok(())
    }

    pub async fn complete_flow(&self, id: &str) -> Result<(), AuthError> {
        let mut conn = self.conn().await?;

        diesel::update(login_flow::table.find(id))
            .set(login_flow::state.eq("completed"))
            .execute(&mut conn)
            .await
            .map_err(|e| AuthError::Internal(e.into()))?;

        Ok(())
    }

    pub async fn gc_expired_login_flows(&self) -> Result<u64, AuthError> {
        let mut conn = self.conn().await?;
        let now = Utc::now();

        let deleted = diesel::delete(login_flow::table.filter(login_flow::expires_at.lt(now)))
            .execute(&mut conn)
            .await
            .map_err(|e| AuthError::Internal(e.into()))?;

        Ok(deleted as u64)
    }
}
