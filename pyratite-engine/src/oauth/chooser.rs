use crate::schema::{
    browser_session as browser, identity, oauth_authorization_request as request, session,
};
use crate::db::DbConn;
use crate::db::ToDb;
use crate::{AuthError, BrowserSessionToken, Engine, FlowId, IssuedBrowserSession, SessionToken};
use chrono::{Duration, Utc};
use diesel::prelude::*;
use diesel_async::{
    RunQueryDsl, scoped_futures::ScopedFutureExt,
};
use uuid::Uuid;

pub enum ChooserCredential {
    Browser(BrowserSessionToken),
    Legacy(SessionToken),
}

/// Serialize choices before checking wall-clock expiry. PostgreSQL transaction
/// time can predate a wait on another choice or cleanup.
/// Call only inside `crate::db::transaction`: on SQLite the row lock is a
/// no-op and that transaction's write lock (`BEGIN IMMEDIATE`) stands in for it.
async fn lock_request(
    conn: &mut DbConn,
    id: &str,
    browser: Option<Uuid>,
    legacy: Option<Uuid>,
    after_login: bool,
) -> Result<(), AuthError> {
    let (expiry, login, session) = crate::db::lock!(for_update, request::table
        .find(id)
        .filter(crate::db::null_safe_eq!(request::browser_id, browser.db()))
        .filter(crate::db::null_safe_eq!(request::legacy_id, legacy.db()))
        .select((request::expires_at, request::login_id, request::session_id))
        )
        .first::<(chrono::DateTime<Utc>, Option<String>, Option<Uuid>)>(conn)
        .await
        .optional()?
        .ok_or(AuthError::InvalidToken)?;
    if expiry <= Utc::now()
        || (after_login && session.is_none())
        || (!after_login && login.is_some())
    {
        return Err(AuthError::InvalidToken);
    }
    Ok(())
}

impl Engine {
    pub async fn create_chooser_browser(&self) -> Result<IssuedBrowserSession, AuthError> {
        let token = BrowserSessionToken::generate();
        let issued_at = Utc::now();
        let expires_at = issued_at + Duration::minutes(10);
        let id = diesel::insert_into(browser::table)
            .values((
                browser::id.eq(uuid::Uuid::new_v4().db()),
                browser::issued_at.eq(issued_at),
                browser::token_hash.eq(token.hash()),
                browser::expires_at.eq(expires_at),
                browser::provisional.eq(true),
            ))
            .returning(browser::id)
            .get_result(&mut self.conn().await?)
            .await?;
        Ok(IssuedBrowserSession {
            id,
            token,
            expires_at,
        })
    }

    /// Call only inside `crate::db::transaction`: on SQLite the row lock is a
    /// no-op and that transaction's write lock (`BEGIN IMMEDIATE`) stands in for it.
    async fn chooser_owner(
        conn: &mut DbConn,
        credential: &ChooserCredential,
    ) -> Result<(Option<Uuid>, Option<Uuid>), AuthError> {
        let token = match credential {
            ChooserCredential::Browser(token) => token,
            ChooserCredential::Legacy(token) => {
                let hash = token.hash();
                crate::db::lock!(for_update, identity::table
                    .filter(
                        identity::id.eq_any(
                            session::table
                                .filter(session::token_hash.eq(&hash))
                                .select(session::identity_id),
                        ),
                    )
                    .filter(identity::state.eq("active"))
                    .select(identity::id)
                    )
                    .first::<Uuid>(conn)
                    .await
                    .optional()?
                    .ok_or(AuthError::InvalidToken)?;
                let (id, expiry) = crate::db::lock!(for_update, session::table
                    .filter(session::token_hash.eq(&hash))
                    .filter(session::revoked_at.is_null())
                    .select((session::id, session::expires_at))
                    )
                    .first::<(Uuid, chrono::DateTime<Utc>)>(conn)
                    .await
                    .optional()?
                    .ok_or(AuthError::InvalidToken)?;
                if expiry <= Utc::now() {
                    return Err(AuthError::InvalidToken);
                }
                return Ok((None, Some(id)));
            }
        };
        crate::db::lock!(for_update, browser::table
            .filter(browser::token_hash.eq(token.hash()))
            .filter(browser::revoked_at.is_null())
            .filter(browser::expires_at.gt(Utc::now()))
            .select((browser::id, browser::expires_at))
            )
            .first::<(Uuid, chrono::DateTime<Utc>)>(conn)
            .await
            .optional()?
            .filter(|(_, expiry)| *expiry > Utc::now())
            .map(|(id, _)| (Some(id), None))
            .ok_or(AuthError::InvalidToken)
    }

    /// Parks an authorize request while the user picks an account. The
    /// request is bound to the registration it was validated against, and
    /// disappears with it.
    pub async fn save_chooser_request(
        &self,
        credential: &ChooserCredential,
        registration_id: Uuid,
        payload: serde_json::Value,
    ) -> Result<String, AuthError> {
        crate::db::transaction(&mut *self.conn().await?, |conn| {
                async move {
                    if let Some(client_id) = payload.get("client_id").and_then(|id| id.as_str())
                        && super::eligibility::is_cimd_client_id(client_id)
                    {
                        let resource =
                            super::lifecycle::lock_registration_shared(conn, registration_id)
                                .await?;
                        if !super::cimd_client_may_use_resource(client_id, &resource) {
                            return Err(AuthError::Forbidden);
                        }
                    }
                    let (browser, legacy) = Self::chooser_owner(conn, credential).await?;
                    let id = FlowId::generate().to_string();
                    diesel::insert_into(request::table)
                        .values((
                            request::id.eq(&id),
                            request::browser_id.eq(browser),
                            request::legacy_id.eq(legacy),
                            request::request.eq(payload.db()),
                            request::registration_id.eq(registration_id.db()),
                            request::expires_at.eq(Utc::now() + Duration::minutes(10)),
                        ))
                        .execute(conn)
                        .await
                        .map_err(super::stale_registration)?;
                    Ok(id)
                }
                .scope_boxed()
            })
            .await
    }

    /// Reserve the single choice for a normal hosted login. Only that login can
    /// record the new session in the request as part of its completion transaction.
    pub async fn start_chooser_login(
        &self,
        credential: &ChooserCredential,
        id: &str,
        resume: &str,
    ) -> Result<crate::FlowInfo, AuthError> {
        let mut conn = self.conn().await?;
        crate::db::transaction(&mut *conn, |conn| {
            async move {
                let (browser, legacy) = Self::chooser_owner(conn, credential).await?;
                lock_request(conn, id, browser, legacy, false).await?;
                let flow = Self::insert_login_flow_conn(
                    conn,
                    Some(resume),
                    "add_account",
                    browser,
                    legacy,
                )
                .await?;
                let changed = diesel::update(
                    request::table
                        .find(id)
                        .filter(request::login_id.is_null())
                        .filter(request::expires_at.gt(Utc::now())),
                )
                .set(request::login_id.eq(&flow.id))
                .execute(conn)
                .await?;
                if changed == 0 {
                    return Err(AuthError::InvalidToken);
                }
                Ok(flow)
            }
            .scope_boxed()
        })
        .await
    }

    /// The parked request that login flow `login_id` was started for. It is
    /// left in place. The caller must have been let into the flow already.
    pub async fn chooser_request_for_login(
        &self,
        login_id: &str,
    ) -> Result<Option<serde_json::Value>, AuthError> {
        Ok(request::table
            .filter(request::login_id.eq(login_id))
            .filter(request::expires_at.gt(Utc::now()))
            .select(request::request)
            .first(&mut self.conn().await?)
            .await
            .optional()?)
    }

    /// Selecting an existing member and resuming a completed login are mutually
    /// exclusive. DELETE RETURNING makes each successful continuation one-use.
    pub async fn take_chooser_request(
        &self,
        credential: &ChooserCredential,
        id: &str,
        after_login: bool,
    ) -> Result<(serde_json::Value, Option<Uuid>, Uuid), AuthError> {
        let mut conn = self.conn().await?;
        crate::db::transaction(&mut *conn, |conn| {
            async move {
                let (browser, legacy) = Self::chooser_owner(conn, credential).await?;
                lock_request(conn, id, browser, legacy, after_login).await?;
                Ok(diesel::delete(request::table.find(id))
                    .returning((request::request, request::session_id, request::registration_id))
                    .get_result(conn)
                    .await?)
            }
            .scope_boxed()
        })
        .await
    }

    pub(super) async fn gc_expired_chooser_requests(&self) -> Result<(), AuthError> {
        diesel::delete(request::table.filter(request::expires_at.le(Utc::now())))
            .execute(&mut self.conn().await?)
            .await?;
        Ok(())
    }
}
