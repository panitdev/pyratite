use chrono::{DateTime, Utc};
use crate::db::ToDb;
use diesel::prelude::*;
use diesel_async::RunQueryDsl;
use uuid::Uuid;

use crate::db::DbConn;
use crate::schema::browser_session;
use crate::{AuthError, BrowserSessionToken, Engine};

/// The longest a browser session may live. The `browser_session` CHECK
/// constraint enforces the same bound.
pub(crate) const BROWSER_SESSION_TTL: chrono::Duration = chrono::Duration::hours(720);

/// The plaintext credential is returned only when the browser session is issued.
pub struct IssuedBrowserSession {
    pub id: Uuid,
    pub token: BrowserSessionToken,
    pub expires_at: DateTime<Utc>,
}

#[derive(Default, serde::Serialize)]
pub struct BrowserAccountList {
    pub accounts: Vec<BrowserAccount>,
    pub default_account_id: Option<Uuid>,
}

#[derive(serde::Serialize)]
pub struct BrowserAccount {
    pub account_id: Uuid,
    pub identity: BrowserAccountIdentity,
    pub expires_at: DateTime<Utc>,
}

#[derive(serde::Serialize)]
pub struct BrowserAccountIdentity {
    pub id: Uuid,
    pub username: String,
}

impl Engine {
    /// Recover the selector for a legacy consent that predates browser adoption.
    pub async fn account_for_session(
        &self,
        token: &BrowserSessionToken,
        session_id: Uuid,
    ) -> Result<Uuid, AuthError> {
        use crate::schema::browser_session_account as member;
        member::table
            .inner_join(browser_session::table)
            .filter(browser_session::token_hash.eq(token.hash()))
            .filter(member::session_id.eq(session_id.db()))
            .select(member::account_id)
            .first(&mut self.conn().await?)
            .await
            .optional()?
            .ok_or(AuthError::InvalidToken)
    }

    pub async fn resolve_browser_session(
        &self,
        token: &BrowserSessionToken,
        selector: Option<Uuid>,
    ) -> Result<(Uuid, crate::Session), AuthError> {
        use crate::models::{IdentityRow, SessionRow};
        use crate::schema::{browser_session_account as member, identity, session};

        let mut conn = self.conn().await?;
        let now = Utc::now();
        let mut query = member::table
            .inner_join(browser_session::table)
            .inner_join(session::table.inner_join(identity::table.inner_join(crate::schema::address::table)))
            .filter(browser_session::token_hash.eq(token.hash()))
            .filter(browser_session::revoked_at.is_null())
            .filter(browser_session::expires_at.gt(now))
            .filter(session::revoked_at.is_null())
            .filter(session::expires_at.gt(now))
            .filter(identity::state.eq("active"))
            .select((
                member::account_id,
                SessionRow::as_select(),
                IdentityRow::as_select(),
            ))
            .into_boxed();
        query = match selector {
            Some(id) => query.filter(member::account_id.eq(id.db())),
            None => query.filter(
                member::account_id
                    .nullable()
                    .eq(browser_session::default_account_id),
            ),
        };
        let (id, session, identity) = query
            .first(&mut conn)
            .await
            .optional()?
            .ok_or(AuthError::InvalidToken)?;
        Ok((id, crate::session::session_from_rows(&mut conn, session, identity).await?))
    }

    pub async fn list_browser_accounts(
        &self,
        token: &BrowserSessionToken,
    ) -> Result<BrowserAccountList, AuthError> {
        use crate::schema::{browser_session_account as member, identity, session};

        let mut conn = self.conn().await?;
        let now = Utc::now();
        let rows = member::table
            .inner_join(browser_session::table)
            .inner_join(session::table.inner_join(identity::table.inner_join(crate::schema::address::table)))
            .filter(browser_session::token_hash.eq(token.hash()))
            .filter(browser_session::revoked_at.is_null())
            .filter(browser_session::expires_at.gt(now))
            .filter(session::revoked_at.is_null())
            .filter(session::expires_at.gt(now))
            .filter(identity::state.eq("active"))
            .order(member::account_id)
            .select((member::account_id, identity::id, crate::schema::address::local_part,
                session::expires_at, browser_session::default_account_id))
            .load::<(Uuid, Uuid, String, DateTime<Utc>, Option<Uuid>)>(&mut conn)
            .await?;
        let mut list = BrowserAccountList::default();
        for (account_id, id, username, expires_at, default_id) in rows {
            if default_id == Some(account_id) {
                list.default_account_id = default_id;
            }
            list.accounts.push(BrowserAccount {
                account_id, identity: BrowserAccountIdentity { id, username }, expires_at,
            });
        }
        Ok(list)
    }

    /// Whether `token` belongs to a browser session that has not ended.
    pub async fn browser_session_is_live(
        &self,
        token: &BrowserSessionToken,
    ) -> Result<bool, AuthError> {
        Ok(live_browser(&mut *self.conn().await?, token).await?.is_some())
    }

    /// Create an empty browser session with its own bounded lifetime.
    pub async fn create_browser_session(&self) -> Result<IssuedBrowserSession, AuthError> {
        let mut conn = self.conn().await?;
        create_browser_session_conn(&mut conn).await
    }
}

/// The browser session `token` belongs to, unless it has ended. Not locked.
pub(crate) async fn live_browser(
    conn: &mut DbConn,
    token: &BrowserSessionToken,
) -> Result<Option<Uuid>, AuthError> {
    Ok(browser_session::table
        .filter(browser_session::token_hash.eq(token.hash()))
        .filter(browser_session::revoked_at.is_null())
        .filter(browser_session::expires_at.gt(Utc::now()))
        .select(browser_session::id)
        .first(conn)
        .await
        .optional()?)
}

/// The browser token a request to a login flow counts as carrying. A plain
/// sign-in that began outside any browser session disregards one that is of no
/// use; a usable one still means the flow is not this browser's.
pub(crate) async fn flow_token<'a>(
    conn: &mut DbConn,
    flow: &crate::models::LoginFlowRow,
    token: Option<&'a BrowserSessionToken>,
) -> Result<Option<&'a BrowserSessionToken>, AuthError> {
    match token {
        Some(token)
            if flow.bound_browser_id.is_none()
                && flow.login_intent != "add_account"
                && live_browser(conn, token).await?.is_none() =>
        {
            Ok(None)
        }
        token => Ok(token),
    }
}

pub(crate) async fn create_browser_session_conn(
    conn: &mut DbConn,
) -> Result<IssuedBrowserSession, AuthError> {
    let token = BrowserSessionToken::generate();
    // Every value comes from here, not a column default, so the backends agree.
    // Ids stay random (v4) because they are not meant to reveal creation time.
    let issued_at = Utc::now();
    let (id, expires_at) = diesel::insert_into(browser_session::table)
        .values((
            browser_session::id.eq(Uuid::new_v4().db()),
            browser_session::token_hash.eq(token.hash()),
            browser_session::issued_at.eq(issued_at),
            browser_session::expires_at.eq(issued_at + BROWSER_SESSION_TTL),
        ))
        .returning((browser_session::id, browser_session::expires_at))
        .get_result(conn)
        .await
        .map_err(|error| AuthError::Internal(error.into()))?;
    Ok(IssuedBrowserSession {
        id,
        token,
        expires_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::browser_session_account as member;
    use crate::{AuthMethod, EngineConfig, PepperConfig, Username};
    use std::time::Duration;

    #[tokio::test]
    #[cfg_attr(feature = "postgres", ignore = "requires a PostgreSQL DATABASE_URL that can create databases")]
    async fn resolves_selected_and_default_members_independently() {
        let db = crate::test_db::TestDb::new();
        let engine = Engine::new(EngineConfig {
            database_url: db.url().into(),
            pepper: PepperConfig {
                current_version: 1,
                peppers: [(1, "test-pepper".to_owned().into())].into(),
            },
            session_ttl: Duration::from_secs(3600),
        })
        .await
        .unwrap();
        engine.run_migrations().await.unwrap();
        let browser = engine.create_browser_session().await.unwrap();
        let mut accounts = Vec::new();
        for label in ["work", "personal"] {
            let username = Username::new(&Uuid::now_v7().simple().to_string()).unwrap();
            let identity = engine.create_identity(engine.list_directories().await.unwrap()[0].id, &username, label).await.unwrap();
            let issued = engine
                .mint_session(identity.id, AuthMethod::Password)
                .await
                .unwrap();
            let account: Uuid = diesel::insert_into(member::table)
                .values((
                    member::account_id.eq(uuid::Uuid::new_v4().db()),
                    member::browser_session_id.eq(browser.id.db()),
                    member::identity_id.eq(identity.id.as_uuid().db()),
                    member::session_id.eq(issued.session.id.as_uuid().db()),
                ))
                .returning(member::account_id)
                .get_result(&mut engine.conn().await.unwrap())
                .await
                .unwrap();
            accounts.push((account, issued));
        }
        let [(work, work_session), (personal, personal_session)] = accounts.as_slice() else {
            unreachable!()
        };
        assert!(matches!(
            engine.resolve_browser_session(&browser.token, None).await,
            Err(AuthError::InvalidToken)
        ));
        diesel::update(browser_session::table.find(browser.id.db()))
            .set(browser_session::default_account_id.eq(personal.db()))
            .execute(&mut engine.conn().await.unwrap())
            .await
            .unwrap();
        assert_eq!(
            engine
                .resolve_browser_session(&browser.token, None)
                .await
                .unwrap()
                .1
                .id,
            personal_session.session.id
        );
        assert_eq!(
            engine
                .resolve_browser_session(&browser.token, Some(*work))
                .await
                .unwrap()
                .1
                .id,
            work_session.session.id
        );
        engine
            .revoke_session(&personal_session.token)
            .await
            .unwrap();
        let list = engine.list_browser_accounts(&browser.token).await.unwrap();
        assert_eq!(list.default_account_id, None);
        assert_eq!(list.accounts.len(), 1);
        assert_eq!(list.accounts[0].account_id, *work);
        assert!(matches!(
            engine.resolve_browser_session(&browser.token, None).await,
            Err(AuthError::InvalidToken)
        ));
        assert_eq!(
            engine
                .resolve_browser_session(&browser.token, Some(*work))
                .await
                .unwrap()
                .0,
            *work
        );
    }
}
