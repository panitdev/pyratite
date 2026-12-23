use chrono::Utc;
use crate::db::ToDb;
use diesel::prelude::*;
use diesel_async::{
    scoped_futures::ScopedFutureExt, RunQueryDsl,
};
use uuid::Uuid;

use crate::db::DbConn;
use crate::schema::{
    browser_session as browser, browser_session_account as member, identity, session,
};
use crate::{AuthError, BrowserSessionToken, Engine, SessionId};

/// How long [`Engine::logout_browser`] accepts the token a login replaced.
/// Long enough for a request that was under way; anyone else who holds an old
/// token can sign the browser out for no longer than this.
pub(crate) const PREVIOUS_TOKEN_TTL: chrono::Duration = chrono::Duration::minutes(5);

/// Locks a live browser session by token. Call only inside `crate::db::transaction`: on SQLite the row lock is a
/// no-op and that transaction's write lock (`BEGIN IMMEDIATE`) stands in for it.
pub(crate) async fn lock_browser(
    conn: &mut DbConn,
    token: &BrowserSessionToken,
) -> Result<Option<Uuid>, AuthError> {
    Ok(crate::db::lock!(for_update, browser::table
        .filter(browser::token_hash.eq(token.hash()))
        .filter(browser::expires_at.gt(Utc::now()))
        .filter(browser::revoked_at.is_null())
        .select(browser::id)
        )
        .first(conn)
        .await
        .optional()?)
}

/// Up to two of the accounts signed in to a browser session, enough to tell
/// none, one and several apart. Expired and revoked members linger until the
/// sweep, and do not count.
async fn some_live_accounts(conn: &mut DbConn, id: Uuid) -> Result<Vec<Uuid>, AuthError> {
    Ok(member::table
        .inner_join(session::table.inner_join(identity::table))
        .filter(member::browser_session_id.eq(id.db()))
        .filter(session::expires_at.gt(Utc::now()))
        .filter(session::revoked_at.is_null())
        .filter(identity::state.eq("active"))
        .select(member::account_id)
        .limit(2)
        .load::<Uuid>(conn)
        .await?)
}

/// Makes the only account signed in to a browser session, already locked by
/// the caller, its default. With several, the default stays as it is, even if
/// that account is signed out or there is none.
pub(crate) async fn default_to_only_account(conn: &mut DbConn, id: Uuid) -> Result<(), AuthError> {
    if let [only] = some_live_accounts(conn, id).await?.as_slice() {
        diesel::update(browser::table.find(id.db()))
            .set(browser::default_account_id.eq(only.db()))
            .execute(conn)
            .await?;
    }
    Ok(())
}

/// Revokes a browser session, already locked by the caller, if none of its
/// accounts is signed in any more. Returns whether it did.
pub(crate) async fn revoke_empty_browser(conn: &mut DbConn, id: Uuid) -> Result<bool, AuthError> {
    if !some_live_accounts(conn, id).await?.is_empty() {
        return Ok(false);
    }
    let now = Utc::now();
    diesel::update(browser::table.find(id.db()))
        .set((
            browser::revoked_at.eq(now),
            browser::previous_token_hash.eq(None::<Vec<u8>>),
            browser::token_replaced_at.eq(None::<chrono::DateTime<Utc>>),
        ))
        .execute(conn)
        .await?;
    Ok(true)
}

/// Revokes those of `sessions` that are not revoked yet, with an audit entry
/// for each.
async fn sign_out(conn: &mut DbConn, sessions: Vec<Uuid>) -> Result<(), AuthError> {
    let ended = diesel::update(
        session::table
            .filter(session::id.eq_any((&sessions).db()))
            .filter(session::revoked_at.is_null()),
    )
    .set(session::revoked_at.eq(Utc::now()))
    .returning((session::id, session::identity_id))
    .get_results::<(Uuid, Uuid)>(conn)
    .await?;
    for (session, identity) in ended {
        audit_sign_out(conn, session, identity).await?;
    }
    Ok(())
}

async fn audit_sign_out(conn: &mut DbConn, session: Uuid, identity: Uuid) -> Result<(), AuthError> {
    crate::audit::audit_conn(
        conn,
        crate::audit::AuditActor::Identity { id: identity.to_string() },
        "revoke_session",
        serde_json::json!({
            "session_id": session.to_string(),
            "identity_id": identity.to_string(),
        }),
        None,
    )
    .await
}

impl Engine {
    pub async fn set_default_account(
        &self,
        token: &BrowserSessionToken,
        account: Uuid,
    ) -> Result<(), AuthError> {
        crate::db::transaction(&mut *self.conn().await?, |conn| {
                async move {
                    let id = lock_browser(conn, token)
                        .await?
                        .ok_or(AuthError::InvalidToken)?;
                    let owner = member::table
                        .find((id.db(), account.db()))
                        .select(member::identity_id)
                        .first::<Uuid>(conn)
                        .await
                        .optional()?
                        .ok_or(AuthError::NotFound)?;
                    // The query below would lock the session first.
                    crate::identity::lock_identity_shared(conn, owner).await?;
                    let live = crate::db::lock!(for_share, member::table
                        .find((id.db(), account.db()))
                        .inner_join(session::table.inner_join(identity::table))
                        .filter(session::expires_at.gt(Utc::now()))
                        .filter(session::revoked_at.is_null())
                        .filter(identity::state.eq("active"))
                        .select(member::account_id)
                        )
                        .first::<Uuid>(conn)
                        .await
                        .optional()?;
                    live.ok_or(AuthError::NotFound)?;
                    diesel::update(browser::table.find(id.db()))
                        .set(browser::default_account_id.eq(account.db()))
                        .execute(conn)
                        .await?;
                    Ok(())
                }
                .scope_boxed()
            })
            .await
    }

    /// A selected logout is conditional on the exact session resolved for the request.
    ///
    /// Removing the last account that is still signed in also revokes the
    /// browser session. Returns whether it did, in which case the caller
    /// should clear the browser's cookie.
    pub async fn remove_browser_account(
        &self,
        token: &BrowserSessionToken,
        account: Uuid,
        expected: Option<SessionId>,
    ) -> Result<bool, AuthError> {
        crate::db::transaction(&mut *self.conn().await?, |conn| {
                async move {
                    let id = lock_browser(conn, token)
                        .await?
                        .ok_or(AuthError::InvalidToken)?;
                    let membership = member::table.find((id.db(), account.db()));
                    let current = membership
                        .select(member::session_id)
                        .first::<Uuid>(conn)
                        .await
                        .optional()?;
                    if let Some(expected) = expected {
                        if current.as_ref() != Some(expected.as_uuid()) {
                            return Err(AuthError::InvalidToken);
                        }
                    }
                    let Some(session_id) = current else {
                        return Ok(false);
                    };
                    sign_out(conn, vec![session_id]).await?;
                    diesel::delete(membership).execute(conn).await?;
                    revoke_empty_browser(conn, id).await
                }
                .scope_boxed()
            })
            .await
    }

    /// Adoption rotates this hash under the session row lock. PostgreSQL rechecks
    /// the predicate after waiting, so only one of logout and adoption can win.
    pub async fn logout_legacy_browser(&self, token: &crate::SessionToken) -> Result<(), AuthError> {
        crate::db::transaction(&mut *self.conn().await?, |conn| {
            async move {
                if let Some((session, identity)) =
                    crate::session::revoke_session_conn(conn, token).await?
                {
                    return audit_sign_out(conn, *session.as_uuid(), *identity.as_uuid()).await;
                }
                // Signing out twice is not an error.
                session::table
                    .filter(session::token_hash.eq(token.hash()))
                    .select(session::id)
                    .first::<Uuid>(conn)
                    .await
                    .optional()?
                    .map(drop)
                    .ok_or(AuthError::InvalidToken)
            }
            .scope_boxed()
        })
        .await
    }

    /// Signs every account out of a browser session and revokes it. An
    /// unknown token is not an error: there is nothing left to end.
    ///
    /// Also accepts the token the last login replaced, for a few minutes
    /// (`PREVIOUS_TOKEN_TTL`). A logout that a login overtook still carries
    /// it, and would otherwise report success and end nothing.
    pub async fn logout_browser(&self, token: &BrowserSessionToken) -> Result<(), AuthError> {
        crate::db::transaction(&mut *self.conn().await?, |conn| {
                async move {
                    let now = Utc::now();
                    // One query, so that PostgreSQL applies both alternatives
                    // to the row as a login it waited for left it.
                    let id = crate::db::lock!(for_update, browser::table
                        .filter(browser::token_hash.eq(token.hash()).nullable().or(
                            browser::previous_token_hash.eq(token.hash())
                                .and(browser::token_replaced_at.gt(now - PREVIOUS_TOKEN_TTL)),
                        ))
                        .filter(browser::expires_at.gt(now))
                        .filter(browser::revoked_at.is_null())
                        .select(browser::id)
                        )
                        .first::<Uuid>(conn)
                        .await
                        .optional()?;
                    if let Some(id) = id {
                        let members = member::table.filter(member::browser_session_id.eq(id.db()));
                        let sessions = members
                            .select(member::session_id)
                            .load::<Uuid>(conn)
                            .await?;
                        sign_out(conn, sessions).await?;
                        diesel::delete(members).execute(conn).await?;
                        diesel::update(browser::table.find(id.db()))
                            .set((
                                browser::revoked_at.eq(now),
                                browser::previous_token_hash.eq(None::<Vec<u8>>),
                                browser::token_replaced_at.eq(None::<chrono::DateTime<Utc>>),
                            ))
                            .execute(conn)
                            .await?;
                    }
                    Ok(())
                }
                .scope_boxed()
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AuthMethod, EngineConfig, Password, PepperConfig, RegisterRequest, Username, VerifiedLogin,
    };

    fn registration() -> VerifiedLogin {
        VerifiedLogin::Register(RegisterRequest {
            username: Username::new(&Uuid::now_v7().simple().to_string()).unwrap(),
            password: Password::new("account mutation test password".to_owned().into()).unwrap(),
            display_name: "Test account".to_owned(),
        })
    }

    /// A registration for a fresh name, with `flow` bound to that name.
    async fn bound_registration(engine: &Engine, flow: &str, csrf: &str) -> VerifiedLogin {
        let login = registration();
        let VerifiedLogin::Register(req) = &login else {
            unreachable!()
        };
        let directory = engine.list_directories().await.unwrap()[0].id;
        engine
            .identify_login_flow(flow, csrf, req.username.as_str(), Some(directory))
            .await
            .unwrap();
        login
    }

    /// Multi-threaded, and each racing pair spawned as separate tasks, so the
    /// two sides really run at once (on SQLite they meet at `BEGIN
    /// IMMEDIATE`, on PostgreSQL at the browser row lock).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[cfg_attr(feature = "postgres", ignore = "requires a PostgreSQL DATABASE_URL that can create databases")]
    async fn account_mutations_serialize_with_flow_completion() {
        let db = crate::test_db::TestDb::new();
        let engine = std::sync::Arc::new(Engine::new(EngineConfig {
            database_url: db.url().into(),
            pepper: PepperConfig {
                current_version: 1,
                peppers: [(1, "test-pepper".to_owned().into())].into(),
            },
            session_ttl: std::time::Duration::from_secs(3600),
        })
        .await
        .unwrap());
        engine.run_migrations().await.unwrap();
        let flow = engine
            .create_browser_login_flow(None, false, None, None)
            .await
            .unwrap();
        let work = engine
            .finish_login_flow(
                &flow.id,
                &flow.csrf_token,
                None,
                None,
                true,
                bound_registration(&engine, &flow.id, &flow.csrf_token).await,
                "register",
                None,
            )
            .await
            .unwrap();
        let browser = work.browser_cookie.unwrap();
        let work_id = work.account_id.unwrap();
        let other_device = engine
            .mint_session(work.issued.session.identity.id, AuthMethod::Password)
            .await
            .unwrap();
        let flow = engine
            .create_browser_login_flow(None, true, Some(&browser.token), None)
            .await
            .unwrap();
        let personal = engine
            .finish_login_flow(
                &flow.id,
                &flow.csrf_token,
                Some(&browser.token),
                None,
                true,
                bound_registration(&engine, &flow.id, &flow.csrf_token).await,
                "register",
                None,
            )
            .await
            .unwrap();
        let personal_id = personal.account_id.unwrap();
        assert!(matches!(
            engine.set_default_account(&browser.token, work_id).await,
            Err(AuthError::InvalidToken)
        ));
        let browser = personal.browser_cookie.unwrap();
        assert!(matches!(
            engine
                .set_default_account(&browser.token, Uuid::now_v7())
                .await,
            Err(AuthError::NotFound)
        ));
        engine
            .set_default_account(&browser.token, personal_id)
            .await
            .unwrap();
        let (selected, session) = engine
            .resolve_browser_session(&browser.token, None)
            .await
            .unwrap();
        assert_eq!(selected, personal_id);
        assert!(matches!(
            engine
                .remove_browser_account(&browser.token, personal_id, Some(work.issued.session.id))
                .await,
            Err(AuthError::InvalidToken)
        ));
        engine
            .remove_browser_account(&browser.token, selected, Some(session.id))
            .await
            .unwrap();
        engine
            .remove_browser_account(&browser.token, selected, None)
            .await
            .unwrap();
        assert!(engine.verify_session(&personal.issued.token).await.is_err());
        assert!(matches!(
            engine.resolve_browser_session(&browser.token, None).await,
            Err(AuthError::InvalidToken)
        ));
        assert_eq!(
            engine
                .resolve_browser_session(&browser.token, Some(work_id))
                .await
                .unwrap()
                .1
                .id,
            work.issued.session.id
        );
        let flow = engine
            .create_browser_login_flow(None, true, Some(&browser.token), None)
            .await
            .unwrap();
        let login = bound_registration(&engine, &flow.id, &flow.csrf_token).await;
        let finish = tokio::spawn({
            let (engine, token) = (engine.clone(), browser.token.clone());
            async move {
                engine
                    .finish_login_flow(
                        &flow.id,
                        &flow.csrf_token,
                        Some(&token),
                        None,
                        true,
                        login,
                        "register",
                        None,
                    )
                    .await
            }
        });
        let logout = tokio::spawn({
            let (engine, token) = (engine.clone(), browser.token.clone());
            async move { engine.logout_browser(&token).await }
        });
        let (result, retired) = (finish.await.unwrap(), logout.await.unwrap());
        retired.unwrap();
        // Whichever takes the browser first, the logout ends all of it.
        let (browser, added) = match result {
            Ok(added) => (added.browser_cookie.unwrap(), Some(added.issued.token)),
            Err(AuthError::InvalidToken) => (browser, None),
            Err(error) => panic!("unexpected login error: {error}"),
        };
        assert!(engine.verify_session(&work.issued.token).await.is_err());
        if let Some(added) = added {
            assert!(engine.verify_session(&added).await.is_err());
        }
        assert!(engine
            .resolve_browser_session(&browser.token, Some(work_id))
            .await
            .is_err());
        assert!(engine
            .create_browser_login_flow(None, true, Some(&browser.token), None)
            .await
            .is_err());
        engine.gc_expired_sessions().await.unwrap();
        let flow = engine
            .create_browser_login_flow(None, true, None, Some(&other_device.token))
            .await
            .unwrap();
        let login = bound_registration(&engine, &flow.id, &flow.csrf_token).await;
        let adoption = tokio::spawn({
            let (engine, token) = (engine.clone(), other_device.token.clone());
            async move {
                engine
                    .finish_login_flow(
                        &flow.id, &flow.csrf_token, None, Some(&token),
                        true, login, "register", None,
                    )
                    .await
            }
        });
        let logout = tokio::spawn({
            let (engine, token) = (engine.clone(), other_device.token.clone());
            async move { engine.logout_legacy_browser(&token).await }
        });
        let (adopted, logout) = (adoption.await.unwrap(), logout.await.unwrap());
        match adopted {
            Ok(_) => assert!(matches!(logout, Err(AuthError::InvalidToken))),
            Err(AuthError::InvalidToken) => logout.unwrap(),
            Err(error) => panic!("unexpected adoption error: {error}"),
        }
        assert!(engine.verify_session(&other_device.token).await.is_err());
    }
}
