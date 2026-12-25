use crate::DirectCaller;
use serde_json::json;
use std::time::Duration;
use crate::db::ToDb;

use chrono::Utc;
use diesel::prelude::*;
use diesel_async::scoped_futures::ScopedFutureExt;
use diesel_async::{RunQueryDsl};

use crate::db::DbConn;
use crate::identity::{insert_identity, row_to_identity};
use crate::credential::insert_password;
use crate::models::{IdentityRow, NewSession, SessionRow};
use crate::schema::{identity, session};
use crate::types::*;
use crate::Engine;

impl Engine {
    /// Mint a session for an already-authenticated identity. Generates the
    /// token, stores only its hash, and returns the plaintext once via
    /// `IssuedSession` — the sole carrier of the token out of the engine.
    pub async fn mint_session(
        &self,
        identity_id: IdentityId,
        method: AuthMethod,
    ) -> Result<IssuedSession, AuthError> {
        let identity = self.get_identity(identity_id).await?;
        let mut conn = self.conn().await?;
        mint_session_conn(&mut conn, identity, method, self.session_ttl).await
    }

    /// Atomically create an identity in an explicitly resolved directory and
    /// set its password: both, or neither.
    pub async fn create_identity_with_password(
        &self,
        directory_id: uuid::Uuid,
        req: RegisterRequest,
    ) -> Result<Identity, AuthError> {
        self.create_identity_with_password_as(None, directory_id, req)
            .await
    }

    /// Like [`Self::create_identity_with_password`], recording the caller in the same transaction when supplied.
    pub async fn create_identity_with_password_as(
        &self,
        caller: Option<DirectCaller>,
        directory_id: uuid::Uuid,
        req: RegisterRequest,
    ) -> Result<Identity, AuthError> {
        let hash = self.hash_password(&req.password)?;
        crate::db::transaction::<_, AuthError, _>(&mut *self.conn().await?, |conn| {
            async move {
                let identity =
                    insert_identity(conn, directory_id, &req.username, &req.display_name).await?;
                insert_password(conn, identity.id, &hash).await?;
                DirectCaller::record(
                    caller,
                    conn,
                    identity.id,
                    "register",
                    json!({"identity_id": identity.id}),
                    None,
                )
                .await?;
                Ok(identity)
            }
            .scope_boxed()
        })
        .await
    }

    /// Atomically create an identity in an explicitly resolved directory, set
    /// its password, and mint a session for it — one identity + one session,
    /// or neither, on a single connection/transaction. This is
    /// `register_and_authenticate`'s primitive; it never re-authenticates.
    pub async fn create_identity_and_session_in_directory(
        &self,
        directory_id: uuid::Uuid,
        req: RegisterRequest,
    ) -> Result<IssuedSession, AuthError> {
        self.create_identity_and_session_in_directory_as(None, directory_id, req)
            .await
    }

    /// Like [`Self::create_identity_and_session_in_directory`], recording the caller in the same transaction when supplied.
    pub async fn create_identity_and_session_in_directory_as(
        &self,
        caller: Option<DirectCaller>,
        directory_id: uuid::Uuid,
        req: RegisterRequest,
    ) -> Result<IssuedSession, AuthError> {
        let hash = self.hash_password(&req.password)?;
        let ttl = self.session_ttl;
        let mut conn = self.conn().await?;

        crate::db::transaction::<_, AuthError, _>(&mut *conn, |conn| {
            async move {
                let identity = insert_identity(conn, directory_id, &req.username, &req.display_name).await?;
                insert_password(conn, identity.id, &hash).await?;
                let issued = mint_session_conn(conn, identity, AuthMethod::Password, ttl).await?;
                DirectCaller::record(
                    caller,
                    conn,
                    issued.session.identity.id,
                    "register_and_authenticate",
                    json!({"session_id": issued.session.id}),
                    None,
                )
                .await?;
                Ok(issued)
            }
            .scope_boxed()
        })
        .await
    }

    pub async fn verify_session(&self, token: &SessionToken) -> Result<Session, AuthError> {
        let mut conn = self.conn().await?;
        verify_session_conn(&mut conn, token).await
    }

    /// Writes no audit entry; see [`Engine::end_session`].
    pub async fn revoke_session(&self, token: &SessionToken) -> Result<(), AuthError> {
        self.end_session(token).await.map(drop)
    }

    /// [`Engine::revoke_session`], returning the session and its identity for
    /// the caller's audit entry, or `None` if the token names no session or
    /// one already revoked.
    pub async fn end_session(
        &self,
        token: &SessionToken,
    ) -> Result<Option<(SessionId, IdentityId)>, AuthError> {
        revoke_session_conn(&mut *self.conn().await?, token).await
    }

    /// Record a revocation exactly once, in the transaction that ends the session.
    pub async fn revoke_session_as(
        &self,
        caller: DirectCaller,
        token: &SessionToken,
    ) -> Result<(), AuthError> {
        crate::db::transaction(&mut *self.conn().await?, |conn| {
            async move {
                if let Some((session, identity)) = revoke_session_conn(conn, token).await? {
                    DirectCaller::record(
                        Some(caller),
                        conn,
                        identity,
                        "revoke_session",
                        json!({"session_id": session, "identity_id": identity}),
                        None,
                    )
                    .await?;
                }
                Ok(())
            }
            .scope_boxed()
        })
        .await
    }

    /// "Log this person out everywhere" — which includes their OAuth grants.
    ///
    /// The cascade to refresh tokens is not incidental: an OAuth grant is
    /// bound to the identity rather than to the session that authorized it
    /// (internal/oauth-as.md §7), so nothing else here would end it, and a
    /// revoke-everything that left connected apps refreshing would be a lie.
    /// Authorization codes and consent requests go with them. It all lands in
    /// one transaction; the returned count is sessions, which is what every
    /// existing caller reports, and 0 for an identity that does not exist.
    pub async fn revoke_all_sessions(&self, identity_id: IdentityId) -> Result<u64, AuthError> {
        self.revoke_all_sessions_as(None, identity_id).await
    }

    /// Like [`Self::revoke_all_sessions`], recording the caller in the same transaction when supplied.
    pub async fn revoke_all_sessions_as(
        &self,
        caller: Option<DirectCaller>,
        identity_id: IdentityId,
    ) -> Result<u64, AuthError> {
        let mut conn = self.conn().await?;
        let identity_uuid = *identity_id.as_uuid();

        crate::db::transaction::<_, AuthError, _>(&mut *conn, |conn| {
            async move {
                let affected = match crate::identity::lock_identity(conn, identity_uuid).await {
                    Err(AuthError::NotFound) => 0,
                    Err(e) => return Err(e),
                    Ok(()) => revoke_all_conn(conn, identity_uuid).await?,
                };
                DirectCaller::record(
                    caller,
                    conn,
                    identity_id,
                    "revoke_all_sessions",
                    json!({"identity_id": identity_id}),
                    Some(json!({"sessions_revoked": affected})),
                )
                .await?;
                Ok(affected)
            }
            .scope_boxed()
        })
        .await
    }

    pub async fn gc_expired_sessions(&self) -> Result<u64, AuthError> {
        let mut conn = self.conn().await?;
        let now = Utc::now();

        {
            use crate::schema::browser_session as browser;
            let unused = now - crate::browser_mutation::PREVIOUS_TOKEN_TTL;
            diesel::update(browser::table.filter(browser::token_replaced_at.le(unused)))
                .set((
                    browser::previous_token_hash.eq(None::<Vec<u8>>),
                    browser::token_replaced_at.eq(None::<chrono::DateTime<Utc>>),
                ))
                .execute(&mut conn)
                .await?;
        }

        crate::db::transaction::<_, AuthError, _>(&mut *conn, |conn| {
            async move {
                use crate::schema::{browser_session, browser_session_account as member};

                // All membership mutations take the browser lock first. Restrict
                // the sweep to these IDs even if another row becomes stale later.
                // On SQLite nothing is locked or skipped: this transaction holds
                // the write lock, so no membership mutation runs during the sweep.
                let stale_members = member::table
                    .inner_join(session::table.inner_join(identity::table))
                    .filter(session::expires_at.le(now)
                        .or(session::revoked_at.is_not_null())
                        .or(identity::state.ne("active")))
                    .select(member::browser_session_id);
                let browsers = crate::db::lock!(for_update_skip_locked, browser_session::table
                    .filter(browser_session::expires_at.le(now)
                        .or(browser_session::revoked_at.is_not_null())
                        .or(browser_session::id.eq_any(stale_members)))
                    .order(browser_session::id)
                    .select(browser_session::id)
                    )
                    .load::<uuid::Uuid>(conn)
                    .await?;

                diesel::delete(
                    browser_session::table
                        .filter(browser_session::id.eq_any((&browsers).db()))
                        .filter(browser_session::expires_at.le(now).or(browser_session::revoked_at.is_not_null())),
                )
                .execute(conn)
                .await?;

                diesel::sql_query(
                    #[cfg(feature = "postgres")]
                    "DELETE FROM pyratite.browser_session_account a USING pyratite.session s, pyratite.identity i
                     WHERE a.browser_session_id = ANY($1) AND a.session_id = s.id
                       AND a.identity_id = i.id
                       AND (i.state <> 'active' OR s.expires_at <= $2 OR s.revoked_at IS NOT NULL)",
                    // The UUID array is JSON text of hyphenated UUIDs; the
                    // column holds their 16 bytes.
                    #[cfg(feature = "sqlite")]
                    "DELETE FROM browser_session_account
                     WHERE browser_session_id IN
                           (SELECT unhex(replace(value, '-', '')) FROM json_each(?1))
                       AND EXISTS (SELECT 1 FROM session s JOIN identity i ON i.id = s.identity_id
                                    WHERE s.id = browser_session_account.session_id
                                      AND i.id = browser_session_account.identity_id
                                      AND (i.state <> 'active' OR s.expires_at <= ?2
                                           OR s.revoked_at IS NOT NULL))",
                )
                .bind::<crate::db::sql_types::Array<crate::db::sql_types::Uuid>, _>(&browsers)
                .bind::<crate::db::sql_types::Timestamptz, _>(now)
                .execute(conn)
                .await?;

                let deleted = diesel::delete(
                    session::table
                        .filter(session::expires_at.le(now).or(session::revoked_at.is_not_null()))
                        .filter(session::id.ne_all(member::table.select(member::session_id))),
                )
                .execute(conn)
                .await?;
                Ok(deleted as u64)
            }
            .scope_boxed()
        })
        .await
    }
}

/// The identity must already be locked for update.
pub(crate) async fn revoke_all_conn(conn: &mut DbConn, id: uuid::Uuid) -> Result<u64, AuthError> {
    let affected = revoke_identity_sessions(conn, id).await?;
    crate::oauth::revoke_identity_tokens(conn, id).await?;
    crate::oauth::remove_pending_grants(conn, id, None).await?;
    Ok(affected)
}

pub(crate) async fn revoke_session_conn(
    conn: &mut DbConn,
    token: &SessionToken,
) -> Result<Option<(SessionId, IdentityId)>, AuthError> {
    let ended = diesel::update(
        session::table
            .filter(session::token_hash.eq(token.hash()))
            .filter(session::revoked_at.is_null()),
    )
    .set(session::revoked_at.eq(Utc::now()))
    .returning((session::id, session::identity_id))
    .get_result::<(uuid::Uuid, uuid::Uuid)>(conn)
    .await
    .optional()?;
    Ok(ended.map(|(id, identity)| (SessionId::from_uuid(id), IdentityId::from_uuid(identity))))
}

/// Revokes every session of an identity; returns how many were not yet revoked.
pub(crate) async fn revoke_identity_sessions(
    conn: &mut DbConn,
    identity_id: uuid::Uuid,
) -> Result<u64, AuthError> {
    let affected = diesel::update(
        session::table
            .filter(session::identity_id.eq(identity_id.db()))
            .filter(session::revoked_at.is_null()),
    )
    .set(session::revoked_at.eq(Utc::now()))
    .execute(conn)
    .await
    .map_err(|e| AuthError::Internal(e.into()))?;
    Ok(affected as u64)
}

/// Connection-taking core shared by `mint_session` and
/// `create_identity_and_session`. Takes the already-fetched `Identity` so
/// the atomic path doesn't re-query it inside the transaction.
pub(crate) async fn mint_session_conn(
    conn: &mut DbConn,
    identity: Identity,
    method: AuthMethod,
    ttl: Duration,
) -> Result<IssuedSession, AuthError> {
    let claims = identity_claims_conn(conn, identity.id).await?;
    let token = SessionToken::generate();
    let now = Utc::now();
    let expires = now + ttl;
    let sid = SessionId::new();

    let new = NewSession {
        id: *sid.as_uuid(),
        token_hash: token.hash(),
        identity_id: *identity.id.as_uuid(),
        authenticated_via: serde_json::to_value(&method).map_err(|e| AuthError::Internal(e.into()))?,
        issued_at: now,
        expires_at: expires,
    };

    diesel::insert_into(session::table)
        .values(new)
        .execute(conn)
        .await
        .map_err(|e| AuthError::Internal(e.into()))?;

    Ok(IssuedSession::new(
        Session {
            claims,
            id: sid,
            identity,
            issued_at: now,
            expires_at: expires,
            authenticated_via: method,
        },
        token,
    ))
}

pub(crate) async fn verify_session_conn(
    conn: &mut DbConn,
    token: &SessionToken,
) -> Result<Session, AuthError> {
    let hash = token.hash();
    let now = Utc::now();

    let (session_row, identity_row): (SessionRow, IdentityRow) = session::table
        .inner_join(identity::table.inner_join(crate::schema::address::table))
        .filter(session::token_hash.eq(&hash))
        .filter(session::revoked_at.is_null())
        .filter(session::expires_at.gt(now))
        .select((SessionRow::as_select(), IdentityRow::as_select()))
        .first(conn)
        .await
        .map_err(|e| match e {
            diesel::result::Error::NotFound => AuthError::InvalidToken,
            other => AuthError::Internal(other.into()),
        })?;

    session_from_rows(conn, session_row, identity_row).await
}

pub(crate) async fn session_from_rows(
    conn: &mut DbConn,
    session_row: SessionRow,
    identity_row: IdentityRow,
) -> Result<Session, AuthError> {
    let ident = row_to_identity(identity_row)?;

    if ident.state == IdentityState::Disabled {
        return Err(AuthError::IdentityDisabled);
    }

    let method: AuthMethod =
        serde_json::from_value(session_row.authenticated_via.clone())
            .map_err(|e| AuthError::Internal(e.into()))?;

    let claims = identity_claims_conn(conn, ident.id).await?;
    Ok(Session {
        claims,
        id: SessionId::from_uuid(session_row.id),
        identity: ident,
        issued_at: session_row.issued_at,
        expires_at: session_row.expires_at,
        authenticated_via: method,
    })
}

impl Engine {
    /// Resolve canonical claims from the live directory and its held address row.
    pub async fn identity_claims(&self, id: IdentityId) -> Result<IdentityClaims, AuthError> {
        let mut conn = self.conn().await?;
        identity_claims_conn(&mut conn, id).await
    }
}

async fn identity_claims_conn(
    conn: &mut DbConn,
    id: IdentityId,
) -> Result<IdentityClaims, AuthError> {
    use crate::schema::{address, directory};
    let (directory_id, directory_kind, primary_domain, username, address_id) = identity::table
        .inner_join(directory::table)
        .inner_join(address::table)
        .filter(identity::id.eq(id.into_uuid().db()))
        .select((
            directory::id,
            directory::kind,
            directory::primary_domain,
            address::local_part,
            address::id,
        ))
        .first::<(uuid::Uuid, String, Option<String>, String, uuid::Uuid)>(conn)
        .await?;
    let address = primary_domain.map(|domain| format!("{username}@{domain}"));
    Ok(IdentityClaims {
        directory_id,
        directory_kind,
        username,
        address,
        address_id,
    })
}
