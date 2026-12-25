//! Refresh tokens: opaque, hashed at rest, rotated on every use, with reuse
//! detection over a `family_id` lineage.
//!
//! **Grants are bound to the identity, not to the browser session that
//! authorized them** (internal/oauth-as.md §7, decided). `session_id` is
//! recorded for audit and carried in the access token's `sid`, but refresh
//! checks identity state rather than session liveness — otherwise every MCP
//! connection would silently break whenever the 72-hour browser session it
//! was born from expired, which is not a security property, just an outage.
//! The first refresh token is the exception: it needs that session unrevoked.
//! It also needs the code it is issued for to be still on record, which every
//! revocation removes.
//! Explicit revocation still cascades: `revoke_all_sessions` ("log this
//! person out everywhere"), setting a new password, disconnecting the app,
//! and revoking the client all kill the grant.

use chrono::{Duration, Utc};
use crate::db::ToDb;
use diesel::prelude::*;
use diesel_async::scoped_futures::ScopedFutureExt;
use diesel_async::{RunQueryDsl};
use uuid::Uuid;

use super::{now, RefreshGrant, ResourceSource};
use crate::db::{Backend, DbConn};
use crate::models::{NewOauthRefreshToken, OauthRefreshTokenRow};
use crate::schema::{
    identity, oauth_authorization_code, oauth_client, oauth_consent, oauth_refresh_token, session,
};
use crate::types::*;
use crate::Engine;

/// The new token from a rotation, plus the grant it carries forward.
#[derive(Debug)]
#[non_exhaustive]
pub struct RotatedRefresh {
    pub token: RefreshToken,
    pub grant: RefreshGrant,
    /// Whether `email` in the grant is the identity scope
    /// ([`super::is_identity_scope`]), read under the registration's lock.
    pub email_is_identity_scope: bool,
}

/// How a rotation transaction ended. Anything but an `Err` commits: an
/// ineligible client's grant revocation must survive, so it is not reported
/// as an error from inside the transaction. A replay has written nothing; its
/// family is ended next, under a lock this transaction cannot take.
enum Rotation {
    Rotated(RotatedRefresh),
    Replayed { family_id: Uuid, identity_id: Uuid },
    Ineligible,
}

impl Engine {
    /// Issues the first refresh token of a new grant (a fresh `family_id`).
    ///
    /// Eligibility and scopes are checked again under a shared lock on the
    /// registration, in the transaction that writes the token (see
    /// `lifecycle`): `Forbidden` if the client may no longer use it,
    /// `ScopeNotGranted` if it no longer offers a scope of the grant,
    /// `InvalidToken` if it is gone. What authorized the grant is checked in
    /// the same way, and `InvalidToken` is returned if the identity is
    /// disabled, the session was revoked since (its expiry does not matter,
    /// here or later), or the client needs a consent and has none.
    ///
    /// To redeem an authorization code use
    /// [`Engine::issue_refresh_token_for_code`], which also notices access
    /// that was ended and granted again in between.
    pub async fn issue_refresh_token(
        &self,
        grant: &RefreshGrant,
        ttl: std::time::Duration,
    ) -> Result<RefreshToken, AuthError> {
        self.issue_first_refresh_token(grant, None, ttl).await
    }

    /// [`Engine::issue_refresh_token`] for a grant that
    /// [`Engine::consume_authorization_code`] returned for `code`.
    /// Disconnecting the app, ending all of the identity's access and
    /// disabling it remove its codes, redeemed ones included, so
    /// `InvalidToken` also means one of those happened since.
    pub async fn issue_refresh_token_for_code(
        &self,
        code: &AuthorizationCode,
        grant: &RefreshGrant,
        ttl: std::time::Duration,
    ) -> Result<RefreshToken, AuthError> {
        self.issue_first_refresh_token(grant, Some(code.hash()), ttl)
            .await
    }

    async fn issue_first_refresh_token(
        &self,
        grant: &RefreshGrant,
        code_hash: Option<Vec<u8>>,
        ttl: std::time::Duration,
    ) -> Result<RefreshToken, AuthError> {
        let policy = self.eligibility_policy();
        let mut conn = self.conn().await?;
        crate::db::transaction::<_, AuthError, _>(&mut *conn, |conn| {
            async move {
                super::lifecycle::admit(
                    conn,
                    &grant.client_id,
                    grant.registration_id,
                    &grant.scopes,
                    policy,
                )
                .await
                // The registration went away under the grant; so did it.
                .map_err(|e| match e {
                    AuthError::NotFound => AuthError::InvalidToken,
                    other => other,
                })?;
                lock_grant_owner(conn, *grant.identity_id.as_uuid()).await?;
                check_authorization(conn, grant).await?;
                if let Some(code_hash) = code_hash {
                    oauth_authorization_code::table
                        .find(code_hash)
                        .filter(oauth_authorization_code::client_id.eq(&grant.client_id))
                        .filter(
                            oauth_authorization_code::identity_id
                                .eq(grant.identity_id.as_uuid().db()),
                        )
                        .select(oauth_authorization_code::issued_at)
                        .first::<chrono::DateTime<Utc>>(conn)
                        .await
                        .optional()?
                        .ok_or(AuthError::InvalidToken)?;
                }
                insert_refresh_token(conn, grant, None, ttl).await
            }
            .scope_boxed()
        })
        .await
    }

    /// Rotates a refresh token: the presented token is consumed and a
    /// successor is minted in the same family, atomically.
    ///
    /// Presenting a token that was already consumed revokes the entire
    /// family. That is the standard response to a stolen refresh token: the
    /// thief and the legitimate client cannot both be holding the newest
    /// token, so a second use of an old one means one of them is replaying,
    /// and the safe move is to end the grant and make the user re-authorize.
    ///
    /// `requested_scopes`, when given, must be a subset of what the grant
    /// carries (RFC 6749 §6) and retain `openid` for UserInfo. This is
    /// checked here, inside the transaction and *before* `consumed_at` is
    /// set, so a client that asks for a scope it never held is refused with
    /// its token intact — rejecting it after rotation would burn a valid
    /// token and strand the grant over what is only ever a client-side bug.
    /// The returned grant still carries the full scope set: narrowing shapes
    /// the access token, never the lineage.
    ///
    /// `requested_resource`, when given, must be the canonical URI the grant
    /// was issued for (RFC 8707 §2.2); anything else is `TargetNotGranted`,
    /// refused before rotation for the same reason.
    ///
    /// Eligibility is evaluated here, under a shared lock on the registration
    /// and in the transaction that spends the token and writes its successor
    /// (see `lifecycle`). A client the registration no longer admits gets
    /// `Forbidden` and loses every grant it holds there; the presented token
    /// is not spent. A deleted registration is `InvalidToken`.
    pub async fn rotate_refresh_token(
        &self,
        token: &RefreshToken,
        client_id: &str,
        ttl: std::time::Duration,
        requested_scopes: Option<&[String]>,
        requested_resource: Option<&str>,
    ) -> Result<RotatedRefresh, AuthError> {
        let token_hash = token.hash();
        let requested_resource = requested_resource.map(str::to_string);
        let client_id = client_id.to_string();
        let owner = client_id.clone();
        let requested_scopes = requested_scopes.map(<[String]>::to_vec);
        let policy = self.eligibility_policy();
        let mut conn = self.conn().await?;

        let outcome = crate::db::transaction::<_, AuthError, _>(&mut *conn, |conn| {
                async move {
                    // The registration is locked before the token row, never
                    // after: see `lifecycle` for why the order matters.
                    let (registration_id, owner_id, token_scopes): (Uuid, Uuid, Vec<String>) = oauth_refresh_token::table
                        .find(&token_hash)
                        .select((
                            oauth_refresh_token::registration_id,
                            oauth_refresh_token::identity_id,
                            oauth_refresh_token::scopes,
                        ))
                        .first(conn)
                        .await
                        .map_err(|e| match e {
                            diesel::result::Error::NotFound => AuthError::InvalidToken,
                            other => AuthError::Internal(other.into()),
                        })?;
                    // A registration deleted since the read took its tokens
                    // with it.
                    let admitted =
                        match super::lifecycle::admit(conn, &client_id, registration_id, &token_scopes, policy).await {
                            Ok(resource) => Some(resource),
                            Err(AuthError::Forbidden) => None,
                            Err(AuthError::NotFound) => return Err(AuthError::InvalidToken),
                            Err(other) => return Err(other),
                        };

                    // Whoever revokes the identity's tokens under its lock
                    // either sees the successor written below or is seen here.
                    lock_grant_owner(conn, owner_id).await?;

                    let row: OauthRefreshTokenRow = crate::db::lock!(for_update, oauth_refresh_token::table
                        .find(&token_hash)
                        .select(OauthRefreshTokenRow::as_select())
                        )
                        .first(conn)
                        .await
                        .map_err(|e| match e {
                            diesel::result::Error::NotFound => AuthError::InvalidToken,
                            other => AuthError::Internal(other.into()),
                        })?;

                    if row.consumed_at.is_some() {
                        // Reuse. The caller ends the family: that takes the
                        // owner's lock exclusively, and two replays upgrading
                        // the shared one held here would deadlock.
                        return Ok(Rotation::Replayed {
                            family_id: row.family_id,
                            identity_id: row.identity_id,
                        });
                    }

                    if row.client_id != client_id
                        || row.revoked_at.is_some()
                        || row.expires_at < Utc::now()
                    {
                        return Err(AuthError::InvalidToken);
                    }

                    let Some(resource) = admitted else {
                        // The client may no longer use the registration at
                        // all, so every grant it holds there ends, not only
                        // this family: eligibility is per (client,
                        // registration). Committed, not rolled back.
                        revoke_client_grants(conn, &client_id, registration_id).await?;
                        return Ok(Rotation::Ineligible);
                    };

                    // Before the token is spent, not after.
                    if let Some(requested) = &requested_scopes
                        && (!requested.iter().all(|s| row.scopes.contains(s))
                            || (resource.registration_source == ResourceSource::UserInfo
                                && !super::is_sign_in(requested)))
                    {
                        return Err(AuthError::ScopeNotGranted);
                    }
                    // RFC 8707 §2.2: a refresh may name the audience it is
                    // for, but only the one the grant was issued for.
                    if let Some(requested) = &requested_resource
                        && *requested != row.resource_uri
                    {
                        return Err(AuthError::TargetNotGranted);
                    }

                    diesel::update(oauth_refresh_token::table.find(&token_hash))
                        .set(oauth_refresh_token::consumed_at.eq(Utc::now()))
                        .execute(conn)
                        .await
                        .map_err(|e| AuthError::Internal(e.into()))?;

                    let grant = RefreshGrant {
                        client_id: row.client_id,
                        identity_id: IdentityId::from_uuid(row.identity_id),
                        session_id: row.session_id,
                        registration_id: row.registration_id,
                        resource_uri: row.resource_uri,
                        scopes: row.scopes,
                        family_id: row.family_id,
                    };
                    // The successor is written under the same registration
                    // lock as the check above, so a policy change either
                    // sees it (and ends it) or is seen by it.
                    let successor =
                        insert_refresh_token(conn, &grant, Some(token_hash.clone()), ttl).await?;
                    Ok(Rotation::Rotated(RotatedRefresh {
                        token: successor,
                        grant,
                        email_is_identity_scope: super::is_identity_scope(
                            super::EMAIL_SCOPE,
                            &resource,
                        ),
                    }))
                }
                .scope_boxed()
            })
            .await?;

        match outcome {
            Rotation::Rotated(rotated) => Ok(rotated),
            Rotation::Ineligible => Err(AuthError::Forbidden),
            Rotation::Replayed {
                family_id,
                identity_id,
            } => {
                end_family(&mut conn, identity_id, family_id).await?;
                tracing::warn!(
                    %family_id,
                    client_id = %owner,
                    "an already-consumed refresh token was replayed; the grant was revoked"
                );
                Err(AuthError::InvalidToken)
            }
        }
    }

    /// Ends every grant a client holds at one registration, across all
    /// families and identities. For when the client stops being eligible for
    /// the resource: eligibility is per (client, registration), and
    /// `oauth_grant_is_live` looks across families, so revoking only the
    /// family that happened to refresh would leave the others live.
    pub async fn revoke_oauth_grants_for_registration(
        &self,
        client_id: &str,
        registration_id: Uuid,
    ) -> Result<u64, AuthError> {
        let mut conn = self.conn().await?;
        revoke_client_grants(&mut conn, client_id, registration_id).await
    }

    /// RFC 7009 revocation. Takes down the whole family, not just the token
    /// presented: a client asking to revoke means the grant is over.
    pub async fn revoke_refresh_token(
        &self,
        token: &RefreshToken,
        client_id: &str,
    ) -> Result<(), AuthError> {
        let mut conn = self.conn().await?;
        let row: Option<OauthRefreshTokenRow> = oauth_refresh_token::table
            .find(token.hash())
            .select(OauthRefreshTokenRow::as_select())
            .first(&mut conn)
            .await
            .optional()
            .map_err(|e| AuthError::Internal(e.into()))?;

        // RFC 7009 §2.2: an unknown token is a successful revocation. Saying
        // otherwise turns the endpoint into a token oracle.
        let Some(row) = row else { return Ok(()) };
        if row.client_id != client_id {
            return Ok(());
        }

        end_family(&mut conn, row.identity_id, row.family_id).await
    }

    /// Cascade for `revoke_all_sessions` — "log this person out everywhere"
    /// would be a lie if their connected apps kept refreshing.
    pub async fn revoke_refresh_tokens_for_identity(
        &self,
        identity_id: IdentityId,
    ) -> Result<u64, AuthError> {
        let mut conn = self.conn().await?;
        revoke_identity_tokens(&mut conn, *identity_id.as_uuid()).await
    }

    /// Does this client hold any live grant from this identity at this
    /// registration? For one particular access token ask
    /// [`Engine::access_token_is_live`].
    pub async fn oauth_grant_is_live(
        &self,
        client_id: &str,
        identity_id: IdentityId,
        registration_id: Uuid,
    ) -> Result<bool, AuthError> {
        let mut conn = self.conn().await?;
        live_grant_exists(&mut conn, client_id, identity_id, |unrevoked| {
            unrevoked.filter(oauth_refresh_token::registration_id.eq(registration_id.db()))
        })
        .await
    }

    /// Is the grant behind an already-issued access token still live?
    ///
    /// This is what makes introspection authoritative for a resource server
    /// that cannot tolerate the access-token TTL as a revocation window. A
    /// grant is live when the identity is active, the client is live, consent
    /// (where consent applies) stands, and its refresh family has not been
    /// revoked, the last being what every cascade above actually writes.
    ///
    /// One query, on the family index when the token names its grant.
    pub async fn access_token_is_live(
        &self,
        token: &super::AccessTokenGrant<'_>,
    ) -> Result<bool, AuthError> {
        let mut conn = self.conn().await?;
        live_grant_exists(&mut conn, token.client_id, token.identity_id, |unrevoked| {
            let unrevoked = unrevoked
                .filter(oauth_refresh_token::resource_uri.eq(token.audience.to_string()))
                .filter(oauth_refresh_token::session_id.eq(token.session_id.db()));
            match token.grant_id {
                Some(id) => unrevoked.filter(oauth_refresh_token::family_id.eq(id.db())),
                None => unrevoked,
            }
        })
        .await
    }

    /// Keep each grant record through both the refresh replay grace period
    /// and the lifetime of the access token issued alongside it. Pass the
    /// longest access TTL still in circulation, as for OAuth maintenance.
    pub async fn gc_expired_refresh_tokens(
        &self,
        access_ttl: std::time::Duration,
    ) -> Result<u64, AuthError> {
        let now = Utc::now();
        let Some(access_cutoff) = Duration::from_std(access_ttl)
            .ok()
            .and_then(|ttl| now.checked_sub_signed(ttl))
        else {
            return Err(AuthError::Internal(anyhow::anyhow!("access ttl out of range")));
        };
        let mut conn = self.conn().await?;
        let deleted = diesel::delete(
            oauth_refresh_token::table
                .filter(oauth_refresh_token::expires_at.lt(now - Duration::days(7)))
                .filter(oauth_refresh_token::issued_at.lt(access_cutoff)),
        )
        .execute(&mut conn)
        .await
        .map_err(|e| AuthError::Internal(e.into()))?;
        Ok(deleted as u64)
    }
}

type Unrevoked = oauth_refresh_token::BoxedQuery<'static, Backend>;

/// Whether an unrevoked refresh token of this client and identity, narrowed
/// by `narrow`, belongs to a live grant. An expired one counts: what it was
/// exchanged for may not have expired yet.
async fn live_grant_exists(
    conn: &mut DbConn,
    client_id: &str,
    identity_id: IdentityId,
    narrow: impl FnOnce(Unrevoked) -> Unrevoked,
) -> Result<bool, AuthError> {
    use diesel::dsl::{exists, not};
    let identity_id = identity_id.as_uuid().db();
    let unrevoked = oauth_refresh_token::table
        .filter(oauth_refresh_token::client_id.eq(client_id.to_string()))
        .filter(oauth_refresh_token::identity_id.eq(identity_id))
        .filter(oauth_refresh_token::revoked_at.is_null())
        // A first-party client has no consent row by design, so its absence
        // does not matter, only one that was revoked.
        .filter(not(exists(
            oauth_consent::table
                .filter(oauth_consent::client_id.eq(oauth_refresh_token::client_id))
                .filter(oauth_consent::identity_id.eq(oauth_refresh_token::identity_id))
                .filter(oauth_consent::registration_id.eq(oauth_refresh_token::registration_id))
                .filter(oauth_consent::revoked_at.is_not_null()),
        )))
        .into_boxed();
    Ok(diesel::select(
        exists(
            identity::table
                .find(identity_id)
                .filter(identity::state.eq(IdentityState::Active.to_string())),
        )
        .and(exists(
            oauth_client::table
                .find(client_id)
                .filter(oauth_client::revoked_at.is_null()),
        ))
        .and(exists(narrow(unrevoked))),
    )
    .get_result(conn)
    .await?)
}

/// Taken before the token row; see `crate::identity::lock_identity`.
async fn lock_grant_owner(conn: &mut DbConn, identity_id: Uuid) -> Result<(), AuthError> {
    crate::identity::lock_identity_shared(conn, identity_id)
        .await
        .map_err(|e| match e {
            AuthError::NotFound => AuthError::InvalidToken,
            other => other,
        })
}

/// Whether what authorized a new grant still stands: an active identity, an
/// unrevoked session and, unless the client is first-party, a consent. Call
/// after [`lock_grant_owner`], whose lock everything that ends these takes too.
///
/// The consent only has to exist. Its scopes are those of the latest approval,
/// which can differ from the ones approved for a code issued just before it.
async fn check_authorization(conn: &mut DbConn, grant: &RefreshGrant) -> Result<(), AuthError> {
    let identity_id = grant.identity_id.as_uuid().db();
    session::table
        .inner_join(identity::table)
        .filter(session::id.eq(grant.session_id.db()))
        .filter(session::revoked_at.is_null())
        .filter(identity::id.eq(identity_id))
        .filter(identity::state.eq(IdentityState::Active.to_string()))
        .select(session::id)
        .first::<Uuid>(conn)
        .await
        .optional()?
        .ok_or(AuthError::InvalidToken)?;
    let first_party: bool = oauth_client::table
        .find(&grant.client_id)
        .select(oauth_client::first_party)
        .first(conn)
        .await?;
    if !first_party {
        oauth_consent::table
            .find((&grant.client_id, identity_id, grant.registration_id.db()))
            .filter(oauth_consent::revoked_at.is_null())
            .select(oauth_consent::granted_at)
            .first::<chrono::DateTime<Utc>>(conn)
            .await
            .optional()?
            .ok_or(AuthError::InvalidToken)?;
    }
    Ok(())
}

async fn insert_refresh_token(
    conn: &mut DbConn,
    grant: &RefreshGrant,
    parent_hash: Option<Vec<u8>>,
    ttl: std::time::Duration,
) -> Result<RefreshToken, AuthError> {
    let token = RefreshToken::generate();
    let issued_at = now();
    let expires_at = issued_at
        + Duration::from_std(ttl)
            .map_err(|e| AuthError::Internal(anyhow::anyhow!("refresh ttl out of range: {e}")))?;

    diesel::insert_into(oauth_refresh_token::table)
        .values(NewOauthRefreshToken {
            token_hash: token.hash(),
            client_id: &grant.client_id,
            identity_id: *grant.identity_id.as_uuid(),
            session_id: grant.session_id,
            registration_id: grant.registration_id,
            resource_uri: &grant.resource_uri,
            scopes: grant.scopes.clone(),
            family_id: grant.family_id,
            parent_hash,
            issued_at,
            expires_at,
        })
        .execute(conn)
        .await
        .map_err(|e| match super::stale_registration(e) {
            // The registration went away under a live grant; the grant went
            // with it.
            AuthError::NotFound => AuthError::InvalidToken,
            other => other,
        })?;

    Ok(token)
}

async fn revoke_client_grants(
    conn: &mut DbConn,
    client_id: &str,
    registration_id: Uuid,
) -> Result<u64, AuthError> {
    let affected = diesel::update(
        oauth_refresh_token::table
            .filter(oauth_refresh_token::client_id.eq(client_id))
            .filter(oauth_refresh_token::registration_id.eq(registration_id.db()))
            .filter(oauth_refresh_token::revoked_at.is_null()),
    )
    .set(oauth_refresh_token::revoked_at.eq(Utc::now()))
    .execute(conn)
    .await
    .map_err(|e| AuthError::Internal(e.into()))?;
    Ok(affected as u64)
}

/// Revokes a refresh family under its owner's lock, so that it includes the
/// token a rotation in progress is about to write.
async fn end_family(
    conn: &mut DbConn,
    identity_id: Uuid,
    family_id: Uuid,
) -> Result<(), AuthError> {
    crate::db::transaction(conn, |conn| {
        async move {
            match crate::identity::lock_identity(conn, identity_id).await {
                Ok(()) => revoke_family(conn, family_id).await,
                // The identity is gone, and its tokens with it.
                Err(AuthError::NotFound) => Ok(()),
                Err(e) => Err(e),
            }
        }
        .scope_boxed()
    })
    .await
}

async fn revoke_family(
    conn: &mut DbConn,
    family_id: Uuid,
) -> Result<(), AuthError> {
    diesel::update(
        oauth_refresh_token::table
            .filter(oauth_refresh_token::family_id.eq(family_id.db()))
            .filter(oauth_refresh_token::revoked_at.is_null()),
    )
    .set(oauth_refresh_token::revoked_at.eq(Utc::now()))
    .execute(conn)
    .await
    .map_err(|e| AuthError::Internal(e.into()))?;
    Ok(())
}

pub(crate) async fn revoke_identity_tokens(
    conn: &mut DbConn,
    identity_id: Uuid,
) -> Result<u64, AuthError> {
    let affected = diesel::update(
        oauth_refresh_token::table
            .filter(oauth_refresh_token::identity_id.eq(identity_id.db()))
            .filter(oauth_refresh_token::revoked_at.is_null()),
    )
    .set(oauth_refresh_token::revoked_at.eq(Utc::now()))
    .execute(conn)
    .await
    .map_err(|e| AuthError::Internal(e.into()))?;
    Ok(affected as u64)
}
