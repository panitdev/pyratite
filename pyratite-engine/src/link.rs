//! Identity links: the one way an external provider attaches to an identity.
//!
//! There is deliberately no "register through a provider" path parallel to
//! [`Engine::create_identity_and_session`]. Registration through a provider is
//! identity-creation *composed with* a link, and composing it here — inside
//! one transaction — is what makes [`Engine::authenticate_by_link`] safe to
//! call from an OAuth callback, which never knows in advance whether it is
//! looking at a signup or a returning user.

use chrono::Utc;
use crate::DirectCaller;
use serde_json::json;
use crate::db::ToDb;
use diesel::prelude::*;
use diesel_async::scoped_futures::ScopedFutureExt;
use diesel_async::{RunQueryDsl};

use crate::db::DbConn;
use crate::identity::insert_identity;
use crate::models::{IdentityLinkRow, NewIdentityLink};
use crate::schema::identity_link;
use crate::session::mint_session_conn;
use crate::types::*;
use crate::Engine;

impl Engine {
    /// Resolve `(provider, subject)` to a session, creating the identity on
    /// first sight. This is the whole external-auth entry point.
    ///
    /// **Only a verified link authenticates.** An unverified row is a pending
    /// claim — someone typed an address into account settings and nobody has
    /// proven control of it yet — so it resolves to `NotFound` here rather
    /// than to a session. Pyratite cannot itself verify an external account; the
    /// caller asserts proof of control by holding the grant that reaches this
    /// method, and links minted through it are verified by construction.
    ///
    /// Concurrency: two callbacks for the same new subject can both miss the
    /// lookup. One wins the primary key and the other takes the conflict
    /// branch, re-resolves, and returns the same identity — so a double-click
    /// through an OAuth callback produces one identity, not two or an error.
    pub async fn authenticate_by_link(
        &self,
        provider: &str,
        subject: &str,
        seed: &LinkSeed,
    ) -> Result<LinkAuth, AuthError> {
        self.authenticate_by_link_as(None, provider, subject, seed)
            .await
    }

    async fn authenticate_by_link_as(
        &self,
        caller: Option<DirectCaller>,
        provider: &str,
        subject: &str,
        seed: &LinkSeed,
    ) -> Result<LinkAuth, AuthError> {
        if let Some(issued) = self
            .authenticate_existing_link_as(caller, provider, subject)
            .await?
        {
            return Ok(LinkAuth::new(issued, false));
        }

        match self
            .create_identity_with_link(caller, provider, subject, seed)
            .await
        {
            Ok(issued) => Ok(LinkAuth::new(issued, true)),
            // Lost the race for this subject. Note the arm is keyed on the
            // link's own field: `insert_identity` reports a username clash as
            // `UsernameTaken`, which must surface to the caller (they need to
            // pick another username) rather than trigger a re-resolve that
            // would find nothing and report a misleading `NotFound`.
            Err(AuthError::Validation(ValidationError::Field {
                field: LINK_CONFLICT_FIELD,
                ..
            })) => match self
                .authenticate_existing_link_as(caller, provider, subject)
                .await?
            {
                Some(issued) => Ok(LinkAuth::new(issued, false)),
                // It went to an unverified link, which this one replaces.
                None => self
                    .create_identity_with_link(caller, provider, subject, seed)
                    .await
                    .map(|issued| LinkAuth::new(issued, true)),
            },
            Err(other) => Err(other),
        }
    }

    /// The returning-login half of [`Engine::authenticate_by_link`]: a session
    /// for the identity behind a verified link, or `None` when there is no
    /// such link. A caller that must resolve a seed before it can sign anyone
    /// up checks this first, so a returning login never depends on the seed.
    pub async fn authenticate_existing_link(
        &self,
        provider: &str,
        subject: &str,
    ) -> Result<Option<IssuedSession>, AuthError> {
        self.authenticate_existing_link_as(None, provider, subject)
            .await
    }

    async fn authenticate_existing_link_as(
        &self,
        caller: Option<DirectCaller>,
        provider: &str,
        subject: &str,
    ) -> Result<Option<IssuedSession>, AuthError> {
        let ttl = self.session_ttl;
        crate::db::transaction(&mut *self.conn().await?, |conn| {
            async move {
                let Some(id) = crate::db::lock!(
                    for_share,
                    identity_link::table
                        .find((provider, subject))
                        .filter(identity_link::verified_at.is_not_null())
                        .select(identity_link::identity_id)
                )
                .first::<uuid::Uuid>(conn)
                .await
                .optional()?
                else {
                    return Ok(None);
                };
                crate::identity::lock_identity_shared(conn, id).await?;
                let identity =
                    crate::identity::get_identity_conn(conn, IdentityId::from_uuid(id)).await?;
                if identity.state == IdentityState::Disabled {
                    return Err(AuthError::IdentityDisabled);
                }
                issue_link_session(conn, caller, identity, provider, false, ttl)
                    .await
                    .map(Some)
            }
            .scope_boxed()
        })
        .await
    }

    /// [`Engine::authenticate_by_link`] for a seed that names the new identity
    /// by sign-in identifier, resolved only on a signup.
    pub async fn authenticate_by_link_identifier(
        &self,
        provider: &str,
        subject: &str,
        identifier: &str,
        display_name: &str,
        bare_identifier_directory: Option<uuid::Uuid>,
    ) -> Result<LinkAuth, AuthError> {
        self.authenticate_by_link_identifier_as(
            None,
            provider,
            subject,
            identifier,
            display_name,
            bare_identifier_directory,
        )
        .await
    }

    /// Like [`Self::authenticate_by_link_identifier`], recording the caller in the same transaction when supplied.
    pub async fn authenticate_by_link_identifier_as(
        &self,
        caller: Option<DirectCaller>,
        provider: &str,
        subject: &str,
        identifier: &str,
        display_name: &str,
        bare_identifier_directory: Option<uuid::Uuid>,
    ) -> Result<LinkAuth, AuthError> {
        if let Some(issued) = self
            .authenticate_existing_link_as(caller, provider, subject)
            .await?
        {
            return Ok(LinkAuth::new(issued, false));
        }
        let (directory_id, username) = self
            .resolve_registration_identifier(identifier, bare_identifier_directory)
            .await?
            .ok_or(AuthError::NotFound)?;
        let seed = LinkSeed {
            directory_id,
            username,
            display_name: display_name.to_string(),
        };
        self.authenticate_by_link_as(caller, provider, subject, &seed)
            .await
    }

    /// Attach a link to an existing identity, or confirm one already attached
    /// to it.
    ///
    /// Re-attaching the same `(provider, subject)` to the same identity is
    /// idempotent and refreshes `verified_at`, which is how a pending email
    /// claim becomes a usable one once its confirmation token comes back.
    /// Without `verified` it leaves a link that is already verified as it is.
    ///
    /// Attaching a subject already linked to a *different* identity fails:
    /// silently moving it would hand the second identity a login for the
    /// first. The exception is an unverified link, which authenticates nobody:
    /// a verified one replaces it. The other identity loses that pending link
    /// and nothing else; its sessions stay valid.
    pub async fn link_identity(
        &self,
        identity_id: IdentityId,
        provider: &str,
        subject: &str,
        verified: bool,
    ) -> Result<IdentityLink, AuthError> {
        self.link_identity_as(None, identity_id, provider, subject, verified)
            .await
    }

    /// Like [`Self::link_identity`], recording the caller in the same transaction when supplied.
    pub async fn link_identity_as(
        &self,
        caller: Option<DirectCaller>,
        identity_id: IdentityId,
        provider: &str,
        subject: &str,
        verified: bool,
    ) -> Result<IdentityLink, AuthError> {
        let mut conn = self.conn().await?;

        // A unique conflict aborts the PostgreSQL transaction. Retry once
        // in a fresh transaction to distinguish a concurrent insert from
        // a link that really belongs to another identity.
        let mut retry = true;
        loop {
            let result = crate::db::transaction(&mut *conn, |conn| {
                async move {
                    let link = insert_link(conn, identity_id, provider, subject, verified).await?;
                    let subject = json!({
                        "provider": provider,
                        "subject": subject,
                        "verified": link.is_verified(),
                    });
                    DirectCaller::record(caller, conn, identity_id, "link_identity", subject, None)
                        .await?;
                    Ok(link)
                }
                .scope_boxed()
            })
            .await;
            match result {
                Err(AuthError::Validation(ValidationError::Field {
                    field: LINK_CONFLICT_FIELD,
                    ..
                })) if retry => retry = false,
                other => return other,
            }
        }
    }

    /// Every link on an identity — "which accounts are connected to mine?".
    pub async fn identity_links(
        &self,
        identity_id: IdentityId,
    ) -> Result<Vec<IdentityLink>, AuthError> {
        let mut conn = self.conn().await?;

        let rows: Vec<IdentityLinkRow> = identity_link::table
            .filter(identity_link::identity_id.eq(identity_id.as_uuid().db()))
            .order(identity_link::linked_at.asc())
            .select(IdentityLinkRow::as_select())
            .load(&mut conn)
            .await
            .map_err(|e| AuthError::Internal(e.into()))?;

        Ok(rows.into_iter().map(row_to_link).collect())
    }

    /// Detach a link. Scoped to `identity_id` on purpose: the primary key
    /// alone would let a caller detach someone else's link, and unlinking is
    /// a routine enough action ("disconnect Google") that the check belongs
    /// here rather than in every call site.
    pub async fn unlink_identity(
        &self,
        identity_id: IdentityId,
        provider: &str,
        subject: &str,
    ) -> Result<(), AuthError> {
        self.unlink_identity_as(None, identity_id, provider, subject)
            .await
    }

    /// Like [`Self::unlink_identity`], recording the caller in the same transaction when supplied.
    pub async fn unlink_identity_as(
        &self,
        caller: Option<DirectCaller>,
        identity_id: IdentityId,
        provider: &str,
        subject: &str,
    ) -> Result<(), AuthError> {
        let mut conn = self.conn().await?;

        crate::db::transaction(&mut *conn, |conn| {
            async move {
                let affected = diesel::delete(
                    identity_link::table
                        .find((provider, subject))
                        .filter(identity_link::identity_id.eq(identity_id.as_uuid().db())),
                )
                .execute(conn)
                .await?;
                if affected == 0 {
                    return Err(AuthError::NotFound);
                }
                DirectCaller::record(
                    caller,
                    conn,
                    identity_id,
                    "unlink_identity",
                    json!({"provider": provider, "subject": subject}),
                    None,
                )
                .await
            }
            .scope_boxed()
        })
        .await
    }

    /// The identity behind a *verified* link, or `None`. Unverified links are
    /// invisible here by design — see [`Engine::authenticate_by_link`].
    ///
    /// This is also the lookup a recovery flow wants: resolve
    /// `("email", address)` to the identity that proved control of it, then
    /// issue whatever reset the caller implements.
    pub async fn resolve_verified_link(
        &self,
        provider: &str,
        subject: &str,
    ) -> Result<Option<Identity>, AuthError> {
        let mut conn = self.conn().await?;

        let row: Option<IdentityLinkRow> = identity_link::table
            .find((provider, subject))
            .filter(identity_link::verified_at.is_not_null())
            .select(IdentityLinkRow::as_select())
            .first(&mut conn)
            .await
            .optional()
            .map_err(|e| AuthError::Internal(e.into()))?;

        let Some(row) = row else {
            return Ok(None);
        };

        self.get_identity(IdentityId::from_uuid(row.identity_id))
            .await
            .map(Some)
    }

    /// Identity + link + session, or none of them.
    async fn create_identity_with_link(
        &self,
        caller: Option<DirectCaller>,
        provider: &str,
        subject: &str,
        seed: &LinkSeed,
    ) -> Result<IssuedSession, AuthError> {
        let ttl = self.session_ttl;
        let directory_id = seed.directory_id;
        let mut conn = self.conn().await?;

        crate::db::transaction::<_, AuthError, _>(&mut *conn, |conn| {
            async move {
                let identity = insert_identity(conn, directory_id, &seed.username, &seed.display_name).await?;
                insert_link(conn, identity.id, provider, subject, true).await?;
                issue_link_session(conn, caller, identity, provider, true, ttl).await
            }
            .scope_boxed()
        })
        .await
    }
}

async fn issue_link_session(
    conn: &mut DbConn,
    caller: Option<DirectCaller>,
    identity: Identity,
    provider: &str,
    created: bool,
    ttl: std::time::Duration,
) -> Result<IssuedSession, AuthError> {
    let issued = mint_session_conn(conn, identity, AuthMethod::External, ttl).await?;
    let action = if created {
        "register_by_link"
    } else {
        "authenticate_by_link"
    };
    DirectCaller::record(
        caller,
        conn,
        issued.session.identity.id,
        action,
        json!({"session_id": issued.session.id, "provider": provider}),
        None,
    )
    .await?;
    Ok(issued)
}

/// The `field` an already-linked-elsewhere conflict reports under. Matched on
/// in `authenticate_by_link` to tell a lost race apart from a username clash.
pub(crate) const LINK_CONFLICT_FIELD: &str = "identity_link";

/// Attach or confirm, scoped to the owner.
///
/// The existing row is read *before* the insert rather than through
/// `ON CONFLICT`, because this runs inside `create_identity_with_link`'s
/// transaction: a unique violation aborts a Postgres transaction, and any
/// query issued afterwards to inspect the conflict would fail too. Reading
/// first keeps the conflict branch query-free, so the error can propagate out
/// of the transaction intact.
///
/// That leaves the narrow window where two callers both read nothing and both
/// insert. One takes the unique violation and is reported as a conflict, which
/// is exactly what the callers above want: `authenticate_by_link` re-resolves
/// the winner's link, and `link_identity` re-runs this function so the read
/// branch can decide idempotent-confirm versus genuine conflict.
pub(crate) async fn insert_link(
    conn: &mut DbConn,
    identity_id: IdentityId,
    provider: &str,
    subject: &str,
    verified: bool,
) -> Result<IdentityLink, AuthError> {
    let now = Utc::now();
    let verified_at = verified.then_some(now);

    let existing: Option<IdentityLinkRow> = identity_link::table
        .find((provider, subject))
        .select(IdentityLinkRow::as_select())
        .first(conn)
        .await
        .optional()
        .map_err(|e| AuthError::Internal(e.into()))?;

    if let Some(row) = existing {
        let own = row.identity_id == *identity_id.as_uuid();
        if own && !verified {
            return Ok(row_to_link(row));
        }
        // Re-linking a subject already bound elsewhere would hand this
        // identity a login for that one, unless nobody could sign in by it.
        if !own && (!verified || row.verified_at.is_some()) {
            return Err(link_conflict());
        }

        // It may have been verified or replaced since the read.
        let updated: Option<IdentityLinkRow> = diesel::update(
            identity_link::table
                .find((provider, subject))
                .filter(identity_link::identity_id.eq(row.identity_id.db()))
                .filter(
                    identity_link::verified_at
                        .is_null()
                        .or(identity_link::identity_id.eq(identity_id.as_uuid().db())),
                ),
        )
        .set((
            identity_link::identity_id.eq(identity_id.as_uuid().db()),
            identity_link::verified_at.eq(verified_at),
            identity_link::linked_at.eq(if own { row.linked_at } else { now }),
        ))
        .returning(IdentityLinkRow::as_returning())
        .get_result(conn)
        .await
        .optional()
        .map_err(link_write_error)?;

        return updated.map(row_to_link).ok_or_else(link_conflict);
    }

    let new = NewIdentityLink {
        provider,
        subject,
        identity_id: *identity_id.as_uuid(),
        verified_at,
        linked_at: now,
    };

    diesel::insert_into(identity_link::table)
        .values(new)
        .execute(conn)
        .await
        .map_err(link_write_error)?;

    Ok(IdentityLink::new(
        provider.to_string(),
        subject.to_string(),
        identity_id,
        verified_at,
        now,
    ))
}

fn link_write_error(error: diesel::result::Error) -> AuthError {
    use diesel::result::{DatabaseErrorKind, Error::DatabaseError};
    match error {
        DatabaseError(DatabaseErrorKind::UniqueViolation, _) => link_conflict(),
        // The only foreign key on this table is identity_id -> identity(id),
        // so a violation means the identity being linked to is not there.
        DatabaseError(DatabaseErrorKind::ForeignKeyViolation, _) => AuthError::NotFound,
        other => AuthError::Internal(other.into()),
    }
}

fn link_conflict() -> AuthError {
    AuthError::Validation(ValidationError::Field {
        field: LINK_CONFLICT_FIELD,
        message: "already linked".into(),
    })
}

fn row_to_link(row: IdentityLinkRow) -> IdentityLink {
    IdentityLink::new(
        row.provider,
        row.subject,
        IdentityId::from_uuid(row.identity_id),
        row.verified_at,
        row.linked_at,
    )
}
