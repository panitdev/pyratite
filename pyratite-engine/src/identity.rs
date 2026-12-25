use crate::DirectCaller;
use serde_json::json;
use chrono::Utc;
use crate::db::ToDb;
use diesel::prelude::*;
use diesel_async::{
    RunQueryDsl, scoped_futures::ScopedFutureExt,
};
use url::Url;
use uuid::Uuid;

use crate::db::DbConn;
use crate::Engine;
use crate::models::{IdentityRow, NewIdentity};
use crate::schema::identity;
use crate::types::*;

impl Engine {
    pub async fn create_identity(
        &self,
        directory_id: Uuid,
        username: &Username,
        display_name: &str,
    ) -> Result<Identity, AuthError> {
        let mut conn = self.conn().await?;
        crate::db::transaction(&mut *conn, |conn| {
            async move { insert_identity(conn, directory_id, username, display_name).await }
                .scope_boxed()
        })
        .await
    }

    /// The installation's only directory, for the CLI's default when
    /// `--directory` is omitted. Errors on a multi-directory installation
    /// rather than choosing an arbitrary tenant; never encode the migration's
    /// seeded UUID in code. Sign-in and registration resolve identifiers
    /// instead.
    pub async fn single_directory_id(&self) -> Result<Uuid, AuthError> {
        let ids = crate::schema::directory::table
            .select(crate::schema::directory::id)
            .limit(2)
            .load::<Uuid>(&mut self.conn().await?)
            .await?;
        match ids.as_slice() {
            [id] => Ok(*id),
            _ => Err(AuthError::Validation(ValidationError::Field {
                field: "directory_id",
                message: "an explicit directory is required".into(),
            })),
        }
    }

    /// Explicit administrative reuse, separate from ordinary creation/signup.
    /// The previous retired row and its address ID remain intact.
    pub async fn reuse_retired_username(
        &self,
        directory_id: Uuid,
        username: &Username,
        display_name: &str,
    ) -> Result<Identity, AuthError> {
        let mut conn = self.conn().await?;
        crate::db::transaction(&mut *conn, |conn| {
            async move {
                insert_identity_with_reuse(conn, directory_id, username, display_name, true).await
            }
            .scope_boxed()
        })
        .await
    }

    pub async fn get_identity(&self, id: IdentityId) -> Result<Identity, AuthError> {
        let mut conn = self.conn().await?;

        get_identity_conn(&mut conn, id).await
    }

    pub async fn get_identity_by_username(
        &self,
        directory_id: Uuid,
        username: &Username,
    ) -> Result<Identity, AuthError> {
        let mut conn = self.conn().await?;

        let row: IdentityRow = identity::table
            .inner_join(crate::schema::address::table)
            .filter(identity::directory_id.eq(directory_id.db()))
            .filter(crate::schema::address::local_part.eq(username.as_str()))
            .select(IdentityRow::as_select())
            .first(&mut conn)
            .await
            .map_err(|e| match e {
                diesel::result::Error::NotFound => AuthError::NotFound,
                other => AuthError::Internal(other.into()),
            })?;

        row_to_identity(row)
    }

    /// Identities in any directory that hold a reserved name
    /// ([`Username::is_reserved`]), oldest first. They keep working; this only
    /// lets an operator review them.
    pub async fn reserved_name_holders(&self) -> Result<Vec<Identity>, AuthError> {
        diesel::define_sql_function!(fn lower(value: crate::db::sql_types::Text) -> crate::db::sql_types::Text);
        let rows: Vec<IdentityRow> = identity::table
            .inner_join(crate::schema::address::table)
            .filter(lower(crate::schema::address::local_part).eq_any(RESERVED_NAMES))
            .order(identity::created_at.asc())
            .select(IdentityRow::as_select())
            .load(&mut self.conn().await?)
            .await?;
        rows.into_iter().map(row_to_identity).collect()
    }

    pub async fn update_profile(
        &self,
        id: IdentityId,
        patch: &ProfilePatch,
    ) -> Result<Identity, AuthError> {
        self.update_profile_as(None, id, patch).await
    }

    /// Like [`Self::update_profile`], recording the caller in the same transaction when supplied.
    pub async fn update_profile_as(
        &self,
        caller: Option<DirectCaller>,
        id: IdentityId,
        patch: &ProfilePatch,
    ) -> Result<Identity, AuthError> {
        if let Some(name) = &patch.display_name {
            validate_display_name(name)?;
        }
        if let Some(Some(url)) = &patch.avatar_url {
            validate_avatar_url(url)?;
        }
        crate::db::transaction(&mut *self.conn().await?, |conn| {
            async move {
                if patch.display_name.is_some() || patch.avatar_url.is_some() {
                    diesel::update(identity::table.find(id.as_uuid().db()))
                        .set((
                            patch
                                .display_name
                                .as_ref()
                                .map(|name| identity::display_name.eq(name)),
                            patch.avatar_url.as_ref().map(|avatar| {
                                identity::avatar_url.eq(avatar.as_ref().map(Url::as_str))
                            }),
                            identity::updated_at.eq(Utc::now()),
                        ))
                        .execute(conn)
                        .await?;
                }
                let identity = get_identity_conn(conn, id).await?;
                DirectCaller::record(
                    caller,
                    conn,
                    id,
                    "update_profile",
                    json!({"identity_id": id}),
                    Some(json!({"fields": patch.fields()})),
                )
                .await?;
                Ok(identity)
            }
            .scope_boxed()
        })
        .await
    }

    /// Disabling an identity also removes its authorization codes and consent
    /// requests, so enabling it again does not bring them back. Its sessions
    /// and refresh tokens are refused while it is disabled; use
    /// [`Engine::revoke_all_sessions`] to end them for good.
    pub async fn set_identity_state(
        &self,
        id: IdentityId,
        state: IdentityState,
    ) -> Result<(), AuthError> {
        self.change_state(id, state, None).await
    }

    /// Operator changes are audited and disabling also permanently ends access.
    pub async fn set_identity_state_as(
        &self,
        actor: crate::audit::AuditActor,
        identity: &Identity,
        state: IdentityState,
    ) -> Result<(), AuthError> {
        self.change_state(identity.id, state, Some((actor, &identity.username)))
            .await
    }

    async fn change_state(
        &self,
        id: IdentityId,
        state: IdentityState,
        operator: Option<(crate::audit::AuditActor, &Username)>,
    ) -> Result<(), AuthError> {
        crate::db::transaction(&mut *self.conn().await?, |conn| {
            async move {
                lock_identity(conn, *id.as_uuid()).await?;
                diesel::update(identity::table.find(id.as_uuid().db()))
                    .set((
                        identity::state.eq(state.to_string()),
                        identity::updated_at.eq(Utc::now()),
                    ))
                    .execute(conn)
                    .await?;
                if let Some((actor, username)) = operator {
                    let action = if state == IdentityState::Disabled {
                        crate::session::revoke_all_conn(conn, *id.as_uuid()).await?;
                        "disable_identity"
                    } else {
                        "enable_identity"
                    };
                    crate::audit::audit_conn(
                        conn,
                        actor,
                        action,
                        json!({"identity_id": id, "username": username.as_str()}),
                        None,
                    )
                    .await?;
                } else if state == IdentityState::Disabled {
                    crate::oauth::remove_pending_grants(conn, *id.as_uuid(), None).await?;
                }
                Ok(())
            }
            .scope_boxed()
        })
        .await
    }
}

pub(crate) async fn get_identity_conn(
    conn: &mut DbConn,
    id: IdentityId,
) -> Result<Identity, AuthError> {
    let row: IdentityRow = identity::table
        .inner_join(crate::schema::address::table)
        .filter(identity::id.eq(id.as_uuid().db()))
        .select(IdentityRow::as_select())
        .first(conn)
        .await
        .map_err(|e| match e {
            diesel::result::Error::NotFound => AuthError::NotFound,
            other => AuthError::Internal(other.into()),
        })?;

    row_to_identity(row)
}

/// Locks an identity so that nothing can be issued to it until the caller's
/// transaction ends; `NotFound` if there is none.
///
/// On PostgreSQL every new session, authorization code and refresh token takes
/// a key-share lock on its identity through its foreign key, so one written
/// concurrently either commits before this returns, where the caller's next
/// statement sees it, or waits for the caller to commit.
///
/// Lock order: login flow or OAuth registration, browser session, identity,
/// then sessions, codes and tokens. Call only inside `crate::db::transaction`,
/// whose write lock stands in for the row lock on SQLite.
pub(crate) async fn lock_identity(conn: &mut DbConn, id: Uuid) -> Result<(), AuthError> {
    crate::db::lock!(
        for_update,
        identity::table.find(id.db()).select(identity::id)
    )
    .first::<Uuid>(conn)
    .await
    .optional()?
    .map(drop)
    .ok_or(AuthError::NotFound)
}

/// The issuing side of [`lock_identity`]: take it before the session, code or
/// token row that authorizes the new one, so that the two sides wait for each
/// other instead of deadlocking.
pub(crate) async fn lock_identity_shared(conn: &mut DbConn, id: Uuid) -> Result<(), AuthError> {
    crate::db::lock!(
        for_share,
        identity::table.find(id.db()).select(identity::id)
    )
    .first::<Uuid>(conn)
    .await
    .optional()?
    .map(drop)
    .ok_or(AuthError::NotFound)
}

/// Connection-taking core of [`Engine::create_identity`], reused inside the
/// atomic `create_identity_and_session` transaction (session.rs) so the
/// identity insert shares one connection/transaction with the rest.
pub(crate) async fn insert_identity(
    conn: &mut DbConn,
    directory_id: Uuid,
    username: &Username,
    display_name: &str,
) -> Result<Identity, AuthError> {
    insert_identity_with_reuse(conn, directory_id, username, display_name, false).await
}

// Call only inside a transaction: lock the directory so policy changes and
// simultaneous creation/reuse cannot race the reservation check.
async fn insert_identity_with_reuse(
    conn: &mut DbConn,
    directory_id: Uuid,
    username: &Username,
    display_name: &str,
    reuse_retired: bool,
) -> Result<Identity, AuthError> {
    validate_display_name(display_name)?;
    use crate::schema::{address, directory};
    // The policy enum as text: PostgreSQL stores a native enum, SQLite text.
    #[cfg(feature = "postgres")]
    const NAME_POLICY_TEXT: &str = "name_policy::text";
    #[cfg(feature = "sqlite")]
    const NAME_POLICY_TEXT: &str = "name_policy";
    let (kind, policy) = crate::db::lock!(for_update, directory::table
        .find(directory_id.db())
        .select((
            directory::kind,
            diesel::dsl::sql::<crate::db::sql_types::Text>(NAME_POLICY_TEXT),
        ))
        )
        .first::<(String, String)>(conn)
        .await?;
    let policy: NamePolicy = policy
        .parse()
        .map_err(|e: String| AuthError::Internal(anyhow::anyhow!(e)))?;
    policy
        .validate(username.as_str())
        .map_err(ValidationError::from)?;
    let states = address::table
        .filter(address::directory_id.eq(directory_id.db()))
        .filter(address::local_part.eq(username.as_str()))
        .select(address::state)
        .load::<String>(conn)
        .await?;
    if reuse_retired {
        if kind != "managed" {
            return Err(AuthError::Forbidden);
        }
        if states.is_empty() {
            return Err(AuthError::NotFound);
        }
        if states.iter().any(|state| state != "retired") {
            return Err(AuthError::UsernameTaken);
        }
    } else if !states.is_empty() {
        return Err(AuthError::UsernameTaken);
    }
    let now = Utc::now();
    let id = IdentityId::new();

    let new = NewIdentity {
        id: *id.as_uuid(),
        directory_id,
        display_name,
        avatar_url: None,
        state: "active",
        created_at: now,
        updated_at: now,
    };

    diesel::insert_into(identity::table)
        .values(new)
        .execute(&mut *conn)
        .await
        .map_err(|e| match e {
            diesel::result::Error::DatabaseError(
                diesel::result::DatabaseErrorKind::UniqueViolation,
                _,
            ) => AuthError::UsernameTaken,
            other => AuthError::Internal(other.into()),
        })?;

    diesel::insert_into(address::table)
        .values((
            address::id.eq(Uuid::now_v7().db()),
            address::directory_id.eq(directory_id.db()),
            address::local_part.eq(username.as_str()),
            address::identity_id.eq(Some(*id.as_uuid())),
            address::state.eq("active"),
        ))
        .execute(conn)
        .await?;

    Ok(Identity {
        id,
        directory_id,
        username: username.clone(),
        display_name: display_name.to_string(),
        avatar_url: None,
        state: IdentityState::Active,
        created_at: now,
        updated_at: now,
    })
}

pub(crate) fn row_to_identity(row: IdentityRow) -> Result<Identity, AuthError> {
    let state: IdentityState = row
        .state
        .parse()
        .map_err(|e: String| AuthError::Internal(anyhow::anyhow!(e)))?;

    let avatar_url = row
        .avatar_url
        .as_deref()
        .map(|s| Url::parse(s))
        .transpose()
        .map_err(|e| AuthError::Internal(e.into()))?;

    Ok(Identity {
        id: IdentityId::from_uuid(row.id),
        directory_id: row.directory_id,
        username: Username::new(row.username.as_str())
            .map_err(|e| AuthError::Internal(anyhow::anyhow!("stored username invalid: {e}")))?,
        display_name: row.display_name,
        avatar_url,
        state,
        created_at: row.created_at,
        updated_at: row.updated_at,
    })
}
