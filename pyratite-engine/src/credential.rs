use argon2::password_hash::SaltString;
use crate::db::ToDb;
use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use chrono::Utc;
use diesel::prelude::*;
use diesel_async::{RunQueryDsl, scoped_futures::ScopedFutureExt};
use secrecy::ExposeSecret;

use crate::audit::{AuditActor, audit_conn};
use crate::db::DbConn;
use crate::models::{CredentialPasswordRow, NewCredentialPassword};
use crate::schema::credential_password;
use crate::types::*;
use crate::Engine;

const ARGON2_M_COST: u32 = 65536; // 64 MiB
const ARGON2_T_COST: u32 = 3;
const ARGON2_P_COST: u32 = 4;

const DUMMY_HASH_BODY: &str = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHRzb21lc2FsdA$RJfkWz2fZi2V7fUgT0FSQe0DxW/N4mCvIJZ3VJZupYE";

/// What replacing a password ended, as recorded in the audit log.
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub(crate) struct EndedAccess {
    sessions_revoked: u64,
    refresh_tokens_revoked: u64,
    codes_removed: u64,
    consent_flows_removed: u64,
}

impl Engine {
    /// Set an identity's password and, in the same transaction, end all access
    /// it had: every session, refresh token, unredeemed authorization code and
    /// undecided consent request. Logins still in progress cannot complete.
    ///
    /// Writes no audit entry; see [`Engine::reset_password`] and
    /// [`Engine::change_password`].
    pub async fn set_password(
        &self,
        identity_id: IdentityId,
        password: &Password,
    ) -> Result<(), AuthError> {
        let hash = self.hash_password(password)?;
        crate::db::transaction(&mut *self.conn().await?, |conn| {
            async move {
                replace_password(conn, identity_id, &hash).await?;
                Ok(())
            }
            .scope_boxed()
        })
        .await
    }

    /// [`Engine::set_password`] on behalf of `actor`, with a `reset_password`
    /// audit entry.
    pub async fn reset_password(
        &self,
        actor: AuditActor,
        identity: &Identity,
        password: &Password,
    ) -> Result<(), AuthError> {
        let hash = self.hash_password(password)?;
        crate::db::transaction(&mut *self.conn().await?, |conn| {
            async move {
                let ended = replace_password(conn, identity.id, &hash).await?;
                audit_conn(
                    conn,
                    actor,
                    "reset_password",
                    serde_json::json!({
                        "identity_id": identity.id.to_string(),
                        "username": identity.username.as_str(),
                    }),
                    Some(serde_json::json!(ended)),
                )
                .await
            }
            .scope_boxed()
        })
        .await
    }

    /// [`Engine::set_password`] by the user, signed in as `session`, with a
    /// `change_password` audit entry. `session` ends too. It must still be
    /// live: a change that waited for another one fails with `InvalidToken`.
    ///
    /// `browser` is the browser session `session` belongs to, if any. Its
    /// other accounts stay signed in; when none is, it is revoked. Returns
    /// whether that happened. Other browser sessions keep their token, so the
    /// user can sign in again there.
    pub async fn change_password(
        &self,
        session: &Session,
        browser: Option<&BrowserSessionToken>,
        password: &Password,
    ) -> Result<bool, AuthError> {
        use crate::schema::session as stored;

        let hash = self.hash_password(password)?;
        let id = session.identity.id;
        crate::db::transaction(&mut *self.conn().await?, |conn| {
            async move {
                let browser = match browser {
                    Some(token) => Some(
                        crate::browser_mutation::lock_browser(conn, token)
                            .await?
                            .ok_or(AuthError::InvalidToken)?,
                    ),
                    None => None,
                };
                crate::identity::lock_identity(conn, *id.as_uuid()).await?;
                stored::table
                    .find(session.id.as_uuid().db())
                    .filter(stored::identity_id.eq(id.as_uuid().db()))
                    .filter(stored::revoked_at.is_null())
                    .filter(stored::expires_at.gt(Utc::now()))
                    .select(stored::id)
                    .first::<uuid::Uuid>(conn)
                    .await
                    .optional()?
                    .ok_or(AuthError::InvalidToken)?;
                let ended = replace_password(conn, id, &hash).await?;
                let browser_ended = match browser {
                    Some(browser) => {
                        crate::browser_mutation::revoke_empty_browser(conn, browser).await?
                    }
                    None => false,
                };
                audit_conn(
                    conn,
                    AuditActor::Identity { id: id.to_string() },
                    "change_password",
                    serde_json::json!({ "identity_id": id.to_string() }),
                    Some(serde_json::json!(ended)),
                )
                .await?;
                Ok(browser_ended)
            }
            .scope_boxed()
        })
        .await
    }

    /// Verify only within the bound directory. None performs the ordinary
    /// missing-credential dummy work without selecting a fallback directory.
    pub async fn verify_login_password_in_directory(
        &self,
        directory_id: Option<uuid::Uuid>,
        username: &Username,
        password: &Password,
    ) -> Result<(Identity, crate::PasswordProof), AuthError> {
        let mut conn = self.conn().await?;

        let result: Result<(crate::models::IdentityRow, CredentialPasswordRow), _> =
            crate::schema::identity::table
                .inner_join(crate::schema::address::table)
                .inner_join(credential_password::table)
                .filter(crate::schema::address::local_part.eq(username.as_str()))
                .filter(
                    crate::schema::identity::directory_id
                        .nullable()
                        .eq(directory_id),
                )
                .select((
                    crate::models::IdentityRow::as_select(),
                    CredentialPasswordRow::as_select(),
                ))
                .first(&mut conn)
                .await;

        match result {
            Ok((identity_row, cred_row)) => {
                self.verify_hash(&cred_row.hash, password)?;

                let identity = crate::identity::row_to_identity(identity_row)?;
                if identity.state == IdentityState::Disabled {
                    return Err(AuthError::IdentityDisabled);
                }
                let proof = crate::PasswordProof {
                    id: identity.id,
                    version: crate::login_completion::credential_version(&cred_row.hash),
                };
                Ok((identity, proof))
            }
            Err(diesel::result::Error::NotFound) => {
                let _ = self.verify_hash(&self.dummy_hash(), password);
                Err(AuthError::InvalidCredentials)
            }
            Err(e) => Err(AuthError::Internal(e.into())),
        }
    }

    pub(crate) fn hash_password(&self, password: &Password) -> Result<String, AuthError> {
        self.hash_secret(password.expose())
    }

    /// A valid PHC hash that verifies against no password, version-prefixed for
    /// the current pepper. Used on the not-found path so a missing credential
    /// still burns comparable Argon2 time (anti-enumeration).
    pub(crate) fn dummy_hash(&self) -> String {
        format!("v{}${DUMMY_HASH_BODY}", self.pepper.current_version)
    }

    /// Identity-keyed sibling of
    /// [`Engine::verify_login_password_in_directory`] (which is
    /// username-keyed). Used by the step-up fallback and authenticated
    /// change-password, where the identity is already known from the session.
    pub async fn verify_password_by_id(
        &self,
        identity_id: IdentityId,
        password: &Password,
    ) -> Result<(), AuthError> {
        let mut conn = self.conn().await?;

        let row: CredentialPasswordRow = credential_password::table
            .find(identity_id.as_uuid().db())
            .select(CredentialPasswordRow::as_select())
            .first(&mut conn)
            .await
            .map_err(|e| match e {
                diesel::result::Error::NotFound => AuthError::InvalidCredentials,
                other => AuthError::Internal(other.into()),
            })?;

        self.verify_secret(&row.hash, password.expose())
    }

    /// Peppered-Argon2 hashing over an arbitrary secret string, stored as
    /// `v{version}${phc}`. Shared by password and passphrase.
    pub(crate) fn hash_secret(&self, secret: &str) -> Result<String, AuthError> {
        let pepper = self
            .pepper
            .peppers
            .get(&self.pepper.current_version)
            .ok_or_else(|| {
                AuthError::Internal(anyhow::anyhow!(
                    "pepper version {} not found",
                    self.pepper.current_version
                ))
            })?;

        let params = Params::new(ARGON2_M_COST, ARGON2_T_COST, ARGON2_P_COST, None)
            .map_err(|e| AuthError::Internal(anyhow::anyhow!("argon2 params: {e}")))?;

        let argon2 = Argon2::new_with_secret(
            pepper.expose_secret().as_bytes(),
            Algorithm::Argon2id,
            Version::V0x13,
            params,
        )
        .map_err(|e| AuthError::Internal(anyhow::anyhow!("argon2 init: {e}")))?;

        let salt = SaltString::generate(argon2::password_hash::rand_core::OsRng);
        let hash = off_async_worker(|| argon2.hash_password(secret.as_bytes(), &salt))
            .map_err(|e| AuthError::Internal(anyhow::anyhow!("argon2 hash: {e}")))?;

        Ok(format!("v{}${}", self.pepper.current_version, hash))
    }

    fn verify_hash(&self, stored: &str, password: &Password) -> Result<(), AuthError> {
        self.verify_secret(stored, password.expose())
    }

    /// Peppered-Argon2 verification core over a raw secret string. Shared by
    /// password and passphrase.
    pub(crate) fn verify_secret(&self, stored: &str, secret: &str) -> Result<(), AuthError> {
        let (version_str, hash_str) = stored
            .split_once('$')
            .ok_or(AuthError::InvalidCredentials)?;

        let version: u8 = version_str
            .strip_prefix('v')
            .and_then(|v| v.parse().ok())
            .ok_or(AuthError::InvalidCredentials)?;

        let pepper = self.pepper.peppers.get(&version).ok_or_else(|| {
            AuthError::Internal(anyhow::anyhow!("pepper version {version} not found"))
        })?;

        let parsed = PasswordHash::new(hash_str).map_err(|_| AuthError::InvalidCredentials)?;

        let params = Params::try_from(&parsed)
            .map_err(|e| AuthError::Internal(anyhow::anyhow!("argon2 params from hash: {e}")))?;

        let argon2 = Argon2::new_with_secret(
            pepper.expose_secret().as_bytes(),
            Algorithm::Argon2id,
            Version::V0x13,
            params,
        )
        .map_err(|e| AuthError::Internal(anyhow::anyhow!("argon2 init: {e}")))?;

        off_async_worker(|| argon2.verify_password(secret.as_bytes(), &parsed))
            .map_err(|_| AuthError::InvalidCredentials)
    }
}

/// Runs CPU-bound Argon2 work (64 MiB, three passes) without stalling the
/// async worker thread it is called on: on a multi-threaded Tokio runtime the
/// worker's other tasks move to another thread first (`block_in_place`).
///
/// Without this, a burst of sign-ins can occupy every worker while some other
/// task sits between two statements of a write transaction, unpolled. On
/// SQLite that transaction holds the database's only write lock, so every
/// other writer waits behind it and fails with "database is locked" once
/// `busy_timeout` runs out. Elsewhere (a current-thread runtime, no runtime)
/// it runs `f` in place.
fn off_async_worker<R>(f: impl FnOnce() -> R) -> R {
    use tokio::runtime::{Handle, RuntimeFlavor};
    match Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

/// Connection-taking core of [`Engine::set_password`]. Call only inside
/// `crate::db::transaction`.
pub(crate) async fn replace_password(
    conn: &mut DbConn,
    identity_id: IdentityId,
    hash: &str,
) -> Result<EndedAccess, AuthError> {
    let id = *identity_id.as_uuid();
    crate::identity::lock_identity(conn, id).await?;
    insert_password(conn, identity_id, hash).await?;
    let sessions_revoked = crate::session::revoke_identity_sessions(conn, id).await?;
    let refresh_tokens_revoked = crate::oauth::revoke_identity_tokens(conn, id).await?;
    let pending = crate::oauth::remove_pending_grants(conn, id, None).await?;
    Ok(EndedAccess {
        sessions_revoked,
        refresh_tokens_revoked,
        codes_removed: pending.codes,
        consent_flows_removed: pending.consent_flows,
    })
}

/// Writes the hash and nothing else. Only for an identity created in the same
/// transaction; any other password goes through [`replace_password`].
pub(crate) async fn insert_password(
    conn: &mut DbConn,
    identity_id: IdentityId,
    hash: &str,
) -> Result<(), AuthError> {
    let now = Utc::now();

    diesel::insert_into(credential_password::table)
        .values(NewCredentialPassword {
            identity_id: *identity_id.as_uuid(),
            hash,
            updated_at: now,
        })
        .on_conflict(credential_password::identity_id)
        .do_update()
        .set((
            credential_password::hash.eq(hash),
            credential_password::updated_at.eq(now),
        ))
        .execute(conn)
        .await
        .map_err(|e| AuthError::Internal(e.into()))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn test_engine_pepper() -> crate::PepperConfig {
        let mut peppers = HashMap::new();
        peppers.insert(1u8, secrecy::SecretString::from("test-pepper".to_string()));
        crate::PepperConfig {
            current_version: 1,
            peppers,
        }
    }

    #[test]
    fn dummy_hash_body_is_valid_phc() {
        let parsed = PasswordHash::new(DUMMY_HASH_BODY).expect("DUMMY_HASH_BODY must be valid PHC");
        Params::try_from(&parsed).expect("DUMMY_HASH_BODY must have valid argon2 params");
    }

    #[test]
    fn dummy_hash_reaches_argon2_verify() {
        let pepper_config = test_engine_pepper();
        let pepper = pepper_config.peppers.get(&1).unwrap();
        let parsed = PasswordHash::new(DUMMY_HASH_BODY).unwrap();
        let params = Params::try_from(&parsed).unwrap();

        let argon2 = Argon2::new_with_secret(
            pepper.expose_secret().as_bytes(),
            Algorithm::Argon2id,
            Version::V0x13,
            params,
        )
        .unwrap();

        // Must reach verify_password (and fail — not parse-fail)
        let result = argon2.verify_password(b"any-password", &parsed);
        assert!(result.is_err(), "dummy hash should reject any password");
    }
}
