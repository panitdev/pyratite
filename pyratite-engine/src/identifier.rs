use crate::db::sql_types::{Nullable, Text, Timestamptz, Uuid as SqlUuid};
use diesel::QueryableByName;
use diesel_async::RunQueryDsl;
use tokio::time::{Duration, Instant, sleep_until};
use uuid::Uuid;

use crate::domain::normalize_domain;
use crate::{AuthError, Engine, IdentityId, Username};

/// Private authentication target, never a public identify response. Deliberately
/// not serializable: the browser must get the same next step for Some and None.
#[derive(Debug, PartialEq, Eq)]
pub struct ResolvedIdentifier {
    pub directory_id: Uuid,
    pub username: Username,
    pub identity_id: IdentityId,
}

#[derive(QueryableByName)]
struct TargetRow {
    #[diesel(sql_type = SqlUuid)]
    directory_id: Uuid,
    #[diesel(sql_type = Text)]
    local_part: String,
    #[diesel(sql_type = SqlUuid)]
    identity_id: Uuid,
}

// One query shape for every input, including malformed and disabled bare names.
// Do not first query the domain and then conditionally query the identity: that
// would expose verified-domain existence through a different DB round-trip count.
#[cfg(feature = "postgres")]
const RESOLVE: &str = "
WITH target_directory AS (
    SELECT id FROM pyratite.directory WHERE id = $1 AND $2::text IS NULL
    UNION ALL
    SELECT directory_id FROM pyratite.domain
        WHERE name = $2 AND verified_at IS NOT NULL
)
SELECT a.directory_id, a.local_part::text, a.identity_id
FROM pyratite.address a JOIN target_directory d ON d.id = a.directory_id
WHERE a.local_part = $3 AND a.state = 'active' AND a.identity_id IS NOT NULL
LIMIT 1";
// Text columns that are citext on PostgreSQL are COLLATE NOCASE here.
#[cfg(feature = "sqlite")]
const RESOLVE: &str = "
WITH target_directory AS (
    SELECT id FROM directory WHERE id = ?1 AND ?2 IS NULL
    UNION ALL
    SELECT directory_id FROM domain
        WHERE name = ?2 AND verified_at IS NOT NULL
)
SELECT a.directory_id, a.local_part, a.identity_id
FROM address a JOIN target_directory d ON d.id = a.directory_id
WHERE a.local_part = ?3 AND a.state = 'active' AND a.identity_id IS NOT NULL
LIMIT 1";

// Binds the flow to its target in one statement (see identify_login_flow).
// $6 is the current time.
#[cfg(feature = "postgres")]
const IDENTIFY: &str = "WITH target AS (
                SELECT id, primary_domain::text AS primary_domain FROM pyratite.directory
                    WHERE id = $1 AND $2::text IS NULL
                UNION ALL SELECT directory_id, NULL::text FROM pyratite.domain
                    WHERE name = $2 AND verified_at IS NOT NULL
            ), binding AS (SELECT t.id AS directory_id, t.primary_domain
                FROM (SELECT 1) one LEFT JOIN (SELECT * FROM target LIMIT 1) t ON true)
            UPDATE pyratite.login_flow f SET directory_id = b.directory_id, username = $3
            FROM binding b WHERE f.id = $4 AND f.csrf_token = $5
                AND f.state = 'created' AND f.expires_at > $6 AND f.attempts < 5
                AND (f.username IS NULL OR (f.username = $3
                    AND f.directory_id IS NOT DISTINCT FROM b.directory_id))
            RETURNING f.username, b.primary_domain";
// SQLite's RETURNING cannot name the FROM tables, so the primary domain is
// read by a subquery on the updated row: the directory's own domain when the
// target was a bare name (?2 IS NULL), else NULL, as the binding gives it.
#[cfg(feature = "sqlite")]
const IDENTIFY: &str = "WITH target AS (
                SELECT id FROM directory WHERE id = ?1 AND ?2 IS NULL
                UNION ALL SELECT directory_id FROM domain
                    WHERE name = ?2 AND verified_at IS NOT NULL
            ), binding AS (SELECT t.id AS directory_id
                FROM (SELECT 1) one LEFT JOIN (SELECT * FROM target LIMIT 1) t ON 1)
            UPDATE login_flow SET directory_id = b.directory_id, username = ?3
            FROM binding b WHERE login_flow.id = ?4 AND login_flow.csrf_token = ?5
                AND login_flow.state = 'created' AND login_flow.expires_at > ?6
                AND login_flow.attempts < 5
                AND (login_flow.username IS NULL OR (login_flow.username = ?3
                    AND login_flow.directory_id IS b.directory_id))
            RETURNING login_flow.username,
                (SELECT d.primary_domain FROM directory d
                  WHERE d.id = login_flow.directory_id AND ?2 IS NULL) AS primary_domain";

#[cfg(feature = "postgres")]
const REGISTRATION_DIRECTORY: &str = "SELECT id FROM pyratite.directory WHERE id = $1 AND $2::text IS NULL
             UNION ALL SELECT directory_id AS id FROM pyratite.domain
                 WHERE name = $2 AND verified_at IS NOT NULL LIMIT 1";
#[cfg(feature = "sqlite")]
const REGISTRATION_DIRECTORY: &str = "SELECT id FROM directory WHERE id = ?1 AND ?2 IS NULL
             UNION ALL SELECT directory_id AS id FROM domain
                 WHERE name = ?2 AND verified_at IS NOT NULL LIMIT 1";

// Conceal ordinary hit/miss timing at the engine boundary. This is a minimum,
// not a timeout: database errors still propagate, and unusually slow queries can
// exceed it. Public credential endpoints must retain their dummy-proof work and
// rate limits, and must never expose the internal target or its presence.
const RESOLUTION_FLOOR: Duration = Duration::from_millis(20);

impl Engine {
    /// Bind once, without looking up an account. Unknown and unverified domains
    /// have the same public result, but no credential can authenticate them.
    pub async fn identify_login_flow(
        &self,
        id: &str,
        csrf: &str,
        input: &str,
        bare_directory: Option<Uuid>,
    ) -> Result<String, AuthError> {
        let deadline = Instant::now() + RESOLUTION_FLOOR;
        let (directory, domain, local) = normalize_identifier(input, bare_directory);
        // A bare name shows as local@primary_domain of its directory, read in
        // the same statement as the binding. The domain depends only on the
        // directory row, never on whether the name is held.
        let display = |primary_domain: Option<String>| match (&domain, primary_domain) {
            (Some(domain), _) => format!("{local}@{domain}"),
            (None, Some(primary)) if directory.is_some() => format!("{local}@{primary}"),
            (None, _) => input
                .chars()
                .take(1024)
                .collect::<String>()
                .to_ascii_lowercase(),
        };
        let result = async {
            #[derive(QueryableByName)]
            struct Bound {
                #[diesel(sql_type = Text)]
                username: String,
                #[diesel(sql_type = Nullable<Text>)]
                primary_domain: Option<String>,
            }
            // One query for hits and misses; no identity/address lookup. The
            // conditional update makes the binding immutable across concurrent
            // identify and credential submissions. Repeating it is idempotent.
            diesel::sql_query(IDENTIFY)
            .bind::<Nullable<SqlUuid>, _>(directory)
            .bind::<Nullable<Text>, _>(domain.as_deref())
            .bind::<Text, _>(&local)
            .bind::<Text, _>(id)
            .bind::<Text, _>(csrf)
            .bind::<Timestamptz, _>(chrono::Utc::now())
            .get_result::<Bound>(&mut self.conn().await?)
            .await
            .map(|row| {
                let _ = row.username;
                display(row.primary_domain)
            })
            .map_err(|e| match e {
                diesel::result::Error::NotFound => AuthError::InvalidToken,
                other => AuthError::Internal(other.into()),
            })
        }
        .await;
        sleep_until(deadline).await;
        result
    }

    /// Resolve the directory and local part for trusted service registration.
    /// Unlike sign-in resolution, the address need not exist yet. Only verified
    /// domains route here; bare names follow the caller's deployment policy.
    pub async fn resolve_registration_identifier(
        &self,
        input: &str,
        bare_directory: Option<Uuid>,
    ) -> Result<Option<(Uuid, Username)>, AuthError> {
        use diesel::OptionalExtension;
        #[derive(QueryableByName)]
        struct DirectoryRow {
            #[diesel(sql_type = SqlUuid)]
            id: Uuid,
        }
        let (directory, domain, local) = normalize_identifier(input, bare_directory);
        let row = diesel::sql_query(REGISTRATION_DIRECTORY)
        .bind::<Nullable<SqlUuid>, _>(directory)
        .bind::<Nullable<Text>, _>(domain)
        .get_result::<DirectoryRow>(&mut self.conn().await?)
        .await
        .optional()?;
        row.map(|row| {
            let username = Username::new(&local)
                .map_err(|e| AuthError::Validation(crate::ValidationError::from(e)))?;
            Ok((row.id, username))
        })
        .transpose()
    }

    /// Resolve a sign-in identifier to a held, active address. Unknown domains,
    /// unverified claims, unknown names, malformed input and unheld addresses all
    /// return Ok(None). The Option is for trusted authentication code only.
    ///
    /// `bare_directory` is deployment policy (the server's
    /// PYRATITE_BARE_IDENTIFIER_DIRECTORY). None disables bare names, even on a
    /// single-directory installation. Embedded callers pass their policy
    /// explicitly; the engine never reads process-global environment variables.
    pub async fn resolve_identifier(
        &self,
        input: &str,
        bare_directory: Option<Uuid>,
    ) -> Result<Option<ResolvedIdentifier>, AuthError> {
        let deadline = Instant::now() + RESOLUTION_FLOOR;
        let (directory, domain, local) = normalize_identifier(input, bare_directory);
        let result = async {
            use diesel::OptionalExtension;
            let row = diesel::sql_query(RESOLVE)
                .bind::<Nullable<SqlUuid>, _>(directory)
                .bind::<Nullable<Text>, _>(domain)
                .bind::<Text, _>(local)
                .get_result::<TargetRow>(&mut self.conn().await?)
                .await
                .optional()?;
            row.map(|row| {
                Ok(ResolvedIdentifier {
                    directory_id: row.directory_id,
                    username: Username::new(&row.local_part).map_err(|e| {
                        AuthError::Internal(anyhow::anyhow!("stored username invalid: {e}"))
                    })?,
                    identity_id: IdentityId::from_uuid(row.identity_id),
                })
            })
            .transpose()
        }
        .await;
        sleep_until(deadline).await;
        result
    }
}

fn normalize_identifier(
    input: &str,
    bare_directory: Option<Uuid>,
) -> (Option<Uuid>, Option<String>, String) {
    // Limit input work as well as DB key size; no trim, plus stripping or dot
    // removal. An invalid input performs the same query with a non-matching key.
    if input.len() > 1024 {
        return (None, None, String::new());
    }
    match input.split_once('@') {
        Some((local, domain)) if !local.is_empty() && !domain.contains('@') => {
            match normalize_domain(domain) {
                Ok(domain) => (None, Some(domain), local.to_ascii_lowercase()),
                Err(_) => (None, None, String::new()),
            }
        }
        Some(_) => (None, None, String::new()),
        None => (bare_directory, None, input.to_ascii_lowercase()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalization_does_not_create_local_part_aliases() {
        let directory = Some(Uuid::now_v7());
        assert_eq!(
            normalize_identifier("Alice", directory),
            (directory, None, "alice".into())
        );
        assert_eq!(
            normalize_identifier("Alice", None),
            (None, None, "alice".into())
        );
        assert_eq!(
            normalize_identifier("A+B@BÜCHER.test", directory),
            (None, Some("xn--bcher-kva.test".into()), "a+b".into())
        );
        assert_eq!(
            normalize_identifier("Jane.Doe@EXAMPLE.test", None),
            (None, Some("example.test".into()), "jane.doe".into())
        );
        for bad in [
            "@example.test",
            "alice@",
            "alice@@example.test",
            "alice@https://example.test",
        ] {
            assert_eq!(
                normalize_identifier(bad, directory),
                (None, None, String::new())
            );
        }
    }
}
