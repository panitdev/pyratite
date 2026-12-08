use chrono::{DateTime, Utc};
use crate::db::ToDb;
use diesel::prelude::*;
use diesel_async::{RunQueryDsl, scoped_futures::ScopedFutureExt};
use serde::Serialize;
use uuid::Uuid;

use crate::schema::{directory, domain};
use crate::{AuthError, Engine, ValidationError};

/// Ownership metadata, including unverified claims. Only `verified_at: Some`
/// authorizes routing; the challenge is never exposed to service readers.
#[derive(Debug, Clone, Queryable, Selectable, Serialize)]
#[diesel(table_name = domain)]
pub struct Domain {
    pub name: String,
    pub directory_id: Uuid,
    pub verified_at: Option<DateTime<Utc>>,
}

/// A directory's domain as service readers list it: the owner is implied by
/// the directory being listed.
#[derive(Debug, Clone, PartialEq, Eq, Queryable, Selectable, Serialize)]
#[diesel(table_name = domain)]
pub struct DirectoryDomain {
    pub name: String,
    pub verified_at: Option<DateTime<Utc>>,
}

/// Canonical DNS name shared by operator attachment, reads and sign-in.
/// URLs, ports, IP literals, empty labels and trailing dots are not domains.
pub(crate) fn normalize_domain(input: &str) -> Result<String, AuthError> {
    let invalid = || {
        AuthError::Validation(ValidationError::Field {
            field: "domain",
            message: "expected a DNS domain name".into(),
        })
    };
    // Host parsing percent-decodes; accepting that here would give identifiers
    // surprising aliases. Accept only the literal domain syntax.
    if input.contains('%') {
        return Err(invalid());
    }
    let url::Host::Domain(name) = url::Host::parse(input).map_err(|_| invalid())? else {
        return Err(invalid());
    };
    if name.len() > 253
        || name.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
    {
        return Err(invalid());
    }
    Ok(name.to_ascii_lowercase())
}

impl Engine {
    /// Operator-only attachment. `verified` is an explicit assertion of domain
    /// control, never a flag accepted from a customer API. A verified attachment
    /// also becomes the directory's canonical primary domain atomically.
    pub async fn attach_domain(
        &self,
        directory_id: Uuid,
        name: &str,
        verified: bool,
    ) -> Result<Domain, AuthError> {
        let name = normalize_domain(name)?;
        crate::db::transaction(&mut *self.conn().await?, |conn| {
                async move {
                    crate::db::lock!(for_update, directory::table
                        .find(directory_id.db())
                        .select(directory::id)
                        )
                        .first::<Uuid>(conn)
                        .await?;
                    let row = diesel::insert_into(domain::table)
                        .values((
                            domain::name.eq(&name),
                            domain::directory_id.eq(directory_id.db()),
                            domain::verified_at.eq(verified.then(Utc::now)),
                        ))
                        .returning(Domain::as_returning())
                        .get_result::<Domain>(conn)
                        .await
                        .map_err(domain_write_error)?;
                    if verified {
                        diesel::update(directory::table.find(directory_id.db()))
                            .set(directory::primary_domain.eq(Some(&name)))
                            .execute(conn)
                            .await?;
                    }
                    Ok(row)
                }
                .scope_boxed()
            })
            .await
    }

    /// Operator assertion for an existing claim. Ownership is checked even for
    /// operators so a stale CLI invocation cannot verify another directory's claim.
    pub async fn assert_domain_verified(
        &self,
        directory_id: Uuid,
        name: &str,
    ) -> Result<Domain, AuthError> {
        let name = normalize_domain(name)?;
        crate::db::transaction(&mut *self.conn().await?, |conn| {
                async move {
                    crate::db::lock!(for_update, directory::table
                        .find(directory_id.db())
                        .select(directory::id)
                        )
                        .first::<Uuid>(conn)
                        .await?;
                    let row = diesel::update(
                        domain::table
                            .filter(domain::name.eq(&name))
                            .filter(domain::directory_id.eq(directory_id.db())),
                    )
                    // Keep the first verification time; the engine supplies "now".
                    .set(domain::verified_at.eq(
                        diesel::dsl::sql::<
                            crate::db::sql_types::Nullable<crate::db::sql_types::Timestamptz>,
                        >("COALESCE(verified_at, ")
                        .bind::<crate::db::sql_types::Timestamptz, _>(chrono::Utc::now())
                        .sql(")"),
                    ))
                    .returning(Domain::as_returning())
                    .get_result::<Domain>(conn)
                    .await?;
                    diesel::update(directory::table.find(directory_id.db()))
                        .set(directory::primary_domain.eq(Some(&name)))
                        .execute(conn)
                        .await?;
                    Ok(row)
                }
                .scope_boxed()
            })
            .await
    }

    pub async fn get_domain(&self, name: &str) -> Result<Domain, AuthError> {
        let name = normalize_domain(name)?;
        Ok(domain::table
            .find(name)
            .select(Domain::as_select())
            .first(&mut self.conn().await?)
            .await?)
    }

    /// Every domain the directory owns, verified or not, ordered by name.
    /// An unknown directory is `NotFound`; a directory without domains is an
    /// empty list.
    pub async fn list_directory_domains(
        &self,
        directory_id: Uuid,
    ) -> Result<Vec<DirectoryDomain>, AuthError> {
        crate::db::read_only_transaction(&mut *self.conn().await?, |conn| {
                async move {
                    directory::table
                        .find(directory_id.db())
                        .select(directory::id)
                        .first::<Uuid>(conn)
                        .await?;
                    Ok(domain::table
                        .filter(domain::directory_id.eq(directory_id.db()))
                        .order(domain::name.asc())
                        .select(DirectoryDomain::as_select())
                        .load(conn)
                        .await?)
                }
                .scope_boxed()
            })
            .await
    }
}

fn domain_write_error(error: diesel::result::Error) -> AuthError {
    match error {
        diesel::result::Error::DatabaseError(
            diesel::result::DatabaseErrorKind::UniqueViolation,
            _,
        ) => AuthError::PreconditionFailed,
        other => other.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_dns_names() {
        assert_eq!(normalize_domain("EXAMPLE.test").unwrap(), "example.test");
        assert_eq!(
            normalize_domain("BÜCHER.test").unwrap(),
            "xn--bcher-kva.test"
        );
        for bad in [
            "",
            "example.test.",
            "a..test",
            "-a.test",
            "a-.test",
            "a_b.test",
            "https://example.test",
            "example.test:443",
            "a@example.test",
            "127.0.0.1",
            "[::1]",
            "%65xample.test",
        ] {
            assert!(normalize_domain(bad).is_err(), "{bad}");
        }
        assert!(normalize_domain(&format!("{}.test", "a".repeat(64))).is_err());
    }
}
