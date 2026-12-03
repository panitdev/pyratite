//! Operator directory management. Customer-scoped authorization belongs at the API boundary.
use crate::{AuthError, Engine, ValidationError};
use diesel::{
    sql_query,
    sql_types::{Nullable, Text, Uuid as SqlUuid},
};
use diesel_async::RunQueryDsl;
use serde::Serialize;
use uuid::Uuid;

/// Stable seed used by migration 22 and the standalone server's default configuration.
pub const DEFAULT_DIRECTORY_ID: Uuid = Uuid::from_u128(1);

#[derive(Debug, Serialize, diesel::QueryableByName)]
pub struct Directory {
    #[diesel(sql_type = SqlUuid)]
    pub id: Uuid,
    #[diesel(sql_type = Text)]
    pub kind: String,
    #[diesel(sql_type = Nullable<Text>)]
    pub primary_domain: Option<String>,
    #[diesel(sql_type = Text)]
    pub signup_policy: String,
    #[diesel(sql_type = Text)]
    pub name_policy: String,
}

fn validate(field: &'static str, value: &str, allowed: &[&str]) -> Result<(), AuthError> {
    if allowed.contains(&value) {
        return Ok(());
    }
    Err(AuthError::Validation(ValidationError::Field {
        field,
        message: format!("expected one of {}", allowed.join(", ")),
    }))
}

impl Engine {
    pub async fn create_directory(
        &self,
        kind: &str,
        signup_policy: &str,
        name_policy: &str,
    ) -> Result<Directory, AuthError> {
        validate("kind", kind, &["open", "managed"])?;
        validate(
            "signup_policy",
            signup_policy,
            &["self_service", "invite_only", "admin_only"],
        )?;
        validate("name_policy", name_policy, &["slug", "dotted"])?;
        Ok(sql_query("INSERT INTO surge.directory (id, kind, signup_policy, name_policy) VALUES ($1, $2, $3, $4::surge.name_policy) RETURNING id, kind, primary_domain::text, signup_policy, name_policy::text")
            .bind::<SqlUuid, _>(Uuid::now_v7()).bind::<Text, _>(kind)
            .bind::<Text, _>(signup_policy).bind::<Text, _>(name_policy)
            .get_result(&mut self.conn().await?).await?)
    }

    pub async fn update_directory(
        &self,
        id: Uuid,
        kind: Option<&str>,
        signup_policy: Option<&str>,
    ) -> Result<Directory, AuthError> {
        if let Some(kind) = kind {
            validate("kind", kind, &["open", "managed"])?;
        }
        if let Some(policy) = signup_policy {
            validate(
                "signup_policy",
                policy,
                &["self_service", "invite_only", "admin_only"],
            )?;
        }
        Ok(sql_query("UPDATE surge.directory SET kind = COALESCE($2, kind), signup_policy = COALESCE($3, signup_policy) WHERE id = $1 RETURNING id, kind, primary_domain::text, signup_policy, name_policy::text")
            .bind::<SqlUuid, _>(id).bind::<Nullable<Text>, _>(kind)
            .bind::<Nullable<Text>, _>(signup_policy)
            .get_result(&mut self.conn().await?).await?)
    }

    pub async fn get_directory(&self, id: Uuid) -> Result<Directory, AuthError> {
        Ok(sql_query("SELECT id, kind, primary_domain::text, signup_policy, name_policy::text FROM surge.directory WHERE id = $1")
            .bind::<SqlUuid, _>(id).get_result(&mut self.conn().await?).await?)
    }

    pub async fn list_directories(&self) -> Result<Vec<Directory>, AuthError> {
        Ok(sql_query("SELECT id, kind, primary_domain::text, signup_policy, name_policy::text FROM surge.directory ORDER BY id")
            .load(&mut self.conn().await?).await?)
    }

    /// The composite foreign key enforces that the recipient belongs to this directory.
    pub async fn grant_directory_role(
        &self,
        directory_id: Uuid,
        identity_id: Uuid,
        role: &str,
    ) -> Result<(), AuthError> {
        if role.trim().is_empty() {
            return Err(AuthError::Validation(ValidationError::Field {
                field: "role",
                message: "must not be empty".into(),
            }));
        }
        sql_query("INSERT INTO surge.directory_role (identity_id, directory_id, role) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING")
            .bind::<SqlUuid, _>(identity_id).bind::<SqlUuid, _>(directory_id).bind::<Text, _>(role)
            .execute(&mut self.conn().await?).await?;
        Ok(())
    }
}
