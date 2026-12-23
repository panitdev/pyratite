use clap::Subcommand;
use std::sync::Arc;
use pyratite_engine::{Engine, audit::AuditActor};
use uuid::Uuid;

#[derive(Debug, Subcommand)]
pub enum DirectoryCommand {
    Create {
        #[arg(long, default_value = "managed", value_parser = ["open", "managed"])]
        kind: String,
        #[arg(long, default_value = "admin_only", value_parser = ["self_service", "invite_only", "admin_only"])]
        signup_policy: String,
        #[arg(long, default_value = "slug", value_parser = ["slug", "dotted"])]
        name_policy: String,
    },
    Update {
        id: Uuid,
        #[arg(long, value_parser = ["open", "managed"], required_unless_present = "signup_policy")]
        kind: Option<String>,
        #[arg(long, value_parser = ["self_service", "invite_only", "admin_only"])]
        signup_policy: Option<String>,
    },
    List,
    /// List the identities, in every directory, that hold a reserved system
    /// name such as `postmaster`. Changes nothing.
    ReservedNames,
    #[command(subcommand)]
    Domain(DirectoryDomainCommand),
    #[command(subcommand)]
    Role(DirectoryRoleCommand),
}

#[derive(Debug, Subcommand)]
pub enum DirectoryDomainCommand {
    Add {
        directory_id: Uuid,
        name: String,
        /// Operator assertion of domain control; skips DNS verification.
        #[arg(long)]
        verified: bool,
    },
    /// Operator assertion for an existing claim (does not perform a DNS lookup).
    Verify { directory_id: Uuid, name: String },
}

#[derive(Debug, Subcommand)]
pub enum DirectoryRoleCommand {
    Grant {
        directory_id: Uuid,
        identity_id: Uuid,
        role: String,
    },
}

pub async fn directory(cmd: DirectoryCommand, engine: Arc<Engine>) -> anyhow::Result<()> {
    let (action, result) = match cmd {
        DirectoryCommand::Create {
            kind,
            signup_policy,
            name_policy,
        } => (
            "create_directory",
            serde_json::to_value(
                engine
                    .create_directory(&kind, &signup_policy, &name_policy)
                    .await?,
            )?,
        ),
        DirectoryCommand::Update {
            id,
            kind,
            signup_policy,
        } => (
            "update_directory",
            serde_json::to_value(
                engine
                    .update_directory(id, kind.as_deref(), signup_policy.as_deref())
                    .await?,
            )?,
        ),
        DirectoryCommand::List => {
            println!(
                "{}",
                serde_json::to_string_pretty(&engine.list_directories().await?)?
            );
            return Ok(());
        }
        DirectoryCommand::ReservedNames => {
            println!(
                "{}",
                serde_json::to_string_pretty(&engine.reserved_name_holders().await?)?
            );
            return Ok(());
        }
        DirectoryCommand::Domain(DirectoryDomainCommand::Add {
            directory_id,
            name,
            verified,
        }) => (
            "attach_domain",
            serde_json::to_value(engine.attach_domain(directory_id, &name, verified).await?)?,
        ),
        DirectoryCommand::Domain(DirectoryDomainCommand::Verify { directory_id, name }) => (
            "verify_domain",
            serde_json::to_value(engine.assert_domain_verified(directory_id, &name).await?)?,
        ),
        DirectoryCommand::Role(DirectoryRoleCommand::Grant {
            directory_id,
            identity_id,
            role,
        }) => {
            engine
                .grant_directory_role(directory_id, identity_id, &role)
                .await?;
            (
                "grant_directory_role",
                serde_json::json!({ "directory_id": directory_id, "identity_id": identity_id, "role": role }),
            )
        }
    };
    engine
        .audit(
            AuditActor::Operator {
                name: std::env::var("USER").unwrap_or_else(|_| "unknown".into()),
            },
            action,
            result.clone(),
            None,
        )
        .await?;
    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(())
}
