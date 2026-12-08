use std::sync::Arc;

use clap::Subcommand;
use pyratite_engine::Engine;
use pyratite_engine::types::*;

#[derive(Subcommand)]
pub enum IdentityCommand {
    ResetPassword {
        #[arg(help = "Username of the identity")]
        username: String,
        #[arg(
            long,
            help = "Directory UUID; required when more than one directory exists"
        )]
        directory_id: Option<uuid::Uuid>,
    },
    Disable {
        #[arg(help = "Username of the identity")]
        username: String,
        #[arg(
            long,
            help = "Directory UUID; required when more than one directory exists"
        )]
        directory_id: Option<uuid::Uuid>,
    },
    Enable {
        #[arg(help = "Username of the identity")]
        username: String,
        #[arg(
            long,
            help = "Directory UUID; required when more than one directory exists"
        )]
        directory_id: Option<uuid::Uuid>,
    },
}

pub async fn identity(cmd: IdentityCommand, engine: Arc<Engine>) -> anyhow::Result<()> {
    match cmd {
        IdentityCommand::ResetPassword {
            username,
            directory_id,
        } => {
            let directory_id = match directory_id {
                Some(id) => id,
                None => engine.single_directory_id().await?,
            };
            let username = Username::new(&username)?;
            let ident = engine
                .get_identity_by_username(directory_id, &username)
                .await?;

            let temp_raw: String = {
                use rand::Rng;
                let mut rng = rand::rng();
                (0..24)
                    .map(|_| {
                        let idx = rng.random_range(0..62u32);
                        match idx {
                            0..=9 => (b'0' + idx as u8) as char,
                            10..=35 => (b'a' + (idx - 10) as u8) as char,
                            _ => (b'A' + (idx - 36) as u8) as char,
                        }
                    })
                    .collect()
            };
            let temp_password = Password::new(secrecy::SecretString::from(temp_raw.clone()))?;
            engine.set_password(ident.id, &temp_password).await?;
            engine.revoke_all_sessions(ident.id).await?;

            println!("Temporary password for {}: {}", username, temp_raw);
            println!("All existing sessions revoked.");
            println!("Deliver this password to the user out-of-band.");
            println!("The user should change it after login.");

            engine
                .audit(
                    pyratite_engine::audit::AuditActor::Operator {
                        name: std::env::var("USER").unwrap_or_else(|_| "unknown".into()),
                    },
                    "reset_password",
                    serde_json::json!({"identity_id": ident.id.to_string(), "username": username.as_str()}),
                    None,
                )
                .await?;
        }
        IdentityCommand::Disable {
            username,
            directory_id,
        } => {
            let directory_id = match directory_id {
                Some(id) => id,
                None => engine.single_directory_id().await?,
            };
            let username = Username::new(&username)?;
            let ident = engine
                .get_identity_by_username(directory_id, &username)
                .await?;
            engine
                .set_identity_state(ident.id, IdentityState::Disabled)
                .await?;
            engine.revoke_all_sessions(ident.id).await?;

            engine
                .audit(
                    pyratite_engine::audit::AuditActor::Operator {
                        name: std::env::var("USER").unwrap_or_else(|_| "unknown".into()),
                    },
                    "disable_identity",
                    serde_json::json!({"identity_id": ident.id.to_string(), "username": username.as_str()}),
                    None,
                )
                .await?;

            println!("Identity {} disabled, all sessions revoked.", username);
        }
        IdentityCommand::Enable {
            username,
            directory_id,
        } => {
            let directory_id = match directory_id {
                Some(id) => id,
                None => engine.single_directory_id().await?,
            };
            let username = Username::new(&username)?;
            let ident = engine
                .get_identity_by_username(directory_id, &username)
                .await?;
            engine
                .set_identity_state(ident.id, IdentityState::Active)
                .await?;

            engine
                .audit(
                    pyratite_engine::audit::AuditActor::Operator {
                        name: std::env::var("USER").unwrap_or_else(|_| "unknown".into()),
                    },
                    "enable_identity",
                    serde_json::json!({"identity_id": ident.id.to_string(), "username": username.as_str()}),
                    None,
                )
                .await?;

            println!("Identity {} enabled.", username);
        }
    }

    Ok(())
}
