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
    /// Remove TOTP, confirmed or not, and end logins that wait for a code
    RemoveTotp {
        #[arg(help = "Username of the identity")]
        username: String,
        #[arg(
            long,
            help = "Directory UUID; required when more than one directory exists"
        )]
        directory_id: Option<uuid::Uuid>,
    },
    /// Remove the passphrase, so that it no longer signs in or recovers the account
    RemovePassphrase {
        #[arg(help = "Username of the identity")]
        username: String,
        #[arg(
            long,
            help = "Directory UUID; required when more than one directory exists"
        )]
        directory_id: Option<uuid::Uuid>,
    },
}

/// The identity a factor command names.
async fn find_identity(
    engine: &Engine,
    username: &str,
    directory_id: Option<uuid::Uuid>,
) -> anyhow::Result<Identity> {
    let directory_id = match directory_id {
        Some(id) => id,
        None => engine.single_directory_id().await?,
    };
    let username = Username::new(username)?;
    match engine.get_identity_by_username(directory_id, &username).await {
        Err(AuthError::NotFound) => {
            anyhow::bail!("no identity named {username} in directory {directory_id}")
        }
        found => Ok(found?),
    }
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
            engine
                .reset_password(
                    pyratite_engine::audit::AuditActor::Operator {
                        name: std::env::var("USER").unwrap_or_else(|_| "unknown".into()),
                    },
                    &ident,
                    &temp_password,
                )
                .await?;

            println!("Temporary password for {}: {}", username, temp_raw);
            println!("All existing sessions and connected apps' access revoked.");
            println!("Deliver this password to the user out-of-band.");
            println!("The user should change it after login.");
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
        IdentityCommand::RemoveTotp {
            username,
            directory_id,
        } => {
            let ident = find_identity(&engine, &username, directory_id).await?;
            let actor = pyratite_engine::audit::AuditActor::Operator {
                name: std::env::var("USER").unwrap_or_else(|_| "unknown".into()),
            };
            match engine.remove_totp_as(actor, &ident).await {
                Err(AuthError::NotFound) => {
                    anyhow::bail!("{} has no TOTP; nothing changed", ident.username)
                }
                removed => removed?,
            }

            println!("TOTP removed for {}.", ident.username);
            println!("Logins waiting for a code have ended. Existing sessions stay valid.");
        }
        IdentityCommand::RemovePassphrase {
            username,
            directory_id,
        } => {
            let ident = find_identity(&engine, &username, directory_id).await?;
            let actor = pyratite_engine::audit::AuditActor::Operator {
                name: std::env::var("USER").unwrap_or_else(|_| "unknown".into()),
            };
            match engine.remove_passphrase_as(actor, &ident).await {
                Err(AuthError::NotFound) => {
                    anyhow::bail!("{} has no passphrase; nothing changed", ident.username)
                }
                removed => removed?,
            }

            println!("Passphrase removed for {}.", ident.username);
            println!("It no longer signs in or recovers the account. Existing sessions stay valid.");
        }
    }

    Ok(())
}
