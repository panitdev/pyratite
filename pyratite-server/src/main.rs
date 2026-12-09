use std::sync::Arc;

use clap::Parser;
use tracing_subscriber::EnvFilter;

use pyratite::EmbeddedProvider;
use pyratite_server::{cli, config};

#[derive(Parser)]
#[command(name = "pyratite-server", about = "Pyratite authentication server")]
enum Cli {
    /// Serve the authentication API
    Serve(cli::ServeArgs),
    /// Serve on localhost for development, with no configuration needed
    Dev(cli::DevArgs),
    #[command(subcommand)]
    Directory(cli::DirectoryCommand),
    #[command(subcommand)]
    Identity(cli::IdentityCommand),
    #[command(subcommand)]
    Svc(cli::SvcCommand),
    #[command(subcommand)]
    Oauth(cli::OauthCommand),
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    let config = match &cli {
        Cli::Dev(args) => config::ServerConfig::dev_from_lookup(|key| args.lookup(key))?,
        _ => config::ServerConfig::from_env()?,
    };

    let embedded = Arc::new(EmbeddedProvider::new(config.embedded_config()).await?);
    let engine = embedded.engine();
    let access_ttl = config.oauth_access_ttl();

    match cli {
        Cli::Serve(args) => cli::serve(args, Arc::clone(&embedded), config).await,
        Cli::Dev(_) => cli::dev(Arc::clone(&embedded), config).await,
        Cli::Directory(cmd) => cli::directory(cmd, engine).await,
        Cli::Identity(cmd) => cli::identity(cmd, engine).await,
        Cli::Svc(cmd) => cli::svc(cmd, engine).await,
        Cli::Oauth(cmd) => cli::oauth(cmd, engine, access_ttl).await,
    }
}
