use std::time::Duration;

use secrecy::SecretString;
use pyratite::EmbeddedConfig;
use tokio::net::TcpListener;
use tracing::info;
use tracing_subscriber::EnvFilter;

/// A local PostgreSQL database, or a SQLite file in the working directory
/// when built with `--no-default-features --features sqlite`.
#[cfg(feature = "postgres")]
const DEFAULT_DATABASE_URL: &str = "postgres://localhost/pyratite_demo_embedded";
#[cfg(feature = "sqlite")]
const DEFAULT_DATABASE_URL: &str = "sqlite://./pyratite-demo-embedded.db";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("info".parse()?))
        .init();

    let bind = std::env::var("DEMO_BIND").unwrap_or_else(|_| "127.0.0.1:3100".into());
    let database_url =
        std::env::var("DATABASE_URL").unwrap_or_else(|_| DEFAULT_DATABASE_URL.into());
    let pepper = std::env::var("PYRATITE_PEPPER")
        .map_err(|_| anyhow::anyhow!("PYRATITE_PEPPER is required; see demo/README.md"))?;

    // Bare names resolve only when a directory is named for them, as with
    // pyratite-server's setting of the same name.
    let bare_identifier_directory = std::env::var("PYRATITE_BARE_IDENTIFIER_DIRECTORY")
        .ok()
        .filter(|value| !value.is_empty())
        .map(|value| value.parse::<uuid::Uuid>())
        .transpose()?;

    // The database URL can carry a password, so it is not logged.
    info!(%bind, "embedded demo starting");
    let auth = pyratite::embedded(EmbeddedConfig {
        database_url: SecretString::from(database_url),
        pepper: SecretString::from(pepper),
        session_ttl: Duration::from_secs(72 * 60 * 60),
        bare_identifier_directory,
        dev: false,
    })
    .await?;

    let listener = TcpListener::bind(&bind).await?;
    info!("embedded demo listening at http://{bind}");
    axum::serve(listener, pyratite_demo_common::app(auth)).await?;
    Ok(())
}
