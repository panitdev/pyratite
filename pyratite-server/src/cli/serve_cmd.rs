use std::net::SocketAddr;
use std::sync::Arc;

use clap::Args;
use tokio::net::TcpListener;
use tracing::{info, warn};

use pyratite::EmbeddedProvider;

use crate::api;
use crate::config::ServerConfig;

#[derive(Args)]
pub struct ServeArgs {
    #[arg(long, env = "PYRATITE_BIND")]
    bind: Option<String>,
}

/// `pyratite-server dev`: a server for local development, configured by
/// `pyratite::dev` where the environment and these flags leave a setting
/// unset.
#[derive(Args)]
pub struct DevArgs {
    /// Address to listen on [default: 127.0.0.1:3000]
    #[arg(long, env = "PYRATITE_BIND")]
    pub bind: Option<String>,
    /// Database [default: sqlite://./pyratite.db on SQLite builds]
    #[arg(long, env = "DATABASE_URL", hide_env_values = true)]
    pub database_url: Option<String>,
    /// Origin of the sign-in UI [default: this server, http://localhost:<port>]
    #[arg(long, env = "PYRATITE_AUTH_UI_ORIGIN")]
    pub auth_ui_origin: Option<String>,
}

impl DevArgs {
    /// The environment as the dev command sees it: these flags, then the
    /// process environment.
    pub fn lookup(&self, key: &str) -> Option<String> {
        let flag = match key {
            "PYRATITE_BIND" => &self.bind,
            "DATABASE_URL" => &self.database_url,
            "PYRATITE_AUTH_UI_ORIGIN" => &self.auth_ui_origin,
            _ => &None,
        };
        flag.clone().or_else(|| std::env::var(key).ok())
    }
}

/// Runs `pyratite-server dev` with `config` from
/// [`ServerConfig::dev_from_lookup`].
pub async fn dev(embedded: Arc<EmbeddedProvider>, config: ServerConfig) -> anyhow::Result<()> {
    let origin = pyratite::dev::local_origin(&config.bind_addr)?;
    warn!(
        "DEVELOPMENT MODE: not for production. The default pepper is public, cookies \
         are host-only, and sign-up is open. Serving {origin}, auth UI at {}",
        config.auth_ui_origin
    );
    if !pyratite::dev::is_loopback(&config.bind_addr) {
        warn!(
            bind = %config.bind_addr,
            "development server bound beyond loopback: other machines can reach it"
        );
    }
    let bind = config.bind_addr.clone();
    serve(ServeArgs { bind: Some(bind) }, embedded, config).await
}

pub async fn serve(
    args: ServeArgs,
    embedded: Arc<EmbeddedProvider>,
    config: ServerConfig,
) -> anyhow::Result<()> {
    let bind = args.bind.unwrap_or_else(|| config.bind_addr.clone());
    let config = Arc::new(config);
    let app = api::router(embedded, config).await?;

    let listener = TcpListener::bind(&bind).await?;
    info!(addr = %bind, "pyratite-server listening");

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}
