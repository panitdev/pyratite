use std::net::SocketAddr;
use std::sync::Arc;

use clap::Args;
use tokio::net::TcpListener;
use tracing::info;

use pyratite::EmbeddedProvider;

use crate::api;
use crate::config::ServerConfig;

#[derive(Args)]
pub struct ServeArgs {
    #[arg(long, env = "PYRATITE_BIND")]
    bind: Option<String>,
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
