#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::TcpListener;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use stackscan_server::cache::CacheStore;
use stackscan_server::config::AppConfig;
use stackscan_server::github::{GitHubClient, ReqwestGitHubClient};
use stackscan_server::routes::{AppState, build_router};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("stackscan_server=info,tower_http=info")),
        )
        .init();

    if let Err(err) = run().await {
        error!(error = %err, "StackScan server terminated with error");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let config = AppConfig::from_env()?;
    let cache = Arc::new(CacheStore::open(
        &config.database_path,
        config.cache_ttl_secs,
    )?);
    let startup_now = chrono::Utc::now().timestamp();
    match cache.purge_expired_sessions(startup_now) {
        Ok(purged) if purged > 0 => info!(purged, "Purged expired sessions on startup"),
        Ok(_) => {}
        Err(err) => warn!(error = %err, "Failed to purge expired sessions on startup"),
    }
    match cache.purge_expired_cache(startup_now) {
        Ok((profiles, repos)) if profiles > 0 || repos > 0 => {
            info!(profiles, repos, "Purged expired cache snapshots on startup");
        }
        Ok(_) => {}
        Err(err) => warn!(error = %err, "Failed to purge expired cache snapshots on startup"),
    }

    let cleanup_cache = Arc::clone(&cache);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(3600));
        interval.tick().await;
        loop {
            interval.tick().await;
            let now = chrono::Utc::now().timestamp();
            if let Err(err) = cleanup_cache.purge_expired_sessions(now) {
                warn!(error = %err, "Hourly expired session purge failed");
            }
            if let Err(err) = cleanup_cache.purge_expired_cache(now) {
                warn!(error = %err, "Hourly expired cache purge failed");
            }
        }
    });

    let github: Arc<dyn GitHubClient> = Arc::new(ReqwestGitHubClient::new(
        config.github_api_base.clone(),
        config.github_oauth_base.clone(),
        config.github_pat.clone(),
    )?);

    let bind_addr = format!("{}:{}", config.host, config.port);
    let oauth_enabled = config.oauth_enabled();
    let static_dir = config.static_dir.display().to_string();

    let state = AppState::new(config, cache, github);
    let app = build_router(state);

    let listener = TcpListener::bind(&bind_addr).await?;
    info!(
        address = %bind_addr,
        oauth_enabled,
        static_dir,
        "StackScan Rust server listening"
    );

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;

    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    info!("Shutdown signal received, draining connections");
}
