use infra_engine::{api, config::Config, db, vault, worker, AppState};
use tracing_subscriber::EnvFilter;

const USAGE: &str =
    "usage: aigameria-infra [serve|migrate|rewrap-credentials|backup <file>|healthcheck]";

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    let command = std::env::args().nth(1).unwrap_or_else(|| "serve".into());
    let result = match command.as_str() {
        "serve" => serve().await,
        "migrate" => migrate().await,
        "rewrap-credentials" => rewrap().await,
        "backup" => backup().await,
        "healthcheck" => healthcheck().await,
        _ => Err(USAGE.to_string()),
    };
    if let Err(error) = result {
        tracing::error!(%error, "command failed");
        std::process::exit(1);
    }
}

async fn load() -> Result<AppState, String> {
    let config = Config::from_env()?;
    AppState::build(config).await
}

async fn serve() -> Result<(), String> {
    let state = load().await?;
    if state.config.worker_enabled {
        tokio::spawn(worker::run(state.clone()));
    }
    let addr = state.config.bind_addr.clone();
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .map_err(|e| format!("bind {addr}: {e}"))?;
    tracing::info!(%addr, "listening");
    axum::serve(listener, api::router(state))
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|e| format!("server: {e}"))
}

async fn migrate() -> Result<(), String> {
    let config = Config::from_env()?;
    let pool = db::connect(&config.database_url).await?;
    db::migrate(&pool).await
}

async fn rewrap() -> Result<(), String> {
    let state = load().await?;
    let count = vault::rewrap_all(&state)
        .await
        .map_err(|e| format!("{e:?}"))?;
    tracing::info!(count, "credentials re-encrypted under the active key");
    Ok(())
}

async fn backup() -> Result<(), String> {
    let path = std::env::args().nth(2).ok_or_else(|| USAGE.to_string())?;
    let state = load().await?;
    db::backup(&state.pool, &path).await?;
    tracing::info!(%path, "backup written");
    Ok(())
}

/// Used by the container health check: asks the running service for its readiness.
async fn healthcheck() -> Result<(), String> {
    let bind = std::env::var("BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".into());
    let port = bind.rsplit(':').next().unwrap_or("8080");
    let response = reqwest::get(format!("http://127.0.0.1:{port}/ready"))
        .await
        .map_err(|e| e.to_string())?;
    if response.status().is_success() {
        Ok(())
    } else {
        Err(format!("readiness returned {}", response.status()))
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = terminate.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
