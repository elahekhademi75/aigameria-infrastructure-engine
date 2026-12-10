//! AIGAMERIA Infrastructure Engine.
//!
//! A standalone multi-tenant service: identities and organizations, an encrypted credential
//! vault, AI provider adapters, approval-gated background tasks, a REST API and an MCP endpoint.

use std::{sync::Arc, time::Duration};

use sqlx::SqlitePool;

pub mod aigameria;
pub mod api;
pub mod browser;
pub mod config;
pub mod crypto;
pub mod db;
pub mod email;
pub mod error;
pub mod identity;
pub mod mcp;
pub mod oauth;
pub mod providers;
pub mod subscriptions;
pub mod tasks;
pub mod tenancy;
pub mod vault;
pub mod worker;

/// Shared state handed to every handler and to the background worker.
#[derive(Clone)]
pub struct AppState {
    pub pool: SqlitePool,
    pub vault: Arc<crypto::Vault>,
    pub config: Arc<config::Config>,
    pub http: reqwest::Client,
}

impl AppState {
    /// Opens the database, applies embedded migrations and prepares the vault and HTTP client.
    pub async fn build(config: config::Config) -> Result<Self, String> {
        let pool = db::connect(&config.database_url).await?;
        db::migrate(&pool).await?;
        let vault = crypto::Vault::new(&config.vault_active_key_id, config.vault_keys.clone())?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("aigameria-infrastructure-engine/0.1")
            .build()
            .map_err(|e| format!("http client: {e}"))?;
        Ok(Self {
            pool,
            vault: Arc::new(vault),
            config: Arc::new(config),
            http,
        })
    }
}
