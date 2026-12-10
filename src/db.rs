use std::{
    str::FromStr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use sqlx::{
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
    SqlitePool,
};

use crate::error::ApiResult;

pub async fn connect(url: &str) -> Result<SqlitePool, String> {
    let options = SqliteConnectOptions::from_str(url)
        .map_err(|e| format!("DATABASE_URL is invalid: {e}"))?
        .create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(SqliteJournalMode::Wal)
        .busy_timeout(Duration::from_secs(5));
    SqlitePoolOptions::new()
        .max_connections(8)
        .connect_with(options)
        .await
        .map_err(|e| format!("database connection failed: {e}"))
}

pub async fn migrate(pool: &SqlitePool) -> Result<(), String> {
    sqlx::migrate!("./migrations")
        .run(pool)
        .await
        .map_err(|e| format!("migration failed: {e}"))
}

/// Unix time in seconds.
pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

pub async fn audit(
    pool: &SqlitePool,
    org_id: Option<&str>,
    actor: Option<&str>,
    action: &str,
    target: &str,
) -> ApiResult<()> {
    sqlx::query(
        "INSERT INTO audit_log (org_id, actor_user_id, action, target, created_at) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(org_id)
    .bind(actor)
    .bind(action)
    .bind(target)
    .bind(now())
    .execute(pool)
    .await?;
    Ok(())
}


/// Writes a consistent copy of the database to `path` (SQLite VACUUM INTO).
pub async fn backup(pool: &SqlitePool, path: &str) -> Result<(), String> {
    if path.contains('\'') {
        return Err("backup path must not contain quotes".into());
    }
    let sql = format!("VACUUM INTO '{path}'");
    sqlx::query(&sql)
        .execute(pool)
        .await
        .map(|_| ())
        .map_err(|e| format!("backup failed: {e}"))
}
