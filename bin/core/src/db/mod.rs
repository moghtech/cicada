use std::str::FromStr;
use std::sync::OnceLock;

use mogh_error::anyhow::Context as _;
use sqlx::{
  PgPool,
  postgres::{PgConnectOptions, PgPoolOptions},
};

use crate::config::core_config;

pub mod query;
pub mod row;
pub mod sql;
#[cfg(test)]
mod tests;

static POOL: OnceLock<PgPool> = OnceLock::new();

/// Get the global Postgres pool. Panics if [init] was not called.
pub fn pool() -> &'static PgPool {
  POOL.get().expect("db::init() was not called")
}

/// Set the global pool directly. Used by integration tests
/// ([sqlx::test] provides its own per-test pool).
#[cfg(test)]
pub fn set_pool(pool: PgPool) {
  let _ = POOL.set(pool);
}

pub static MIGRATOR: sqlx::migrate::Migrator =
  sqlx::migrate!("src/db/migrations");

pub async fn init() -> mogh_error::Result<()> {
  let config = core_config();

  let mut options = PgConnectOptions::from_str(&config.database.uri)
    .context(
      "Invalid database uri. Cicada requires a Postgres connection string, eg. postgres://cicada:password@localhost:5432/cicada",
    )?;

  if !config.database.username.is_empty() {
    options = options.username(&config.database.username);
  }
  if !config.database.password.is_empty() {
    options = options.password(&config.database.password);
  }
  if options.get_database().is_none() {
    options = options.database(&config.database.db_name);
  }

  let pool = PgPoolOptions::new()
    .max_connections(10)
    .connect_with(options)
    .await
    .context("Failed to connect to database")?;

  MIGRATOR
    .run(&pool)
    .await
    .context("Failed to run database migrations")?;

  let _ = POOL.set(pool);

  Ok(())
}
