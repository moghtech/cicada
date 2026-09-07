use std::str::FromStr;
use std::sync::OnceLock;

use mogh_error::anyhow::Context as _;
use sqlx::{
  Connection as _, Executor as _, PgPool,
  postgres::{PgConnectOptions, PgConnection, PgPoolOptions},
};
use tracing::info;

use crate::config::core_config;

pub mod query;
pub mod row;
pub mod sql;
#[cfg(test)]
pub(crate) mod tests;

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

#[instrument("ConnectDatabase")]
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

  info!("Connecting to database...");

  let pool = connect(options).await?;

  info!("Connected to database. Running migrations...");

  MIGRATOR
    .run(&pool)
    .await
    .context("Failed to run database migrations")?;

  info!("Migrations complete. Database is ready to use.");

  let _ = POOL.set(pool);

  Ok(())
}

/// Connects the pool, creating the configured database first
/// if it does not exist yet.
async fn connect(
  options: PgConnectOptions,
) -> mogh_error::Result<PgPool> {
  let pool_options = || PgPoolOptions::new().max_connections(10);
  match pool_options().connect_with(options.clone()).await {
    Ok(pool) => Ok(pool),
    Err(e) if database_missing(&e) => {
      create_database(&options).await?;
      pool_options()
        .connect_with(options)
        .await
        .context("Failed to connect to database")
        .map_err(Into::into)
    }
    Err(e) => Err(e).context("Failed to connect to database")?,
  }
}

/// Whether the error is Postgres `invalid_catalog_name` (3D000),
/// ie. the configured database does not exist.
fn database_missing(e: &sqlx::Error) -> bool {
  matches!(
    e,
    sqlx::Error::Database(db) if db.code().as_deref() == Some("3D000")
  )
}

/// Creates the configured database via the `postgres` maintenance
/// database, using the same credentials. Postgres does not create
/// databases on connect (unlike the previous SurrealDB setup),
/// so first startup against a fresh server lands here.
#[instrument("CreateDatabase")]
async fn create_database(
  options: &PgConnectOptions,
) -> mogh_error::Result<()> {
  let name = options.get_database().unwrap_or("cicada").to_string();
  info!("Database '{name}' does not exist, creating it");
  let mut conn =
    PgConnection::connect_with(&options.clone().database("postgres"))
      .await
      .with_context(|| {
        format!(
          "Database '{name}' does not exist, and connecting to the 'postgres' maintenance database to create it failed"
        )
      })?;
  conn
    .execute(sqlx::AssertSqlSafe(format!(
      "CREATE DATABASE \"{}\"",
      name.replace('"', "\"\"")
    )))
    .await
    .with_context(|| {
      format!(
        "Failed to create database '{name}'. Create it manually, or grant the configured database user the CREATEDB privilege."
      )
    })?;
  let _ = conn.close().await;
  Ok(())
}
