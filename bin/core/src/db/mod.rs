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
  let options = pin_read_committed(options);

  info!("Connecting to database...");

  let pool = connect(options).await?;

  check_server_version(server_version_num(&pool).await?)?;
  check_read_committed(pool_isolation(&pool).await?)?;

  info!("Connected to database. Running migrations...");

  MIGRATOR
    .run(&pool)
    .await
    .context("Failed to run database migrations")?;

  info!("Migrations complete. Database is ready to use.");

  let _ = POOL.set(pool);

  Ok(())
}

/// The oldest Postgres the schema supports, as `server_version_num`:
/// 15 (`NULLS NOT DISTINCT` on the audit log's read dedupe index;
/// the key-chain walk's `CYCLE` clause needs 14).
const MIN_SERVER_VERSION_NUM: i32 = 150000;

/// The connected server's `server_version_num` (eg. 170004).
async fn server_version_num(
  pool: &PgPool,
) -> mogh_error::Result<i32> {
  let num =
    sqlx::query_scalar::<_, String>("SHOW server_version_num")
      .fetch_one(pool)
      .await
      .context("Failed to query the Postgres server version")?;
  num
    .trim()
    .parse()
    .with_context(|| {
      format!("Unexpected Postgres server_version_num '{num}'")
    })
    .map_err(Into::into)
}

/// Refuses a server older than [MIN_SERVER_VERSION_NUM] with a
/// clear error, instead of the migration failing halfway through
/// on a syntax error.
fn check_server_version(num: i32) -> mogh_error::Result<()> {
  if num < MIN_SERVER_VERSION_NUM {
    return Err(
      mogh_error::anyhow::anyhow!(
        "Cicada requires PostgreSQL 15 or newer, but the database \
        server is version {}.{} (server_version_num {num}). \
        Upgrade Postgres before starting Core.",
        num / 10000,
        num % 10000,
      )
      .into(),
    );
  }
  Ok(())
}

/// Pins every pool connection to READ COMMITTED, whatever
/// `default_transaction_isolation` the database or role sets (the
/// startup option wins over both). The key chain trigger, the super
/// admin guard and several `FOR SHARE` checks rely on each
/// statement taking a fresh snapshot after its locks: under
/// REPEATABLE READ two crossing key chain edits can both commit a
/// loop.
///
/// The option only reaches Postgres on a direct connection (or
/// through a pooler forwarding it). PgBouncer refuses a connection
/// carrying it unless `ignore_startup_parameters` lists `options`
/// (the error names the parameter, see [connect]), and then drops
/// it, so the server's default applies: [check_read_committed]
/// verifies at startup that it is READ COMMITTED either way.
fn pin_read_committed(options: PgConnectOptions) -> PgConnectOptions {
  options
    .options([("default_transaction_isolation", "read committed")])
}

/// The isolation level a pool connection runs at, as
/// (`default_transaction_isolation`, `transaction_isolation`),
/// both read on the same pooled connection.
async fn pool_isolation(
  pool: &PgPool,
) -> mogh_error::Result<(String, String)> {
  let mut conn = pool
    .acquire()
    .await
    .context("Failed to acquire a database connection")?;
  let default: String =
    sqlx::query_scalar("SHOW default_transaction_isolation")
      .fetch_one(&mut *conn)
      .await
      .context("Failed to query the default transaction isolation")?;
  let current: String =
    sqlx::query_scalar("SHOW transaction_isolation")
      .fetch_one(&mut *conn)
      .await
      .context("Failed to query the transaction isolation")?;
  Ok((default, current))
}

/// Refuses to start (before migrating) when the connections do not
/// run at READ COMMITTED: the pin ([pin_read_committed]) did not
/// take effect, eg. behind a pooler that dropped it, and the
/// database or role default is another level. Running on would
/// quietly weaken the guards the pin exists for.
fn check_read_committed(
  (default, current): (String, String),
) -> mogh_error::Result<()> {
  const LEVEL: &str = "read committed";
  if default == LEVEL && current == LEVEL {
    return Ok(());
  }
  Err(
    mogh_error::anyhow::anyhow!(
      "Cicada requires READ COMMITTED, but its database connections \
      run at '{current}' (default_transaction_isolation \
      '{default}'). Core pins the level with a startup option \
      (options=-c default_transaction_isolation=read\\ committed), \
      which did not reach the server: a connection pooler such as \
      PgBouncer drops it when its ignore_startup_parameters lists \
      'options'. Connect Core to Postgres directly, or keep the \
      server's default at READ COMMITTED (the Postgres default): \
      ALTER ROLE <user> RESET default_transaction_isolation / \
      ALTER DATABASE <db> RESET default_transaction_isolation, or \
      remove the setting from postgresql.conf."
    )
    .into(),
  )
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
    Err(e) if pooler_refused_startup(&e) => Err(e).context(
      "Failed to connect to database: a connection pooler (eg. \
      PgBouncer) refused a startup parameter: the driver's \
      extra_float_digits, or the option Core pins READ COMMITTED \
      with (options=-c default_transaction_isolation=read\\ \
      committed). Connect Core to Postgres directly, or set \
      PgBouncer's ignore_startup_parameters = extra_float_digits, \
      options (it then drops the pin: keep the server's \
      default_transaction_isolation at READ COMMITTED, the Postgres \
      default, which Core checks at startup).",
    )?,
    Err(e) => Err(e).context("Failed to connect to database")?,
  }
}

/// Whether the error is a pooler (PgBouncer) refusing a startup
/// parameter: sqlx's `extra_float_digits` on a stock PgBouncer
/// ("unsupported startup parameter: extra_float_digits"), or, once
/// that one is ignored, the option [pin_read_committed] sets
/// ("unsupported startup parameter in options: ...").
fn pooler_refused_startup(e: &sqlx::Error) -> bool {
  matches!(
    e,
    sqlx::Error::Database(db)
      if db.message().contains("unsupported startup parameter")
  )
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

#[cfg(test)]
mod version_tests {
  use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

  use super::*;

  #[test]
  fn server_version_floor() {
    assert!(check_server_version(140013).is_err());
    assert!(check_server_version(149999).is_err());
    assert!(check_server_version(150000).is_ok());
    assert!(check_server_version(180006).is_ok());
    let message = format!(
      "{:#}",
      check_server_version(140013).unwrap_err().error
    );
    assert!(message.contains("PostgreSQL 15"), "{message}");
    assert!(message.contains("14.13"), "{message}");
  }

  /// The pin overrides a session default set before it (a database
  /// or role `default_transaction_isolation` behaves the same way:
  /// the startup option outranks both), and the live test server
  /// passes the version floor.
  #[sqlx::test(migrations = false)]
  async fn connections_pinned_read_committed(
    pool_options: PgPoolOptions,
    connect_options: PgConnectOptions,
  ) {
    let options = pin_read_committed(connect_options.options([(
      "default_transaction_isolation",
      "repeatable read",
    )]));
    let pool = pool_options.connect_with(options).await.unwrap();
    let isolation: String =
      sqlx::query_scalar("SHOW transaction_isolation")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(isolation, "read committed");
    // A transaction started without an explicit level runs at it.
    let mut tx = pool.begin().await.unwrap();
    let in_tx: String =
      sqlx::query_scalar("SHOW transaction_isolation")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(in_tx, "read committed");
    tx.rollback().await.unwrap();

    check_server_version(server_version_num(&pool).await.unwrap())
      .unwrap();
    check_read_committed(pool_isolation(&pool).await.unwrap())
      .unwrap();
  }

  /// Without the pin (the option dropped on the way, a pooler's
  /// doing) and a non default level, startup is refused.
  #[sqlx::test(migrations = false)]
  async fn unpinned_isolation_refused(
    pool_options: PgPoolOptions,
    connect_options: PgConnectOptions,
  ) {
    let pool = pool_options
      .connect_with(connect_options.options([(
        "default_transaction_isolation",
        "repeatable read",
      )]))
      .await
      .unwrap();
    let isolation = pool_isolation(&pool).await.unwrap();
    assert_eq!(
      isolation,
      (
        String::from("repeatable read"),
        String::from("repeatable read")
      )
    );
    let message = format!(
      "{:#}",
      check_read_committed(isolation).unwrap_err().error
    );
    assert!(message.contains("READ COMMITTED"), "{message}");
    assert!(message.contains("PgBouncer"), "{message}");
  }

  #[test]
  fn read_committed_check() {
    let level = |default: &str, current: &str| {
      (String::from(default), String::from(current))
    };
    check_read_committed(level("read committed", "read committed"))
      .unwrap();
    for (default, current) in [
      ("repeatable read", "repeatable read"),
      ("serializable", "serializable"),
      ("read committed", "repeatable read"),
      ("repeatable read", "read committed"),
    ] {
      assert!(
        check_read_committed(level(default, current)).is_err(),
        "{default} / {current}"
      );
    }
  }
}
