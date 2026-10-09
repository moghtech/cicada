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
pub mod records;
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
  let base = pin_read_committed(name_application(options));
  let options = with_statement_timeout(
    base.clone(),
    config.database.statement_timeout_secs,
  );

  info!("Connecting to database...");

  let pool =
    connect(options, config.database.max_connections).await?;

  check_server_version(server_version_num(&pool).await?)?;
  check_read_committed(pool_isolation(&pool).await?)?;
  if config.database.statement_timeout_secs > 0 {
    check_statement_timeout(
      config.database.statement_timeout_secs,
      pool_statement_timeout_ms(&pool).await?,
    )?;
  }

  info!("Connected to database. Running migrations...");

  run_migrations(&MIGRATOR, &migration_options(base)).await?;

  info!("Migrations complete. Database is ready to use.");

  let _ = POOL.set(pool);

  Ok(())
}

/// Derives the id of the Cicada this database holds, which Core
/// serves as its own (`GET /id`, `GetCoreInfo`): an opaque hash of
/// the Postgres cluster's system identifier and the database's oid.
/// It survives restarts, and a database restored into another
/// cluster or database gets a new one, which is harmless: nothing keeps it, it only tells one Core from
/// another. Fails on a role that may not call
/// `pg_control_system()` (every role may, unless revoked).
pub async fn derive_core_id(
  pool: &PgPool,
) -> mogh_error::Result<String> {
  use sha2::Digest as _;
  let (cluster, database): (String, String) = sqlx::query_as(
    "SELECT system_identifier::text, (SELECT oid::text FROM \
    pg_database WHERE datname = current_database()) FROM \
    pg_control_system()",
  )
  .fetch_one(pool)
  .await
  .context(
    "Failed to query the database's identity (pg_control_system)",
  )?;
  let mut hasher = sha2::Sha256::new();
  hasher.update(b"cicada-core-id\n");
  hasher.update(cluster.as_bytes());
  hasher.update(b"\n");
  hasher.update(database.as_bytes());
  Ok(data_encoding::HEXLOWER.encode(&hasher.finalize()))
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

/// Runs every pool connection with Postgres' `statement_timeout` at
/// `secs` (`database.statement_timeout_secs`), set with a startup
/// option like [pin_read_committed]'s: a statement running longer
/// is cancelled. `0` sets none, the server's own applies.
///
/// A pooler which drops the option (see [pin_read_committed]) drops
/// this one too: [check_statement_timeout] refuses to start then.
fn with_statement_timeout(
  options: PgConnectOptions,
  secs: u64,
) -> PgConnectOptions {
  if secs == 0 {
    return options;
  }
  options.options([("statement_timeout", format!("{secs}s"))])
}

/// The options of the connection the migrations run on: the pool's
/// ([pin_read_committed], the application name), with a
/// `statement_timeout` of 0 rather than the pool's
/// `database.statement_timeout_secs` (60 by default). A migration
/// on a big table (an index, a rewrite) may run longer, and one
/// cancelled stops every start at it. The startup option outranks a
/// role or database default too; a pooler dropping it (see
/// [pin_read_committed]) leaves the server's own, as for the pool.
fn migration_options(options: PgConnectOptions) -> PgConnectOptions {
  options.options([("statement_timeout", "0")])
}

/// Runs `migrator` on a connection of its own, opened with
/// `options` ([migration_options]) and closed after, so no pool
/// connection ever runs without the statement timeout. (A pool of
/// one rather than a bare connection: `Migrator::run` over a
/// `&mut PgConnection` makes Core's startup future fail the `Send`
/// bound of the spawn running it.)
async fn run_migrations(
  migrator: &sqlx::migrate::Migrator,
  options: &PgConnectOptions,
) -> mogh_error::Result<()> {
  let pool = PgPoolOptions::new()
    .max_connections(1)
    .connect_with(options.clone())
    .await
    .context("Failed to connect to database for the migrations")?;
  let migrated = migrator
    .run(&pool)
    .await
    .context("Failed to run database migrations");
  pool.close().await;
  migrated.map_err(Into::into)
}

/// The `statement_timeout` a pool connection runs with, in
/// milliseconds (`0` for none).
async fn pool_statement_timeout_ms(
  pool: &PgPool,
) -> mogh_error::Result<i64> {
  let setting: String = sqlx::query_scalar(
    "SELECT setting FROM pg_settings WHERE name = 'statement_timeout'",
  )
  .fetch_one(pool)
  .await
  .context("Failed to query the statement timeout")?;
  setting
    .trim()
    .parse()
    .with_context(|| {
      format!("Unexpected Postgres statement_timeout '{setting}'")
    })
    .map_err(Into::into)
}

/// Refuses to start when the connections don't run with the
/// `statement_timeout` of `database.statement_timeout_secs`
/// ([with_statement_timeout]): the option did not reach the server,
/// eg. behind a pooler that dropped it.
fn check_statement_timeout(
  secs: u64,
  actual_ms: i64,
) -> mogh_error::Result<()> {
  if i64::try_from(secs.saturating_mul(1000)) == Ok(actual_ms) {
    return Ok(());
  }
  Err(
    mogh_error::anyhow::anyhow!(
      "Cicada's database connections run with a statement_timeout \
      of {actual_ms}ms, not the {secs}s 'database.statement_timeout_secs' \
      sets. Core sets it with a startup option (options=-c \
      statement_timeout={secs}s), which did not reach the server: a \
      connection pooler such as PgBouncer drops it when its \
      ignore_startup_parameters lists 'options'. Connect Core to \
      Postgres directly, or set the timeout on Core's role instead \
      (ALTER ROLE <user> SET statement_timeout = '{secs}s') and \
      'database.statement_timeout_secs' to 0 (its default is 60)."
    )
    .into(),
  )
}

/// The `application_name` Core's connections report, so its
/// sessions are told apart in `pg_stat_activity`, the server log
/// and a pooler's client list.
const APPLICATION_NAME: &str = "cicada-core";

/// Names the connections [APPLICATION_NAME], unless the database
/// uri named them (`?application_name=`).
fn name_application(options: PgConnectOptions) -> PgConnectOptions {
  if options.get_application_name().is_some() {
    options
  } else {
    options.application_name(APPLICATION_NAME)
  }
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

/// Connects the pool of up to `max_connections` connections
/// (`database.max_connections`), creating the configured database
/// first if it does not exist yet.
///
/// sqlx's `test_before_acquire` stays on (its default): every idle
/// connection handed out is pinged first, a round trip per query
/// (most queries acquire their own). That is what replaces the
/// connections a database restart or failover broke before a query
/// runs on one; turned off (with a `max_lifetime` / `idle_timeout`),
/// the first query on each broken connection would fail instead.
/// Invisible on a local socket, a few milliseconds per request
/// against a remote managed Postgres.
async fn connect(
  options: PgConnectOptions,
  max_connections: u32,
) -> mogh_error::Result<PgPool> {
  let pool_options =
    || PgPoolOptions::new().max_connections(max_connections);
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

  /// Core's sessions carry its application name on the server,
  /// unless the uri named them.
  #[sqlx::test(migrations = false)]
  async fn connections_carry_the_application_name(
    pool_options: PgPoolOptions,
    connect_options: PgConnectOptions,
  ) {
    for (options, expected) in [
      (connect_options.clone(), APPLICATION_NAME),
      (
        connect_options.application_name("from-the-uri"),
        "from-the-uri",
      ),
    ] {
      let pool = pool_options
        .clone()
        .connect_with(name_application(options))
        .await
        .unwrap();
      let name: String = sqlx::query_scalar("SHOW application_name")
        .fetch_one(&pool)
        .await
        .unwrap();
      assert_eq!(name, expected);
    }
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

  /// `database.statement_timeout_secs` sets the statement_timeout
  /// every pool connection runs with (a statement running longer is
  /// cancelled), and `database.max_connections` the pool's size. `0`
  /// sets no timeout: the server's own applies (none here). A
  /// connection without the configured timeout fails the startup
  /// check.
  #[sqlx::test(migrations = false)]
  async fn connections_run_with_the_statement_timeout(
    _pool_options: PgPoolOptions,
    connect_options: PgConnectOptions,
  ) {
    // Beside the READ COMMITTED pin, as Core connects.
    let options = with_statement_timeout(
      pin_read_committed(connect_options.clone().options([(
        "default_transaction_isolation",
        "repeatable read",
      )])),
      1,
    );
    let pool = connect(options, 3).await.unwrap();
    assert_eq!(pool.options().get_max_connections(), 3);
    let shown: String = sqlx::query_scalar("SHOW statement_timeout")
      .fetch_one(&pool)
      .await
      .unwrap();
    assert_eq!(shown, "1s");
    check_read_committed(pool_isolation(&pool).await.unwrap())
      .unwrap();
    let ms = pool_statement_timeout_ms(&pool).await.unwrap();
    assert_eq!(ms, 1000);
    check_statement_timeout(1, ms).unwrap();
    // 57014 query_canceled.
    let err = sqlx::query("SELECT pg_sleep(5)")
      .execute(&pool)
      .await
      .unwrap_err();
    assert_eq!(
      err.as_database_error().and_then(|e| e.code()).as_deref(),
      Some("57014"),
      "{err}"
    );

    let pool = connect(with_statement_timeout(connect_options, 0), 1)
      .await
      .unwrap();
    assert_eq!(pool.options().get_max_connections(), 1);
    let shown: String = sqlx::query_scalar("SHOW statement_timeout")
      .fetch_one(&pool)
      .await
      .unwrap();
    assert_eq!(shown, "0");
    let ms = pool_statement_timeout_ms(&pool).await.unwrap();
    let message = format!(
      "{:#}",
      check_statement_timeout(30, ms).unwrap_err().error
    );
    assert!(message.contains("PgBouncer"), "{message}");
  }

  /// The migrations run on their own connection without the pool's
  /// statement_timeout: a migration running longer than
  /// `database.statement_timeout_secs` (60 by default) is not
  /// cancelled, which would stop every start at it. On a pool
  /// connection (1 s here) the same migration is.
  #[sqlx::test(migrations = false)]
  async fn migrations_run_without_the_statement_timeout(
    _pool_options: PgPoolOptions,
    connect_options: PgConnectOptions,
  ) {
    let dir = std::env::temp_dir()
      .join(format!("cicada-test-{}-migrations", sql::new_id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
      dir.join("1_slow.sql"),
      "SELECT pg_sleep(1.5); CREATE TABLE slow_migration (id INT);",
    )
    .unwrap();
    let migrator =
      sqlx::migrate::Migrator::new(dir.as_path()).await.unwrap();
    let base = pin_read_committed(name_application(connect_options));

    // As the pool runs (and the migrations ran): cancelled, 57014.
    // The failed run keeps its advisory lock on that connection:
    // closed with the pool.
    let pool = connect(with_statement_timeout(base.clone(), 1), 1)
      .await
      .unwrap();
    let err = migrator.run(&pool).await.unwrap_err();
    assert!(format!("{err}").contains("statement timeout"), "{err}");
    pool.close().await;

    run_migrations(&migrator, &migration_options(base.clone()))
      .await
      .unwrap();
    let pool =
      connect(with_statement_timeout(base, 1), 1).await.unwrap();
    let applied: i64 = sqlx::query_scalar(
      "SELECT count(*) FROM _sqlx_migrations WHERE success",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(applied, 1);
    sqlx::query("SELECT id FROM slow_migration")
      .fetch_all(&pool)
      .await
      .unwrap();
    // The pool's connections keep their timeout.
    assert_eq!(pool_statement_timeout_ms(&pool).await.unwrap(), 1000);
    std::fs::remove_dir_all(dir).unwrap();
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
