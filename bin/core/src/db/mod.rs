use std::str::FromStr;
use std::sync::{LazyLock, OnceLock};

use mogh_error::anyhow::Context as _;
use sqlx::{
  Connection as _, Executor as _, PgPool,
  postgres::{PgConnectOptions, PgConnection, PgPoolOptions},
};
use tracing::{info, warn};

use crate::config::core_config;

pub mod config;
pub mod payload;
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

/// The migrations embedded in this version.
///
/// It tolerates applied migrations it does not embed
/// (`ignore_missing`): a database a newer Cicada migrated. sqlx
/// alone refuses any such database (`VersionMissing`), although most
/// migrations leave an older version working. Whether this version
/// may run on it is the schema compatibility level's to say
/// ([SCHEMA_COMPAT]), checked before the migrations run ([migrate]).
pub static MIGRATOR: LazyLock<sqlx::migrate::Migrator> =
  LazyLock::new(|| {
    let mut migrator = sqlx::migrate!("src/db/migrations");
    migrator.set_ignore_missing(true);
    migrator
  });

/// The schema compatibility level of this version: the level its
/// migrations leave the database at (`schema_compat.level`), and
/// the highest one it runs on.
///
/// Migrations only run forward, so after an upgrade the database is
/// ahead of the version it came from. That version still starts on
/// it while the level is its own: the newer migrations added what
/// it can ignore (a table, an index, a column or `config` field it
/// never reads). A migration it must not run past raises the stored
/// level, and this constant is raised with it. A Cicada then refuses
/// to start on a database above its level, instead of misreading it
/// ([MigrationPlan::check]). The migrations README says which
/// changes raise the level.
pub const SCHEMA_COMPAT: i32 = 1;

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

  migrate(&pool, &MIGRATOR, &migration_options(base), SCHEMA_COMPAT)
    .await?;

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
/// the environment chains' `CYCLE` clause needs 14).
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
/// startup option wins over both). The key chain trigger, the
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
/// role or database default too. A pooler dropping it (see
/// [pin_read_committed]) would leave the server's own, the very
/// timeout the docs tell an operator behind PgBouncer to set on the
/// role: [run_migrations] sets 0 again with a statement.
fn migration_options(options: PgConnectOptions) -> PgConnectOptions {
  options.options([("statement_timeout", "0")])
}

/// Runs `migrator` on a connection of its own, opened with
/// `options` ([migration_options]) and closed after, so no pool
/// connection ever runs without the statement timeout. (A pool of
/// one rather than a bare connection: `Migrator::run` over a
/// `&mut PgConnection` makes Core's startup future fail the `Send`
/// bound of the spawn running it.)
///
/// Right after it connects, the connection runs
/// `SET statement_timeout = 0` as well as carrying the startup
/// option: the `SET` outranks a role or database default too, and a
/// pooler passes it on where it drops the startup option. A session
/// pooler keeps it for the connection's session, and session
/// pooling is the mode the migrator's advisory lock needs anyway.
async fn run_migrations(
  migrator: &sqlx::migrate::Migrator,
  options: &PgConnectOptions,
) -> mogh_error::Result<()> {
  let pool = PgPoolOptions::new()
    .max_connections(1)
    .after_connect(|conn, _| {
      Box::pin(async move {
        conn.execute("SET statement_timeout = 0").await.map(|_| ())
      })
    })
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

/// A migration the database records as applied (a row of sqlx's
/// `_sqlx_migrations`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct AppliedMigration {
  version: i64,
  description: String,
  installed_on: chrono::DateTime<chrono::Utc>,
}

impl std::fmt::Display for AppliedMigration {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(
      f,
      "{} '{}' (applied {})",
      self.version,
      self.description,
      self.installed_on.format("%Y-%m-%d %H:%M UTC")
    )
  }
}

/// A list of migrations, as the messages below name them.
fn listed<T: std::fmt::Display>(migrations: &[T]) -> String {
  migrations
    .iter()
    .map(ToString::to_string)
    .collect::<Vec<_>>()
    .join(", ")
}

/// Whether `table` exists in the schema new tables are created in:
/// the first schema of the search path. The migrations create their
/// tables there, sqlx's own `_sqlx_migrations` included. A table of
/// the same name further down the search path is another
/// application's.
async fn table_exists(
  pool: &PgPool,
  table: &'static str,
) -> mogh_error::Result<bool> {
  sqlx::query_scalar(
    "SELECT to_regclass(format('%I.%I', current_schema(), $1)) \
      IS NOT NULL",
  )
  .bind(table)
  .fetch_one(pool)
  .await
  .with_context(|| format!("Failed to query for the '{table}' table"))
  .map_err(Into::into)
}

/// The migrations applied to the database, in order. Empty on a
/// database no migration ran on yet.
async fn applied_migrations(
  pool: &PgPool,
) -> mogh_error::Result<Vec<AppliedMigration>> {
  if !table_exists(pool, "_sqlx_migrations").await? {
    return Ok(Vec::new());
  }
  Ok(
    sqlx::query_as::<_, (i64, String, chrono::DateTime<chrono::Utc>)>(
      "SELECT version, description, installed_on \
      FROM _sqlx_migrations WHERE success ORDER BY version",
    )
    .fetch_all(pool)
    .await
    .context("Failed to query the applied migrations")?
    .into_iter()
    .map(|(version, description, installed_on)| AppliedMigration {
      version,
      description,
      installed_on,
    })
    .collect(),
  )
}

/// The database's schema compatibility level
/// (`schema_compat.level`, see [SCHEMA_COMPAT]). None when the
/// table or its row is missing: on a database no migration ran on
/// yet.
async fn schema_compat_level(
  pool: &PgPool,
) -> mogh_error::Result<Option<i32>> {
  if !table_exists(pool, "schema_compat").await? {
    return Ok(None);
  }
  sqlx::query_scalar("SELECT level FROM schema_compat")
    .fetch_optional(pool)
    .await
    .context("Failed to query the schema compatibility level")
    .map_err(Into::into)
}

/// What a start finds in the database, read before anything runs:
/// what [migrate] decides on.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MigrationPlan {
  /// The schema compatibility level of the database. None on a
  /// database no migration ran on yet.
  level: Option<i32>,
  /// Whether migrations ran on the database before.
  migrated: bool,
  /// The applied migrations this version does not embed: a newer
  /// Cicada's.
  newer: Vec<AppliedMigration>,
  /// This version's migrations the database lacks, as
  /// `<version> '<description>'`.
  pending: Vec<String>,
}

impl MigrationPlan {
  /// Reads the database's level and its applied migrations, and
  /// compares them with the migrations of `migrator`.
  async fn read(
    pool: &PgPool,
    migrator: &sqlx::migrate::Migrator,
  ) -> mogh_error::Result<MigrationPlan> {
    let level = schema_compat_level(pool).await?;
    let applied = applied_migrations(pool).await?;
    let pending = migrator
      .iter()
      .filter(|migration| {
        !migration.migration_type.is_down_migration()
          && !applied
            .iter()
            .any(|applied| applied.version == migration.version)
      })
      .map(|migration| {
        format!("{} '{}'", migration.version, migration.description)
      })
      .collect();
    Ok(MigrationPlan {
      level,
      migrated: !applied.is_empty(),
      newer: applied
        .into_iter()
        .filter(|applied| !migrator.version_exists(applied.version))
        .collect(),
      pending,
    })
  }

  /// Refuses a database this version must not run on, `supported`
  /// being its schema compatibility level ([SCHEMA_COMPAT]):
  ///
  /// - one holding migrations but no level. Every database Cicada
  ///   migrated has one.
  /// - one above the level this version supports. A newer Cicada
  ///   migrated it past what this one reads correctly.
  /// - one holding migrations this version does not know while
  ///   lacking some it has. The two come from different lines of
  ///   versions, and sqlx would apply the missing ones out of order.
  ///
  /// sqlx alone refuses every database holding a migration the
  /// binary does not embed. [MIGRATOR] tolerates them, so these are
  /// the refusals that stay.
  fn check(&self, supported: i32) -> mogh_error::Result<()> {
    let refuse = |message: String| {
      Err(mogh_error::anyhow::anyhow!(message).into())
    };
    let Some(level) = self.level else {
      if self.migrated {
        return refuse(String::from(
          "This database holds applied migrations but no schema \
          compatibility level: the 'schema_compat' table or its row \
          is missing. Every database Cicada migrated has it, so the \
          row was removed by hand, or the migrations here belong to \
          another application. Cicada does not start on it.",
        ));
      }
      return Ok(());
    };
    if level > supported && self.newer.is_empty() {
      return refuse(format!(
        "This database is at schema compatibility level {level}, \
        above the level {supported} of this version, although it \
        holds no migration this version does not know. The \
        'schema_compat' row was changed by hand, or \
        db::SCHEMA_COMPAT is behind this version's migrations."
      ));
    }
    if level > supported {
      return refuse(format!(
        "This database was migrated by a newer Cicada, to schema \
        compatibility level {level}. This version runs on a \
        database up to level {supported}: the newer version changed \
        the data in a way this one would misread, so it does not \
        start. Run the newer version again, or restore the database \
        backup taken before the upgrade. The migrations this \
        version does not know: {}.",
        listed(&self.newer)
      ));
    }
    if !self.newer.is_empty() && !self.pending.is_empty() {
      return refuse(format!(
        "This database holds migrations this version does not know \
        ({}) and lacks migrations this version has ({}). The two \
        come from different lines of versions, and the missing \
        migrations would now run out of order. Cicada does not \
        start on it: run the version that migrated this database, \
        or a newer one of its line.",
        listed(&self.newer),
        listed(&self.pending)
      ));
    }
    Ok(())
  }

  /// The level the pending migrations raise the database from, when
  /// they raise it to `supported`.
  fn raised_from(&self, supported: i32) -> Option<i32> {
    self.level.filter(|level| *level < supported)
  }
}

/// Brings the database to this version's schema, or refuses it.
///
/// - A database this version must not run on is refused before
///   anything runs ([MigrationPlan::check]).
/// - A database a newer Cicada migrated within the level is run on
///   as it is, with a warning. The migrations it holds beyond this
///   version's are compatible by their level.
/// - The pending migrations of `migrator` run ([run_migrations], on
///   a connection of `options`). When they raise the level, the
///   warning comes before them: a run failing part-way may have
///   raised it already.
///
/// The level then is `supported` exactly. This version's migrations
/// raise it there, and a database past it was refused. Anything else
/// means the migrations and [SCHEMA_COMPAT] disagree, which is
/// refused too: a level set too low would let an older version run
/// on data it misreads.
///
/// Returns what it found before running.
async fn migrate(
  pool: &PgPool,
  migrator: &sqlx::migrate::Migrator,
  options: &PgConnectOptions,
  supported: i32,
) -> mogh_error::Result<MigrationPlan> {
  let plan = MigrationPlan::read(pool, migrator).await?;
  plan.check(supported)?;
  if !plan.newer.is_empty() {
    warn!(
      "Starting on a database that a newer Cicada migrated. It \
      holds migrations this version does not know ({}). They kept \
      the schema compatibility level this version runs on. What \
      they added goes unused until the newer version runs again.",
      listed(&plan.newer)
    );
  }
  // Quiet on a new database, where every migration is pending.
  if plan.migrated && !plan.pending.is_empty() {
    info!("Applying database migrations: {}", listed(&plan.pending));
  }
  if let Some(level) = plan.raised_from(supported) {
    warn!(
      "These migrations raise the schema compatibility level of \
      this database from {level} to {supported}. Once they have \
      run, the Cicada version it is upgraded from no longer starts \
      on it, and going back requires the database backup from \
      before this upgrade."
    );
  }

  run_migrations(migrator, options).await?;

  // A newer Cicada starting beside this one may have migrated the
  // database since the plan was read.
  let migrated = MigrationPlan::read(pool, migrator).await?;
  migrated.check(supported)?;
  if migrated.level != Some(supported) {
    return Err(
      mogh_error::anyhow::anyhow!(
        "The database is at schema compatibility level {} after \
        the migrations, and this version expects level {supported}: \
        the migrations and db::SCHEMA_COMPAT disagree.",
        migrated
          .level
          .map_or_else(|| String::from("(none)"), |l| l.to_string()),
      )
      .into(),
    );
  }
  Ok(plan)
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
///
/// The span names the database and skips `options`: sqlx's `Debug`
/// of them prints the password.
#[instrument(
  "CreateDatabase",
  skip_all,
  fields(database = options.get_database().unwrap_or("cicada"))
)]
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

  /// A span as [SpanRecorder] saw it open: its name, and its fields
  /// as `(name, value)`.
  type RecordedSpan = (String, Vec<(String, String)>);

  /// Records the spans opened while it is the default subscriber.
  #[derive(Clone, Default)]
  struct SpanRecorder(
    std::sync::Arc<std::sync::Mutex<Vec<RecordedSpan>>>,
  );

  impl tracing::Subscriber for SpanRecorder {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
      true
    }
    fn new_span(
      &self,
      attributes: &tracing::span::Attributes<'_>,
    ) -> tracing::span::Id {
      struct Fields(Vec<(String, String)>);
      impl tracing::field::Visit for Fields {
        fn record_str(
          &mut self,
          field: &tracing::field::Field,
          value: &str,
        ) {
          self.0.push((field.name().to_string(), value.to_string()));
        }
        fn record_debug(
          &mut self,
          field: &tracing::field::Field,
          value: &dyn std::fmt::Debug,
        ) {
          self
            .0
            .push((field.name().to_string(), format!("{value:?}")));
        }
      }
      let mut fields = Fields(Vec::new());
      attributes.record(&mut fields);
      let mut spans = self.0.lock().unwrap();
      spans
        .push((attributes.metadata().name().to_string(), fields.0));
      tracing::span::Id::from_u64(spans.len() as u64)
    }
    fn record(
      &self,
      _: &tracing::span::Id,
      _: &tracing::span::Record<'_>,
    ) {
    }
    fn record_follows_from(
      &self,
      _: &tracing::span::Id,
      _: &tracing::span::Id,
    ) {
    }
    fn event(&self, _: &tracing::Event<'_>) {}
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
  }

  /// Creating the configured database names it in its span and
  /// records nothing else. The span must never hold the connect
  /// options: sqlx's `Debug` of them prints the password, which
  /// would land in the startup log and in exported traces.
  #[sqlx::test(migrations = false)]
  async fn the_database_creation_span_holds_no_credential(
    _pool_options: PgPoolOptions,
    connect_options: PgConnectOptions,
  ) {
    let name =
      format!("cicada_test_created_{}", sql::new_id().simple());
    let options = connect_options.clone().database(&name);
    let recorder = SpanRecorder::default();
    let guard = tracing::subscriber::set_default(recorder.clone());
    let created = create_database(&options).await;
    drop(guard);
    created.unwrap();
    // The database is there. Dropped again, from the test's own.
    let mut conn =
      PgConnection::connect_with(&connect_options).await.unwrap();
    conn
      .execute(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE \"{name}\""
      )))
      .await
      .unwrap();
    conn.close().await.unwrap();

    let spans = recorder.0.lock().unwrap();
    let (_, fields) = spans
      .iter()
      .find(|(span, _)| span == "CreateDatabase")
      .expect("the creation runs in its span");
    assert_eq!(fields, &[(String::from("database"), name)]);
  }

  /// A migrator over the migration files given (name, sql), as a
  /// version of Core embeds its own: tolerant of the migrations it
  /// does not know, like [MIGRATOR].
  async fn migrator_of(
    files: &[(&str, &str)],
  ) -> (sqlx::migrate::Migrator, std::path::PathBuf) {
    let dir = std::env::temp_dir()
      .join(format!("cicada-test-{}-migrations", sql::new_id()));
    std::fs::create_dir_all(&dir).unwrap();
    for (name, sql) in files {
      std::fs::write(dir.join(name), sql).unwrap();
    }
    let mut migrator =
      sqlx::migrate::Migrator::new(dir.as_path()).await.unwrap();
    migrator.set_ignore_missing(true);
    (migrator, dir)
  }

  /// The first migration of the stand-in versions below: the level
  /// table, at level 1.
  const INIT: (&str, &str) = (
    "1_init.sql",
    "CREATE TABLE schema_compat (id INTEGER PRIMARY KEY, \
    level INTEGER NOT NULL); \
    INSERT INTO schema_compat (id, level) VALUES (1, 1);",
  );
  /// What an older version can ignore: the level stays.
  const ADDITIVE: (&str, &str) =
    ("2_more_tables.sql", "CREATE TABLE more (id INT);");
  /// What an older version must not run past: the level rises.
  const BREAKING: (&str, &str) = (
    "3_reshaped_data.sql",
    "ALTER TABLE more ADD COLUMN reshaped INT; \
    UPDATE schema_compat SET level = 2;",
  );

  /// The pool and the migration options of a stand-in version's
  /// start on the test database.
  async fn start(
    connect_options: PgConnectOptions,
  ) -> (PgPool, PgConnectOptions) {
    let base = pin_read_committed(name_application(connect_options));
    let options = migration_options(base.clone());
    (connect(base, 2).await.unwrap(), options)
  }

  /// The message a start was refused with.
  async fn refused(
    pool: &PgPool,
    migrator: &sqlx::migrate::Migrator,
    options: &PgConnectOptions,
    supported: i32,
  ) -> String {
    let e = migrate(pool, migrator, options, supported)
      .await
      .expect_err("the start is refused");
    format!("{:#}", e.error)
  }

  async fn table_there(pool: &PgPool, table: &'static str) -> bool {
    table_exists(pool, table).await.unwrap()
  }

  #[test]
  fn plans_refuse_what_this_version_must_not_run_on() {
    let unknown = AppliedMigration {
      version: 7,
      description: String::from("node symlinks"),
      installed_on: chrono::DateTime::from_timestamp(
        1_800_000_000,
        0,
      )
      .unwrap(),
    };
    let plan = |level: Option<i32>,
                newer: &[AppliedMigration],
                pending: &[&str]| MigrationPlan {
      level,
      migrated: level.is_some(),
      newer: newer.to_vec(),
      pending: pending.iter().map(|p| p.to_string()).collect(),
    };
    let message = |plan: MigrationPlan, supported: i32| {
      format!("{:#}", plan.check(supported).unwrap_err().error)
    };

    // A new database: everything is pending, no level is raised.
    let new = plan(None, &[], &["1 'init'"]);
    new.check(2).unwrap();
    assert_eq!(new.raised_from(2), None);
    // The level of this version, with or without pending
    // migrations (ones keeping the level).
    plan(Some(2), &[], &[]).check(2).unwrap();
    let kept = plan(Some(2), &[], &["4 'more tables'"]);
    kept.check(2).unwrap();
    assert_eq!(kept.raised_from(2), None);
    // A lower level: the pending migrations raise it.
    let upgrade = plan(Some(1), &[], &["3 'reshaped data'"]);
    upgrade.check(2).unwrap();
    assert_eq!(upgrade.raised_from(2), Some(1));
    // A newer Cicada's migrations within the level: a downgrade
    // that runs.
    plan(Some(2), std::slice::from_ref(&unknown), &[])
      .check(2)
      .unwrap();

    // Above the level, by a newer Cicada.
    let above =
      message(plan(Some(3), std::slice::from_ref(&unknown), &[]), 2);
    assert!(above.contains("migrated by a newer Cicada"), "{above}");
    assert!(above.contains("level 3"), "{above}");
    assert!(above.contains("up to level 2"), "{above}");
    assert!(above.contains("backup"), "{above}");
    assert!(
      above
        .contains("7 'node symlinks' (applied 2027-01-15 08:00 UTC)"),
      "{above}"
    );
    // Above the level with no migration to show for it: not a newer
    // Cicada's doing.
    let by_hand = message(plan(Some(3), &[], &[]), 2);
    assert!(by_hand.contains("changed by hand"), "{by_hand}");
    assert!(!by_hand.contains("newer Cicada"), "{by_hand}");
    // Migrations without a level.
    let no_level = message(
      MigrationPlan {
        level: None,
        migrated: true,
        newer: Vec::new(),
        pending: Vec::new(),
      },
      2,
    );
    assert!(
      no_level.contains("no schema compatibility level"),
      "{no_level}"
    );
    // Unknown migrations and missing ones at once: another line of
    // versions, whatever the level says.
    let diverged = message(
      plan(
        Some(2),
        std::slice::from_ref(&unknown),
        &["6 'file modes'"],
      ),
      2,
    );
    assert!(diverged.contains("different lines"), "{diverged}");
    assert!(diverged.contains("7 'node symlinks'"), "{diverged}");
    assert!(diverged.contains("6 'file modes'"), "{diverged}");
  }

  /// What a migration says about the schema compatibility level
  /// (the migrations README's rule): `Ok(Some(level))` when it
  /// raises it, on a line of its own, `Ok(None)` when it holds the
  /// line declaring that it keeps it, an error when it says neither
  /// or both.
  fn declared_schema_compat(
    sql: &str,
  ) -> Result<Option<i32>, String> {
    const KEPT: &str = "-- schema_compat: kept";
    const RAISED: &str = "UPDATE schema_compat SET level = ";
    let kept = sql.lines().any(|line| line.trim() == KEPT);
    let raised = sql
      .lines()
      .filter_map(|line| line.trim().strip_prefix(RAISED))
      .map(|rest| {
        rest
          .strip_suffix(';')
          .and_then(|level| level.parse::<i32>().ok())
          .ok_or_else(|| format!("`{RAISED}{rest}` names no level"))
      })
      .collect::<Result<Vec<_>, _>>()?;
    match (kept, raised.as_slice()) {
      (true, []) => Ok(None),
      (false, [level]) => Ok(Some(*level)),
      _ => Err(format!(
        "a migration must either hold the line `{KEPT}` or raise \
        the level with `{RAISED}<n>;` on a line of its own (see the \
        migrations README, \"Compatibility level\")"
      )),
    }
  }

  #[test]
  fn migration_declarations_are_read() {
    assert_eq!(
      declared_schema_compat(
        "-- schema_compat: kept\nCREATE TABLE more (id INT);"
      ),
      Ok(None)
    );
    assert_eq!(
      declared_schema_compat(
        "ALTER TABLE more ADD COLUMN x INT;\n  UPDATE schema_compat \
        SET level = 3;\n"
      ),
      Ok(Some(3))
    );
    for undeclared in [
      // Neither.
      "CREATE TABLE more (id INT);",
      // Both.
      "-- schema_compat: kept\nUPDATE schema_compat SET level = 3;",
      // Two raises.
      "UPDATE schema_compat SET level = 2;\n\
      UPDATE schema_compat SET level = 3;",
      // The declaration is a line of its own, not a remark.
      "CREATE TABLE more (id INT); -- schema_compat: kept",
      // No level.
      "UPDATE schema_compat SET level = level + 1;",
    ] {
      assert!(
        declared_schema_compat(undeclared).is_err(),
        "{undeclared}"
      );
    }
  }

  /// Every migration after the first says what it does to the
  /// compatibility level: it raises it by one, or declares that it
  /// keeps it ([declared_schema_compat]). Keeping the level is the
  /// unsafe side to be wrong on (an older version then runs on data
  /// it misreads), so no migration keeps it by saying nothing. The
  /// raises end at [SCHEMA_COMPAT].
  #[test]
  fn migrations_declare_their_schema_compat() {
    let mut level = 1;
    for migration in MIGRATOR.iter() {
      let sql = migration.sql.as_str();
      if migration.version == 1 {
        assert!(sql.contains(
          "INSERT INTO schema_compat (id, level) VALUES (1, 1);"
        ));
        continue;
      }
      match declared_schema_compat(sql) {
        Ok(None) => {}
        Ok(Some(raised)) => {
          assert_eq!(
            raised,
            level + 1,
            "migration {} raises the level by one",
            migration.version
          );
          level = raised;
        }
        Err(e) => panic!(
          "migration {} '{}': {e}",
          migration.version, migration.description
        ),
      }
    }
    assert_eq!(level, SCHEMA_COMPAT);
  }

  /// This version's migrations leave a new database at its level,
  /// and it tolerates migrations it does not embed.
  #[sqlx::test(migrator = "crate::db::MIGRATOR")]
  async fn migrations_reach_the_schema_compat_level(pool: PgPool) {
    assert_eq!(
      schema_compat_level(&pool).await.unwrap(),
      Some(SCHEMA_COMPAT)
    );
    assert!(MIGRATOR.ignore_missing);
    let plan = MigrationPlan::read(&pool, &MIGRATOR).await.unwrap();
    assert_eq!(
      plan,
      MigrationPlan {
        level: Some(SCHEMA_COMPAT),
        migrated: true,
        newer: Vec::new(),
        pending: Vec::new(),
      }
    );
    plan.check(SCHEMA_COMPAT).unwrap();
    // The level is one row, which no second one joins.
    let e = sqlx::query(
      "INSERT INTO schema_compat (id, level) VALUES (2, 1)",
    )
    .execute(&pool)
    .await
    .unwrap_err();
    assert_eq!(
      e.as_database_error().and_then(|e| e.constraint()),
      Some("schema_compat_singleton")
    );
  }

  /// A downgrade: an older version starts on a database a newer one
  /// migrated while the newer migrations kept the compatibility
  /// level, and refuses it once one raised the level.
  #[sqlx::test(migrations = false)]
  async fn older_versions_run_within_the_schema_compat_level(
    _pool_options: PgPoolOptions,
    connect_options: PgConnectOptions,
  ) {
    let (old, old_dir) = migrator_of(&[INIT]).await;
    let (newer, newer_dir) = migrator_of(&[INIT, ADDITIVE]).await;
    let (breaking, breaking_dir) =
      migrator_of(&[INIT, ADDITIVE, BREAKING]).await;
    let (pool, options) = start(connect_options).await;

    // A new database, then an upgrade within the level.
    let plan = migrate(&pool, &old, &options, 1).await.unwrap();
    assert_eq!((plan.level, plan.migrated), (None, false));
    assert_eq!(plan.pending, ["1 'init'"]);
    assert_eq!(plan.raised_from(1), None);
    assert_eq!(schema_compat_level(&pool).await.unwrap(), Some(1));
    let plan = migrate(&pool, &newer, &options, 1).await.unwrap();
    assert_eq!(plan.pending, ["2 'more tables'"]);
    assert_eq!(plan.raised_from(1), None);
    assert_eq!(schema_compat_level(&pool).await.unwrap(), Some(1));

    // Back on the older version. sqlx alone refuses the database
    // for the migration the version does not embed (on a pool of
    // its own: the failed run keeps its advisory lock on that
    // connection, closed with the pool)...
    let strict = sqlx::migrate::Migrator::new(old_dir.as_path())
      .await
      .unwrap();
    let strict_pool = connect(options.clone(), 1).await.unwrap();
    let e = strict.run(&strict_pool).await.unwrap_err();
    strict_pool.close().await;
    assert!(
      matches!(e, sqlx::migrate::MigrateError::VersionMissing(2)),
      "{e}"
    );
    // ...while Core starts, and says what it found: the level is
    // the one it runs on.
    let plan = migrate(&pool, &old, &options, 1).await.unwrap();
    assert_eq!(
      plan
        .newer
        .iter()
        .map(|m| (m.version, m.description.as_str()))
        .collect::<Vec<_>>(),
      [(2, "more tables")]
    );
    assert!(plan.pending.is_empty());

    // An upgrade raising the level: known before it runs.
    let plan = migrate(&pool, &breaking, &options, 2).await.unwrap();
    assert_eq!(plan.pending, ["3 'reshaped data'"]);
    assert_eq!(plan.raised_from(2), Some(1));
    assert_eq!(schema_compat_level(&pool).await.unwrap(), Some(2));

    // Neither older version starts on it now.
    for older in [&old, &newer] {
      let message = refused(&pool, older, &options, 1).await;
      assert!(
        message.contains("migrated by a newer Cicada"),
        "{message}"
      );
      assert!(message.contains("level 2"), "{message}");
      assert!(message.contains("up to level 1"), "{message}");
      assert!(message.contains("3 'reshaped data'"), "{message}");
    }
    assert_eq!(schema_compat_level(&pool).await.unwrap(), Some(2));
    // The newer version keeps running, with nothing left to raise.
    let plan = migrate(&pool, &breaking, &options, 2).await.unwrap();
    assert_eq!(plan.raised_from(2), None);
    pool.close().await;
    for dir in [old_dir, newer_dir, breaking_dir] {
      std::fs::remove_dir_all(dir).unwrap();
    }
  }

  /// A refusal comes before anything runs: the pending migrations
  /// of a version refused for the level are not applied.
  #[sqlx::test(migrations = false)]
  async fn refusals_come_before_the_migrations(
    _pool_options: PgPoolOptions,
    connect_options: PgConnectOptions,
  ) {
    let (old, old_dir) = migrator_of(&[INIT]).await;
    let (newer, newer_dir) = migrator_of(&[INIT, ADDITIVE]).await;
    let (pool, options) = start(connect_options).await;
    migrate(&pool, &old, &options, 1).await.unwrap();
    // The level above the version's, with a migration of it
    // pending.
    sqlx::query("UPDATE schema_compat SET level = 5")
      .execute(&pool)
      .await
      .unwrap();
    let message = refused(&pool, &newer, &options, 1).await;
    assert!(message.contains("level 5"), "{message}");
    assert!(message.contains("changed by hand"), "{message}");
    assert!(!table_there(&pool, "more").await);
    assert_eq!(applied_migrations(&pool).await.unwrap().len(), 1);
    pool.close().await;
    for dir in [old_dir, newer_dir] {
      std::fs::remove_dir_all(dir).unwrap();
    }
  }

  /// Versions of two lines: the database holds a migration this
  /// version does not know and lacks one it has. sqlx would apply
  /// the missing one out of order, whatever ran in between. Refused,
  /// with nothing applied.
  #[sqlx::test(migrations = false)]
  async fn migrations_of_another_line_are_refused(
    _pool_options: PgPoolOptions,
    connect_options: PgConnectOptions,
  ) {
    let (ours, ours_dir) = migrator_of(&[INIT, ADDITIVE]).await;
    let (theirs, theirs_dir) = migrator_of(&[
      INIT,
      ("3_other_tables.sql", "CREATE TABLE other (id INT);"),
    ])
    .await;
    let (pool, options) = start(connect_options).await;
    migrate(&pool, &ours, &options, 1).await.unwrap();
    let message = refused(&pool, &theirs, &options, 1).await;
    assert!(message.contains("different lines"), "{message}");
    assert!(message.contains("2 'more tables'"), "{message}");
    assert!(message.contains("3 'other tables'"), "{message}");
    assert!(!table_there(&pool, "other").await);
    pool.close().await;
    for dir in [ours_dir, theirs_dir] {
      std::fs::remove_dir_all(dir).unwrap();
    }
  }

  /// An upgrade failing part-way: the migrations before the failing
  /// one are committed, the level they raised included. The raise is
  /// known (and warned of) before anything ran, the version upgraded
  /// from is refused, and the fixed build finishes the upgrade.
  #[sqlx::test(migrations = false)]
  async fn a_failed_upgrade_keeps_the_level_it_raised(
    _pool_options: PgPoolOptions,
    connect_options: PgConnectOptions,
  ) {
    const RAISING: (&str, &str) = (
      "2_reshaped_data.sql",
      "CREATE TABLE more (id INT); \
      UPDATE schema_compat SET level = 2;",
    );
    let (old, old_dir) = migrator_of(&[INIT]).await;
    let (failing, failing_dir) = migrator_of(&[
      INIT,
      RAISING,
      ("3_backfill.sql", "SELECT 1 / 0;"),
    ])
    .await;
    let (fixed, fixed_dir) = migrator_of(&[
      INIT,
      RAISING,
      ("3_backfill.sql", "CREATE TABLE backfilled (id INT);"),
    ])
    .await;
    let (pool, options) = start(connect_options).await;
    migrate(&pool, &old, &options, 1).await.unwrap();

    let plan = MigrationPlan::read(&pool, &failing).await.unwrap();
    assert_eq!(plan.raised_from(2), Some(1));
    let message = refused(&pool, &failing, &options, 2).await;
    assert!(message.contains("division by zero"), "{message}");
    // The raise is committed, the failed migration is not.
    assert_eq!(schema_compat_level(&pool).await.unwrap(), Some(2));
    assert_eq!(
      applied_migrations(&pool)
        .await
        .unwrap()
        .iter()
        .map(|m| m.version)
        .collect::<Vec<_>>(),
      [1, 2]
    );
    let message = refused(&pool, &old, &options, 1).await;
    assert!(
      message.contains("migrated by a newer Cicada"),
      "{message}"
    );

    let plan = migrate(&pool, &fixed, &options, 2).await.unwrap();
    assert_eq!(plan.pending, ["3 'backfill'"]);
    assert_eq!(plan.raised_from(2), None);
    assert!(table_there(&pool, "backfilled").await);
    pool.close().await;
    for dir in [old_dir, failing_dir, fixed_dir] {
      std::fs::remove_dir_all(dir).unwrap();
    }
  }

  /// The migrations and the level this version claims are held
  /// together: a version whose migrations leave another level than
  /// its own does not start, and neither does one on a database
  /// whose level row is gone.
  #[sqlx::test(migrations = false)]
  async fn schema_compat_level_matches_the_migrations(
    _pool_options: PgPoolOptions,
    connect_options: PgConnectOptions,
  ) {
    let (migrator, dir) = migrator_of(&[INIT]).await;
    let (raising, raising_dir) = migrator_of(&[
      INIT,
      ("2_reshaped_data.sql", "UPDATE schema_compat SET level = 2;"),
    ])
    .await;
    let (pool, options) = start(connect_options).await;
    // The constant raised without a migration raising the level.
    let message = refused(&pool, &migrator, &options, 2).await;
    assert!(message.contains("level 1 after"), "{message}");
    assert!(message.contains("expects level 2"), "{message}");
    // A migration raising the level without the constant.
    let message = refused(&pool, &raising, &options, 1).await;
    assert!(message.contains("level 2"), "{message}");
    assert!(
      message.contains("db::SCHEMA_COMPAT is behind"),
      "{message}"
    );
    // The row removed by hand.
    sqlx::query("DELETE FROM schema_compat")
      .execute(&pool)
      .await
      .unwrap();
    let message = refused(&pool, &raising, &options, 2).await;
    assert!(
      message.contains("no schema compatibility level"),
      "{message}"
    );
    pool.close().await;
    for dir in [dir, raising_dir] {
      std::fs::remove_dir_all(dir).unwrap();
    }
  }

  /// Another application's migrations in the database: its
  /// bookkeeping table in the schema Cicada would create its own in
  /// is refused before anything is created, and one in a schema
  /// further down the search path is not Cicada's to read.
  #[sqlx::test(migrations = false)]
  async fn another_applications_migrations_are_told_apart(
    _pool_options: PgPoolOptions,
    connect_options: PgConnectOptions,
  ) {
    let (cicada, cicada_dir) = migrator_of(&[INIT]).await;
    // The other application: a strict sqlx migrator with its own
    // versions.
    let other_dir = std::env::temp_dir()
      .join(format!("cicada-test-{}-migrations", sql::new_id()));
    std::fs::create_dir_all(&other_dir).unwrap();
    std::fs::write(
      other_dir.join("20240101_theirs.sql"),
      "CREATE TABLE theirs (id INT);",
    )
    .unwrap();
    let other = sqlx::migrate::Migrator::new(other_dir.as_path())
      .await
      .unwrap();
    let (pool, options) = start(connect_options.clone()).await;
    other.run(&pool).await.unwrap();

    // In the same schema: refused, and nothing of Cicada's is
    // created beside it.
    let message = refused(&pool, &cicada, &options, 1).await;
    assert!(
      message.contains("no schema compatibility level"),
      "{message}"
    );
    assert!(!table_there(&pool, "schema_compat").await);
    assert_eq!(applied_migrations(&pool).await.unwrap().len(), 1);
    pool.close().await;

    // In a schema of its own, ahead of that one on the search path:
    // a new database to Cicada, which migrates into its schema.
    let (pool, _) = start(connect_options.clone()).await;
    sqlx::query("CREATE SCHEMA cicada_own")
      .execute(&pool)
      .await
      .unwrap();
    pool.close().await;
    let (pool, options) = start(
      connect_options.options([("search_path", "cicada_own,public")]),
    )
    .await;
    let plan = migrate(&pool, &cicada, &options, 1).await.unwrap();
    assert_eq!((plan.level, plan.migrated), (None, false));
    assert!(plan.newer.is_empty());
    let schema: String = sqlx::query_scalar(
      "SELECT 'schema_compat'::regclass::oid::regclass::text \
        || ' in ' || (SELECT nspname::text FROM pg_class c \
          JOIN pg_namespace n ON n.oid = c.relnamespace \
          WHERE c.oid = 'schema_compat'::regclass)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(schema, "schema_compat in cicada_own");
    // A restart finds its own migrations, not the other's.
    let plan = migrate(&pool, &cicada, &options, 1).await.unwrap();
    assert_eq!((plan.level, plan.migrated), (Some(1), true));
    assert!(plan.newer.is_empty() && plan.pending.is_empty());
    pool.close().await;
    for dir in [cicada_dir, other_dir] {
      std::fs::remove_dir_all(dir).unwrap();
    }
  }

  /// The migrations run on their own connection without the pool's
  /// statement_timeout: a migration running longer than
  /// `database.statement_timeout_secs` (60 by default) is not
  /// cancelled, which would stop every start at it. On a pool
  /// connection (1 s here) the same migration is. A database (or
  /// role) default does not reach the migrations either, also when
  /// a pooler drops the startup option: the docs tell an operator
  /// behind PgBouncer to set the timeout there.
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

    // The timeout as a database default: each new session without
    // an option of its own gets it.
    sqlx::query(
      "DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET \
      statement_timeout = ''1s''', current_database()); END $$",
    )
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;
    let bare = connect(base.clone(), 1).await.unwrap();
    assert_eq!(pool_statement_timeout_ms(&bare).await.unwrap(), 1000);
    bare.close().await;

    run_migrations(&migrator, &migration_options(base.clone()))
      .await
      .unwrap();
    // Without the startup option, as behind a pooler dropping it,
    // the statement the connection runs first still clears it.
    std::fs::write(
      dir.join("2_slow.sql"),
      "SELECT pg_sleep(1.5); CREATE TABLE slow_migration_2 (id INT);",
    )
    .unwrap();
    let migrator =
      sqlx::migrate::Migrator::new(dir.as_path()).await.unwrap();
    run_migrations(&migrator, &base).await.unwrap();
    let pool =
      connect(with_statement_timeout(base, 1), 1).await.unwrap();
    let applied: i64 = sqlx::query_scalar(
      "SELECT count(*) FROM _sqlx_migrations WHERE success",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(applied, 2);
    sqlx::query("SELECT id FROM slow_migration")
      .fetch_all(&pool)
      .await
      .unwrap();
    sqlx::query("SELECT id FROM slow_migration_2")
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
