use cicada_client::entities::{
  ClientType, Iso8601Timestamp,
  log::{LogOperation, LogRecord, LogSortBy, LogTargetKind},
};
use mogh_error::anyhow::Context as _;
use uuid::Uuid;

use crate::db::{
  pool,
  row::log_record,
  sql::{
    InsertBuilder, Page, Sort, SortKeys, SortWhitelist, bind_terms,
    query_dyn, terms_clause,
  },
};

/// The audit log filters, already converted to database values
/// (the api layer decodes the wire ids).
#[derive(Debug, Clone, Default)]
pub struct LogFilters {
  /// Operations to include. Empty: all.
  pub operations: Vec<LogOperation>,
  /// Actor ids to include. Empty: all.
  pub actors: Vec<Uuid>,
  /// Target ids to include. Empty: all.
  pub targets: Vec<Uuid>,
  /// Ids to include as actor or as target (matched like
  /// `targets`). Empty: all.
  pub involving: Vec<Uuid>,
  /// Target kinds to include. Empty: all.
  pub target_kinds: Vec<LogTargetKind>,
  /// Target names to include, exactly. Empty: all.
  pub target_names: Vec<String>,
  /// Client ip networks to include: a record matches when its ip
  /// lies within any of them (bare ips are single host networks).
  /// Empty: all.
  pub ips: Vec<ipnet::IpNet>,
  /// Request methods to include, exactly. Empty: all.
  pub methods: Vec<String>,
  /// Only the failed requests (`Some(true)`: the rows recorded
  /// with an error) or the successful ones (`Some(false)`).
  /// None: both.
  pub failed: Option<bool>,
  /// Which of the `targets` / `involving` ids are environment ids
  /// (the api layer reads it off their TypeID prefix). Only an
  /// environment's id can match through `target_environments`, the
  /// one id column no index serves in created_at order, so only
  /// these ids pay for that lookup (see [list_logs]). None: unknown,
  /// every id is looked up there too (the same results, slower).
  pub environment_ids: Option<Vec<Uuid>>,
}

impl SortWhitelist for LogSortBy {
  fn sort_keys(self) -> SortKeys {
    match self {
      LogSortBy::CreatedAt => SortKeys {
        keys: &["created_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
      LogSortBy::Method => SortKeys {
        keys: &["method"],
        tiebreak: &["created_at DESC", "id DESC"],
        natural_desc: false,
      },
    }
  }
}

/// How many of the newest rows of the trail [list_logs] looks
/// through for an environment id's page before it reads all of the
/// environment's rows instead. Tiny under test, so the suites'
/// small trails take both paths.
const ENVIRONMENT_WINDOW: i64 = if cfg!(test) { 8 } else { 10_000 };

/// The audit trail, filtered, sorted and paginated.
///
/// The `targets` / `involving` filters match an id in several
/// columns: `target_id`, `target_filesystem`, `target_environments`
/// (and `actor_id` for `involving`). Written as one `OR` predicate
/// under the created_at order, the planner expects an id to match
/// about as often as an average one does and walks the created_at
/// index backwards until the page fills, which for an id with few
/// or no rows (a new secret, an idle device: any quiet resource's
/// page) reads the entire trail. So in created_at order the id
/// filter (`targets`, else `involving`) is matched per column
/// instead, each lookup cut at the page end, and the page is taken
/// from their union. That gives the same page: the first
/// `offset + limit` rows of a union are among the first
/// `offset + limit` of each part.
/// - The btree columns: one ordered scan per id and column
///   (`logs_target`, `logs_target_filesystem`, `logs_actor`), which
///   stops at the page end however many rows the id has, or none.
///   The equality is written as a `>= AND <=` range on purpose: an
///   equality makes the column a constant to the planner, the
///   per-column index then delivers no order the created_at walk
///   doesn't, and an average-based estimate (a filesystem or actor
///   column holds few distinct ids) picks the walk again.
/// - `target_environments` (GIN, unordered): the environment ids'
///   rows among the newest [ENVIRONMENT_WINDOW] rows of the trail
///   (a bounded walk, which fills a busy environment's page), and
///   only when those don't fill the page, all of the environments'
///   rows through the GIN index (cost ∝ their rows, few for an
///   environment the recent trail barely mentions).
///
/// The Method sort keeps the single predicate: no per-column index
/// carries the method order.
pub async fn list_logs(
  filters: LogFilters,
  terms: &[String],
  page: Page,
  sort: Sort<LogSortBy>,
) -> mogh_error::Result<Vec<LogRecord>> {
  list_logs_query("", filters, terms, page, sort)
    .fetch_all(pool())
    .await
    .context("Failed to query for Logs")?
    .iter()
    .map(log_record)
    .collect()
}

/// The plan of [list_logs]'s statement, one line per row, for the
/// plan assertions of the logs suites (run on `conn`, so a test can
/// set planner options first).
#[cfg(test)]
pub async fn explain_list_logs(
  conn: &mut sqlx::PgConnection,
  filters: LogFilters,
  terms: &[String],
  page: Page,
  sort: Sort<LogSortBy>,
) -> mogh_error::Result<Vec<String>> {
  use sqlx::Row as _;
  list_logs_query("EXPLAIN (COSTS OFF) ", filters, terms, page, sort)
    .fetch_all(conn)
    .await
    .context("Failed to explain the Logs query")?
    .iter()
    .map(|row| row.try_get(0).context("Invalid plan row"))
    .collect::<Result<_, _>>()
    .map_err(Into::into)
}

/// [list_logs]'s statement, after `prefix` (empty, or an `EXPLAIN`).
fn list_logs_query(
  prefix: &str,
  mut filters: LogFilters,
  terms: &[String],
  page: Page,
  sort: Sort<LogSortBy>,
) -> sqlx::query::Query<
  'static,
  sqlx::Postgres,
  sqlx::postgres::PgArguments,
> {
  let (limit, offset) = page.binds();
  let order = sort.order();
  let operations = filters
    .operations
    .iter()
    .map(|operation| operation.as_ref().to_string())
    .collect::<Vec<_>>();
  let target_kinds = filters
    .target_kinds
    .iter()
    .map(|kind| kind.as_ref().to_string())
    .collect::<Vec<_>>();
  // The id filter matched per column (see above). Taken out of
  // `filters`, so it emits no predicate below; the other one, if
  // also given, stays a predicate.
  let (lookup_ids, lookup_actors) = match sort.by {
    LogSortBy::CreatedAt if !filters.targets.is_empty() => {
      (std::mem::take(&mut filters.targets), false)
    }
    LogSortBy::CreatedAt => {
      (std::mem::take(&mut filters.involving), true)
    }
    LogSortBy::Method => (Vec::new(), false),
  };
  let lookup_environments = lookup_ids
    .iter()
    .filter(|id| {
      filters
        .environment_ids
        .as_ref()
        .is_none_or(|environments| environments.contains(id))
    })
    .copied()
    .collect::<Vec<_>>();
  // Only bound filters emit a clause: the alternative
  // `(cardinality($n) = 0 OR col = ANY($n))` guard is opaque to
  // the planner, which turns every filtered list into a
  // created_at scan-and-filter on the one table that grows
  // without bound. A plain `col = ANY($n)` is index-served.
  let mut clauses = String::new();
  let mut next = 3; // $1 limit, $2 offset
  if !operations.is_empty() {
    clauses.push_str(&format!(" AND operation = ANY(${next})"));
    next += 1;
  }
  if !filters.actors.is_empty() {
    clauses.push_str(&format!(" AND actor_id = ANY(${next})"));
    next += 1;
  }
  if !filters.targets.is_empty() {
    clauses.push_str(&format!(
      " AND (target_id = ANY(${next}) \
        OR target_filesystem = ANY(${next}) \
        OR target_environments && ${next})"
    ));
    next += 1;
  }
  if !filters.involving.is_empty() {
    clauses.push_str(&format!(
      " AND (actor_id = ANY(${next}) \
        OR target_id = ANY(${next}) \
        OR target_filesystem = ANY(${next}) \
        OR target_environments && ${next})"
    ));
    next += 1;
  }
  if !target_kinds.is_empty() {
    clauses.push_str(&format!(" AND target_type = ANY(${next})"));
    next += 1;
  }
  if !filters.target_names.is_empty() {
    clauses.push_str(&format!(" AND target_name = ANY(${next})"));
    next += 1;
  }
  if !filters.ips.is_empty() {
    clauses.push_str(&format!(" AND ip <<= ANY(${next})"));
    next += 1;
  }
  if !filters.methods.is_empty() {
    // Served by logs_method, which leads with the method.
    clauses.push_str(&format!(" AND method = ANY(${next})"));
    next += 1;
  }
  // A fixed predicate, nothing to bind. The failed branch is a
  // sliver of the trail, served by the logs_failed partial index;
  // the successful one is the bulk of it and walks the created_at
  // index like an unfiltered list.
  match filters.failed {
    Some(true) => clauses.push_str(" AND error IS NOT NULL"),
    Some(false) => clauses.push_str(" AND error IS NULL"),
    None => {}
  }
  // The per-column lookups' params: the page end (NULL without
  // pagination), the ids, and the environment ids among them.
  let (end, ids, environments) = (next, next + 1, next + 2);
  if !lookup_ids.is_empty() {
    next += if lookup_environments.is_empty() { 2 } else { 3 };
  }
  let filter =
    format!("{clauses}{}", terms_clause("search_text", next, terms));
  let sql = if lookup_ids.is_empty() {
    format!(
      "{prefix}SELECT * FROM logs \
      WHERE TRUE{filter} \
      ORDER BY {order} \
      LIMIT NULLIF($1, 0) OFFSET $2"
    )
  } else {
    // The per-column index runs (column, created_at DESC): forwards
    // for the newest first, backwards for the oldest.
    let lead =
      if sort.desc.unwrap_or(sort.by.sort_keys().natural_desc) {
        ""
      } else {
        " DESC"
      };
    let columns: &[&str] = if lookup_actors {
      &["actor_id", "target_id", "target_filesystem"]
    } else {
      &["target_id", "target_filesystem"]
    };
    let mut lookups = columns
      .iter()
      .map(|column| {
        format!(
          "SELECT hit.id, hit.created_at \
          FROM unnest(${ids}::uuid[]) AS t(id) \
          CROSS JOIN LATERAL (\
            SELECT id, created_at FROM logs \
            WHERE {column} >= t.id AND {column} <= t.id{filter} \
            ORDER BY {column}{lead}, {order} \
            LIMIT ${end}\
          ) hit"
        )
      })
      .collect::<Vec<_>>();
    let mut with = String::new();
    if !lookup_environments.is_empty() {
      // MATERIALIZED: computed once (env_all only when the gate
      // below opens), never folded into the outer ordered scan.
      with = format!(
        "WITH env_recent AS MATERIALIZED (\
          SELECT id, created_at FROM (\
            SELECT * FROM logs ORDER BY {order} \
            LIMIT {ENVIRONMENT_WINDOW}\
          ) recent \
          WHERE target_environments && ${environments}{filter} \
          ORDER BY {order} \
          LIMIT ${end}\
        ), env_all AS MATERIALIZED (\
          SELECT id, created_at FROM logs \
          WHERE target_environments && ${environments}{filter}\
        ) "
      );
      lookups
        .push(String::from("SELECT id, created_at FROM env_recent"));
      // A one-time gate: env_all is only read when the window
      // holds less than the page end.
      lookups.push(format!(
        "SELECT id, created_at FROM env_all \
        WHERE ${end}::bigint IS NULL \
          OR (SELECT count(*) FROM env_recent) < ${end}"
      ));
    }
    format!(
      "{prefix}{with}SELECT * FROM logs WHERE id IN (\
        SELECT id FROM ({}) hits \
        ORDER BY {order} \
        LIMIT NULLIF($1, 0) OFFSET $2\
      ) \
      ORDER BY {order}",
      lookups.join(" UNION ")
    )
  };
  let mut query = query_dyn(sql).bind(limit).bind(offset);
  if !operations.is_empty() {
    query = query.bind(operations);
  }
  if !filters.actors.is_empty() {
    query = query.bind(filters.actors);
  }
  if !filters.targets.is_empty() {
    query = query.bind(filters.targets);
  }
  if !filters.involving.is_empty() {
    query = query.bind(filters.involving);
  }
  if !target_kinds.is_empty() {
    query = query.bind(target_kinds);
  }
  if !filters.target_names.is_empty() {
    query = query.bind(filters.target_names);
  }
  if !filters.ips.is_empty() {
    query = query.bind(filters.ips);
  }
  if !filters.methods.is_empty() {
    query = query.bind(filters.methods);
  }
  if !lookup_ids.is_empty() {
    query = query
      .bind((limit > 0).then(|| offset.saturating_add(limit)))
      .bind(lookup_ids);
    if !lookup_environments.is_empty() {
      query = query.bind(lookup_environments);
    }
  }
  bind_terms(query, terms)
}

pub struct CreateLogQuery {
  pub operation: LogOperation,
  pub method: String,
  pub actor_type: ClientType,
  pub actor_id: Uuid,
  pub actor_name: String,
  /// The client ip the request came from.
  pub ip: std::net::IpAddr,
  pub target_type: Option<LogTargetKind>,
  pub target_id: Option<Uuid>,
  pub target_name: Option<String>,
  /// The owning filesystem for node targets: the `targets` filter
  /// matches it, so filtering by a filesystem surfaces the
  /// operations on its nodes.
  pub target_filesystem: Option<Uuid>,
  /// The environments the record concerns: a secret target's
  /// environment; an interpolated file read's environments,
  /// expanded to the ancestors they inherit (root first) in the
  /// order the read applied them; an inheriting environment
  /// export's or Vault map read's ancestors. Empty for everything
  /// else (stored as NULL, so the read dedupe treats all
  /// uninterpolated reads alike). The `targets` filter matches the
  /// ids.
  pub target_environments: Vec<AuditEnvironment>,
  pub error: Option<String>,
  /// When the credential a Login row issued expires (see the
  /// migration's column comment). Only ever set on
  /// [LogOperation::Login] rows; the logs_login_expires CHECK
  /// refuses it anywhere else.
  pub login_expires_at: Option<Iso8601Timestamp>,
  /// Skips the read dedupe window (the `audit_read_dedupe_disabled`
  /// core config, passed in by the api layer): every read gets its
  /// own row.
  pub read_dedupe_disabled: bool,
}

/// An environment a record concerns (see
/// [CreateLogQuery::target_environments]): the id it resolved to
/// at record time and its path then, or (None when no active
/// environment matched a request's reference) the reference as the
/// request gave it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEnvironment {
  pub id: Option<Uuid>,
  pub name: String,
}

/// Successful reads of the same resource by the same client from
/// the same ip whose request times fall in the same window collapse
/// into one log row with an incremented count, via the
/// `logs_read_dedupe` upsert.
const READ_DEDUPE_WINDOW: chrono::TimeDelta =
  chrono::TimeDelta::hours(1);

/// The longest `target_name` a log row stores, in bytes: the
/// longest name the api accepts (secret names, names.rs), so a
/// valid name is always stored whole. The
/// column is in two btree indexes (`logs_target_name`,
/// `logs_read_dedupe`), whose entries Postgres caps at about
/// 2.7 kB: a longer name failed the insert (54000), and with it the
/// audit row. A target name can also be a request's reference or a
/// snapshot of an older row, so the record truncates rather than
/// drops (see [truncate_log_name]). With the rest of the dedupe
/// key bounded (the environments go in as a fixed-size digest,
/// `log_environments_digest`), the entry stays well under the cap.
pub const MAX_LOG_TARGET_NAME_BYTES: usize = 1024;
const _: () = assert!(
  MAX_LOG_TARGET_NAME_BYTES >= crate::names::MAX_SECRET_NAME_BYTES
);

/// `name` cut to at most `max` bytes (on a char boundary), when
/// longer: the kept prefix, `…`, then 16 hex chars of the full
/// name's sha256. The name is in the read dedupe key (and the only
/// thing telling apart name-addressed targets), so two long names
/// sharing the kept prefix must not truncate to the same value and
/// merge into one row.
pub fn truncate_log_name(name: String, max: usize) -> String {
  if name.len() <= max {
    return name;
  }
  use sha2::Digest as _;
  let hash = sha2::Sha256::digest(name.as_bytes())
    .iter()
    .take(8)
    .map(|byte| format!("{byte:02x}"))
    .collect::<String>();
  let suffix = format!("…{hash}");
  let mut end = max.saturating_sub(suffix.len());
  while !name.is_char_boundary(end) {
    end -= 1;
  }
  format!("{}{suffix}", &name[..end])
}

/// The longest `error` a log row stores, in bytes. An error can echo
/// what the request sent (a refused export names each environment it
/// was given, up to 64 of 4096 bytes; a parse error the text it
/// stopped at), so the record keeps the start, which says what
/// failed, and cuts the rest ([truncate_log_error]): the backstop
/// that keeps one request from writing an outsized row, whatever its
/// error says. The caller got the whole error; the log line of a
/// server error has it whole too.
pub const MAX_LOG_ERROR_BYTES: usize = 4096;

/// `error` cut to at most `max` bytes (on a char boundary), when
/// longer: the kept start, then `… (cut from N bytes)` naming the
/// full length.
pub fn truncate_log_error(error: String, max: usize) -> String {
  if error.len() <= max {
    return error;
  }
  let suffix = format!("… (cut from {} bytes)", error.len());
  let mut end = max.saturating_sub(suffix.len());
  while !error.is_char_boundary(end) {
    end -= 1;
  }
  format!("{}{suffix}", &error[..end])
}

pub async fn create_log(
  body: CreateLogQuery,
) -> mogh_error::Result<LogRecord> {
  let target_name = body
    .target_name
    .map(|name| truncate_log_name(name, MAX_LOG_TARGET_NAME_BYTES));
  let error = body
    .error
    .map(|error| truncate_log_error(error, MAX_LOG_ERROR_BYTES));
  // Successful reads carry the dedupe window start; writes and
  // failed requests always insert a fresh row (read_window NULL,
  // so the partial unique index never matches them).
  let read_window = if body.operation == LogOperation::Read
    && error.is_none()
    && !body.read_dedupe_disabled
  {
    use chrono::DurationRound as _;
    Some(
      chrono::Utc::now()
        .duration_trunc(READ_DEDUPE_WINDOW)
        .context("Failed to compute read dedupe window")?,
    )
  } else {
    None
  };
  let mut insert = InsertBuilder::new("logs");
  if read_window.is_some() {
    insert.on_conflict(
      // Exactly the logs_read_dedupe key, the environments by
      // their digest (see the migration).
      "ON CONFLICT (actor_id, method, target_type, target_id, \
      target_name, log_environments_digest(target_environments), \
      ip, read_window) \
      WHERE read_window IS NOT NULL \
      DO UPDATE SET count = logs.count + 1",
    );
  }
  // Parallel arrays, NULL (not empty) when nothing was
  // interpolated: see the column comments in the migration.
  let (environment_ids, environment_names) =
    if body.target_environments.is_empty() {
      (None, None)
    } else {
      let (ids, names): (Vec<Option<Uuid>>, Vec<String>) = body
        .target_environments
        .into_iter()
        .map(|environment| (environment.id, environment.name))
        .unzip();
      (Some(ids), Some(names))
    };
  insert
    .set("read_window", read_window)
    .set("operation", body.operation.as_ref().to_string())
    .set("method", body.method)
    .set("actor_type", body.actor_type.as_ref().to_string())
    .set("actor_id", body.actor_id)
    .set("actor_name", body.actor_name)
    .set("ip", body.ip)
    .set(
      "target_type",
      body.target_type.map(|kind| kind.as_ref().to_string()),
    )
    .set("target_id", body.target_id)
    .set("target_name", target_name)
    .set("target_filesystem", body.target_filesystem)
    .set("target_environments", environment_ids)
    .set("target_environment_names", environment_names)
    .set("error", error)
    .set("login_expires_at", body.login_expires_at);
  insert
    .fetch_created(pool())
    .await
    .context("Failed to create Log on database")
    .map(|row| log_record(&row))?
}

/// Deletes up to `batch` of the oldest log rows created before
/// `cutoff`, returning how many went. One batch per call keeps
/// each delete short (the ctid subquery walks the
/// `logs_created_at` index) so retention never holds a long lock
/// on the table the audit writer inserts into; callers repeat
/// until a batch comes back empty. Deduped read rows are keyed by
/// `created_at` (the first read of the window) like every other
/// row.
pub async fn prune_logs_before(
  cutoff: chrono::DateTime<chrono::Utc>,
  batch: i64,
) -> mogh_error::Result<u64> {
  Ok(
    sqlx::query(
      "DELETE FROM logs WHERE ctid IN (\
        SELECT ctid FROM logs WHERE created_at < $1 \
        ORDER BY created_at LIMIT $2)",
    )
    .bind(cutoff)
    .bind(batch)
    .execute(pool())
    .await
    .context("Failed to prune Logs")?
    .rows_affected(),
  )
}

/// The current name of a resource, by kind. Enriches id
/// referenced audit targets with a name snapshot, so records stay
/// readable (and term searchable) after the resource is gone.
pub async fn target_name(
  kind: LogTargetKind,
  id: Uuid,
) -> mogh_error::Result<Option<String>> {
  let (table, col) = match kind {
    LogTargetKind::Filesystem => ("filesystems", "name"),
    LogTargetKind::Node => ("nodes", "name"),
    LogTargetKind::Secret => ("secrets", "name"),
    LogTargetKind::Environment => ("environments", "path"),
    LogTargetKind::SecretProvider => ("secret_providers", "name"),
    LogTargetKind::SecretMapping => ("secret_mappings", "name"),
    LogTargetKind::FilesystemProvider => {
      ("filesystem_providers", "name")
    }
    LogTargetKind::KeyProvider => ("key_providers", "name"),
    LogTargetKind::LoginProvider => ("login_providers", "name"),
    LogTargetKind::TrustedIssuer => {
      ("trusted_issuers", "config->>'name'")
    }
    LogTargetKind::EncryptionKey => ("encryption_keys", "name"),
    LogTargetKind::Checkpoint => ("checkpoints", "name"),
    LogTargetKind::Policy => ("policies", "name"),
    LogTargetKind::User => ("users", "username"),
    LogTargetKind::Device => ("devices", "name"),
    LogTargetKind::OnboardingKey => ("onboarding_keys", "name"),
    // Recovery keys have no name of their own: the device they
    // recover names them.
    LogTargetKind::RecoveryKey => (
      "recovery_keys",
      "(SELECT d.name FROM devices d WHERE d.id = recovery_keys.device_id)",
    ),
    LogTargetKind::ApiKey => ("api_keys", "name"),
    LogTargetKind::ApiToken => ("api_tokens", "name"),
    LogTargetKind::SigningKey => ("signing_keys", "name"),
  };
  Ok(
    sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(format!(
      "SELECT {col} FROM {table} WHERE id = $1"
    )))
    .bind(id)
    .fetch_optional(pool())
    .await
    .context("Failed to query audit target name")?,
  )
}

/// Whether an archivable audit target still exists in archived
/// state. Refines Delete audit records after the request resolves:
/// deleting an active resource archives it (the row survives with
/// archived set), deleting an archived one removes it permanently
/// (the row is gone). Kinds without an archive stage are never
/// archived.
pub async fn target_archived(
  kind: LogTargetKind,
  id: Uuid,
) -> mogh_error::Result<bool> {
  let table = match kind {
    LogTargetKind::Filesystem => "filesystems",
    LogTargetKind::Node => "nodes",
    LogTargetKind::Environment => "environments",
    LogTargetKind::Secret => "secrets",
    LogTargetKind::FilesystemProvider => "filesystem_providers",
    LogTargetKind::SecretProvider => "secret_providers",
    LogTargetKind::KeyProvider => "key_providers",
    LogTargetKind::EncryptionKey => "encryption_keys",
    _ => return Ok(false),
  };
  Ok(
    sqlx::query_scalar::<_, bool>(sqlx::AssertSqlSafe(format!(
      "SELECT archived IS NOT NULL FROM {table} WHERE id = $1"
    )))
    .bind(id)
    .fetch_optional(pool())
    .await
    .context("Failed to query audit target archived state")?
    .unwrap_or(false),
  )
}

/// A secret target's name snapshot and the environment it belongs
/// to (id + name snapshot), in one lookup. None when the secret is
/// gone already (purged).
pub async fn secret_audit_info(
  id: Uuid,
) -> mogh_error::Result<Option<(String, Uuid, String)>> {
  Ok(
    sqlx::query_as::<_, (String, Uuid, String)>(
      "SELECT s.name, s.environment, e.path \
       FROM secrets s JOIN environments e ON e.id = s.environment \
       WHERE s.id = $1",
    )
    .bind(id)
    .fetch_optional(pool())
    .await
    .context("Failed to query secret for audit info")?,
  )
}

/// The name, owning filesystem and folder flag of a node.
/// Enriches node targeted audit records so they carry the node
/// name and show up under the filesystem's target filter; the
/// folder flag drops folder reads from the trail (only file reads
/// return contents).
pub async fn node_audit_info(
  id: Uuid,
) -> mogh_error::Result<Option<(String, Uuid, bool)>> {
  Ok(
    sqlx::query_as::<_, (String, Uuid, bool)>(
      "SELECT name, filesystem, kind = 'Folder' \
       FROM nodes WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(pool())
    .await
    .context("Failed to query node for audit info")?,
  )
}

#[cfg(test)]
mod tests {
  use super::{truncate_log_error, truncate_log_name};

  #[test]
  fn log_errors_truncate_on_char_boundaries() {
    assert_eq!(truncate_log_error("short".into(), 64), "short");
    let exact = "e".repeat(64);
    assert_eq!(truncate_log_error(exact.clone(), 64), exact);
    let cut = truncate_log_error("e".repeat(100), 64);
    assert!(cut.len() <= 64, "{cut}");
    let (kept, tail) = cut.split_once('…').unwrap();
    assert_eq!(tail, " (cut from 100 bytes)");
    assert_eq!(kept, "e".repeat(64 - "… (cut from 100 bytes)".len()));
    // Never splits a multi-byte char.
    let cut = truncate_log_error("é".repeat(100), 64);
    assert!(cut.len() <= 64, "{cut}");
    assert!(cut.ends_with("… (cut from 200 bytes)"), "{cut}");
    assert!(cut.starts_with('é'), "{cut}");
  }

  #[test]
  fn log_names_truncate_on_char_boundaries() {
    // The kept prefix, then '…' and 16 hex chars: 19 bytes.
    const SUFFIX: usize = "…".len() + 16;
    assert_eq!(truncate_log_name("short".into(), 32), "short");
    let exact = "a".repeat(32);
    assert_eq!(truncate_log_name(exact.clone(), 32), exact);
    let cut = truncate_log_name("a".repeat(80), 32);
    assert_eq!(cut.len(), 32);
    assert!(cut.starts_with(&"a".repeat(32 - SUFFIX)), "{cut}");
    let (prefix, hash) = cut.rsplit_once('…').unwrap();
    assert_eq!(prefix, "a".repeat(32 - SUFFIX));
    assert!(
      hash.len() == 16 && hash.chars().all(|c| c.is_ascii_hexdigit())
    );
    // Never splits a multi-byte char: 'é' is 2 bytes, 13 bytes of
    // room keep 6 of them.
    let cut = truncate_log_name("é".repeat(80), 32);
    assert!(cut.len() <= 32, "{cut}");
    assert!(cut.starts_with(&format!("{}…", "é".repeat(6))), "{cut}");
    // Deterministic, and names sharing the kept prefix stay
    // distinct.
    let long = |tail: &str| format!("{}{tail}", "p".repeat(100));
    assert_eq!(
      truncate_log_name(long("/password"), 32),
      truncate_log_name(long("/password"), 32)
    );
    assert_ne!(
      truncate_log_name(long("/password"), 32),
      truncate_log_name(long("/api_token"), 32)
    );
  }
}
