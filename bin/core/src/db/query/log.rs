use cicada_client::entities::{
  ClientType,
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

pub async fn list_logs(
  filters: LogFilters,
  terms: &[String],
  page: Page,
  sort: Sort<LogSortBy>,
) -> mogh_error::Result<Vec<LogRecord>> {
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
  let terms_sql = terms_clause("search_text", next, terms);
  let mut query = query_dyn(format!(
    "SELECT * FROM logs \
    WHERE TRUE{clauses}{terms_sql} \
    ORDER BY {order} \
    LIMIT NULLIF($1, 0) OFFSET $2"
  ))
  .bind(limit)
  .bind(offset);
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
  bind_terms(query, terms)
    .fetch_all(pool())
    .await
    .context("Failed to query for Logs")?
    .iter()
    .map(log_record)
    .collect()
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

pub async fn create_log(
  body: CreateLogQuery,
) -> mogh_error::Result<LogRecord> {
  // Successful reads carry the dedupe window start; writes and
  // failed requests always insert a fresh row (read_window NULL,
  // so the partial unique index never matches them).
  let read_window = if body.operation == LogOperation::Read
    && body.error.is_none()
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
      "ON CONFLICT (actor_id, method, target_type, target_id, \
      target_name, target_environments, ip, read_window) \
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
    .set("target_name", body.target_name)
    .set("target_filesystem", body.target_filesystem)
    .set("target_environments", environment_ids)
    .set("target_environment_names", environment_names)
    .set("error", body.error);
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
