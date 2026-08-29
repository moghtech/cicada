use cicada_client::entities::{
  ClientType,
  log::{LogOperation, LogRecord, LogTargetKind},
};
use mogh_error::anyhow::Context as _;
use uuid::Uuid;

use crate::db::{
  pool,
  row::log_record,
  sql::{InsertBuilder, Page, bind_terms, query_dyn, terms_clause},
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
  /// Target kinds to include. Empty: all.
  pub target_kinds: Vec<LogTargetKind>,
}

pub async fn list_logs(
  filters: LogFilters,
  terms: &[String],
  page: Page,
) -> mogh_error::Result<Vec<LogRecord>> {
  let (limit, offset) = page.binds();
  let terms_sql = terms_clause("search_text", 7, terms);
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
  bind_terms(
    query_dyn(format!(
      "SELECT * FROM logs \
      WHERE (cardinality($3) = 0 OR operation = ANY($3)) \
      AND (cardinality($4) = 0 OR actor_id = ANY($4)) \
      AND (cardinality($5) = 0 OR target_id = ANY($5)) \
      AND (cardinality($6) = 0 OR target_type = ANY($6)){terms_sql} \
      ORDER BY created_at DESC \
      LIMIT NULLIF($1, 0) OFFSET $2"
    ))
    .bind(limit)
    .bind(offset)
    .bind(operations)
    .bind(filters.actors)
    .bind(filters.targets)
    .bind(target_kinds),
    terms,
  )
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
  pub target_type: Option<LogTargetKind>,
  pub target_id: Option<Uuid>,
  pub target_name: Option<String>,
  pub error: Option<String>,
}

pub async fn create_log(
  body: CreateLogQuery,
) -> mogh_error::Result<LogRecord> {
  let mut insert = InsertBuilder::new("logs");
  insert
    .set("operation", body.operation.as_ref().to_string())
    .set("method", body.method)
    .set("actor_type", body.actor_type.as_ref().to_string())
    .set("actor_id", body.actor_id)
    .set("actor_name", body.actor_name)
    .set(
      "target_type",
      body.target_type.map(|kind| kind.as_ref().to_string()),
    )
    .set("target_id", body.target_id)
    .set("target_name", body.target_name)
    .set("error", body.error);
  insert
    .fetch_created(pool())
    .await
    .context("Failed to create Log on database")
    .map(|row| log_record(&row))?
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
    // Environments are names already.
    LogTargetKind::Environment => return Ok(None),
    LogTargetKind::SecretProvider => ("secret_providers", "name"),
    LogTargetKind::SecretMapping => ("secret_mappings", "name"),
    LogTargetKind::FilesystemProvider => {
      ("filesystem_providers", "name")
    }
    LogTargetKind::EncryptionKey => ("encryption_keys", "name"),
    LogTargetKind::Checkpoint => ("checkpoints", "name"),
    LogTargetKind::Policy => ("policies", "name"),
    LogTargetKind::User => ("users", "username"),
    LogTargetKind::Device => ("devices", "name"),
    LogTargetKind::OnboardingKey => ("onboarding_keys", "name"),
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

/// The name and owning filesystem of a node. Enriches node
/// targeted audit records so they carry the node name and show up
/// under the filesystem's target filter.
pub async fn node_audit_info(
  id: Uuid,
) -> mogh_error::Result<Option<(String, Uuid)>> {
  Ok(
    sqlx::query_as::<_, (String, Uuid)>(
      "SELECT name, filesystem FROM nodes WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(pool())
    .await
    .context("Failed to query node for audit info")?,
  )
}
