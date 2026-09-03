use cicada_client::{
  api::write::UpdateCheckpoint,
  entities::{
    EncryptedData, Iso8601Timestamp,
    checkpoint::{
      CheckpointId, CheckpointListItem, CheckpointRecord,
      CheckpointSortBy, CheckpointTarget,
    },
    encryption_key::EncryptionKeyId,
    typeid::ResourceId as _,
  },
};
use mogh_error::{AddStatusCode, StatusCode, anyhow::Context as _};

use crate::db::sql::{id_uuid, ids_uuid, parse_id};
use crate::db::{
  pool,
  row::{
    CHECKPOINT_LIST_COLS, checkpoint_list_item, checkpoint_record,
  },
  sql::{
    InsertBuilder, Page, Sort, SortKeys, SortWhitelist,
    UpdateBuilder, bind_terms, encrypted_data_update, query_dyn,
    set_fields, set_opt_fields, terms_clause,
  },
};

impl SortWhitelist for CheckpointSortBy {
  fn sort_keys(self) -> SortKeys {
    match self {
      CheckpointSortBy::CreatedAt => SortKeys {
        keys: &["created_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
      CheckpointSortBy::Name => SortKeys {
        keys: &["LOWER(name)", "name"],
        tiebreak: &["id"],
        natural_desc: false,
      },
      CheckpointSortBy::Description => SortKeys {
        keys: &["LOWER(description)", "description"],
        tiebreak: &["id"],
        natural_desc: false,
      },
      CheckpointSortBy::UpdatedAt => SortKeys {
        keys: &["updated_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
    }
  }
}

pub async fn list_checkpoints(
  target: CheckpointTarget,
  terms: &[String],
  page: Page,
  sort: Sort<CheckpointSortBy>,
) -> mogh_error::Result<Vec<CheckpointListItem>> {
  let (target_column, id) = match &target {
    CheckpointTarget::Node(id) => ("node_id", id_uuid(id)?),
    CheckpointTarget::Secret(id) => ("secret_id", id_uuid(id)?),
  };
  let (limit, offset) = page.binds();
  let order = sort.order();
  let terms_sql = terms_clause("name", 4, terms);
  bind_terms(
    query_dyn(format!(
      "SELECT {CHECKPOINT_LIST_COLS} FROM checkpoints
       WHERE {target_column} = $1{terms_sql}
       ORDER BY {order}
       LIMIT NULLIF($2, 0) OFFSET $3"
    ))
    .bind(id)
    .bind(limit)
    .bind(offset),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query database for checkpoints")?
  .iter()
  .map(checkpoint_list_item)
  .collect()
}

/// List full checkpoint records (with encrypted data) for a target.
pub async fn list_checkpoint_records(
  target: CheckpointTarget,
) -> mogh_error::Result<Vec<CheckpointRecord>> {
  let (target_column, id) = match &target {
    CheckpointTarget::Node(id) => ("node_id", id_uuid(id)?),
    CheckpointTarget::Secret(id) => ("secret_id", id_uuid(id)?),
  };
  query_dyn(format!(
    "SELECT * FROM checkpoints
     WHERE {target_column} = $1
     ORDER BY created_at DESC"
  ))
  .bind(id)
  .fetch_all(pool())
  .await
  .context("Failed to query database for checkpoints")?
  .iter()
  .map(checkpoint_record)
  .collect()
}

/// A checkpoint's list item (no data envelope) by id.
pub async fn get_checkpoint_list_item(
  checkpoint_id: &str,
) -> mogh_error::Result<CheckpointListItem> {
  query_dyn(format!(
    "SELECT {CHECKPOINT_LIST_COLS} FROM checkpoints WHERE id = $1"
  ))
  .bind(parse_id::<CheckpointId>(checkpoint_id)?)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for checkpoint")?
  .as_ref()
  .map(checkpoint_list_item)
  .context("No checkpoint found with given ID")
  .status_code(StatusCode::NOT_FOUND)?
}

pub async fn get_checkpoint(
  checkpoint_id: &str,
) -> mogh_error::Result<CheckpointRecord> {
  sqlx::query("SELECT * FROM checkpoints WHERE id = $1")
    .bind(parse_id::<CheckpointId>(checkpoint_id)?)
    .fetch_optional(pool())
    .await
    .context("Failed to query database for checkpoint")?
    .as_ref()
    .map(checkpoint_record)
    .context("No checkpoint found with given ID")
    .status_code(StatusCode::NOT_FOUND)?
}

pub struct CreateCheckpointQuery {
  pub target: CheckpointTarget,
  pub name: Option<String>,
  pub description: Option<String>,
  pub encryption_key: EncryptionKeyId,
  pub data: EncryptedData,
}

/// Insert a checkpoint. Takes the executor so callers can pair the
/// insert with the entity's data update in one transaction.
pub async fn create_checkpoint_on<'e>(
  executor: impl sqlx::Executor<'e, Database = sqlx::Postgres>,
  body: CreateCheckpointQuery,
) -> mogh_error::Result<CheckpointRecord> {
  let (node_id, secret_id) = match &body.target {
    CheckpointTarget::Node(id) => (Some(id_uuid(id)?), None),
    CheckpointTarget::Secret(id) => (None, Some(id_uuid(id)?)),
  };
  let mut insert = InsertBuilder::new("checkpoints");
  set_fields!(insert, body: {
    node_id => node_id,
    secret_id => secret_id,
    name => body.name.unwrap_or_default(),
    description => body.description.unwrap_or_default(),
    encryption_key => id_uuid(&body.encryption_key)?,
    data_key => body.data.key,
    data_key_nonce => body.data.key_nonce,
    data_data => body.data.data,
    data_data_nonce => body.data.data_nonce,
  });
  insert
    .fetch_created(executor)
    .await
    .context("Failed to create Checkpoint on database")
    .map(|row| checkpoint_record(&row))?
}

pub async fn update_checkpoint(
  body: UpdateCheckpoint,
) -> mogh_error::Result<CheckpointRecord> {
  let mut update = UpdateBuilder::new("checkpoints");
  set_opt_fields!(update, body: { name, description });
  update
    .fetch_updated(id_uuid(&body.id)?, pool())
    .await
    .context("Failed to update checkpoint")?
    .as_ref()
    .map(checkpoint_record)
    .context("Failed to find checkpoint with given parameters.")
    .status_code(StatusCode::NOT_FOUND)?
}

pub async fn update_checkpoint_data(
  id: CheckpointId,
  encryption_key: EncryptionKeyId,
  data: EncryptedData,
) -> mogh_error::Result<CheckpointRecord> {
  encrypted_data_update(
    "checkpoints",
    id_uuid(&encryption_key)?,
    data,
  )
  .fetch_updated(id_uuid(&id)?, pool())
  .await
  .context("Failed to update Checkpoint on database")?
  .as_ref()
  .map(checkpoint_record)
  .context(
    "Failed to update Checkpoint on database: No update result",
  )?
}

/// [update_checkpoint_data] guarded on the envelope it replaces
/// (the key rotations' compare-and-swap, see
/// `query::node::update_node_data_if`): lands only while the row
/// still holds the wrapped DEK `expected_data_key`. Returns
/// whether it landed.
pub async fn update_checkpoint_data_if(
  id: &CheckpointId,
  encryption_key: &EncryptionKeyId,
  data: EncryptedData,
  expected_data_key: &str,
) -> mogh_error::Result<bool> {
  Ok(
    encrypted_data_update(
      "checkpoints",
      id_uuid(encryption_key)?,
      data,
    )
    .fetch_updated_if(
      id_uuid(id)?,
      "data_key",
      expected_data_key.to_string(),
      pool(),
    )
    .await
    .context("Failed to update Checkpoint on database")?
    .is_some(),
  )
}

pub async fn delete_checkpoint(
  id: String,
) -> mogh_error::Result<CheckpointRecord> {
  sqlx::query("DELETE FROM checkpoints WHERE id = $1 RETURNING *")
    .bind(parse_id::<CheckpointId>(&id)?)
    .fetch_optional(pool())
    .await
    .context("Failed to delete checkpoint")?
    .as_ref()
    .map(checkpoint_record)
    .context("No Checkpoint matching given ID")
    .status_code(StatusCode::NOT_FOUND)?
}

pub async fn batch_delete_checkpoints(
  ids: Vec<CheckpointId>,
) -> mogh_error::Result<Vec<CheckpointRecord>> {
  let ids = ids_uuid(&ids)?;
  sqlx::query(
    "DELETE FROM checkpoints WHERE id = ANY($1) RETURNING *",
  )
  .bind(ids)
  .fetch_all(pool())
  .await
  .context("Failed to delete checkpoints")?
  .iter()
  .map(checkpoint_record)
  .collect()
}

// A target's checkpoint chain carries monotonic version numbers
// (allocated by the assign_checkpoint_version trigger, see the
// checkpoints table). The version queries below serve the Vault
// compatible API (`api/vault`), which presents a secret's chain as
// its KV v2 versions.

fn target_bind(
  target: &CheckpointTarget,
) -> mogh_error::Result<(&'static str, uuid::Uuid)> {
  Ok(match target {
    CheckpointTarget::Node(id) => ("node_id", id_uuid(id)?),
    CheckpointTarget::Secret(id) => ("secret_id", id_uuid(id)?),
  })
}

/// The target's current (highest) version and when it was written.
/// (0, None) when the chain is empty (every checkpoint destroyed).
pub async fn current_version(
  target: &CheckpointTarget,
) -> mogh_error::Result<(i32, Option<Iso8601Timestamp>)> {
  let (target_column, id) = target_bind(target)?;
  let sql = format!(
    "SELECT version, created_at FROM checkpoints
     WHERE {target_column} = $1
     ORDER BY version DESC
     LIMIT 1"
  );
  let latest = sqlx::query_as::<_, (i32, Iso8601Timestamp)>(
    sqlx::AssertSqlSafe(sql),
  )
  .bind(id)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for checkpoint versions")?;
  Ok(match latest {
    Some((version, created_at)) => (version, Some(created_at)),
    None => (0, None),
  })
}

/// The target's checkpoint chain as (version, created_at), oldest
/// first.
pub async fn list_versions(
  target: &CheckpointTarget,
) -> mogh_error::Result<Vec<(i32, Iso8601Timestamp)>> {
  let (target_column, id) = target_bind(target)?;
  let sql = format!(
    "SELECT version, created_at FROM checkpoints
     WHERE {target_column} = $1
     ORDER BY version"
  );
  sqlx::query_as::<_, (i32, Iso8601Timestamp)>(sqlx::AssertSqlSafe(
    sql,
  ))
  .bind(id)
  .fetch_all(pool())
  .await
  .context("Failed to query database for checkpoint versions")
  .map_err(Into::into)
}

/// The checkpoint holding the target's given version, if it exists
/// (it may have been destroyed).
pub async fn checkpoint_at_version(
  target: &CheckpointTarget,
  version: i32,
) -> mogh_error::Result<Option<CheckpointRecord>> {
  let (target_column, id) = target_bind(target)?;
  let sql = format!(
    "SELECT * FROM checkpoints
     WHERE {target_column} = $1 AND version = $2"
  );
  query_dyn(sql)
    .bind(id)
    .bind(version)
    .fetch_optional(pool())
    .await
    .context("Failed to query database for checkpoint")?
    .as_ref()
    .map(checkpoint_record)
    .transpose()
}

/// Permanently removes the given versions of the target's chain
/// (Vault destroy). Returns the deleted checkpoint ids for the
/// audit trail.
pub async fn destroy_versions(
  target: &CheckpointTarget,
  versions: &[i32],
) -> mogh_error::Result<Vec<CheckpointId>> {
  let (target_column, id) = target_bind(target)?;
  let sql = format!(
    "DELETE FROM checkpoints
     WHERE {target_column} = $1 AND version = ANY($2)
     RETURNING id"
  );
  Ok(
    sqlx::query_scalar::<_, uuid::Uuid>(sqlx::AssertSqlSafe(sql))
      .bind(id)
      .bind(versions)
      .fetch_all(pool())
      .await
      .context("Failed to delete checkpoints")?
      .into_iter()
      .map(|id| CheckpointId::from_u128(id.as_u128()))
      .collect(),
  )
}
