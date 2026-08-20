use cicada_client::{
  api::write::UpdateCheckpoint,
  entities::{
    EncryptedData,
    checkpoint::{
      CheckpointId, CheckpointListItem, CheckpointRecord,
      CheckpointTarget,
    },
    encryption_key::EncryptionKeyId,
  },
};
use mogh_error::{AddStatusCode, StatusCode, anyhow::Context as _};

use crate::db::{
  pool,
  row::{checkpoint_list_item, checkpoint_record},
  sql::UpdateBuilder,
};

pub async fn list_checkpoints(
  target: CheckpointTarget,
) -> mogh_error::Result<Vec<CheckpointListItem>> {
  let (sql, id) = match target {
    CheckpointTarget::Node(id) => (
      "SELECT * FROM checkpoints WHERE node_id = $1
       ORDER BY created_at DESC",
      id.0,
    ),
    CheckpointTarget::Secret(id) => (
      "SELECT * FROM checkpoints WHERE secret_id = $1
       ORDER BY created_at DESC",
      id.0,
    ),
  };
  sqlx::query(sql)
    .bind(id)
    .fetch_all(pool())
    .await
    .context("Failed to query database for checkpoints")?
    .iter()
    .map(checkpoint_list_item)
    .collect()
}

pub async fn get_checkpoint(
  checkpoint_id: &str,
) -> mogh_error::Result<CheckpointRecord> {
  sqlx::query("SELECT * FROM checkpoints WHERE id = $1")
    .bind(checkpoint_id)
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

pub async fn create_checkpoint(
  body: CreateCheckpointQuery,
) -> mogh_error::Result<CheckpointRecord> {
  let (node_id, secret_id) = match body.target {
    CheckpointTarget::Node(id) => (Some(id.0), None),
    CheckpointTarget::Secret(id) => (None, Some(id.0)),
  };
  sqlx::query(
    "INSERT INTO checkpoints
      (id, node_id, secret_id, name, description, encryption_key,
       data_key, data_key_nonce, data_data, data_data_nonce,
       created_at, updated_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $11)
     RETURNING *",
  )
  .bind(ulid::Ulid::new().to_string())
  .bind(node_id)
  .bind(secret_id)
  .bind(body.name.unwrap_or_default())
  .bind(body.description.unwrap_or_default())
  .bind(body.encryption_key.0)
  .bind(body.data.key)
  .bind(body.data.key_nonce)
  .bind(body.data.data)
  .bind(body.data.data_nonce)
  .bind(chrono::Utc::now())
  .fetch_one(pool())
  .await
  .context("Failed to create Checkpoint on database")
  .map(|row| checkpoint_record(&row))?
}

pub async fn update_checkpoint(
  body: UpdateCheckpoint,
) -> mogh_error::Result<CheckpointRecord> {
  let mut update = UpdateBuilder::new("checkpoints");
  update
    .set_opt("name", body.name)
    .set_opt("description", body.description);
  update
    .fetch_updated(body.id.0, pool())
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
  sqlx::query(
    "UPDATE checkpoints SET
      encryption_key = $1,
      data_key = $2,
      data_key_nonce = $3,
      data_data = $4,
      data_data_nonce = $5,
      updated_at = $6
     WHERE id = $7 RETURNING *",
  )
  .bind(encryption_key.0)
  .bind(data.key)
  .bind(data.key_nonce)
  .bind(data.data)
  .bind(data.data_nonce)
  .bind(chrono::Utc::now())
  .bind(id.0)
  .fetch_optional(pool())
  .await
  .context("Failed to update Checkpoint on database")?
  .as_ref()
  .map(checkpoint_record)
  .context(
    "Failed to update Checkpoint on database: No update result",
  )?
}

pub async fn delete_checkpoint(
  id: String,
) -> mogh_error::Result<CheckpointRecord> {
  sqlx::query("DELETE FROM checkpoints WHERE id = $1 RETURNING *")
    .bind(id)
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
  let ids: Vec<String> = ids.into_iter().map(|id| id.0).collect();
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
