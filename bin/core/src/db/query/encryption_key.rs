use cicada_client::{
  api::write::UpdateEncryptionKey,
  entities::{
    checkpoint::{CheckpointListItem, CheckpointRecord},
    encryption_key::{
      EncryptionKeyId, EncryptionKeyKind, EncryptionKeyRecord,
    },
    filesystem::FilesystemRecord,
    node::{NodeListItem, NodeRecord},
    secret::{SecretListItem, SecretRecord},
  },
};
use mogh_error::{AddStatusCode, StatusCode, anyhow::Context as _};

use crate::db::sql::{id_uuid, ids_uuid, parse_id};
use crate::db::{
  pool,
  row::{
    CHECKPOINT_LIST_COLS, NODE_LIST_COLS, SECRET_LIST_COLS,
    checkpoint_list_item, checkpoint_record, encryption_key_record,
    filesystem_record, node_list_item, node_record, secret_list_item,
    secret_record,
  },
  sql::{
    InsertBuilder, UpdateBuilder, query_dyn, set_fields,
    set_opt_fields,
  },
};

pub async fn list_all_encryption_keys()
-> mogh_error::Result<Vec<EncryptionKeyRecord>> {
  sqlx::query("SELECT * FROM encryption_keys ORDER BY created_at ASC")
    .fetch_all(pool())
    .await
    .context("Failed to query for EncryptionKeys")?
    .iter()
    .map(encryption_key_record)
    .collect()
}

pub async fn get_encryption_key(
  encryption_key_id: &str,
) -> mogh_error::Result<EncryptionKeyRecord> {
  sqlx::query("SELECT * FROM encryption_keys WHERE id = $1")
    .bind(parse_id::<EncryptionKeyId>(encryption_key_id)?)
    .fetch_optional(pool())
    .await
    .context("Failed to query database for encryption key")?
    .as_ref()
    .map(encryption_key_record)
    .context("No encryption key found with given ID")
    .status_code(StatusCode::NOT_FOUND)?
}

pub struct CreateEncryptionKeyQuery {
  pub name: String,
  pub kind: EncryptionKeyKind,
  pub key: Option<String>,
  pub path: Option<String>,
  pub verification: String,
  pub verification_encrypted: String,
  pub verification_nonce: String,
}

pub async fn create_encryption_key(
  body: CreateEncryptionKeyQuery,
) -> mogh_error::Result<EncryptionKeyRecord> {
  let mut insert = InsertBuilder::new("encryption_keys");
  set_fields!(insert, body: {
    name,
    kind => body.kind.as_ref().to_string(),
    key,
    path,
    verification,
    verification_encrypted,
    verification_nonce,
  });
  insert
    .fetch_created(pool())
    .await
    .context("Failed to create EncryptionKey on database")
    .map(|row| encryption_key_record(&row))?
}

pub async fn update_encryption_key(
  body: UpdateEncryptionKey,
) -> mogh_error::Result<EncryptionKeyRecord> {
  let mut update = UpdateBuilder::new("encryption_keys");
  set_opt_fields!(update, body: { name, path });
  update
    .fetch_updated(id_uuid(&body.id)?, pool())
    .await
    .context("Failed to update encryption key")?
    .as_ref()
    .map(encryption_key_record)
    .context("Failed to find encryption key with given parameters.")
    .status_code(StatusCode::NOT_FOUND)?
}

pub async fn delete_encryption_key(
  id: String,
) -> mogh_error::Result<EncryptionKeyRecord> {
  sqlx::query("DELETE FROM encryption_keys WHERE id = $1 RETURNING *")
    .bind(parse_id::<EncryptionKeyId>(&id)?)
    .fetch_optional(pool())
    .await
    .context("Failed to delete encryption key")?
    .as_ref()
    .map(encryption_key_record)
    .context("No EncryptionKey matching given ID")
    .status_code(StatusCode::NOT_FOUND)?
}

/// Filesystems using the key as their default encryption key.
pub async fn list_filesystems_by_encryption_key(
  id: &EncryptionKeyId,
) -> mogh_error::Result<Vec<FilesystemRecord>> {
  sqlx::query(
    "SELECT * FROM filesystems WHERE encryption_key = $1 ORDER BY name ASC",
  )
  .bind(id_uuid(id)?)
  .fetch_all(pool())
  .await
  .context("Failed to query filesystems by encryption key")?
  .iter()
  .map(filesystem_record)
  .collect()
}

/// Nodes (including archived) whose data is encrypted with the key.
pub async fn list_nodes_by_encryption_key(
  id: &EncryptionKeyId,
) -> mogh_error::Result<Vec<NodeListItem>> {
  query_dyn(format!(
    "SELECT {NODE_LIST_COLS} FROM nodes \
    WHERE encryption_key = $1 ORDER BY filesystem, inode ASC"
  ))
  .bind(id_uuid(id)?)
  .fetch_all(pool())
  .await
  .context("Failed to query nodes by encryption key")?
  .iter()
  .map(node_list_item)
  .collect()
}

/// Secrets (including archived) whose data is encrypted with the key.
pub async fn list_secrets_by_encryption_key(
  id: &EncryptionKeyId,
) -> mogh_error::Result<Vec<SecretListItem>> {
  query_dyn(format!(
    "SELECT {SECRET_LIST_COLS} FROM secrets \
    WHERE encryption_key = $1 ORDER BY environment, name ASC"
  ))
  .bind(id_uuid(id)?)
  .fetch_all(pool())
  .await
  .context("Failed to query secrets by encryption key")?
  .iter()
  .map(secret_list_item)
  .collect()
}

/// Checkpoints whose data is encrypted with the key.
pub async fn list_checkpoints_by_encryption_key(
  id: &EncryptionKeyId,
) -> mogh_error::Result<Vec<CheckpointListItem>> {
  query_dyn(format!(
    "SELECT {CHECKPOINT_LIST_COLS} FROM checkpoints \
    WHERE encryption_key = $1 ORDER BY created_at DESC"
  ))
  .bind(id_uuid(id)?)
  .fetch_all(pool())
  .await
  .context("Failed to query checkpoints by encryption key")?
  .iter()
  .map(checkpoint_list_item)
  .collect()
}

/// Full node records holding data encrypted with the key,
/// for envelope key rotation.
pub async fn list_node_records_by_encryption_key(
  id: &EncryptionKeyId,
) -> mogh_error::Result<Vec<NodeRecord>> {
  sqlx::query(
    "SELECT * FROM nodes \
    WHERE encryption_key = $1 AND data_key IS NOT NULL",
  )
  .bind(id_uuid(id)?)
  .fetch_all(pool())
  .await
  .context("Failed to query node records by encryption key")?
  .iter()
  .map(node_record)
  .collect()
}

/// Full secret records holding data encrypted with the key,
/// for envelope key rotation.
pub async fn list_secret_records_by_encryption_key(
  id: &EncryptionKeyId,
) -> mogh_error::Result<Vec<SecretRecord>> {
  sqlx::query(
    "SELECT * FROM secrets \
    WHERE encryption_key = $1 AND data_key IS NOT NULL",
  )
  .bind(id_uuid(id)?)
  .fetch_all(pool())
  .await
  .context("Failed to query secret records by encryption key")?
  .iter()
  .map(secret_record)
  .collect()
}

/// Full checkpoint records encrypted with the key,
/// for envelope key rotation.
pub async fn list_checkpoint_records_by_encryption_key(
  id: &EncryptionKeyId,
) -> mogh_error::Result<Vec<CheckpointRecord>> {
  sqlx::query("SELECT * FROM checkpoints WHERE encryption_key = $1")
    .bind(id_uuid(id)?)
    .fetch_all(pool())
    .await
    .context("Failed to query checkpoint records by encryption key")?
    .iter()
    .map(checkpoint_record)
    .collect()
}

/// Re-points rows that reference the key without holding encrypted
/// data: all filesystems (default key pointer), plus nodes / secrets
/// with no data envelope. Returns (filesystems, nodes, secrets) counts.
pub async fn repoint_encryption_key(
  from: &EncryptionKeyId,
  to: &EncryptionKeyId,
) -> mogh_error::Result<(u64, u64, u64)> {
  let from = id_uuid(from)?;
  let to = id_uuid(to)?;
  let filesystems = sqlx::query(
    "UPDATE filesystems SET encryption_key = $2 WHERE encryption_key = $1",
  )
  .bind(from)
  .bind(to)
  .execute(pool())
  .await
  .context("Failed to re-point filesystem encryption keys")?
  .rows_affected();
  let nodes = sqlx::query(
    "UPDATE nodes SET encryption_key = $2 \
    WHERE encryption_key = $1 AND data_key IS NULL",
  )
  .bind(from)
  .bind(to)
  .execute(pool())
  .await
  .context("Failed to re-point node encryption keys")?
  .rows_affected();
  let secrets = sqlx::query(
    "UPDATE secrets SET encryption_key = $2 \
    WHERE encryption_key = $1 AND data_key IS NULL",
  )
  .bind(from)
  .bind(to)
  .execute(pool())
  .await
  .context("Failed to re-point secret encryption keys")?
  .rows_affected();
  Ok((filesystems, nodes, secrets))
}

pub async fn batch_delete_encryption_keys(
  ids: Vec<EncryptionKeyId>,
) -> mogh_error::Result<Vec<EncryptionKeyRecord>> {
  let ids = ids_uuid(&ids)?;
  sqlx::query(
    "DELETE FROM encryption_keys WHERE id = ANY($1) RETURNING *",
  )
  .bind(ids)
  .fetch_all(pool())
  .await
  .context("Failed to delete encryption keys")?
  .iter()
  .map(encryption_key_record)
  .collect()
}
