use cicada_client::entities::{
  Iso8601Timestamp,
  device::DeviceId,
  recovery_key::{RecoveryKeyId, RecoveryKeyRecord},
};
use mogh_error::{AddStatusCode, StatusCode, anyhow::Context as _};

use crate::db::{
  pool,
  row::recovery_key_record,
  sql::{InsertBuilder, id_uuid, ids_uuid, parse_id, set_fields},
};

/// The device's recovery keys, newest first.
pub async fn list_recovery_keys(
  device: &DeviceId,
) -> mogh_error::Result<Vec<RecoveryKeyRecord>> {
  sqlx::query(
    "SELECT * FROM recovery_keys WHERE device_id = $1
     ORDER BY created_at DESC, id DESC",
  )
  .bind(id_uuid(device)?)
  .fetch_all(pool())
  .await
  .context("Failed to query for recovery keys")?
  .iter()
  .map(recovery_key_record)
  .collect()
}

/// The recovery key with the given public key (the signature
/// authentication lookup), or None.
pub async fn find_recovery_key_with_public_key(
  public_key: String,
) -> mogh_error::Result<Option<RecoveryKeyRecord>> {
  sqlx::query("SELECT * FROM recovery_keys WHERE public_key = $1")
    .bind(public_key)
    .fetch_optional(pool())
    .await
    .context("Failed to query database for recovery key")?
    .as_ref()
    .map(recovery_key_record)
    .transpose()
}

pub struct CreateRecoveryKeyQuery {
  pub device_id: uuid::Uuid,
  pub public_key: String,
  pub expires_at: Option<Iso8601Timestamp>,
}

pub async fn create_recovery_key(
  query: CreateRecoveryKeyQuery,
) -> mogh_error::Result<RecoveryKeyRecord> {
  let mut insert = InsertBuilder::new("recovery_keys");
  set_fields!(insert, query: {
    device_id,
    public_key,
    expires_at,
  });
  insert
    .fetch_created(pool())
    .await
    .context("Failed to create recovery key on database")
    .map(|row| recovery_key_record(&row))?
}

pub async fn delete_recovery_key(
  id: &RecoveryKeyId,
) -> mogh_error::Result<RecoveryKeyRecord> {
  sqlx::query("DELETE FROM recovery_keys WHERE id = $1 RETURNING *")
    .bind(parse_id::<RecoveryKeyId>(&id.0)?)
    .fetch_optional(pool())
    .await
    .context("Failed to delete recovery key")?
    .as_ref()
    .map(recovery_key_record)
    .context("No recovery key matching given ID")
    .status_code(StatusCode::NOT_FOUND)?
}

pub async fn batch_delete_recovery_keys(
  ids: &[RecoveryKeyId],
) -> mogh_error::Result<Vec<RecoveryKeyRecord>> {
  sqlx::query(
    "DELETE FROM recovery_keys WHERE id = ANY($1) RETURNING *",
  )
  .bind(ids_uuid(ids)?)
  .fetch_all(pool())
  .await
  .context("Failed to delete recovery keys")?
  .iter()
  .map(recovery_key_record)
  .collect()
}
