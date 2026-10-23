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

/// Deletes the recovery key when its device's groups all fall
/// within `managed_groups` (None: every device): 404 otherwise, as
/// for an unknown key.
pub async fn delete_recovery_key(
  id: &RecoveryKeyId,
  managed_groups: Option<std::collections::HashSet<String>>,
) -> mogh_error::Result<RecoveryKeyRecord> {
  let managed_groups = managed_groups
    .map(|groups| groups.into_iter().collect::<Vec<_>>());
  sqlx::query(
    "DELETE FROM recovery_keys r USING devices d
     WHERE r.id = $1 AND d.id = r.device_id
       AND ($2::text[] IS NULL
         OR (d.groups <@ $2 AND cardinality(d.groups) > 0))
     RETURNING r.*",
  )
  .bind(parse_id::<RecoveryKeyId>(&id.0)?)
  .bind(managed_groups)
  .fetch_optional(pool())
  .await
  .context("Failed to delete recovery key")?
  .as_ref()
  .map(recovery_key_record)
  .context("No recovery key matching given ID")
  .status_code(StatusCode::NOT_FOUND)?
}

/// [delete_recovery_key] for many keys: those of devices outside
/// `managed_groups` are left out (the batch rule).
pub async fn batch_delete_recovery_keys(
  ids: &[RecoveryKeyId],
  managed_groups: Option<std::collections::HashSet<String>>,
) -> mogh_error::Result<Vec<RecoveryKeyRecord>> {
  let managed_groups = managed_groups
    .map(|groups| groups.into_iter().collect::<Vec<_>>());
  sqlx::query(
    "DELETE FROM recovery_keys r USING devices d
     WHERE r.id = ANY($1) AND d.id = r.device_id
       AND ($2::text[] IS NULL
         OR (d.groups <@ $2 AND cardinality(d.groups) > 0))
     RETURNING r.*",
  )
  .bind(ids_uuid(ids)?)
  .bind(managed_groups)
  .fetch_all(pool())
  .await
  .context("Failed to delete recovery keys")?
  .iter()
  .map(recovery_key_record)
  .collect()
}
