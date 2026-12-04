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
  /// The fingerprint of the key's ML-DSA-65 key: Core makes the
  /// key, so it is enrolled from the start.
  pub post_quantum: Option<String>,
  pub expires_at: Option<Iso8601Timestamp>,
}

pub async fn create_recovery_key(
  query: CreateRecoveryKeyQuery,
) -> mogh_error::Result<RecoveryKeyRecord> {
  let mut insert = InsertBuilder::new("recovery_keys");
  set_fields!(insert, query: {
    device_id,
    public_key,
    post_quantum,
    expires_at,
  });
  insert
    .fetch_created(pool())
    .await
    .context("Failed to create recovery key on database")
    .map(|row| recovery_key_record(&row))?
}

/// Enrolls the recovery key with `public_key` with the ML-DSA-65 key
/// of `fingerprint`, the one its request signed with both keys
/// proved, where it has none (a key stored before keys were made
/// enrolled): one statement, never replacing a stored fingerprint.
/// Returns the fingerprint the key has after it (`fingerprint`, or
/// the one it was enrolled with first), `None` when no recovery key
/// has the public key.
pub async fn pin_recovery_key_post_quantum(
  public_key: &str,
  fingerprint: &str,
) -> mogh_error::Result<Option<String>> {
  sqlx::query_scalar(
    "UPDATE recovery_keys
     SET post_quantum = COALESCE(post_quantum, $1)
     WHERE public_key = $2
     RETURNING post_quantum",
  )
  .bind(fingerprint)
  .bind(public_key)
  .fetch_optional(pool())
  .await
  .context("Failed to enroll recovery key")
  .map_err(Into::into)
}

/// Deletes the recovery key. `check` runs first on the groups of
/// the key's device, as the delete locked the device's row (see
/// [super::device::update_device_checked]): who may delete the key
/// holds against a concurrent change of the device's groups. 404
/// for an unknown key.
///
/// The caller refuses a device outside its reach with a 403, as the
/// delete of a device does. A 404 would tell a client (the
/// Terraform provider's destroy) that the key is gone, while the
/// key still recovers the device.
///
/// The device's row is locked before the key's: the order of the
/// delete of a device, whose recovery keys go with it.
pub async fn delete_recovery_key_checked(
  id: &RecoveryKeyId,
  check: impl FnOnce(&[String]) -> mogh_error::Result<()>,
) -> mogh_error::Result<RecoveryKeyRecord> {
  let id = parse_id::<RecoveryKeyId>(&id.0)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin transaction")?;
  // A key never moves to another device, so the device read here
  // without a lock is the one that the next step locks.
  let device_id: uuid::Uuid = sqlx::query_scalar(
    "SELECT device_id FROM recovery_keys WHERE id = $1",
  )
  .bind(id)
  .fetch_optional(&mut *tx)
  .await
  .context("Failed to query for recovery key")?
  .context("No recovery key matching given ID")
  .status_code(StatusCode::NOT_FOUND)?;
  check(
    &super::device::lock_device_groups(&mut tx, device_id).await?,
  )?;
  let key = sqlx::query(
    "DELETE FROM recovery_keys WHERE id = $1 RETURNING *",
  )
  .bind(id)
  .fetch_optional(&mut *tx)
  .await
  .context("Failed to delete recovery key")?
  .as_ref()
  .map(recovery_key_record)
  .context("No recovery key matching given ID")
  .status_code(StatusCode::NOT_FOUND)??;
  tx.commit().await.context("Failed to commit transaction")?;
  Ok(key)
}

/// The delete of many recovery keys: the keys of devices outside
/// `managed_groups` are left out (the batch rule), where
/// [delete_recovery_key_checked] refuses one.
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
         OR within_groups(d.groups, $2))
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
