//! The stored supporter key (`mogh_supporter`): one row, holding
//! the key an admin set in an envelope under the app key, like a
//! user's TOTP secret.

use cicada_client::entities::{
  EncryptedData, encryption_key::EncryptionKeyId,
  typeid::ResourceId as _,
};
use mogh_error::anyhow::Context as _;
use sqlx::{Row as _, postgres::PgRow};
use uuid::Uuid;

use crate::db::{pool, row::opt_envelope, sql::id_uuid};

/// The associated data of the stored key's envelope: there is one
/// row, this names it.
pub const ASSOCIATED_DATA: &str = "supporter_key";

/// The stored key as the key rotations see it: the key its envelope
/// rests under, the envelope (taken by the rotation), and the
/// associated data.
pub struct SupporterKeyRow {
  pub encryption_key: EncryptionKeyId,
  pub data: Option<EncryptedData>,
  pub associated_data: String,
}

fn supporter_key_row(
  row: &PgRow,
) -> mogh_error::Result<SupporterKeyRow> {
  let encryption_key: Uuid = row
    .try_get("encryption_key")
    .context("Failed to read the supporter key's encryption key")?;
  let data = opt_envelope(row, "data")
    .context("Failed to read the supporter key envelope")?
    .context("The supporter key row holds no envelope")?;
  Ok(SupporterKeyRow {
    encryption_key: EncryptionKeyId::from_u128(
      encryption_key.as_u128(),
    ),
    data: Some(data),
    associated_data: String::from(ASSOCIATED_DATA),
  })
}

/// The stored key, when its envelope rests under `key`: the key's
/// usage, and the key-wide rotation's set.
pub async fn supporter_key_by_encryption_key(
  key: &EncryptionKeyId,
) -> mogh_error::Result<Option<SupporterKeyRow>> {
  sqlx::query(
    "SELECT * FROM supporter_key WHERE id = 1 AND encryption_key = $1",
  )
  .bind(id_uuid(key)?)
  .fetch_optional(pool())
  .await
  .context("Failed to query the supporter key by encryption key")?
  .as_ref()
  .map(supporter_key_row)
  .transpose()
}

/// The stored key, when its envelope rests under another key than
/// `key`: the move of every app secret onto the app key.
pub async fn supporter_key_off_key(
  key: &EncryptionKeyId,
) -> mogh_error::Result<Option<SupporterKeyRow>> {
  sqlx::query(
    "SELECT * FROM supporter_key WHERE id = 1 AND encryption_key <> $1",
  )
  .bind(id_uuid(key)?)
  .fetch_optional(pool())
  .await
  .context("Failed to query the supporter key off a key")?
  .as_ref()
  .map(supporter_key_row)
  .transpose()
}

/// The stored key: the encryption key its envelope rests under,
/// and the envelope. `None` while no key is stored.
pub async fn get_supporter_key()
-> mogh_error::Result<Option<(EncryptionKeyId, EncryptedData)>> {
  let Some(row) =
    sqlx::query("SELECT * FROM supporter_key WHERE id = 1")
      .fetch_optional(pool())
      .await
      .context("Failed to query the supporter key")?
  else {
    return Ok(None);
  };
  let row = supporter_key_row(&row)?;
  Ok(row.data.map(|data| (row.encryption_key, data)))
}

/// Stores the key's envelope under `encryption_key`, replacing a
/// stored one.
pub async fn store_supporter_key(
  encryption_key: &EncryptionKeyId,
  data: EncryptedData,
) -> mogh_error::Result<()> {
  let now = chrono::Utc::now();
  sqlx::query(
    "INSERT INTO supporter_key (id, encryption_key, data_key, \
    data_key_nonce, data_data, data_data_nonce, created_at, \
    updated_at) VALUES (1, $1, $2, $3, $4, $5, $6, $6) \
    ON CONFLICT (id) DO UPDATE SET \
    encryption_key = EXCLUDED.encryption_key, \
    data_key = EXCLUDED.data_key, \
    data_key_nonce = EXCLUDED.data_key_nonce, \
    data_data = EXCLUDED.data_data, \
    data_data_nonce = EXCLUDED.data_data_nonce",
  )
  .bind(id_uuid(encryption_key)?)
  .bind(data.key)
  .bind(data.key_nonce)
  .bind(data.data)
  .bind(data.data_nonce)
  .bind(now)
  .execute(pool())
  .await
  .context("Failed to store the supporter key")?;
  Ok(())
}

/// Removes the stored key, if any.
pub async fn delete_supporter_key() -> mogh_error::Result<()> {
  sqlx::query("DELETE FROM supporter_key WHERE id = 1")
    .execute(pool())
    .await
    .context("Failed to remove the supporter key")?;
  Ok(())
}

/// Writes a rotated envelope back under `encryption_key`, guarded
/// on the wrapped DEK `expected_key` it was read with (the
/// rotation's compare-and-swap): a key set since keeps its own
/// envelope. False when the guard failed.
pub async fn update_supporter_key_if(
  encryption_key: &EncryptionKeyId,
  data: EncryptedData,
  expected_key: &str,
) -> mogh_error::Result<bool> {
  Ok(
    sqlx::query(
      "UPDATE supporter_key SET encryption_key = $1, \
      data_key = $2, data_key_nonce = $3, \
      data_data = $4, data_data_nonce = $5 \
      WHERE id = 1 AND data_key = $6",
    )
    .bind(id_uuid(encryption_key)?)
    .bind(data.key)
    .bind(data.key_nonce)
    .bind(data.data)
    .bind(data.data_nonce)
    .bind(expected_key)
    .execute(pool())
    .await
    .context("Failed to rotate the supporter key envelope")?
    .rows_affected()
      > 0,
  )
}
