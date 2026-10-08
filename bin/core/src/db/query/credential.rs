//! The inline credential envelope the provider tables share (secret,
//! key, filesystem and login providers): the four `credential_*`
//! columns and the `encryption_key` they rest under, read, swapped,
//! cleared and restored the same way on each table.

use cicada_client::entities::{
  EncryptedData, encryption_key::EncryptionKeyId,
};
use mogh_error::{
  AddStatusCode as _, AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::{Postgres, Row as _, Transaction, postgres::PgRow};
use uuid::Uuid;

use crate::db::{
  pool,
  row::keyed_credential,
  sql::{free_restored_name, id_uuid, query_dyn},
};

/// A provider table holding an inline credential envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderTable {
  Secret,
  Key,
  Filesystem,
  Login,
}

impl ProviderTable {
  fn table(self) -> &'static str {
    match self {
      ProviderTable::Secret => "secret_providers",
      ProviderTable::Key => "key_providers",
      ProviderTable::Filesystem => "filesystem_providers",
      ProviderTable::Login => "login_providers",
    }
  }

  /// The row, as messages name it ("secret provider").
  fn noun(self) -> &'static str {
    match self {
      ProviderTable::Secret => "secret provider",
      ProviderTable::Key => "key provider",
      ProviderTable::Filesystem => "filesystem provider",
      ProviderTable::Login => "login provider",
    }
  }

  /// The row, as the restore's not found message names it
  /// ("SecretProvider").
  fn type_name(self) -> &'static str {
    match self {
      ProviderTable::Secret => "SecretProvider",
      ProviderTable::Key => "KeyProvider",
      ProviderTable::Filesystem => "FilesystemProvider",
      ProviderTable::Login => "LoginProvider",
    }
  }
}

/// The key the stored credential rests under with the envelope,
/// read together (see [keyed_credential]): unwrapping an envelope
/// with a key read apart from it fails once a concurrent move
/// commits in between.
pub async fn credential_with_key(
  table: ProviderTable,
  id: Uuid,
) -> mogh_error::Result<(
  Option<EncryptionKeyId>,
  Option<EncryptedData>,
)> {
  let (name, noun) = (table.table(), table.noun());
  let row = query_dyn(format!(
    "SELECT encryption_key, credential_key, credential_key_nonce, \
    credential_data, credential_data_nonce \
    FROM {name} WHERE id = $1"
  ))
  .bind(id)
  .fetch_optional(pool())
  .await
  .with_context(|| format!("Failed to query {noun} credential"))?
  .with_context(|| format!("No {noun} found with given ID"))
  .status_code(StatusCode::NOT_FOUND)?;
  Ok(keyed_credential(&row)?)
}

/// Store the (encrypted) inline credential under the key, guarded
/// on the envelope it replaces (the key rotations' compare-and-swap,
/// see [rewrap_data_key_if](super::data_key::rewrap_data_key_if)):
/// it lands only while the row still holds the wrapped credential
/// DEK `expected_credential_key`. Returns whether it landed.
///
/// Every credential move is guarded this way. A plain overwrite
/// would silently revert a credential update that committed since
/// the envelope was read.
pub async fn store_credential_if(
  table: ProviderTable,
  id: Uuid,
  encryption_key: &EncryptionKeyId,
  credential: EncryptedData,
  expected_credential_key: &str,
) -> mogh_error::Result<bool> {
  let (name, noun) = (table.table(), table.noun());
  Ok(
    query_dyn(format!(
      "UPDATE {name} SET encryption_key = $2, \
      credential_key = $3, credential_key_nonce = $4, \
      credential_data = $5, credential_data_nonce = $6 \
      WHERE id = $1 AND credential_key = $7"
    ))
    .bind(id)
    .bind(id_uuid(encryption_key)?)
    .bind(credential.key)
    .bind(credential.key_nonce)
    .bind(credential.data)
    .bind(credential.data_nonce)
    .bind(expected_credential_key)
    .execute(pool())
    .await
    .with_context(|| format!("Failed to rotate {noun} credential"))?
    .rows_affected()
      > 0,
  )
}

/// Clears the stored inline credential and the key it rests under,
/// plus the `also` assignments (eg. `, token_path = NULL`), in the
/// caller's transaction. The updated row.
pub async fn clear_credential(
  tx: &mut Transaction<'_, Postgres>,
  table: ProviderTable,
  id: Uuid,
  also: &'static str,
) -> mogh_error::Result<PgRow> {
  let (name, noun) = (table.table(), table.noun());
  query_dyn(format!(
    "UPDATE {name} SET encryption_key = NULL, \
    credential_key = NULL, credential_key_nonce = NULL, \
    credential_data = NULL, credential_data_nonce = NULL{also} \
    WHERE id = $1 RETURNING *"
  ))
  .bind(id)
  .fetch_one(&mut **tx)
  .await
  .with_context(|| format!("Failed to clear {noun} credential"))
  .map_err(Into::into)
}

/// Restores an archived provider on a caller-owned transaction: the
/// row is locked (`FOR UPDATE`), checked to be archived (400) and
/// its credential's encryption key to be active (409, see
/// [ensure_key_active](super::encryption_key::ensure_key_active)),
/// renamed with a ` (restored)` suffix if an active row took its
/// name, and un-archived. The restored row; nothing commits here.
pub async fn restore_provider_on(
  tx: &mut Transaction<'_, Postgres>,
  table: ProviderTable,
  id: Uuid,
) -> mogh_error::Result<PgRow> {
  let name = table.table();
  let locked = query_dyn(format!(
    "SELECT name, archived IS NOT NULL AS archived, encryption_key \
    FROM {name} WHERE id = $1 FOR UPDATE"
  ))
  .bind(id)
  .fetch_optional(&mut **tx)
  .await
  .with_context(|| format!("Failed to query {}", table.noun()))?
  .with_context(|| {
    format!("No {} matching given ID", table.type_name())
  })
  .status_code(StatusCode::NOT_FOUND)?;
  if !locked.try_get::<bool, _>("archived")? {
    let noun = table.noun();
    return Err(
      anyhow!(
        "{}{} is not archived",
        noun[..1].to_uppercase(),
        &noun[1..]
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  // The key its credential is encrypted under may have been
  // archived after it (409 until restored).
  let key = locked.try_get::<Option<Uuid>, _>("encryption_key")?;
  super::encryption_key::ensure_keys_active(tx, key.as_slice())
    .await?;
  let restored = free_restored_name(
    tx,
    name,
    "",
    |query| query,
    &locked.try_get::<String, _>("name")?,
  )
  .await?;
  query_dyn(format!(
    "UPDATE {name} SET archived = NULL, name = $2 \
    WHERE id = $1 RETURNING *"
  ))
  .bind(id)
  .bind(&restored)
  .fetch_one(&mut **tx)
  .await
  .with_context(|| format!("Failed to restore {}", table.noun()))
  .map_err(Into::into)
}
