use cicada_client::{
  api::write::UpdateEncryptionKey,
  entities::encryption_key::{
    EncryptionKeyId, EncryptionKeyKind, EncryptionKeyRecord,
  },
};
use mogh_error::{AddStatusCode, StatusCode, anyhow::Context as _};

use crate::db::{
  pool, row::encryption_key_record, sql::UpdateBuilder,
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
    .bind(encryption_key_id)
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
  pub verification: String,
  pub verification_encrypted: String,
  pub verification_nonce: String,
}

pub async fn create_encryption_key(
  body: CreateEncryptionKeyQuery,
) -> mogh_error::Result<EncryptionKeyRecord> {
  sqlx::query(
    "INSERT INTO encryption_keys
      (id, name, kind, key, verification, verification_encrypted, verification_nonce, created_at, updated_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)
     RETURNING *",
  )
  .bind(ulid::Ulid::new().to_string())
  .bind(body.name)
  .bind(body.kind.as_ref())
  .bind(body.key)
  .bind(body.verification)
  .bind(body.verification_encrypted)
  .bind(body.verification_nonce)
  .bind(chrono::Utc::now())
  .fetch_one(pool())
  .await
  .context("Failed to create EncryptionKey on database")
  .map(|row| encryption_key_record(&row))?
}

pub async fn update_encryption_key(
  body: UpdateEncryptionKey,
) -> mogh_error::Result<EncryptionKeyRecord> {
  let mut update = UpdateBuilder::new("encryption_keys");
  update.set_opt("name", body.name);
  update
    .fetch_updated(body.id.0, pool())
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
    .bind(id)
    .fetch_optional(pool())
    .await
    .context("Failed to delete encryption key")?
    .as_ref()
    .map(encryption_key_record)
    .context("No EncryptionKey matching given ID")
    .status_code(StatusCode::NOT_FOUND)?
}

pub async fn batch_delete_encryption_keys(
  ids: Vec<EncryptionKeyId>,
) -> mogh_error::Result<Vec<EncryptionKeyRecord>> {
  let ids: Vec<String> = ids.into_iter().map(|id| id.0).collect();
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
