use cicada_client::{
  api::{read::FindSecret, write::UpdateSecret},
  entities::{
    EncryptedData,
    encryption_key::EncryptionKeyId,
    secret::{SecretId, SecretListItem, SecretRecord},
  },
};
use mogh_error::{AddStatusCode, StatusCode, anyhow::Context as _};

use crate::db::{
  pool,
  row::{secret_list_item, secret_record},
  sql::UpdateBuilder,
};

pub async fn list_secrets() -> mogh_error::Result<Vec<SecretListItem>>
{
  sqlx::query("SELECT * FROM secrets ORDER BY LOWER(name), name")
    .fetch_all(pool())
    .await
    .context("Failed to query database for secrets")?
    .iter()
    .map(secret_list_item)
    .collect()
}

pub async fn list_secrets_matching(
  names: Vec<String>,
) -> mogh_error::Result<Vec<SecretRecord>> {
  if names.is_empty() {
    return Ok(Vec::new());
  }
  sqlx::query(
    "SELECT * FROM secrets WHERE name = ANY($1)
     ORDER BY LOWER(name), name",
  )
  .bind(names)
  .fetch_all(pool())
  .await
  .context("Failed to query database for secrets")?
  .iter()
  .map(secret_record)
  .collect()
}

pub async fn get_secret(
  secret_id: &str,
) -> mogh_error::Result<SecretRecord> {
  sqlx::query("SELECT * FROM secrets WHERE id = $1")
    .bind(secret_id)
    .fetch_optional(pool())
    .await
    .context("Failed to query database for secret")?
    .as_ref()
    .map(secret_record)
    .context("No secret found with given ID")
    .status_code(StatusCode::NOT_FOUND)?
}

pub async fn find_secret(
  body: FindSecret,
) -> mogh_error::Result<SecretRecord> {
  sqlx::query("SELECT * FROM secrets WHERE name = $1")
    .bind(body.name)
    .fetch_optional(pool())
    .await
    .context("Failed to query database")?
    .as_ref()
    .map(secret_record)
    .context("Failed to find Secret with given parameters.")
    .status_code(StatusCode::NOT_FOUND)?
}

pub struct CreateSecretQuery {
  pub name: String,
  pub description: String,
}

pub async fn create_secret(
  body: CreateSecretQuery,
) -> mogh_error::Result<SecretRecord> {
  sqlx::query(
    "INSERT INTO secrets
      (id, name, description, created_at, updated_at)
     VALUES ($1, $2, $3, $4, $4)
     RETURNING *",
  )
  .bind(ulid::Ulid::new().to_string())
  .bind(body.name)
  .bind(body.description)
  .bind(chrono::Utc::now())
  .fetch_one(pool())
  .await
  .context("Failed to create Secret on database")
  .map(|row| secret_record(&row))?
}

pub async fn update_secret(
  body: UpdateSecret,
) -> mogh_error::Result<SecretRecord> {
  let mut update = UpdateBuilder::new("secrets");
  update
    .set_opt("name", body.name)
    .set_opt("description", body.description);
  update
    .fetch_updated(body.id.0, pool())
    .await
    .context("Failed to update secret")?
    .as_ref()
    .map(secret_record)
    .context("Failed to find secret with given parameters.")
    .status_code(StatusCode::NOT_FOUND)?
}

pub async fn update_secret_data(
  id: SecretId,
  encryption_key: EncryptionKeyId,
  data: EncryptedData,
) -> mogh_error::Result<SecretRecord> {
  sqlx::query(
    "UPDATE secrets SET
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
  .context("Failed to update Secret on database")?
  .as_ref()
  .map(secret_record)
  .context("Failed to update Secret on database: No update result")
  .status_code(StatusCode::NOT_FOUND)?
}

pub async fn delete_secret(
  id: String,
) -> mogh_error::Result<SecretRecord> {
  sqlx::query("DELETE FROM secrets WHERE id = $1 RETURNING *")
    .bind(id)
    .fetch_optional(pool())
    .await
    .context("Failed to delete secret")?
    .as_ref()
    .map(secret_record)
    .context("No Secret matching given ID")
    .status_code(StatusCode::NOT_FOUND)?
}

pub async fn batch_delete_secrets(
  ids: Vec<SecretId>,
) -> mogh_error::Result<Vec<SecretRecord>> {
  let ids: Vec<String> = ids.into_iter().map(|id| id.0).collect();
  sqlx::query("DELETE FROM secrets WHERE id = ANY($1) RETURNING *")
    .bind(ids)
    .fetch_all(pool())
    .await
    .context("Failed to delete secrets")?
    .iter()
    .map(secret_record)
    .collect()
}
