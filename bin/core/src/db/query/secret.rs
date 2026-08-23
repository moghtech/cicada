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
  row::{SECRET_LIST_COLS, secret_list_item, secret_record},
  sql::{
    InsertBuilder, UpdateBuilder, encrypted_data_update, query_dyn,
    set_fields, set_opt_fields,
  },
};
use crate::db::sql::{id_uuid, ids_uuid, parse_id};

pub async fn list_secrets() -> mogh_error::Result<Vec<SecretListItem>>
{
  query_dyn(format!(
    "SELECT {SECRET_LIST_COLS} FROM secrets
       ORDER BY LOWER(name), name"
  ))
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
    .bind(parse_id::<SecretId>(secret_id)?)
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
  let mut insert = InsertBuilder::new("secrets");
  set_fields!(insert, body: { name, description });
  insert
    .fetch_created(pool())
    .await
    .context("Failed to create Secret on database")
    .map(|row| secret_record(&row))?
}

pub async fn update_secret(
  body: UpdateSecret,
) -> mogh_error::Result<SecretRecord> {
  let mut update = UpdateBuilder::new("secrets");
  set_opt_fields!(update, body: { name, description });
  update
    .fetch_updated(id_uuid(&body.id)?, pool())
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
  encrypted_data_update("secrets", id_uuid(&encryption_key)?, data)
    .fetch_updated(id_uuid(&id)?, pool())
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
    .bind(parse_id::<SecretId>(&id)?)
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
  let ids = ids_uuid(&ids)?;
  sqlx::query("DELETE FROM secrets WHERE id = ANY($1) RETURNING *")
    .bind(ids)
    .fetch_all(pool())
    .await
    .context("Failed to delete secrets")?
    .iter()
    .map(secret_record)
    .collect()
}
