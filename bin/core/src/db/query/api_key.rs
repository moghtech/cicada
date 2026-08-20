use cicada_client::{
  api::write::UpdateApiKey,
  entities::{
    Iso8601Timestamp,
    api_key::{ApiKeyId, ApiKeyRecord},
    user::UserId,
  },
};
use mogh_error::{AddStatusCode, StatusCode, anyhow::Context as _};

use crate::db::{
  pool,
  row::{api_key_record, api_key_record_no_secret},
  sql::UpdateBuilder,
};

pub async fn list_api_keys(
  user: UserId,
) -> mogh_error::Result<Vec<ApiKeyRecord>> {
  sqlx::query(
    "SELECT * FROM api_keys WHERE user_id = $1
     ORDER BY LOWER(name), name",
  )
  .bind(user.0)
  .fetch_all(pool())
  .await
  .context("Failed to query database for api keys")?
  .iter()
  .map(api_key_record_no_secret)
  .collect()
}

pub async fn find_api_key(
  key: String,
) -> mogh_error::Result<ApiKeyRecord> {
  sqlx::query("SELECT * FROM api_keys WHERE key = $1")
    .bind(key)
    .fetch_optional(pool())
    .await
    .context("Failed to query database for api key")?
    .as_ref()
    .map(api_key_record)
    .context("Api key not found")
    .status_code(StatusCode::UNAUTHORIZED)?
}

pub struct CreateApiKeyQuery {
  pub user: UserId,
  pub name: String,
  pub key: String,
  pub secret: String,
  pub enabled: bool,
  pub expires: Option<Iso8601Timestamp>,
}

pub async fn create_api_key(
  query: CreateApiKeyQuery,
) -> mogh_error::Result<ApiKeyRecord> {
  sqlx::query(
    "INSERT INTO api_keys
      (id, user_id, name, key, secret, enabled, expires, created_at, updated_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)
     RETURNING *",
  )
  .bind(ulid::Ulid::new().to_string())
  .bind(query.user.0)
  .bind(query.name)
  .bind(query.key)
  .bind(query.secret)
  .bind(query.enabled)
  .bind(query.expires.map(chrono::DateTime::<chrono::Utc>::from))
  .bind(chrono::Utc::now())
  .fetch_one(pool())
  .await
  .context("Failed to create ApiKey on database")
  .map(|row| api_key_record(&row))?
}

pub async fn update_api_key(
  body: UpdateApiKey,
) -> mogh_error::Result<ApiKeyRecord> {
  let mut update = UpdateBuilder::new("api_keys");
  update
    .set_opt("name", body.name)
    .set_opt("enabled", body.enabled);
  update
    .fetch_updated(body.id.0, pool())
    .await
    .context("Failed to update api key")?
    .as_ref()
    .map(api_key_record)
    .context("Failed to find api key with given parameters.")
    .status_code(StatusCode::NOT_FOUND)?
}

pub async fn delete_api_key_with_key(
  key: String,
) -> mogh_error::Result<ApiKeyRecord> {
  sqlx::query("DELETE FROM api_keys WHERE key = $1 RETURNING *")
    .bind(key)
    .fetch_optional(pool())
    .await
    .context("Failed to query database for api key")?
    .as_ref()
    .map(api_key_record)
    .context("Api key not found")
    .status_code(StatusCode::UNAUTHORIZED)?
}

pub async fn batch_delete_api_keys(
  ids: Vec<ApiKeyId>,
) -> mogh_error::Result<Vec<ApiKeyRecord>> {
  let ids: Vec<String> = ids.into_iter().map(|id| id.0).collect();
  sqlx::query("DELETE FROM api_keys WHERE id = ANY($1) RETURNING *")
    .bind(ids)
    .fetch_all(pool())
    .await
    .context("Failed to delete api keys")?
    .iter()
    .map(api_key_record)
    .collect()
}
