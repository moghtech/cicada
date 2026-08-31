use cicada_client::{
  api::write::UpdateApiKey,
  entities::{
    Iso8601Timestamp,
    api_key::{ApiKeyId, ApiKeyRecord},
    user::UserId,
  },
};
use mogh_error::{AddStatusCode, StatusCode, anyhow::Context as _};

use crate::db::sql::{id_uuid, ids_uuid};
use crate::db::{
  pool,
  row::{api_key_record, api_key_record_no_secret},
  sql::{
    InsertBuilder, Page, UpdateBuilder, bind_terms, query_dyn,
    set_fields, set_opt_fields, terms_clause,
  },
};

pub async fn list_api_keys(
  user: UserId,
  terms: &[String],
  page: Page,
) -> mogh_error::Result<Vec<ApiKeyRecord>> {
  let (limit, offset) = page.binds();
  let terms_sql = terms_clause("name", 4, terms);
  bind_terms(
    query_dyn(format!(
      "SELECT * FROM api_keys
       WHERE user_id = $1{terms_sql}
       ORDER BY LOWER(name), name
       LIMIT NULLIF($2, 0) OFFSET $3"
    ))
    .bind(id_uuid(&user)?)
    .bind(limit)
    .bind(offset),
    terms,
  )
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
  pub expires_at: Option<Iso8601Timestamp>,
}

pub async fn create_api_key(
  query: CreateApiKeyQuery,
) -> mogh_error::Result<ApiKeyRecord> {
  let mut insert = InsertBuilder::new("api_keys");
  set_fields!(insert, query: {
    user_id => id_uuid(&query.user)?,
    name,
    key,
    secret,
    enabled,
    expires_at => query.expires_at,
  });
  insert
    .fetch_created(pool())
    .await
    .context("Failed to create ApiKey on database")
    .map(|row| api_key_record(&row))?
}

pub async fn update_api_key(
  body: UpdateApiKey,
) -> mogh_error::Result<ApiKeyRecord> {
  let mut update = UpdateBuilder::new("api_keys");
  set_opt_fields!(update, body: { name, enabled });
  update
    .fetch_updated(id_uuid(&body.id)?, pool())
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
  let ids = ids_uuid(&ids)?;
  sqlx::query("DELETE FROM api_keys WHERE id = ANY($1) RETURNING *")
    .bind(ids)
    .fetch_all(pool())
    .await
    .context("Failed to delete api keys")?
    .iter()
    .map(api_key_record)
    .collect()
}
