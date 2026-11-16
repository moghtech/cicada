use cicada_client::{
  api::write::UpdateApiKey,
  entities::{
    Iso8601Timestamp,
    api_key::{ApiKeyId, ApiKeyRecord, ApiKeySortBy},
    user::UserId,
  },
};
use mogh_error::{AddStatusCode, StatusCode, anyhow::Context as _};
use sqlx::Row as _;

use crate::db::sql::{conflict_on_unique_violation, id_uuid};
use crate::db::{
  pool,
  row::api_key_record,
  sql::{
    InsertBuilder, Page, Sort, SortKeys, SortWhitelist,
    UpdateBuilder, bind_terms, query_dyn, set_fields, set_opt_fields,
    terms_clause,
  },
};

impl SortWhitelist for ApiKeySortBy {
  fn sort_keys(self) -> SortKeys {
    match self {
      ApiKeySortBy::Name => SortKeys {
        keys: &["LOWER(name)", "name"],
        tiebreak: &["key"],
        natural_desc: false,
      },
      ApiKeySortBy::Key => SortKeys {
        keys: &["key"],
        tiebreak: &[],
        natural_desc: false,
      },
      ApiKeySortBy::Enabled => SortKeys {
        keys: &["enabled"],
        tiebreak: &["LOWER(name)", "name", "key"],
        natural_desc: true,
      },
      ApiKeySortBy::ExpiresAt => SortKeys {
        keys: &["expires_at"],
        tiebreak: &["LOWER(name)", "name", "key"],
        natural_desc: false,
      },
      ApiKeySortBy::CreatedAt => SortKeys {
        keys: &["created_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
      ApiKeySortBy::UpdatedAt => SortKeys {
        keys: &["updated_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
    }
  }
}

pub async fn list_api_keys(
  user: UserId,
  terms: &[String],
  page: Page,
  sort: Sort<ApiKeySortBy>,
) -> mogh_error::Result<Vec<ApiKeyRecord>> {
  let (limit, offset) = page.binds();
  let order = sort.order();
  let terms_sql = terms_clause("name", 4, terms);
  bind_terms(
    query_dyn(format!(
      "SELECT * FROM api_keys
       WHERE user_id = $1{terms_sql}
       ORDER BY {order}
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
  .map(api_key_record)
  .collect()
}

/// The api key `key`, any status (401 when there is none), without
/// the hash of its secret: [find_hashed_api_key] is the credential
/// check's.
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

/// An api key with the bcrypt hash of its secret: what the
/// credential check verifies a presented secret against. The hash
/// stays in Core: the api's [ApiKeyRecord] has no field for it.
pub struct HashedApiKey {
  pub record: ApiKeyRecord,
  pub hashed_secret: String,
}

/// The api key `key` with its secret's hash, any status (disabled,
/// expired), None when there is none.
pub async fn find_hashed_api_key(
  key: String,
) -> mogh_error::Result<Option<HashedApiKey>> {
  sqlx::query("SELECT * FROM api_keys WHERE key = $1")
    .bind(key)
    .fetch_optional(pool())
    .await
    .context("Failed to query database for api key")?
    .as_ref()
    .map(|row| {
      Ok(HashedApiKey {
        record: api_key_record(row)?,
        hashed_secret: row.try_get("secret")?,
      })
    })
    .transpose()
}

pub struct CreateApiKeyQuery {
  pub user: UserId,
  pub name: String,
  pub key: String,
  pub secret: String,
  pub enabled: bool,
  pub expires_at: Option<Iso8601Timestamp>,
  pub cidr_whitelist: Vec<String>,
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
    cidr_whitelist,
  });
  // Reached from the /auth surface, outside the write dispatcher's
  // central mapping: a taken name (per user) or key is a conflict.
  insert
    .fetch_created(pool())
    .await
    .context("Failed to create ApiKey on database")
    .map_err(|e| conflict_on_unique_violation(e.into()))
    .map(|row| api_key_record(&row))?
}

/// [update_api_key_checked] without a check: the fixtures', which
/// set up a key as they need it.
#[cfg(test)]
pub async fn update_api_key(
  body: UpdateApiKey,
) -> mogh_error::Result<ApiKeyRecord> {
  update_api_key_checked(body, |_| Ok(())).await
}

/// [update_api_key] once `check` passed on the credential's access
/// and owner as the update's transaction locked their rows (see
/// [super::owned_credential::lock_access]): what the update grants,
/// and who may make it, is decided on what it changes, not on an
/// earlier read a concurrent update, promotion or regrouping may
/// have outdated. A key that does not exist is the update's 404,
/// unchecked.
pub async fn update_api_key_checked(
  body: UpdateApiKey,
  check: impl FnOnce(
    &super::owned_credential::CredentialAccess,
  ) -> mogh_error::Result<()>,
) -> mogh_error::Result<ApiKeyRecord> {
  let id = id_uuid(&body.id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  if let Some(access) =
    super::owned_credential::lock_access::<ApiKeyId>(&mut tx, id)
      .await?
  {
    check(&access)?;
  }
  let mut update = UpdateBuilder::new("api_keys");
  set_opt_fields!(update, body: { name, enabled, cidr_whitelist });
  let key = update
    .fetch_updated(id, &mut *tx)
    .await
    .context("Failed to update api key")?
    .as_ref()
    .map(api_key_record)
    .context("Failed to find api key with given parameters.")
    .status_code(StatusCode::NOT_FOUND)??;
  tx.commit()
    .await
    .context("Failed to commit api key update")?;
  Ok(key)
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

/// [batch_delete_api_keys_checked] without a check: the fixtures'.
#[cfg(test)]
pub async fn batch_delete_api_keys(
  ids: Vec<ApiKeyId>,
) -> mogh_error::Result<Vec<ApiKeyRecord>> {
  batch_delete_api_keys_checked(&ids, |_| Ok(true)).await
}

/// Deletes the api keys `ids` whose owner `permitted` accepts, on
/// the owners' rows as the delete locked them (see
/// [super::owned_credential::batch_delete_permitted]).
pub async fn batch_delete_api_keys_checked(
  ids: &[ApiKeyId],
  permitted: impl Fn(
    &super::owned_credential::Owner,
  ) -> mogh_error::Result<bool>,
) -> mogh_error::Result<Vec<ApiKeyRecord>> {
  super::owned_credential::batch_delete_permitted(ids, permitted)
    .await?
    .iter()
    .map(api_key_record)
    .collect()
}
