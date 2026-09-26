//! Short lived api tokens, minted from api keys and carried as
//! bearer credentials (native `X-API-TOKEN`, Vault
//! `X-Vault-Token`). Rows hold only the sha256 hash of the token
//! string; the mint / resolve / renew logic lives in
//! `auth::token`.

use cicada_client::entities::{
  Iso8601Timestamp, api_key::ApiKeyId, typeid::ResourceId as _,
  user::UserId,
};
use mogh_error::{
  AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::Row as _;
use uuid::Uuid;

use crate::db::{
  pool,
  sql::{InsertBuilder, id_uuid, set_fields},
};

pub struct CreateApiTokenQuery {
  /// The parent key. The token acts as the key's user
  /// (`api_keys.user_id`); the row does not repeat it.
  pub api_key: ApiKeyId,
  pub name: String,
  pub token_hash: String,
  pub expires_at: Iso8601Timestamp,
  pub max_expires_at: Iso8601Timestamp,
}

/// Inserts the token row, returning its id.
pub async fn create_api_token(
  q: CreateApiTokenQuery,
) -> mogh_error::Result<Uuid> {
  let mut insert = InsertBuilder::new("api_tokens");
  set_fields!(insert, q: {
    api_key_id => id_uuid(&q.api_key)?,
    name,
    token_hash,
    expires_at => q.expires_at,
    max_expires_at => q.max_expires_at,
  });
  insert
    .fetch_created(pool())
    .await
    .context("Failed to create api token on database")?
    .try_get("id")
    .context("Failed to read created api token id")
    .map_err(Into::into)
}

/// Everything token authentication needs in one row: the token's
/// expiries and the parent key's status and user (the user's own
/// status is checked by the caller via the user row).
pub struct ApiTokenAuth {
  pub id: Uuid,
  pub user: UserId,
  pub expires_at: Iso8601Timestamp,
  pub max_expires_at: Iso8601Timestamp,
  pub key_enabled: bool,
  pub key_expires: Option<Iso8601Timestamp>,
  /// The parent key's source ip whitelist, enforced on every
  /// request presenting one of its tokens.
  pub key_cidr_whitelist: Vec<String>,
}

pub async fn find_api_token(
  token_hash: &str,
) -> mogh_error::Result<Option<ApiTokenAuth>> {
  Ok(
    sqlx::query_as::<
      _,
      (
        Uuid,
        Uuid,
        Iso8601Timestamp,
        Iso8601Timestamp,
        bool,
        Option<Iso8601Timestamp>,
        Vec<String>,
      ),
    >(
      "SELECT t.id, k.user_id, t.expires_at, t.max_expires_at,
              k.enabled, k.expires_at, k.cidr_whitelist
       FROM api_tokens t
       JOIN api_keys k ON k.id = t.api_key_id
       WHERE t.token_hash = $1",
    )
    .bind(token_hash)
    .fetch_optional(pool())
    .await
    .context("Failed to query database for api token")?
    .map(
      |(
        id,
        user_id,
        expires_at,
        max_expires_at,
        key_enabled,
        key_expires,
        key_cidr_whitelist,
      )| ApiTokenAuth {
        id,
        user: UserId::from_u128(user_id.as_u128()),
        expires_at,
        max_expires_at,
        key_enabled,
        key_expires,
        key_cidr_whitelist,
      },
    ),
  )
}

/// Extends the token to `expires_at` (the caller caps it at the
/// token's `max_expires_at`).
///
/// A renew racing its own revoke (or the parent key's deletion)
/// updates no row: that is UNAUTHORIZED, not a success reporting
/// an expiry for a token that no longer authenticates.
pub async fn renew_api_token(
  id: Uuid,
  expires_at: Iso8601Timestamp,
) -> mogh_error::Result<()> {
  let renewed = sqlx::query(
    "UPDATE api_tokens SET expires_at = $2 WHERE id = $1",
  )
  .bind(id)
  .bind(expires_at)
  .execute(pool())
  .await
  .context("Failed to renew api token")?
  .rows_affected();
  if renewed == 0 {
    return Err(
      anyhow!("Invalid client credentials")
        .status_code(StatusCode::UNAUTHORIZED),
    );
  }
  Ok(())
}

/// Revoke: the token stops authenticating immediately.
pub async fn delete_api_token(id: Uuid) -> mogh_error::Result<()> {
  sqlx::query("DELETE FROM api_tokens WHERE id = $1")
    .bind(id)
    .execute(pool())
    .await
    .context("Failed to delete api token")?;
  Ok(())
}

/// Lazy cleanup, run on every mint: expired rows no longer
/// authenticate either way, this just keeps the table small.
pub async fn delete_expired_api_tokens() -> mogh_error::Result<u64> {
  Ok(
    sqlx::query("DELETE FROM api_tokens WHERE expires_at < now()")
      .execute(pool())
      .await
      .context("Failed to purge expired api tokens")?
      .rows_affected(),
  )
}
