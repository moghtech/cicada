//! Short lived api tokens, minted from api keys and signing keys
//! and carried as bearer credentials (native `X-API-TOKEN`, Vault
//! `X-Vault-Token`). Rows hold only the sha256 hash of the token
//! string; the mint / resolve / renew logic lives in
//! `auth::token`.

use cicada_client::entities::{
  Iso8601Timestamp,
  api_key::ApiKeyId,
  api_token::{ApiTokenId, ApiTokenRecord, ApiTokenSortBy},
  signing_key::SigningKeyId,
  typeid::ResourceId as _,
  user::UserId,
};
use mogh_error::{
  AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::Row as _;
use uuid::Uuid;

use crate::auth::middleware::KeySession;
use crate::db::{
  pool,
  row::api_token_record,
  sql::{
    InsertBuilder, Page, Sort, SortKeys, SortWhitelist, bind_terms,
    id_uuid, parse_id, query_dyn, set_fields, terms_clause,
  },
};

pub struct CreateApiTokenQuery {
  /// The key that makes the token: an api key or a signing key. The
  /// token operates as the user of the key (its `user_id`). The row
  /// does not contain the user.
  pub key: KeySession,
  pub name: String,
  pub token_hash: String,
  pub expires_at: Iso8601Timestamp,
  pub max_expires_at: Iso8601Timestamp,
}

/// Inserts the token row, returning its id.
pub async fn create_api_token(
  q: CreateApiTokenQuery,
) -> mogh_error::Result<Uuid> {
  let (api_key_id, signing_key_id) = match &q.key {
    KeySession::ApiKey(id) => (Some(id_uuid(id)?), None),
    KeySession::SigningKey(id) => (None, Some(id_uuid(id)?)),
  };
  let mut insert = InsertBuilder::new("api_tokens");
  set_fields!(insert, q: {
    api_key_id => api_key_id,
    signing_key_id => signing_key_id,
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

impl SortWhitelist for ApiTokenSortBy {
  fn sort_keys(self) -> SortKeys {
    match self {
      ApiTokenSortBy::Name => SortKeys {
        keys: &["LOWER(t.name)", "t.name"],
        tiebreak: &["t.created_at", "t.id"],
        natural_desc: false,
      },
      ApiTokenSortBy::Key => SortKeys {
        keys: &[
          "LOWER(COALESCE(k.name, s.name))",
          "COALESCE(k.name, s.name)",
        ],
        tiebreak: &["t.created_at", "t.id"],
        natural_desc: false,
      },
      ApiTokenSortBy::ExpiresAt => SortKeys {
        keys: &["t.expires_at", "t.id"],
        tiebreak: &[],
        natural_desc: false,
      },
      ApiTokenSortBy::CreatedAt => SortKeys {
        keys: &["t.created_at", "t.id"],
        tiebreak: &[],
        natural_desc: true,
      },
      ApiTokenSortBy::UpdatedAt => SortKeys {
        keys: &["t.updated_at", "t.id"],
        tiebreak: &[],
        natural_desc: true,
      },
    }
  }
}

/// The live (unexpired) tokens minted from the user's api keys and
/// signing keys, optionally narrowed to one key. Expired rows no
/// longer authenticate and are purged lazily on the next mint, so
/// they are filtered out here instead of lingering in the listing.
pub async fn list_api_tokens(
  user: UserId,
  api_key: Option<&str>,
  signing_key: Option<&str>,
  terms: &[String],
  page: Page,
  sort: Sort<ApiTokenSortBy>,
) -> mogh_error::Result<Vec<ApiTokenRecord>> {
  let api_key = api_key.map(parse_id::<ApiKeyId>).transpose()?;
  let signing_key =
    signing_key.map(parse_id::<SigningKeyId>).transpose()?;
  let (limit, offset) = page.binds();
  let order = sort.order();
  let terms_sql = terms_clause("t.name", 6, terms);
  bind_terms(
    query_dyn(format!(
      "SELECT t.id, t.api_key_id, t.signing_key_id, t.name, \
      t.expires_at, t.max_expires_at, t.created_at, t.updated_at, \
      COALESCE(k.name, s.name) AS key_name
       FROM api_tokens t
       LEFT JOIN api_keys k ON k.id = t.api_key_id
       LEFT JOIN signing_keys s ON s.id = t.signing_key_id
       WHERE (k.user_id = $1 OR s.user_id = $1)
         AND t.expires_at > now()
         AND ($4 IS NULL OR t.api_key_id = $4)
         AND ($5 IS NULL OR t.signing_key_id = $5){terms_sql}
       ORDER BY {order}
       LIMIT NULLIF($2, 0) OFFSET $3"
    ))
    .bind(id_uuid(&user)?)
    .bind(limit)
    .bind(offset)
    .bind(api_key)
    .bind(signing_key),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query database for api tokens")?
  .iter()
  .map(api_token_record)
  .collect()
}

/// Everything token authentication needs in one row: the token's
/// expiries and the status and user of its parent key, an api key
/// or a signing key (the user's own status is checked by the caller
/// via the user row).
pub struct ApiTokenAuth {
  pub id: Uuid,
  /// The key that made the token.
  pub key: KeySession,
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
  // A row has one parent key (api_tokens_one_key): one of the two
  // joins finds a row. The CASE keeps a NULL expiry ("never") of the
  // key, which COALESCE would take for the other join.
  sqlx::query_as::<
    _,
    (
      Uuid,
      Option<Uuid>,
      Option<Uuid>,
      Uuid,
      Iso8601Timestamp,
      Iso8601Timestamp,
      bool,
      Option<Iso8601Timestamp>,
      Vec<String>,
    ),
  >(
    "SELECT t.id, t.api_key_id, t.signing_key_id,
            COALESCE(k.user_id, s.user_id),
            t.expires_at, t.max_expires_at,
            COALESCE(k.enabled, s.enabled),
            CASE WHEN t.api_key_id IS NOT NULL
              THEN k.expires_at ELSE s.expires_at END,
            COALESCE(k.cidr_whitelist, s.cidr_whitelist)
     FROM api_tokens t
     LEFT JOIN api_keys k ON k.id = t.api_key_id
     LEFT JOIN signing_keys s ON s.id = t.signing_key_id
     WHERE t.token_hash = $1",
  )
  .bind(token_hash)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for api token")?
  .map(
    |(
      id,
      api_key,
      signing_key,
      user_id,
      expires_at,
      max_expires_at,
      key_enabled,
      key_expires,
      key_cidr_whitelist,
    )| {
      let key = match (api_key, signing_key) {
        (Some(id), None) => {
          KeySession::ApiKey(ApiKeyId::from_u128(id.as_u128()))
        }
        (None, Some(id)) => KeySession::SigningKey(
          SigningKeyId::from_u128(id.as_u128()),
        ),
        // The api_tokens_one_key check of the table makes this
        // impossible.
        _ => {
          return Err(
            anyhow!("Api token {id} has no parent key").into(),
          );
        }
      };
      Ok(ApiTokenAuth {
        id,
        key,
        user: UserId::from_u128(user_id.as_u128()),
        expires_at,
        max_expires_at,
        key_enabled,
        key_expires,
        key_cidr_whitelist,
      })
    },
  )
  .transpose()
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

/// Revoke by id, scoped to the user's own keys: deletes the token
/// only when it was minted from one of `user`'s api keys or signing
/// keys, so a caller can never revoke — or probe for — another
/// user's tokens. False: the user has no such token.
pub async fn delete_user_api_token(
  id: &ApiTokenId,
  user: &UserId,
) -> mogh_error::Result<bool> {
  Ok(
    sqlx::query(
      "DELETE FROM api_tokens t \
      WHERE t.id = $1 AND (\
        EXISTS (SELECT 1 FROM api_keys k \
          WHERE k.id = t.api_key_id AND k.user_id = $2) \
        OR EXISTS (SELECT 1 FROM signing_keys s \
          WHERE s.id = t.signing_key_id AND s.user_id = $2))",
    )
    .bind(id_uuid(id)?)
    .bind(id_uuid(user)?)
    .execute(pool())
    .await
    .context("Failed to revoke api token")?
    .rows_affected()
      > 0,
  )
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
