//! Users' api keys as the auth server sees them: found by their key
//! ([CicadaAuthImpl](super::CicadaAuthImpl)'s `find_api_key`), their
//! secret and expiry verified by the auth server
//! (`middleware::verify_api_key`), and then Cicada's own status: an
//! api key can be disabled.

use axum::http::StatusCode;
use cicada_client::entities::{
  Iso8601Timestamp, api_key::ApiKeyRecord,
};
use mogh_auth_server::{
  api_key::StoredApiKey, middleware::verify_api_key,
};
use mogh_error::{AddStatusCodeError as _, anyhow::anyhow};

use crate::{
  auth::CicadaAuthImpl,
  db::query::api_key::{HashedApiKey, find_hashed_api_key},
};

fn invalid() -> mogh_error::Error {
  anyhow!("Invalid client credentials")
    .status_code(StatusCode::UNAUTHORIZED)
}

/// An expiry as the auth server's stored keys carry it: unix
/// milliseconds, `0` for never. One at or before the epoch (never
/// stored by the api, but a row edited by hand) is already past.
pub fn expires_ms(expires_at: Option<Iso8601Timestamp>) -> u64 {
  expires_at.map_or(0, |expires| {
    u64::try_from(expires.timestamp_millis())
      .unwrap_or(0)
      .max(1)
  })
}

/// The key as the auth server stores it ([StoredApiKey]).
pub fn stored(key: &HashedApiKey) -> StoredApiKey {
  StoredApiKey {
    user_id: key.record.user.0.clone(),
    hashed_secret: key.hashed_secret.clone(),
    expires: expires_ms(key.record.expires_at),
    cidr_whitelist: key.record.cidr_whitelist.clone(),
  }
}

/// The api key `key` with its secret's hash, any status (disabled,
/// expired), `None` when there is none.
pub async fn find(
  key: String,
) -> mogh_error::Result<Option<HashedApiKey>> {
  find_hashed_api_key(key).await
}

/// The key's own status, enabled and not expired, without the
/// secret compare: for paths which cache a verified secret (the
/// Vault compatible API) to re-check the row each request.
pub fn verify_status(key: &ApiKeyRecord) -> mogh_error::Result<()> {
  if !key.enabled {
    return Err(invalid());
  }
  // Expired at the instant itself, like every credential.
  if let Some(expires) = key.expires_at
    && expires <= chrono::Utc::now()
  {
    return Err(invalid());
  }
  Ok(())
}

/// Api key credential verification shared by request authentication
/// ([get_client_from_auth](super::middleware::get_client_from_auth)),
/// the auth server's `get_api_key` and the Vault compatible API's
/// AppRole login: the key found, its secret and expiry verified by
/// the auth server (on its bounded bcrypt pool; since
/// mogh_auth_server 8.3 a key which doesn't exist is refused at
/// once, without a dummy bcrypt: whether a random key id exists is
/// no secret worth a bcrypt per made-up key), then the key enabled.
/// Every refusal is the same `401 Invalid client credentials`.
pub async fn find_verify_api_key(
  key: String,
  secret: &str,
) -> mogh_error::Result<ApiKeyRecord> {
  let key = find(key).await?;
  verify_api_key(
    &CicadaAuthImpl,
    key.as_ref().map(stored),
    secret.to_string(),
  )
  .await?;
  match key {
    Some(key) if key.record.enabled => Ok(key.record),
    // Found, secret verified, refused because disabled: an
    // authentic credential is no guess (uncounted), like a
    // disabled user's.
    Some(_) => Err(invalid().uncounted()),
    None => Err(invalid()),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// Never is 0, a time is its unix milliseconds, and one at or
  /// before the epoch is already past (1 ms), never "never".
  #[test]
  fn expiries_as_the_auth_server_reads_them() {
    assert_eq!(expires_ms(None), 0);
    let at = |ms: i64| {
      Some(chrono::DateTime::from_timestamp_millis(ms).unwrap())
    };
    assert_eq!(expires_ms(at(1_758_800_000_123)), 1_758_800_000_123);
    assert_eq!(expires_ms(at(0)), 1);
    assert_eq!(expires_ms(at(-5_000)), 1);
  }
}
