//! Users' api keys as the auth server sees them: found by their key
//! ([CicadaAuthImpl]'s `find_api_key`), a disabled or expired key
//! refused by the auth server before its secret is verified
//! (`middleware::verify_api_key`, from the status [stored] carries:
//! uncounted whatever the secret, no bcrypt spent on it), then the
//! secret verified.
//! The rest of an api key authentication, after the secret, is
//! [api_key_client].

use std::net::IpAddr;

use axum::http::StatusCode;
use cicada_client::entities::{
  Iso8601Timestamp, api_key::ApiKeyRecord,
};
use mogh_auth_server::{
  api_key::StoredApiKey,
  middleware::{check_cidr_whitelist, verify_api_key},
};
use mogh_error::{AddStatusCodeError as _, anyhow::anyhow};

use crate::{
  auth::{
    CicadaAuthImpl,
    middleware::{
      ApiKeySession, Authenticated, Client, authenticated_user,
      user_not_enabled,
    },
  },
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

/// The key as the auth server stores it ([StoredApiKey]), with its
/// status: the auth server refuses a disabled or expired key once
/// its secret verified (uncounted: an authentic credential is no
/// guess).
pub fn stored(key: &HashedApiKey) -> StoredApiKey {
  StoredApiKey {
    user_id: key.record.user.0.clone(),
    hashed_secret: key.hashed_secret.clone(),
    enabled: key.record.enabled,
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

/// The key's own status, enabled and not expired. The auth server's
/// rule ([verify_api_key], which checks it before the secret: a
/// disabled or expired key is refused uncounted whatever the secret,
/// spending no bcrypt), again here for the Vault compatible API's
/// cached path, which skips the auth server (a cache entry vouches
/// for the secret). Uncounted: no guess, like a disabled user's.
fn verify_status(key: &ApiKeyRecord) -> mogh_error::Result<()> {
  if !key.enabled {
    return Err(invalid().uncounted());
  }
  // Expired at the instant itself, like every credential.
  if let Some(expires) = key.expires_at
    && expires <= chrono::Utc::now()
  {
    return Err(invalid().uncounted());
  }
  Ok(())
}

/// The half of an api key authentication after its secret verified:
/// the key's status ([verify_status]), its whitelist, its user, the
/// user's whitelist, and the user enabled when
/// `require_user_enabled`. Shared by request authentication
/// ([get_client_from_auth](super::middleware::get_client_from_auth),
/// after [find_verify_api_key]) and the Vault compatible API's
/// static tokens, which skip the bcrypt compare while a cache entry
/// vouches for the secret: one function, so the two paths answer
/// (and count) every refusal alike.
pub async fn api_key_client(
  key: ApiKeyRecord,
  ip: IpAddr,
  require_user_enabled: bool,
) -> mogh_error::Result<Authenticated> {
  verify_status(&key)?;
  check_cidr_whitelist(ip, &key.cidr_whitelist)?;
  let user = authenticated_user(&key.user.0).await?;
  check_cidr_whitelist(ip, &user.cidr_whitelist)?;
  if require_user_enabled && !user.enabled {
    return Err(user_not_enabled());
  }
  Ok(Authenticated {
    client: Client::User(user),
    api_key: Some(ApiKeySession { id: key.id }),
    device_key: None,
  })
}

/// Api key credential verification shared by request authentication
/// ([get_client_from_auth](super::middleware::get_client_from_auth)),
/// the auth management api's
/// ([CicadaAuthImpl]'s `get_user_id_from_request_authentication`)
/// and the Vault compatible API's AppRole login
/// ([mint_api_token](super::token::mint_api_token)): the key found,
/// its secret verified by the auth server (on its bounded bcrypt
/// pool; since mogh_auth_server 8.3 a key which doesn't exist is
/// refused at once, without a dummy bcrypt: whether a random key id
/// exists is no secret worth a bcrypt per made-up key), which then
/// refuses a disabled or expired key (uncounted). Every refusal is
/// the same `401 Invalid client credentials`. The auth server's
/// default `get_api_key` does the same through `find_api_key`.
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
  // verify_api_key refused a key which doesn't exist.
  key.map(|key| key.record).ok_or_else(invalid)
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

  /// The stored key carries the key's own status, so the auth
  /// server refuses a disabled or expired key before its secret is
  /// verified, uncounted whatever the secret (mogh_auth_server 10:
  /// no bcrypt spent on a key that cannot authenticate, D-L2), and
  /// counts a wrong secret of a usable key.
  #[tokio::test]
  async fn stored_keys_carry_their_status() {
    use cicada_client::entities::{api_key::ApiKeyId, user::UserId};
    let hashed_secret = bcrypt::hash("auth-unit-secret", 4).unwrap();
    let now = chrono::Utc::now();
    let key = |enabled: bool,
               expires_at: Option<Iso8601Timestamp>| {
      HashedApiKey {
        record: ApiKeyRecord {
          id: ApiKeyId(String::from("apikey_unit")),
          user: UserId(String::from("user_unit")),
          name: String::from("unit"),
          key: String::from("K_unit_K"),
          enabled,
          expires_at,
          cidr_whitelist: Vec::new(),
          created_at: now,
          updated_at: now,
        },
        hashed_secret: hashed_secret.clone(),
      }
    };
    let verify = async |key: &HashedApiKey, secret: &str| {
      verify_api_key(
        &CicadaAuthImpl,
        Some(stored(key)),
        secret.to_string(),
      )
      .await
    };
    let live = key(true, Some(now + chrono::TimeDelta::hours(1)));
    assert!(stored(&live).enabled);
    verify(&live, "auth-unit-secret").await.unwrap();
    let wrong = verify(&live, "wrong").await.unwrap_err();
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert!(!wrong.is_uncounted(), "a wrong secret counts");
    for (label, key) in [
      ("disabled", key(false, None)),
      (
        "expired",
        key(true, Some(now - chrono::TimeDelta::hours(1))),
      ),
    ] {
      assert_eq!(stored(&key).enabled, label != "disabled");
      let refused =
        verify(&key, "auth-unit-secret").await.unwrap_err();
      assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{label}");
      assert!(
        refused.is_uncounted(),
        "{label}: authentic, uncounted"
      );
      let wrong = verify(&key, "wrong").await.unwrap_err();
      assert_eq!(wrong.status, StatusCode::UNAUTHORIZED, "{label}");
      assert!(
        wrong.is_uncounted(),
        "{label}: refused before the secret, uncounted"
      );
    }
  }
}
