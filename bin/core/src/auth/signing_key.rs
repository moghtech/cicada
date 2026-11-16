//! Users' signing keys (mogh_auth's `CreateSigningKey`): key pairs
//! whose private key signs each request, recognized by the public
//! key Core stores (`signing_keys`). Found by their public key
//! ([CicadaAuthImpl](super::CicadaAuthImpl)'s `find_signing_key`),
//! a disabled or expired one refused by the auth server
//! (`middleware::verify_signing_key`, from the status [stored]
//! carries). Then, like an api key: its own and its user's source ip
//! whitelists, the user enabled.

use axum::http::StatusCode;
use cicada_client::entities::signing_key::SigningKeyRecord;
use mogh_auth_server::{
  api_key::StoredSigningKey, middleware::verify_signing_key,
};
use mogh_error::{AddStatusCodeError as _, anyhow::anyhow};

use crate::db::query::signing_key::find_signing_key;

fn invalid() -> mogh_error::Error {
  anyhow!("Invalid client credentials")
    .status_code(StatusCode::UNAUTHORIZED)
}

/// The key as the auth server stores it ([StoredSigningKey]), with
/// its status: the auth server refuses a disabled or expired key once
/// its signature verified (uncounted: an authentic credential is no
/// guess).
pub fn stored(key: &SigningKeyRecord) -> StoredSigningKey {
  StoredSigningKey {
    user_id: key.user.0.clone(),
    enabled: key.enabled,
    expires: super::api_key::expires_ms(key.expires_at),
    cidr_whitelist: key.cidr_whitelist.clone(),
  }
}

/// The usable signing key with the public key a request signature
/// verified for: 401 when there is none (counted), or it is expired
/// or disabled (uncounted), by the auth server's
/// [verify_signing_key]. Shared by the request apis and the auth
/// management api's request authentication; the auth server's
/// default `get_signing_key` does the same through
/// `find_signing_key`.
pub async fn find_verify_signing_key(
  public_key: &str,
) -> mogh_error::Result<SigningKeyRecord> {
  let key = find_signing_key(public_key).await?;
  verify_signing_key(key.as_ref().map(stored))?;
  // verify_signing_key refused a key which doesn't exist.
  key.ok_or_else(invalid)
}

#[cfg(test)]
mod tests {
  use cicada_client::entities::{
    Iso8601Timestamp, signing_key::SigningKeyId, user::UserId,
  };

  use super::*;

  /// The stored key carries the key's own status, so the auth
  /// server refuses a disabled or expired key (its signature
  /// verified) uncounted, and no key at all counted.
  #[test]
  fn stored_keys_carry_their_status() {
    let now = chrono::Utc::now();
    let key = |enabled: bool,
               expires_at: Option<Iso8601Timestamp>| {
      SigningKeyRecord {
        id: SigningKeyId(String::from("sigkey_unit")),
        user: UserId(String::from("user_unit")),
        name: String::from("unit"),
        public_key: String::from("unit-public-key"),
        enabled,
        expires_at,
        cidr_whitelist: Vec::new(),
        created_at: now,
        updated_at: now,
      }
    };
    let live = key(true, Some(now + chrono::TimeDelta::hours(1)));
    assert!(stored(&live).enabled);
    verify_signing_key(Some(stored(&live))).unwrap();
    for (label, key) in [
      ("disabled", key(false, None)),
      (
        "expired",
        key(true, Some(now - chrono::TimeDelta::hours(1))),
      ),
    ] {
      assert_eq!(stored(&key).enabled, label != "disabled");
      let refused =
        verify_signing_key(Some(stored(&key))).unwrap_err();
      assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{label}");
      assert!(
        refused.is_uncounted(),
        "{label}: authentic, uncounted"
      );
    }
    let unknown = verify_signing_key(None).unwrap_err();
    assert_eq!(unknown.status, StatusCode::UNAUTHORIZED);
    assert!(!unknown.is_uncounted(), "no such key counts");
  }
}
