//! Users' signing keys (mogh_auth's `CreateSigningKey`): key pairs
//! whose private key signs each request, recognized by the public
//! key Core stores (`signing_keys`). Verified like an api key:
//! the key usable (enabled, unexpired), then its own and its
//! user's source ip whitelists, the user enabled.

use axum::http::StatusCode;
use cicada_client::entities::signing_key::SigningKeyRecord;
use mogh_error::{AddStatusCodeError as _, anyhow::anyhow};

use crate::db::query::signing_key::find_signing_key;

fn invalid() -> mogh_error::Error {
  anyhow!("Invalid client credentials")
    .status_code(StatusCode::UNAUTHORIZED)
}

/// The key's own status, enabled and not expired (the auth server
/// never checks a signing key's expiry itself).
pub fn verify_status(
  key: &SigningKeyRecord,
) -> mogh_error::Result<()> {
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

/// The usable signing key with the public key a request signature
/// verified for: 401 when there is none, or it is disabled or
/// expired. Shared by the request apis and the auth management
/// api's credential override.
pub async fn find_verify_signing_key(
  public_key: &str,
) -> mogh_error::Result<SigningKeyRecord> {
  let key =
    find_signing_key(public_key).await?.ok_or_else(invalid)?;
  verify_status(&key)?;
  Ok(key)
}
