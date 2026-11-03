//! Users' signing keys (mogh_auth's `CreateSigningKey`): key pairs
//! whose private key signs each request, recognized by the public
//! key Core stores (`signing_keys`). Found by their public key
//! ([CicadaAuthImpl](super::CicadaAuthImpl)'s `find_signing_key`),
//! their expiry checked by the auth server
//! (`middleware::verify_signing_key`), and then Cicada's own status:
//! a signing key can be disabled. Then, like an api key: its own and
//! its user's source ip whitelists, the user enabled.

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

/// The key as the auth server stores it ([StoredSigningKey]).
pub fn stored(key: &SigningKeyRecord) -> StoredSigningKey {
  StoredSigningKey {
    user_id: key.user.0.clone(),
    expires: super::api_key::expires_ms(key.expires_at),
    cidr_whitelist: key.cidr_whitelist.clone(),
  }
}

/// The usable signing key with the public key a request signature
/// verified for: 401 when there is none, or it is expired or
/// disabled. Shared by the request apis and the auth server's
/// `get_signing_key` (the auth management api).
pub async fn find_verify_signing_key(
  public_key: &str,
) -> mogh_error::Result<SigningKeyRecord> {
  let key = find_signing_key(public_key).await?;
  verify_signing_key(key.as_ref().map(stored))?;
  match key {
    Some(key) if key.enabled => Ok(key),
    // Found, the signature verified, refused because disabled: an
    // authentic credential is no guess (uncounted), like a
    // disabled user's.
    Some(_) => Err(invalid().uncounted()),
    None => Err(invalid()),
  }
}
