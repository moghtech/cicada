//! Short lived api tokens: minted from an api key or a signing
//! key, carried as a `T_.._T` bearer credential, renewable up to a
//! hard cap, and revocable server side (the `api_tokens` table
//! stores only the sha256 hash). The api key itself then only
//! travels to the mint requests — the write api's `CreateApiToken`,
//! or the Vault compatible API's AppRole login — and everything
//! else presents the expiring token, whose leak is bounded by its
//! ttl. A signing key signs only the `CreateApiToken` request.
//! Resolution rechecks the parent key and user on every request, so
//! disabling either cuts tokens off immediately.

use std::net::IpAddr;

use axum::http::StatusCode;
use cicada_client::entities::{Iso8601Timestamp, user::UserEntity};
use data_encoding::HEXLOWER;
use mogh_auth_server::{
  middleware::check_cidr_whitelist, rand::random_string,
};
use mogh_error::{AddStatusCodeError as _, anyhow::anyhow};
use sha2::Digest as _;
use uuid::Uuid;

use crate::{
  auth::{
    api_key::find_verify_api_key,
    middleware::{
      Client, KeySession, authenticated_user, user_not_enabled,
    },
  },
  db::query,
};

/// Tokens are `T_<random>_T`, mirroring the `K_`/`S_` api key
/// delimiters, so credential parsing stays unambiguous everywhere
/// a token can appear.
pub const TOKEN_PREFIX: &str = "T_";

/// Token lifetime when the mint / renew request names none.
pub const DEFAULT_TOKEN_TTL_SECONDS: i64 = 60 * 60;

/// Hard cap: no token outlives this (renewals included). To keep a
/// client working longer, it re-authenticates with its api key.
pub const MAX_TOKEN_TTL_SECONDS: i64 = 24 * 60 * 60;

/// The token row behind an authenticated request, inserted as a
/// request extension by the token auth paths so renew / revoke /
/// lookup handlers can address their own token.
#[derive(Clone)]
pub struct TokenSession {
  pub id: Uuid,
  /// The key that made the token: an api key or a signing key.
  pub key: KeySession,
  pub expires: Iso8601Timestamp,
  pub max_expires: Iso8601Timestamp,
}

impl TokenSession {
  /// Remaining lifetime in whole seconds, 0 when expired.
  pub fn ttl_seconds(&self) -> i64 {
    (self.expires - chrono::Utc::now()).num_seconds().max(0)
  }
}

pub struct MintedToken {
  /// The token string, returned to the client exactly once.
  pub token: String,
  pub expires: Iso8601Timestamp,
  pub max_expires: Iso8601Timestamp,
  pub user: UserEntity,
  /// The key the token was minted from, which a login minting it
  /// records as its target (the Vault AppRole login).
  pub key: KeySession,
}

fn hash_token(token: &str) -> String {
  HEXLOWER.encode(&sha2::Sha256::digest(token))
}

/// Clamp a requested ttl to [60, max].
fn clamp_ttl(ttl_seconds: Option<i64>) -> i64 {
  ttl_seconds
    .unwrap_or(DEFAULT_TOKEN_TTL_SECONDS)
    .clamp(60, MAX_TOKEN_TTL_SECONDS)
}

/// Verifies the api key credentials (bcrypt) and mints a token
/// carrying the key holder's identity. Used where the raw
/// credentials arrive directly (the Vault compatible API's AppRole
/// login); the write api's `CreateApiToken` mints from the already
/// verified [KeySession] via [mint_api_token_for_key].
///
/// The login `ip` must be within the key's and the user's
/// `cidr_whitelist` (403 otherwise), like every other login flow.
pub async fn mint_api_token(
  key: String,
  secret: String,
  ip: IpAddr,
  name: String,
  ttl_seconds: Option<i64>,
) -> mogh_error::Result<MintedToken> {
  let key = find_verify_api_key(key, &secret).await?;
  check_cidr_whitelist(ip, &key.cidr_whitelist)?;
  let user = authenticated_user(&key.user.0).await?;
  check_cidr_whitelist(ip, &user.cidr_whitelist)?;
  if !user.enabled {
    return Err(user_not_enabled());
  }
  mint_api_token_for_key(
    KeySession::ApiKey(key.id),
    user,
    name,
    ttl_seconds,
  )
  .await
}

/// [mint_api_token] for an already verified key (an api key or a
/// signing key) and its (enabled) user. Also purges expired token
/// rows, keeping the table small without a background task.
pub async fn mint_api_token_for_key(
  key: KeySession,
  user: UserEntity,
  name: String,
  ttl_seconds: Option<i64>,
) -> mogh_error::Result<MintedToken> {
  if let Err(e) = query::api_token::delete_expired_api_tokens().await
  {
    warn!("Failed to purge expired api tokens | {:#}", e.error);
  }

  let now = chrono::Utc::now();
  let max_expires =
    now + chrono::Duration::seconds(MAX_TOKEN_TTL_SECONDS);
  let expires = (now
    + chrono::Duration::seconds(clamp_ttl(ttl_seconds)))
  .min(max_expires);

  let token = format!("{TOKEN_PREFIX}{}_T", random_string(40));
  query::api_token::create_api_token(
    query::api_token::CreateApiTokenQuery {
      key: key.clone(),
      name,
      token_hash: hash_token(&token),
      expires_at: expires,
      max_expires_at: max_expires,
    },
  )
  .await?;

  Ok(MintedToken {
    token,
    expires,
    max_expires,
    user,
    key,
  })
}

/// Resolves a presented token: store lookup by hash, token expiry,
/// parent key (api key or signing key) enabled / expiry, the parent
/// key's and the user's `cidr_whitelist` against the request `ip`
/// (403), user enabled (per the router's requirement, matching the
/// other auth paths).
pub async fn resolve_api_token(
  token: &str,
  ip: IpAddr,
  require_user_enabled: bool,
) -> mogh_error::Result<(Client, TokenSession)> {
  let invalid = || {
    anyhow!("Invalid client credentials")
      .status_code(StatusCode::UNAUTHORIZED)
  };
  let auth = query::api_token::find_api_token(&hash_token(token))
    .await?
    .ok_or_else(invalid)?;

  // Expired at the instant itself, like every credential. Found by
  // its hash, the token is authentic (nobody guesses one): its
  // refusal is no failed guess, and doesn't count against the ip
  // (a script polling with a token past its time must not lock its
  // ip out, as an expired session jwt doesn't).
  let now = chrono::Utc::now();
  if auth.expires_at <= now
    || !auth.key_enabled
    || auth.key_expires.is_some_and(|expires| expires <= now)
  {
    return Err(invalid().uncounted());
  }
  check_cidr_whitelist(ip, &auth.key_cidr_whitelist)?;

  let user = authenticated_user(&auth.user.0).await?;
  check_cidr_whitelist(ip, &user.cidr_whitelist)?;
  if require_user_enabled && !user.enabled {
    return Err(user_not_enabled());
  }

  Ok((
    Client::User(user),
    TokenSession {
      id: auth.id,
      key: auth.key,
      expires: auth.expires_at,
      max_expires: auth.max_expires_at,
    },
  ))
}

/// Extends the token by the given increment (the default ttl when
/// unset), capped at its `max_expires`. Returns the new expiry.
pub async fn renew_api_token(
  session: &TokenSession,
  increment_seconds: Option<i64>,
) -> mogh_error::Result<Iso8601Timestamp> {
  let expires = (chrono::Utc::now()
    + chrono::Duration::seconds(clamp_ttl(increment_seconds)))
  .min(session.max_expires);
  query::api_token::renew_api_token(session.id, expires).await?;
  Ok(expires)
}

/// The token stops authenticating immediately.
pub async fn revoke_api_token(
  session: &TokenSession,
) -> mogh_error::Result<()> {
  query::api_token::delete_api_token(session.id).await
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn requested_ttls_clamp_to_the_token_bounds() {
    // No request: the default ttl.
    assert_eq!(clamp_ttl(None), DEFAULT_TOKEN_TTL_SECONDS);
    // Below the 60 second floor (zero and negatives included).
    assert_eq!(clamp_ttl(Some(59)), 60);
    assert_eq!(clamp_ttl(Some(0)), 60);
    assert_eq!(clamp_ttl(Some(i64::MIN)), 60);
    // The bounds themselves and values in between pass through.
    assert_eq!(clamp_ttl(Some(60)), 60);
    assert_eq!(clamp_ttl(Some(4000)), 4000);
    assert_eq!(
      clamp_ttl(Some(MAX_TOKEN_TTL_SECONDS)),
      MAX_TOKEN_TTL_SECONDS
    );
    // Above the hard cap.
    assert_eq!(
      clamp_ttl(Some(MAX_TOKEN_TTL_SECONDS + 1)),
      MAX_TOKEN_TTL_SECONDS
    );
    assert_eq!(clamp_ttl(Some(i64::MAX)), MAX_TOKEN_TTL_SECONDS);
  }
}
