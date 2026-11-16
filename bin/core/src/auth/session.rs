//! Ending users' login sessions: the session jwts Core issues (the
//! UI's, a Vault client's jwt `X-Vault-Token`, a workload's
//! exchanged token). A session issued before the user's
//! `sessions_valid_after` is refused (401, uncounted: the token is
//! one Core issued, only ended), but the `sessions_kept` one.
//!
//! - A change of how the user logs in through the auth api (the
//!   password, TOTP or passkey enrolled or removed, a login
//!   unlinked, the 2FA skip of external logins turned off) ends the
//!   user's other sessions, and keeps the one which made it, so the
//!   UI isn't logged out while it shows eg. the new recovery codes
//!   ([CicadaAuthImpl]'s `credentials_changed`).
//! - `EndUserSessions` ends all of a user's sessions (log out
//!   everywhere): the user's own, or for an admin another user's.
//!
//! Api keys, signing keys and api tokens are separate credentials:
//! none of this ends them.
//!
//! [CicadaAuthImpl]: super::CicadaAuthImpl

use data_encoding::HEXLOWER;
use mogh_auth_server::{
  AuthImpl as _, provider::jwt::JwtClaims,
  validations::constant_time_eq,
};
use mogh_error::{
  AddStatusCode as _, AddStatusCodeError as _, StatusCode,
  anyhow::anyhow,
};
use sha2::Digest as _;

use crate::db::records::UserRecord;

/// The SHA-256 (hex) a session is kept by.
pub fn hash(jwt: &str) -> String {
  HEXLOWER.encode(&sha2::Sha256::digest(jwt.as_bytes()))
}

/// The claims of a session jwt Core issued (its signature, `iss` /
/// `aud`, expiry): 401 otherwise, uncounted for one which only
/// expired (the auth server's rule).
pub fn claims(jwt: &str) -> mogh_error::Result<JwtClaims> {
  super::CicadaAuthImpl
    .jwt_provider()
    .decode_claims(jwt)
    .status_code(StatusCode::UNAUTHORIZED)
}

/// The refusal of a session the user's sessions ended. Not counted
/// against the auth rate limiter: after a log out everywhere every
/// open tab and device of the user (often behind one ip) is refused
/// at once, which must not lock everyone sharing the ip out.
pub fn ended() -> mogh_error::Error {
  anyhow!("The session has ended. Log in again.")
    .status_code(StatusCode::UNAUTHORIZED)
    .uncounted()
}

/// Refuses ([ended]) a session issued before the user's sessions
/// ended, unless it is the kept one.
pub fn check(
  user: &UserRecord,
  claims: &JwtClaims,
  jwt: &str,
) -> mogh_error::Result<()> {
  let Some(valid_after) = user.sessions_valid_after else {
    return Ok(());
  };
  let issued_at = i64::try_from(claims.iat).unwrap_or(i64::MAX);
  if issued_at >= valid_after.timestamp() {
    return Ok(());
  }
  if !user.sessions_kept.is_empty()
    && constant_time_eq(&hash(jwt), &user.sessions_kept)
  {
    return Ok(());
  }
  Err(ended())
}

#[cfg(test)]
mod tests {
  use cicada_client::entities::user::UserId;

  use super::*;

  fn user(valid_after: Option<i64>, kept: &str) -> UserRecord {
    let now = chrono::Utc::now();
    UserRecord {
      id: UserId(String::from("user_0")),
      username: String::from("alice"),
      avatar: String::new(),
      enabled: true,
      password: String::new(),
      passkey: None,
      totp_encryption_key: None,
      totp_secret: None,
      totp_recovery_codes: Vec::new(),
      external_skip_2fa: true,
      groups: Vec::new(),
      admin: false,
      cidr_whitelist: Vec::new(),
      workload: None,
      sessions_valid_after: valid_after
        .map(|at| chrono::DateTime::from_timestamp(at, 0).unwrap()),
      sessions_kept: String::from(kept),
      created_at: now,
      updated_at: now,
    }
  }

  fn issued_at(iat: u64) -> JwtClaims {
    JwtClaims {
      sub: String::from("user_0"),
      iss: String::new(),
      aud: String::new(),
      iat,
      exp: iat + 3_600,
      auth_time: None,
    }
  }

  /// Sessions issued before the cutoff end, but the kept one; one
  /// issued at it or later stands; without a cutoff none ends. The
  /// refusal is a 401 the auth rate limiter doesn't count.
  #[test]
  fn sessions_before_the_cutoff_end_except_the_kept_one() {
    let (old, current, new) =
      ("old-token", "current-token", "new-token");
    assert!(check(&user(None, ""), &issued_at(100), old).is_ok());
    let all_ended = user(Some(200), "");
    for (jwt, iat) in [(old, 100), (current, 150), (current, 199)] {
      let e = check(&all_ended, &issued_at(iat), jwt).unwrap_err();
      assert_eq!(e.status, StatusCode::UNAUTHORIZED);
      assert!(e.is_uncounted());
    }
    assert!(check(&all_ended, &issued_at(200), new).is_ok());
    // The session which changed the password stays.
    let kept = user(Some(200), &hash(current));
    assert!(check(&kept, &issued_at(150), current).is_ok());
    assert!(check(&kept, &issued_at(100), old).is_err());
  }
}
