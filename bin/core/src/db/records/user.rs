use cicada_client::entities::{
  EncryptedData, Iso8601Timestamp, JsonValue,
  encryption_key::EncryptionKeyId,
  user::{UserId, UserWorkload},
};
use serde::{Deserialize, Serialize};

/// Users on the database, credentials included. No api request
/// returns it: they return
/// [UserEntity](cicada_client::entities::user::UserEntity) /
/// [UserListItem](cicada_client::entities::user::UserListItem).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserRecord {
  /// The unique user id
  pub id: UserId,
  /// The name of the user, ie username
  pub username: String,
  /// Link for user avatar, or empty string.
  pub avatar: String,
  /// Whether user is enabled.
  /// Disabled users cannot log in and have no API access.
  pub enabled: bool,
  /// Hashed user password.
  /// Empty if local login is not set.
  pub password: String,
  // =======
  // = 2FA =
  // =======
  /// User passkey config for 2fa
  pub passkey: Option<JsonValue>,
  /// The encryption key the TOTP secret is encrypted under, set
  /// exactly when `totp_secret` is.
  pub totp_encryption_key: Option<EncryptionKeyId>,
  /// The TOTP secret, envelope encrypted under
  /// `totp_encryption_key` with the user id as associated data.
  /// Null when the user is not enrolled in TOTP 2fa.
  pub totp_secret: Option<EncryptedData>,
  /// The bcrypt hashes of the TOTP recovery codes not used yet.
  /// Every TOTP enrollment replaces them (the codes themselves are
  /// shown once, at enrollment), each recovery login consumes one,
  /// and unenrollment clears them.
  #[serde(default)]
  pub totp_recovery_codes: Vec<String>,
  /// Allow external logins to skip 2fa.
  pub external_skip_2fa: bool,
  // ===============
  // = PERMISSIONS =
  // ===============
  /// The groups to which this user belongs.
  pub groups: Vec<String>,
  /// User has full API access as an administrator.
  pub admin: bool,
  /// User can grant and revoke other users' `admin` and
  /// `super_admin` flags, and is the only kind of user who can
  /// edit or delete a super admin. Users cannot change their own
  /// flags. The first user to sign up is one.
  pub super_admin: bool,
  // ===========
  // = NETWORK =
  // ===========
  /// Source ip whitelist: CIDR ranges (`10.0.0.0/8`) or bare ips
  /// from which this user's logins and api calls are accepted.
  /// Empty means all ips allowed.
  #[serde(default)]
  pub cidr_whitelist: Vec<String>,
  /// Set on the user of a workload identity rule, null on every
  /// other user. See [UserWorkload].
  pub workload: Option<UserWorkload>,
  // ============
  // = SESSIONS =
  // ============
  /// The user's login sessions (session jwts) issued before this
  /// time are ended, but the [Self::sessions_kept] one. None: none
  /// ended.
  pub sessions_valid_after: Option<Iso8601Timestamp>,
  /// The SHA-256 (hex) of the session jwt kept when the others
  /// ended: the one which changed the password or 2FA. Empty when
  /// every session issued before [Self::sessions_valid_after] ended.
  pub sessions_kept: String,
  // ===============
  // = TIMESTAMPS =
  // ===============
  /// Created at as ISO8601 timestamp.
  pub created_at: Iso8601Timestamp,
  /// Updated at as ISO8601 timestamp.
  pub updated_at: Iso8601Timestamp,
}

impl UserRecord {
  /// Redacts every credential. The TOTP secret's envelope and the
  /// recovery code hashes are redacted in place, so whether TOTP is
  /// set and how many codes remain stay visible.
  #[cfg(test)]
  pub fn sanitize(&mut self) {
    if !self.password.is_empty() {
      self.password = String::from("redacted");
    }
    if let Some(totp_secret) = self.totp_secret.as_mut() {
      *totp_secret = EncryptedData {
        key: String::from("redacted"),
        key_nonce: String::from("redacted"),
        data: String::from("redacted"),
        data_nonce: String::from("redacted"),
      };
    }
    for code in &mut self.totp_recovery_codes {
      *code = String::from("redacted");
    }
    if let Some(passkey) = self.passkey.as_mut() {
      *passkey = serde_json::json!("redacted")
    }
    if !self.sessions_kept.is_empty() {
      self.sessions_kept = String::from("redacted");
    }
  }
}

#[cfg(test)]
mod tests {
  use serde_json::json;

  use super::*;

  fn record(
    password: &str,
    totp: bool,
    passkey: Option<JsonValue>,
  ) -> UserRecord {
    UserRecord {
      id: UserId(String::from("user_0")),
      username: String::from("alice"),
      avatar: String::from("https://example.com/a.png"),
      enabled: true,
      password: String::from(password),
      passkey,
      totp_encryption_key: totp
        .then(|| EncryptionKeyId(String::from("enckey_0"))),
      totp_secret: totp.then(|| EncryptedData {
        key: String::from("wrapped-key"),
        key_nonce: String::from("key-nonce"),
        data: String::from("sealed-secret"),
        data_nonce: String::from("data-nonce"),
      }),
      // Enrollment stores the codes with the secret.
      totp_recovery_codes: if totp {
        vec![String::from("$2b$code-1"), String::from("$2b$code-2")]
      } else {
        Vec::new()
      },
      external_skip_2fa: true,
      groups: vec![String::from("devs")],
      admin: true,
      super_admin: false,
      cidr_whitelist: vec![String::from("10.0.0.0/8")],
      workload: None,
      sessions_valid_after: None,
      sessions_kept: String::new(),
      created_at: Default::default(),
      updated_at: Default::default(),
    }
  }

  /// Every credential field is redacted (the passkey config
  /// wholesale), empty credentials stay empty (they signal "not
  /// set"), and everything else survives untouched.
  #[test]
  fn sanitize_redacts_credentials_only() {
    let mut user =
      record("$2b$hash", true, Some(json!({"credential_id": "abc"})));
    let before = user.clone();
    user.sanitize();
    assert_eq!(user.password, "redacted");
    // The envelope is redacted field by field, still set.
    let totp_secret = user.totp_secret.as_ref().unwrap();
    for field in [
      &totp_secret.key,
      &totp_secret.key_nonce,
      &totp_secret.data,
      &totp_secret.data_nonce,
    ] {
      assert_eq!(field, "redacted");
    }
    assert_eq!(
      user.totp_encryption_key.as_ref().map(|key| key.0.as_str()),
      Some("enckey_0")
    );
    // Each recovery code hash is redacted, the count survives.
    assert_eq!(user.totp_recovery_codes, ["redacted", "redacted"]);
    assert_eq!(user.passkey, Some(json!("redacted")));
    assert_eq!(user.id, before.id);
    assert_eq!(user.username, before.username);
    assert_eq!(user.avatar, before.avatar);
    assert_eq!(user.enabled, before.enabled);
    assert_eq!(user.external_skip_2fa, before.external_skip_2fa);
    assert_eq!(user.groups, before.groups);
    assert_eq!(user.admin, before.admin);
    assert_eq!(user.super_admin, before.super_admin);
    assert_eq!(user.cidr_whitelist, before.cidr_whitelist);
    assert_eq!(user.created_at, before.created_at);
    assert_eq!(user.updated_at, before.updated_at);

    let mut unset = record("", false, None);
    unset.sanitize();
    assert_eq!(unset.password, "");
    assert!(unset.totp_secret.is_none());
    assert!(unset.totp_recovery_codes.is_empty());
    assert_eq!(unset.passkey, None);
    // Idempotent.
    user.sanitize();
    assert_eq!(user.password, "redacted");
    assert_eq!(user.totp_recovery_codes, ["redacted", "redacted"]);
    assert_eq!(user.passkey, Some(json!("redacted")));
  }
}
