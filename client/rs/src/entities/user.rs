use serde::{Deserialize, Serialize};
use serde_json::json;
use typeshare::typeshare;

use crate::entities::{
  EncryptedData, Iso8601Timestamp, JsonValue,
  encryption_key::EncryptionKeyId,
  external_login::ExternalLoginRecord,
};

/// Users list item queryable from the API
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UserListItem {
  /// The unique user id
  pub id: UserId,
  /// The name of the user, ie username
  pub username: String,
  /// Link for user avatar, or empty string.
  pub avatar: String,
  /// Whether user is enabled.
  /// Disabled users cannot log in and have no API access.
  pub enabled: bool,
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
  /// Source ip whitelist: CIDR ranges (`10.0.0.0/8`) or bare ips
  /// from which this user's logins and api calls are accepted.
  /// Empty means all ips allowed.
  #[serde(default)]
  pub cidr_whitelist: Vec<String>,
  /// Set on the user of a workload identity rule, null on every
  /// other user. See [UserWorkload].
  pub workload: Option<UserWorkload>,
  // ===============
  // = TIMESTAMPS =
  // ===============
  /// Created at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub created_at: Iso8601Timestamp,
  /// Updated at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub updated_at: Iso8601Timestamp,
}

/// Users queryable from the API
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UserEntity {
  /// The unique user id
  pub id: UserId,
  /// The name of the user, ie username
  pub username: String,
  /// Link for user avatar, or empty string.
  pub avatar: String,
  /// Whether user is enabled.
  /// Disabled users cannot log in and have no API access.
  pub enabled: bool,
  /// Whether user has password set.
  pub password: bool,
  /// The external login methods the user has set.
  pub external_logins: Vec<ExternalLoginRecord>,
  // =======
  // = 2FA =
  // =======
  /// Whether user is enrolled in passkey 2fa
  pub passkey: bool,
  /// Whether user is enrolled in TOTP 2fa
  pub totp: bool,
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
  // ===============
  // = TIMESTAMPS =
  // ===============
  /// Created at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub created_at: Iso8601Timestamp,
  /// Updated at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub updated_at: Iso8601Timestamp,
}

/// Marks the user of a workload identity rule: machines (CI jobs,
/// Kubernetes service accounts, ...) whose platform token matches
/// the rule exchange it for a short lived Cicada token at
/// `POST /auth/token`, and act as this user.
///
/// There is one such user per rule, created on the rule's first
/// use and deleted with the rule. Its `groups`, `admin` flag and
/// `enabled` state are the rule's, applied whenever the rule is
/// saved (and at Core startup for the Core config's issuers), and
/// cannot be edited on the user. Disabling the rule, or its whole
/// issuer, disables the user: the tokens it was issued are refused
/// on their next request, and it gets no new ones. Enabled again,
/// the same user works again. It holds no login credential of its
/// own (no password, 2FA, api keys or linked logins), and is never
/// a super admin. Its `cidr_whitelist` (the admin's) restricts
/// where its workloads may come from.
///
/// Narrowing a rule's `claims` only stops new exchanges: Cicada
/// tokens carry no claims, so those issued to workloads the rule no
/// longer matches keep acting as its user until they expire.
/// Disable or remove the rule to cut them off.
#[typeshare]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UserWorkload {
  /// The auth id of the trusted issuer the rule belongs to: a
  /// stored one's (see the auth api's `ListTrustedIssuers`), or the
  /// `id` of one from the Core config (`trusted_issuers`).
  pub issuer_id: String,
  /// The id of the rule within the issuer.
  pub rule_id: String,
  /// The subject (`sub`) of the latest token exchanged for the
  /// user: which repository / run / service account used it last.
  pub last_subject: String,
}

/// Users on the database, credentials included. Core's own row
/// type: no api request returns it (they return [UserEntity] /
/// [UserListItem]), so it is neither typeshared nor in the OpenAPI
/// schema.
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
      *passkey = json!("redacted")
    }
  }
}

#[typeshare(serialized_as = "string")]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UserId(pub String);

crate::resource_id!(UserId, "user");

/// The sortable [crate::api::read::ListUsers] columns. The
/// serialized variant names double as the UI table's column ids.
#[typeshare]
#[derive(
  Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum UserSortBy {
  /// Sort by username (case insensitive), A to Z. Default.
  #[default]
  Username,
  /// Sort by enabled, enabled users first.
  Enabled,
  /// Sort by admin, admins first.
  Admin,
  /// Sort by super admin, super admins first.
  SuperAdmin,
  /// Sort by creation time, newest first.
  CreatedAt,
  /// Sort by last update time, most recent first.
  UpdatedAt,
}

#[cfg(test)]
mod tests {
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
