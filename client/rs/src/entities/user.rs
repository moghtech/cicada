use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::entities::{
  Iso8601Timestamp, external_login::ExternalLoginRecord,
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
  /// The groups to which this user belongs. They grant the access
  /// of the enabled policies naming them, and read access to the
  /// environment and the filesystem named like each of them
  /// (implied group access).
  pub groups: Vec<String>,
  /// The user is an admin, who holds every capability on
  /// everything and the powers no capability grants (acting on
  /// other admins and the admin flag, the login providers and
  /// trusted issuers, paths on the Core host, the app key, the kms
  /// flag, the supporter key). Users cannot change their own flag.
  /// The first user to sign up is one.
  pub admin: bool,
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
  /// The groups to which this user belongs. They grant the access
  /// of the enabled policies naming them, and read access to the
  /// environment and the filesystem named like each of them
  /// (implied group access).
  pub groups: Vec<String>,
  /// The user is an admin, who holds every capability on
  /// everything and the powers no capability grants (acting on
  /// other admins and the admin flag, the login providers and
  /// trusted issuers, paths on the Core host, the app key, the kms
  /// flag, the supporter key). Users cannot change their own flag.
  /// The first user to sign up is one.
  pub admin: bool,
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
/// use and deleted with the rule. Its `groups` and `enabled` state
/// are the rule's, applied whenever the rule is
/// saved (and at Core startup for the Core config's issuers), and
/// cannot be edited on the user. Disabling the rule, or its whole
/// issuer, disables the user: the tokens it was issued are refused
/// on their next request, and it gets no new ones. Enabled again,
/// the same user works again. It holds no login credential of its
/// own (no password, 2FA, api keys or linked logins), and is never
/// an admin: a rule grants access through its groups and the
/// policies naming them. Its `cidr_whitelist` (set under
/// `user:update`) restricts where its workloads may come from.
///
/// Narrowing a rule's `claims` only stops new exchanges: Cicada
/// tokens carry no claims, so those issued to workloads the rule no
/// longer matches keep acting as its user until they expire.
/// Disable or remove the rule to cut them off.
#[typeshare]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UserWorkload {
  /// The auth id of the trusted issuer the rule belongs to (see the
  /// auth api's `ListTrustedIssuers`).
  pub issuer_id: String,
  /// The id of the rule within the issuer.
  pub rule_id: String,
  /// The subject (`sub`) of the latest token exchanged for the
  /// user: which repository / run / service account used it last.
  pub last_subject: String,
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
  /// Sort by creation time, newest first.
  CreatedAt,
  /// Sort by last update time, most recent first.
  UpdatedAt,
}

/// A user as the holders of `user:assign` see it, the membership
/// tier: with the caller's managed groups the user is in and none
/// of its other groups (see `ListGroupMembers`, `AssignUserGroups`).
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UserMembership {
  pub id: UserId,
  pub username: String,
  pub avatar: String,
  pub enabled: bool,
  /// The caller's managed groups the user is in.
  pub groups: Vec<String>,
}
