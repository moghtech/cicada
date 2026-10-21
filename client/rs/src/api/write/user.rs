use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::write::CicadaWriteRequest,
  entities::{
    NoData,
    user::{UserEntity, UserId},
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/CreateUser",
  description = "Create a new user",
  request_body(content = CreateUser),
  responses(
    (status = 200, description = "The created user", body = CreateUserResponse),
    (status = 403, description = "Admin only (the admin flags take a super admin)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn create_user() {}

/// Create a local user with username and password. Admin only.
/// Response: [CreateUserResponse].
///
/// Creating an admin or super admin needs, from a session, a login
/// within `reauthentication_window_seconds` (403 "Reauthentication
/// required" otherwise); an api key, its tokens and a signing key
/// have no login and pass.
#[typeshare]
#[derive(Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(CreateUserResponse)]
#[error(mogh_error::Error)]
pub struct CreateUser {
  /// The username of the user: 1 to 100 characters, ASCII letters
  /// and digits, `.`, `_`, `@` and `-` (400 Bad Request otherwise).
  pub username: String,
  /// The password of the user. Without one (absent or empty), the
  /// user cannot log in at all: no request sets another user's
  /// password, and an external login (OIDC, GitHub, Google) only
  /// reaches a user it is linked to, which only the logged in user
  /// can link; an SSO login under the same name signs up a user of
  /// its own (the name suffixed when it is taken). People who log
  /// in through a provider sign up themselves.
  pub password: Option<String>,
  /// An avatar url for user icon.
  pub avatar: Option<String>,
  /// Whether user is enabled. Default: true
  #[serde(default = "default_enabled")]
  pub enabled: bool,
  /// The groups to assign to user. Stored trimmed, without empty
  /// or repeated groups.
  pub groups: Option<Vec<String>>,
  /// User has full API access as an administrator.
  /// Only a super admin can create a user with this set.
  pub admin: Option<bool>,
  /// User can grant and revoke other users' `admin` and
  /// `super_admin` flags, and is the only kind of user who can
  /// edit or delete another admin.
  /// Only a super admin can create a user with this set.
  #[serde(default)]
  pub super_admin: Option<bool>,
  /// Source ip whitelist: CIDR ranges (`10.0.0.0/8`) or bare ips
  /// from which the user's logins and api calls are accepted.
  /// Empty / absent means all ips allowed.
  pub cidr_whitelist: Option<Vec<String>>,
}

crate::redact::debug_redacting!(CreateUser {
  username,
  password: secret,
  avatar,
  enabled,
  groups,
  admin,
  super_admin,
  cidr_whitelist,
});

fn default_enabled() -> bool {
  true
}

/// Response for [CreateUser].
#[typeshare]
pub type CreateUserResponse = UserEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdateUser",
  description = "Update a user",
  request_body(content = UpdateUser),
  responses(
    (status = 200, description = "The updated user", body = UpdateUserResponse),
    (status = 403, description = "Admin only (the admin flags, and another admin, take a super admin)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_user() {}

/// Update a user. Response: [UpdateUserResponse].
///
/// Requires admin. Users cannot disable themselves or change their
/// own `admin` / `super_admin` flags (those fields are ignored on
/// a self update); changing them on another user requires super
/// admin (403 otherwise). Admins manage the users without admin:
/// any update of another admin, a super admin included, requires
/// super admin (403 otherwise), disabling included.
///
/// Enabling a user, granting admin or super admin, or letting a
/// network into the whitelist the stored one does not (the caller's
/// own included) needs, from a session, a login within
/// `reauthentication_window_seconds` (403 "Reauthentication
/// required" otherwise); an api key, its tokens and a signing key
/// pass, and narrowing never asks.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateUserResponse)]
#[error(mogh_error::Error)]
pub struct UpdateUser {
  /// The user ID
  pub id: UserId,
  /// The username of the user, under [CreateUser]'s rule (400 Bad
  /// Request otherwise).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub username: Option<String>,
  /// Whether user is enabled. Disabling the last enabled super
  /// admin is refused (409 Conflict). Refused for a workload user
  /// (400 Bad Request): its rule sets it, see
  /// [UserWorkload](crate::entities::user::UserWorkload).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub enabled: Option<bool>,
  /// The groups to assign to user, normalized like
  /// [CreateUser]'s. Refused for a workload user (400 Bad
  /// Request), like `admin` and `super_admin`.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub groups: Option<Vec<String>>,
  /// User has full API access as an administrator.
  /// Only a super admin can change this on another user.
  /// Revoking it from the last enabled super admin is refused
  /// (409 Conflict).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub admin: Option<bool>,
  /// User can grant and revoke other users' `admin` and
  /// `super_admin` flags, and is the only kind of user who can
  /// edit or delete another admin (any update of an admin by a
  /// plain admin is refused, disabling included).
  /// Only a super admin can change this on another user.
  /// The last enabled admin holding it cannot be demoted or
  /// disabled (409 Conflict).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub super_admin: Option<bool>,
  /// Source ip whitelist: CIDR ranges (`10.0.0.0/8`) or bare ips
  /// from which the user's logins and api calls are accepted.
  /// Empty means all ips allowed. Invalid entries are refused
  /// (400 Bad Request).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub cidr_whitelist: Option<Vec<String>>,
}

/// Response for [UpdateUser].
#[typeshare]
pub type UpdateUserResponse = UserEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/DeleteUser",
  description = "Delete a user",
  request_body(content = DeleteUser),
  responses(
    (status = 200, description = "The deleted user", body = DeleteUserResponse),
    (status = 403, description = "Admin only, never oneself (an admin takes a super admin)", body = mogh_error::Serror),
    (status = 404, description = "User not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn delete_user() {}

/// Delete a user. Response: [DeleteUserResponse].
///
/// Admins delete the users without admin. Deleting an admin, a
/// super admin included, requires super admin (403 otherwise).
/// Deleting the last enabled super admin is refused (409
/// Conflict).
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(DeleteUserResponse)]
#[error(mogh_error::Error)]
pub struct DeleteUser {
  /// The user ID
  pub id: UserId,
}

/// Response for [DeleteUser].
#[typeshare]
pub type DeleteUserResponse = UserEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/BatchDeleteUsers",
  description = "Batch delete many users.",
  request_body(content = BatchDeleteUsers),
  responses(
    (status = 200, description = "The deleted users", body = [UserEntity]),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_delete_users() {}

/// Batch delete users. Response: [BatchDeleteUsersResponse].
///
/// The admins in a batch, super admins included, are dropped from
/// it unless the caller is a super admin, and so is the caller.
/// A batch containing the last enabled super admin is refused
/// whole (409 Conflict), nothing in it is deleted.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchDeleteUsersResponse)]
#[error(mogh_error::Error)]
pub struct BatchDeleteUsers {
  /// The user IDs
  pub ids: Vec<UserId>,
}

/// Response for [BatchDeleteUsers].
#[typeshare]
pub type BatchDeleteUsersResponse = Vec<UserEntity>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/EndUserSessions",
  description = "End a user's login sessions (log out everywhere)",
  request_body(content = EndUserSessions),
  responses(
    (status = 200, description = "The sessions were ended", body = EndUserSessionsResponse),
    (status = 403, description = "Another user's sessions: admin only (another admin's: a super admin)", body = mogh_error::Serror),
    (status = 404, description = "User not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn end_user_sessions() {}

/// End a user's login sessions: the session tokens Core issued for
/// them (the UI's, a Vault client's jwt, a workload's exchanged
/// token), logging them out everywhere. Ending your own ends the one
/// making the request too. Api keys, signing keys and api tokens are
/// separate credentials: they keep working (disable or delete them
/// to stop them).
///
/// Any user ends their own sessions. Ending another user's is admin
/// only, and another admin's, a super admin's included, takes a
/// super admin. Response: [EndUserSessionsResponse].
#[typeshare]
#[derive(Debug, Clone, Default, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(EndUserSessionsResponse)]
#[error(mogh_error::Error)]
pub struct EndUserSessions {
  /// The user ID. None for the calling user.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub id: Option<UserId>,
}

/// Response for [EndUserSessions].
#[typeshare]
pub type EndUserSessionsResponse = NoData;
