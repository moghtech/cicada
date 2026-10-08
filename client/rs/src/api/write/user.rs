use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::write::CicadaWriteRequest,
  entities::user::{UserEntity, UserId},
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
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(CreateUserResponse)]
#[error(mogh_error::Error)]
pub struct CreateUser {
  /// The username of the user: 1 to 100 characters, ASCII letters
  /// and digits, `.`, `_`, `@` and `-` (400 Bad Request otherwise).
  pub username: String,
  /// The password of the user. Without one (absent or empty),
  /// the user can only log in through an external provider until
  /// they set a password from their profile.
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
  /// edit or delete a super admin.
  /// Only a super admin can create a user with this set.
  #[serde(default)]
  pub super_admin: Option<bool>,
  /// Source ip whitelist: CIDR ranges (`10.0.0.0/8`) or bare ips
  /// from which the user's logins and api calls are accepted.
  /// Empty / absent means all ips allowed.
  pub cidr_whitelist: Option<Vec<String>>,
}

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
    (status = 403, description = "Admin only (the admin flags take a super admin)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_user() {}

/// Update a user. Response: [UpdateUserResponse].
///
/// Requires admin. Users cannot disable themselves or change their
/// own `admin` / `super_admin` flags (those fields are ignored on
/// a self update); changing them on another user requires super
/// admin (403 otherwise).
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
  /// edit or delete a super admin (any update of a super admin by
  /// a plain admin is refused, disabling included).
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
    (status = 403, description = "Admin only, never oneself (a super admin takes a super admin)", body = mogh_error::Serror),
    (status = 404, description = "User not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn delete_user() {}

/// Delete a user. Response: [DeleteUserResponse].
///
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
