use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::user::{
    UserEntity, UserListItem, UserMembership, UserSortBy,
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListUsers",
  description = "List available users",
  request_body(content = ListUsers),
  responses(
    (status = 200, description = "List of users", body = [UserListItem]),
    (status = 400, description = "Too many or too long search terms or group filters", body = mogh_error::Serror),
    (status = 403, description = "Needs user:read", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_users() {}

/// List users. Needs `user:read`: an admin lists every user, anyone
/// else the users without admin within its managed groups.
/// Response: [ListUsersResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListUsersResponse)]
#[error(mogh_error::Error)]
pub struct ListUsers {
  /// Only list users whose username contains every term as a
  /// case insensitive substring. Empty: no username filter.
  /// At most 10 terms of at most 256 characters each: more is a
  /// 400.
  #[serde(default)]
  pub terms: Vec<String>,
  /// Only list the users in at least one of these groups. Empty: no
  /// group filter. At most 100 groups of at most 256 characters
  /// each: more is a 400.
  #[serde(default)]
  pub groups: Vec<String>,
  /// Paginate, with `limit` items per page. Default: `30`.
  /// An explicit `0` disables pagination, returning all items.
  pub limit: Option<u32>,
  /// The zero-indexed page to fetch. Default: `0` (the first page).
  pub page: Option<u32>,
  /// Sort the results by this column, so ordering stays accurate
  /// across pages. Default: [UserSortBy::Username].
  #[serde(default)]
  pub sort_by: UserSortBy,
  /// Sort descending (`true`) or ascending (`false`).
  /// Default: the sort column's natural direction
  /// (see [UserSortBy]).
  pub sort_desc: Option<bool>,
}

/// Response for [ListUsers].
#[typeshare]
pub type ListUsersResponse = Vec<UserListItem>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetUser",
  description = "Get a specific user by id or name",
  request_body(content = GetUser),
  responses(
    (status = 200, description = "The requested user", body = UserEntity),
    (status = 403, description = "Needs user:read on the user's groups (an admin takes an admin)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn get_user() {}

/// Get a specific user by id or name. Needs `user:read` on the
/// user's groups, and an admin for an admin (403 otherwise).
/// Response: [GetUserResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetUserResponse)]
#[error(mogh_error::Error)]
pub struct GetUser {
  /// User id or name
  pub id: String,
}

/// Response for [GetUser].
#[typeshare]
pub type GetUserResponse = UserEntity;

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListGroupMembers",
  description = "List the users in one of the caller's managed groups",
  request_body(content = ListGroupMembers),
  responses(
    (status = 200, description = "The members, at the membership tier", body = [UserMembership]),
    (status = 403, description = "Needs user:assign on the group", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_group_members() {}

/// List the users in one of the caller's managed groups, at the
/// membership tier: id, username, avatar, whether enabled, and the
/// caller's managed groups each is in. Needs `user:assign` on the
/// group (403 otherwise). Admin users are never listed.
/// Response: [ListGroupMembersResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListGroupMembersResponse)]
#[error(mogh_error::Error)]
pub struct ListGroupMembers {
  /// The group, by name.
  pub group: String,
}

/// Response for [ListGroupMembers].
#[typeshare]
pub type ListGroupMembersResponse = Vec<UserMembership>;
