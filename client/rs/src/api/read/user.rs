use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::user::{UserEntity, UserListItem, UserSortBy},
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
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_users() {}

/// List users. Admin only.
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
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn get_user() {}

/// Get a specific user by id or name. Admin only.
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
