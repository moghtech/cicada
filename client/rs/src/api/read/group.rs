use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest, entities::group::GroupEntity,
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListGroups",
  description = "List available groups",
  request_body(content = ListGroups),
  responses(
    (status = 200, description = "List of groups", body = [GroupEntity]),
    (status = 403, description = "Needs policy:read, an identity capability or a policy write", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_groups() {}

/// List groups. Response: [ListGroupsResponse].
/// Needs `policy:read`, which lists every group. A client holding
/// identity capabilities (`device:*`, `onboarding_key:*`, `user:*`
/// but `user:list`) or policy writes (`policy:create`, `update`,
/// `delete`) without it lists the groups it manages, which its
/// group pickers offer.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListGroupsResponse)]
#[error(mogh_error::Error)]
pub struct ListGroups {
  /// Only list entries whose name contains every term as a
  /// case insensitive substring. Empty: no name filter.
  /// At most 10 terms of at most 256 characters each: more is a
  /// 400.
  #[serde(default)]
  pub terms: Vec<String>,
  /// Only list the groups of these names, exactly. Empty: no name
  /// list filter. At most 100 names of at most 256 characters each:
  /// more is a 400.
  #[serde(default)]
  pub names: Vec<String>,
  /// Paginate, with `limit` items per page. Default: `30`.
  /// An explicit `0` disables pagination, returning all items.
  pub limit: Option<u32>,
  /// The zero-indexed page to fetch. Default: `0` (the first page).
  pub page: Option<u32>,
}

/// Response for [ListGroups].
#[typeshare]
pub type ListGroupsResponse = Vec<GroupEntity>;
