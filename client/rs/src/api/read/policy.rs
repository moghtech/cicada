use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::policy::{PolicyRecord, PolicySortBy},
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListPolicies",
  description = "List available policies",
  request_body(content = ListPolicies),
  responses(
    (status = 200, description = "List of policies", body = [PolicyRecord]),
    (status = 400, description = "Too many or too long search terms or group filters", body = mogh_error::Serror),
    (status = 403, description = "Needs policy:read", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_policies() {}

/// List policies. Needs `policy:read`, and lists the policies it
/// reaches: those whose groups all fall within the caller's managed
/// groups, like a principal's (a policy for everyone, or of no
/// group, from every group alone).
/// Response: [ListPoliciesResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListPoliciesResponse)]
#[error(mogh_error::Error)]
pub struct ListPolicies {
  /// Only list entries whose name contains every term as a
  /// case insensitive substring. Empty: no name filter.
  /// At most 10 terms of at most 256 characters each: more is a
  /// 400.
  #[serde(default)]
  pub terms: Vec<String>,
  /// Only list the policies naming at least one of these groups.
  /// `*` matches the policies for everyone (`groups = ["*"]`), so
  /// the policies applying to a principal are those of its groups
  /// and `*`. Empty: no group filter. At most 100 groups of at most 256
  /// characters each: more is a 400.
  #[serde(default)]
  pub groups: Vec<String>,
  /// Paginate, with `limit` items per page. Default: `30`.
  /// An explicit `0` disables pagination, returning all items.
  pub limit: Option<u32>,
  /// The zero-indexed page to fetch. Default: `0` (the first page).
  pub page: Option<u32>,
  /// Sort the results by this column, so ordering stays accurate
  /// across pages. Default: [PolicySortBy::Name].
  #[serde(default)]
  pub sort_by: PolicySortBy,
  /// Sort descending (`true`) or ascending (`false`).
  /// Default: the sort column's natural direction
  /// (see [PolicySortBy]).
  pub sort_desc: Option<bool>,
}

/// Response for [ListPolicies].
#[typeshare]
pub type ListPoliciesResponse = Vec<PolicyRecord>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetPolicy",
  description = "Get a specific policy by id or name",
  request_body(content = GetPolicy),
  responses(
    (status = 200, description = "The requested policy", body = PolicyRecord),
    (status = 403, description = "Needs policy:read reaching the policy", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn get_policy() {}

/// Get a specific policy by id or name. Needs `policy:read`
/// reaching it: its groups all fall within the caller's managed
/// groups (see [ListPolicies]).
/// Response: [GetPolicyResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetPolicyResponse)]
#[error(mogh_error::Error)]
pub struct GetPolicy {
  /// Policy id or name
  pub id: String,
}

/// Response for [GetPolicy].
#[typeshare]
pub type GetPolicyResponse = PolicyRecord;
