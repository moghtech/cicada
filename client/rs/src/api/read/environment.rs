use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::environment::{
    ArchivedEnvironmentListItem, EnvironmentId, EnvironmentRecord,
    EnvironmentSortBy,
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListEnvironments",
  description = "List available secret environments.",
  request_body(content = ListEnvironments),
  responses(
    (status = 200, description = "List of environments", body = [EnvironmentRecord]),
    (status = 400, description = "Too many or too long search terms", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_environments() {}

/// List secret environments, each with the calling client's
/// capabilities on it. Lists the active environments the client
/// holds `environment:list` on: every environment for admins, the
/// granted ones for everyone else, by policy or by implied access
/// through a group of the environment's path.
/// Response: [ListEnvironmentsResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListEnvironmentsResponse)]
#[error(mogh_error::Error)]
pub struct ListEnvironments {
  /// Only list entries whose path contains every term as a
  /// case insensitive substring. Empty: no path filter.
  /// At most 10 terms of at most 256 characters each: more is a
  /// 400.
  #[serde(default)]
  pub terms: Vec<String>,
  /// Only list the children of this environment (id or path).
  /// Omitted: every environment, at any depth.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub parent: Option<EnvironmentId>,
  /// Paginate, with `limit` items per page. Default: `30`.
  /// An explicit `0` disables pagination, returning all items.
  pub limit: Option<u32>,
  /// The zero-indexed page to fetch. Default: `0` (the first page).
  pub page: Option<u32>,
  /// Sort the results by this column, so ordering stays accurate
  /// across pages. Default: [EnvironmentSortBy::Name].
  #[serde(default)]
  pub sort_by: EnvironmentSortBy,
  /// Sort descending (`true`) or ascending (`false`).
  /// Default: the sort column's natural direction
  /// (see [EnvironmentSortBy]).
  pub sort_desc: Option<bool>,
}

/// Response for [ListEnvironments].
#[typeshare]
pub type ListEnvironmentsResponse = Vec<EnvironmentRecord>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetEnvironment",
  description = "Get a secret environment by id or path",
  request_body(content = GetEnvironment),
  responses(
    (status = 200, description = "The environment", body = GetEnvironmentResponse),
    (status = 403, description = "Needs environment:list on the environment", body = mogh_error::Serror),
    (status = 404, description = "Failed to find environment with given parameters", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn get_environment() {}

/// Get an active secret environment by id or path (`app/prod`),
/// including the calling client's capabilities on it. FORBIDDEN
/// (403) unless the client holds `environment:list` on it.
/// Response: [GetEnvironmentResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetEnvironmentResponse)]
#[error(mogh_error::Error)]
pub struct GetEnvironment {
  /// Environment id or path (`app/prod`)
  pub environment: String,
}

/// Response for [GetEnvironment].
#[typeshare]
pub type GetEnvironmentResponse = EnvironmentRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListArchivedEnvironments",
  description = "List archived secret environments",
  request_body(content = ListArchivedEnvironments),
  responses(
    (status = 200, description = "List of archived environments", body = [ArchivedEnvironmentListItem]),
    (status = 400, description = "Too many or too long search terms", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_archived_environments() {}

/// List environments in the archive (deleted once, not yet
/// restored or fully deleted).
/// Response: [ListArchivedEnvironmentsResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListArchivedEnvironmentsResponse)]
#[error(mogh_error::Error)]
pub struct ListArchivedEnvironments {
  /// Only list entries whose path contains every term as a
  /// case insensitive substring. Empty: no path filter.
  /// At most 10 terms of at most 256 characters each: more is a
  /// 400.
  #[serde(default)]
  pub terms: Vec<String>,
  /// Paginate, with `limit` items per page. Default: `30`.
  /// An explicit `0` disables pagination, returning all items.
  pub limit: Option<u32>,
  /// The zero-indexed page to fetch. Default: `0` (the first page).
  pub page: Option<u32>,
}

/// Response for [ListArchivedEnvironments].
#[typeshare]
pub type ListArchivedEnvironmentsResponse =
  Vec<ArchivedEnvironmentListItem>;
