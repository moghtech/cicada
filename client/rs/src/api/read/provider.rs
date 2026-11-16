use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::provider::{
    ProviderId, ProviderKind, ProviderRecord, ProviderResource,
    ProviderSortBy,
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListProviders",
  description = "List available providers.",
  request_body(content = ListProviders),
  responses(
    (status = 200, description = "List of providers", body = [ProviderRecord]),
    (status = 400, description = "Too many or too long search terms", body = mogh_error::Serror),
    (status = 403, description = "Needs provider:list (users only)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_providers() {}

/// List the providers the client holds `provider:list` on. Users
/// only (devices are refused). Connection config is redacted
/// without `provider:read` on the provider.
/// Response: [ListProvidersResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListProvidersResponse)]
#[error(mogh_error::Error)]
pub struct ListProviders {
  /// Only list entries whose name contains every term as a
  /// case insensitive substring. Empty: no name filter.
  /// At most 10 terms of at most 256 characters each: more is a
  /// 400.
  #[serde(default)]
  pub terms: Vec<String>,
  /// Only list providers of this kind. Default: every kind.
  #[serde(default)]
  pub kind: Option<ProviderKind>,
  /// Only list providers whose kind serves this resource type
  /// (the ones an encryption key, a secret mapping or a filesystem
  /// may be linked to). Default: every kind.
  #[serde(default)]
  pub serves: Option<ProviderResource>,
  /// Paginate, with `limit` items per page. Default: `30`.
  /// An explicit `0` disables pagination, returning all items.
  pub limit: Option<u32>,
  /// The zero-indexed page to fetch. Default: `0` (the first page).
  pub page: Option<u32>,
  /// Sort the results by this column, so ordering stays accurate
  /// across pages. Default: [ProviderSortBy::CreatedAt].
  #[serde(default)]
  pub sort_by: ProviderSortBy,
  /// Sort descending (`true`) or ascending (`false`).
  /// Default: the sort column's natural direction
  /// (see [ProviderSortBy]).
  pub sort_desc: Option<bool>,
}

/// Response for [ListProviders].
#[typeshare]
pub type ListProvidersResponse = Vec<ProviderRecord>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListArchivedProviders",
  description = "List providers in the archive.",
  request_body(content = ListArchivedProviders),
  responses(
    (status = 200, description = "List of archived providers", body = [ProviderRecord]),
    (status = 400, description = "Too many or too long search terms", body = mogh_error::Serror),
    (status = 403, description = "Needs provider:read", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_archived_providers() {}

/// List providers in the archive (deleted once, not yet
/// restored or fully deleted), those the client holds
/// `provider:read` on.
/// Response: [ListArchivedProvidersResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListArchivedProvidersResponse)]
#[error(mogh_error::Error)]
pub struct ListArchivedProviders {
  /// Only list entries whose name contains every term as a
  /// case insensitive substring. Empty: no name filter.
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

/// Response for [ListArchivedProviders].
#[typeshare]
pub type ListArchivedProvidersResponse = Vec<ProviderRecord>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetProvider",
  description = "Get a provider by id",
  request_body(content = GetProvider),
  responses(
    (status = 200, description = "The provider", body = GetProviderResponse),
    (status = 403, description = "Needs provider:list (users only)", body = mogh_error::Serror),
    (status = 404, description = "Failed to find provider with given id (or one the client does not list, or archived without provider:read)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn get_provider() {}

/// Get a provider. Users only (devices are refused), with
/// `provider:list` on it: one the client does not list is the 404
/// of a missing one. An archived provider is served with
/// `provider:read` on it alone, and connection config is redacted
/// without it.
/// Response: [GetProviderResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetProviderResponse)]
#[error(mogh_error::Error)]
pub struct GetProvider {
  /// The provider id
  pub id: ProviderId,
}

/// Response for [GetProvider].
#[typeshare]
pub type GetProviderResponse = ProviderRecord;
