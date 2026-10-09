use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::secret_provider::{
    SecretProviderId, SecretProviderRecord, SecretProviderSortBy,
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListSecretProviders",
  description = "List available secret providers.",
  request_body(content = ListSecretProviders),
  responses(
    (status = 200, description = "List of secret providers", body = [SecretProviderRecord]),
    (status = 403, description = "Users only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_secret_providers() {}

/// List secret providers. Users only (devices are refused).
/// Response: [ListSecretProvidersResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListSecretProvidersResponse)]
#[error(mogh_error::Error)]
pub struct ListSecretProviders {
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
  /// Sort the results by this column, so ordering stays accurate
  /// across pages. Default: [SecretProviderSortBy::CreatedAt].
  #[serde(default)]
  pub sort_by: SecretProviderSortBy,
  /// Sort descending (`true`) or ascending (`false`).
  /// Default: the sort column's natural direction
  /// (see [SecretProviderSortBy]).
  pub sort_desc: Option<bool>,
}

/// Response for [ListSecretProviders].
#[typeshare]
pub type ListSecretProvidersResponse = Vec<SecretProviderRecord>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListArchivedSecretProviders",
  description = "List secret providers in the archive.",
  request_body(content = ListArchivedSecretProviders),
  responses(
    (status = 200, description = "List of archived secret providers", body = [SecretProviderRecord]),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_archived_secret_providers() {}

/// List secret providers in the archive (deleted once, not yet
/// restored or fully deleted). Admin only.
/// Response: [ListArchivedSecretProvidersResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListArchivedSecretProvidersResponse)]
#[error(mogh_error::Error)]
pub struct ListArchivedSecretProviders {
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

/// Response for [ListArchivedSecretProviders].
#[typeshare]
pub type ListArchivedSecretProvidersResponse =
  Vec<SecretProviderRecord>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetSecretProvider",
  description = "Get a secret provider by id",
  request_body(content = GetSecretProvider),
  responses(
    (status = 200, description = "The secret provider", body = GetSecretProviderResponse),
    (status = 403, description = "Users only", body = mogh_error::Serror),
    (status = 404, description = "Failed to find secret provider with given id (or it is archived, to a non admin)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn get_secret_provider() {}

/// Get a secret provider. Users only (devices are refused).
/// An archived provider is served to admins only: to anyone else
/// it is the 404 of a missing one.
/// Response: [GetSecretProviderResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetSecretProviderResponse)]
#[error(mogh_error::Error)]
pub struct GetSecretProvider {
  /// The secret provider id
  pub id: SecretProviderId,
}

/// Response for [GetSecretProvider].
#[typeshare]
pub type GetSecretProviderResponse = SecretProviderRecord;
