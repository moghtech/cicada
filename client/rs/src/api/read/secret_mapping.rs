use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::{
    environment::EnvironmentId,
    secret_mapping::{
      SecretMappingId, SecretMappingRecord, SecretMappingSortBy,
    },
    secret_provider::SecretProviderId,
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListSecretMappings",
  description = "List available secret mappings.",
  request_body(content = ListSecretMappings),
  responses(
    (status = 200, description = "List of secret mappings", body = ListSecretMappingsResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_secret_mappings() {}

/// List secret mappings.
/// Response: [ListSecretMappingsResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListSecretMappingsResponse)]
#[error(mogh_error::Error)]
pub struct ListSecretMappings {
  /// Only list entries whose name contains every term as a
  /// case insensitive substring. Empty: no name filter.
  #[serde(default)]
  pub terms: Vec<String>,
  /// Paginate, with `limit` items per page. Default: `30`.
  /// An explicit `0` disables pagination, returning all items.
  pub limit: Option<u32>,
  /// The zero-indexed page to fetch. Default: `0` (the first page).
  pub page: Option<u32>,
  /// Sort the results by this column, so ordering stays accurate
  /// across pages. Default: [SecretMappingSortBy::Position].
  #[serde(default)]
  pub sort_by: SecretMappingSortBy,
  /// Sort descending (`true`) or ascending (`false`).
  /// Default: the sort column's natural direction
  /// (see [SecretMappingSortBy]).
  pub sort_desc: Option<bool>,
  /// Only list mappings on this secret provider.
  /// Default: no provider filter.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub provider: Option<SecretProviderId>,
  /// Only list mappings serving this environment, in fallback
  /// chain order. Default: no environment filter.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub environment: Option<EnvironmentId>,
}

/// Response for [ListSecretMappings].
#[typeshare]
pub type ListSecretMappingsResponse = Vec<SecretMappingRecord>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetSecretMapping",
  description = "Get a secret mapping by id",
  request_body(content = GetSecretMapping),
  responses(
    (status = 200, description = "The secret mapping", body = GetSecretMappingResponse),
    (status = 404, description = "Secret mapping not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn get_secret_mapping() {}

/// Get a secret mapping.
/// Response: [GetSecretMappingResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetSecretMappingResponse)]
#[error(mogh_error::Error)]
pub struct GetSecretMapping {
  /// The secret mapping id
  pub id: SecretMappingId,
}

/// Response for [GetSecretMapping].
#[typeshare]
pub type GetSecretMappingResponse = SecretMappingRecord;
