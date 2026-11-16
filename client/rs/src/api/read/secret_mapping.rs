use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::{
    environment::EnvironmentId,
    provider::ProviderId,
    secret_mapping::{
      SecretMappingId, SecretMappingRecord, SecretMappingSortBy,
    },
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
    (status = 200, description = "List of secret mappings", body = [SecretMappingRecord]),
    (status = 400, description = "Too many or too long search terms", body = mogh_error::Serror),
    (status = 403, description = "Users only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_secret_mappings() {}

/// List secret mappings. Users only (devices are refused). Clients
/// see the mappings of the environments they hold `mapping:list` on,
/// and never those of an archived environment,
/// which are served to admins only (as [GetSecretMapping] has it).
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
  /// across pages. Default: [SecretMappingSortBy::Position].
  #[serde(default)]
  pub sort_by: SecretMappingSortBy,
  /// Sort descending (`true`) or ascending (`false`).
  /// Default: the sort column's natural direction
  /// (see [SecretMappingSortBy]).
  pub sort_desc: Option<bool>,
  /// Only list mappings on this provider.
  /// Default: no provider filter.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub provider: Option<ProviderId>,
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
    (status = 403, description = "Not a user client, or no mapping:list on the environment", body = mogh_error::Serror),
    (status = 404, description = "Secret mapping not found (or its environment is archived, to a non admin)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn get_secret_mapping() {}

/// Get a secret mapping. Users only (devices are refused), with
/// `mapping:list` on the mapping's environment (403 otherwise). A
/// mapping of an archived environment is served to admins only: to
/// anyone else it is the 404 of a missing one.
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
