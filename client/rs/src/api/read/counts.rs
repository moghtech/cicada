use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::api::read::CicadaReadRequest;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetCounts",
  description = "Get counts of active resources",
  request_body(content = GetCounts),
  responses(
    (status = 200, description = "The resource counts", body = GetCountsResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn get_counts() {}

/// Get counts of active (non archived) resources, for dashboards;
/// cheaper than listing. The filesystem count only includes
/// filesystems the client's policies grant.
/// Response: [GetCountsResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetCountsResponse)]
#[error(mogh_error::Error)]
pub struct GetCounts {}

/// Response for [GetCounts].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct GetCountsResponse {
  /// Active filesystems the client can access.
  pub filesystems: u32,
  /// Active secret environments.
  pub environments: u32,
  /// Active secrets.
  pub secrets: u32,
  /// Active secret providers.
  pub secret_providers: u32,
  /// The number of secret mappings
  pub secret_mappings: u32,
  /// Active filesystem providers.
  pub filesystem_providers: u32,
  /// Active encryption keys.
  pub encryption_keys: u32,
  /// Active key providers.
  pub key_providers: u32,
}
