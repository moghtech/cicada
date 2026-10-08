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
    (status = 403, description = "Users only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn get_counts() {}

/// Get counts of active (non archived) resources, for dashboards;
/// cheaper than listing. Users only (devices are refused). The
/// filesystem, file, environment, secret and mapping counts only
/// cover what the client's policies grant. The access counts
/// (users, devices, ...) are admin only: null for everyone else.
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
  /// Active files (not folders) across the filesystems the client
  /// can access.
  ///
  /// Archived files, files under an archived folder
  /// and everything in an archived filesystem are left out.
  pub files: u32,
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
  /// The access control counts. Admin only: null for other clients.
  pub access: Option<AccessCounts>,
}

/// The access control counts of [GetCountsResponse], an admin
/// only surface.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AccessCounts {
  /// All users.
  pub users: u32,
  /// Users with `enabled` set (able to log in).
  pub enabled_users: u32,
  /// All devices.
  pub devices: u32,
  /// Devices with `enabled` set.
  pub enabled_devices: u32,
  /// Devices with a live websocket connection to this Core.
  pub connected_devices: u32,
  /// Onboarding keys, expired ones included.
  pub onboarding_keys: u32,
  /// All policies.
  pub policies: u32,
  /// Policies with `enabled` set.
  pub enabled_policies: u32,
  /// Api keys across all users.
  pub api_keys: u32,
  /// Signing keys across all users.
  #[serde(default)]
  pub signing_keys: u32,
}
