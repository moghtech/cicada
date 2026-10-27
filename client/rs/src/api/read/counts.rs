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
    (status = 403, description = "Needs count:read (users only)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn get_counts() {}

/// Get counts of active (non archived) resources, for dashboards;
/// cheaper than listing. Needs `count:read`, users only (devices
/// are refused). Each count covers what the client's listings show
/// it: the filesystems of `filesystem:list` and their files of
/// `file:list`, the environments of `environment:list` and their
/// secrets and mappings of `secret:list` / `mapping:list`, the
/// providers and keys of their `list`. The access counts follow the identity capabilities
/// and `policy:read` the same way.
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
  /// The number of secret mappings
  pub secret_mappings: u32,
  /// Active providers.
  pub providers: u32,
  /// Active encryption keys.
  pub encryption_keys: u32,
  /// The access control counts. Null for a client seeing no users,
  /// devices, onboarding keys or policies.
  pub access: Option<AccessCounts>,
}

/// The access control counts of [GetCountsResponse], each family
/// within what its listing shows the client (0 for one it sees
/// none of): the users of `user:read`, the devices and onboarding
/// keys of their capabilities, the policies of `policy:read`, the
/// api and signing keys of `user:credential`.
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
  /// Policies, within the groups `policy:read` reaches.
  pub policies: u32,
  /// Policies with `enabled` set.
  pub enabled_policies: u32,
  /// Api keys across all users.
  pub api_keys: u32,
  /// Signing keys across all users.
  #[serde(default)]
  pub signing_keys: u32,
}
