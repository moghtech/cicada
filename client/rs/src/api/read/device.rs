use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::{
    I64, Iso8601Timestamp,
    device::{DeviceId, DeviceRecord, DeviceSortBy},
    hook_run::{HookRunRecord, HookRunSortBy},
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListDevices",
  description = "List devices.",
  request_body(content = ListDevices),
  responses(
    (status = 200, description = "List of devices", body = [DeviceRecord]),
    (status = 400, description = "Too many or too long search terms or group filters", body = mogh_error::Serror),
    (status = 403, description = "Needs device:list", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_devices() {}

/// List the devices within the caller's managed groups. Needs
/// `device:list`, and lists the devices it reaches. Their public
/// keys come only where `device:read` reaches the device: cleared
/// otherwise.
/// Response: [ListDevicesResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListDevicesResponse)]
#[error(mogh_error::Error)]
pub struct ListDevices {
  /// Only list entries whose name contains every term as a
  /// case insensitive substring. Empty: no name filter.
  /// At most 10 terms of at most 256 characters each: more is a
  /// 400.
  #[serde(default)]
  pub terms: Vec<String>,
  /// Only list the devices in at least one of these groups. Empty:
  /// no group filter. At most 100 groups of at most 256 characters
  /// each: more is a 400.
  #[serde(default)]
  pub groups: Vec<String>,
  /// Paginate, with `limit` items per page. Default: `30`.
  /// An explicit `0` disables pagination, returning all items.
  pub limit: Option<u32>,
  /// The zero-indexed page to fetch. Default: `0` (the first page).
  pub page: Option<u32>,
  /// Sort the results by this column, so ordering stays accurate
  /// across pages. Default: [DeviceSortBy::Name].
  #[serde(default)]
  pub sort_by: DeviceSortBy,
  /// Sort descending (`true`) or ascending (`false`).
  /// Default: the sort column's natural direction
  /// (see [DeviceSortBy]).
  pub sort_desc: Option<bool>,
}

/// Response for [ListDevices].
#[typeshare]
pub type ListDevicesResponse = Vec<DeviceRecord>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetDevice",
  description = "Get a device by id.",
  request_body(content = GetDevice),
  responses(
    (status = 200, description = "The device", body = GetDeviceResponse),
    (status = 403, description = "Needs device:list on the device", body = mogh_error::Serror),
    (status = 404, description = "Failed to find device with given id", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn get_device() {}

/// Get a device by id. Needs `device:list` on the device (within
/// the caller's managed groups). The public keys come only with
/// `device:read` on it: cleared otherwise.
/// Response: [DeviceRecord].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetDeviceResponse)]
#[error(mogh_error::Error)]
pub struct GetDevice {
  /// The device id
  pub id: DeviceId,
}

/// Response for [GetDevice].
#[typeshare]
pub type GetDeviceResponse = DeviceRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetDevicePublicKeyInfo",
  description = "The public key the calling device signed the request with, and its age",
  request_body(content = GetDevicePublicKeyInfo),
  responses(
    (status = 200, description = "The key info", body = GetDevicePublicKeyInfoResponse),
    (status = 403, description = "Not a device client", body = mogh_error::Serror),
    (status = 404, description = "The key is no longer on the device", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn get_device_public_key_info() {}

/// The public key the calling device signed this request with (a
/// websocket-tunneled request: the key its session was admitted
/// under), and when it was added to the device. A periphery's
/// `key_rotation_interval` counts from here. Device clients only,
/// no id is taken. Response: [GetDevicePublicKeyInfoResponse].
#[typeshare]
#[derive(Debug, Clone, Default, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetDevicePublicKeyInfoResponse)]
#[error(mogh_error::Error)]
pub struct GetDevicePublicKeyInfo {}

/// Response for [GetDevicePublicKeyInfo].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct GetDevicePublicKeyInfoResponse {
  /// The public key the request was signed with.
  pub public_key: String,
  /// The fingerprint of the key's ML-DSA-65 key, when the key is
  /// enrolled (see
  /// [DevicePublicKey::post_quantum](crate::entities::device::DevicePublicKey::post_quantum)).
  #[serde(default)]
  pub post_quantum: Option<String>,
  /// When the key was added to the device.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub created_at: Iso8601Timestamp,
  /// Seconds since `created_at`, by Core's clock
  pub age_seconds: I64,
  /// The device's `key_max_age_secs`, 0 when its keys never
  /// expire. The key's lifetime counts from the later of its
  /// creation and the last change of this, see `expires_in_seconds`.
  pub max_age_seconds: I64,
  /// When the key stops authenticating, or null when it never does.
  #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
  pub expires_at: Option<Iso8601Timestamp>,
  /// Seconds until `expires_at` by Core's clock (0 once past), or
  /// null when the key never expires. A periphery rotates once this
  /// is down to a third of `max_age_seconds`.
  pub expires_in_seconds: Option<I64>,
}

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListHookRuns",
  description = "List the change hook runs a device reported.",
  request_body(content = ListHookRuns),
  responses(
    (status = 200, description = "List of hook runs", body = [HookRunRecord]),
    (status = 400, description = "Too many or too long search terms", body = mogh_error::Serror),
    (status = 403, description = "Needs device:read on the device", body = mogh_error::Serror),
    (status = 404, description = "Failed to find device with given id", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_hook_runs() {}

/// List the change hook runs a device reported, most recent first:
/// each attempt with its trigger, the changed mounts, its duration,
/// what the action reported and what it failed with. Needs
/// `device:read` on the device (within the caller's managed
/// groups), like its keys. The log is pruned to the Core config's
/// `device_log_retention_cap` / `device_log_retention_days`.
/// Response: [ListHookRunsResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListHookRunsResponse)]
#[error(mogh_error::Error)]
pub struct ListHookRuns {
  /// The device id
  pub device: DeviceId,
  /// Only list failed runs (`true`) or successful ones (`false`).
  /// Unset: both.
  pub failed: Option<bool>,
  /// Only list runs whose hook, action, mounts, error or output
  /// contains every term as a case insensitive substring.
  /// Empty: no term filter.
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
  /// across pages. Default: [HookRunSortBy::CreatedAt].
  #[serde(default)]
  pub sort_by: HookRunSortBy,
  /// Sort descending (`true`) or ascending (`false`).
  /// Default: the sort column's natural direction
  /// (see [HookRunSortBy]).
  pub sort_desc: Option<bool>,
}

/// Response for [ListHookRuns].
#[typeshare]
pub type ListHookRunsResponse = Vec<HookRunRecord>;
