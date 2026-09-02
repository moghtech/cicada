use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::device::{DeviceId, DeviceRecord, DeviceSortBy},
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListDevices",
  description = "List devices.",
  request_body(content = ListDevices),
  responses(
    (status = 200, description = "List of devices", body = ListDevicesResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_devices() {}

/// List devices. Response: [ListDevicesResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListDevicesResponse)]
#[error(mogh_error::Error)]
pub struct ListDevices {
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
    (status = 404, description = "Failed to find device with given id", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn get_device() {}

/// Get a device by id. Response: [DeviceRecord].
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
