use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::api::ws::MountInfo;
use crate::entities::Iso8601Timestamp;

#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct DeviceRecord {
  /// The unique Device id
  pub id: DeviceId,
  /// The name of the Device
  pub name: String,
  /// The device public keys. A request signed by any of them
  /// authenticates as this device. More than one exists while a
  /// key rotation is in flight (the periphery registers its new
  /// key before retiring the old one), or when an admin staged a
  /// replacement key.
  pub public_keys: Vec<DevicePublicKey>,
  /// Whether device is enabled.
  /// Disabled devices cannot access any files.
  pub enabled: bool,
  /// The groups to which this device belongs.
  pub groups: Vec<String>,
  /// Whether the device's websocket is currently connected to
  /// this Core. Live state, not persisted.
  #[serde(default)]
  pub connected: bool,
  /// The periphery version the connected device reported.
  /// Live state, not persisted.
  #[serde(default)]
  pub periphery_version: Option<String>,
  /// The mounts the connected device declared.
  /// Live state, not persisted.
  #[serde(default)]
  pub mounts: Vec<MountInfo>,
  /// When the device last had a live connection (last inbound
  /// frame; flushed periodically while connected).
  #[serde(default)]
  #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
  pub last_seen_at: Option<Iso8601Timestamp>,
  /// Source ip whitelist: CIDR ranges (`10.0.0.0/8`) or bare ips
  /// from which this device's requests are accepted.
  /// Empty means all ips allowed.
  #[serde(default)]
  pub cidr_whitelist: Vec<String>,
  /// Created at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub created_at: Iso8601Timestamp,
  /// Updated at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub updated_at: Iso8601Timestamp,
}

impl DeviceRecord {
  pub fn sanitize(&mut self) {}
}

#[typeshare(serialized_as = "string")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct DeviceId(pub String);

crate::resource_id!(DeviceId, "dev");

/// The sortable [crate::api::read::ListDevices] columns. The
/// serialized variant names double as the UI table's column ids.
#[typeshare]
#[derive(
  Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum DeviceSortBy {
  /// Sort by name (case insensitive), A to Z. Default.
  #[default]
  Name,
  /// Sort by enabled, enabled devices first.
  Enabled,
  /// Sort by live connection, connected devices first, then by
  /// last seen (most recent first, never connected last).
  Connected,
  /// Sort by creation time, newest first.
  CreatedAt,
  /// Sort by last update time, most recent first.
  UpdatedAt,
}

/// One of a device's public keys, see [DeviceRecord::public_keys].
#[typeshare]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct DevicePublicKey {
  /// The public key (SPKI, base64: the form the onboarding key and
  /// device pages show, and the one signed requests resolve to).
  pub public_key: String,
  /// When the key was added to the device, as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub created_at: Iso8601Timestamp,
}
