use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::api::ws::MountInfo;
use crate::entities::{Iso8601Timestamp, U64};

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
  /// key before retiring the old one), or when a user staged a
  /// replacement key. None: the device was created without a key
  /// and awaits a recovery key, which gives it its first.
  pub public_keys: Vec<DevicePublicKey>,
  /// How long each public key authenticates, in seconds (at least
  /// an hour), counted from the later of the key's creation and
  /// the last change of this value: a change never expires a key
  /// at once, and gives an expired one a fresh lifetime. A key
  /// past it is refused (403), so the periphery rotates before
  /// then (once a third of the lifetime is left) and a device that
  /// could not needs a recovery key. 0: keys never expire.
  #[serde(default)]
  pub key_max_age_secs: U64,
  /// Ephemeral devices: Core deletes the device once it has been
  /// gone (no websocket, no signed request) for this long, in
  /// seconds (at least ten minutes: longer than a healthy device's
  /// longest reconnect gap), counted from the latest of its last
  /// sign of life (see `last_seen_at`, its creation before any),
  /// the newest of its keys, and Core's own start. A disabled
  /// device is kept whatever its window: disabling it holds it. So
  /// is a device without a key, which was never there: its window
  /// counts from its first key. For the pods of a cluster,
  /// onboarded with a new key each: nothing comes back for one. 0:
  /// kept however long it is gone. A device onboarding with an
  /// onboarding key gets the key's
  /// `device_delete_after_disconnect_secs`.
  #[serde(default)]
  pub delete_after_disconnect_secs: U64,
  /// Whether device is enabled.
  /// Disabled devices cannot access any files.
  pub enabled: bool,
  /// The groups to which this device belongs. They grant the access
  /// of the enabled policies naming them, and read access to the
  /// environment and the filesystem named like each of them
  /// (implied group access).
  pub groups: Vec<String>,
  /// Whether the device's websocket is currently connected to
  /// this Core. Live state, not persisted.
  #[serde(default)]
  pub connected: bool,
  /// The version the connected device's agent reported (the
  /// periphery version, or the `agent`'s crate version).
  /// Live state, not persisted.
  #[serde(default)]
  pub periphery_version: Option<String>,
  /// Which agent holds the connection: `None` is Periphery,
  /// `cicada_loader` an application loading its configuration
  /// in-process. Live state, not persisted.
  #[serde(default)]
  pub agent: Option<String>,
  /// The mounts the connected device declared.
  /// Live state, not persisted.
  #[serde(default)]
  pub mounts: Vec<MountInfo>,
  /// When the device was last seen. With a websocket, its last
  /// inbound frame (flushed periodically while connected and at
  /// connect / disconnect); without one, its latest signed http
  /// request (throttled).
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
  /// Strips what `device:read` serves: the public keys. The rest
  /// (name, status, groups, mounts, settings) is what `device:list`
  /// shows. New fields must be classified here deliberately.
  pub fn redact_keys(&mut self) {
    self.public_keys.clear();
  }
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
  /// [last seen](DeviceRecord::last_seen_at) (most recent first,
  /// never seen last).
  Connected,
  /// Sort by creation time, newest first.
  CreatedAt,
  /// Sort by last update time, most recent first.
  UpdatedAt,
}

/// The start of Core's 403 message for a device key past its
/// [max age](DeviceRecord::key_max_age_secs). A periphery tells it
/// apart from the other 403 (a disabled device) by this text, to
/// try its recovery key: Core's message must keep starting with it.
pub const DEVICE_KEY_EXPIRED: &str = "Device public key expired";

/// Core's 403 message for a disabled device. With
/// [DEVICE_KEY_EXPIRED] and [DEVICE_ADDRESS_NOT_ALLOWED] the texts
/// Core refuses a device itself with, whatever it asked for. A
/// device tells them from the 403 of a request for something it may
/// not read, which says nothing of the device: Core's messages must
/// keep these texts.
pub const DEVICE_DISABLED: &str = "Device is disabled";

/// In Core's 403 message for a device outside its CIDR whitelist,
/// see [DEVICE_DISABLED].
pub const DEVICE_ADDRESS_NOT_ALLOWED: &str =
  "Device is not allowed from this address";

/// One of a device's public keys, see [DeviceRecord::public_keys].
#[typeshare]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct DevicePublicKey {
  /// The public key (SPKI, base64: the form the onboarding key and
  /// device pages show, and the one signed requests resolve to).
  pub public_key: String,
  /// The fingerprint of the ML-DSA-65 key that goes with
  /// `public_key`, when the key is enrolled: registered as
  /// `<public key>.<fingerprint>`, or by its first request signed
  /// with both keys. Core then takes the key's requests signed with
  /// both keys alone (`signed_request_post_quantum_signatures`),
  /// never one signed with another ML-DSA-65 key. Null for a key
  /// which is not enrolled. A write naming the key without its
  /// fingerprint keeps it; to change it, set another key first, then
  /// this one again. Where Core takes enrolled keys only
  /// (`signed_request_post_quantum_signatures = "required"`), a write
  /// leaving a key without one is refused (400).
  #[serde(default)]
  pub post_quantum: Option<String>,
  /// When the key was added to the device, as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub created_at: Iso8601Timestamp,
  /// When the key stops authenticating: the device's
  /// [DeviceRecord::key_max_age_secs] after the later of
  /// `created_at` and the last change of that value, or null when
  /// the device's keys never expire.
  #[serde(default)]
  #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
  pub expires_at: Option<Iso8601Timestamp>,
}
