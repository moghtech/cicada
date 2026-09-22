//! Wire protocol for the device websocket (`GET /ws`).
//!
//! Devices (periphery) hold one websocket to Core and, by
//! default, tunnel their read / write requests over it as
//! correlated frames in place of the HTTP `/read` and `/write`
//! endpoints (which stay valid for device clients). Core pushes
//! change notifications and commands over the same socket.
//!
//! The upgrade request authenticates exactly like an HTTP request:
//! the Noise signature headers over the
//! [prologue](crate::pki_auth_prologue) of `GET /ws`.
//!
//! Frames are JSON text messages. [DeviceWsFrame::Read] /
//! [DeviceWsFrame::Write] carry the same `{ "type": .., "params":
//! .. }` bodies the HTTP api takes, and [WsResponse] carries the
//! same success / error JSON bodies it returns, alongside the HTTP
//! status code.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use typeshare::typeshare;

use crate::entities::{
  device::DeviceId, environment::EnvironmentId,
  filesystem::FilesystemId,
};

/// Version of the device websocket protocol. Core closes the
/// socket with code [WS_CLOSE_PROTOCOL_MISMATCH] when the device's
/// [WsHello] carries a different one.
pub const WS_PROTOCOL: u32 = 1;

/// Application close code sent when the [WsHello] protocol version
/// is not the one core speaks.
pub const WS_CLOSE_PROTOCOL_MISMATCH: u16 = 4001;

/// Core accepts repeat [WsHello]s (a device refreshing its mount
/// declaration) at most this often, dropping the rest silently:
/// each one costs policy and reference resolution. A device
/// re-declaring several times in a row (an application loading its
/// config files one after the other) coalesces them and waits this
/// long between sends.
pub const HELLO_THROTTLE: std::time::Duration =
  std::time::Duration::from_secs(5);

/// Maximum size of a single websocket message (and of a single
/// frame within it), applied by both ends, ie Core's upgrade config
/// and the device's connector. Anything larger closes the
/// connection, so a device never lets one oversized request kill
/// the link. It refuses to send it in the first place.
///
/// Deliberately generous (the HTTP api caps bodies far lower); it
/// is a backstop against a single frame exhausting memory, not a
/// content policy.
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

/// Frames sent by the device to Core. The first frame after the
/// upgrade must be [Hello](Self::Hello).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "msg", content = "body")]
pub enum DeviceWsFrame {
  Hello(WsHello),
  Read(WsRequest),
  Write(WsRequest),
}

/// Frames sent by Core to the device.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "msg", content = "body")]
pub enum CoreWsFrame {
  /// Acknowledges [WsHello]; the session is ready for requests.
  Welcome(WsWelcome),
  /// Answers one [WsRequest] by correlation id.
  Response(WsResponse),
  /// Change notifications; carries no content — the device reacts
  /// by syncing (reading) over this same socket.
  Event(WsEvents),
  /// An operator-initiated command, delivered best-effort.
  Command(WsCommand),
  /// Courtesy notice that Core is about to close the connection
  /// (device disabled / deleted, superseded by a newer connection,
  /// shutdown).
  Kick(WsKick),
}

/// First frame on the socket, from the device: protocol handshake
/// plus the mount declaration Core uses to filter [ChangeEvent]s
/// and to surface the device's mounts to operators.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsHello {
  /// [WS_PROTOCOL] the device speaks. Mismatch closes the socket.
  pub protocol: u32,
  /// The connecting agent's version, for visibility. For
  /// Periphery (no `agent`) it is the periphery version, and skew
  /// against Core warns (core / periphery release in lockstep).
  pub version: String,
  /// Which agent holds the connection: `None` is Periphery (older
  /// peripheries send nothing), `cicada_loader` an application
  /// loading its configuration in-process. A named agent's
  /// `version` is its crate version, which does not track Core's
  /// release, so it is reported, not compared.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub agent: Option<String>,
  /// The device's configured mounts, resolved by Core to the
  /// filesystems / environments this connection subscribes to.
  #[serde(default)]
  pub mounts: Vec<MountInfo>,
}

/// Core's answer to [WsHello].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsWelcome {
  /// [WS_PROTOCOL] core speaks.
  pub protocol: u32,
  /// The core version.
  pub version: String,
  /// The authenticated device's id.
  pub device_id: DeviceId,
}

/// One tunneled api request. `request` is the exact HTTP body:
/// `{ "type": "GetNode", "params": { .. } }`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsRequest {
  /// Correlation id, unique among the connection's in-flight
  /// requests; echoed back on the [WsResponse].
  pub id: u64,
  /// The `{ type, params }` request body.
  pub request: Value,
  /// The W3C `traceparent` of the span the device issued the
  /// request under, when the device exports traces (see
  /// `mogh_logger::current_traceparent`): Core parents its request
  /// span under it, so both ends land in one trace. Optional on
  /// the wire, older peers send none.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub traceparent: Option<String>,
}

/// The answer to one [WsRequest]. `status` / `body` mirror the
/// HTTP response exactly: 2xx with the response JSON, or an error
/// status with the standard `{ "error": .., "trace": [..] }` body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsResponse {
  /// The [WsRequest::id] this answers.
  pub id: u64,
  /// The HTTP status code the request would have returned.
  pub status: u16,
  /// The response (or error) JSON body.
  pub body: Value,
}

/// A batch of change notifications, coalesced and deduplicated
/// per connection. Delivery is best-effort — devices bound
/// staleness with a periodic reconcile sync.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsEvents {
  pub events: Vec<ChangeEvent>,
}

/// See [CoreWsFrame::Command].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsCommand {
  pub command: DeviceCommand,
}

/// See [CoreWsFrame::Kick].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsKick {
  pub reason: String,
}

/// A device mount declared in [WsHello]. References are the raw
/// configured strings (id or name); Core resolves them.
#[typeshare]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct MountInfo {
  /// The mounted filesystem (id or name), for filesystem mounts.
  pub filesystem: Option<String>,
  /// The environments (id or name, in application order) the
  /// mount interpolates with, or serves as an env file / secret
  /// directory.
  #[serde(default)]
  pub environments: Vec<String>,
  /// How the mount serves its content.
  pub kind: MountKind,
  /// Absolute path of the mountpoint on the device.
  pub mountpoint: String,
  /// Whether the mount pushes local changes back to Core.
  pub rw: bool,
}

/// The kind of a device mount.
#[typeshare]
#[derive(
  Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum MountKind {
  /// Filesystem synced into a tmpfs.
  Tmpfs,
  /// Filesystem served through FUSE, reading on demand.
  Fuse,
  /// Environments exported as a .env file.
  EnvFile,
  /// Environments exported as a directory holding one file per
  /// secret.
  SecretDir,
  /// Content an application holds in memory through
  /// `cicada_loader`: an interpolated file (`mountpoint` is its
  /// cicada path, `filesystem/path`), or a stack of environments
  /// loaded as an env file (`filesystem` None, `mountpoint`
  /// `.env`). Nothing is written to disk.
  Loader,
}

/// An invalidation pushed to subscribed devices: something that
/// can alter served content changed. Carries no content and no
/// detail beyond the containing resource — the device re-syncs
/// through its normal (change-gated) read path.
#[typeshare]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(tag = "type", content = "params")]
pub enum ChangeEvent {
  /// The filesystem's config or nodes changed.
  FilesystemChanged { id: FilesystemId },
  /// The environments' secret material changed (secrets,
  /// mappings, providers). An empty `ids` means the affected
  /// environments could not be narrowed down — treat every
  /// environment-dependent mount as dirty. Devices may treat any
  /// environments event as coarse (periphery does): syncs are
  /// change-gated, so a spurious wake is cheap, and the ids are
  /// informational.
  EnvironmentsChanged { ids: Vec<EnvironmentId> },
  /// A broad change (policies, groups) that can alter what the
  /// device is permitted to see anywhere: treat every mount as
  /// dirty.
  AllChanged,
}

/// A command an operator sends to a connected device
/// ([SendDeviceCommand](crate::api::write::SendDeviceCommand)).
#[typeshare]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(tag = "type", content = "params")]
pub enum DeviceCommand {
  /// Sync every mount now, bypassing change detection gates.
  ForceSync {},
  /// Rotate the device's key pair now: the periphery generates a
  /// new pair, registers its public key ([AddDevicePublicKey]),
  /// switches to it, and retires every other key of the device
  /// ([RetireOtherDevicePublicKeys]). Skipped (logged) by a
  /// periphery whose private key is not a writable file.
  ///
  /// [AddDevicePublicKey]: crate::api::write::AddDevicePublicKey
  /// [RetireOtherDevicePublicKeys]: crate::api::write::RetireOtherDevicePublicKeys
  RotateKey {},
}
