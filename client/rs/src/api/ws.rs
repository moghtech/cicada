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
//! [prologue](crate::pki_auth_prologue) of `GET /ws`, with the
//! empty body.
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

/// How often Core pings every device websocket. A device treats the
/// connection as dead after a silence timeout (default 50s) that
/// must stay well above this: two missed pings, not a briefly
/// delayed one. The device runtime's silence floor derives from it,
/// so Core's pinger must use this value too.
pub const PING_INTERVAL: std::time::Duration =
  std::time::Duration::from_secs(20);

/// Maximum size of a single websocket message (and of a single
/// frame within it), applied by both ends, ie Core's upgrade config
/// and the device's connector. Anything larger closes the
/// connection, so neither end sends one: a device refuses to send
/// an oversized request in the first place, and Core answers a
/// request whose response would exceed it with a `413` response in
/// its place (the content is too large for the websocket transport,
/// use the http one), so one oversized file never kills the link.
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
/// configured strings (a filesystem by id or name, an environment
/// by id or path); Core resolves them.
#[typeshare]
#[derive(
  Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct MountInfo {
  /// The mounted filesystem (id or name), for filesystem mounts.
  pub filesystem: Option<String>,
  /// The environments (id or path, `app/prod`, in application
  /// order) the mount interpolates with, or serves as an env file /
  /// secret directory. Core subscribes the connection to their
  /// ancestors' changes as well, since they inherit from them.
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
  Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize,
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

/// The most mounts one [WsHello] declares. Core stores the
/// declaration per connection and re-resolves the connection's
/// event subscriptions from it (on connect, on every repeat Hello
/// and periodically), so it stays small: Core caps every
/// declaration it receives with [normalize_mounts]. What it cuts
/// off gets no change events, so a device relying on them keeps
/// its declaration within the caps itself.
pub const MAX_DECLARED_MOUNTS: usize = 256;

/// The most environments one declared [MountInfo] lists, see
/// [MAX_DECLARED_MOUNTS] and [normalize_mount_environments].
pub const MAX_MOUNT_ENVIRONMENTS: usize = 64;

/// Deduplicates and caps a mount declaration, as Core does with
/// every one it receives: each mount's environments go through
/// [normalize_mount_environments], identical mounts collapse into
/// one, and at most [MAX_DECLARED_MOUNTS] remain. The second value
/// is whether anything was cut off (collapsed duplicates don't
/// count), for the caller to warn about: a mount left out of the
/// declaration still works, it just gets no pushed change events
/// (the periodic reconcile sync still covers it) and is not listed
/// on the device.
///
/// Linear in the declaration's size, whatever a peer sends.
pub fn normalize_mounts(
  mounts: Vec<MountInfo>,
) -> (Vec<MountInfo>, bool) {
  let mut truncated = false;
  let mut seen = std::collections::HashSet::new();
  let mut unique = Vec::new();
  for mut mount in mounts {
    truncated |= normalize_mount_environments(&mut mount);
    if seen.contains(&mount) {
      continue;
    }
    if unique.len() == MAX_DECLARED_MOUNTS {
      truncated = true;
      break;
    }
    seen.insert(mount.clone());
    unique.push(mount);
  }
  (unique, truncated)
}

/// Deduplicates a mount's environments (each keeps its first
/// occurrence, in order) and keeps at most
/// [MAX_MOUNT_ENVIRONMENTS] of them, the part of [normalize_mounts]
/// applying to one mount. Returns whether an environment was cut
/// off (a collapsed duplicate does not count): Core subscribes the
/// connection to none of their changes.
pub fn normalize_mount_environments(mount: &mut MountInfo) -> bool {
  let mut environments = Vec::with_capacity(
    mount.environments.len().min(MAX_MOUNT_ENVIRONMENTS),
  );
  let mut seen = std::collections::HashSet::new();
  let mut truncated = false;
  for environment in std::mem::take(&mut mount.environments) {
    if seen.contains(&environment) {
      continue;
    }
    if environments.len() == MAX_MOUNT_ENVIRONMENTS {
      truncated = true;
      break;
    }
    seen.insert(environment.clone());
    environments.push(environment);
  }
  mount.environments = environments;
  truncated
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
  /// Something that can change what any of the device's mounts
  /// are served: a policy write that grants or revokes what the
  /// device's mounts declare (Core sends it only to the devices
  /// whose resolved interest changed), or a change Core could not
  /// narrow down (it then errs on the side of resyncing). Treat
  /// every mount as dirty.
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

#[cfg(test)]
mod tests {
  use super::*;

  fn mount(mountpoint: &str, environments: &[&str]) -> MountInfo {
    MountInfo {
      filesystem: None,
      environments: environments
        .iter()
        .map(|e| e.to_string())
        .collect(),
      kind: MountKind::EnvFile,
      mountpoint: String::from(mountpoint),
      rw: false,
    }
  }

  /// Duplicates collapse without counting as a cut, the mount and
  /// environment caps hold whatever arrives, and order is kept.
  #[test]
  fn normalize_mounts_dedupes_and_caps() {
    let (mounts, truncated) = normalize_mounts(vec![
      mount("/a", &["app/prod", "app", "app/prod"]),
      mount("/b", &["shared"]),
      mount("/a", &["app/prod", "app"]),
    ]);
    assert!(!truncated);
    assert_eq!(
      mounts,
      [mount("/a", &["app/prod", "app"]), mount("/b", &["shared"])]
    );

    // Far over the mount cap, with every mount a duplicate but the
    // first few hundred.
    let many = (0..MAX_DECLARED_MOUNTS + 10)
      .map(|i| mount(&format!("/m{i}"), &["env"]))
      .chain(std::iter::repeat_n(mount("/m0", &["env"]), 10_000))
      .collect();
    let (mounts, truncated) = normalize_mounts(many);
    assert!(truncated);
    assert_eq!(mounts.len(), MAX_DECLARED_MOUNTS);
    assert_eq!(mounts[0], mount("/m0", &["env"]));

    // Exactly at the caps: nothing is cut.
    let environments = (0..MAX_MOUNT_ENVIRONMENTS)
      .map(|i| format!("env-{i}"))
      .collect::<Vec<_>>();
    let at_cap = MountInfo {
      environments: environments.clone(),
      ..mount("/cap", &[])
    };
    let (mounts, truncated) = normalize_mounts(vec![at_cap.clone()]);
    assert!(!truncated);
    assert_eq!(mounts, [at_cap]);

    // One environment over: the first ones are kept.
    let over = MountInfo {
      environments: environments
        .iter()
        .cloned()
        .chain([String::from("one-too-many")])
        .collect(),
      ..mount("/over", &[])
    };
    let (mounts, truncated) = normalize_mounts(vec![over.clone()]);
    assert!(truncated);
    assert_eq!(mounts[0].environments, environments);

    // One mount on its own, the same way: duplicates collapse
    // without counting as a cut, the cap does count.
    let mut deduped = mount("/one", &["a", "b", "a"]);
    assert!(!normalize_mount_environments(&mut deduped));
    assert_eq!(deduped, mount("/one", &["a", "b"]));
    let mut capped = over;
    assert!(normalize_mount_environments(&mut capped));
    assert_eq!(capped.environments, environments);
  }
}
