//! Wire protocol for the device websocket (`GET /ws`).
//!
//! Devices (periphery) hold one websocket to Core and, by
//! default, tunnel their read / write requests over it as
//! correlated frames in place of the HTTP `/read` and `/write`
//! endpoints (which stay valid for device clients). Core pushes
//! change notifications and commands over the same socket.
//!
//! The upgrade request authenticates exactly like an HTTP request:
//! the [signature headers](crate::signed_request_headers) over
//! `GET /ws`, with the empty body.
//!
//! Frames are JSON text messages. [DeviceWsFrame::Read] /
//! [DeviceWsFrame::Write] carry the same `{ "type": .., "params":
//! .. }` bodies the HTTP api takes, and [WsResponse] carries the
//! same success / error JSON bodies it returns, alongside the HTTP
//! status code. Both are carried as JSON text
//! ([RawValue]): neither end builds a JSON tree of a request or a
//! response on its way through, whose nodes cost many times the
//! text (32 bytes for each element of an array of small numbers,
//! the shape of a file's bytes).

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use typeshare::typeshare;

use crate::entities::{
  device::DeviceId, environment::EnvironmentId,
  filesystem::FilesystemId,
};

/// Version of the device websocket protocol. Core closes the
/// socket with code [WS_CLOSE_PROTOCOL_MISMATCH] when the device's
/// [WsHello] carries a different one.
///
/// Bumped for a breaking change only. Additions are not breaking,
/// as devices may be older than Core (an application on a pinned
/// `cicada_loader`): a new optional field (older peers send none,
/// and ignore one they don't know), and a new [ChangeEvent],
/// [DeviceCommand] or [CoreWsFrame] kind, which a device that
/// doesn't know it warns about and skips, an unknown change event
/// taken for [ChangeEvent::AllChanged] (it resyncs everything
/// rather than miss a change), the known events of its batch kept.
pub const WS_PROTOCOL: u32 = 1;

/// Application close code sent when the [WsHello] protocol version
/// is not the one core speaks.
pub const WS_CLOSE_PROTOCOL_MISMATCH: u16 = 4001;

/// The [WsKick] reason when the public key the connection was
/// admitted under is no longer one of the device's (a rotation
/// retired it, or an UpdateDevice replaced it). Core kicks with
/// exactly this text, and the device runtime matches it to
/// reconnect at once, signing with a current key.
pub const KICK_KEY_REMOVED: &str = "device public key removed";

/// The [WsKick] reason when a newer connection of the same device
/// took over (newest wins). Core kicks with exactly this text, and
/// the device runtime matches it to warn about two instances sharing
/// one private key.
pub const KICK_SUPERSEDED: &str = "superseded by a newer connection";

/// Core applies repeat [WsHello]s (a device refreshing its mount
/// declaration) at most this often, as each one costs policy and
/// reference resolution: one which arrives sooner waits until then,
/// replaced by any newer one meanwhile (the latest declaration
/// wins), so a declaration is delayed by it, never dropped. Core
/// acknowledges each Hello it applies ([WsWelcome::hello_seq]). A
/// device re-declaring several times in a row (an application
/// loading its config files one after the other) coalesces them and
/// waits this long between sends.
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
/// frame within it), applied by both ends to what they receive, ie
/// Core's upgrade config and the device's connector. Anything larger
/// closes the connection, so neither end sends one: the device's
/// client refuses a request whose message would exceed it
/// ([RequestTooLarge](crate::RequestTooLarge), nothing sent, the
/// connection untouched), and Core answers a request whose response
/// would exceed it with a `413` response in its place (the content
/// is too large for the websocket transport, use the http one), so
/// one oversized file never kills the link.
///
/// Deliberately generous (the HTTP api caps bodies far lower); it
/// is a backstop against a single frame exhausting memory, not a
/// content policy.
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

/// Frames sent by the device to Core. The first frame after the
/// upgrade must be [Hello](Self::Hello).
///
/// A receiver parses them with [DeviceWsFrame::from_text], not the
/// derived `Deserialize`: given a `body` before its `msg`, serde's
/// derive buffers the whole body as a tree until it knows the
/// variant.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "msg", content = "body")]
pub enum DeviceWsFrame {
  Hello(WsHello),
  Read(WsRequest),
  Write(WsRequest),
  /// Answers one [CoreWsFrame::Request] by correlation id. Only
  /// ever sent for a request received, so an older Core (which
  /// sends none) never sees one.
  Response(WsResponse),
}

impl DeviceWsFrame {
  /// Parses a frame from its text message, whatever the order of
  /// its `msg` and `body`, holding no more than the text: the body
  /// is read raw first, then parsed as the variant `msg` names (a
  /// request's `{ type, params }` stays text, see
  /// [WsRequest::request]).
  pub fn from_text(text: &str) -> serde_json::Result<DeviceWsFrame> {
    #[derive(Deserialize)]
    enum Msg {
      Hello,
      Read,
      Write,
      Response,
    }
    #[derive(Deserialize)]
    struct Frame<'a> {
      msg: Msg,
      #[serde(borrow)]
      body: &'a RawValue,
    }
    let Frame { msg, body } = serde_json::from_str(text)?;
    let body = body.get();
    Ok(match msg {
      Msg::Hello => DeviceWsFrame::Hello(serde_json::from_str(body)?),
      Msg::Read => DeviceWsFrame::Read(serde_json::from_str(body)?),
      Msg::Write => DeviceWsFrame::Write(serde_json::from_str(body)?),
      Msg::Response => {
        DeviceWsFrame::Response(serde_json::from_str(body)?)
      }
    })
  }
}

/// Frames sent by Core to the device.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "msg", content = "body")]
pub enum CoreWsFrame {
  /// Acknowledges [WsHello]: the first one (the session is ready
  /// for requests), and each repeat Hello Core applied which carries
  /// a `seq` ([WsWelcome::hello_seq]).
  Welcome(WsWelcome),
  /// Answers one [WsRequest] by correlation id.
  Response(WsResponse),
  /// Change notifications; carries no content — the device reacts
  /// by syncing (reading) over this same socket.
  Event(WsEvents),
  /// An operator-initiated command, delivered best-effort.
  Command(WsCommand),
  /// A request of Core's own, answered by a
  /// [DeviceWsFrame::Response] with the same id: the reverse of the
  /// device's [Read](DeviceWsFrame::Read) /
  /// [Write](DeviceWsFrame::Write). The body is a [CoreRequest] as
  /// `{ type, params }` text. A device which doesn't know the frame
  /// (older than it) or the request kind answers nothing or `404`,
  /// and Core's wait times out or fails: send only to devices whose
  /// version carries the kind.
  Request(WsRequest),
  /// Courtesy notice that Core is about to close the connection
  /// (device disabled / deleted, superseded by a newer connection,
  /// shutdown), which it then closes with a normal close (code
  /// 1000).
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
  /// Periphery (no `agent`) it is the periphery version. Core
  /// gives a warning when this version is not on the release line
  /// (`major.minor`) of the Core version.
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
  /// The device's number for this declaration, counting up on the
  /// connection (the connect Hello's first): Core answers the Hello
  /// it applies with a [WsWelcome] carrying it, so the device knows
  /// which declaration Core holds. Optional on the wire: older
  /// devices send none, and get no Welcome for a repeat Hello.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub seq: Option<u64>,
}

/// Core's answer to [WsHello]: to the first one, and to each repeat
/// Hello it applied which carries a `seq`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsWelcome {
  /// [WS_PROTOCOL] core speaks.
  pub protocol: u32,
  /// The core version.
  pub version: String,
  /// The authenticated device's id.
  pub device_id: DeviceId,
  /// The `seq` of the [WsHello] whose mount declaration Core applied
  /// (the connection gets the change events of its mounts from
  /// there). In the first Welcome when the connect Hello carried
  /// one, which tells the device this Core acknowledges its repeat
  /// Hellos: absent, it does not (an older Core), and a device can't
  /// tell a declaration Core dropped (it spaces them by
  /// [HELLO_THROTTLE] instead).
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub hello_seq: Option<u64>,
}

/// One tunneled api request. `request` is the exact HTTP body:
/// `{ "type": "GetNode", "params": { .. } }`.
#[derive(Clone, Serialize, Deserialize)]
pub struct WsRequest {
  /// Correlation id, unique among the connection's in-flight
  /// requests; echoed back on the [WsResponse].
  pub id: u64,
  /// The `{ type, params }` request body, as its JSON text: it is
  /// parsed once, into the request type, by Core (see
  /// [WsRequest::new] for the device's side).
  pub request: Box<RawValue>,
  /// The W3C `traceparent` of the span the device issued the
  /// request under, when the device exports traces (see
  /// `mogh_logger::current_traceparent`): Core parents its request
  /// span under it, so both ends land in one trace. Optional on
  /// the wire, older peers send none.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub traceparent: Option<String>,
}

crate::redact::debug_redacting!(WsRequest {
  id,
  request: secret,
  traceparent,
});

impl WsRequest {
  /// The request of `req_type` with `params`, its body serialized
  /// straight to text (`type` first, as Core's parse reads it best).
  pub fn new(
    id: u64,
    req_type: &str,
    params: impl Serialize,
    traceparent: Option<String>,
  ) -> serde_json::Result<WsRequest> {
    Ok(WsRequest {
      id,
      request: serde_json::value::to_raw_value(
        &crate::api::RequestBody {
          r#type: req_type,
          params,
        },
      )?,
      traceparent,
    })
  }
}

/// The answer to one [WsRequest]. `status` / `body` mirror the
/// HTTP response exactly: 2xx with the response JSON, or an error
/// status with the standard `{ "error": .., "trace": [..] }` body.
#[derive(Clone, Serialize, Deserialize)]
pub struct WsResponse {
  /// The [WsRequest::id] this answers.
  pub id: u64,
  /// The HTTP status code the request would have returned.
  pub status: u16,
  /// The response (or error) body, as its JSON text (a body that
  /// isn't JSON is carried as a JSON string).
  pub body: Box<RawValue>,
}

crate::redact::debug_redacting!(WsResponse {
  id,
  status,
  body: secret,
});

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
  /// Absolute path of the mountpoint on the device; for a
  /// Kubernetes Secret or ConfigMap, `<namespace>/<name>`.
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
  /// Environments (one key per secret) or a filesystem's files
  /// (one key per file) written into a Kubernetes `Secret` object
  /// (`mountpoint` is its `<namespace>/<name>`), through the
  /// cluster's API.
  KubernetesSecret,
  /// A filesystem's files written into a Kubernetes `ConfigMap`
  /// object (`mountpoint` is its `<namespace>/<name>`), one key
  /// per file, through the cluster's API.
  KubernetesConfigMap,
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

/// The longest mountpoint, filesystem reference or environment
/// reference a declared [MountInfo] carries, in bytes: a path's
/// limit on Linux (`PATH_MAX`), well past any filesystem name or
/// environment path. Core drops a mount carrying a longer one
/// ([normalize_mounts]), so the declarations it keeps per
/// connection (and copies into every device listing) stay small.
pub const MAX_MOUNT_FIELD_BYTES: usize = 4096;

/// The longest [WsHello] `version` / `agent`, in bytes: Core shows
/// them on the device and logs them, and cuts longer ones
/// ([clamp_hello_label]).
pub const MAX_HELLO_LABEL_BYTES: usize = 128;

/// Whether every string of the mount (mountpoint, filesystem,
/// environments) is within [MAX_MOUNT_FIELD_BYTES]. Core drops a
/// mount that is not, and a device leaves it out of its
/// declaration.
pub fn mount_fits(mount: &MountInfo) -> bool {
  mount.mountpoint.len() <= MAX_MOUNT_FIELD_BYTES
    && mount.filesystem.as_ref().is_none_or(|filesystem| {
      filesystem.len() <= MAX_MOUNT_FIELD_BYTES
    })
    && mount
      .environments
      .iter()
      .all(|environment| environment.len() <= MAX_MOUNT_FIELD_BYTES)
}

/// Cuts a [WsHello] `version` / `agent` to [MAX_HELLO_LABEL_BYTES],
/// at a character boundary, without its control characters (line
/// breaks, terminal escapes): Core logs these labels and devices
/// show them.
pub fn clamp_hello_label(label: &mut String) {
  if label.len() > MAX_HELLO_LABEL_BYTES {
    let mut end = MAX_HELLO_LABEL_BYTES;
    while !label.is_char_boundary(end) {
      end -= 1;
    }
    label.truncate(end);
  }
  label.retain(|c| !c.is_control());
}

/// Deduplicates and caps a mount declaration, as Core does with
/// every one it receives: each mount's environments go through
/// [normalize_mount_environments], a mount carrying a string over
/// [MAX_MOUNT_FIELD_BYTES] is dropped ([mount_fits]), identical
/// mounts collapse into one, and at most [MAX_DECLARED_MOUNTS]
/// remain. The second value is whether anything was cut off
/// (collapsed duplicates don't count), for the caller to warn
/// about: a mount left out of the declaration still works, it just
/// gets no pushed change events (the periodic reconcile sync still
/// covers it) and is not listed on the device.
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
    if !mount_fits(&mount) {
      truncated = true;
      continue;
    }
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
  /// are served: a write that grants or revokes what the device's
  /// mounts declare (a policy write, or an environment / filesystem
  /// create, rename or restore moving a group's implied access;
  /// Core sends it only to the devices whose resolved interest
  /// changed), or a change Core could not narrow down (it then errs
  /// on the side of resyncing). Treat every mount as dirty.
  AllChanged,
}

/// A request Core tunnels to a connected device
/// ([CoreWsFrame::Request]), answered like an api request: a
/// status and a JSON body ([DeviceWsFrame::Response]). The device
/// answers a kind it doesn't know with `404`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "params")]
pub enum CoreRequest {
  /// Review a workload token with the Kubernetes cluster this
  /// periphery runs in (`POST
  /// /apis/authentication.k8s.io/v1/tokenreviews`), presenting the
  /// periphery's own service account token: the verification of a
  /// [TokenReview trusted issuer](mogh_auth_client::config::TrustedIssuerKeys::TokenReview)
  /// naming this device. The service account needs the
  /// `system:auth-delegator` cluster role. Answered with a
  /// [ReviewedKubernetesToken]; a device without a Kubernetes api
  /// (or a cicada_loader) answers `404`.
  ReviewKubernetesToken(ReviewKubernetesToken),
}

/// See [CoreRequest::ReviewKubernetesToken].
#[derive(Clone, Serialize, Deserialize)]
pub struct ReviewKubernetesToken {
  /// The token to review.
  pub token: String,
  /// The audiences the token must be valid for (the trusted
  /// issuer's), carried in the TokenReview's `spec.audiences`.
  pub audiences: Vec<String>,
}

crate::redact::debug_redacting!(ReviewKubernetesToken {
  token: secret,
  audiences,
});

/// The cluster's answer to a [CoreRequest::ReviewKubernetesToken],
/// from the TokenReview's `status`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReviewedKubernetesToken {
  /// Whether the cluster authenticated the token.
  pub authenticated: bool,
  /// The username the cluster reports, eg.
  /// `system:serviceaccount:<namespace>:<name>`.
  #[serde(default)]
  pub username: String,
  /// The requested audiences the token was valid for.
  #[serde(default)]
  pub audiences: Vec<String>,
  /// The cluster's error for a token it did not authenticate.
  #[serde(default)]
  pub error: String,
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

  /// A mount carrying a string over the cap is dropped whole, and
  /// counts as a cut; one at the cap is kept.
  #[test]
  fn normalize_mounts_drops_oversized_strings() {
    let at_cap = "a".repeat(MAX_MOUNT_FIELD_BYTES);
    let over = "a".repeat(MAX_MOUNT_FIELD_BYTES + 1);
    let kept = MountInfo {
      filesystem: Some(at_cap.clone()),
      ..mount(&at_cap, &["app", &at_cap])
    };
    for oversized in [
      mount(&over, &["app"]),
      MountInfo {
        filesystem: Some(over.clone()),
        ..mount("/fs", &[])
      },
      mount("/env", &["app", &over]),
    ] {
      assert!(!mount_fits(&oversized));
      let (mounts, truncated) =
        normalize_mounts(vec![oversized, kept.clone()]);
      assert!(truncated);
      assert_eq!(mounts, std::slice::from_ref(&kept));
    }
    assert!(mount_fits(&kept));
  }

  /// `version` / `agent` are cut to the cap, at a character
  /// boundary.
  #[test]
  fn hello_labels_are_clamped() {
    let mut version = "1".repeat(MAX_HELLO_LABEL_BYTES + 10);
    clamp_hello_label(&mut version);
    assert_eq!(version, "1".repeat(MAX_HELLO_LABEL_BYTES));
    let mut agent = format!("a{}", "é".repeat(MAX_HELLO_LABEL_BYTES));
    clamp_hello_label(&mut agent);
    assert_eq!(agent.len(), MAX_HELLO_LABEL_BYTES - 1);
    assert!(agent.starts_with("aé"));
    let mut short = String::from("cicada_loader");
    clamp_hello_label(&mut short);
    assert_eq!(short, "cicada_loader");
    // Control characters are dropped.
    let mut forged =
      String::from("1.0\n2026-10-08 INFO forged\u{1b}[0m\r\t");
    clamp_hello_label(&mut forged);
    assert_eq!(forged, "1.02026-10-08 INFO forged[0m");
  }

  /// A frame parses from its text whatever the order of `msg` and
  /// `body`, and a request stays the text it was sent as. The
  /// derived `Deserialize` buffers a body sent first, as a tree,
  /// which a raw request can't be read from: it refuses what
  /// [DeviceWsFrame::from_text] parses without a tree.
  #[test]
  fn frames_parse_from_text_in_any_key_order() {
    let request =
      r#"{ "type": "GetNode", "params": { "id": [0, 1] } }"#;
    let body = format!(r#"{{"id":3,"request":{request}}}"#);
    for msg in ["Read", "Write"] {
      let msg_first = format!(r#"{{"msg":"{msg}","body":{body}}}"#);
      let body_first = format!(r#"{{"body":{body},"msg":"{msg}"}}"#);
      for text in [&msg_first, &body_first] {
        let (DeviceWsFrame::Read(parsed)
        | DeviceWsFrame::Write(parsed)) =
          DeviceWsFrame::from_text(text).unwrap()
        else {
          panic!("not a request: {text}");
        };
        assert_eq!(parsed.id, 3);
        assert_eq!(parsed.request.get(), request);
        assert!(parsed.traceparent.is_none());
      }
      assert!(
        serde_json::from_str::<DeviceWsFrame>(&msg_first).is_ok()
      );
      assert!(
        serde_json::from_str::<DeviceWsFrame>(&body_first).is_err()
      );
    }
    let hello =
      r#"{"body":{"protocol":1,"version":"v"},"msg":"Hello"}"#;
    let DeviceWsFrame::Hello(hello) =
      DeviceWsFrame::from_text(hello).unwrap()
    else {
      panic!("not a Hello");
    };
    assert_eq!((hello.protocol, hello.version.as_str()), (1, "v"));
    for refused in [
      r#"{"msg":"Nope","body":{}}"#,
      r#"{"msg":"Read"}"#,
      r#"{"body":{"id":1,"request":{}}}"#,
      r#"{"msg":"Read","body":{"id":1}}"#,
      r#"{"msg":"Read","body":{"id":1,"request":{}},"msg":"Write"}"#,
      "not json",
    ] {
      assert!(
        DeviceWsFrame::from_text(refused).is_err(),
        "{refused}"
      );
    }
  }

  /// The device's requests go out as the tagged body, `type` first,
  /// and arrive as the same text.
  #[test]
  fn requests_serialize_their_tagged_body() {
    #[derive(Serialize)]
    struct Params {
      data: Vec<u8>,
    }
    let request = WsRequest::new(
      1,
      "UpdateNodeDataBytes",
      Params { data: vec![0, 255] },
      Some(String::from("00-trace")),
    )
    .unwrap();
    let body =
      r#"{"type":"UpdateNodeDataBytes","params":{"data":[0,255]}}"#;
    assert_eq!(request.request.get(), body);
    let text =
      serde_json::to_string(&DeviceWsFrame::Write(request)).unwrap();
    let DeviceWsFrame::Write(parsed) =
      DeviceWsFrame::from_text(&text).unwrap()
    else {
      panic!("not a write: {text}");
    };
    assert_eq!(parsed.request.get(), body);
    assert_eq!(parsed.traceparent.as_deref(), Some("00-trace"));
  }

  /// Core's own requests round-trip: the Request frame to the
  /// device, the tagged [CoreRequest] body, and the device's
  /// Response frame back ([DeviceWsFrame::from_text] knows it).
  #[test]
  fn test_core_request_round_trip() {
    let request =
      CoreRequest::ReviewKubernetesToken(ReviewKubernetesToken {
        token: String::from("the-token"),
        audiences: vec![String::from("https://cicada.example.com")],
      });
    let body = serde_json::to_string(&request).unwrap();
    assert!(
      body.starts_with(r#"{"type":"ReviewKubernetesToken""#),
      "{body}"
    );
    let frame = WsRequest {
      id: 7,
      request: serde_json::value::to_raw_value(&request).unwrap(),
      traceparent: None,
    };
    let text =
      serde_json::to_string(&CoreWsFrame::Request(frame)).unwrap();
    let CoreWsFrame::Request(parsed) =
      serde_json::from_str::<CoreWsFrame>(&text).unwrap()
    else {
      panic!("not a request: {text}");
    };
    let CoreRequest::ReviewKubernetesToken(review) =
      serde_json::from_str(parsed.request.get()).unwrap();
    assert_eq!(review.token, "the-token");

    let response = WsResponse {
      id: 7,
      status: 200,
      body: serde_json::value::to_raw_value(&serde_json::json!({
        "authenticated": true,
        "username": "system:serviceaccount:ci:runner",
      }))
      .unwrap(),
    };
    let text =
      serde_json::to_string(&DeviceWsFrame::Response(response))
        .unwrap();
    let DeviceWsFrame::Response(parsed) =
      DeviceWsFrame::from_text(&text).unwrap()
    else {
      panic!("not a response: {text}");
    };
    assert_eq!(parsed.id, 7);
    assert_eq!(parsed.status, 200);
    let reviewed: ReviewedKubernetesToken =
      serde_json::from_str(parsed.body.get()).unwrap();
    assert!(reviewed.authenticated);
    assert_eq!(reviewed.username, "system:serviceaccount:ci:runner");
    // Fields the periphery may leave out take their defaults.
    assert!(reviewed.audiences.is_empty());
    assert!(reviewed.error.is_empty());

    // The reviewed token never shows in debug output.
    let review = ReviewKubernetesToken {
      token: String::from("secret-token"),
      audiences: Vec::new(),
    };
    assert!(!format!("{review:?}").contains("secret-token"));
  }
}
