use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::write::CicadaWriteRequest,
  api::ws::DeviceCommand,
  entities::{
    U64,
    device::{DeviceId, DevicePublicKey, DeviceRecord},
    hook_run::{HookRunRecord, HookTrigger},
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/CreateDevice",
  description = "Create a new device",
  request_body(content = CreateDevice),
  responses(
    (status = 200, description = "The created device", body = CreateDeviceResponse),
    (status = 400, description = "An invalid name, public key, post-quantum fingerprint or cidr whitelist, a key without its fingerprint where Core takes enrolled keys only (signed_request_post_quantum_signatures = required), an onboarding device without a public key, or one outside its own whitelist", body = mogh_error::Serror),
    (status = 403, description = "Needs device:create on the device's groups, or an onboarding key; public keys from a workload user, or from a session without a recent login", body = mogh_error::Serror),
    (status = 409, description = "The name or a public key is taken (a device onboarding again finds out it exists this way)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn create_device() {}

/// Create a device. Needs `device:create` on the device's groups
/// (within the caller's managed groups), which must grant nothing
/// the caller does not hold. An onboarding key creates the device
/// it onboards, with the key's groups. A user may create the
/// device without public keys, to prepare its name, groups and
/// settings: it can't authenticate until a recovery key
/// ([CreateRecoveryKey]) gives it its first key.
/// Response: [CreateDeviceResponse].
///
/// Public keys are credentials. From a session, they need a login
/// within `reauthentication_window_seconds` (403 "Reauthentication
/// required" otherwise): the device's keys outlive the session. An
/// onboarding key, an api key, its tokens and a signing key pass.
/// From a workload user they are refused (403): it creates devices
/// without a key alone, which needs neither.
///
/// [CreateRecoveryKey]: crate::api::write::CreateRecoveryKey
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(CreateDeviceResponse)]
#[error(mogh_error::Error)]
pub struct CreateDevice {
  /// The name of the device. Stored trimmed; empty or over 255
  /// bytes is refused (400 Bad Request).
  pub name: String,
  /// The public keys of the device: Ed25519 keys, PEM or base64
  /// spki der, each optionally followed by the fingerprint of its
  /// ML-DSA-65 key (`<public key>.<fingerprint>`, which enrolls the
  /// key from the start, see
  /// [DevicePublicKey::post_quantum](crate::entities::device::DevicePublicKey::post_quantum));
  /// 400 otherwise, and for one given twice with two fingerprints.
  /// A request signed by any of them authenticates as this device.
  /// Empty or omitted, the device is created without a key, which
  /// an onboarding key can't do (400): a recovery key gives it its
  /// first, or [UpdateDevice] sets its keys.
  #[serde(default)]
  pub public_keys: Vec<String>,
  /// Whether device is enabled. Default: true
  #[serde(default = "default_enabled")]
  pub enabled: bool,
  /// The groups this device is a member of. Stored trimmed,
  /// without empty or repeated groups.
  #[serde(default)]
  pub groups: Vec<String>,
  /// Source ip whitelist: CIDR ranges (`10.0.0.0/8`) or bare ips
  /// from which the device's requests are accepted.
  /// Empty means all ips allowed.
  #[serde(default)]
  pub cidr_whitelist: Vec<String>,
  /// How long each public key authenticates after it was added,
  /// in seconds: 0 (never expires, the default) or at least 3600.
  /// A device onboarding with an onboarding key always gets the
  /// key's `device_key_max_age_secs` instead.
  #[serde(default)]
  pub key_max_age_secs: U64,
  /// Delete the device once it has been gone this long, in seconds:
  /// 0 (kept, the default) or at least 600, see
  /// [DeviceRecord::delete_after_disconnect_secs]. A device
  /// onboarding with an onboarding key always gets the key's
  /// `device_delete_after_disconnect_secs` instead.
  #[serde(default)]
  pub delete_after_disconnect_secs: U64,
}

fn default_enabled() -> bool {
  true
}

/// Response for [CreateDevice].
#[typeshare]
pub type CreateDeviceResponse = DeviceRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdateDevice",
  description = "Update a device",
  request_body(content = UpdateDevice),
  responses(
    (status = 200, description = "The updated device", body = UpdateDeviceResponse),
    (status = 400, description = "Empty or invalid public keys or post-quantum fingerprints, a key without its fingerprint where Core takes enrolled keys only (signed_request_post_quantum_signatures = required), or an invalid whitelist entry", body = mogh_error::Serror),
    (status = 403, description = "Needs device:update on the device (new public_keys: device:credential, and the device's groups granting nothing the caller lacks; on a review device new public_keys and a new delete_after_disconnect_secs are an admin's)", body = mogh_error::Serror),
    (status = 409, description = "A public key is registered to another device, or a key of the device is given with another post-quantum fingerprint than the one it is enrolled with", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_device() {}

/// Update a device. The settings need `device:update` on the device
/// (within the caller's managed groups), before and after; new
/// `public_keys` need `device:credential` there instead. The
/// request needs one of its parts' capabilities (403 otherwise).
/// The groups it gains must grant nothing the caller does not
/// hold. New `public_keys` take over everything the device's
/// groups grant, so its groups must then grant nothing the caller
/// does not hold either.
/// Response: [UpdateDeviceResponse].
///
/// New `public_keys` need, from a session, a login within
/// `reauthentication_window_seconds` (403 "Reauthentication
/// required" otherwise); an api key, its tokens and a signing key
/// pass.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateDeviceResponse)]
#[error(mogh_error::Error)]
pub struct UpdateDevice {
  /// The device ID
  pub id: DeviceId,
  /// The name of the device, under [CreateDevice]'s rule.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  /// Replace the public keys of the device (at least one): Ed25519
  /// keys, PEM or base64 spki der, each optionally followed by the
  /// fingerprint of its ML-DSA-65 key (`<public key>.<fingerprint>`).
  /// Keys already on the device keep their `created_at`, and their
  /// fingerprint when given without one; given with one where the
  /// key has none, it is enrolled. A key given with another
  /// fingerprint than the one it is enrolled with is refused (409):
  /// set another key in its place first, then this one again. A key
  /// still in use by a live websocket session that is dropped here
  /// kicks that session.
  /// Refused (400) when empty, when one is no Ed25519 public key, or
  /// its fingerprint is malformed. A key on another device is a
  /// conflict (409).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub public_keys: Option<Vec<String>>,
  /// Whether the device is enabled / has access.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub enabled: Option<bool>,
  /// The groups this device is a member of, normalized like
  /// [CreateDevice]'s.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub groups: Option<Vec<String>>,
  /// Source ip whitelist: CIDR ranges (`10.0.0.0/8`) or bare ips
  /// from which the device's requests are accepted.
  /// Empty means all ips allowed. Invalid entries are refused
  /// (400 Bad Request).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub cidr_whitelist: Option<Vec<String>>,
  /// How long each public key authenticates, in seconds: 0 (never
  /// expires) or at least 3600. A change restarts the count for
  /// the keys already on the device (from the change), so it never
  /// expires a key at once, and gives an expired one a fresh
  /// lifetime. The same value again changes nothing.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub key_max_age_secs: Option<U64>,
  /// Delete the device once it has been gone this long, in seconds:
  /// 0 (kept) or at least 600, see
  /// [DeviceRecord::delete_after_disconnect_secs]. On a device a
  /// trusted issuer reviews its tokens through, a change is an
  /// admin's (403 otherwise), like its deletion: the value it holds
  /// re-sent changes nothing.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub delete_after_disconnect_secs: Option<U64>,
}

/// Response for [UpdateDevice].
#[typeshare]
pub type UpdateDeviceResponse = DeviceRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/AddDevicePublicKey",
  description = "Add a public key to the calling device",
  request_body(content = AddDevicePublicKey),
  responses(
    (status = 200, description = "The updated device", body = AddDevicePublicKeyResponse),
    (status = 400, description = "Not an Ed25519 public key, a malformed post-quantum fingerprint, or a key without its fingerprint where Core takes enrolled keys only (signed_request_post_quantum_signatures = required)", body = mogh_error::Serror),
    (status = 403, description = "Not a device client", body = mogh_error::Serror),
    (status = 409, description = "The key is registered to another device, or to this one with another post-quantum fingerprint", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn add_device_public_key() {}

/// Add a public key to the calling device, the first step of a
/// periphery key rotation: signed with a key the device already
/// has, it registers the new one, so requests signed with either
/// authenticate from here on. Device clients only (a user sets a
/// device's keys with [UpdateDevice], under `device:credential`);
/// the target is the device the request authenticated as, no id is
/// taken. Idempotent for a key already on the device (which keeps
/// its fingerprint when given without one, and is enrolled when
/// given with one it has none of); a key on another device, or on
/// this one with another fingerprint, is a conflict (409).
/// Response: [AddDevicePublicKeyResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(AddDevicePublicKeyResponse)]
#[error(mogh_error::Error)]
pub struct AddDevicePublicKey {
  /// The public key to add: an Ed25519 key, PEM or base64 spki der,
  /// optionally followed by the fingerprint of its ML-DSA-65 key
  /// (`<public key>.<fingerprint>`, as Periphery registers its new
  /// key); 400 otherwise.
  pub public_key: String,
}

/// Response for [AddDevicePublicKey].
#[typeshare]
pub type AddDevicePublicKeyResponse = DeviceRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/RetireOtherDevicePublicKeys",
  description = "Remove every public key of the calling device but the one signing the request",
  request_body(content = RetireOtherDevicePublicKeys),
  responses(
    (status = 200, description = "The keys removed", body = RetireOtherDevicePublicKeysResponse),
    (status = 403, description = "Not a device client", body = mogh_error::Serror),
    (status = 404, description = "The signing key is no longer on the device", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn retire_other_device_public_keys() {}

/// Remove every public key of the calling device except the one
/// this request is signed with, the last step of a periphery key
/// rotation: signed with the new key, it retires the old one along
/// with any other key registered meanwhile (by whoever held a
/// device key, or a user staging a replacement), so no extra key
/// survives a rotation. One transaction, so no key can slip in
/// between. A websocket-tunneled request is signed with its
/// session's key, which is the one kept: a rotation sends this as
/// a plain signed HTTP request under the new key. Live sessions
/// authenticated with a removed key are closed. Device clients
/// only, no id is taken; 404 when the signing key itself is no
/// longer on the device. Response:
/// [RetireOtherDevicePublicKeysResponse].
#[typeshare]
#[derive(Debug, Clone, Default, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(RetireOtherDevicePublicKeysResponse)]
#[error(mogh_error::Error)]
pub struct RetireOtherDevicePublicKeys {}

/// Response for [RetireOtherDevicePublicKeys].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RetireOtherDevicePublicKeysResponse {
  /// The keys removed, oldest first (empty when the signing key
  /// was the only one).
  pub retired: Vec<DevicePublicKey>,
}

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/DeleteDevice",
  description = "Delete a device",
  request_body(content = DeleteDevice),
  responses(
    (status = 200, description = "The deleted device", body = DeleteDeviceResponse),
    (status = 403, description = "Needs device:delete on the device", body = mogh_error::Serror),
    (status = 404, description = "Device not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn delete_device() {}

/// Delete a device. Needs `device:delete` on the device (within
/// the caller's managed groups).
/// Response: [DeleteDeviceResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(DeleteDeviceResponse)]
#[error(mogh_error::Error)]
pub struct DeleteDevice {
  /// The device ID
  pub id: DeviceId,
}

/// Response for [DeleteDevice].
#[typeshare]
pub type DeleteDeviceResponse = DeviceRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/BatchDeleteDevices",
  description = "Batch delete devices",
  request_body(content = BatchDeleteDevices),
  responses(
    (status = 200, description = "The deleted devices", body = [DeviceRecord]),
    (status = 403, description = "Needs device:delete", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_delete_devices() {}

/// Batch delete devices. Needs `device:delete`: the devices outside
/// the caller's managed groups are left out.
/// Response: [BatchDeleteDevicesResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchDeleteDevicesResponse)]
#[error(mogh_error::Error)]
pub struct BatchDeleteDevices {
  /// The device IDs
  pub ids: Vec<DeviceId>,
}

/// Response for [BatchDeleteDevices].
#[typeshare]
pub type BatchDeleteDevicesResponse = Vec<DeviceRecord>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/SendDeviceCommand",
  description = "Send a command to a connected device",
  request_body(content = SendDeviceCommand),
  responses(
    (status = 200, description = "Whether the command was delivered", body = SendDeviceCommandResponse),
    (status = 403, description = "Needs device:command on the device", body = mogh_error::Serror),
    (status = 404, description = "Device not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn send_device_command() {}

/// Send a command to a connected device over its websocket.
/// Delivery is best-effort: for a device that is not connected
/// the command is dropped, not queued (`delivered: false`) — the
/// device's periodic reconcile sync is the durable path. Needs
/// `device:command` on the device (within the caller's managed
/// groups).
/// Response: [SendDeviceCommandResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(SendDeviceCommandResponse)]
#[error(mogh_error::Error)]
pub struct SendDeviceCommand {
  /// The device ID
  pub device: DeviceId,
  /// The command to deliver
  pub command: DeviceCommand,
}

/// Response for [SendDeviceCommand].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SendDeviceCommandResponse {
  /// Whether the device was connected and the command was queued
  /// to its socket.
  pub delivered: bool,
}

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/ReportHookRun",
  description = "Record one change hook run of the calling device",
  request_body(content = ReportHookRun),
  responses(
    (status = 200, description = "The recorded run", body = ReportHookRunResponse),
    (status = 403, description = "Not a device client", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn report_hook_run() {}

/// Record one change hook run of the calling device, which the
/// device page's hook log lists ([ListHookRuns]). A periphery
/// reports each attempt right after it finishes (its
/// `disable_hook_reports` config turns that off). An application
/// loader sends a report for each change before the signal or exit
/// of `CICADA_EXIT_ON_CHANGE` (`CICADA_DISABLE_HOOK_REPORTS` stops
/// these reports). Device clients only; the run is recorded against
/// the device the request authenticated as, no id is taken.
/// Over-long fields and lists are stored cut rather than refused,
/// telemetry never bouncing on its size. The run is not recorded to the audit trail: the hook run
/// log is its own record, pruned to the Core config's
/// `device_log_retention_cap` / `device_log_retention_days`.
/// Response: [ReportHookRunResponse].
///
/// [ListHookRuns]: crate::api::read::ListHookRuns
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(ReportHookRunResponse)]
#[error(mogh_error::Error)]
pub struct ReportHookRun {
  /// The hook, as the device's config spells it with credentials
  /// redacted (the spec `mounts|action=target|...`). For a loader,
  /// the hook is the setting, for example
  /// `CICADA_EXIT_ON_CHANGE=SIGHUP`.
  pub hook: String,
  /// What the action did, one line, eg. `container restart app`.
  pub action: String,
  /// What reported the change the hook ran for.
  pub trigger: HookTrigger,
  /// The changed mounts' names. For a loader, the names are the
  /// `cicada://` paths of the changed entries, without the scheme.
  #[serde(default)]
  pub mounts: Vec<String>,
  /// The changed mounts' mountpoints, parallel to `mounts`.
  #[serde(default)]
  pub mountpoints: Vec<String>,
  /// The environments of the changed mounts, in order, deduped.
  #[serde(default)]
  pub environments: Vec<String>,
  /// Which attempt at this change the run was, counting from 1.
  pub attempt: u32,
  /// The most attempts the change gets (the hook's retries plus
  /// the first run).
  pub max_attempts: u32,
  /// How long the run took, in milliseconds.
  pub duration_ms: U64,
  /// What the run failed with; unset when it succeeded.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub error: Option<String>,
  /// What the action reported while it ran (an exec's output, an
  /// http response, the containers acted on), as redacted as the
  /// periphery's own log lines.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub output: Option<String>,
}

/// Response for [ReportHookRun].
#[typeshare]
pub type ReportHookRunResponse = HookRunRecord;
