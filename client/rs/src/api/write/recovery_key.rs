use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::write::CicadaWriteRequest,
  entities::{
    U64,
    device::{DeviceId, DeviceRecord},
    recovery_key::{RecoveryKeyId, RecoveryKeyRecord},
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/CreateRecoveryKey",
  description = "Create a single-use recovery key for a device",
  request_body(content = CreateRecoveryKey),
  responses(
    (status = 200, description = "The created recovery key, with its private key", body = CreateRecoveryKeyResponse),
    (status = 400, description = "An expiry outside the timestamp range", body = mogh_error::Serror),
    (status = 403, description = "Needs device:credential on the device, whose groups grant nothing the caller lacks", body = mogh_error::Serror),
    (status = 404, description = "Device not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn create_recovery_key() {}

/// Create a single-use recovery key for a device, to hand to its
/// periphery (`CICADA_RECOVERY_KEY`) when the device's own key no
/// longer authenticates, or when the device was created without a
/// key: the recovery then registers its first. Needs
/// `device:credential` on the device (within the caller's managed
/// groups). The key takes over everything the device's groups
/// grant, so they must grant nothing the caller does not hold. The
/// private key is in the response and nowhere else. Response:
/// [CreateRecoveryKeyResponse].
///
/// From a session, a login within `reauthentication_window_seconds`
/// is needed (403 "Reauthentication required" otherwise): the key
/// outlives the session. An api key, its tokens and a signing key
/// pass.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(CreateRecoveryKeyResponse)]
#[error(mogh_error::Error)]
pub struct CreateRecoveryKey {
  /// The device the key recovers.
  pub device: DeviceId,
  /// Expiry timestamp in unix milliseconds.
  /// Passing 0 or omitting means no expiry.
  /// A value outside the representable timestamp range is a 400.
  #[serde(default)]
  pub expires: U64,
}

/// Response for [CreateRecoveryKey].
#[typeshare]
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateRecoveryKeyResponse {
  /// The recovery private key, for the periphery's
  /// `CICADA_RECOVERY_KEY`. Only its public key is stored.
  pub private_key: String,
  /// The created recovery key record
  pub created: RecoveryKeyRecord,
}

crate::redact::debug_redacting!(CreateRecoveryKeyResponse {
  private_key: secret,
  created,
});

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/DeleteRecoveryKey",
  description = "Delete a recovery key",
  request_body(content = DeleteRecoveryKey),
  responses(
    (status = 200, description = "The deleted recovery key", body = DeleteRecoveryKeyResponse),
    (status = 403, description = "Needs device:credential on the key's device", body = mogh_error::Serror),
    (status = 404, description = "Recovery key not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn delete_recovery_key() {}

/// Delete a recovery key. Needs `device:credential` on its device
/// (within the caller's managed groups): a key of a device outside
/// them is refused (403), and the key stays.
/// Response: [DeleteRecoveryKeyResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(DeleteRecoveryKeyResponse)]
#[error(mogh_error::Error)]
pub struct DeleteRecoveryKey {
  /// The recovery key ID
  pub id: RecoveryKeyId,
}

/// Response for [DeleteRecoveryKey].
#[typeshare]
pub type DeleteRecoveryKeyResponse = RecoveryKeyRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/BatchDeleteRecoveryKeys",
  description = "Batch delete recovery keys",
  request_body(content = BatchDeleteRecoveryKeys),
  responses(
    (status = 200, description = "The deleted recovery keys", body = [RecoveryKeyRecord]),
    (status = 403, description = "Needs device:credential", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_delete_recovery_keys() {}

/// Batch delete recovery keys. Needs `device:credential`: the keys
/// of devices outside the caller's managed groups are left out.
/// Response: [BatchDeleteRecoveryKeysResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchDeleteRecoveryKeysResponse)]
#[error(mogh_error::Error)]
pub struct BatchDeleteRecoveryKeys {
  /// The recovery key IDs
  pub ids: Vec<RecoveryKeyId>,
}

/// Response for [BatchDeleteRecoveryKeys].
#[typeshare]
pub type BatchDeleteRecoveryKeysResponse = Vec<RecoveryKeyRecord>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/RecoverDevice",
  description = "Replace a device's public keys, signed with its recovery key",
  request_body(content = RecoverDevice),
  responses(
    (status = 200, description = "The recovered device", body = RecoverDeviceResponse),
    (status = 400, description = "Not an Ed25519 public key, a malformed post-quantum fingerprint, or a key without its fingerprint where Core takes enrolled keys only (signed_request_post_quantum_signatures = required) (the recovery key is kept)", body = mogh_error::Serror),
    (status = 401, description = "Unknown, consumed or expired recovery key", body = mogh_error::Serror),
    (status = 403, description = "Not a recovery key client, or the device is disabled", body = mogh_error::Serror),
    (status = 409, description = "The key is registered to another device", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn recover_device() {}

/// Replace the public keys of the recovery key's device with
/// `public_key`, and consume the recovery key, in one transaction.
/// Signed with the recovery key (`X-API-TYPE: RecoveryKey`), the
/// only request such a key can make. Sessions opened with the
/// replaced keys are closed. A disabled device is refused (403)
/// without consuming the key: recovery restores the key, not
/// revoked access. Response: [RecoverDeviceResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(RecoverDeviceResponse)]
#[error(mogh_error::Error)]
pub struct RecoverDevice {
  /// The device's new public key, its only key from here on: an
  /// Ed25519 key, PEM or base64 spki der, optionally followed by the
  /// fingerprint of its ML-DSA-65 key (`<public key>.<fingerprint>`,
  /// as Periphery registers its new key, which is then enrolled).
  /// The key is stored as given, the fingerprint of a key the
  /// device had before included. One which is not a key is refused
  /// (400) without using up the recovery key.
  pub public_key: String,
}

/// Response for [RecoverDevice].
#[typeshare]
pub type RecoverDeviceResponse = DeviceRecord;
