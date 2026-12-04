use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::entities::{Iso8601Timestamp, device::DeviceId};

/// A single-use credential that restores one device's access: the
/// periphery started with it (`CICADA_RECOVERY_KEY`) after its own
/// key stopped authenticating (expired, lost, never rotated) signs
/// [RecoverDevice](crate::api::write::RecoverDevice) with it, which
/// replaces the device's public keys with the periphery's new one
/// and consumes the recovery key. A device created without a key
/// gets its first one the same way.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RecoveryKeyRecord {
  /// The unique recovery key id
  pub id: RecoveryKeyId,
  /// The device the key recovers.
  pub device: DeviceId,
  /// The recovery public key, which authenticates the recovery
  /// request. The private key is shown once, at creation.
  pub public_key: String,
  /// The fingerprint of the ML-DSA-65 key that goes with
  /// `public_key`: Core generates the key, and stores it enrolled,
  /// so the recovery request has to be signed with both keys (as
  /// Periphery and `cicada_loader` sign it).
  #[serde(default)]
  pub post_quantum: Option<String>,
  /// Expiry timestamp, or null for no expiry. An expired recovery
  /// key cannot be used.
  #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
  pub expires_at: Option<Iso8601Timestamp>,
  /// When the key recovered the device, or null while unused. A
  /// consumed key cannot be used again.
  #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
  pub consumed_at: Option<Iso8601Timestamp>,
  /// Created at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub created_at: Iso8601Timestamp,
  /// Updated at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub updated_at: Iso8601Timestamp,
}

#[typeshare(serialized_as = "string")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RecoveryKeyId(pub String);

crate::resource_id!(RecoveryKeyId, "reckey");
