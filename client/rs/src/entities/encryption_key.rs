use serde::{Deserialize, Serialize};
use strum::{AsRefStr, Display, EnumString};
use typeshare::typeshare;

use crate::entities::Iso8601Timestamp;

/// Record fields are encrypted by storing them as [EncryptedData] type.
/// These keys are themselves encrypted using an [EncryptionKeyRecord],
/// which can point to an in-memory key or a remote KMS.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct EncryptionKeyEntity {
  /// The unique encryption key id
  pub id: EncryptionKeyId,
  /// The name of the encryption key. Must be unique.
  pub name: String,
  /// The kind of encryption key.
  /// - Memory
  /// - Disk
  /// - Database
  /// - OvhKms
  pub kind: EncryptionKeyKind,
  /// For Disk keys:
  /// Path to the key file on the Core host's local disk.
  pub path: Option<String>,
  /// For OvhKms keys:
  /// The regional KMS REST endpoint, eg. `https://eu-west-rbx.okms.ovh.net`.
  pub endpoint: Option<String>,
  /// For OvhKms keys:
  /// The KMS (okms) domain id (UUID).
  pub kms_id: Option<String>,
  /// For OvhKms keys:
  /// The remote service key id (UUID) used to wrap the master key.
  pub key_id: Option<String>,
  /// For OvhKms keys:
  /// Path to a file on the Core host containing a bearer token
  /// (Personal Access Token or service account access token).
  pub token_path: Option<String>,
  /// For OvhKms keys:
  /// Path to a PEM file on the Core host containing the mTLS
  /// access certificate. May also hold the private key (combined
  /// PEM) when `certificate_key_path` is not set.
  pub certificate_path: Option<String>,
  /// For OvhKms keys:
  /// Path to a PEM file on the Core host containing the private
  /// key for the mTLS access certificate.
  pub certificate_key_path: Option<String>,
  /// For Memory and OvhKms keys:
  /// Whether the key is currently loaded in Core memory.
  /// OvhKms keys load themselves on first use.
  pub initialized: Option<bool>,
  /// When the encryption key was archived (moved to the archive
  /// by a delete), as ISO8601 timestamp. Null for active keys.
  /// Archived keys are hidden from listings and not loaded
  /// until restored.
  #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
  pub archived: Option<Iso8601Timestamp>,
  /// Created at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub created_at: Iso8601Timestamp,
  /// Updated at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub updated_at: Iso8601Timestamp,
}

/// Record fields are encrypted by storing them as [EncryptedData] type.
/// These keys are themselves encrypted using an [EncryptionKeyRecord],
/// which can point to an in-memory key or a remote KMS.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct EncryptionKeyRecord {
  /// The unique encryption key id
  pub id: EncryptionKeyId,
  /// The name of the encryption key. Must be unique.
  pub name: String,
  /// The kind of encryption key.
  /// - Memory
  /// - Disk
  /// - Database
  /// - OvhKms
  pub kind: EncryptionKeyKind,
  /// For Disk keys:
  /// Path to the key file on the Core host's local disk.
  pub path: Option<String>,
  /// For Database keys (unsafe),
  /// store the base64url encoded key.
  /// For OvhKms keys, stores the KMS-wrapped (JWE) master key,
  /// which is only usable through the remote KMS.
  pub key: Option<String>,
  /// For OvhKms keys:
  /// The regional KMS REST endpoint, eg. `https://eu-west-rbx.okms.ovh.net`.
  pub endpoint: Option<String>,
  /// For OvhKms keys:
  /// The KMS (okms) domain id (UUID).
  pub kms_id: Option<String>,
  /// For OvhKms keys:
  /// The remote service key id (UUID) used to wrap the master key.
  pub key_id: Option<String>,
  /// For OvhKms keys:
  /// Path to a file on the Core host containing a bearer token
  /// (Personal Access Token or service account access token).
  pub token_path: Option<String>,
  /// For OvhKms keys:
  /// Path to a PEM file on the Core host containing the mTLS
  /// access certificate. May also hold the private key (combined
  /// PEM) when `certificate_key_path` is not set.
  pub certificate_path: Option<String>,
  /// For OvhKms keys:
  /// Path to a PEM file on the Core host containing the private
  /// key for the mTLS access certificate.
  pub certificate_key_path: Option<String>,
  /// 32 random bytes base64url encoded
  pub verification: String,
  /// verification bytes encrypted using the master key
  /// and verification nonce.
  pub verification_encrypted: String,
  /// The nonce to use to verify that 'verification_encrypted'
  /// decrypts to 'verification'.
  pub verification_nonce: String,
  /// When the encryption key was archived (moved to the archive
  /// by a delete), as ISO8601 timestamp. Null for active keys.
  /// Archived keys are hidden from listings and not loaded
  /// until restored.
  #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
  pub archived: Option<Iso8601Timestamp>,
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
pub struct EncryptionKeyId(pub String);

crate::resource_id!(EncryptionKeyId, "enckey");

/// The available kinds external of encryption keys.
#[typeshare]
#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  Hash,
  Serialize,
  Deserialize,
  Display,
  EnumString,
  AsRefStr,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum EncryptionKeyKind {
  /// Store the encryption key in memory.
  /// These must be initialized via API call after each Cicada Core startup.
  Memory,
  /// Load the key from a base64 encoded file on the Core host's
  /// local disk, at the path stored on the record. Keeps the key
  /// off the database, avoiding key / data colocation when the
  /// database runs on another system.
  Disk,
  /// UNSAFE DEVELOPMENT OPTION, DO NOT USE IN PRODUCTION.
  /// Store the base64 encoded key on the database row itself,
  /// colocated with the data it encrypts.
  Database,
  /// The key is generated by, and wrapped with, a service key
  /// held in an OVHcloud KMS, storing only the wrapped blob on
  /// the database row. It is unwrapped through the KMS REST API
  /// on first use after each startup, so database access alone
  /// cannot decrypt and no key material has to be re-entered
  /// on restart.
  OvhKms,
}
