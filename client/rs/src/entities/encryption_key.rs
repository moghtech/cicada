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
  /// - Barbican
  /// - Vault
  pub kind: EncryptionKeyKind,
  /// For Disk keys:
  /// Path to the key file on the Core host's local disk.
  pub path: Option<String>,
  /// For OvhKms keys, the regional KMS REST endpoint,
  /// eg. `https://eu-west-rbx.okms.ovh.net`.
  /// For Barbican keys, the Key Manager endpoint,
  /// eg. `https://keymanager.example.com:9311`.
  /// For Vault keys, the server address,
  /// eg. `https://vault.example.com:8200`.
  pub endpoint: Option<String>,
  /// For Barbican keys:
  /// The Keystone identity endpoint used to authenticate,
  /// eg. `https://keystone.example.com:5000`.
  pub auth_endpoint: Option<String>,
  /// For OvhKms keys, the KMS (okms) domain id (UUID).
  /// For Barbican keys, the Keystone application credential
  /// id (UUID).
  /// For Vault keys (optional), the AppRole role id. The key
  /// then logs in through `auth/approle/login` and `token_path`
  /// holds the secret id.
  pub kms_id: Option<String>,
  /// For OvhKms keys:
  /// The remote service key id (UUID) used to wrap the master key.
  pub key_id: Option<String>,
  /// For OvhKms keys, path to a file on the Core host containing
  /// a bearer token (Personal Access Token or service account
  /// access token).
  /// For Barbican keys, path to a file on the Core host
  /// containing the application credential secret.
  /// For Vault keys, path to a file on the Core host containing
  /// the Vault token, or the AppRole secret id when `kms_id`
  /// is set.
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
  /// Remote KMS kinds only: whether an inline credential is
  /// stored (encrypted) on the database instead of files on the
  /// Core host. The credential itself is write-only and never
  /// returned.
  pub credential_set: bool,
  /// The local bootstrap key (Disk or Memory kind) the inline
  /// credential is encrypted under. Null when the key uses
  /// credential files on the Core host.
  pub credential_encryption_key: Option<EncryptionKeyId>,
  /// For Memory and remote KMS (OvhKms / Barbican / Vault) keys:
  /// Whether the key is currently loaded in Core memory.
  /// Remote KMS keys load themselves on first use.
  pub initialized: Option<bool>,
  /// Whether this key is the explicit default for newly encrypted
  /// data when no key is picked. At most one key can be the
  /// default; when none is, the most recently created active key
  /// is used.
  #[serde(default)]
  pub default: bool,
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
  /// - Barbican
  /// - Vault
  pub kind: EncryptionKeyKind,
  /// For Disk keys:
  /// Path to the key file on the Core host's local disk.
  pub path: Option<String>,
  /// For Database keys (unsafe),
  /// store the base64url encoded key.
  /// For OvhKms keys, stores the KMS-wrapped (JWE) master key,
  /// which is only usable through the remote KMS.
  /// For Barbican keys, stores the secret ref of the key held
  /// in the Key Manager; no key material at all.
  /// For Vault keys, stores the KV v2 location (`mount/sub/path`)
  /// of the secret holding the key; no key material at all.
  pub key: Option<String>,
  /// For OvhKms keys, the regional KMS REST endpoint,
  /// eg. `https://eu-west-rbx.okms.ovh.net`.
  /// For Barbican keys, the Key Manager endpoint,
  /// eg. `https://keymanager.example.com:9311`.
  /// For Vault keys, the server address,
  /// eg. `https://vault.example.com:8200`.
  pub endpoint: Option<String>,
  /// For Barbican keys:
  /// The Keystone identity endpoint used to authenticate,
  /// eg. `https://keystone.example.com:5000`.
  pub auth_endpoint: Option<String>,
  /// For OvhKms keys, the KMS (okms) domain id (UUID).
  /// For Barbican keys, the Keystone application credential
  /// id (UUID).
  /// For Vault keys (optional), the AppRole role id. The key
  /// then logs in through `auth/approle/login` and `token_path`
  /// holds the secret id.
  pub kms_id: Option<String>,
  /// For OvhKms keys:
  /// The remote service key id (UUID) used to wrap the master key.
  pub key_id: Option<String>,
  /// For OvhKms keys, path to a file on the Core host containing
  /// a bearer token (Personal Access Token or service account
  /// access token).
  /// For Barbican keys, path to a file on the Core host
  /// containing the application credential secret.
  /// For Vault keys, path to a file on the Core host containing
  /// the Vault token, or the AppRole secret id when `kms_id`
  /// is set.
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
  /// Remote KMS kinds only: whether an inline credential is
  /// stored (encrypted) on the database instead of files on the
  /// Core host. The credential itself is write-only and never
  /// returned.
  pub credential_set: bool,
  /// The local bootstrap key (Disk or Memory kind) the inline
  /// credential is encrypted under. Null when the key uses
  /// credential files on the Core host.
  pub credential_encryption_key: Option<EncryptionKeyId>,
  /// 32 random bytes base64url encoded
  pub verification: String,
  /// verification bytes encrypted using the master key
  /// and verification nonce.
  pub verification_encrypted: String,
  /// The nonce to use to verify that 'verification_encrypted'
  /// decrypts to 'verification'.
  pub verification_nonce: String,
  /// Whether this key is the explicit default for newly encrypted
  /// data when no key is picked. At most one key can be the
  /// default; when none is, the most recently created active key
  /// is used.
  #[serde(default)]
  pub default: bool,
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
  /// The key is generated by, and wrapped with, a service key
  /// held in an OVHcloud KMS, storing only the wrapped blob on
  /// the database row. It is unwrapped through the KMS REST API
  /// on first use after each startup, so database access alone
  /// cannot decrypt and no key material has to be re-entered
  /// on restart.
  OvhKms,
  /// The key is stored as a secret in an OpenStack Key Manager
  /// (Barbican), keeping only its secret ref on the database
  /// row. It is fetched through the Key Manager REST API
  /// (authenticated via a Keystone application credential) on
  /// first use after each startup, so database access alone
  /// cannot decrypt and no key material has to be re-entered
  /// on restart.
  Barbican,
  /// The key is stored as a KV version 2 secret in a HashiCorp
  /// Vault or OpenBao (identical API), keeping only its KV
  /// location on the database row. It is fetched through the
  /// Vault REST API (authenticated with a token stored inline
  /// encrypted, or in a file on the Core host) on first use
  /// after each startup, so
  /// database access alone cannot decrypt and no key material
  /// has to be re-entered on restart.
  Vault,

  /// UNSAFE DEVELOPMENT OPTION, DO NOT USE IN PRODUCTION.
  /// Store the base64 encoded key on the database row itself,
  /// colocated with the data it encrypts.
  Database,
}

impl EncryptionKeyKind {
  /// Whether `initialized` tracks the key's presence in Core
  /// memory, with Initialize / Uninitialize supported. True for
  /// Memory keys (whose material must be submitted after every
  /// startup) and the remote KMS kinds (which load themselves,
  /// with Initialize as a manual override using the backed up
  /// key when the KMS is unreachable).
  pub fn tracks_initialization(&self) -> bool {
    matches!(
      self,
      Self::Memory | Self::OvhKms | Self::Barbican | Self::Vault
    )
  }
}
