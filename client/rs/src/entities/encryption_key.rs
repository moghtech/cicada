use serde::{Deserialize, Serialize};
use strum::{AsRefStr, Display, EnumString};
use typeshare::typeshare;

use crate::entities::{
  Iso8601Timestamp, key_provider::KeyProviderId,
};

/// Record fields are encrypted by storing them as [EncryptedData] type.
/// These keys are themselves encrypted using an [EncryptionKeyRecord],
/// which can point to an in-memory key or a remote KMS.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct EncryptionKeyEntity {
  /// The unique encryption key id
  pub id: EncryptionKeyId,
  /// The AEAD cipher new data under this key is encrypted with.
  /// Existing data keeps the cipher it was written with (recorded
  /// on the ciphertext) until its envelope is rotated.
  pub cipher: EncryptionKeyCipher,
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
  /// For remote KMS (OvhKms / Barbican / Vault) keys:
  /// The key provider holding the connection and credential the
  /// key is reached through. Its kind matches the key's.
  pub provider: Option<KeyProviderId>,
  /// For OvhKms keys:
  /// The remote service key id (UUID) used to wrap the master key.
  pub key_id: Option<String>,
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

impl EncryptionKeyEntity {
  /// Strip the connection config for non-admin readers, keeping
  /// identity and status (id, name, kind, provider linkage,
  /// initialized / default / archived): everything the UI needs
  /// to resolve references and render selectors. Full records are
  /// admin-only. New fields must be classified here deliberately.
  pub fn redact_config(&mut self) {
    self.path = None;
    self.key_id = None;
  }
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
  /// The AEAD cipher new data under this key is encrypted with.
  pub cipher: EncryptionKeyCipher,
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
  /// For remote KMS (OvhKms / Barbican / Vault) keys:
  /// The key provider holding the connection and credential the
  /// key is reached through. Its kind matches the key's.
  pub provider: Option<KeyProviderId>,
  /// For OvhKms keys:
  /// The remote service key id (UUID) used to wrap the master key.
  pub key_id: Option<String>,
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

/// The AEAD cipher an encryption key encrypts new data with. Both
/// use the same 32 byte master key; the choice is recorded on
/// every ciphertext, so a key's data can mix ciphers and decrypts
/// regardless of the key's current setting.
#[typeshare]
#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  Hash,
  Default,
  Serialize,
  Deserialize,
  Display,
  EnumString,
  AsRefStr,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum EncryptionKeyCipher {
  /// XChaCha20-Poly1305: the default. 192 bit random nonces, fast
  /// in software everywhere.
  #[default]
  XChaCha20Poly1305,
  /// AES-256-GCM: hardware accelerated where AES-NI is available.
  Aes256Gcm,
}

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
  /// held in an OVHcloud KMS (reached through an OvhKms key
  /// provider), storing only the wrapped blob on the database
  /// row. It is unwrapped through the KMS REST API on first use
  /// after each startup, so database access alone cannot decrypt
  /// and no key material has to be re-entered on restart.
  OvhKms,
  /// The key is stored as a secret in an OpenStack Key Manager
  /// (Barbican, reached through a Barbican key provider), keeping
  /// only its secret ref on the database row. It is fetched
  /// through the Key Manager REST API on first use after each
  /// startup, so database access alone cannot decrypt and no key
  /// material has to be re-entered on restart.
  Barbican,
  /// The key is stored as a KV version 2 secret in a HashiCorp
  /// Vault or OpenBao (identical API, reached through a Vault key
  /// provider), keeping only its KV location on the database row.
  /// It is fetched through the Vault REST API on first use after
  /// each startup, so database access alone cannot decrypt and no
  /// key material has to be re-entered on restart.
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

  /// Whether the key lives in a remote KMS reached through a
  /// [crate::entities::key_provider::KeyProviderRecord].
  pub fn is_remote(&self) -> bool {
    matches!(self, Self::OvhKms | Self::Barbican | Self::Vault)
  }

  /// The key provider kind a remote key must be created on. None
  /// for the local kinds.
  pub fn provider_kind(
    &self,
  ) -> Option<crate::entities::key_provider::KeyProviderKind> {
    use crate::entities::key_provider::KeyProviderKind;
    match self {
      Self::OvhKms => Some(KeyProviderKind::OvhKms),
      Self::Barbican => Some(KeyProviderKind::Barbican),
      Self::Vault => Some(KeyProviderKind::Vault),
      Self::Memory | Self::Disk | Self::Database => None,
    }
  }
}

/// The sortable [crate::api::read::ListEncryptionKeys] columns. The
/// serialized variant names double as the UI table's column ids.
#[typeshare]
#[derive(
  Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum EncryptionKeySortBy {
  /// Sort by creation time, oldest first. Default
  /// (the previous fixed ordering of this listing).
  #[default]
  CreatedAt,
  /// Sort by name (case insensitive), A to Z.
  Name,
  /// Sort by kind (Memory / Disk / Database / OvhKms /
  /// Barbican / Vault).
  Kind,
  /// Sort by last update time, most recent first.
  UpdatedAt,
}
