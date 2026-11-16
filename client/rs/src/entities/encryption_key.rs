use serde::{Deserialize, Serialize};
use strum::{AsRefStr, Display, EnumString};
use typeshare::typeshare;

use crate::entities::{Iso8601Timestamp, U64, provider::ProviderId};

/// Record fields are encrypted by storing them as
/// [EncryptedData](crate::entities::EncryptedData) type.
/// These keys are themselves encrypted using an [EncryptionKeyRecord],
/// which can point to an in-memory key or a remote KMS.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct EncryptionKeyEntity {
  /// The unique encryption key id
  pub id: EncryptionKeyId,
  /// The AEAD cipher the key encrypts with. Changing it
  /// re-encrypts everything under the key with the new cipher;
  /// `unconverted_items` counts what an unfinished run left on
  /// another one (which still decrypts: every ciphertext records
  /// its cipher).
  pub cipher: EncryptionKeyCipher,
  /// The name of the encryption key. Must be unique.
  pub name: String,
  /// The kind of encryption key.
  /// - Memory
  /// - Disk
  /// - Database
  /// - External
  /// - Split
  pub kind: EncryptionKeyKind,
  /// For Disk keys:
  /// Path to the key file on the Core host's local disk: relative
  /// to the `key_directory`, or absolute, which only an admin sets.
  pub path: Option<String>,
  /// For External keys:
  /// The provider holding the connection and credential the
  /// key is reached through. The provider's kind decides which
  /// KMS the key lives in.
  pub provider: Option<ProviderId>,
  /// The name of `provider`, null without one. Derived, read-only,
  /// following renames.
  #[serde(default)]
  pub provider_name: Option<String>,
  /// For Split keys:
  /// The parts, in order: the encryption keys each holding one
  /// share of the key's master key. The key loads only when every
  /// part does. Empty for every other kind.
  #[serde(default)]
  pub parts: Vec<EncryptionKeyId>,
  /// The names of `parts`, in the same order. Derived, read-only,
  /// following renames.
  #[serde(default)]
  pub part_names: Vec<String>,
  /// For External keys on an OvhKms provider:
  /// The remote service key id (UUID) used to wrap the master key.
  /// For External keys on a Cicada provider:
  /// The remote encryption key (id or name) whose WrapKey wrapped
  /// the master key.
  pub key_id: Option<String>,
  /// For Memory, External and Split keys:
  /// Whether the key is currently loaded in Core memory.
  /// External and Split keys load themselves on first use, a Split
  /// key once every part loads.
  pub initialized: Option<bool>,
  /// Whether this key is the explicit default for newly encrypted
  /// data when no key is picked. At most one key can be the
  /// default; when none is, the oldest active key is used (so
  /// creating or restoring a key never moves the default).
  #[serde(default)]
  pub default: bool,
  /// Whether this key is the **app key**: the one every app secret
  /// rests under (users' TOTP secrets and login providers' client
  /// secrets, the secrets a login reads), whatever its kind (a
  /// Memory key leaves them unreadable after a restart until it is
  /// initialized). At most one key holds the flag; choosing a key
  /// moves every app secret onto it. When none holds it, new app
  /// secrets go under the default key if it loads by itself, else
  /// the oldest active key which does.
  #[serde(default)]
  pub app: bool,
  /// Whether this key serves the [WrapKey](crate::api::read::WrapKey)
  /// / [UnwrapKey](crate::api::read::UnwrapKey) api: other Cicada
  /// Cores (Cicada providers) wrap their master keys under it,
  /// this Core acting as their KMS. A user holding
  /// `encryption_key:wrap` on a flagged key may call the api naming
  /// it (each call is audited); only an admin sets or unsets the
  /// flag. Any number of keys may hold it, and it survives the
  /// archive (wrap / unwrap refuse an archived key, and resume on
  /// restore).
  #[serde(default)]
  pub kms: bool,
  /// On the app key: the number of app secrets still resting under
  /// another key (an unfinished / failed move onto it). Nonzero
  /// marks an unhealthy app key; setting the app flag on it again
  /// moves the remainder. 0 on every other key.
  #[serde(default)]
  pub unrotated_app_secrets: u32,
  /// While a re-encryption under the key's `cipher` is unfinished:
  /// the number of items under the key (files, secrets, checkpoints,
  /// provider credentials, app secrets, archived ones included)
  /// still encrypted with another cipher. Nonzero marks an unhealthy
  /// key: a change of its cipher that failed part way (or was cut
  /// off), finished by sending the key's cipher again (otherwise a
  /// no-op). 0 once a run
  /// converted everything. Data moved onto the key from one using
  /// another cipher keeps its own (a rotation only rewraps the data
  /// key), uncounted: a change of the key's cipher converts it,
  /// like everything else under the key.
  #[serde(default)]
  pub unconverted_items: U64,
  /// Whether the key loads by itself after a Core restart: false
  /// for a Memory key, for an External key whose provider chain
  /// ends at a Memory key (or runs through an archived one), and
  /// for a Split key with such a part, which all wait for an
  /// InitializeEncryptionKey. The app key fallback only picks keys
  /// which do.
  #[serde(default)]
  pub self_loading: bool,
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
  /// Strip the connection config for readers without
  /// `encryption_key:read` on the key, keeping identity and status
  /// (id, name, kind, provider and part linkage, initialized /
  /// default / app / archived): everything the UI needs to resolve
  /// references and render selectors. Full records need `encryption_key:read`. New
  /// fields must be classified here deliberately.
  pub fn redact_config(&mut self) {
    self.path = None;
    self.key_id = None;
    self.unrotated_app_secrets = 0;
    self.unconverted_items = 0;
  }
}

/// Record fields are encrypted by storing them as
/// [EncryptedData](crate::entities::EncryptedData) type.
/// These keys are themselves encrypted using an [EncryptionKeyRecord],
/// which can point to an in-memory key or a remote KMS.
#[typeshare]
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct EncryptionKeyRecord {
  /// The unique encryption key id
  pub id: EncryptionKeyId,
  /// The AEAD cipher the key encrypts with.
  pub cipher: EncryptionKeyCipher,
  /// The name of the encryption key. Must be unique.
  pub name: String,
  /// The kind of encryption key.
  /// - Memory
  /// - Disk
  /// - Database
  /// - External
  /// - Split
  pub kind: EncryptionKeyKind,
  /// For Disk keys:
  /// Path to the key file on the Core host's local disk: relative
  /// to the `key_directory`, or absolute, which only an admin sets.
  pub path: Option<String>,
  /// For Database keys (unsafe),
  /// store the base64url encoded key.
  /// Never set for Split keys, whose shares rest under their parts
  /// (and whose create response hands out no key material).
  /// For External keys, the key's location on the provider's KMS
  /// (never key material, except the OvhKms / Cicada wrapped
  /// blobs, which are only usable through their KMS): the
  /// KMS-wrapped (JWE) master key on an OvhKms provider, the
  /// secret ref on Barbican, the KV v2 location (`mount/sub/path`)
  /// on Vault, the wrapped blob on a Cicada provider.
  pub key: Option<String>,
  /// For External keys:
  /// The provider holding the connection and credential the
  /// key is reached through. The provider's kind decides which
  /// KMS the key lives in.
  pub provider: Option<ProviderId>,
  /// The name of `provider`, null without one. Derived, read-only,
  /// following renames.
  #[serde(default)]
  pub provider_name: Option<String>,
  /// For Split keys:
  /// The parts, in order (see the entity's `parts`).
  #[serde(default)]
  pub parts: Vec<EncryptionKeyId>,
  /// The names of `parts`, in the same order. Derived, read-only,
  /// following renames.
  #[serde(default)]
  pub part_names: Vec<String>,
  /// For External keys on an OvhKms provider:
  /// The remote service key id (UUID) used to wrap the master key.
  /// For External keys on a Cicada provider:
  /// The remote encryption key (id or name) whose WrapKey wrapped
  /// the master key.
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
  /// default; when none is, the oldest active key is used (so
  /// creating or restoring a key never moves the default).
  #[serde(default)]
  pub default: bool,
  /// Whether this key is the **app key**: the one every app secret
  /// rests under (users' TOTP secrets and login providers' client
  /// secrets, the secrets a login reads), whatever its kind (a
  /// Memory key leaves them unreadable after a restart until it is
  /// initialized). At most one key holds the flag; choosing a key
  /// moves every app secret onto it. When none holds it, new app
  /// secrets go under the default key if it loads by itself, else
  /// the oldest active key which does.
  #[serde(default)]
  pub app: bool,
  /// Whether this key serves the WrapKey / UnwrapKey api (see the
  /// entity's `kms` doc). Admin only to change; survives the
  /// archive.
  #[serde(default)]
  pub kms: bool,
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

crate::redact::debug_redacting!(EncryptionKeyRecord {
  id,
  cipher,
  name,
  kind,
  path,
  key: secret,
  provider,
  provider_name,
  parts,
  part_names,
  key_id,
  verification,
  verification_encrypted,
  verification_nonce,
  default,
  app,
  kms,
  archived,
  created_at,
  updated_at,
});

#[typeshare(serialized_as = "string")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct EncryptionKeyId(pub String);

/// The AEAD cipher an encryption key encrypts with. Both use the
/// same 32 byte master key; the choice is recorded on every
/// ciphertext, so data decrypts regardless of the key's current
/// setting (while a change of it is re-encrypting the data under
/// the key, or after a rotation moved data onto it from a key
/// using the other).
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
  /// The key lives in an external KMS reached through a
  /// [crate::entities::provider::ProviderRecord] (`provider`,
  /// required), whose kind decides the store: generated by and
  /// wrapped with a service key in an OVHcloud KMS (OvhKms, the
  /// wrapped blob on the row), a secret in an OpenStack Key
  /// Manager (Barbican, its secret ref on the row), a KV version 2
  /// secret in a HashiCorp Vault or OpenBao (Vault, its KV
  /// location on the row), or wrapped by an encryption key on
  /// another Cicada Core through its WrapKey api (Cicada, the
  /// wrapped blob on the row). The key is fetched (or unwrapped)
  /// through the provider on first use
  /// after each startup, so database access alone cannot decrypt
  /// and no key material has to be re-entered on restart.
  External,
  /// The master key is split into shares, one per part: another
  /// encryption key of any kind (`parts`, two to eight). Each share
  /// rests on the database, envelope encrypted under its part, and
  /// the key loads by combining them, so only every part together
  /// (with the database) can decrypt. It loads by itself when every
  /// part does; no key material is handed out at creation.
  Split,

  /// UNSAFE DEVELOPMENT OPTION, DO NOT USE IN PRODUCTION.
  /// Store the base64 encoded key on the database row itself,
  /// colocated with the data it encrypts.
  Database,
}

impl EncryptionKeyKind {
  /// Whether `initialized` tracks the key's presence in Core
  /// memory, with Initialize / Uninitialize supported. True for
  /// Memory keys (whose material must be submitted after every
  /// startup), External keys (which load themselves, with
  /// Initialize as a manual override using the backed up key when
  /// the KMS is unreachable) and Split keys (which load from their
  /// parts, with Initialize accepting the combined key).
  pub fn tracks_initialization(&self) -> bool {
    matches!(self, Self::Memory | Self::External | Self::Split)
  }

  /// Whether the key is assembled from shares held under other
  /// encryption keys (its `parts`).
  pub fn is_split(&self) -> bool {
    matches!(self, Self::Split)
  }

  /// Whether the key lives in an external KMS reached through a
  /// [crate::entities::provider::ProviderRecord].
  pub fn is_external(&self) -> bool {
    matches!(self, Self::External)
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
  /// Sort by creation time, oldest first. Default.
  #[default]
  CreatedAt,
  /// Sort by name (case insensitive), A to Z.
  Name,
  /// Sort by kind (Memory / Disk / Database / External / Split).
  Kind,
  /// Sort by last update time, most recent first.
  UpdatedAt,
}
