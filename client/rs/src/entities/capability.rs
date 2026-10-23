use std::str::FromStr as _;

use serde::{Deserialize, Serialize};
use strum::{
  Display, EnumIter, EnumMessage, EnumString, IntoStaticStr,
};
use typeshare::typeshare;

/// What a policy grants: one action on one kind of entity, named
/// `area:verb`. The area is the entity, singular and in snake_case.
/// The containers (`environment`, `filesystem`) are areas apart
/// from their contents (`secret`, `file`). The standard verbs are
/// `read`, `create`, `update` and `delete`. The entities archived
/// on delete also have `restore` and `purge`: `delete` archives,
/// `purge` removes for good.
///
/// Each capability applies to the policy scope of its
/// [Capability::scope_kind]. `list` shows an entity's name and
/// status. `read` shows more: the full record, or the values of
/// secrets and files. Holding any capability on an entity implies
/// its `list`, and its container's ([Capability::implied_lists]).
/// Otherwise capabilities are independent: an update does not imply
/// a read.
///
/// The admin-only powers are no capability: no policy or role grants
/// them. Each variant's doc comment is its catalog description
/// ([Capability::description]).
#[typeshare]
#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  Hash,
  PartialOrd,
  Ord,
  Serialize,
  Deserialize,
  Display,
  EnumString,
  IntoStaticStr,
  EnumIter,
  EnumMessage,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum Capability {
  // ==== SECRET ====
  /// See secrets and their checkpoints: names and metadata,
  /// without values.
  #[serde(rename = "secret:list")]
  #[strum(serialize = "secret:list")]
  SecretList,
  /// Read secret values, env files, fingerprints and secret
  /// checkpoints, and interpolate the secrets into responses.
  #[serde(rename = "secret:read")]
  #[strum(serialize = "secret:read")]
  SecretRead,
  /// Create secrets.
  #[serde(rename = "secret:create")]
  #[strum(serialize = "secret:create")]
  SecretCreate,
  /// Update secret values and descriptions, re-apply a secret
  /// checkpoint, and rotate a secret's envelope key.
  #[serde(rename = "secret:update")]
  #[strum(serialize = "secret:update")]
  SecretUpdate,
  /// Rename secrets. A secret's name is how env files,
  /// interpolation and the Vault API find it.
  #[serde(rename = "secret:rename")]
  #[strum(serialize = "secret:rename")]
  SecretRename,
  /// Move secrets out to another environment. The new environment
  /// takes `secret:create`, and the old one `secret:read` as well.
  #[serde(rename = "secret:move")]
  #[strum(serialize = "secret:move")]
  SecretMove,
  /// Archive secrets. The Vault API's delete.
  #[serde(rename = "secret:delete")]
  #[strum(serialize = "secret:delete")]
  SecretDelete,
  /// Restore archived secrets. The Vault API's undelete.
  #[serde(rename = "secret:restore")]
  #[strum(serialize = "secret:restore")]
  SecretRestore,
  /// Delete archived secrets for good. The Vault API's destroy.
  #[serde(rename = "secret:purge")]
  #[strum(serialize = "secret:purge")]
  SecretPurge,

  // ==== FILE ====
  /// See files, folders and their checkpoints: names and
  /// metadata, without contents.
  #[serde(rename = "file:list")]
  #[strum(serialize = "file:list")]
  FileList,
  /// Read file contents, file checkpoints and GetFilesystemFiles.
  #[serde(rename = "file:read")]
  #[strum(serialize = "file:read")]
  FileRead,
  /// Create files and folders, and copy nodes (a copy also takes
  /// `file:read` on its source). A move or a rename takes it on
  /// the path the node lands at.
  #[serde(rename = "file:create")]
  #[strum(serialize = "file:create")]
  FileCreate,
  /// Update file contents, modes and checkpointing and
  /// interpolation settings, re-apply a file checkpoint, and rotate
  /// a file's envelope key.
  #[serde(rename = "file:update")]
  #[strum(serialize = "file:update")]
  FileUpdate,
  /// Rename files and folders. A path is how mounts, interpolation
  /// and policies find a file: a rename lands the node, and
  /// everything below it, at a new path, so it also takes
  /// `file:read` on all of them and `file:create` covering that
  /// path.
  #[serde(rename = "file:rename")]
  #[strum(serialize = "file:rename")]
  FileRename,
  /// Move files and folders to another folder or filesystem. A
  /// move hands the node, and everything below it, to the
  /// destination's readers: it also takes `file:read` on all of
  /// them and `file:create` covering the destination.
  #[serde(rename = "file:move")]
  #[strum(serialize = "file:move")]
  FileMove,
  /// Archive files and folders (a folder with everything below it).
  /// Moving a folder's children elsewhere first is a move of each.
  #[serde(rename = "file:delete")]
  #[strum(serialize = "file:delete")]
  FileDelete,
  /// Restore archived files and folders.
  #[serde(rename = "file:restore")]
  #[strum(serialize = "file:restore")]
  FileRestore,
  /// Delete archived files and folders for good.
  #[serde(rename = "file:purge")]
  #[strum(serialize = "file:purge")]
  FilePurge,

  // ==== ENVIRONMENT ====
  /// See environments: their paths, parents, descriptions and keys.
  #[serde(rename = "environment:list")]
  #[strum(serialize = "environment:list")]
  EnvironmentList,
  /// Create environments.
  #[serde(rename = "environment:create")]
  #[strum(serialize = "environment:create")]
  EnvironmentCreate,
  /// Update an environment's description and key.
  #[serde(rename = "environment:update")]
  #[strum(serialize = "environment:update")]
  EnvironmentUpdate,
  /// Rename environments. A path is how mounts, the loader,
  /// interpolation and the Vault API find an environment, so a
  /// rename needs it on every environment whose path changes,
  /// descendants included.
  #[serde(rename = "environment:rename")]
  #[strum(serialize = "environment:rename")]
  EnvironmentRename,
  /// Move environments under another parent, or to the root. A move
  /// takes it and `secret:read` on every environment whose path
  /// changes, descendants included. The new parent takes
  /// `environment:attach` and `secret:read`.
  #[serde(rename = "environment:move")]
  #[strum(serialize = "environment:move")]
  EnvironmentMove,
  /// Nest environments under this one: create a child under it, or
  /// move one under it. A child serves its parent's secrets, so a
  /// move also needs `secret:read` on it, and a create does while
  /// implied access is on.
  #[serde(rename = "environment:attach")]
  #[strum(serialize = "environment:attach")]
  EnvironmentAttach,
  /// Archive environments.
  #[serde(rename = "environment:delete")]
  #[strum(serialize = "environment:delete")]
  EnvironmentDelete,
  /// Restore archived environments.
  #[serde(rename = "environment:restore")]
  #[strum(serialize = "environment:restore")]
  EnvironmentRestore,
  /// Delete archived environments for good.
  #[serde(rename = "environment:purge")]
  #[strum(serialize = "environment:purge")]
  EnvironmentPurge,

  // ==== SECRET MAPPING ====
  /// See secret mappings.
  #[serde(rename = "mapping:list")]
  #[strum(serialize = "mapping:list")]
  MappingList,
  /// Create secret mappings.
  #[serde(rename = "mapping:create")]
  #[strum(serialize = "mapping:create")]
  MappingCreate,
  /// Update and test secret mappings.
  #[serde(rename = "mapping:update")]
  #[strum(serialize = "mapping:update")]
  MappingUpdate,
  /// Move secret mappings out to another environment. The new one
  /// takes `mapping:create`, and the provider `provider:attach`.
  #[serde(rename = "mapping:move")]
  #[strum(serialize = "mapping:move")]
  MappingMove,
  /// Delete secret mappings.
  #[serde(rename = "mapping:delete")]
  #[strum(serialize = "mapping:delete")]
  MappingDelete,

  // ==== FILESYSTEM ====
  /// See filesystems: their names, sources, settings and keys.
  #[serde(rename = "filesystem:list")]
  #[strum(serialize = "filesystem:list")]
  FilesystemList,
  /// Create filesystems.
  #[serde(rename = "filesystem:create")]
  #[strum(serialize = "filesystem:create")]
  FilesystemCreate,
  /// Update a filesystem's default checkpointing and
  /// interpolation, and its key.
  #[serde(rename = "filesystem:update")]
  #[strum(serialize = "filesystem:update")]
  FilesystemUpdate,
  /// Rename filesystems. A name is how devices mount a filesystem.
  #[serde(rename = "filesystem:rename")]
  #[strum(serialize = "filesystem:rename")]
  FilesystemRename,
  /// Set, change or clear an existing filesystem's Git or Cicada
  /// source, and refresh it. A new filesystem takes its first
  /// source with `filesystem:create` and `provider:attach`.
  #[serde(rename = "filesystem:source")]
  #[strum(serialize = "filesystem:source")]
  FilesystemSource,
  /// Archive filesystems.
  #[serde(rename = "filesystem:delete")]
  #[strum(serialize = "filesystem:delete")]
  FilesystemDelete,
  /// Restore archived filesystems.
  #[serde(rename = "filesystem:restore")]
  #[strum(serialize = "filesystem:restore")]
  FilesystemRestore,
  /// Delete archived filesystems for good.
  #[serde(rename = "filesystem:purge")]
  #[strum(serialize = "filesystem:purge")]
  FilesystemPurge,

  // ==== CHECKPOINT ====
  /// Rename checkpoints, change their descriptions, move them to
  /// another key and rotate their envelope keys. Seeing and reading
  /// checkpoints follows their file or secret.
  #[serde(rename = "checkpoint:update")]
  #[strum(serialize = "checkpoint:update")]
  CheckpointUpdate,
  /// Delete checkpoints for good.
  #[serde(rename = "checkpoint:delete")]
  #[strum(serialize = "checkpoint:delete")]
  CheckpointDelete,

  // ==== ENCRYPTION KEY ====
  /// See encryption keys: names and status.
  #[serde(rename = "encryption_key:list")]
  #[strum(serialize = "encryption_key:list")]
  EncryptionKeyList,
  /// Read full encryption key records and their usage.
  #[serde(rename = "encryption_key:read")]
  #[strum(serialize = "encryption_key:read")]
  EncryptionKeyRead,
  /// Create encryption keys.
  #[serde(rename = "encryption_key:create")]
  #[strum(serialize = "encryption_key:create")]
  EncryptionKeyCreate,
  /// Update a key's default flag, cipher and relative Disk path.
  #[serde(rename = "encryption_key:update")]
  #[strum(serialize = "encryption_key:update")]
  EncryptionKeyUpdate,
  /// Rename encryption keys. Another Cicada may address a key by
  /// its name through WrapKey / UnwrapKey.
  #[serde(rename = "encryption_key:rename")]
  #[strum(serialize = "encryption_key:rename")]
  EncryptionKeyRename,
  /// Load the key material.
  #[serde(rename = "encryption_key:initialize")]
  #[strum(serialize = "encryption_key:initialize")]
  EncryptionKeyInitialize,
  /// Unload the key material.
  #[serde(rename = "encryption_key:uninitialize")]
  #[strum(serialize = "encryption_key:uninitialize")]
  EncryptionKeyUninitialize,
  /// Rotate everything under the key onto another key, which needs
  /// `encryption_key:attach` as well.
  #[serde(rename = "encryption_key:rotate")]
  #[strum(serialize = "encryption_key:rotate")]
  EncryptionKeyRotate,
  /// Reference the key from anything else: an environment, a
  /// filesystem, a checkpoint, a provider credential or a rotation.
  #[serde(rename = "encryption_key:attach")]
  #[strum(serialize = "encryption_key:attach")]
  EncryptionKeyAttach,
  /// Take custody of the key: move it to another provider, and
  /// change the connection of the provider it lives on.
  #[serde(rename = "encryption_key:custody")]
  #[strum(serialize = "encryption_key:custody")]
  EncryptionKeyCustody,
  /// Use the key through WrapKey / UnwrapKey, while it holds the
  /// `kms` flag.
  #[serde(rename = "encryption_key:wrap")]
  #[strum(serialize = "encryption_key:wrap")]
  EncryptionKeyWrap,
  /// Archive encryption keys.
  #[serde(rename = "encryption_key:delete")]
  #[strum(serialize = "encryption_key:delete")]
  EncryptionKeyDelete,
  /// Restore archived encryption keys.
  #[serde(rename = "encryption_key:restore")]
  #[strum(serialize = "encryption_key:restore")]
  EncryptionKeyRestore,
  /// Delete archived encryption keys for good.
  #[serde(rename = "encryption_key:purge")]
  #[strum(serialize = "encryption_key:purge")]
  EncryptionKeyPurge,

  // ==== PROVIDER ====
  /// See providers: names and kinds, the connection redacted.
  #[serde(rename = "provider:list")]
  #[strum(serialize = "provider:list")]
  ProviderList,
  /// Read full provider records, connection config included.
  #[serde(rename = "provider:read")]
  #[strum(serialize = "provider:read")]
  ProviderRead,
  /// Create providers.
  #[serde(rename = "provider:create")]
  #[strum(serialize = "provider:create")]
  ProviderCreate,
  /// Update a provider's name, cache and poll interval, test and
  /// refresh it, and move or rotate its credential's key.
  #[serde(rename = "provider:update")]
  #[strum(serialize = "provider:update")]
  ProviderUpdate,
  /// Change a provider's connection: its endpoints, credential,
  /// certificate, Vault namespace and mounts, role, federation and
  /// project. On a provider keys live on, this also needs
  /// `encryption_key:custody` on each of them.
  #[serde(rename = "provider:connect")]
  #[strum(serialize = "provider:connect")]
  ProviderConnect,
  /// Reference the provider from a secret mapping, a filesystem
  /// source or an External encryption key living on it. Changing
  /// what a mapping fetches or where it serves it takes it again,
  /// and so does testing a mapping.
  #[serde(rename = "provider:attach")]
  #[strum(serialize = "provider:attach")]
  ProviderAttach,
  /// Archive providers.
  #[serde(rename = "provider:delete")]
  #[strum(serialize = "provider:delete")]
  ProviderDelete,
  /// Restore archived providers.
  #[serde(rename = "provider:restore")]
  #[strum(serialize = "provider:restore")]
  ProviderRestore,
  /// Delete archived providers for good.
  #[serde(rename = "provider:purge")]
  #[strum(serialize = "provider:purge")]
  ProviderPurge,

  // ==== DEVICE ====
  /// See devices and their recovery keys.
  #[serde(rename = "device:read")]
  #[strum(serialize = "device:read")]
  DeviceRead,
  /// Create devices.
  #[serde(rename = "device:create")]
  #[strum(serialize = "device:create")]
  DeviceCreate,
  /// Update a device's name, enabled state, groups, whitelist, key
  /// max age and delete after disconnect.
  #[serde(rename = "device:update")]
  #[strum(serialize = "device:update")]
  DeviceUpdate,
  /// Set a device's public keys, and create and delete its recovery
  /// keys.
  #[serde(rename = "device:credential")]
  #[strum(serialize = "device:credential")]
  DeviceCredential,
  /// Send devices commands (ForceSync, RotateKey).
  #[serde(rename = "device:command")]
  #[strum(serialize = "device:command")]
  DeviceCommand,
  /// Delete devices.
  #[serde(rename = "device:delete")]
  #[strum(serialize = "device:delete")]
  DeviceDelete,

  // ==== ONBOARDING KEY ====
  /// See onboarding keys and the trusted issuer rules they bind to.
  #[serde(rename = "onboarding_key:read")]
  #[strum(serialize = "onboarding_key:read")]
  OnboardingKeyRead,
  /// Create onboarding keys.
  #[serde(rename = "onboarding_key:create")]
  #[strum(serialize = "onboarding_key:create")]
  OnboardingKeyCreate,
  /// Update onboarding keys.
  #[serde(rename = "onboarding_key:update")]
  #[strum(serialize = "onboarding_key:update")]
  OnboardingKeyUpdate,
  /// Delete onboarding keys.
  #[serde(rename = "onboarding_key:delete")]
  #[strum(serialize = "onboarding_key:delete")]
  OnboardingKeyDelete,

  // ==== USER ====
  /// See other users' names and avatars.
  #[serde(rename = "user:list")]
  #[strum(serialize = "user:list")]
  UserList,
  /// Read the full records of the users without admin.
  #[serde(rename = "user:read")]
  #[strum(serialize = "user:read")]
  UserRead,
  /// Create users without admin, their password included.
  #[serde(rename = "user:create")]
  #[strum(serialize = "user:create")]
  UserCreate,
  /// Update a user's username, enabled state, groups and whitelist.
  #[serde(rename = "user:update")]
  #[strum(serialize = "user:update")]
  UserUpdate,
  /// End another user's sessions.
  #[serde(rename = "user:session")]
  #[strum(serialize = "user:session")]
  UserSession,
  /// Manage another user's API keys and signing keys.
  #[serde(rename = "user:credential")]
  #[strum(serialize = "user:credential")]
  UserCredential,
  /// Delete users.
  #[serde(rename = "user:delete")]
  #[strum(serialize = "user:delete")]
  UserDelete,

  // ==== POLICY ====
  /// See policies and the groups they name.
  #[serde(rename = "policy:read")]
  #[strum(serialize = "policy:read")]
  PolicyRead,
  /// Create policies for the managed groups, granting no more than
  /// the caller holds.
  #[serde(rename = "policy:create")]
  #[strum(serialize = "policy:create")]
  PolicyCreate,
  /// Update the policies of the managed groups, granting no more
  /// than the caller holds.
  #[serde(rename = "policy:update")]
  #[strum(serialize = "policy:update")]
  PolicyUpdate,
  /// Delete the policies of the managed groups.
  #[serde(rename = "policy:delete")]
  #[strum(serialize = "policy:delete")]
  PolicyDelete,

  // ==== ROLE ====
  /// See roles and the capabilities they hold.
  #[serde(rename = "role:read")]
  #[strum(serialize = "role:read")]
  RoleRead,
  /// Create custom roles.
  #[serde(rename = "role:create")]
  #[strum(serialize = "role:create")]
  RoleCreate,
  /// Update roles, built-in ones included, and reset a built-in
  /// role to its definition. The change needs `policy:update`
  /// reaching every policy granting the role, and must add nothing
  /// the caller lacks to them.
  #[serde(rename = "role:update")]
  #[strum(serialize = "role:update")]
  RoleUpdate,
  /// Delete custom roles.
  #[serde(rename = "role:delete")]
  #[strum(serialize = "role:delete")]
  RoleDelete,

  // ==== LOG ====
  /// Read the audit log and the activity it charts.
  #[serde(rename = "log:read")]
  #[strum(serialize = "log:read")]
  LogRead,

  // ==== OVERVIEW ====
  /// Search, within what the other capabilities show.
  #[serde(rename = "search:read")]
  #[strum(serialize = "search:read")]
  SearchRead,
  /// Count entities for the dashboard, within what the other
  /// capabilities show.
  #[serde(rename = "count:read")]
  #[strum(serialize = "count:read")]
  CountRead,
  /// See what needs attention on the dashboard, within what the
  /// other capabilities show.
  #[serde(rename = "health:read")]
  #[strum(serialize = "health:read")]
  HealthRead,
  /// See the archive overview, within what the other
  /// capabilities show.
  #[serde(rename = "archive:list")]
  #[strum(serialize = "archive:list")]
  ArchiveList,
}

/// The policy scope a [Capability] applies to: the policy must
/// hold a scope of this kind for the capability to reach anything.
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
  EnumIter,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum ScopeKind {
  /// `environments`.
  Environment,
  /// `filesystems`.
  Filesystem,
  /// The container of a checkpoint's target: `environments` for a
  /// secret's checkpoints, `filesystems` for a file's.
  Container,
  /// `encryption_keys`.
  EncryptionKey,
  /// `providers`.
  Provider,
  /// `managed_groups`: the principals
  /// (users, devices, onboarding keys) whose groups all fall
  /// within them.
  ManagedGroup,
  /// No scope: the capability applies to the whole Core.
  Global,
}

/// A capability as [ListCapabilities] serves it: the catalog entry.
///
/// [ListCapabilities]: crate::api::read::ListCapabilities
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CapabilityEntity {
  /// The capability, `area:verb`.
  pub capability: Capability,
  /// The entity it acts on: the name's part before the `:`.
  pub area: String,
  /// The policy scope it applies to.
  pub scope_kind: ScopeKind,
  /// Whether it manages Core rather than using what it stores.
  /// Devices never hold the control plane.
  pub control_plane: bool,
  /// What it grants.
  pub description: String,
}

/// Where a client holds a capability, as [GetMyAccess] serves it.
///
/// [GetMyAccess]: crate::api::read::GetMyAccess
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CapabilityGrant {
  /// The capability.
  pub capability: Capability,
  /// Held on everything of its scope's kind (a global capability:
  /// held).
  pub all: bool,
  /// Otherwise the ids it is held on: of environments,
  /// filesystems, encryption keys or providers, or the group names
  /// of the managed groups. The environments below a subtree it is
  /// held on (`subtrees`) are listed too, as they are now.
  pub ids: Vec<String>,
  /// The environments it is held on every environment below of,
  /// current and future: the anchors of the subtree entries
  /// (`"<id>/*"`) of the policies granting it, by id.
  pub subtrees: Vec<String>,
  /// The path entries it is held on, as the policies granting it
  /// write them: `"<filesystem id>/<path>"` for a node,
  /// `"<filesystem id>/<path>/*"` for everything below a folder.
  /// The filesystem itself is not among `ids` through them.
  pub paths: Vec<String>,
  /// The container kinds (`Environment`, `Filesystem`) it is held on
  /// everything of, besides `ids`: a checkpoint capability held on
  /// every environment or every filesystem alone. `all` covers both.
  pub all_kinds: Vec<ScopeKind>,
}

impl From<Capability> for CapabilityEntity {
  fn from(capability: Capability) -> CapabilityEntity {
    CapabilityEntity {
      capability,
      area: capability.area().to_string(),
      scope_kind: capability.scope_kind(),
      control_plane: capability.is_control_plane(),
      description: capability.description(),
    }
  }
}

impl Capability {
  /// The `area:verb` name, as it is serialized.
  pub fn name(self) -> &'static str {
    self.into()
  }

  /// The entity the capability acts on: the name's part before the
  /// `:`.
  pub fn area(self) -> &'static str {
    self.name().split_once(':').map_or("", |(area, _)| area)
  }

  /// The action: the name's part after the `:`.
  pub fn verb(self) -> &'static str {
    self.name().split_once(':').map_or("", |(_, verb)| verb)
  }

  /// The catalog description: the variant's doc comment on one
  /// line.
  pub fn description(self) -> String {
    self
      .get_documentation()
      .unwrap_or_default()
      .lines()
      .map(str::trim)
      .collect::<Vec<_>>()
      .join(" ")
  }

  /// The policy scope the capability applies to.
  pub fn scope_kind(self) -> ScopeKind {
    use Capability::*;
    match self {
      SecretList | SecretRead | SecretCreate | SecretUpdate
      | SecretRename | SecretMove | SecretDelete | SecretRestore
      | SecretPurge | EnvironmentList | EnvironmentUpdate
      | EnvironmentRename | EnvironmentMove | EnvironmentAttach
      | EnvironmentDelete | EnvironmentRestore | EnvironmentPurge
      | MappingList | MappingMove
      | MappingCreate | MappingUpdate | MappingDelete => {
        ScopeKind::Environment
      }
      FileList | FileRead | FileCreate | FileUpdate | FileRename
      | FileMove | FileDelete | FileRestore | FilePurge
      | FilesystemList | FilesystemUpdate | FilesystemRename
      | FilesystemSource | FilesystemDelete
      | FilesystemRestore | FilesystemPurge => ScopeKind::Filesystem,
      CheckpointUpdate | CheckpointDelete => ScopeKind::Container,
      EncryptionKeyList
      | EncryptionKeyRead
      | EncryptionKeyUpdate
      | EncryptionKeyRename
      | EncryptionKeyInitialize
      | EncryptionKeyUninitialize
      | EncryptionKeyRotate
      | EncryptionKeyAttach
      | EncryptionKeyCustody
      | EncryptionKeyWrap
      | EncryptionKeyDelete
      | EncryptionKeyRestore
      | EncryptionKeyPurge => ScopeKind::EncryptionKey,
      ProviderList | ProviderRead | ProviderUpdate | ProviderConnect
      | ProviderAttach | ProviderDelete | ProviderRestore
      | ProviderPurge => ScopeKind::Provider,
      DeviceRead | DeviceCreate | DeviceUpdate | DeviceCredential
      | DeviceCommand | DeviceDelete | OnboardingKeyRead
      | OnboardingKeyCreate | OnboardingKeyUpdate
      | OnboardingKeyDelete | UserList | UserRead | UserCreate
      | UserUpdate | UserSession | UserCredential | UserDelete
      // A policy write reaches the policies whose groups all fall
      // within the managed groups, like a principal.
      | PolicyCreate | PolicyUpdate | PolicyDelete => {
        ScopeKind::ManagedGroup
      }
      // Every policy shows to a reader.
      PolicyRead | RoleRead | RoleCreate | RoleUpdate | RoleDelete
      | LogRead
      | SearchRead | CountRead | HealthRead | ArchiveList
      // Creating takes no target: a new resource is in no scope.
      | EnvironmentCreate | FilesystemCreate | EncryptionKeyCreate
      | ProviderCreate => ScopeKind::Global,
    }
  }

  /// The `list` capabilities holding this one implies, on the same
  /// scope: any capability on an entity makes it visible, and so
  /// does any capability on what a container holds (a secret's
  /// capabilities show its environment, a checkpoint's its
  /// environment or filesystem). Reading an environment's secrets
  /// shows its secret mappings too: its values resolve through
  /// them. A global capability targets no entity, so it shows none.
  pub fn implied_lists(self) -> Vec<Capability> {
    if self.scope_kind() == ScopeKind::Global {
      return Vec::new();
    }
    if self == Capability::SecretRead {
      return vec![
        Capability::SecretList,
        Capability::EnvironmentList,
        Capability::MappingList,
      ];
    }
    let own = Capability::from_str(&format!("{}:list", self.area()))
      .ok()
      .filter(|list| *list != self);
    let containers: &[Capability] = match self.scope_kind() {
      ScopeKind::Environment => &[Capability::EnvironmentList],
      ScopeKind::Filesystem => &[Capability::FilesystemList],
      ScopeKind::Container => {
        &[Capability::EnvironmentList, Capability::FilesystemList]
      }
      _ => &[],
    };
    let mut lists = own.into_iter().collect::<Vec<_>>();
    for container in containers {
      if *container != self && !lists.contains(container) {
        lists.push(*container);
      }
    }
    lists
  }

  /// Whether the capability manages Core rather than using what it
  /// stores. The data plane is the secrets, the files and WrapKey /
  /// UnwrapKey. Everything else is the control plane, which devices
  /// never hold.
  pub fn is_control_plane(self) -> bool {
    !matches!(self.area(), "secret" | "file")
      && self != Capability::EncryptionKeyWrap
  }

  /// Whether a grant gives the capability to a device: the secrets
  /// and the files alone. WrapKey / UnwrapKey, the rest of the data
  /// plane, serve another Core, which calls them as a user.
  pub fn applies_to_devices(self) -> bool {
    matches!(self.area(), "secret" | "file")
  }
}

#[cfg(test)]
mod tests {
  use std::collections::HashSet;

  use strum::IntoEnumIterator as _;

  use super::*;

  /// The areas whose entities are archived on delete: they have
  /// `restore` and `purge` next to `delete`.
  const ARCHIVED_AREAS: &[&str] = &[
    "secret",
    "file",
    "environment",
    "filesystem",
    "encryption_key",
    "provider",
  ];

  /// Every capability serializes as its `area:verb` name, and the
  /// name parses back, with serde and with strum alike.
  #[test]
  fn names_round_trip() {
    for capability in Capability::iter() {
      let name = capability.name();
      assert_eq!(
        serde_json::to_string(&capability).unwrap(),
        format!("\"{name}\"")
      );
      assert_eq!(
        serde_json::from_str::<Capability>(&format!("\"{name}\""))
          .unwrap(),
        capability
      );
      assert_eq!(capability.to_string(), name);
      assert_eq!(Capability::from_str(name).unwrap(), capability);
    }
    assert!(
      serde_json::from_str::<Capability>("\"secret\"").is_err()
    );
    assert!(
      serde_json::from_str::<Capability>("\"Secret:Read\"").is_err()
    );
  }

  /// The catalog lists every capability once, named `area:verb` in
  /// snake_case, with a description and one scope kind per area.
  #[test]
  fn catalog_is_complete() {
    let mut names = HashSet::new();
    let mut area_scopes = std::collections::HashMap::new();
    for capability in Capability::iter() {
      let name = capability.name();
      assert!(names.insert(name), "{name} is listed twice");
      let (area, verb) = name.split_once(':').unwrap();
      assert_eq!(
        (capability.area(), capability.verb()),
        (area, verb)
      );
      for part in [area, verb] {
        assert!(
          !part.is_empty()
            && !part.starts_with('_')
            && !part.ends_with('_')
            && part
              .chars()
              .all(|c| c.is_ascii_lowercase() || c == '_'),
          "{name}"
        );
      }
      // Singular areas.
      assert!(!area.ends_with('s'), "{name}");
      assert!(
        capability.description().len() > 10,
        "{name} has no description"
      );
      assert!(!capability.description().contains('\n'));
      // One scope kind per area, but for the creates of the
      // entities a scope names (a new one is in no scope yet), and
      // `policy:read`, which shows every policy while the writes
      // reach the managed groups' policies.
      if (verb == "create"
        && capability.scope_kind() == ScopeKind::Global)
        || capability == Capability::PolicyRead
      {
        continue;
      }
      let scope =
        area_scopes.entry(area).or_insert(capability.scope_kind());
      assert_eq!(*scope, capability.scope_kind(), "{name}");
    }
    assert_eq!(names.len(), 95);
  }

  /// `restore` and `purge` exist exactly on the areas archived on
  /// delete. Everywhere else `delete` is permanent.
  #[test]
  fn archived_areas_restore_and_purge() {
    let areas = Capability::iter()
      .map(Capability::area)
      .collect::<HashSet<_>>();
    for area in areas {
      let holds = |verb: &str| {
        Capability::from_str(&format!("{area}:{verb}")).is_ok()
      };
      let archived = ARCHIVED_AREAS.contains(&area);
      assert_eq!(holds("restore"), archived, "{area}:restore");
      assert_eq!(holds("purge"), archived, "{area}:purge");
      if archived {
        assert!(holds("delete"), "{area}:delete");
      }
    }
  }

  /// The data plane is the contents and the kms use of a key:
  /// what a device may hold.
  #[test]
  fn data_plane() {
    let data = Capability::iter()
      .filter(|capability| !capability.is_control_plane())
      .map(Capability::name)
      .collect::<Vec<_>>();
    assert_eq!(
      data,
      [
        "secret:list",
        "secret:read",
        "secret:create",
        "secret:update",
        "secret:rename",
        "secret:move",
        "secret:delete",
        "secret:restore",
        "secret:purge",
        "file:list",
        "file:read",
        "file:create",
        "file:update",
        "file:rename",
        "file:move",
        "file:delete",
        "file:restore",
        "file:purge",
        "encryption_key:wrap",
      ]
    );
  }
  /// Any capability on an entity implies its `list` and its
  /// container's, and nothing else.
  #[test]
  fn implied_lists() {
    use Capability::*;
    for (capability, lists) in [
      (SecretUpdate, vec![SecretList, EnvironmentList]),
      (SecretRead, vec![SecretList, EnvironmentList, MappingList]),
      (EnvironmentCreate, vec![]),
      (SecretList, vec![EnvironmentList]),
      (EnvironmentUpdate, vec![EnvironmentList]),
      (EnvironmentList, vec![]),
      (MappingCreate, vec![MappingList, EnvironmentList]),
      (FileRead, vec![FileList, FilesystemList]),
      (FilesystemSource, vec![FilesystemList]),
      (CheckpointUpdate, vec![EnvironmentList, FilesystemList]),
      (EncryptionKeyWrap, vec![EncryptionKeyList]),
      (ProviderAttach, vec![ProviderList]),
      (UserSession, vec![UserList]),
      (DeviceCommand, vec![]),
      (SearchRead, vec![]),
    ] {
      assert_eq!(capability.implied_lists(), lists, "{capability}");
    }
    for capability in Capability::iter() {
      for list in capability.implied_lists() {
        assert_eq!(
          list.verb(),
          "list",
          "{capability} implies {list}"
        );
      }
    }
  }
}
