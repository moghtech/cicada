use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::entities::{
  Iso8601Timestamp, encryption_key::EncryptionKeyId,
  environment::EnvironmentId, filesystem::FilesystemId,
};

/// Give groups access to filesystems and nodes, to the secrets of
/// secret environments, and to the WrapKey / UnwrapKey api of
/// encryption keys holding the `kms` flag. A group also reads the
/// environment whose path is its name and the filesystem of its
/// name, and uses the kms key of its name, without a policy
/// (implied group access, unless the Core config sets
/// `disable_implied_group_access`, for users or devices alone
/// `disable_user_implied_group_access` /
/// `disable_device_implied_group_access`): policies grant write
/// access, and access to anything named otherwise.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct PolicyRecord {
  /// The unique policy id
  pub id: PolicyId,
  /// The name of the policy. Must be unique.
  pub name: String,
  /// Whether the policy is enabled.
  pub enabled: bool,
  /// The groups to which this policy applies.
  pub groups: Vec<String>,
  /// Secret environments the groups may read secrets in, values
  /// included (secret reads, env file exports, Vault API reads,
  /// interpolation into files), and with `secret_write` also
  /// manage secrets in. A grant also covers what the environment
  /// inherits from its ancestors, never its descendants.
  /// Bypassed by `all_environments`.
  pub environments: Vec<EnvironmentId>,
  /// The current paths of `environments` (`app/prod`), index
  /// aligned with it. Resolved when read, so the list follows
  /// renames and reparenting. Ignored on write: environments are
  /// granted by id.
  pub environment_names: Vec<String>,
  /// Grant every environment, current and future, instead of the
  /// `environments` list. The list is kept (but ignored) while
  /// this is on, so turning it back off restores it.
  pub all_environments: bool,
  /// Let the groups create / update / delete secrets in the
  /// granted environments (`environments`, or
  /// `all_environments`). Otherwise the groups can read the
  /// secrets, values included (secret reads, env file exports,
  /// Vault API reads, interpolation), but not change them.
  pub secret_write: bool,
  /// Filesystems the groups can access.
  /// Bypassed by `all_filesystems`.
  pub filesystems: Vec<FilesystemId>,
  /// The current names of `filesystems`, index aligned with it.
  /// Resolved when read, so the list follows renames. Ignored on
  /// write: filesystems are granted by id.
  pub filesystem_names: Vec<String>,
  /// Grant every filesystem, current and future, instead of the
  /// `filesystems` list. The list is kept (but ignored) while
  /// this is on, so turning it back off restores it.
  pub all_filesystems: bool,
  /// Give the groups write access to configured filesystems.
  /// Otherwise access is read only.
  pub filesystem_write: bool,
  /// Encryption keys the groups may use through the WrapKey /
  /// UnwrapKey api (Cicada as a KMS), while the key holds the
  /// `kms` flag. Bypassed by `all_encryption_keys`.
  pub encryption_keys: Vec<EncryptionKeyId>,
  /// The current names of `encryption_keys`, index aligned with
  /// it. Resolved when read, so the list follows renames. Ignored
  /// on write: keys are granted by id.
  pub encryption_key_names: Vec<String>,
  /// Grant every encryption key holding the `kms` flag, current
  /// and future, instead of the `encryption_keys` list. The list
  /// is kept (but ignored) while this is on, so turning it back
  /// off restores it.
  pub all_encryption_keys: bool,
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
pub struct PolicyId(pub String);

crate::resource_id!(PolicyId, "policy");

/// The sortable [crate::api::read::ListPolicies] columns. The
/// serialized variant names double as the UI table's column ids.
#[typeshare]
#[derive(
  Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum PolicySortBy {
  /// Sort by name (case insensitive), A to Z. Default.
  #[default]
  Name,
  /// Sort by enabled, enabled policies first.
  Enabled,
  /// Sort by filesystem write access, writers first.
  FilesystemWrite,
  /// Sort by secret write access, writers first.
  SecretWrite,
  /// Sort by creation time, newest first.
  CreatedAt,
  /// Sort by last update time, most recent first.
  UpdatedAt,
}
