use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::entities::{
  device::DeviceId, encryption_key::EncryptionKeyId,
  environment::EnvironmentId, filesystem::FilesystemId,
  onboarding_key::OnboardingKeyId, policy::PolicyId, user::UserId,
};

/// Group entity produced by database query
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct GroupEntity {
  /// The name of the group
  pub name: String,
  /// The users assigned to the group
  pub users: Vec<UserId>,
  /// The devices assigned to the group
  pub devices: Vec<DeviceId>,
  /// The policies granted to the group
  pub policies: Vec<PolicyId>,
  /// The onboarding keys with this group attached
  pub onboarding_keys: Vec<OnboardingKeyId>,
  /// The environment whose path is the group's name, which the
  /// group's users and devices read without a policy (implied
  /// access, read only), each kind while implied group access is
  /// on for it (`GetCoreInfo.user_implied_group_access` /
  /// `device_implied_group_access`). Null when there is none, or
  /// when the Core config turns implied group access off for users
  /// and devices alike.
  pub environment: Option<EnvironmentId>,
  /// The filesystem named like the group, which the group's users
  /// and devices read without a policy (implied access, read
  /// only), each kind while implied group access is on for it
  /// (`GetCoreInfo.user_implied_group_access` /
  /// `device_implied_group_access`). Null when there is none, or
  /// when the Core config turns implied group access off for users
  /// and devices alike.
  pub filesystem: Option<FilesystemId>,
  /// The active encryption key named like the group, whether or
  /// not it holds the `kms` flag yet: the group's users use it
  /// through the WrapKey / UnwrapKey api without a policy (implied
  /// access) once it does, while implied group access is on for
  /// users (`GetCoreInfo.user_implied_group_access`). Null when
  /// there is none, or when the Core config turns implied group
  /// access off for users and devices alike.
  pub encryption_key: Option<EncryptionKeyId>,
}
