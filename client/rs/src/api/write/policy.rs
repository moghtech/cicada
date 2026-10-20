use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::write::CicadaWriteRequest,
  entities::{
    encryption_key::EncryptionKeyId,
    environment::EnvironmentId,
    filesystem::FilesystemId,
    policy::{PolicyId, PolicyRecord},
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/CreatePolicy",
  description = "Create a new policy",
  request_body(content = CreatePolicy),
  responses(
    (status = 200, description = "The created policy", body = CreatePolicyResponse),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn create_policy() {}

/// Create a policy. Admin only.
/// Response: [CreatePolicyResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(CreatePolicyResponse)]
#[error(mogh_error::Error)]
pub struct CreatePolicy {
  /// The name of the policy. Stored trimmed; empty or over 255
  /// bytes is refused (400 Bad Request).
  pub name: String,
  /// Whether the policy is enabled / active.
  #[serde(default = "default_enabled")]
  pub enabled: bool,
  /// The groups to which this policy applies. Stored trimmed,
  /// without empty or repeated groups.
  pub groups: Option<Vec<String>>,
  /// Filesystems the groups can access. Duplicate ids are
  /// ignored.
  pub filesystems: Option<Vec<FilesystemId>>,
  /// Grant every filesystem, current and future, bypassing
  /// `filesystems`.
  #[serde(default)]
  pub all_filesystems: bool,
  /// Secret environments the groups may read secrets in, values
  /// included (secret reads, env file exports, Vault API reads,
  /// interpolation into files), and with `secret_write` also
  /// manage secrets in. A grant also covers what the environment
  /// inherits from its ancestors, never its descendants.
  /// Duplicate ids are ignored.
  pub environments: Option<Vec<EnvironmentId>>,
  /// Grant every environment, current and future, bypassing
  /// `environments`.
  #[serde(default)]
  pub all_environments: bool,
  /// Give the groups write access to configured filesystems.
  /// Otherwise access is read only.
  #[serde(default)]
  pub filesystem_write: bool,
  /// Let the groups create / update / delete secrets in the
  /// granted environments. Otherwise the groups can read the
  /// secrets, values included, but not change them.
  #[serde(default)]
  pub secret_write: bool,
  /// Encryption keys the groups may use through the WrapKey /
  /// UnwrapKey api, while the key holds the `kms` flag. Duplicate
  /// ids are ignored.
  pub encryption_keys: Option<Vec<EncryptionKeyId>>,
  /// Grant every encryption key holding the `kms` flag, current
  /// and future, bypassing `encryption_keys`.
  #[serde(default)]
  pub all_encryption_keys: bool,
}

fn default_enabled() -> bool {
  true
}

/// Response for [CreatePolicy].
#[typeshare]
pub type CreatePolicyResponse = PolicyRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdatePolicy",
  description = "Update a policy",
  request_body(content = UpdatePolicy),
  responses(
    (status = 200, description = "The updated policy", body = UpdatePolicyResponse),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_policy() {}

/// Update a policy. Admin only.
/// Response: [UpdatePolicyResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdatePolicyResponse)]
#[error(mogh_error::Error)]
pub struct UpdatePolicy {
  /// The policy ID
  pub id: PolicyId,
  /// The name of the policy, under [CreatePolicy]'s rule.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  /// Whether the policy is enabled / active
  #[serde(skip_serializing_if = "Option::is_none")]
  pub enabled: Option<bool>,
  /// The groups to which this policy applies, normalized like
  /// [CreatePolicy]'s.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub groups: Option<Vec<String>>,
  /// Filesystems the groups can access, replacing the list.
  /// Duplicate ids are ignored.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub filesystems: Option<Vec<FilesystemId>>,
  /// Grant every filesystem, current and future, bypassing
  /// `filesystems`.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub all_filesystems: Option<bool>,
  /// Secret environments the groups may read secrets in (values
  /// included) and, with `secret_write`, manage secrets in,
  /// replacing the list. A grant also covers what the environment
  /// inherits from its ancestors, never its descendants.
  /// Duplicate ids are ignored.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub environments: Option<Vec<EnvironmentId>>,
  /// Grant every environment, current and future, bypassing
  /// `environments`.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub all_environments: Option<bool>,
  /// Give the groups write access to configured filesystems.
  /// Otherwise access is read only.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub filesystem_write: Option<bool>,
  /// Let the groups create / update / delete secrets in the
  /// granted environments. Otherwise the groups can read the
  /// secrets, values included, but not change them.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub secret_write: Option<bool>,
  /// Encryption keys the groups may use through the WrapKey /
  /// UnwrapKey api, while the key holds the `kms` flag, replacing
  /// the list. Duplicate ids are ignored.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub encryption_keys: Option<Vec<EncryptionKeyId>>,
  /// Grant every encryption key holding the `kms` flag, current
  /// and future, bypassing `encryption_keys`.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub all_encryption_keys: Option<bool>,
}

/// Response for [UpdatePolicy].
#[typeshare]
pub type UpdatePolicyResponse = PolicyRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/DeletePolicy",
  description = "Delete a policy",
  request_body(content = DeletePolicy),
  responses(
    (status = 200, description = "The deleted policy", body = DeletePolicyResponse),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 404, description = "Policy not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn delete_policy() {}

/// Delete a policy. Admin only.
/// Response: [DeletePolicyResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(DeletePolicyResponse)]
#[error(mogh_error::Error)]
pub struct DeletePolicy {
  /// The policy ID
  pub id: PolicyId,
}

/// Response for [DeletePolicy].
#[typeshare]
pub type DeletePolicyResponse = PolicyRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/BatchDeletePolicies",
  description = "Batch delete policies",
  request_body(content = BatchDeletePolicies),
  responses(
    (status = 200, description = "The deleted policies", body = [PolicyRecord]),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_delete_policies() {}

/// Batch delete policies. Admin only.
/// Response: [BatchDeletePoliciesResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchDeletePoliciesResponse)]
#[error(mogh_error::Error)]
pub struct BatchDeletePolicies {
  /// The policy IDs
  pub ids: Vec<PolicyId>,
}

/// Response for [BatchDeletePolicies].
#[typeshare]
pub type BatchDeletePoliciesResponse = Vec<PolicyRecord>;
