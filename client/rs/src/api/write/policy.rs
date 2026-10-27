use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::write::CicadaWriteRequest,
  entities::{
    capability::Capability,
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
    (status = 400, description = "An unknown role or id, or a capability without its scope", body = mogh_error::Serror),
    (status = 403, description = "Needs policy:create over the policy's groups, and every grant of the policy", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn create_policy() {}

/// Create a policy. Needs `policy:create` within the managed groups
/// over the policy's `groups`: all of them fall within, and a policy
/// for everyone (`["*"]`) or of no group takes `["*"]`.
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
  /// The groups to which this policy applies, or `["*"]` alone for
  /// everyone: every user and every device, current and future.
  /// Stored trimmed, without empty or repeated groups.
  pub groups: Option<Vec<String>>,
  /// The roles to grant: a built-in role by its name, a custom
  /// role by its id ([ListRoles]). An unknown role, or a built-in
  /// role by its id, is a 400. Repeated roles are ignored, and the
  /// policy reads them back in the order given.
  ///
  /// [ListRoles]: crate::api::read::ListRoles
  pub roles: Option<Vec<String>>,
  /// The capabilities to grant besides the roles'. Each needs the
  /// policy to hold a scope of its kind (`secret:*` the
  /// environments, `file:*` the filesystems, `encryption_key:*` the
  /// encryption keys, `provider:*` the providers, `device:*` /
  /// `onboarding_key:*` / `user:*` and the policy writes the managed
  /// groups; the global capabilities none): a 400 otherwise.
  /// Repeated capabilities
  /// are ignored. The caller must hold everything the policy grants
  /// (403 otherwise).
  pub capabilities: Option<Vec<Capability>>,
  /// The environments the environment scoped capabilities apply
  /// to, or `["*"]` alone for every environment, current and future.
  /// An id covers that environment, and what it inherits from its
  /// ancestors. A subtree entry `"<id>/*"`
  /// ([SUBTREE_SUFFIX](crate::entities::policy::SUBTREE_SUFFIX))
  /// covers every environment below that one, current and future,
  /// but not the environment itself: list both to cover both.
  /// Granting a subtree takes holding the capabilities over it, or
  /// over a subtree above it (403 otherwise). A malformed entry or
  /// an unknown id is a 400. Repeated entries are ignored.
  pub environments: Option<Vec<String>>,
  /// The filesystems the filesystem scoped capabilities apply to, or
  /// `["*"]` alone for every filesystem, current and future. A
  /// filesystem id covers the whole filesystem. A path entry
  /// `"<id>/<path>"` covers the node at that path, and
  /// `"<id>/<path>/*"`
  /// ([SUBTREE_SUFFIX](crate::entities::policy::SUBTREE_SUFFIX))
  /// everything below the folder at the path, current and future,
  /// but not the folder itself: list both to cover both. The
  /// filesystem is held by id and the path by its text, which need
  /// not exist yet. Granting a path entry takes holding the
  /// capabilities on the filesystem, on the same entry, or on a
  /// folder entry above it (403 otherwise). An unknown filesystem id,
  /// a path on `"*"` or on the filesystem alone (`"<id>/*"`: write
  /// the id), an empty or invalid component, or a path on another
  /// scope is a 400. Repeated entries are ignored.
  pub filesystems: Option<Vec<String>>,
  /// The encryption keys the key scoped capabilities apply to, by
  /// id, or `["*"]` alone for every key. An unknown id is a 400.
  /// Repeated ids are ignored.
  pub encryption_keys: Option<Vec<String>>,
  /// The providers the provider scoped capabilities apply to, by
  /// id, or `["*"]` alone for every provider. An unknown id is a
  /// 400. Repeated ids are ignored.
  pub providers: Option<Vec<String>>,
  /// The groups the device, onboarding key and user capabilities
  /// apply within, or `["*"]` alone for every group. Stored
  /// trimmed, without empty or repeated groups.
  pub managed_groups: Option<Vec<String>>,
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
    (status = 400, description = "An unknown role or id, or a capability without its scope", body = mogh_error::Serror),
    (status = 403, description = "Needs policy:update over the policy's groups before and after, and every grant the update adds", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_policy() {}

/// Update a policy. Needs `policy:update` within the managed groups
/// over the policy's `groups`, before and after the update, as
/// [CreatePolicy] takes it. Every field left out keeps its value,
/// and every list given replaces the stored one.
/// The capabilities and scopes are checked together after the
/// update, as [CreatePolicy] checks them. The caller must hold what
/// the update adds; adding groups (or enabling the policy) adds
/// everything it grants.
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
  /// The roles to grant, as [CreatePolicy] takes them.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub roles: Option<Vec<String>>,
  /// The capabilities to grant besides the roles', as
  /// [CreatePolicy] takes them.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub capabilities: Option<Vec<Capability>>,
  /// The environments, as [CreatePolicy] takes them.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub environments: Option<Vec<String>>,
  /// The filesystems, as [CreatePolicy] takes them.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub filesystems: Option<Vec<String>>,
  /// The encryption keys, as [CreatePolicy] takes them.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub encryption_keys: Option<Vec<String>>,
  /// The providers, as [CreatePolicy] takes them.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub providers: Option<Vec<String>>,
  /// The managed groups, as [CreatePolicy] takes them.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub managed_groups: Option<Vec<String>>,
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
    (status = 403, description = "Needs policy:delete over the policy's groups", body = mogh_error::Serror),
    (status = 404, description = "Policy not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn delete_policy() {}

/// Delete a policy. Needs `policy:delete` within the managed groups
/// over the policy's `groups`, as [CreatePolicy] takes it.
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
    (status = 403, description = "Needs policy:delete somewhere", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_delete_policies() {}

/// Batch delete policies. Needs `policy:delete` (403 otherwise);
/// the policies out of its reach are skipped, like those of
/// [DeletePolicy] would be refused.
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
