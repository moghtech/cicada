use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::entities::{Iso8601Timestamp, capability::Capability};

/// A scope list holding this alone grants everything of its kind,
/// current and future: `environments = ["*"]`.
pub const SCOPE_ALL: &str = "*";

/// An environment id with this appended is a subtree entry of
/// `environments`: `"<id>/*"` covers every environment below that
/// one, at any depth, current and future, archived ones included.
/// It does not cover the environment itself, which its own id
/// entry does. It follows the environment through renames and
/// moves, like an id.
///
/// A path entry of `filesystems` (`"<filesystem id>/<path>"`, the
/// node at that path) takes it too: `"<filesystem id>/<path>/*"`
/// covers everything below the folder at the path, current and
/// future, archived nodes included, never the folder itself. The
/// filesystem is held by id, the path by its text: a node renamed
/// or moved out of the path leaves the entry, and one placed at it
/// takes it. A path need not exist when the policy is written.
///
/// A prefix entry of `managed_groups` (`"<prefix>/*"`) reaches
/// every group named `<prefix>/...`, at any depth, current and
/// future, never the group `<prefix>` itself, which its own name
/// entry does. No principal is named like one.
pub const SUBTREE_SUFFIX: &str = "/*";

/// Grants groups capabilities over scopes. The capabilities are
/// the policy's `capabilities` together with those of its `roles`.
/// Each applies to the scope of its kind ([ScopeKind]): the
/// environment, filesystem, encryption key and provider
/// capabilities to `environments` / `filesystems` /
/// `encryption_keys` / `providers`, the device, onboarding key and
/// user capabilities to the principals whose groups all fall within
/// `managed_groups`, and the policy capabilities to the policies whose
/// groups do. A scope holding `"*"` alone ([SCOPE_ALL])
/// covers everything of its kind, current and future; `groups =
/// ["*"]` applies the policy to everyone, users and devices alike.
///
/// [ScopeKind]: crate::entities::capability::ScopeKind
///
/// A group also reads the environment whose path is its name and
/// the filesystem of its name, without a policy (implied group
/// access, unless the Core config
/// sets `disable_implied_group_access`, for users or devices alone
/// `disable_user_implied_group_access` /
/// `disable_device_implied_group_access`).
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
  /// The groups to which this policy applies, or `["*"]` for
  /// everyone: every user and every device, current and future.
  pub groups: Vec<String>,
  /// The roles the policy grants, as written: a built-in role's
  /// name, a custom role's id.
  pub roles: Vec<String>,
  /// The names of `roles`, index aligned with it.
  pub role_names: Vec<String>,
  /// The capabilities the policy grants besides its roles', as
  /// written.
  pub capabilities: Vec<Capability>,
  /// What the policy grants: its capabilities and its roles',
  /// deduped, in catalog order. A capability whose scope the policy
  /// lacks reaches nothing and is left out. Derived, read-only.
  pub effective_capabilities: Vec<Capability>,
  /// The environments the capabilities scoped by environment apply
  /// to, or `["*"]` for every environment. An id covers that
  /// environment, and what it inherits from its ancestors. A
  /// subtree entry `"<id>/*"` ([SUBTREE_SUFFIX]) covers every
  /// environment below that one, current and future.
  pub environments: Vec<String>,
  /// The current paths of `environments` (`app/prod`, `app/*` for a
  /// subtree entry), index aligned with it (`["*"]` for every
  /// environment). Resolved when read, so the list follows renames
  /// and reparenting.
  pub environment_names: Vec<String>,
  /// The filesystems the capabilities scoped by filesystem apply to,
  /// or `["*"]` for every filesystem. A filesystem id covers the
  /// whole filesystem. A path entry `"<id>/<path>"` covers the node
  /// at that path, and `"<id>/<path>/*"` ([SUBTREE_SUFFIX]) everything
  /// below the folder at the path, current and future, never the
  /// folder itself.
  pub filesystems: Vec<String>,
  /// The current names of `filesystems`, index aligned with it
  /// (`["*"]` for every filesystem): a path entry reads
  /// `"<name>/<path>"`, with `/*` for a folder entry. Resolved when
  /// read, so the list follows renames.
  pub filesystem_names: Vec<String>,
  /// The encryption keys the capabilities scoped by key apply to,
  /// by id, or `["*"]` for every key. A key serves WrapKey /
  /// UnwrapKey while it holds the `kms` flag.
  pub encryption_keys: Vec<String>,
  /// The current names of `encryption_keys`, index aligned with
  /// it. Resolved when read, so the list follows renames.
  pub encryption_key_names: Vec<String>,
  /// The providers the capabilities scoped by provider apply to,
  /// by id, or `["*"]` for every provider.
  pub providers: Vec<String>,
  /// The current names of `providers`, index aligned with it.
  /// Resolved when read, so the list follows renames.
  pub provider_names: Vec<String>,
  /// The groups the device, onboarding key and user capabilities
  /// and the policy capabilities apply within, or `["*"]` for every group:
  /// such a capability reaches a principal, or a policy, whose
  /// groups all fall within these. A group is named, or below a
  /// prefix entry `"<prefix>/*"` ([SUBTREE_SUFFIX]): every group
  /// named `<prefix>/...`, at any depth, current and future, never
  /// `<prefix>` itself. A principal or policy of no
  /// group, and a policy for everyone, take `["*"]`. Admins are
  /// never reached.
  pub managed_groups: Vec<String>,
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
  /// Sort by creation time, newest first.
  CreatedAt,
  /// Sort by last update time, most recent first.
  UpdatedAt,
}
