use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::entities::{
  capability::{Capability, ScopeKind},
  policy::PolicyId,
};

/// A user or device whose access is inspected
/// ([GetEffectiveAccess], [ExplainAccess]).
///
/// [GetEffectiveAccess]: crate::api::read::GetEffectiveAccess
/// [ExplainAccess]: crate::api::read::ExplainAccess
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(tag = "type", content = "id")]
pub enum AccessPrincipal {
  /// A user, by id or username.
  User(String),
  /// A device, by id.
  Device(String),
}

/// What [ExplainAccess] checks a capability on: a resource of the
/// capability's scope kind. A checkpoint capability takes an
/// environment or a filesystem, an identity capability (`device:`,
/// `onboarding_key:`, `user:`) the principal it would act on, a
/// policy write the policy. Each is addressed like its Get read
/// takes it.
///
/// [ExplainAccess]: crate::api::read::ExplainAccess
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(tag = "type", content = "id")]
pub enum AccessTarget {
  /// An environment, by id or path.
  Environment(String),
  /// A filesystem, by id or name: the capability on the whole
  /// filesystem. A path entry's holder is answered through [Node].
  ///
  /// [Node]: AccessTarget::Node
  Filesystem(String),
  /// A file or folder, by node id: the capability on that node, by
  /// its path (the filesystem whole, the node's own path entry, or a
  /// folder entry above it).
  Node(String),
  /// An encryption key, by id or the name of an active one.
  EncryptionKey(String),
  /// A provider, by id.
  Provider(String),
  /// A user, by id or username.
  User(String),
  /// A device, by id.
  Device(String),
  /// An onboarding key, by id.
  OnboardingKey(String),
  /// A policy, by id or name.
  Policy(String),
}

/// Where a grant of a capability comes from.
#[typeshare]
#[derive(
  Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum AccessSourceKind {
  /// A capability the policy names itself.
  Policy,
  /// A role the policy grants.
  Role,
  /// Implied group access: the environment whose path is one of the
  /// principal's groups, or the filesystem of a group's name.
  Implied,
}

/// One grant of a capability to a principal, with where it applies.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AccessSource {
  /// What grants it.
  pub kind: AccessSourceKind,
  /// The granting policy, for the policy and role kinds.
  pub policy: Option<PolicyId>,
  /// The name of `policy`.
  pub policy_name: Option<String>,
  /// The granting role, for the role kind: a built-in role's name,
  /// a custom role's id, as the policy writes it.
  pub role: Option<String>,
  /// The name of `role`.
  pub role_name: Option<String>,
  /// Applies to everything of the capability's scope kind (a global
  /// capability: held).
  pub all: bool,
  /// Otherwise the ids it applies to: of environments, filesystems,
  /// encryption keys or providers, or the entries of the managed
  /// groups (group names, and prefix entries `"<prefix>/*"` for
  /// every group below a prefix). The environments below a subtree
  /// it applies to (`subtrees`) are listed too, as they are now.
  pub ids: Vec<String>,
  /// The names of `ids`, index aligned with it: environment paths,
  /// the names of the other resources, the group names again.
  pub names: Vec<String>,
  /// The environments it applies to every environment below of,
  /// current and future: the anchors of the policy's subtree
  /// entries (`"<id>/*"`), by id.
  pub subtrees: Vec<String>,
  /// The paths of `subtrees`, index aligned with it.
  pub subtree_names: Vec<String>,
  /// The path entries it applies to, as the policy writes them:
  /// `"<filesystem id>/<path>"` for a node,
  /// `"<filesystem id>/<path>/*"` for everything below a folder.
  pub paths: Vec<String>,
  /// The names of `paths`, index aligned with it: the filesystem's
  /// name followed by the path, and `/*` for a folder entry.
  pub path_names: Vec<String>,
  /// The container kinds (`Environment`, `Filesystem`) it applies to
  /// everything of, besides `ids`: a checkpoint capability of a
  /// policy for every environment or every filesystem alone. `all`
  /// covers both.
  pub all_kinds: Vec<ScopeKind>,
}

/// A capability a principal holds: where, and the grants it comes
/// from ([GetEffectiveAccess]).
///
/// [GetEffectiveAccess]: crate::api::read::GetEffectiveAccess
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct EffectiveCapability {
  /// The capability.
  pub capability: Capability,
  /// Held on everything of its scope kind (a global capability:
  /// held).
  pub all: bool,
  /// Otherwise the ids it is held on, the union of its sources'.
  pub ids: Vec<String>,
  /// The names of `ids`, index aligned with it.
  pub names: Vec<String>,
  /// The environments it is held on every environment below of,
  /// the union of its sources' (see [AccessSource::subtrees]).
  pub subtrees: Vec<String>,
  /// The paths of `subtrees`, index aligned with it.
  pub subtree_names: Vec<String>,
  /// The path entries it is held on, the union of its sources'
  /// (see [AccessSource::paths]).
  pub paths: Vec<String>,
  /// The names of `paths`, index aligned with it.
  pub path_names: Vec<String>,
  /// The container kinds it is held on everything of, besides `ids`
  /// (see [AccessSource::all_kinds]).
  pub all_kinds: Vec<ScopeKind>,
  /// The grants it comes from, each with where it applies.
  pub sources: Vec<AccessSource>,
}

/// Why [ExplainAccess] finds a capability denied.
///
/// [ExplainAccess]: crate::api::read::ExplainAccess
#[typeshare]
#[derive(
  Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum AccessDenial {
  /// A device holds the `secret:` and `file:` capabilities alone.
  /// No grant gives it another.
  DeviceCapability,
  /// The target is an admin. The identity capabilities never reach
  /// an admin user, but for `user:list`, which names one (admins
  /// show as the actors of the audit log).
  AdminTarget,
  /// No grant gives the capability on the target.
  NotGranted,
  /// The grants give it, but the principal is disabled, and Core
  /// refuses it before any capability counts.
  Disabled,
  /// The grants give it, but the principal is a workload user, and
  /// the capability mints credentials, which no workload user may
  /// do: `device:credential` and `onboarding_key:create`. (Of
  /// `device:create` the public keys are refused it too, of
  /// `onboarding_key:update` a new public key or rule, and of
  /// `user:create` a password, while the rest of those writes stays
  /// open to it: it creates a device without a key.)
  WorkloadCredential,
}
