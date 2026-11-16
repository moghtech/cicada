use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::{
    access::{
      AccessDenial, AccessPrincipal, AccessSource, AccessTarget,
      EffectiveCapability,
    },
    capability::{Capability, CapabilityGrant},
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetMyAccess",
  description = "What the requesting client may do",
  request_body(content = GetMyAccess),
  responses(
    (status = 200, description = "The client's access", body = GetMyAccessResponse),
    (status = 403, description = "An onboarding or recovery key", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn get_my_access() {}

/// What the requesting client may do: every capability it holds,
/// its policies' and roles' and its implied access, with where.
/// Response: [GetMyAccessResponse].
#[typeshare]
#[derive(Debug, Clone, Default, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetMyAccessResponse)]
#[error(mogh_error::Error)]
pub struct GetMyAccess {}

/// Response for [GetMyAccess].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct GetMyAccessResponse {
  /// An admin: every capability on everything, and the
  /// powers only an admin holds, which no capability grants.
  pub admin: bool,
  /// Every capability the client holds, in catalog order.
  pub grants: Vec<CapabilityGrant>,
}

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetEffectiveAccess",
  description = "What a user or device may do, and the grants it comes from",
  request_body(content = GetEffectiveAccess),
  responses(
    (status = 200, description = "The principal's access", body = GetEffectiveAccessResponse),
    (status = 403, description = "Needs policy:read and user:read / device:read reaching the principal (an admin's access is an admin's to see)", body = mogh_error::Serror),
    (status = 404, description = "No such user or device", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn get_effective_access() {}

/// What a user or device may do: every capability it holds, with
/// where, and the grants it comes from (a policy's own capability,
/// a role the policy grants, implied group access). An admin holds
/// every capability on everything: `admin`, and no capability is
/// listed. A disabled principal is listed with what its grants give
/// once it is enabled.
///
/// Needs `policy:read` and `user:read` / `device:read` reaching the
/// principal (the caller's own user needs neither). An admin user is
/// an admin's to inspect.
/// Response: [GetEffectiveAccessResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetEffectiveAccessResponse)]
#[error(mogh_error::Error)]
pub struct GetEffectiveAccess {
  /// The user or device.
  pub principal: AccessPrincipal,
}

/// Response for [GetEffectiveAccess].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct GetEffectiveAccessResponse {
  /// The principal's id.
  pub id: String,
  /// The principal's username, or the device's name.
  pub name: String,
  /// Whether the principal is enabled. Core refuses a disabled one
  /// before any capability counts.
  pub enabled: bool,
  /// An admin user, holding every capability on everything,
  /// and the powers only an admin holds, which no capability grants.
  pub admin: bool,
  /// The groups the grants derive from.
  pub groups: Vec<String>,
  /// Whether implied group access applies to the principal's kind
  /// (the Core config).
  pub implied_access: bool,
  /// Every capability the principal holds, in catalog order. Empty
  /// for an admin.
  pub capabilities: Vec<EffectiveCapability>,
}

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ExplainAccess",
  description = "Whether a user or device holds a capability on a target, and why",
  request_body(content = ExplainAccess),
  responses(
    (status = 200, description = "The answer and the grants behind it", body = ExplainAccessResponse),
    (status = 400, description = "The target does not fit the capability's scope kind", body = mogh_error::Serror),
    (status = 403, description = "Needs policy:read and user:read / device:read reaching the principal, and the target's list (or read, for a principal)", body = mogh_error::Serror),
    (status = 404, description = "No such principal or target", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn explain_access() {}

/// Whether a user or device holds `capability` on `target`: the
/// grants that give it there, or why it is denied, with the grants
/// giving it elsewhere. An identity capability reaches a principal
/// whose groups all fall within the managed groups of its grants
/// (never an admin, but for `user:list`, which names admins in
/// [GetUsername](crate::api::read::GetUsername); and one of no group
/// from every group alone), and a policy capability a policy the
/// same way (one for everyone,
/// or of no group, from every group alone): the groups no grant
/// covers are named.
///
/// Needs what [GetEffectiveAccess] needs, and the target in sight:
/// the list capability of an environment, filesystem, encryption key
/// or provider, `file:list` on a node (or the node on the way down
/// to a path the caller holds), the read of a user, device or
/// onboarding key (an admin user an admin's), `policy:read`
/// reaching a policy. A file capability
/// takes a filesystem (held whole) or a node (by its path: the
/// filesystem whole, the node's own path entry, or a folder entry
/// above it). A target that does not fit the capability's scope
/// kind is a 400, and so is one sent for a global capability, or
/// none for another.
/// Response: [ExplainAccessResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ExplainAccessResponse)]
#[error(mogh_error::Error)]
pub struct ExplainAccess {
  /// The user or device.
  pub principal: AccessPrincipal,
  /// The capability.
  pub capability: Capability,
  /// What to check it on. None for a global capability.
  #[serde(default)]
  pub target: Option<AccessTarget>,
}

/// Response for [ExplainAccess].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ExplainAccessResponse {
  /// Whether the principal may use the capability on the target.
  pub allowed: bool,
  /// Why not, when it may not.
  pub denial: Option<AccessDenial>,
  /// An admin user, holding every capability on everything.
  pub admin: bool,
  /// Whether the principal is enabled.
  pub enabled: bool,
  /// The grants giving the capability on the target. For an
  /// identity capability or a policy write, those covering any of
  /// the target's groups.
  pub matched: Vec<AccessSource>,
  /// The grants giving the capability, but not on the target.
  pub elsewhere: Vec<AccessSource>,
  /// For an identity capability or a policy write: the target's
  /// groups outside the managed groups of every grant.
  pub outside_groups: Vec<String>,
}
