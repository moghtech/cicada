use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::{
    capability::CapabilityEntity,
    role::{RoleEntity, RoleId},
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListRoles",
  description = "List the roles policies grant",
  request_body(content = ListRoles),
  responses(
    (status = 200, description = "The roles", body = [RoleEntity]),
    (status = 403, description = "Needs role:read", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_roles() {}

/// List the roles policies grant, built-in and custom, with the
/// capabilities each holds and the ids of the policies granting it.
/// Needs `role:read`. Response: [ListRolesResponse].
#[typeshare]
#[derive(Debug, Clone, Default, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListRolesResponse)]
#[error(mogh_error::Error)]
pub struct ListRoles {}

/// Response for [ListRoles].
#[typeshare]
pub type ListRolesResponse = Vec<RoleEntity>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetRole",
  description = "Get a role",
  request_body(content = GetRole),
  responses(
    (status = 200, description = "The role", body = GetRoleResponse),
    (status = 403, description = "Needs role:read", body = mogh_error::Serror),
    (status = 404, description = "Role not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn get_role() {}

/// Get a role by id, or a built-in role by its name. Needs
/// `role:read`. Response: [GetRoleResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetRoleResponse)]
#[error(mogh_error::Error)]
pub struct GetRole {
  /// The role id, or a built-in role's name.
  pub id: RoleId,
}

/// Response for [GetRole].
#[typeshare]
pub type GetRoleResponse = RoleEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListCapabilities",
  description = "List the capability catalog",
  request_body(content = ListCapabilities),
  responses(
    (status = 200, description = "The capabilities", body = [CapabilityEntity]),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_capabilities() {}

/// List every capability a policy or role can grant, in catalog
/// order, with the scope each applies to and what it grants. Open
/// to every client: the catalog is static and public.
/// Response: [ListCapabilitiesResponse].
#[typeshare]
#[derive(Debug, Clone, Default, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListCapabilitiesResponse)]
#[error(mogh_error::Error)]
pub struct ListCapabilities {}

/// Response for [ListCapabilities].
#[typeshare]
pub type ListCapabilitiesResponse = Vec<CapabilityEntity>;
