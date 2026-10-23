use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::write::CicadaWriteRequest,
  entities::{
    capability::Capability,
    role::{RoleEntity, RoleId},
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/CreateRole",
  description = "Create a custom role",
  request_body(content = CreateRole),
  responses(
    (status = 200, description = "The created role", body = CreateRoleResponse),
    (status = 400, description = "An invalid or built-in name", body = mogh_error::Serror),
    (status = 403, description = "Needs role:create", body = mogh_error::Serror),
    (status = 409, description = "A role of the name exists", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn create_role() {}

/// Create a custom role: a named set of capabilities policies
/// grant by the role's id. Needs `role:create`. Creating a role
/// grants nothing: a policy granting it is checked when it does.
/// Response: [CreateRoleResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(CreateRoleResponse)]
#[error(mogh_error::Error)]
pub struct CreateRole {
  /// The role's name, unique among roles. Stored trimmed; empty,
  /// over 255 bytes or a built-in role's name is refused (400).
  pub name: String,
  /// What the role is for.
  #[serde(default)]
  pub description: String,
  /// The capabilities the role holds. Stored once each, in catalog
  /// order. A role holds capabilities alone, never other roles.
  #[serde(default)]
  pub capabilities: Vec<Capability>,
}

/// Response for [CreateRole].
#[typeshare]
pub type CreateRoleResponse = RoleEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdateRole",
  description = "Update a role",
  request_body(content = UpdateRole),
  responses(
    (status = 200, description = "The updated role", body = UpdateRoleResponse),
    (status = 400, description = "An invalid name, or renaming a built-in role", body = mogh_error::Serror),
    (status = 403, description = "Needs role:update, policy:update reach on every policy granting the role, and everything the update adds to them", body = mogh_error::Serror),
    (status = 404, description = "Role not found", body = mogh_error::Serror),
    (status = 409, description = "A role of the name exists", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_role() {}

/// Update a role. Needs `role:update`. Every field left out keeps
/// its value. The edit changes every policy granting the role, so
/// it also needs `policy:update` reach on each of them (their
/// groups all within the caller's managed groups), and the caller
/// must hold what the update adds to each, on that policy's scopes
/// (403 otherwise). Editing a built-in role stops Core keeping it at
/// its definition (`auto_update` off) until [ResetRole]; a built-in
/// role keeps its name. Response: [UpdateRoleResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateRoleResponse)]
#[error(mogh_error::Error)]
pub struct UpdateRole {
  /// The role id, or a built-in role's name.
  pub id: RoleId,
  /// A new name for a custom role (400 on a built-in role, or for
  /// a built-in role's name).
  pub name: Option<String>,
  /// A new description.
  pub description: Option<String>,
  /// The role's capabilities, replacing the stored ones.
  pub capabilities: Option<Vec<Capability>>,
}

/// Response for [UpdateRole].
#[typeshare]
pub type UpdateRoleResponse = RoleEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/ResetRole",
  description = "Reset a built-in role to its definition",
  request_body(content = ResetRole),
  responses(
    (status = 200, description = "The reset role", body = ResetRoleResponse),
    (status = 400, description = "A custom role", body = mogh_error::Serror),
    (status = 403, description = "Needs role:update, policy:update reach on every policy granting the role, and everything the reset adds to them", body = mogh_error::Serror),
    (status = 404, description = "Role not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn reset_role() {}

/// Reset a built-in role to its built-in definition, its
/// description and capabilities, and keep it there (`auto_update`
/// on). Needs `role:update`, and like [UpdateRole] `policy:update`
/// reach on every policy granting the role and everything the
/// reset adds to them. A custom role has
/// no definition to reset to (400). Response: [ResetRoleResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(ResetRoleResponse)]
#[error(mogh_error::Error)]
pub struct ResetRole {
  /// The role id, or the built-in role's name.
  pub id: RoleId,
}

/// Response for [ResetRole].
#[typeshare]
pub type ResetRoleResponse = RoleEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/DeleteRole",
  description = "Delete a custom role",
  request_body(content = DeleteRole),
  responses(
    (status = 200, description = "The deleted role", body = DeleteRoleResponse),
    (status = 400, description = "A built-in role", body = mogh_error::Serror),
    (status = 403, description = "Needs role:delete", body = mogh_error::Serror),
    (status = 404, description = "Role not found", body = mogh_error::Serror),
    (status = 409, description = "Policies still grant the role", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn delete_role() {}

/// Delete a custom role, permanently. Needs `role:delete`. A role a
/// policy still grants is refused (409, naming the policies), and
/// so is a built-in role (400). Response: [DeleteRoleResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(DeleteRoleResponse)]
#[error(mogh_error::Error)]
pub struct DeleteRole {
  /// The role id.
  pub id: RoleId,
}

/// Response for [DeleteRole].
#[typeshare]
pub type DeleteRoleResponse = RoleEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/BatchDeleteRoles",
  description = "Batch delete custom roles",
  request_body(content = BatchDeleteRoles),
  responses(
    (status = 200, description = "The deleted roles", body = [RoleEntity]),
    (status = 400, description = "A built-in role", body = mogh_error::Serror),
    (status = 403, description = "Needs role:delete", body = mogh_error::Serror),
    (status = 409, description = "Policies still grant a role", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_delete_roles() {}

/// Batch delete custom roles, in one transaction: as [DeleteRole],
/// a role a policy still grants (409) or a built-in role (400)
/// refuses the whole batch. Unknown ids are skipped. Needs
/// `role:delete`. Response: [BatchDeleteRolesResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchDeleteRolesResponse)]
#[error(mogh_error::Error)]
pub struct BatchDeleteRoles {
  /// The role ids.
  pub ids: Vec<RoleId>,
}

/// Response for [BatchDeleteRoles].
#[typeshare]
pub type BatchDeleteRolesResponse = Vec<RoleEntity>;
