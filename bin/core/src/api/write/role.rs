use cicada_client::api::write::{
  BatchDeleteRoles, CreateRole, DeleteRole, ResetRole, UpdateRole,
};
use cicada_client::entities::{
  capability::Capability, policy::PolicyRecord, role::builtin_role,
};
use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};
use mogh_resolver::Resolve;

use crate::{
  api::write::{WriteArgs, in_request_order, policy::grants},
  db::query::{self, role::RoleChange},
  names::validate_label,
  permission::Access,
  ws::events::AccessChange,
};

// A role grants nothing by itself: the policies granting it do, on
// their scopes. So creating one needs `role:create` alone, and the
// subset rule looks at a role edit through every policy granting
// the role.

/// The subset rule on a role edit: the caller holds what the edit
/// adds to each policy granting the role, on that policy's scopes.
/// And a role edit changes those policies, so it reaches them as a
/// policy update would: their groups fall within the caller's
/// managed groups for `policy:update`. A role granted across teams
/// stays with whoever reaches every team. `before` and `after` are
/// the policies as the edit's transaction sees them (see
/// [query::role::update_role_checked]).
fn ensure_may_change(
  access: &Access,
  before: &[PolicyRecord],
  after: &[PolicyRecord],
) -> mogh_error::Result<()> {
  for policy in after {
    access
      .ensure_reaches_policy(Capability::PolicyUpdate, &policy.groups)
      .map_err(|e| {
        e.error
          .context(format!("Through the policy '{}'", policy.name))
          .status_code(e.status)
      })?;
    let added = match before
      .iter()
      .find(|before| super::same_id(&before.id, &policy.id))
    {
      Some(before) => grants(policy).added_over(&grants(before)),
      None => grants(policy),
    };
    access.ensure_covers(&added).map_err(|e| {
      e.error
        .context(format!("Through the policy '{}'", policy.name))
        .status_code(e.status)
    })?;
  }
  Ok(())
}

/// The name a custom role write gives, trimmed: a label (400 empty
/// or too long), and no built-in role's (400): policies grant a
/// built-in role by its name.
fn custom_role_name(name: &str) -> mogh_error::Result<String> {
  let name = validate_label("role", name)?;
  if builtin_role(&name).is_some() {
    return Err(
      anyhow!(
        "'{name}' is a built-in role's name, which no custom role \
        takes"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(name)
}

/// The capabilities a role write gives, without repeats.
fn normalize_capabilities(
  mut capabilities: Vec<Capability>,
) -> Vec<Capability> {
  capabilities.sort();
  capabilities.dedup();
  capabilities
}

//

impl Resolve<WriteArgs> for CreateRole {
  #[instrument(
    "CreateRole",
    skip_all,
    fields(
      operator = %client,
      role = self.name,
      capabilities = ?self.capabilities,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.require(Capability::RoleCreate).await?;
    query::role::create_role(
      custom_role_name(&self.name)?,
      self.description,
      &normalize_capabilities(self.capabilities),
    )
    .await
  }
}

//

impl Resolve<WriteArgs> for UpdateRole {
  #[instrument(
    "UpdateRole",
    skip_all,
    fields(
      operator = %client,
      role = self.id.0,
      name = self.name,
      capabilities = ?self.capabilities,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::RoleUpdate)?;
    // A built-in role keeps its name: the query refuses another one,
    // and takes its own name sent again as no change.
    let name = self
      .name
      .map(|name| validate_label("role", &name))
      .transpose()?;
    change_role(
      &access,
      &self.id.0,
      RoleChange {
        name,
        description: self.description,
        capabilities: self.capabilities.map(normalize_capabilities),
        reset: false,
      },
    )
    .await
  }
}

//

impl Resolve<WriteArgs> for ResetRole {
  #[instrument(
    "ResetRole",
    skip_all,
    fields(
      operator = %client,
      role = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::RoleUpdate)?;
    change_role(
      &access,
      &self.id.0,
      RoleChange {
        reset: true,
        ..Default::default()
      },
    )
    .await
  }
}

/// An update or reset of the role `reference` names, under the
/// subset rule ([ensure_may_change]), telling the devices of the
/// policies granting it once committed (see [AccessChange]).
async fn change_role(
  access: &Access,
  reference: &str,
  change: RoleChange,
) -> mogh_error::Result<cicada_client::entities::role::RoleEntity> {
  let devices = AccessChange::before(
    &query::role::role_policy_ids(reference).await?,
    &[],
  )
  .await;
  let role = query::role::update_role_checked(
    reference,
    change,
    |before, after| ensure_may_change(access, before, after),
  )
  .await?;
  devices.publish();
  Ok(role)
}

//

impl Resolve<WriteArgs> for DeleteRole {
  #[instrument(
    "DeleteRole",
    skip_all,
    fields(
      operator = %client,
      role = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    // A role no policy grants grants nothing: its delete moves no
    // device's access.
    client.require(Capability::RoleDelete).await?;
    query::role::delete_role(self.id).await
  }
}

//

impl Resolve<WriteArgs> for BatchDeleteRoles {
  #[instrument(
    "BatchDeleteRoles",
    skip_all,
    fields(
      operator = %client,
      ids = super::span::ids(&self.ids),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.require(Capability::RoleDelete).await?;
    let mut roles =
      query::role::batch_delete_roles(self.ids.clone()).await?;
    in_request_order(&mut roles, &self.ids, |role| &role.id);
    Ok(roles)
  }
}
