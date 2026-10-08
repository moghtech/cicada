use cicada_client::api::write::{
  BatchDeleteEnvironments, BatchRestoreEnvironments,
  CreateEnvironment, DeleteEnvironment, RestoreEnvironment,
  UpdateEnvironment,
};
use cicada_client::entities::environment::EnvironmentId;
use mogh_resolver::Resolve;

use crate::{
  api::write::{WriteArgs, restore_all_in_tx},
  db::{query, sql::id_uuid},
  names::validate_environment_name,
  ws::events::AccessChange,
};

// An environment's name is one segment of its path, which
// addresses it over the Vault compatible api (`<path>/<secret>`),
// in mount specs and as a directory on devices: the filesystem
// name rule (not empty, not `.` / `..`, no `/` or NUL) applies,
// and the separators of the environment list grammars are refused
// (see validate_environment_name).
//
// The path also decides which group reads the environment without
// a policy (implied access): the creates, renames / reparents and
// restores tell the devices of the groups whose access they move
// (AccessChange). An archive needs nothing of it: the archived
// environment's own change events reach the devices reading it.

impl Resolve<WriteArgs> for CreateEnvironment {
  #[instrument(
    "CreateEnvironment",
    skip_all,
    fields(
      operator = %client,
      environment = self.name,
      parent = super::span::id(&self.parent),
      description = self.description,
      encryption_key = super::span::id(&self.encryption_key),
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    self.name = validate_environment_name(&self.name)?;
    // The in-use encryption key is environment-wide: resolve the
    // default at creation so every environment carries a concrete
    // key. An environment created before any key exists stays
    // keyless and adopts the default on its first secret write.
    if self.encryption_key.is_none() {
      self.encryption_key =
        query::encryption_key::maybe_default_encryption_key()
          .await?
          .map(|key| key.id);
    }
    // A chosen key must be usable before it is adopted.
    if let Some(key) = &self.encryption_key {
      crate::encryption::usable_encryption_key(&key.0).await?;
    }
    let mut created =
      query::environment::create_environment(self).await?;
    AccessChange::implied_moved(vec![created.path.clone()]).await;
    // The creator is an admin.
    created.read = true;
    created.write = true;
    Ok(created)
  }
}

//

impl Resolve<WriteArgs> for UpdateEnvironment {
  #[instrument(
    "UpdateEnvironment",
    skip_all,
    fields(
      operator = %client,
      environment = self.id.0,
      name = self.name,
      parent = super::span::id(&self.parent),
      description = self.description,
      encryption_key = super::span::id(&self.encryption_key),
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    if let Some(name) = self.name.as_deref() {
      self.name = Some(validate_environment_name(name)?);
    }
    // The environment-wide key must be usable before it is
    // adopted: every secret rotates onto it below.
    if let Some(key) = &self.encryption_key {
      crate::encryption::usable_encryption_key(&key.0).await?;
    }
    // A rename or reparent moves the subtree's paths.
    let change = if self.name.is_some() || self.parent.is_some() {
      Some(AccessChange::before_environment(&self.id).await)
    } else {
      None
    };
    let updated =
      query::environment::update_environment(&self).await?;
    if let Some(change) = change {
      change.publish_with(vec![updated.path.clone()]).await;
    }
    // Setting the environment-wide encryption key — even to its
    // current value — rotates every secret still on another key,
    // which also finishes a previously failed partial rotation.
    // The key column is already updated: a failure here leaves
    // the remainder on their old keys, surfaced by the record's
    // `unrotated_secrets` count.
    let mut updated = if let Some(key) = &self.encryption_key {
      crate::encryption::rotate_environment_encryption_key(
        &self.id, key,
      )
      .await?;
      query::environment::fetch_any(&self.id).await?
    } else {
      updated
    };
    updated.read = true;
    updated.write = true;
    Ok(updated)
  }
}

//

impl Resolve<WriteArgs> for DeleteEnvironment {
  #[instrument(
    "DeleteEnvironment",
    skip_all,
    fields(
      operator = %client,
      environment = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    query::environment::delete_environment(self.id).await
  }
}

//

impl Resolve<WriteArgs> for BatchDeleteEnvironments {
  #[instrument(
    "BatchDeleteEnvironments",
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
    client.admin_only()?;
    query::environment::batch_delete_environments(self.ids).await
  }
}

//

impl Resolve<WriteArgs> for RestoreEnvironment {
  #[instrument(
    "RestoreEnvironment",
    skip_all,
    fields(
      operator = %client,
      environment = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let restored =
      query::environment::restore_environment(self.id).await?;
    AccessChange::implied_moved(vec![restored.path.clone()]).await;
    Ok(restored)
  }
}

//

impl Resolve<WriteArgs> for BatchRestoreEnvironments {
  #[instrument(
    "BatchRestoreEnvironments",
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
    client.admin_only()?;
    // Parents first, so a batch holding a child and its archived
    // parent restores in any request order.
    let ordered =
      query::environment::parents_first(self.ids.clone()).await?;
    let mut restored = restore_all_in_tx(ordered, |tx, id| {
      Box::pin(query::environment::restore_environment_on(tx, id))
    })
    .await?;
    // Served in request order, like the other batch restores.
    let position = |id: &EnvironmentId| {
      let uuid = id_uuid(id).ok();
      self
        .ids
        .iter()
        .position(|requested| id_uuid(requested).ok() == uuid)
    };
    restored.sort_by_key(|environment| position(&environment.id));
    AccessChange::implied_moved(
      restored
        .iter()
        .map(|environment| environment.path.clone())
        .collect(),
    )
    .await;
    Ok(restored)
  }
}
