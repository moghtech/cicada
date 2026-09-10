use cicada_client::api::write::{
  BatchDeleteEnvironments, BatchRestoreEnvironments,
  CreateEnvironment, DeleteEnvironment, RestoreEnvironment,
  UpdateEnvironment,
};
use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};
use mogh_resolver::Resolve;

use crate::{
  api::write::{WriteArgs, restore_all_in_tx},
  db::query,
};

/// Environment names address secrets as `<environment>/<name>`
/// over the Vault compatible api, so `/` cannot appear in them.
fn validate_environment_name(
  name: &str,
) -> Result<(), mogh_error::Error> {
  if name.trim().is_empty() {
    return Err(
      anyhow!("Environment name cannot be empty")
        .status_code(StatusCode::BAD_REQUEST),
    );
  }
  if name.contains('/') {
    return Err(
      anyhow!(
        "Environment name cannot contain '/': the Vault compatible \
        api addresses secrets as <environment>/<name>"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

impl Resolve<WriteArgs> for CreateEnvironment {
  #[instrument(
    "CreateEnvironment",
    skip_all,
    fields(
      operator = %client,
      environment = self.name,
      description = self.description,
      encryption_key = super::span::id(&self.encryption_key),
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    validate_environment_name(&self.name)?;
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
      crate::encryption::encryption_keys()
        .get_or_insert(&key.0)
        .await
        .map_err(|e| {
          e.error.context("Encryption key is not usable")
        })?;
    }
    let mut created =
      query::environment::create_environment(self).await?;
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
      description = self.description,
      encryption_key = super::span::id(&self.encryption_key),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    if let Some(name) = self.name.as_deref() {
      validate_environment_name(name)?;
    }
    // The environment-wide key must be usable before it is
    // adopted: every secret rotates onto it below.
    if let Some(key) = &self.encryption_key {
      crate::encryption::encryption_keys()
        .get_or_insert(&key.0)
        .await
        .map_err(|e| {
          e.error.context("Encryption key is not usable")
        })?;
    }
    let updated =
      query::environment::update_environment(&self).await?;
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
    query::environment::restore_environment(self.id).await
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
    restore_all_in_tx(self.ids, |tx, id| {
      Box::pin(query::environment::restore_environment_on(tx, id))
    })
    .await
  }
}
