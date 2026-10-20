use cicada_client::api::write::{
  BatchDeletePolicies, CreatePolicy, DeletePolicy, UpdatePolicy,
};
use mogh_resolver::Resolve;

use crate::{
  api::write::{WriteArgs, in_request_order},
  db::query,
  names::{normalize_groups, validate_label},
  ws::events::AccessChange,
};

//

impl Resolve<WriteArgs> for CreatePolicy {
  #[instrument(
    "CreatePolicy",
    skip_all,
    fields(
      operator = %client,
      policy = self.name,
      enabled = self.enabled,
      groups = ?self.groups,
      filesystems = super::span::opt_ids(&self.filesystems),
      all_filesystems = self.all_filesystems,
      environments = super::span::opt_ids(&self.environments),
      all_environments = self.all_environments,
      filesystem_write = self.filesystem_write,
      secret_write = self.secret_write,
      encryption_keys = super::span::opt_ids(&self.encryption_keys),
      all_encryption_keys = self.all_encryption_keys,
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    self.name = validate_label("policy", &self.name)?;
    // Before the change events are targeted at them.
    self.groups = self.groups.take().map(normalize_groups);
    // Policy writes target their change events themselves, see
    // AccessChange.
    let change = AccessChange::before(
      &[],
      self.groups.as_deref().unwrap_or_default(),
    )
    .await;
    let policy = query::policy::create_policy(self).await?;
    change.publish();
    Ok(policy)
  }
}

//

impl Resolve<WriteArgs> for UpdatePolicy {
  #[instrument(
    "UpdatePolicy",
    skip_all,
    fields(
      operator = %client,
      policy = self.id.0,
      name = self.name,
      enabled = self.enabled,
      groups = ?self.groups,
      filesystems = super::span::opt_ids(&self.filesystems),
      all_filesystems = self.all_filesystems,
      environments = super::span::opt_ids(&self.environments),
      all_environments = self.all_environments,
      filesystem_write = self.filesystem_write,
      secret_write = self.secret_write,
      encryption_keys = super::span::opt_ids(&self.encryption_keys),
      all_encryption_keys = self.all_encryption_keys,
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    if let Some(name) = self.name.as_deref() {
      self.name = Some(validate_label("policy", name)?);
    }
    self.groups = self.groups.take().map(normalize_groups);
    let change = AccessChange::before(
      std::slice::from_ref(&self.id),
      self.groups.as_deref().unwrap_or_default(),
    )
    .await;
    let policy = query::policy::update_policy(self).await?;
    change.publish();
    Ok(policy)
  }
}

//

impl Resolve<WriteArgs> for DeletePolicy {
  #[instrument(
    "DeletePolicy",
    skip_all,
    fields(
      operator = %client,
      policy = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let change =
      AccessChange::before(std::slice::from_ref(&self.id), &[]).await;
    let policy = query::policy::delete_policy(self.id).await?;
    change.publish();
    Ok(policy)
  }
}

//

impl Resolve<WriteArgs> for BatchDeletePolicies {
  #[instrument(
    "BatchDeletePolicies",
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
    let change = AccessChange::before(&self.ids, &[]).await;
    let mut policies =
      query::policy::batch_delete_policies(self.ids.clone()).await?;
    change.publish();
    in_request_order(&mut policies, &self.ids, |policy| &policy.id);
    Ok(policies)
  }
}
