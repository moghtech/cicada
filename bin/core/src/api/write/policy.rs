use cicada_client::api::write::{
  BatchDeletePolicies, CreatePolicy, DeletePolicy, UpdatePolicy,
};
use mogh_resolver::Resolve;

use crate::{api::write::WriteArgs, db::query};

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
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    query::policy::create_policy(self).await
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
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    query::policy::update_policy(self).await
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
    query::policy::delete_policy(self.id).await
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
    query::policy::batch_delete_policies(self.ids).await
  }
}
