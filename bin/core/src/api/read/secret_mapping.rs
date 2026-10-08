use cicada_client::api::read::*;
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{
    query,
    sql::{Page, Sort, ids_uuid},
  },
  permission::{
    ensure_client_secret_permission, granted_environments,
    hide_archived_in_environment,
  },
};

impl Resolve<ReadArgs> for ListSecretMappings {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.users_only()?;
    // Mappings hang off environments: non-admins see exactly the
    // mappings of environments their policies grant, scoped in
    // SQL before paging and terms. Those of an archived
    // environment are the archive's (they go with its purge), so
    // admins only, as GetSecretMapping has it.
    let granted = granted_environments(client)
      .await?
      .as_deref()
      .map(ids_uuid)
      .transpose()?;
    query::secret_mapping::list_all_secret_mappings(
      &self.terms,
      Page::api(self.limit, self.page),
      Sort::api(self.sort_by, self.sort_desc),
      self.provider.as_ref(),
      self.environment.as_ref(),
      granted,
      !client.is_admin_user(),
    )
    .await
  }
}

impl Resolve<ReadArgs> for GetSecretMapping {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.users_only()?;
    let mapping =
      query::secret_mapping::get_secret_mapping(&self.id.0).await?;
    ensure_client_secret_permission(
      client,
      &mapping.environment,
      false,
    )
    .await?;
    // A mapping of an archived environment is the archive's (it
    // goes with the environment's purge): admins only.
    hide_archived_in_environment(
      client,
      false,
      &mapping.environment,
      "No secret mapping found with given ID",
    )
    .await?;
    Ok(mapping)
  }
}
