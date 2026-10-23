use cicada_client::api::read::*;
use cicada_client::entities::{
  capability::Capability, environment::EnvironmentId,
};
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{
    query,
    sql::{Page, Sort, ids_uuid},
  },
  permission::{
    Access, ensure_permission, hide_archived_in_environment,
  },
};

impl Resolve<ReadArgs> for ListSecretMappings {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.users_only()?;
    // Mappings hang off environments: clients see the mappings of
    // the environments they hold `mapping:list` on, scoped in SQL
    // before paging and terms. Those of an archived environment are
    // the archive's (they go with its purge), so admins only, as
    // GetSecretMapping has it.
    let granted = Access::of(client)
      .await?
      .granted::<EnvironmentId>(Capability::MappingList)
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
    ensure_permission(
      client,
      Capability::MappingList,
      &mapping.environment,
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
