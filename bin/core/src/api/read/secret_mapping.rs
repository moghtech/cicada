use cicada_client::api::read::*;
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{
    query,
    sql::{Page, Sort},
  },
  permission::{
    client_secret_access, ensure_client_secret_permission,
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
    // SQL before paging and terms.
    let granted = granted_environments(client).await?;
    query::secret_mapping::list_all_secret_mappings(
      &self.terms,
      Page::api(self.limit, self.page),
      Sort::api(self.sort_by, self.sort_desc),
      self.provider.as_ref(),
      self.environment.as_ref(),
      granted,
    )
    .await
  }
}

/// The environments the client's policies grant secret reads in,
/// as database ids — None for admins (no scoping). Shared by the
/// scoped mapping surfaces (list, counts, search).
pub(crate) async fn granted_environments(
  client: &crate::auth::middleware::Client,
) -> mogh_error::Result<Option<Vec<uuid::Uuid>>> {
  let access = client_secret_access(client).await?;
  let Some(read) = access.read else {
    return Ok(None);
  };
  let granted = read
    .iter()
    .map(|id| {
      crate::db::sql::parse_id::<
        cicada_client::entities::environment::EnvironmentId,
      >(id)
    })
    .collect::<mogh_error::Result<Vec<_>>>()?;
  Ok(Some(granted))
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
    Ok(mapping)
  }
}
