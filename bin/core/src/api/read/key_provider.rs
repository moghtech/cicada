use cicada_client::api::read::*;
use cicada_client::entities::key_provider::KeyProviderSortBy;
use mogh_resolver::Resolve;

use crate::{
  api::read::{
    ReadArgs, admin_sort, redact_for_client, served_record,
  },
  db::{
    query,
    sql::{Page, Sort},
  },
};

impl Resolve<ReadArgs> for ListKeyProviders {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.users_only()?;
    // Endpoints are redacted for non admins: nor do they sort by
    // them.
    let sort_by =
      admin_sort(client, self.sort_by, KeyProviderSortBy::Endpoint);
    let mut providers = query::key_provider::list_all_key_providers(
      &self.terms,
      Page::api(self.limit, self.page),
      Sort::api(sort_by, self.sort_desc),
    )
    .await?;
    redact_for_client(client, &mut providers);
    Ok(providers)
  }
}

impl Resolve<ReadArgs> for ListArchivedKeyProviders {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    query::key_provider::list_archived_key_providers(
      &self.terms,
      Page::api(self.limit, self.page),
    )
    .await
  }
}

impl Resolve<ReadArgs> for GetKeyProvider {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.users_only()?;
    served_record(
      client,
      query::key_provider::get_key_provider(&self.id.0).await?,
      "No key provider found with given ID",
    )
  }
}
