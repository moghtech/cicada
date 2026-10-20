use cicada_client::api::read::*;
use cicada_client::entities::provider::ProviderSortBy;
use mogh_resolver::Resolve;

use crate::{
  api::read::{
    ReadArgs, admin_sort, redact_for_client, served_record,
  },
  db::{
    query::{self, provider::ProviderFilter},
    sql::{Page, Sort},
  },
};

impl Resolve<ReadArgs> for ListProviders {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.users_only()?;
    // Endpoints are redacted for non admins: nor do they sort by
    // them.
    let sort_by =
      admin_sort(client, self.sort_by, ProviderSortBy::Endpoint);
    let mut providers = query::provider::list_all_providers(
      &self.terms,
      Page::api(self.limit, self.page),
      Sort::api(sort_by, self.sort_desc),
      ProviderFilter {
        kind: self.kind,
        serves: self.serves,
      },
    )
    .await?;
    redact_for_client(client, &mut providers);
    Ok(providers)
  }
}

impl Resolve<ReadArgs> for ListArchivedProviders {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    query::provider::list_archived_providers(
      &self.terms,
      Page::api(self.limit, self.page),
    )
    .await
  }
}

impl Resolve<ReadArgs> for GetProvider {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.users_only()?;
    served_record(
      client,
      query::provider::get_provider(&self.id.0).await?,
      "No provider found with given ID",
    )
  }
}
