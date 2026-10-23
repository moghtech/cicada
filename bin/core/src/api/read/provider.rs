use cicada_client::api::read::*;
use cicada_client::entities::capability::Capability;
use cicada_client::entities::provider::{ProviderId, ProviderSortBy};
use mogh_resolver::Resolve;

use crate::{
  api::read::{ReadArgs, config_sort, redact_unread, served_record},
  db::{
    query::{self, provider::ProviderFilter},
    sql::{Page, Sort},
  },
  permission::Access,
};

impl Resolve<ReadArgs> for ListProviders {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // A UI surface: devices have no use for the providers.
    client.users_only()?;
    let access = Access::of(client).await?;
    access.require(Capability::ProviderList)?;
    // Endpoints are redacted without `provider:read`: nor do they
    // sort by them.
    let sort_by = config_sort(
      &access,
      Capability::ProviderRead,
      self.sort_by,
      ProviderSortBy::Endpoint,
    );
    let mut providers = query::provider::list_all_providers(
      &self.terms,
      Page::api(self.limit, self.page),
      Sort::api(sort_by, self.sort_desc),
      ProviderFilter {
        kind: self.kind,
        serves: self.serves,
      },
      access
        .granted::<ProviderId>(Capability::ProviderList)
        .as_deref(),
    )
    .await?;
    redact_unread(&access, &mut providers);
    Ok(providers)
  }
}

impl Resolve<ReadArgs> for ListArchivedProviders {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::ProviderRead)?;
    query::provider::list_archived_providers(
      &self.terms,
      Page::api(self.limit, self.page),
      access
        .granted::<ProviderId>(Capability::ProviderRead)
        .as_deref(),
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
    let access = Access::of(client).await?;
    access.require(Capability::ProviderList)?;
    served_record(
      &access,
      query::provider::get_provider(&self.id.0).await?,
      "No provider found with given ID",
    )
  }
}
