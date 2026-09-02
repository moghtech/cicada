use cicada_client::api::read::*;
use cicada_client::entities::key_provider::KeyProviderSortBy;
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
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
    // Endpoints are redacted below for non admins; an endpoint
    // sort would leak the hidden values' relative order through
    // the row order, so it falls back to the default sort.
    let sort_by = match self.sort_by {
      KeyProviderSortBy::Endpoint if !client.is_admin_user() => {
        Default::default()
      }
      sort_by => sort_by,
    };
    let mut providers = query::key_provider::list_all_key_providers(
      &self.terms,
      Page::api(self.limit, self.page),
      Sort::api(sort_by, self.sort_desc),
    )
    .await?;
    if !client.is_admin_user() {
      for provider in &mut providers {
        provider.redact_config();
      }
    }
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
    let mut provider =
      query::key_provider::get_key_provider(&self.id.0).await?;
    if !client.is_admin_user() {
      provider.redact_config();
    }
    Ok(provider)
  }
}
