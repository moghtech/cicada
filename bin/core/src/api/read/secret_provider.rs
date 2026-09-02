use cicada_client::api::read::*;
use cicada_client::entities::secret_provider::SecretProviderSortBy;
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{
    query,
    sql::{Page, Sort},
  },
};

impl Resolve<ReadArgs> for ListSecretProviders {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.users_only()?;
    // Endpoints are redacted below for non admins; an endpoint
    // sort would leak the hidden values' relative order through
    // the row order, so it falls back to the default sort.
    let sort_by = match self.sort_by {
      SecretProviderSortBy::Endpoint if !client.is_admin_user() => {
        Default::default()
      }
      sort_by => sort_by,
    };
    let mut providers =
      query::secret_provider::list_all_secret_providers(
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

impl Resolve<ReadArgs> for ListArchivedSecretProviders {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    query::secret_provider::list_archived_secret_providers(
      &self.terms,
      Page::api(self.limit, self.page),
    )
    .await
  }
}

impl Resolve<ReadArgs> for GetSecretProvider {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.users_only()?;
    let mut provider =
      query::secret_provider::get_secret_provider(&self.id.0).await?;
    if !client.is_admin_user() {
      provider.redact_config();
    }
    Ok(provider)
  }
}
