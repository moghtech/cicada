use cicada_client::api::read::*;
use cicada_client::entities::secret_provider::SecretProviderSortBy;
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

impl Resolve<ReadArgs> for ListSecretProviders {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.users_only()?;
    // Endpoints are redacted for non admins: nor do they sort by
    // them.
    let sort_by = admin_sort(
      client,
      self.sort_by,
      SecretProviderSortBy::Endpoint,
    );
    let mut providers =
      query::secret_provider::list_all_secret_providers(
        &self.terms,
        Page::api(self.limit, self.page),
        Sort::api(sort_by, self.sort_desc),
      )
      .await?;
    redact_for_client(client, &mut providers);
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
    served_record(
      client,
      query::secret_provider::get_secret_provider(&self.id.0).await?,
      "No secret provider found with given ID",
    )
  }
}
