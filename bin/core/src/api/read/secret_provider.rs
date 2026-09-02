use cicada_client::api::read::*;
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{query, sql::Page},
};

impl Resolve<ReadArgs> for ListSecretProviders {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.users_only()?;
    let mut providers =
      query::secret_provider::list_all_secret_providers(
        &self.terms,
        Page::api(self.limit, self.page),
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
      query::secret_provider::get_secret_provider(&self.id.0)
        .await?;
    if !client.is_admin_user() {
      provider.redact_config();
    }
    Ok(provider)
  }
}
