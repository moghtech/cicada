use cicada_client::api::read::*;
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{query, sql::Page},
};

impl Resolve<ReadArgs> for ListFilesystemProviders {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.users_only()?;
    let mut providers =
      query::filesystem_provider::list_all_filesystem_providers(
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

impl Resolve<ReadArgs> for ListArchivedFilesystemProviders {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    query::filesystem_provider::list_archived_filesystem_providers(
      &self.terms,
      Page::api(self.limit, self.page),
    )
    .await
  }
}

impl Resolve<ReadArgs> for GetFilesystemProvider {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.users_only()?;
    let mut provider =
      query::filesystem_provider::get_filesystem_provider(
        &self.id.0,
      )
      .await?;
    if !client.is_admin_user() {
      provider.redact_config();
    }
    Ok(provider)
  }
}
