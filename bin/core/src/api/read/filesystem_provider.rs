use cicada_client::api::read::*;
use cicada_client::entities::filesystem_provider::FilesystemProviderSortBy;
use mogh_resolver::Resolve;

use crate::{
  api::read::{ReadArgs, admin_sort},
  db::{
    query,
    sql::{Page, Sort},
  },
  permission::hide_archived,
};

impl Resolve<ReadArgs> for ListFilesystemProviders {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.users_only()?;
    // Endpoints are redacted below for non admins.
    let sort_by = admin_sort(
      client,
      self.sort_by,
      FilesystemProviderSortBy::Endpoint,
    );
    let mut providers =
      query::filesystem_provider::list_all_filesystem_providers(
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
      query::filesystem_provider::get_filesystem_provider(&self.id.0)
        .await?;
    // Archived providers are the archive's: admins only.
    hide_archived(
      client,
      provider.archived.is_some(),
      "No filesystem provider found with given ID",
    )?;
    if !client.is_admin_user() {
      provider.redact_config();
    }
    Ok(provider)
  }
}
