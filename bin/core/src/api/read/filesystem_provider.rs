use cicada_client::api::read::*;
use cicada_client::entities::filesystem_provider::FilesystemProviderSortBy;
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

impl Resolve<ReadArgs> for ListFilesystemProviders {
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
      FilesystemProviderSortBy::Endpoint,
    );
    let mut providers =
      query::filesystem_provider::list_all_filesystem_providers(
        &self.terms,
        Page::api(self.limit, self.page),
        Sort::api(sort_by, self.sort_desc),
      )
      .await?;
    redact_for_client(client, &mut providers);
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
    served_record(
      client,
      query::filesystem_provider::get_filesystem_provider(&self.id.0)
        .await?,
      "No filesystem provider found with given ID",
    )
  }
}
