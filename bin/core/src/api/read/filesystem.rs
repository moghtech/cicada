use cicada_client::api::read::{
  GetFilesystem, ListArchivedFilesystems, ListFilesystems,
};
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{
    query,
    sql::{Page, Sort},
  },
  permission::{
    ensure_client_filesystem_permission, list_filesystems_for_client,
  },
};

impl Resolve<ReadArgs> for ListFilesystems {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    list_filesystems_for_client(
      client,
      &self.terms,
      Page::api(self.limit, self.page),
      Sort::api(self.sort_by, self.sort_desc),
      self.provider.as_ref(),
    )
    .await
  }
}

impl Resolve<ReadArgs> for GetFilesystem {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let filesystem =
      query::filesystem::get_filesystem(self.id).await?;
    ensure_client_filesystem_permission(
      client,
      filesystem.id.clone(),
      false,
    )
    .await?;
    Ok(filesystem)
  }
}

impl Resolve<ReadArgs> for ListArchivedFilesystems {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let page = Page::api(self.limit, self.page);
    // Non admin clients only see archived filesystems their
    // policies grant them.
    let ids = if client.is_admin_user() {
      None
    } else {
      Some(
        query::policy::list_policies_for_client(client)
          .await?
          .into_iter()
          .flat_map(|p| p.filesystems)
          .collect(),
      )
    };
    query::filesystem::list_archived_filesystems(
      ids,
      &self.terms,
      page,
    )
    .await
  }
}
