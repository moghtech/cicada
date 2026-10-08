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
    client_filesystem_access, list_filesystems_for_client,
    readable_filesystem,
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
    // Resolved through the client's grants: to a scoped client, a
    // name or id it is not granted is the same 403 whether or not
    // the filesystem exists (no existence oracle).
    let access = client_filesystem_access(client).await?;
    let mut filesystem =
      readable_filesystem(&access, &self.id).await?;
    access.mark([&mut filesystem]);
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
    let access = client_filesystem_access(client).await?;
    let mut filesystems =
      query::filesystem::list_archived_filesystems(
        access.granted(),
        &self.terms,
        page,
      )
      .await?;
    access
      .mark(filesystems.iter_mut().map(|item| &mut item.filesystem));
    Ok(filesystems)
  }
}
