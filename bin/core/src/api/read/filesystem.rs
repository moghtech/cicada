use cicada_client::api::read::{
  GetFilesystem, ListArchivedFilesystems, ListFilesystems,
};
use cicada_client::entities::capability::Capability;
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{
    query,
    sql::{Page, Sort},
  },
  permission::{
    Access, list_filesystems_for_client, permitted_filesystem,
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
    // name or id it does not list is the same 403 whether or not
    // the filesystem exists (no existence oracle).
    let access = Access::of(client).await?;
    let mut filesystem = permitted_filesystem(
      &access,
      Capability::FilesystemList,
      &self.id,
    )
    .await?;
    access.mark_filesystems([&mut filesystem]);
    Ok(filesystem)
  }
}

impl Resolve<ReadArgs> for ListArchivedFilesystems {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let page = Page::api(self.limit, self.page);
    // Clients only see the archived filesystems they list.
    let access = Access::of(client).await?;
    let mut filesystems =
      query::filesystem::list_archived_filesystems(
        access.granted(Capability::FilesystemList),
        &self.terms,
        page,
      )
      .await?;
    access.mark_filesystems(
      filesystems.iter_mut().map(|item| &mut item.filesystem),
    );
    Ok(filesystems)
  }
}
