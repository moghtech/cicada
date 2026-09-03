use cicada_client::{
  api::read::{
    FindNode, FindNodeMetadata, FindNodeWithPath, GetNode,
    ListArchivedNodes, ListNodes,
  },
  entities::node::NodeKind,
};
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{
    query,
    sql::{Page, Sort},
  },
  encryption::{Interpolation, decrypt_node},
  permission::{
    client_interpolation, ensure_client_filesystem_permission,
  },
};

impl Resolve<ReadArgs> for ListNodes {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    ensure_client_filesystem_permission(
      client,
      self.filesystem.clone(),
      false,
    )
    .await?;
    query::node::list_child_nodes(
      self.filesystem,
      self.parent,
      &self.terms,
      Page::api(self.limit, self.page),
      Sort::api(self.sort_by, self.sort_desc),
    )
    .await
  }
}

impl Resolve<ReadArgs> for GetNode {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let node = query::node::get_node(&self.id.0).await?;
    // Don't know filesystem id for perm check until node query.
    ensure_client_filesystem_permission(
      client,
      node.filesystem.clone(),
      false,
    )
    .await?;
    let interpolation = client_interpolation(
      client,
      self.interpolated,
      self.environments,
    )
    .await?;
    decrypt_node(node, &interpolation).await
  }
}

impl Resolve<ReadArgs> for FindNode {
  async fn resolve(
    mut self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    ensure_client_filesystem_permission(
      client,
      self.filesystem.clone(),
      false,
    )
    .await?;
    let interpolation = client_interpolation(
      client,
      self.interpolated,
      std::mem::take(&mut self.environments),
    )
    .await?;
    let node = query::node::find_node(self).await?;
    decrypt_node(node, &interpolation).await
  }
}

impl Resolve<ReadArgs> for FindNodeMetadata {
  async fn resolve(
    mut self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    ensure_client_filesystem_permission(
      client,
      self.filesystem.clone(),
      false,
    )
    .await?;
    let interpolation = client_interpolation(
      client,
      self.interpolated,
      std::mem::take(&mut self.environments),
    )
    .await?;
    let node = query::node::find_node(self.into_find_node()).await?;
    let mut item = node.to_list_item();
    // Only an interpolated file read needs the contents: its size
    // is measured after interpolation. Everything else is served
    // from the stored size without decrypting.
    if matches!(interpolation, Interpolation::Enabled { .. })
      && node.kind == NodeKind::File
      && node.data.is_some()
      && let Some(data) =
        decrypt_node(node, &interpolation).await?.data
    {
      item.size = data.len() as u64;
    }
    Ok(item)
  }
}

impl Resolve<ReadArgs> for FindNodeWithPath {
  async fn resolve(
    mut self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    ensure_client_filesystem_permission(
      client,
      self.filesystem.clone(),
      false,
    )
    .await?;
    let interpolation = client_interpolation(
      client,
      self.interpolated,
      std::mem::take(&mut self.environments),
    )
    .await?;
    let node = query::node::find_node_with_path(self).await?;
    decrypt_node(node, &interpolation).await
  }
}

impl Resolve<ReadArgs> for ListArchivedNodes {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let page = Page::api(self.limit, self.page);
    // Non admin clients only see archived nodes on filesystems
    // their policies grant them.
    let filesystems = if let Some(filesystem) = self.filesystem {
      ensure_client_filesystem_permission(
        client,
        filesystem.clone(),
        false,
      )
      .await?;
      Some(vec![filesystem])
    } else if client.is_admin_user() {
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
    query::node::list_archived_nodes(filesystems, &self.terms, page)
      .await
  }
}
