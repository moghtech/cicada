use std::collections::HashMap;

use cicada_client::{
  api::read::{
    FilesystemFileEntry, FindNode, FindNodeMetadata,
    FindNodeWithPath, GetFilesystemFiles, GetNode, GetNodeInfo,
    ListArchivedNodes, ListNodes,
  },
  entities::{filesystem::FilesystemId, node::NodeKind},
};
use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::Context as _,
  anyhow::anyhow,
};
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  auth::middleware::Client,
  db::{
    query,
    sql::{Page, Sort},
  },
  encryption::{
    Interpolation, decrypt_node, decrypt_string, read_node,
  },
  filesystem_providers::{reconcile, validate_subpath},
  permission::{
    client_access, client_interpolation_with,
    ensure_client_filesystem_permission, granted_filesystems,
    hide_archived,
  },
};

/// The preamble of the reads serving a node's contents (shared, so
/// no read can forget a step): the client must be granted the
/// filesystem (403, checked before any lookup by inode, name or
/// path, so a scoped client cannot probe a filesystem it is not
/// granted), and the requested interpolation resolves (see
/// [client_interpolation_with]). Both from one resolution of the
/// client's grants ([client_access]): a mount's every `lookup`,
/// `getattr` and `open` comes through here.
async fn readable_interpolation(
  client: &Client,
  filesystem: &FilesystemId,
  interpolated: bool,
  environments: Vec<String>,
) -> mogh_error::Result<Interpolation> {
  let (filesystem_access, secret_access) =
    client_access(client).await?;
  filesystem_access.ensure(filesystem, false)?;
  client_interpolation_with(
    &secret_access,
    interpolated,
    environments,
  )
  .await
}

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
    // An empty listing must not stand for an archived (or missing)
    // filesystem: its nodes are served by nothing (404, like the
    // lookups by inode, name or path).
    query::filesystem::ensure_active(&self.filesystem).await?;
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
    // Not served from an archived filesystem.
    let node = query::node::get_served_node(&self.id.0).await?;
    // Don't know filesystem id for perm check until node query.
    let interpolation = readable_interpolation(
      client,
      &node.filesystem,
      self.interpolated,
      self.environments,
    )
    .await?;
    // An archived node is the archive's: admins only.
    hide_archived(
      client,
      node.archived.is_some(),
      "No node found with given ID",
    )?;
    read_node(node, &interpolation).await
  }
}

impl Resolve<ReadArgs> for GetNodeInfo {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // GetNode's rules without the contents: not served from an
    // archived filesystem, the client granted the node's
    // filesystem (as for FindNodeMetadata), an archived node the
    // archive's (admins only). The row is read without its data
    // envelope (nothing is decrypted), and the read is not audited.
    let node =
      query::node::get_served_node_list_item(&self.id).await?;
    ensure_client_filesystem_permission(
      client,
      node.filesystem.clone(),
      false,
    )
    .await?;
    hide_archived(
      client,
      node.archived.is_some(),
      "No node found with given ID",
    )?;
    Ok(node)
  }
}

impl Resolve<ReadArgs> for FindNode {
  async fn resolve(
    mut self,
    ReadArgs {
      client, found_node, ..
    }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let interpolation = readable_interpolation(
      client,
      &self.filesystem,
      self.interpolated,
      std::mem::take(&mut self.environments),
    )
    .await?;
    let node = query::node::find_node(self).await?;
    // For the audit record, see ReadArgs::found_node.
    let _ = found_node.set(crate::audit::FoundNode::of(&node));
    read_node(node, &interpolation).await
  }
}

impl Resolve<ReadArgs> for FindNodeMetadata {
  async fn resolve(
    mut self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let interpolation = readable_interpolation(
      client,
      &self.filesystem,
      self.interpolated,
      std::mem::take(&mut self.environments),
    )
    .await?;
    // Only an interpolated read needs the contents (of a file: its
    // size is measured after interpolation). Without interpolation
    // the node is looked up without them, served with its stored
    // size: the attribute reads of a mount (FUSE `lookup` /
    // `getattr`) never move a file's ciphertext out of Postgres.
    if !matches!(interpolation, Interpolation::Enabled { .. }) {
      return query::node::find_node_list_item(self.into_find_node())
        .await;
    }
    let node = query::node::find_node(self.into_find_node()).await?;
    let mut item = node.to_list_item();
    if node.kind == NodeKind::File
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
    ReadArgs {
      client, found_node, ..
    }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let interpolation = readable_interpolation(
      client,
      &self.filesystem,
      self.interpolated,
      std::mem::take(&mut self.environments),
    )
    .await?;
    let node = query::node::find_node_with_path(self).await?;
    // For the audit record, see ReadArgs::found_node.
    let _ = found_node.set(crate::audit::FoundNode::of(&node));
    read_node(node, &interpolation).await
  }
}

impl Resolve<ReadArgs> for GetFilesystemFiles {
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
    let prefix = validate_subpath(&self.path)?;
    // The filesystem must exist and be active (404, like the sync
    // side): its nodes' rows are not archived with it, so listing
    // them directly would quietly serve an archived filesystem's
    // contents — and an empty root read could not tell a missing
    // filesystem from an empty one, which the terraform resource
    // distinguishes by this 404.
    query::filesystem::get_filesystem(self.filesystem.0.clone())
      .await?;
    let nodes =
      query::node::list_filesystem_nodes(&self.filesystem).await?;
    let all = reconcile::paths_by_node(&nodes);
    if !prefix.is_empty() {
      match all.get(&prefix) {
        Some(node) if matches!(node.kind, NodeKind::Folder) => {}
        Some(_) => {
          return Err(
            anyhow!("Path '{prefix}' is a file, not a folder")
              .status_code(StatusCode::NOT_FOUND),
          );
        }
        None => {
          return Err(
            anyhow!("No folder found at path '{prefix}'")
              .status_code(StatusCode::NOT_FOUND),
          );
        }
      }
    }

    // The files under the folder, by node id, with their path
    // relative to it.
    let base = if prefix.is_empty() {
      String::new()
    } else {
      format!("{prefix}/")
    };
    let mut ids = Vec::new();
    let mut paths: HashMap<&str, &str> = HashMap::new();
    for (path, node) in &all {
      if !matches!(node.kind, NodeKind::File) {
        continue;
      }
      let Some(rest) = path.strip_prefix(base.as_str()) else {
        continue;
      };
      paths.insert(node.id.0.as_str(), rest);
      ids.push(node.id.clone());
    }

    // Contents decrypt strictly: a file that cannot be read fails
    // the read rather than silently dropping out of it.
    let mut entries = Vec::with_capacity(paths.len());
    for record in
      query::node::list_file_records(&self.filesystem, &ids).await?
    {
      let Some(path) = paths.get(record.id.0.as_str()) else {
        continue;
      };
      let encryption_key = record
        .encryption_key
        .as_ref()
        .context("File node missing encryption key")?;
      let data = match record.data.clone() {
        Some(data) => {
          let contents =
            decrypt_string(&encryption_key.0, data, &record.id.0)
              .await?
              .with_context(|| {
                format!(
                  "The encryption key for file '{path}' is not \
                  initialized, so its contents cannot be read. \
                  Initialize the key and try again."
                )
              })?;
          String::from(contents.as_str())
        }
        None => String::new(),
      };
      entries.push(FilesystemFileEntry {
        path: path.to_string(),
        data,
        perm: record.perm,
        interpolation: record.interpolation,
      });
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(entries)
  }
}

impl Resolve<ReadArgs> for ListArchivedNodes {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let page = Page::api(self.limit, self.page);
    // Non admin clients only see archived nodes on filesystems
    // they are granted.
    let filesystems = if let Some(filesystem) = self.filesystem {
      ensure_client_filesystem_permission(
        client,
        filesystem.clone(),
        false,
      )
      .await?;
      Some(vec![filesystem])
    } else {
      granted_filesystems(client).await?
    };
    query::node::list_archived_nodes(filesystems, &self.terms, page)
      .await
  }
}
