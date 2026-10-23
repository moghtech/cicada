use std::collections::HashMap;

use cicada_client::{
  api::read::{
    FilesystemFileEntry, FindNode, FindNodeMetadata,
    FindNodeWithPath, GetFilesystemFiles, GetNode, GetNodeInfo,
    ListArchivedNodes, ListNodes,
  },
  entities::{
    capability::Capability, filesystem::FilesystemId, node::NodeKind,
  },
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
    Access, Listed, client_interpolation_with, denied, hide_archived,
  },
};

/// The path check of a node read, once the node is known: for its
/// contents (`file:read`) the client holds the capability on the
/// node, for its metadata (`file:list`) on the node or as the way
/// down to a path it holds. 403 otherwise.
async fn ensure_node_read(
  access: &Access,
  capability: Capability,
  filesystem: &FilesystemId,
  inode: u64,
) -> mogh_error::Result<()> {
  let path = query::node::node_path(filesystem, inode).await?;
  if access.allows_path(capability, filesystem, &path)
    || (capability == Capability::FileList
      && access.on_way_to(capability, filesystem, &path))
  {
    return Ok(());
  }
  Err(denied(capability))
}

/// The path a lookup by path asks for, as the lookup walks it (its
/// plain components), for the check before the lookup. None for a
/// path the lookup refuses itself (`..`, a drive prefix).
fn requested_path(path: &std::path::Path) -> Option<String> {
  let mut components = Vec::new();
  for component in path.components() {
    match component {
      std::path::Component::Normal(name) => {
        components.push(name.to_str()?)
      }
      std::path::Component::RootDir
      | std::path::Component::CurDir => {}
      _ => return None,
    }
  }
  Some(components.join("/"))
}

/// The preamble of the reads serving a node (shared, so no read can
/// forget a step): the client must hold `capability` somewhere in
/// the filesystem (`file:read` for the contents, `file:list` for the
/// metadata; 403, checked before any lookup by inode, name or path,
/// so a scoped client cannot probe a filesystem it is not granted;
/// the node's own path is checked once it is known, see
/// [ensure_node_read]), and the requested interpolation resolves
/// (see [client_interpolation_with]). Both from one resolution of
/// the client's grants: a mount's every `lookup`, `getattr` and
/// `open` comes through here.
async fn readable_interpolation(
  client: &Client,
  capability: Capability,
  filesystem: &FilesystemId,
  interpolated: bool,
  environments: Vec<String>,
) -> mogh_error::Result<(Access, Interpolation)> {
  let access = Access::of(client).await?;
  access.ensure_touches(capability, filesystem)?;
  let interpolation =
    client_interpolation_with(&access, interpolated, environments)
      .await?;
  Ok((access, interpolation))
}

impl Resolve<ReadArgs> for ListNodes {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.ensure_touches(Capability::FileList, &self.filesystem)?;
    // An empty listing must not stand for an archived (or missing)
    // filesystem: its nodes are served by nothing (404, like the
    // lookups by inode, name or path).
    query::filesystem::ensure_active(&self.filesystem).await?;
    // Through path entries, the children they cover and the way
    // down to them; a folder nothing is held at or below is a 403.
    let parent =
      query::node::node_path(&self.filesystem, self.parent).await?;
    let names = match access.names_under(
      Capability::FileList,
      &self.filesystem,
      &parent,
    ) {
      Listed::All => None,
      Listed::Names(names) => {
        Some(names.into_iter().collect::<Vec<_>>())
      }
      Listed::Nothing => return Err(denied(Capability::FileList)),
    };
    query::node::list_child_nodes_named(
      self.filesystem,
      self.parent,
      names.as_deref(),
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
    let (access, interpolation) = readable_interpolation(
      client,
      Capability::FileRead,
      &node.filesystem,
      self.interpolated,
      self.environments,
    )
    .await?;
    ensure_node_read(
      &access,
      Capability::FileRead,
      &node.filesystem,
      node.inode,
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
    let access = Access::of(client).await?;
    access.ensure_touches(Capability::FileList, &node.filesystem)?;
    ensure_node_read(
      &access,
      Capability::FileList,
      &node.filesystem,
      node.inode,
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
    let (access, interpolation) = readable_interpolation(
      client,
      Capability::FileRead,
      &self.filesystem,
      self.interpolated,
      std::mem::take(&mut self.environments),
    )
    .await?;
    let node = query::node::find_node(self).await?;
    ensure_node_read(
      &access,
      Capability::FileRead,
      &node.filesystem,
      node.inode,
    )
    .await?;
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
    let (access, interpolation) = readable_interpolation(
      client,
      Capability::FileList,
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
      let item =
        query::node::find_node_list_item(self.into_find_node())
          .await?;
      ensure_node_read(
        &access,
        Capability::FileList,
        &item.filesystem,
        item.inode,
      )
      .await?;
      return Ok(item);
    }
    let node = query::node::find_node(self.into_find_node()).await?;
    ensure_node_read(
      &access,
      Capability::FileList,
      &node.filesystem,
      node.inode,
    )
    .await?;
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
    let (access, interpolation) = readable_interpolation(
      client,
      Capability::FileRead,
      &self.filesystem,
      self.interpolated,
      std::mem::take(&mut self.environments),
    )
    .await?;
    // The path is the request's: checked before the lookup, so a
    // path the client may not read is a 403 whether or not it exists.
    if let Some(path) = requested_path(&self.path) {
      access.ensure_path(
        Capability::FileRead,
        &self.filesystem,
        &path,
      )?;
    }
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
    let access = Access::of(client).await?;
    access.ensure_touches(Capability::FileRead, &self.filesystem)?;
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
      // The files the client reads: a path entry's holder gets what
      // it covers under the folder, nothing of the rest.
      if !access.allows_path(
        Capability::FileRead,
        &self.filesystem,
        path,
      ) {
        continue;
      }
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
    // Clients only see the archived nodes on filesystems whose
    // files they list: whole, or the nodes their path entries cover
    // (by the path the archived node had).
    let access = Access::of(client).await?;
    let mut scope = access.file_scope(Capability::FileList);
    if let Some(filesystem) = self.filesystem {
      access.ensure_touches(Capability::FileList, &filesystem)?;
      if scope.whole(&filesystem) {
        scope.filesystems = Some(vec![filesystem]);
        scope.paths.clear();
      } else {
        scope.filesystems = Some(Vec::new());
        scope.paths.retain(|held, _| *held == filesystem);
      }
    }
    let nodes = scope.covered_nodes().await?;
    query::node::list_archived_nodes(
      scope.filesystems,
      nodes,
      &self.terms,
      page,
    )
    .await
  }
}
