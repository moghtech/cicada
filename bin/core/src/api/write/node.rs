use axum::http::StatusCode;
use cicada_client::{
  api::{
    read::FindNode,
    write::{
      BatchDeleteNodes, CopyNode, CreateNode, DeleteNode, MoveNode,
      RestoreNode, RotateNodeEnvelopeKey, UpdateNode, UpdateNodeData,
      UpdateNodeDataBytes, UpdateNodeEncryptionKey,
    },
  },
  entities::{
    checkpoint::CheckpointTarget,
    filesystem::FilesystemRecord,
    node::{NodeKind, NodeRecord},
  },
};
use futures_util::{StreamExt, stream::FuturesUnordered};
use mogh_error::AddStatusCode;
use mogh_error::anyhow::Context as _;
use mogh_resolver::Resolve;

/// The largest file the byte-offset write path will materialize.
/// A client controlled offset would otherwise drive an unbounded
/// zero-fill allocation.
const MAX_FILE_BYTES: usize = 256 * 1024 * 1024;

use crate::{
  api::write::WriteArgs,
  db::{
    query::{
      self, checkpoint::CreateCheckpointQuery, node::CreateNodeQuery,
    },
    sql::Page,
  },
  encryption::{
    Interpolation, decrypt_data, decrypt_node, decrypt_nodes,
    encrypt_data, rotate_checkpoint_encryption_keys,
    rotate_encryption_key, rotate_envelope_key,
  },
  filesystem_providers::ensure_filesystem_not_managed,
  permission::{
    client_interpolation, ensure_client_filesystem_permission,
  },
};

impl Resolve<WriteArgs> for CreateNode {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    ensure_client_filesystem_permission(
      client,
      self.filesystem.clone(),
      true,
    )
    .await?;
    ensure_filesystem_not_managed(&self.filesystem).await?;
    // For files, resolve the filesystem / encryption key before
    // inserting, so a missing key does not leave behind an empty node.
    let file = if let NodeKind::File = self.kind {
      let filesystem =
        query::filesystem::get_filesystem(self.filesystem.0.clone())
          .await?;
      let encryption_key = if let Some(id) =
        self.encryption_key.or(filesystem.encryption_key.clone())
      {
        id
      } else {
        // Defaults to the default key (explicit, or latest created).
        query::encryption_key::default_encryption_key().await?.id
      };
      // Load the key before inserting, so an unusable key
      // (uninitialized Memory key, unreachable KMS) cannot leave
      // behind a file without data.
      crate::encryption::encryption_keys()
        .get_or_insert(&encryption_key.0)
        .await
        .map_err(|e| {
          e.error.context("Encryption key is not usable")
        })?;
      Some((filesystem, encryption_key))
    } else {
      None
    };
    let node = query::node::create_node(CreateNodeQuery {
      filesystem: self.filesystem,
      parent: self.parent,
      name: self.name,
      perm: self.perm,
      kind: self.kind,
      checkpointing: self.checkpointing,
      interpolation: self.interpolation,
    })
    .await?;
    let node = if let Some((filesystem, encryption_key)) = file {
      let data = self.data.unwrap_or_default();

      let data =
        encrypt_data(&encryption_key.0, data.as_bytes(), &node.id.0)
          .await?;

      let checkpoint = self
        .checkpoint
        .unwrap_or_else(|| filesystem.checkpointing.enabled())
        // Doing like this only clones when necessary
        .then(|| {
          (node.id.clone(), encryption_key.clone(), data.clone())
        });

      let (node, _) = tokio::try_join!(
        query::node::update_node_data(node.id, encryption_key, data),
        async {
          if let Some((node, encryption_key, data)) = checkpoint {
            query::checkpoint::create_checkpoint(
              CreateCheckpointQuery {
                target: CheckpointTarget::Node(node),
                name: self
                  .checkpoint_name
                  .unwrap_or_else(|| String::from("Create file"))
                  .into(),
                description: self.checkpoint_description,
                encryption_key,
                data,
              },
            )
            .await
            .map(|_| ())
          } else {
            Ok(())
          }
        },
      )?;

      node
    } else {
      node
    };
    let interpolation = client_interpolation(
      client,
      self.interpolated,
      self.environments,
    )
    .await?;
    decrypt_node(node, &interpolation).await
  }
}

//

impl Resolve<WriteArgs> for UpdateNode {
  async fn resolve(
    mut self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let node =
      query::node::get_node_list_item(self.id.clone()).await?;
    ensure_client_filesystem_permission(
      client,
      node.filesystem.clone(),
      true,
    )
    .await?;
    // Renames, reparenting and perm changes conflict with the
    // synced tree; the per-node modes stay editable.
    if self.name.is_some()
      || self.perm.is_some()
      || self.parent.is_some()
    {
      ensure_filesystem_not_managed(&node.filesystem).await?;
    }
    let interpolation = client_interpolation(
      client,
      self.interpolated.unwrap_or_default(),
      std::mem::take(&mut self.environments),
    )
    .await?;
    let node = query::node::update_node(self).await?;
    decrypt_node(node, &interpolation).await
  }
}

//

impl Resolve<WriteArgs> for UpdateNodeData {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let node =
      query::node::get_node_list_item(self.id.clone()).await?;
    ensure_client_filesystem_permission(
      client,
      node.filesystem.clone(),
      true,
    )
    .await?;
    ensure_filesystem_not_managed(&node.filesystem).await?;

    let filesystem =
      query::filesystem::get_filesystem(node.filesystem.0.clone())
        .await?;

    let encryption_key = if let Some(id) = self
      .encryption_key
      .or(node.encryption_key)
      .or(filesystem.encryption_key)
    {
      id
    } else {
      // Defaults to the default key (explicit, or latest created).
      query::encryption_key::default_encryption_key().await?.id
    };

    let data = encrypt_data(
      &encryption_key.0,
      self.data.as_bytes(),
      &self.id.0,
    )
    .await?;

    let checkpoint = self
      .checkpoint
      .unwrap_or_else(|| {
        node
          .checkpointing
          .maybe_inherit(filesystem.checkpointing)
          .enabled()
      })
      // Doing like this only clones when necessary
      .then(|| (encryption_key.clone(), data.clone()));

    let (node, _) = tokio::try_join!(
      query::node::update_node_data(self.id, encryption_key, data),
      async {
        if let Some((encryption_key, data)) = checkpoint {
          query::checkpoint::create_checkpoint(
            CreateCheckpointQuery {
              target: CheckpointTarget::Node(node.id),
              name: self.checkpoint_name,
              description: self.checkpoint_description,
              encryption_key,
              data,
            },
          )
          .await
          .map(|_| ())
        } else {
          Ok(())
        }
      },
    )?;

    let interpolation = client_interpolation(
      client,
      self.interpolated,
      self.environments,
    )
    .await?;
    decrypt_node(node, &interpolation).await
  }
}

//

impl Resolve<WriteArgs> for UpdateNodeDataBytes {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let node = query::node::find_node(FindNode {
      filesystem: self.filesystem,
      inode: Some(self.inode),
      name: None,
      parent: None,
      // Does nothing in this context
      interpolated: false,
      environments: Vec::new(),
    })
    .await?;
    ensure_client_filesystem_permission(
      client,
      node.filesystem.clone(),
      true,
    )
    .await?;
    ensure_filesystem_not_managed(&node.filesystem).await?;

    let filesystem =
      query::filesystem::get_filesystem(node.filesystem.0.clone())
        .await?;

    let encryption_key = if let Some(id) = self
      .encryption_key
      .or(node.encryption_key.clone())
      .or(filesystem.encryption_key)
    {
      id
    } else {
      // Defaults to the default key (explicit, or latest created).
      query::encryption_key::default_encryption_key().await?.id
    };

    let checkpointing = node.checkpointing;

    let node_id = node.id.clone();

    let mut data = decrypt_node(node, &Default::default())
      .await?
      .data
      .unwrap_or_default()
      .into_bytes();

    // The offset is client controlled: guard the arithmetic and
    // the zero-fill allocation a huge offset would force.
    let offset = usize::try_from(self.offset)
      .ok()
      .filter(|offset| *offset <= MAX_FILE_BYTES)
      .with_context(|| {
        format!("Write offset exceeds the {MAX_FILE_BYTES} byte file size limit")
      })
      .status_code(StatusCode::BAD_REQUEST)?;
    let end = offset
      .checked_add(self.data.len())
      .filter(|end| *end <= MAX_FILE_BYTES)
      .with_context(|| {
        format!("Write extends past the {MAX_FILE_BYTES} byte file size limit")
      })
      .status_code(StatusCode::BAD_REQUEST)?;
    if data.len() < end {
      data.resize(end, 0);
    }
    data[offset..end].copy_from_slice(&self.data);

    let data =
      encrypt_data(&encryption_key.0, &data, &node_id.0).await?;

    let checkpoint = self
      .checkpoint
      .unwrap_or_else(|| {
        checkpointing
          .maybe_inherit(filesystem.checkpointing)
          .enabled()
      })
      // Doing like this only clones when necessary
      .then(|| (encryption_key.clone(), data.clone()));

    let (node, _) = tokio::try_join!(
      query::node::update_node_data(
        node_id.clone(),
        encryption_key,
        data
      ),
      async {
        if let Some((encryption_key, data)) = checkpoint {
          query::checkpoint::create_checkpoint(
            CreateCheckpointQuery {
              target: CheckpointTarget::Node(node_id),
              name: self.checkpoint_name,
              description: self.checkpoint_description,
              encryption_key,
              data,
            },
          )
          .await
          .map(|_| ())
        } else {
          Ok(())
        }
      },
    )?;

    let interpolation = client_interpolation(
      client,
      self.interpolated,
      self.environments,
    )
    .await?;
    decrypt_node(node, &interpolation).await
  }
}

//

impl Resolve<WriteArgs> for UpdateNodeEncryptionKey {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let node = query::node::get_node(&self.id.0).await?;

    ensure_client_filesystem_permission(
      client,
      node.filesystem.clone(),
      true,
    )
    .await?;

    // No-op if node has no data.
    let Some(data) = node.data else {
      return Ok(node.into_entity(None));
    };

    let encryption_key = node
      .encryption_key
      .context("Node has data but no encryption key")?;

    // Re encrypt the envelope keys with new master key
    let data = rotate_encryption_key(
      &encryption_key.0,
      data,
      &node.id.0,
      &self.encryption_key.0,
    )
    .await?;

    // Also rotate the node's checkpoints, so the old key
    // is not pinned by (and required to restore) them.
    rotate_checkpoint_encryption_keys(
      CheckpointTarget::Node(node.id.clone()),
      &node.id.0,
      &self.encryption_key,
    )
    .await?;

    let node = query::node::update_node_data(
      self.id,
      self.encryption_key,
      data,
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

//

impl Resolve<WriteArgs> for RotateNodeEnvelopeKey {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let node = query::node::get_node(&self.id.0).await?;
    ensure_client_filesystem_permission(
      client,
      node.filesystem.clone(),
      true,
    )
    .await?;
    // No-op if node has no data.
    let Some(data) = node.data else {
      return Ok(node.into_entity(None));
    };
    let encryption_key = node
      .encryption_key
      .context("Node has data but no encryption key")?;
    // Re encrypt data with new envelope key
    let data =
      rotate_envelope_key(&encryption_key.0, data, &node.id.0)
        .await?;
    let node =
      query::node::update_node_data(self.id, encryption_key, data)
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

//

impl Resolve<WriteArgs> for MoveNode {
  async fn resolve(
    mut self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let node =
      query::node::get_node_list_item(self.id.clone()).await?;
    ensure_client_filesystem_permission(
      client,
      node.filesystem.clone(),
      true,
    )
    .await?;
    ensure_filesystem_not_managed(&node.filesystem).await?;

    // If moving filesystem, ensure also has write permission on this one.
    if let Some(filesystem) = self.filesystem.clone() {
      ensure_client_filesystem_permission(
        client,
        filesystem.clone(),
        true,
      )
      .await?;
      ensure_filesystem_not_managed(&filesystem).await?;
    }

    let interpolation = client_interpolation(
      client,
      self.interpolated.unwrap_or_default(),
      std::mem::take(&mut self.environments),
    )
    .await?;

    let node = query::node::move_node(self).await?;
    decrypt_node(node, &interpolation).await
  }
}

//

impl Resolve<WriteArgs> for DeleteNode {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let node =
      query::node::get_node_list_item(self.id.clone()).await?;
    ensure_client_filesystem_permission(
      client,
      node.filesystem.clone(),
      true,
    )
    .await?;
    ensure_filesystem_not_managed(&node.filesystem).await?;
    let deleted =
      query::node::delete_node(self.id, self.move_children).await?;
    let interpolation = client_interpolation(
      client,
      self.interpolated,
      self.environments,
    )
    .await?;
    Ok(decrypt_nodes(deleted, &interpolation).await)
  }
}

//

impl Resolve<WriteArgs> for BatchDeleteNodes {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let ids = if client.is_admin_user() {
      for id in &self.ids {
        let node =
          query::node::get_node_list_item(id.clone()).await?;
        ensure_filesystem_not_managed(&node.filesystem).await?;
      }
      self.ids
    } else {
      // filter out any ids client doesn't
      // have necessary access to
      self
        .ids
        .into_iter()
        .map(|id| async {
          let node =
            query::node::get_node_list_item(id.clone()).await?;
          ensure_client_filesystem_permission(
            client,
            node.filesystem.clone(),
            true,
          )
          .await?;
          ensure_filesystem_not_managed(&node.filesystem).await?;
          Result::<_, mogh_error::Error>::Ok(id)
        })
        .collect::<FuturesUnordered<_>>()
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
    };
    if ids.is_empty() {
      return Ok(Vec::new());
    }
    let deleted = query::node::batch_delete_nodes(ids).await?;
    let interpolation = client_interpolation(
      client,
      self.interpolated,
      self.environments,
    )
    .await?;
    Ok(decrypt_nodes(deleted, &interpolation).await)
  }
}

//

impl Resolve<WriteArgs> for RestoreNode {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let node =
      query::node::get_node_list_item(self.id.clone()).await?;
    ensure_client_filesystem_permission(
      client,
      node.filesystem.clone(),
      true,
    )
    .await?;
    ensure_filesystem_not_managed(&node.filesystem).await?;
    let restored = query::node::restore_node(self.id).await?;
    let interpolation = client_interpolation(
      client,
      self.interpolated,
      self.environments,
    )
    .await?;
    Ok(decrypt_nodes(restored, &interpolation).await)
  }
}

//

impl Resolve<WriteArgs> for CopyNode {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let source = query::node::get_node(&self.id.0).await?;
    ensure_client_filesystem_permission(
      client,
      source.filesystem.clone(),
      true,
    )
    .await?;
    // The copy lands in the same (source) filesystem.
    ensure_filesystem_not_managed(&source.filesystem).await?;
    let filesystem =
      query::filesystem::get_filesystem(source.filesystem.0.clone())
        .await?;
    let parent = self.parent.unwrap_or(source.parent);
    let root =
      copy_node_tree(source, parent, self.name, &filesystem).await?;
    decrypt_node(root, &Interpolation::Disabled).await
  }
}

/// Copy `source` under `parent` with `name`, recursively for
/// folders. The tree is snapshotted before anything is created, so
/// a copy landing inside the source tree (copying a folder into
/// itself or a subfolder) is not picked up and copied again. Not
/// transactional: a failure part way leaves the nodes copied so
/// far in place.
async fn copy_node_tree(
  source: NodeRecord,
  parent: u64,
  name: String,
  filesystem: &FilesystemRecord,
) -> mogh_error::Result<NodeRecord> {
  // Snapshot: every node under the source, discovered parent
  // first, before any copy exists. Only ids and inodes are held;
  // file data is fetched per node while copying.
  let source_inode = source.inode;
  let source_kind = source.kind;
  let mut pending = Vec::new();
  let mut folders = match source_kind {
    NodeKind::Folder => vec![source_inode],
    NodeKind::File => Vec::new(),
  };
  while let Some(folder_inode) = folders.pop() {
    for child in query::node::list_child_nodes(
      filesystem.id.clone(),
      folder_inode,
      &[],
      Page::ALL,
    )
    .await?
    {
      if let NodeKind::Folder = child.kind {
        folders.push(child.inode);
      }
      pending.push(child);
    }
  }

  let root = copy_node(source, parent, name, filesystem).await?;

  // Source folder inode -> its copy's inode, so every pending node
  // lands under the copy of its parent. Discovery order guarantees
  // a parent's mapping exists before its children come up.
  let mut copied_folders =
    std::collections::HashMap::from([(source_inode, root.inode)]);
  for child in pending {
    let parent = *copied_folders
      .get(&child.parent)
      .context("Copy walk missed a parent folder")?;
    let record = query::node::get_node(&child.id.0).await?;
    let name = record.name.clone();
    let source_inode = record.inode;
    let copied = copy_node(record, parent, name, filesystem).await?;
    if let NodeKind::Folder = copied.kind {
      copied_folders.insert(source_inode, copied.inode);
    }
  }

  Ok(root)
}

/// Copy a single node row under `parent` with `name`. File data is
/// decrypted and re-encrypted for the new node: envelopes bind to
/// node ids, so ciphertext cannot be shared between rows. Copied
/// files checkpoint like fresh writes when checkpointing applies.
async fn copy_node(
  source: NodeRecord,
  parent: u64,
  name: String,
  filesystem: &FilesystemRecord,
) -> mogh_error::Result<NodeRecord> {
  let node = query::node::create_node(CreateNodeQuery {
    filesystem: source.filesystem.clone(),
    parent,
    name,
    perm: source.perm,
    kind: source.kind,
    checkpointing: Some(source.checkpointing),
    interpolation: Some(source.interpolation),
  })
  .await?;
  let (Some(data), Some(encryption_key)) =
    (source.data, source.encryption_key)
  else {
    return Ok(node);
  };
  let bytes =
    decrypt_data::<_, Vec<u8>>(&encryption_key.0, data, &source.id.0)
      .await?
      .context("Cannot copy file: encryption key unavailable")?;
  let data =
    encrypt_data(&encryption_key.0, &bytes, &node.id.0).await?;

  let checkpoint = node
    .checkpointing
    .maybe_inherit(filesystem.checkpointing)
    .enabled()
    // Doing like this only clones when necessary
    .then(|| (node.id.clone(), encryption_key.clone(), data.clone()));

  let (node, _) = tokio::try_join!(
    query::node::update_node_data(node.id, encryption_key, data),
    async {
      if let Some((id, encryption_key, data)) = checkpoint {
        query::checkpoint::create_checkpoint(CreateCheckpointQuery {
          target: CheckpointTarget::Node(id),
          name: Some(String::from("Copy file")),
          description: None,
          encryption_key,
          data,
        })
        .await
        .map(|_| ())
      } else {
        Ok(())
      }
    },
  )?;
  Ok(node)
}
