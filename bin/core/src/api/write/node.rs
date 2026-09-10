use axum::http::StatusCode;
use cicada_client::{
  api::{
    read::FindNode,
    write::{
      BatchDeleteNodes, BatchRestoreNodes, CopyNode, CreateNode,
      DeleteNode, MoveNode, RestoreNode, RotateNodeEnvelopeKey,
      UpdateNode, UpdateNodeData, UpdateNodeDataBytes,
    },
  },
  entities::{
    checkpoint::CheckpointTarget,
    encryption_key::EncryptionKeyId,
    filesystem::FilesystemRecord,
    node::{NodeKind, NodeRecord},
  },
};
use mogh_error::anyhow::Context as _;
use mogh_error::{AddStatusCode, AddStatusCodeError as _};
use mogh_resolver::Resolve;

/// The largest file the byte-offset write path will materialize.
/// A client controlled offset would otherwise drive an unbounded
/// zero-fill allocation.
const MAX_FILE_BYTES: usize = 256 * 1024 * 1024;

use crate::{
  api::write::{WriteArgs, names::validate_name, restore_all_in_tx},
  db::{
    query::{
      self, checkpoint::CreateCheckpointQuery, node::CreateNodeQuery,
    },
    sql::Page,
  },
  encryption::{
    Interpolation, decrypt_data, decrypt_node, decrypt_nodes_lossy,
    encrypt_data, rotate_envelope_key,
  },
  filesystem_providers::ensure_filesystem_not_managed,
  permission::{
    client_interpolation, ensure_client_filesystem_permission,
    filter_permitted,
  },
};

/// Only files hold data: a folder given contents would serve them
/// through GetNode while every listing (and the audit trail, which
/// does not record folder reads) treats it as a folder.
fn ensure_file(kind: NodeKind) -> mogh_error::Result<()> {
  match kind {
    NodeKind::File => Ok(()),
    NodeKind::Folder => Err(
      mogh_error::anyhow::anyhow!(
        "Node is a folder: only files hold data"
      )
      .status_code(StatusCode::BAD_REQUEST),
    ),
  }
}

/// The key a file write encrypts under when the node does not
/// already have one: the filesystem-wide key. Filesystems created
/// before any encryption key existed are keyless; they adopt the
/// current default on the first file write, pinning the whole
/// filesystem to it.
async fn filesystem_write_key(
  filesystem: &FilesystemRecord,
) -> mogh_error::Result<EncryptionKeyId> {
  if let Some(id) = filesystem.encryption_key.clone() {
    return Ok(id);
  }
  let id = query::encryption_key::default_encryption_key().await?.id;
  query::filesystem::pin_encryption_key(&filesystem.id, &id).await?;
  Ok(id)
}

impl Resolve<WriteArgs> for CreateNode {
  #[instrument(
    "CreateNode",
    skip_all,
    fields(
      operator = %client,
      filesystem = self.filesystem.0,
      parent = self.parent,
      node = self.name,
      kind = ?self.kind,
      perm = self.perm,
      checkpointing = ?self.checkpointing,
      interpolation = ?self.interpolation,
      checkpoint = self.checkpoint,
      checkpoint_name = self.checkpoint_name,
      interpolated = self.interpolated,
      environments = self.environments.join(","),
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    ensure_client_filesystem_permission(
      client,
      self.filesystem.clone(),
      true,
    )
    .await?;
    ensure_filesystem_not_managed(&self.filesystem).await?;
    self.name = validate_name("node", &self.name)?;

    // Validated before the create. The response settings must not
    // fail a request whose write already committed (the audit
    // record and change events follow the result).
    let interpolation = client_interpolation(
      client,
      self.interpolated,
      std::mem::take(&mut self.environments),
    )
    .await?;
    // For files, resolve the filesystem / encryption key before
    // inserting, so a missing key does not leave behind an empty node.
    let file = if let NodeKind::File = self.kind {
      let filesystem =
        query::filesystem::get_filesystem(self.filesystem.0.clone())
          .await?;
      let encryption_key = filesystem_write_key(&filesystem).await?;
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
      let size = data.len() as u64;

      let data =
        encrypt_data(&encryption_key.0, data.as_bytes(), &node.id.0)
          .await?;

      let checkpoint = self
        .checkpoint
        .unwrap_or_else(|| filesystem.checkpointing.enabled())
        // Doing like this only clones when necessary
        .then(|| CreateCheckpointQuery {
          target: CheckpointTarget::Node(node.id.clone()),
          name: self
            .checkpoint_name
            .unwrap_or_else(|| String::from("Create file"))
            .into(),
          description: self.checkpoint_description,
          encryption_key: encryption_key.clone(),
          data: data.clone(),
        });

      query::node::update_node_data_checkpointed(
        node.id,
        encryption_key,
        data,
        size,
        checkpoint,
      )
      .await?
    } else {
      node
    };
    decrypt_node(node, &interpolation).await
  }
}

//

impl Resolve<WriteArgs> for UpdateNode {
  #[instrument(
    "UpdateNode",
    skip_all,
    fields(
      operator = %client,
      node = self.id.0,
      parent = self.parent,
      name = self.name,
      perm = self.perm,
      checkpointing = ?self.checkpointing,
      interpolation = ?self.interpolation,
      interpolated = self.interpolated,
      environments = self.environments.join(","),
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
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
    if let Some(name) = &self.name {
      self.name = Some(validate_name("node", name)?);
    }
    let interpolation = client_interpolation(
      client,
      self.interpolated.unwrap_or_default(),
      std::mem::take(&mut self.environments),
    )
    .await?;
    let node = query::node::update_node(self, &node).await?;
    decrypt_node(node, &interpolation).await
  }
}

//

impl Resolve<WriteArgs> for UpdateNodeData {
  #[instrument(
    "UpdateNodeData",
    skip_all,
    fields(
      operator = %client,
      node = self.id.0,
      checkpoint = self.checkpoint,
      checkpoint_name = self.checkpoint_name,
      interpolated = self.interpolated,
      environments = self.environments.join(","),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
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
    ensure_file(node.kind)?;
    // Validated before the write. The response settings must not
    // fail a request whose write already committed (the audit
    // record and change events follow the result).
    let interpolation = client_interpolation(
      client,
      self.interpolated,
      self.environments,
    )
    .await?;

    let filesystem =
      query::filesystem::get_filesystem(node.filesystem.0.clone())
        .await?;

    // A node key differing from the filesystem's marks an
    // unfinished filesystem key rotation: the write keeps the
    // node's current key (rotation is the single converger).
    let encryption_key = match node.encryption_key {
      Some(id) => id,
      None => filesystem_write_key(&filesystem).await?,
    };

    let size = self.data.len() as u64;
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
      .then(|| CreateCheckpointQuery {
        target: CheckpointTarget::Node(node.id),
        name: self.checkpoint_name,
        description: self.checkpoint_description,
        encryption_key: encryption_key.clone(),
        data: data.clone(),
      });

    let node = query::node::update_node_data_checkpointed(
      self.id,
      encryption_key,
      data,
      size,
      checkpoint,
    )
    .await?;

    decrypt_node(node, &interpolation).await
  }
}

//

impl Resolve<WriteArgs> for UpdateNodeDataBytes {
  #[instrument(
    "UpdateNodeDataBytes",
    level = "debug",
    skip_all,
    fields(
      operator = %client,
      filesystem = self.filesystem.0,
      inode = self.inode,
      offset = self.offset,
      len = self.data.len(),
      checkpoint = self.checkpoint,
      checkpoint_name = self.checkpoint_name,
      interpolated = self.interpolated,
      environments = self.environments.join(","),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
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
    ensure_file(node.kind)?;
    // Validated before the write. The response settings must not
    // fail a request whose write already committed (the audit
    // record and change events follow the result).
    let interpolation = client_interpolation(
      client,
      self.interpolated,
      self.environments,
    )
    .await?;

    let filesystem =
      query::filesystem::get_filesystem(node.filesystem.0.clone())
        .await?;

    // A node key differing from the filesystem's marks an
    // unfinished filesystem key rotation: the write keeps the
    // node's current key (rotation is the single converger).
    let encryption_key = match node.encryption_key.clone() {
      Some(id) => id,
      None => filesystem_write_key(&filesystem).await?,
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

    let size = data.len() as u64;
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
      .then(|| CreateCheckpointQuery {
        target: CheckpointTarget::Node(node_id.clone()),
        name: self.checkpoint_name,
        description: self.checkpoint_description,
        encryption_key: encryption_key.clone(),
        data: data.clone(),
      });

    let node = query::node::update_node_data_checkpointed(
      node_id,
      encryption_key,
      data,
      size,
      checkpoint,
    )
    .await?;

    decrypt_node(node, &interpolation).await
  }
}

//

impl Resolve<WriteArgs> for RotateNodeEnvelopeKey {
  #[instrument(
    "RotateNodeEnvelopeKey",
    skip_all,
    fields(
      operator = %client,
      node = self.id.0,
      interpolated = self.interpolated,
      environments = self.environments.join(","),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let node = query::node::get_node(&self.id.0).await?;
    ensure_client_filesystem_permission(
      client,
      node.filesystem.clone(),
      true,
    )
    .await?;
    // Validated before the rotation. The response settings must
    // not fail a request whose write already committed (the audit
    // record and change events follow the result).
    let interpolation = client_interpolation(
      client,
      self.interpolated,
      self.environments,
    )
    .await?;
    // No-op if node has no data.
    let Some(data) = node.data else {
      return Ok(node.into_entity(None));
    };
    let encryption_key = node
      .encryption_key
      .context("Node has data but no encryption key")?;
    // Re encrypt data with new envelope key. The plaintext is
    // unchanged: the envelope-only write keeps the stored size.
    let data =
      rotate_envelope_key(&encryption_key.0, data, &node.id.0)
        .await?;
    let node = query::node::update_node_envelope(
      self.id,
      encryption_key,
      data,
    )
    .await?;
    decrypt_node(node, &interpolation).await
  }
}

//

impl Resolve<WriteArgs> for MoveNode {
  #[instrument(
    "MoveNode",
    skip_all,
    fields(
      operator = %client,
      node = self.id.0,
      filesystem = super::span::id(&self.filesystem),
      parent = self.parent,
      interpolated = self.interpolated,
      environments = self.environments.join(","),
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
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

    let source = node.filesystem;
    let node = query::node::move_node(self).await?;
    if node.filesystem.0 != source.0 {
      rekey_moved_subtree(&node).await?;
    }
    decrypt_node(node, &interpolation).await
  }
}

/// A cross filesystem move carries the subtree's data over under
/// the source filesystem's encryption key: re-wrap it (checkpoints
/// first, compare-and-swap per node like every rotation) under the
/// destination's, so the destination's `unrotated_nodes` health
/// count — which the client contract reads as "a key rotation is
/// unfinished" — stays at 0. A destination that never adopted a
/// key pins the current default here, exactly as its first file
/// write would.
async fn rekey_moved_subtree(
  moved: &NodeRecord,
) -> mogh_error::Result<()> {
  let filesystem =
    query::filesystem::fetch_any(&moved.filesystem).await?;
  let nodes = query::node::list_unrotated_subtree_nodes(
    &filesystem.id,
    moved.inode,
    filesystem.encryption_key.as_ref(),
  )
  .await?;
  if nodes.is_empty() {
    return Ok(());
  }
  let key = filesystem_write_key(&filesystem).await?;
  crate::encryption::rotate_nodes_onto_key(nodes, &key)
    .await
    .map_err(|e| {
      e.error.context(
        "Node moved to the new filesystem but could not be \
        rotated onto its encryption key; fix the cause and save \
        the filesystem's encryption key again to rotate the \
        remainder",
      )
    })?;
  Ok(())
}

//

impl Resolve<WriteArgs> for DeleteNode {
  #[instrument(
    "DeleteNode",
    skip_all,
    fields(
      operator = %client,
      node = self.id.0,
      move_children = self.move_children,
      interpolated = self.interpolated,
      environments = self.environments.join(","),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let node =
      query::node::get_node_list_item(self.id.clone()).await?;
    ensure_client_filesystem_permission(
      client,
      node.filesystem.clone(),
      true,
    )
    .await?;
    // Purging an already archived node (the second-stage delete)
    // never touches the active tree, so it stays allowed on a
    // managed filesystem: converting a filesystem to a source
    // archives its local nodes, which must remain deletable.
    if node.archived.is_none() {
      ensure_filesystem_not_managed(&node.filesystem).await?;
    }
    // Validated before the delete: the response settings must not
    // fail a request whose write already committed.
    let interpolation = client_interpolation(
      client,
      self.interpolated,
      self.environments,
    )
    .await?;
    let deleted =
      query::node::delete_node(self.id, self.move_children).await?;
    Ok(decrypt_nodes_lossy(deleted, &interpolation).await)
  }
}

//

impl Resolve<WriteArgs> for BatchDeleteNodes {
  #[instrument(
    "BatchDeleteNodes",
    skip_all,
    fields(
      operator = %client,
      ids = super::span::ids(&self.ids),
      interpolated = self.interpolated,
      environments = self.environments.join(","),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Validated before the delete: the response settings must not
    // fail a request whose write already committed.
    let interpolation = client_interpolation(
      client,
      self.interpolated,
      self.environments,
    )
    .await?;
    // Ids the client cannot write are filtered out; anything else
    // (unknown id, managed filesystem) fails the batch — see
    // filter_permitted.
    let ids = filter_permitted(self.ids, |id| async move {
      let node = query::node::get_node_list_item(id.clone()).await?;
      ensure_client_filesystem_permission(
        client,
        node.filesystem.clone(),
        true,
      )
      .await?;
      // See DeleteNode: archived nodes purge without touching
      // the active tree, so the managed guard does not apply.
      if node.archived.is_none() {
        ensure_filesystem_not_managed(&node.filesystem).await?;
      }
      Ok(id)
    })
    .await?;
    if ids.is_empty() {
      return Ok(Vec::new());
    }
    let deleted = query::node::batch_delete_nodes(ids).await?;
    Ok(decrypt_nodes_lossy(deleted, &interpolation).await)
  }
}

//

impl Resolve<WriteArgs> for RestoreNode {
  #[instrument(
    "RestoreNode",
    skip_all,
    fields(
      operator = %client,
      node = self.id.0,
      interpolated = self.interpolated,
      environments = self.environments.join(","),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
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
    // Validated before the restore: the response settings must
    // not fail a request whose write already committed (the
    // audit record and change events follow the result).
    let interpolation = client_interpolation(
      client,
      self.interpolated,
      self.environments,
    )
    .await?;
    let restored = query::node::restore_node(self.id).await?;
    Ok(decrypt_nodes_lossy(restored, &interpolation).await)
  }
}

//

impl Resolve<WriteArgs> for BatchRestoreNodes {
  #[instrument(
    "BatchRestoreNodes",
    skip_all,
    fields(
      operator = %client,
      ids = super::span::ids(&self.ids),
      interpolated = self.interpolated,
      environments = self.environments.join(","),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Validated before the restores: the response settings must
    // not fail a request whose writes already committed.
    let interpolation = client_interpolation(
      client,
      self.interpolated,
      self.environments,
    )
    .await?;
    // Ids the client cannot write are filtered out; anything else
    // (unknown id, managed filesystem) fails the batch — see
    // filter_permitted. The archive state rides along so the loop
    // below needs no second fetch.
    let nodes = filter_permitted(self.ids, |id| async move {
      let node = query::node::get_node_list_item(id.clone()).await?;
      ensure_client_filesystem_permission(
        client,
        node.filesystem.clone(),
        true,
      )
      .await?;
      ensure_filesystem_not_managed(&node.filesystem).await?;
      Ok((id, node.archived.is_some()))
    })
    .await?;
    // Unlike RestoreNode, an id that is not archived is skipped
    // rather than an error: that covers plain active nodes, and
    // an id already restored along with an earlier id's subtree
    // (overlapping selection) — tracked from the restored rows,
    // which the batch's single transaction has already applied.
    // Behind an owned mutex only because the per-id futures can
    // neither borrow the loop's state mutably nor borrow it at
    // all (they are 'static apart from the transaction); the loop
    // is sequential.
    let already_restored = std::sync::Arc::new(
      std::sync::Mutex::new(std::collections::HashSet::new()),
    );
    let restored = restore_all_in_tx(nodes, |tx, (id, archived)| {
      let already_restored = already_restored.clone();
      Box::pin(async move {
        let lock = || {
          already_restored.lock().unwrap_or_else(|e| e.into_inner())
        };
        if !archived || lock().contains(&id.0) {
          return Ok(Vec::new());
        }
        let restored = query::node::restore_node_on(tx, id).await?;
        lock().extend(restored.iter().map(|node| node.id.0.clone()));
        Ok(restored)
      })
    })
    .await?
    .into_iter()
    .flatten()
    .collect();
    Ok(decrypt_nodes_lossy(restored, &interpolation).await)
  }
}

//

impl Resolve<WriteArgs> for CopyNode {
  #[instrument(
    "CopyNode",
    skip_all,
    fields(
      operator = %client,
      node = self.name,
      copy_node = self.id.0,
      parent = self.parent,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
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
    let name = validate_name("node", &self.name)?;
    let filesystem =
      query::filesystem::get_filesystem(source.filesystem.0.clone())
        .await?;
    let parent = self.parent.unwrap_or(source.parent);
    let root =
      copy_node_tree(source, parent, name, &filesystem).await?;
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
      Default::default(),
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
  let bytes = decrypt_data(&encryption_key.0, data, &source.id.0)
    .await?
    .context("Cannot copy file: encryption key unavailable")?;
  let size = bytes.len() as u64;
  let data =
    encrypt_data(&encryption_key.0, &bytes, &node.id.0).await?;

  let checkpoint = node
    .checkpointing
    .maybe_inherit(filesystem.checkpointing)
    .enabled()
    // Doing like this only clones when necessary
    .then(|| CreateCheckpointQuery {
      target: CheckpointTarget::Node(node.id.clone()),
      name: Some(String::from("Copy file")),
      description: None,
      encryption_key: encryption_key.clone(),
      data: data.clone(),
    });

  query::node::update_node_data_checkpointed(
    node.id,
    encryption_key,
    data,
    size,
    checkpoint,
  )
  .await
}
