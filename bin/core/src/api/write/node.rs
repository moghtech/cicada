use std::collections::HashMap;

use axum::http::StatusCode;
use cicada_client::{
  api::{
    read::FindNode,
    write::{
      BatchDeleteNodes, BatchRestoreNodes, CopyNode, CreateNode,
      DeleteNode, MoveNode, RestoreNode, RotateNodeEnvelopeKey,
      SyncFilesystemFiles, SyncFilesystemFilesResponse, UpdateNode,
      UpdateNodeData, UpdateNodeDataBytes,
    },
  },
  entities::{
    CheckpointingMode, InterpolationMode,
    checkpoint::CheckpointTarget,
    encryption_key::EncryptionKeyId,
    filesystem::FilesystemRecord,
    log::{LogOperation, LogTargetKind},
    node::{NodeId, NodeKind, NodeRecord},
    typeid::ResourceId as _,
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
  api::{
    audit::{self, AuditTarget},
    write::{
      WriteArgs, WriteRequestMethod, names::validate_name,
      restore_all_in_tx,
    },
  },
  db::{
    query::{
      self,
      checkpoint::CreateCheckpointQuery,
      node::{CreateNodeData, CreateNodeQuery},
    },
    sql::{Page, new_id},
  },
  encryption::{
    Interpolation, decrypt_data, decrypt_node, decrypt_nodes_lossy,
    encrypt_data, encryption_keys, rotate_envelope_key,
  },
  filesystem_providers::{
    ensure_filesystem_not_managed, reconcile, validate_subpath,
  },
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
  query::filesystem::pin_encryption_key(&filesystem.id, &id).await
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
    let body = CreateNodeQuery {
      filesystem: self.filesystem,
      parent: self.parent,
      name: self.name,
      perm: self.perm,
      kind: self.kind,
      checkpointing: self.checkpointing,
      interpolation: self.interpolation,
    };
    let node = match body.kind {
      NodeKind::Folder => query::node::create_node(body).await?,
      NodeKind::File => {
        // Resolve and load the filesystem's encryption key before
        // inserting, so a missing or unusable key (uninitialized
        // Memory key, unreachable KMS) cannot leave behind a file
        // without data.
        let filesystem = query::filesystem::get_filesystem(
          body.filesystem.0.clone(),
        )
        .await?;
        let encryption_key =
          filesystem_write_key(&filesystem).await?;
        crate::encryption::encryption_keys()
          .get_or_insert(&encryption_key.0)
          .await
          .map_err(|e| {
            e.error.context("Encryption key is not usable")
          })?;

        // The contents go in with the row (see
        // query::node::create_file_node): the id is generated up
        // front, as the data's associated data.
        let id = NodeId::from_u128(new_id().as_u128());
        let data = self.data.unwrap_or_default();
        let size = data.len() as u64;
        let data =
          encrypt_data(&encryption_key.0, data.as_bytes(), &id.0)
            .await?;

        // By default the new node's own checkpointing mode decides,
        // `Inherit` taking the filesystem's, like UpdateNodeData.
        let checkpoint = self
          .checkpoint
          .unwrap_or_else(|| {
            body
              .checkpointing
              .unwrap_or(CheckpointingMode::Inherit)
              .maybe_inherit(filesystem.checkpointing)
              .enabled()
          })
          // Doing like this only clones when necessary
          .then(|| CreateCheckpointQuery {
            target: CheckpointTarget::Node(id.clone()),
            name: self
              .checkpoint_name
              .unwrap_or_else(|| String::from("Create file"))
              .into(),
            description: self.checkpoint_description,
            encryption_key: encryption_key.clone(),
            data: data.clone(),
          });

        query::node::create_file_node(
          body,
          CreateNodeData {
            id,
            encryption_key,
            data,
            size,
            checkpoint,
            synced_oid: None,
          },
        )
        .await?
      }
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
    let node =
      query::node::update_node(self, &node.filesystem).await?;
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

    // Written only while the node is still where this read found
    // it, under the key chosen here (409 otherwise, see
    // update_node_data_checkpointed).
    let node = query::node::update_node_data_checkpointed(
      self.id,
      &filesystem.id,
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

    let data = decrypt_node(node, &Default::default())
      .await?
      .data
      .unwrap_or_default()
      .into_bytes();
    let data = splice_file_bytes(data, self.offset, &self.data)?;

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

    // See UpdateNodeData.
    let node = query::node::update_node_data_checkpointed(
      node_id,
      &filesystem.id,
      encryption_key,
      data,
      size,
      checkpoint,
    )
    .await?;

    decrypt_node(node, &interpolation).await
  }
}

/// The file contents with `bytes` written at `offset` (a gap past
/// the end zero-filled), for [UpdateNodeDataBytes].
///
/// The offset is client controlled: the arithmetic and the
/// zero-fill allocation a huge offset would force are bounded by
/// [MAX_FILE_BYTES] (400). File contents are text, and every read
/// decrypts them as UTF-8, so a write leaving them invalid (binary
/// data, or a chunk ending inside a multi-byte character) is
/// refused (400) before anything is stored: committed, it would
/// make every later read and byte write of the file fail.
fn splice_file_bytes(
  mut data: Vec<u8>,
  offset: u64,
  bytes: &[u8],
) -> mogh_error::Result<Vec<u8>> {
  let offset = usize::try_from(offset)
    .ok()
    .filter(|offset| *offset <= MAX_FILE_BYTES)
    .with_context(|| {
      format!(
        "Write offset exceeds the {MAX_FILE_BYTES} byte file size limit"
      )
    })
    .status_code(StatusCode::BAD_REQUEST)?;
  let end = offset
    .checked_add(bytes.len())
    .filter(|end| *end <= MAX_FILE_BYTES)
    .with_context(|| {
      format!(
        "Write extends past the {MAX_FILE_BYTES} byte file size limit"
      )
    })
    .status_code(StatusCode::BAD_REQUEST)?;
  if data.len() < end {
    data.resize(end, 0);
  }
  data[offset..end].copy_from_slice(bytes);
  if let Err(e) = std::str::from_utf8(&data) {
    return Err(
      mogh_error::anyhow::anyhow!(
        "Write leaves the file contents invalid UTF-8 (at byte {}): file contents must be text",
        e.valid_up_to()
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(data)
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
    // Guarded on the envelope read: a write in between is a 409,
    // never reverted.
    let expected_key = data.key.clone();
    let data =
      rotate_envelope_key(&encryption_key.0, data, &node.id.0)
        .await?;
    let node = query::node::update_node_envelope(
      self.id,
      encryption_key,
      data,
      &expected_key,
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

    // The move re-reads the node under its lock, and refuses (409)
    // if it left the filesystem authorized here in the meantime.
    let source = node.filesystem;
    let node = query::node::move_node(self, &source).await?;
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
    // The delete re-reads the node under its lock, and refuses
    // (409) if it left the filesystem checked here in the meantime.
    let deleted = query::node::delete_node(
      self.id,
      &node.filesystem,
      self.move_children,
    )
    .await?;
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
      // Re-checked under the delete's lock (409 if it moved).
      Ok((id, node.filesystem))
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
    // The restore re-reads the node under its lock, and refuses
    // (409) if it left the filesystem checked here in the meantime.
    let restored =
      query::node::restore_node(self.id, &node.filesystem).await?;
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
      Ok((id, node.archived.is_some(), node.filesystem))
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
    let restored =
      restore_all_in_tx(nodes, |tx, (id, archived, filesystem)| {
        let already_restored = already_restored.clone();
        Box::pin(async move {
          let lock = || {
            already_restored.lock().unwrap_or_else(|e| e.into_inner())
          };
          if !archived || lock().contains(&id.0) {
            return Ok(Vec::new());
          }
          let restored =
            query::node::restore_node_on(tx, id, &filesystem).await?;
          lock()
            .extend(restored.iter().map(|node| node.id.0.clone()));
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
/// node ids, so ciphertext cannot be shared between rows. The copy
/// is created with its data in one transaction (see
/// query::node::create_file_node), and checkpoints like a fresh
/// write when checkpointing applies.
async fn copy_node(
  source: NodeRecord,
  parent: u64,
  name: String,
  filesystem: &FilesystemRecord,
) -> mogh_error::Result<NodeRecord> {
  let body = CreateNodeQuery {
    filesystem: source.filesystem.clone(),
    parent,
    name,
    perm: source.perm,
    kind: source.kind,
    checkpointing: Some(source.checkpointing),
    interpolation: Some(source.interpolation),
  };
  let (Some(data), Some(encryption_key)) =
    (source.data, source.encryption_key)
  else {
    return query::node::create_node(body).await;
  };
  let bytes = decrypt_data(&encryption_key.0, data, &source.id.0)
    .await?
    .context("Cannot copy file: encryption key unavailable")?;
  let size = bytes.len() as u64;
  let id = NodeId::from_u128(new_id().as_u128());
  let data = encrypt_data(&encryption_key.0, &bytes, &id.0).await?;

  let checkpoint = source
    .checkpointing
    .maybe_inherit(filesystem.checkpointing)
    .enabled()
    // Doing like this only clones when necessary
    .then(|| CreateCheckpointQuery {
      target: CheckpointTarget::Node(id.clone()),
      name: Some(String::from("Copy file")),
      description: None,
      encryption_key: encryption_key.clone(),
      data: data.clone(),
    });

  query::node::create_file_node(
    body,
    CreateNodeData {
      id,
      encryption_key,
      data,
      size,
      checkpoint,
      synced_oid: None,
    },
  )
  .await
}

//

/// One declared path of a folder sync, held to the node name rule
/// per component — exactly: a component the api would normalize
/// (surrounding whitespace) is refused rather than silently
/// renamed, so the caller's paths round trip byte for byte.
fn validate_sync_path(path: &str) -> mogh_error::Result<()> {
  for component in path.split('/') {
    let validated = validate_name("node", component)
      .map_err(|e| e.error.context(format!("Invalid path {path:?}")))
      .status_code(StatusCode::BAD_REQUEST)?;
    if validated != component {
      return Err(
        mogh_error::anyhow::anyhow!(
          "Invalid path {path:?}: component {component:?} has \
          surrounding whitespace"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
  }
  Ok(())
}

/// A content or metadata write the sync decided on, diffed (and
/// strictly decrypted) before anything is written.
struct SyncUpdate {
  id: NodeId,
  path: String,
  /// The new contents, when they changed (`None`: metadata only).
  data: Option<String>,
  /// The perm / interpolation mode to write, when either changed.
  meta: Option<(Option<u16>, InterpolationMode)>,
  /// The node's current key (differing from the filesystem's only
  /// mid rotation, which stays the single converger).
  encryption_key: EncryptionKeyId,
  checkpointing: CheckpointingMode,
}

impl Resolve<WriteArgs> for SyncFilesystemFiles {
  #[instrument(
    "SyncFilesystemFiles",
    skip_all,
    fields(
      operator = %client,
      filesystem = self.filesystem.0,
      path = self.path,
      files = self.files.len(),
      delete_unlisted = self.delete_unlisted,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, ip, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    ensure_client_filesystem_permission(
      client,
      self.filesystem.clone(),
      true,
    )
    .await?;
    ensure_filesystem_not_managed(&self.filesystem).await?;

    // The target folder (trimmed, plain components) and the
    // declared paths, all held to the exact name rule up front.
    let prefix = validate_subpath(&self.path)?;
    if !prefix.is_empty() {
      validate_sync_path(&prefix)?;
    }
    let mut declared: HashMap<
      &str,
      &cicada_client::api::write::SyncFilesystemFile,
    > = HashMap::with_capacity(self.files.len());
    for file in &self.files {
      validate_sync_path(&file.path)?;
      if declared.insert(file.path.as_str(), file).is_some() {
        return Err(
          mogh_error::anyhow::anyhow!(
            "Path '{}' is declared twice",
            file.path
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
    }
    // The folders the declared files imply. A path cannot double
    // as a file and a folder of another.
    let folders = reconcile::implied_folders(
      self.files.iter().map(|file| file.path.as_str()),
    );
    for path in folders.iter() {
      if declared.contains_key(*path) {
        return Err(
          mogh_error::anyhow::anyhow!(
            "Path '{path}' is declared as a file but is also a \
            folder of another declared file"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
    }

    // Excludes archived filesystems (404): they take no writes.
    let filesystem =
      query::filesystem::get_filesystem(self.filesystem.0.clone())
        .await?;
    let nodes =
      query::node::list_filesystem_nodes(&filesystem.id).await?;
    let all = reconcile::paths_by_node(&nodes);

    // The target folder chain must not cross a file: refused
    // before anything is written (the missing part of the chain is
    // created in the apply below).
    if !prefix.is_empty() {
      let mut walked = String::new();
      for component in prefix.split('/') {
        if !walked.is_empty() {
          walked.push('/');
        }
        walked.push_str(component);
        if let Some(node) = all.get(&walked)
          && matches!(node.kind, NodeKind::File)
        {
          return Err(
            mogh_error::anyhow::anyhow!(
              "Path '{walked}' is a file, not a folder"
            )
            .status_code(StatusCode::BAD_REQUEST),
          );
        }
      }
    }

    // The nodes under the target folder, keyed by their path
    // relative to it.
    let scoped: HashMap<String, reconcile::ActualNode> =
      if prefix.is_empty() {
        all.clone()
      } else {
        let base = format!("{prefix}/");
        all
          .iter()
          .filter_map(|(path, node)| {
            path
              .strip_prefix(&base)
              .map(|rest| (rest.to_string(), node.clone()))
          })
          .collect()
      };

    // Without `delete_unlisted`, nodes off the declared paths are
    // invisible to the plan: never archived, never in the way —
    // except a node *on* a declared path under the other kind,
    // which the reconciler archives and replaces either way.
    let planned: HashMap<String, reconcile::ActualNode> =
      if self.delete_unlisted {
        scoped.clone()
      } else {
        scoped
          .iter()
          .filter(|(path, _)| {
            declared.contains_key(path.as_str())
              || folders.contains(path.as_str())
          })
          .map(|(path, node)| (path.clone(), node.clone()))
          .collect()
      };
    let path_by_id: HashMap<String, String> = planned
      .iter()
      .map(|(path, node)| (node.id.0.clone(), path.clone()))
      .collect();

    // The desired tree. The reconciler's oid markers cannot vouch
    // for hand-managed contents (device writes don't move them),
    // so every existing declared file becomes an update candidate
    // (empty oid, never stored) and is content-diffed below.
    let desired: Vec<reconcile::SyncFile> = self
      .files
      .iter()
      .map(|file| reconcile::SyncFile {
        path: file.path.clone(),
        oid: String::new(),
        perm: file.perm,
        interpolation: Some(
          file.interpolation.unwrap_or(InterpolationMode::Inherit),
        ),
        locator: String::new(),
        size: None,
      })
      .collect();
    let plan = reconcile::plan(&planned, &desired)
      .status_code(StatusCode::BAD_REQUEST)?;

    let mut response = SyncFilesystemFilesResponse {
      created: Vec::new(),
      updated: Vec::new(),
      deleted: Vec::new(),
      unchanged: Vec::new(),
    };
    // An empty plan can still owe the target folder its existence
    // (`files` may well be empty): only when the chain is also
    // already in place is there nothing left for the apply below.
    if plan.is_empty()
      && (prefix.is_empty() || all.contains_key(&prefix))
    {
      return Ok(response);
    }

    // Creates encrypt under the filesystem-wide key: resolved and
    // loaded up front, like CreateNode, so an unusable key fails
    // the request before any write.
    let write_key = if plan.create_files.is_empty() {
      None
    } else {
      let key = filesystem_write_key(&filesystem).await?;
      encryption_keys().get_or_insert(&key.0).await.map_err(|e| {
        e.error.context("Encryption key is not usable")
      })?;
      Some(key)
    };

    // Diff the update candidates against their decrypted current
    // contents — strictly, before any write: a value that cannot
    // be read cannot be diffed, and must not fall through to a
    // spurious rewrite. Only actual changes turn into writes (and
    // audit records) below.
    let candidates: Vec<NodeId> = plan
      .update_files
      .iter()
      .chain(plan.update_meta.iter())
      .map(|(id, _)| id.clone())
      .collect();
    let mut records: HashMap<String, NodeRecord> =
      if candidates.is_empty() {
        HashMap::new()
      } else {
        query::node::list_file_records(&filesystem.id, &candidates)
          .await?
          .into_iter()
          .map(|record| (record.id.0.clone(), record))
          .collect()
      };
    let mut updates: Vec<SyncUpdate> = Vec::new();
    for (id, file) in
      plan.update_files.iter().chain(plan.update_meta.iter())
    {
      let record = records
        .remove(&id.0)
        .with_context(|| {
          format!(
            "File '{}' changed concurrently, try again",
            file.path
          )
        })
        .status_code(StatusCode::CONFLICT)?;
      let encryption_key = record
        .encryption_key
        .clone()
        .context("File node missing encryption key")?;
      let entry = declared
        .get(file.path.as_str())
        .context("Declared file missing from the plan")?;
      let data_changed = match record.data.clone() {
        Some(data) => {
          let current =
            decrypt_data(&encryption_key.0, data, &record.id.0)
              .await?
              .with_context(|| {
                format!(
                  "The encryption key for file '{}' is not \
                  initialized, so its contents cannot be diffed. \
                  Initialize the key and try again.",
                  file.path
                )
              })?;
          current.as_slice() != entry.data.as_bytes()
        }
        None => !entry.data.is_empty(),
      };
      let interpolation =
        file.interpolation.unwrap_or(InterpolationMode::Inherit);
      let meta_changed = record.perm != file.perm
        || record.interpolation != interpolation;
      if !data_changed && !meta_changed {
        response.unchanged.push(file.path.clone());
        continue;
      }
      updates.push(SyncUpdate {
        id: id.clone(),
        path: file.path.clone(),
        data: data_changed.then(|| entry.data.clone()),
        meta: meta_changed.then_some((file.perm, interpolation)),
        encryption_key,
        checkpointing: record.checkpointing,
      });
    }

    // Apply the changes one node at a time — archives first
    // (freeing conflicting names), then folders shallow-first,
    // then files — collecting the audit targets of what actually
    // happened: a failure part way leaves the earlier changes
    // applied and recorded, and the error on the request-level
    // (filesystem targeted) record. The next sync diffs again and
    // only re-applies what is still missing.
    let mut create_targets = Vec::new();
    let mut update_targets = Vec::new();
    let mut delete_targets = Vec::new();
    let res = async {
      // The target folder chain, created where missing.
      let mut base_parent: u64 = 1;
      if !prefix.is_empty() {
        let mut walked = String::new();
        for component in prefix.split('/') {
          if !walked.is_empty() {
            walked.push('/');
          }
          walked.push_str(component);
          base_parent = match all.get(&walked) {
            Some(node) => node.inode,
            None => {
              let node = query::node::create_node(CreateNodeQuery {
                filesystem: filesystem.id.clone(),
                parent: base_parent,
                name: component.to_string(),
                kind: NodeKind::Folder,
                perm: None,
                checkpointing: None,
                interpolation: None,
              })
              .await?;
              create_targets.extend(AuditTarget::id(
                LogTargetKind::Node,
                &node.id,
              ));
              node.inode
            }
          };
        }
      }

      for id in &plan.archive {
        query::node::delete_node(id.clone(), &filesystem.id, None)
          .await?;
        delete_targets
          .extend(AuditTarget::id(LogTargetKind::Node, id));
        if let Some(path) = path_by_id.get(&id.0) {
          response.deleted.push(path.clone());
        }
      }

      // Folder path (relative to the target) -> inode, for parent
      // resolution. Seeded from the surviving folders, extended as
      // folders are created.
      let mut folder_inodes: HashMap<String, u64> = scoped
        .iter()
        .filter(|(_, node)| matches!(node.kind, NodeKind::Folder))
        .map(|(path, node)| (path.clone(), node.inode))
        .collect();
      let parent_of = |folder_inodes: &HashMap<String, u64>,
                       path: &str|
       -> mogh_error::Result<u64> {
        match path.rsplit_once('/') {
          None => Ok(base_parent),
          Some((parent, _)) => folder_inodes
            .get(parent)
            .copied()
            .with_context(|| {
              format!("Missing synced parent folder '{parent}'")
            })
            .map_err(Into::into),
        }
      };

      for path in &plan.create_folders {
        let parent = parent_of(&folder_inodes, path)?;
        let name =
          path.rsplit('/').next().unwrap_or(path).to_string();
        let node = query::node::create_node(CreateNodeQuery {
          filesystem: filesystem.id.clone(),
          parent,
          name,
          kind: NodeKind::Folder,
          perm: None,
          checkpointing: None,
          interpolation: None,
        })
        .await?;
        create_targets
          .extend(AuditTarget::id(LogTargetKind::Node, &node.id));
        folder_inodes.insert(path.clone(), node.inode);
      }

      for file in &plan.create_files {
        let encryption_key = write_key
          .clone()
          .context("Filesystem encryption key not resolved")?;
        let entry = declared
          .get(file.path.as_str())
          .context("Declared file missing from the plan")?;
        let parent = parent_of(&folder_inodes, &file.path)?;
        let name = file
          .path
          .rsplit('/')
          .next()
          .unwrap_or(&file.path)
          .to_string();
        // Encrypted before the row exists (the id is its
        // associated data) and inserted with it, so no reader ever
        // sees the file without its contents. Checkpointing
        // follows the new node's mode (`Inherit`, so the
        // filesystem's), like CreateNode.
        let id = NodeId::from_u128(new_id().as_u128());
        let data = encrypt_data(
          &encryption_key.0,
          entry.data.as_bytes(),
          &id.0,
        )
        .await?;
        let checkpoint = CheckpointingMode::Inherit
          .maybe_inherit(filesystem.checkpointing)
          .enabled()
          .then(|| CreateCheckpointQuery {
            target: CheckpointTarget::Node(id.clone()),
            name: Some(String::from("Create file")),
            description: None,
            encryption_key: encryption_key.clone(),
            data: data.clone(),
          });
        let node = query::node::create_file_node(
          CreateNodeQuery {
            filesystem: filesystem.id.clone(),
            parent,
            name,
            kind: NodeKind::File,
            perm: file.perm,
            checkpointing: None,
            interpolation: file.interpolation,
          },
          CreateNodeData {
            id,
            encryption_key,
            data,
            size: entry.data.len() as u64,
            checkpoint,
            synced_oid: None,
          },
        )
        .await?;
        create_targets
          .extend(AuditTarget::id(LogTargetKind::Node, &node.id));
        response.created.push(file.path.clone());
      }

      for update in updates {
        if let Some(new_data) = &update.data {
          let size = new_data.len() as u64;
          let data = encrypt_data(
            &update.encryption_key.0,
            new_data.as_bytes(),
            &update.id.0,
          )
          .await?;
          let checkpoint = update
            .checkpointing
            .maybe_inherit(filesystem.checkpointing)
            .enabled()
            .then(|| CreateCheckpointQuery {
              target: CheckpointTarget::Node(update.id.clone()),
              name: None,
              description: None,
              encryption_key: update.encryption_key.clone(),
              data: data.clone(),
            });
          // Written only while the node is still where the diff
          // found it, under the key chosen there (409 otherwise,
          // see update_node_data_checkpointed).
          query::node::update_node_data_checkpointed(
            update.id.clone(),
            &filesystem.id,
            update.encryption_key.clone(),
            data,
            size,
            checkpoint,
          )
          .await?;
        }
        if let Some((perm, interpolation)) = update.meta {
          query::node::update_node_meta_from_sync(
            update.id.clone(),
            &filesystem.id,
            perm,
            Some(interpolation),
          )
          .await?;
        }
        update_targets
          .extend(AuditTarget::id(LogTargetKind::Node, &update.id));
        response.updated.push(update.path);
      }

      Ok::<_, mogh_error::Error>(())
    }
    .await;

    // One audit record per node actually changed, alongside the
    // request-level record the write dispatch adds on the
    // filesystem. Deletes are refined to Archive at record time
    // like everywhere else.
    let method = WriteRequestMethod::SyncFilesystemFiles;
    if !create_targets.is_empty() {
      audit::record(
        LogOperation::Create,
        method,
        client,
        *ip,
        create_targets,
        None,
      );
    }
    if !update_targets.is_empty() {
      audit::record(
        LogOperation::Update,
        method,
        client,
        *ip,
        update_targets,
        None,
      );
    }
    if !delete_targets.is_empty() {
      audit::record(
        LogOperation::Delete,
        method,
        client,
        *ip,
        delete_targets,
        None,
      );
    }

    res?;
    Ok(response)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// Byte writes land at their offset (zero-filling a gap), stay
  /// within the size limit, and never leave the contents invalid
  /// UTF-8, which would make every later read of the file fail.
  #[test]
  fn splice_file_bytes_keeps_contents_text() {
    let splice = |data: &str, offset: u64, bytes: &[u8]| {
      splice_file_bytes(data.as_bytes().to_vec(), offset, bytes)
    };
    assert_eq!(splice("hello", 0, b"J").unwrap(), b"Jello");
    assert_eq!(
      splice("hello", 5, b" world").unwrap(),
      b"hello world"
    );
    assert_eq!(splice("", 2, b"x").unwrap(), b"\0\0x");
    // A multi-byte character written whole, over ASCII.
    assert_eq!(
      splice("cafe", 3, "é".as_bytes()).unwrap(),
      "café".as_bytes()
    );

    // A chunk ending inside a character (the first byte of `é`),
    // one starting inside a character (its continuation byte), one
    // overwriting half of a character, or binary data: 400, nothing
    // to store.
    for (data, offset, bytes) in [
      ("caf", 3, &b"\xC3"[..]),
      ("cafe", 4, &b"\xA9"[..]),
      ("café", 4, &b"x"[..]),
      ("", 0, &b"\x00\x01\xFF\xFE"[..]),
    ] {
      let err = splice(data, offset, bytes).unwrap_err();
      assert_eq!(err.status, StatusCode::BAD_REQUEST, "{bytes:?}");
      assert!(
        format!("{:#}", err.error).contains("invalid UTF-8"),
        "{bytes:?}"
      );
    }
    // Overwriting a character's first byte with a complete one
    // leaves its continuation byte dangling: refused as well.
    let err = splice("é", 0, b"e").unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST);

    // The size limit, on the offset and on the end.
    let over = MAX_FILE_BYTES as u64 + 1;
    assert_eq!(
      splice("", over, b"").unwrap_err().status,
      StatusCode::BAD_REQUEST
    );
    assert_eq!(
      splice("", MAX_FILE_BYTES as u64, b"x").unwrap_err().status,
      StatusCode::BAD_REQUEST
    );
    assert_eq!(
      splice("", u64::MAX, b"x").unwrap_err().status,
      StatusCode::BAD_REQUEST
    );
  }
}
