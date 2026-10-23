//! SyncFilesystemFiles: a folder's files declared as one request,
//! reconciled against the stored tree and written in one go.

use std::collections::{HashMap, HashSet};

use axum::http::StatusCode;
use cicada_client::{
  api::write::{SyncFilesystemFiles, SyncFilesystemFilesResponse},
  entities::{
    CheckpointingMode, InterpolationMode,
    capability::Capability,
    checkpoint::CheckpointTarget,
    encryption_key::EncryptionKeyId,
    log::LogTargetKind,
    node::{NodeId, NodeKind},
    typeid::ResourceId as _,
  },
};
use mogh_error::anyhow::Context as _;
use mogh_error::{AddStatusCode, AddStatusCodeError as _};
use mogh_resolver::Resolve;

use crate::{
  api::write::{
    WriteArgs, WriteRequestMethod,
    node::{
      ensure_writable_filesystem, file_contents, filesystem_write_key,
    },
  },
  audit::{self, AuditTarget},
  db::{
    query::{
      self,
      node::{CreateNodeData, CreateNodeQuery, FileWrite},
    },
    records::NodeRecord,
    sql::new_id,
  },
  encryption::{
    encrypt_checkpoint, encrypt_data, usable_encryption_key,
  },
  filesystem_providers::{
    CreateBatch, CreatedNode, SYNC_CHUNK_BYTES, SYNC_CHUNK_NODES,
    reconcile, surviving_folders, validate_subpath,
  },
  names::validate_node_name,
  permission::Access,
};

/// One declared path of a folder sync, held to the node name rule
/// per component — exactly: a component the api would normalize
/// (surrounding whitespace) is refused rather than silently
/// renamed, so the caller's paths round trip byte for byte.
fn validate_sync_path(path: &str) -> mogh_error::Result<()> {
  for component in path.split('/') {
    let validated = validate_node_name(component)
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
    // The sync diffs the declared files against the current
    // contents and reports the unchanged ones, which would tell a
    // client that cannot read them whether a guess matches: it needs
    // `file:read` on the target folder and everything below it
    // (checked once the folder is known; a filesystem it reads
    // nothing in is a 403 before that), and the capabilities of the
    // changes it makes (checked below, once they are known).
    let access = Access::of(client).await?;
    ensure_writable_filesystem(
      &access,
      Capability::FileRead,
      &self.filesystem,
      true,
    )
    .await?;

    // The target folder (trimmed, plain components) and the
    // declared paths, all held to the exact name rule up front.
    let prefix = validate_subpath(&self.path)?;
    if !prefix.is_empty() {
      validate_sync_path(&prefix)?;
    }
    access.ensure_below(
      Capability::FileRead,
      &self.filesystem,
      &prefix,
    )?;
    let mut declared: HashMap<
      &str,
      &cicada_client::api::write::SyncFilesystemFile,
    > = HashMap::with_capacity(self.files.len());
    for file in &self.files {
      validate_sync_path(&file.path)?;
      super::node::validate_perm(file.perm)
        .map_err(|e| {
          e.error.context(format!("Invalid file {:?}", file.path))
        })
        .status_code(StatusCode::BAD_REQUEST)?;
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
      usable_encryption_key(&key.0).await?;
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
        // 409 for a key awaiting initialization, see file_contents.
        Some(data) => {
          let current = file_contents(
            &encryption_key,
            data,
            &record.id,
            &file.path,
            "diffed",
          )
          .await?;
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

    let creates = !plan.create_files.is_empty()
      || !plan.create_folders.is_empty()
      || (!prefix.is_empty() && !all.contains_key(&prefix));
    for (needed, capability) in [
      (creates, Capability::FileCreate),
      (!updates.is_empty(), Capability::FileUpdate),
      (!plan.archive.is_empty(), Capability::FileDelete),
    ] {
      // Everything the sync changes sits below the target folder.
      if needed {
        access.ensure_below(capability, &filesystem.id, &prefix)?;
      }
    }

    // Apply the changes — archives first (freeing conflicting
    // names), then folders shallow-first, then files — in chunks
    // of a transaction each (see SYNC_CHUNK_NODES), collecting the
    // audit targets of what actually happened: a failure part way
    // leaves the earlier chunks applied, recorded and announced to
    // the devices (see committed; the failing one rolled back), and
    // the error on the request-level (filesystem targeted) record.
    // The next sync diffs again and only re-applies what is still
    // missing.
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
              super::committed();
              create_targets.extend(AuditTarget::id(
                LogTargetKind::Node,
                &node.id,
              ));
              node.inode
            }
          };
        }
      }

      for chunk in plan.archive.chunks(SYNC_CHUNK_NODES) {
        // Archive only: a node another request archived since the
        // listing stays in the archive, never purged by this.
        let archived =
          query::node::archive_nodes(chunk.to_vec(), &filesystem.id)
            .await?
            .into_iter()
            .map(|id| id.0)
            .collect::<HashSet<_>>();
        if !archived.is_empty() {
          super::committed();
        }
        for id in chunk.iter().filter(|id| archived.contains(&id.0)) {
          delete_targets
            .extend(AuditTarget::id(LogTargetKind::Node, id));
          if let Some(path) = path_by_id.get(&id.0) {
            response.deleted.push(path.clone());
          }
        }
      }

      // Folder paths are relative to the target folder.
      let mut creates = CreateBatch::new(
        &filesystem.id,
        base_parent,
        surviving_folders(&scoped),
      );
      let mut record_created = |created: Vec<CreatedNode>| {
        // A flushed batch of creates committed.
        if !created.is_empty() {
          super::committed();
        }
        for node in created {
          create_targets
            .extend(AuditTarget::id(LogTargetKind::Node, &node.id));
          if node.file {
            response.created.push(node.path);
          }
        }
      };
      let queued = async {
        for path in &plan.create_folders {
          record_created(creates.folder(path.clone()).await?);
        }
        for file in &plan.create_files {
          let encryption_key = write_key
            .clone()
            .context("Filesystem encryption key not resolved")?;
          let entry = declared
            .get(file.path.as_str())
            .context("Declared file missing from the plan")?;
          // Encrypted before the row exists (the id is its
          // associated data) and inserted with it, so no reader
          // ever sees the file without its contents. Checkpointing
          // follows the new node's mode (`Inherit`, so the
          // filesystem's), like CreateNode; the checkpoint encrypts
          // the contents on its own.
          let id = NodeId::from_u128(new_id().as_u128());
          let data = encrypt_data(
            &encryption_key.0,
            entry.data.as_bytes(),
            &id.0,
          )
          .await?;
          let checkpoint = if CheckpointingMode::Inherit
            .maybe_inherit(filesystem.checkpointing)
            .enabled()
          {
            Some(
              encrypt_checkpoint(
                CheckpointTarget::Node(id.clone()),
                Some(String::from("Create file")),
                None,
                encryption_key.clone(),
                entry.data.as_bytes(),
              )
              .await?,
            )
          } else {
            None
          };
          record_created(
            creates
              .file(
                file.path.clone(),
                file.perm,
                file.interpolation,
                CreateNodeData {
                  id,
                  encryption_key,
                  data,
                  size: entry.data.len() as u64,
                  checkpoint,
                  synced_oid: None,
                },
              )
              .await?,
          );
        }
        Ok::<_, mogh_error::Error>(())
      }
      .await;
      // What was queued before a failure is written all the same.
      let flushed = creates.flush().await.map(&mut record_created);
      queued?;
      flushed?;

      // Writes to existing files, a chunk per transaction, each
      // landing only while the file is still where the diff found
      // it, under the key chosen there (see
      // update_files_checkpointed).
      let mut writes = Vec::new();
      let mut paths = Vec::new();
      let mut bytes = 0;
      let mut write_chunk =
        async |writes: Vec<FileWrite>, paths: Vec<String>| {
          let ids = writes
            .iter()
            .map(|write| write.id.clone())
            .collect::<Vec<_>>();
          query::node::update_files_checkpointed(
            &filesystem.id,
            writes,
          )
          .await?;
          super::committed();
          for id in &ids {
            update_targets
              .extend(AuditTarget::id(LogTargetKind::Node, id));
          }
          response.updated.extend(paths);
          Ok::<_, mogh_error::Error>(())
        };
      let queued = async {
        for update in updates {
          let data = match &update.data {
            Some(new_data) => {
              let size = new_data.len() as u64;
              let data = encrypt_data(
                &update.encryption_key.0,
                new_data.as_bytes(),
                &update.id.0,
              )
              .await?;
              // The checkpoint encrypts the contents on its own.
              let checkpoint = if update
                .checkpointing
                .maybe_inherit(filesystem.checkpointing)
                .enabled()
              {
                Some(
                  encrypt_checkpoint(
                    CheckpointTarget::Node(update.id.clone()),
                    None,
                    None,
                    update.encryption_key.clone(),
                    new_data.as_bytes(),
                  )
                  .await?,
                )
              } else {
                None
              };
              bytes += size;
              Some((data, size, checkpoint))
            }
            None => None,
          };
          writes.push(FileWrite {
            id: update.id,
            encryption_key: update.encryption_key,
            data,
            meta: update.meta,
          });
          paths.push(update.path);
          if writes.len() >= SYNC_CHUNK_NODES
            || bytes >= SYNC_CHUNK_BYTES
          {
            bytes = 0;
            write_chunk(
              std::mem::take(&mut writes),
              std::mem::take(&mut paths),
            )
            .await?;
          }
        }
        Ok::<_, mogh_error::Error>(())
      }
      .await;
      let flushed = write_chunk(writes, paths).await;
      queued?;
      flushed?;

      Ok::<_, mogh_error::Error>(())
    }
    .await;

    // One audit record per node actually changed, alongside the
    // request-level record on the filesystem.
    audit::record_changes(
      WriteRequestMethod::SyncFilesystemFiles,
      client,
      *ip,
      create_targets,
      update_targets,
      delete_targets,
    );

    res?;
    Ok(response)
  }
}
