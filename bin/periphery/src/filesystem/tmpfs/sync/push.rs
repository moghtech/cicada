//! Executing a plan against Cicada: the push side of an rw sync.

use std::{
  collections::HashMap,
  path::{Path, PathBuf},
};

use anyhow::Context as _;
use cicada_client::{
  api::write::{CreateNode, DeleteNode, UpdateNode, UpdateNodeData},
  entities::node::NodeKind,
  ws::MAX_MESSAGE_BYTES,
};
use serde::Serialize;

use super::{RemoteTree, plan::Op};
use crate::options::FilesystemMountOptions;

/// Whether the request fits in one websocket message (Core applies
/// the same cap at the upgrade, see [MAX_MESSAGE_BYTES]). An
/// oversized frame is not just a failed request, it can take the whole
/// connection down, and with it every mount's sync, on every
/// retry. So the file is left where it is — local, unpushed —
/// with a warning naming it, and the rest of the plan goes
/// through. Http-transport mounts run into Core's body limit long
/// before this, but the file is theirs to keep either way.
fn fits_in_one_message(rel: &Path, request: &impl Serialize) -> bool {
  /// Sink that only counts the serialized bytes: measuring must
  /// not allocate a second copy of a large file's contents.
  struct Counter(usize);
  impl std::io::Write for Counter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
      self.0 += buf.len();
      Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
      Ok(())
    }
  }
  let mut counter = Counter(0);
  if serde_json::to_writer(&mut counter, request).is_err() {
    // Unreachable: api requests always serialize.
    return true;
  }
  if counter.0 <= MAX_MESSAGE_BYTES {
    return true;
  }
  warn!(
    "Not pushing {rel:?} to Cicada: it serializes to {} bytes, over the {MAX_MESSAGE_BYTES} byte limit of a single Core request | the file stays on this device only",
    counter.0
  );
  false
}

#[instrument(
  "TmpfsPush",
  skip_all,
  fields(filesystem = options.name, ops = ops.len())
)]
pub(super) fn execute(
  options: &FilesystemMountOptions,
  remote: &RemoteTree,
  ops: Vec<Op>,
) -> anyhow::Result<()> {
  // Inodes of folders created in this pass,
  // so their children can be created under them.
  let mut created = HashMap::<PathBuf, u64>::new();

  for op in ops {
    match op {
      Op::Create { rel, node } => {
        let parent = match rel.parent() {
          Some(parent) if parent.components().count() > 0 => remote
            .nodes
            .get(parent)
            .map(|r| r.inode)
            .or_else(|| created.get(parent).copied())
            .with_context(|| {
              format!(
                "Cannot create {rel:?}, parent folder is unknown"
              )
            })?,
          _ => remote.root_inode,
        };
        let data = match node.kind {
          NodeKind::Folder => None,
          NodeKind::File => {
            Some(String::from_utf8(node.data).with_context(|| {
              format!(
                "Cannot push {rel:?}, contents are not valid UTF-8"
              )
            })?)
          }
        };
        let name = rel
          .file_name()
          .context("Node path has no file name")?
          .to_string_lossy()
          .into_owned();
        let request = CreateNode {
          filesystem: options.filesystem.clone(),
          parent,
          name,
          perm: Some(node.perm as u16),
          kind: node.kind,
          data,
          interpolated: options.interpolated,
          environments: options.environments.clone(),
          ..Default::default()
        };
        if !fits_in_one_message(&rel, &request) {
          continue;
        }
        info!("Creating {rel:?} in Cicada");
        let entity = crate::api(options.transport)
          .write(request)
          .with_context(|| format!("Failed to create {rel:?}"))?;
        created.insert(rel, entity.inode);
      }
      Op::UpdateData { rel, id, data } => {
        let data = String::from_utf8(data).with_context(|| {
          format!("Cannot push {rel:?}, contents are not valid UTF-8")
        })?;
        let request = UpdateNodeData {
          id,
          data,
          interpolated: options.interpolated,
          environments: options.environments.clone(),
          ..Default::default()
        };
        if !fits_in_one_message(&rel, &request) {
          continue;
        }
        info!("Updating {rel:?} contents in Cicada");
        crate::api(options.transport)
          .write(request)
          .with_context(|| format!("Failed to update {rel:?}"))?;
      }
      Op::UpdatePerm { rel, id, perm } => {
        info!("Updating {rel:?} permissions in Cicada");
        crate::api(options.transport)
          .write(UpdateNode {
            id,
            perm: Some(perm as u16),
            ..Default::default()
          })
          .with_context(|| {
            format!("Failed to update {rel:?} permissions")
          })?;
      }
      Op::Delete { rel, id } => {
        info!("Deleting {rel:?} in Cicada");
        crate::api(options.transport)
          .write(DeleteNode {
            id,
            move_children: None,
            interpolated: options.interpolated,
            environments: options.environments.clone(),
          })
          .with_context(|| format!("Failed to delete {rel:?}"))?;
      }
    }
  }

  Ok(())
}
