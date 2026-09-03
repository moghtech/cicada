//! Executing a plan against Cicada: the push side of an rw sync.

use std::{collections::HashMap, path::PathBuf};

use anyhow::Context as _;
use cicada_client::{
  api::write::{CreateNode, DeleteNode, UpdateNode, UpdateNodeData},
  entities::node::NodeKind,
};

use super::{RemoteTree, plan::Op};
use crate::options::FilesystemMountOptions;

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
        info!("Creating {rel:?} in Cicada");
        let entity = crate::api(options.transport)
          .write(CreateNode {
            filesystem: options.filesystem.clone(),
            parent,
            name,
            perm: Some(node.perm as u16),
            kind: node.kind,
            data,
            interpolated: options.interpolated,
            environments: options.environments.clone(),
            ..Default::default()
          })
          .with_context(|| format!("Failed to create {rel:?}"))?;
        created.insert(rel, entity.inode);
      }
      Op::UpdateData { rel, id, data } => {
        let data = String::from_utf8(data).with_context(|| {
          format!("Cannot push {rel:?}, contents are not valid UTF-8")
        })?;
        info!("Updating {rel:?} contents in Cicada");
        crate::api(options.transport)
          .write(UpdateNodeData {
            id,
            data,
            interpolated: options.interpolated,
            environments: options.environments.clone(),
            ..Default::default()
          })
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
