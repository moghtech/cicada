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

/// Room kept in a websocket message for the envelope around a
/// request's params: the device frame (`{"msg":"Write","body":..}`),
/// the request id, the `{"type":..,"params":..}` wrapper and the
/// W3C traceparent. A few hundred bytes in practice.
const FRAME_OVERHEAD: usize = 4096;

/// Whether the request fits in one websocket message (Core applies
/// the same cap at the upgrade, see [MAX_MESSAGE_BYTES]), envelope
/// included. An oversized frame is not just a failed request, it
/// can take the whole connection down, and with it every mount's
/// sync, on every retry. So the file is left where it is — local,
/// unpushed — with a warning naming it, and the rest of the plan
/// goes through. Http-transport mounts run into Core's body limit
/// long before this, but the file is theirs to keep either way.
fn fits_in_one_message(rel: &Path, request: &impl Serialize) -> bool {
  fits_within(rel, request, MAX_MESSAGE_BYTES - FRAME_OVERHEAD)
}

/// Whether `request` serializes to at most `limit` bytes, warning
/// with the file's `rel` path when it does not.
fn fits_within(
  rel: &Path,
  request: &impl Serialize,
  limit: usize,
) -> bool {
  let len = serialized_len(request);
  if len <= limit {
    return true;
  }
  warn!(
    "Not pushing {rel:?} to Cicada: it serializes to {len} bytes, over the {limit} byte limit of a single Core request | the file stays on this device only"
  );
  false
}

/// The size of `request` as JSON, which is what goes over the
/// wire: escaping can make it several times the raw contents (a
/// `"` is two bytes, a control character six).
fn serialized_len(request: &impl Serialize) -> usize {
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
  // Unreachable: api requests always serialize. Measured as
  // empty, the request goes out and fails at Core if at all.
  if serde_json::to_writer(&mut counter, request).is_err() {
    return 0;
  }
  counter.0
}

/// The inode of the folder a node at `rel` is created in: the
/// mount's root for a top level node, else a folder Cicada already
/// has, or one created earlier in this pass (`created`, parents
/// are created first).
fn resolve_parent(
  rel: &Path,
  remote: &RemoteTree,
  created: &HashMap<PathBuf, u64>,
) -> anyhow::Result<u64> {
  match rel.parent() {
    Some(parent) if parent.components().count() > 0 => remote
      .nodes
      .get(parent)
      .map(|r| r.inode)
      .or_else(|| created.get(parent).copied())
      .with_context(|| {
        format!("Cannot create {rel:?}, parent folder is unknown")
      }),
    _ => Ok(remote.root_inode),
  }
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
        let parent = resolve_parent(&rel, remote, &created)?;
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

#[cfg(test)]
mod tests {
  use super::{
    super::test_support::{folder, remote},
    *,
  };

  fn update(data: &str) -> UpdateNodeData {
    UpdateNodeData {
      id: cicada_client::entities::node::NodeId("id".into()),
      data: data.into(),
      ..Default::default()
    }
  }

  #[test]
  fn requests_are_measured_as_serialized() {
    let n = 10_000;
    let plain = serialized_len(&update(&"a".repeat(n)));
    // Plain ASCII: the contents plus the request's other fields.
    assert!(plain >= n && plain < n + 256, "{plain}");
    // Every '"' escapes to two bytes, so the raw length would
    // undercount by half.
    let quotes = serialized_len(&update(&"\"".repeat(n)));
    assert!(quotes >= 2 * n, "{quotes}");
    assert_eq!(quotes - plain, n);
  }

  #[test]
  fn the_limit_is_on_the_serialized_request() {
    let rel = Path::new("config.yaml");
    let request = update("contents");
    let len = serialized_len(&request);
    assert!(fits_within(rel, &request, len));
    assert!(!fits_within(rel, &request, len - 1));

    // Same raw length, under the limit: the escaped payload is
    // refused, the plain one passes.
    let limit = 1_000;
    let raw = 600;
    assert!(fits_within(rel, &update(&"a".repeat(raw)), limit));
    assert!(!fits_within(rel, &update(&"\"".repeat(raw)), limit));
  }

  #[test]
  fn parents_resolve_from_remote_then_created() {
    let remote = RemoteTree {
      root_inode: 57,
      nodes: HashMap::from([(
        PathBuf::from("conf"),
        remote(folder(), 60),
      )]),
    };
    let created = HashMap::from([(PathBuf::from("new"), 61)]);
    let parent =
      |rel: &str| resolve_parent(Path::new(rel), &remote, &created);

    // Top level: the mount's root folder (a path= mount's folder,
    // not the filesystem root).
    assert_eq!(parent("a.yaml").unwrap(), 57);
    assert_eq!(parent("conf/a.yaml").unwrap(), 60);
    assert_eq!(parent("new/a.yaml").unwrap(), 61);
    let e = parent("gone/a.yaml").unwrap_err();
    assert!(
      format!("{e:#}").contains("parent folder is unknown"),
      "{e:#}"
    );
  }
}
