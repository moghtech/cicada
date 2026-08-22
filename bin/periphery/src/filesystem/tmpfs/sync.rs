use std::{
  collections::HashMap,
  os::unix::fs::{PermissionsExt as _, chown},
  path::{Path, PathBuf},
};

use anyhow::Context as _;
use cicada_client::{
  api::read::{FindNodeWithPath, GetNode, ListNodes},
  entities::node::NodeKind,
};

use crate::{cicada, options::FilesystemMountOptions};

struct RemoteNode {
  kind: NodeKind,
  perm: u32,
  /// File contents. Empty for folders.
  data: Vec<u8>,
}

/// Makes the tmpfs contents exactly match the source filesystem:
/// fetches the full remote tree, prunes local entries that are not in
/// it (or have the wrong kind), then writes out folders and files.
pub fn sync(
  options: &FilesystemMountOptions,
  uid: u32,
  gid: u32,
) -> anyhow::Result<()> {
  let desired = fetch_tree(options)?;
  prune(&options.mountpoint, Path::new(""), &desired)?;
  apply(options, &desired, uid, gid)
}

fn fetch_tree(
  options: &FilesystemMountOptions,
) -> anyhow::Result<HashMap<PathBuf, RemoteNode>> {
  let root_inode = if let Some(path) = &options.path
    && path.components().count() > 0
  {
    let node = cicada()
      .read(FindNodeWithPath {
        filesystem: options.id.clone(),
        path: path.clone(),
        interpolated: options.interpolated,
      })
      .with_context(|| format!("Failed to find node at {path:?}"))?;
    if !matches!(node.kind, NodeKind::Folder) {
      return Err(anyhow::anyhow!(
        "Path {path:?} resolves to a file | tmpfs mounts require a folder, use kind=fuse or mount the parent folder"
      ));
    }
    node.inode
  } else {
    1
  };

  let mut desired = HashMap::new();
  let mut stack = vec![(root_inode, PathBuf::new())];

  while let Some((parent, rel)) = stack.pop() {
    let nodes = cicada()
      .read(ListNodes {
        filesystem: options.id.clone(),
        parent,
      })
      .with_context(|| {
        format!("Failed to list nodes under {rel:?}")
      })?;
    for node in nodes {
      // A name with path separators or '..' could escape the
      // mountpoint when written to the real filesystem.
      if node.name.is_empty()
        || node.name == "."
        || node.name == ".."
        || node.name.contains('/')
        || node.name.contains('\0')
      {
        warn!(
          "Filesystem {}: skipping node with unsafe name {:?}",
          options.name, node.name
        );
        continue;
      }
      let rel = rel.join(&node.name);
      match node.kind {
        NodeKind::Folder => {
          stack.push((node.inode, rel.clone()));
          desired.insert(
            rel,
            RemoteNode {
              kind: NodeKind::Folder,
              perm: node.perm.unwrap_or(0o755) as u32,
              data: Vec::new(),
            },
          );
        }
        NodeKind::File => {
          let entity = cicada()
            .read(GetNode {
              id: node.id,
              interpolated: options.interpolated,
            })
            .with_context(|| {
              format!("Failed to get node data for {rel:?}")
            })?;
          desired.insert(
            rel,
            RemoteNode {
              kind: NodeKind::File,
              perm: node.perm.unwrap_or(0o644) as u32,
              data: entity
                .data
                .map(String::into_bytes)
                .unwrap_or_default(),
            },
          );
        }
      }
    }
  }

  Ok(desired)
}

/// Removes local entries that are not in the desired tree, or whose
/// kind (file vs folder) does not match. Mismatches are recreated by
/// [apply].
fn prune(
  abs_dir: &Path,
  rel_dir: &Path,
  desired: &HashMap<PathBuf, RemoteNode>,
) -> anyhow::Result<()> {
  let entries = std::fs::read_dir(abs_dir).with_context(|| {
    format!("Failed to read directory {abs_dir:?}")
  })?;
  for entry in entries {
    let entry = entry.with_context(|| {
      format!("Failed to read entry in {abs_dir:?}")
    })?;
    let abs = entry.path();
    let rel = rel_dir.join(entry.file_name());
    // DirEntry::metadata does not follow symlinks, so a symlink never
    // counts as a matching file/folder and gets removed below.
    let metadata = entry.metadata().with_context(|| {
      format!("Failed to read metadata of {abs:?}")
    })?;
    match desired.get(&rel) {
      Some(node)
        if matches!(node.kind, NodeKind::Folder)
          && metadata.is_dir() =>
      {
        prune(&abs, &rel, desired)?
      }
      Some(node)
        if matches!(node.kind, NodeKind::File)
          && metadata.is_file() => {}
      _ => {
        if metadata.is_dir() {
          std::fs::remove_dir_all(&abs)
        } else {
          std::fs::remove_file(&abs)
        }
        .with_context(|| format!("Failed to remove {abs:?}"))?;
      }
    }
  }
  Ok(())
}

fn apply(
  options: &FilesystemMountOptions,
  desired: &HashMap<PathBuf, RemoteNode>,
  uid: u32,
  gid: u32,
) -> anyhow::Result<()> {
  // Re-assert root dir ownership in case the tmpfs
  // was mounted by an earlier run with other options.
  set_owner_perm(
    &options.mountpoint,
    uid,
    gid,
    super::root_mode(options.rw),
  )?;

  let mut paths = desired.keys().collect::<Vec<_>>();
  // Parents before children
  paths.sort_by_key(|path| path.components().count());

  for rel in paths {
    let node = &desired[rel];
    let abs = options.mountpoint.join(rel);
    let perm = super::mask_rw(node.perm, options.rw);
    match node.kind {
      NodeKind::Folder => {
        if !abs.is_dir() {
          std::fs::create_dir(&abs).with_context(|| {
            format!("Failed to create directory {abs:?}")
          })?;
        }
        set_owner_perm(&abs, uid, gid, perm)?;
      }
      NodeKind::File => {
        let unchanged = std::fs::read(&abs)
          .map(|current| current == node.data)
          .unwrap_or(false);
        if unchanged {
          set_owner_perm(&abs, uid, gid, perm)?;
          continue;
        }
        // Write to a temp file and rename over the target so
        // readers never observe partial contents. Stray temp
        // files from a crash are cleaned up by the next prune.
        let name = rel
          .file_name()
          .context("Node path has no file name")?
          .to_string_lossy();
        let tmp = abs
          .parent()
          .context("Node path has no parent")?
          .join(format!(".{name}.cicada-sync"));
        std::fs::write(&tmp, &node.data)
          .with_context(|| format!("Failed to write {tmp:?}"))?;
        set_owner_perm(&tmp, uid, gid, perm)?;
        std::fs::rename(&tmp, &abs).with_context(|| {
          format!("Failed to rename {tmp:?} to {abs:?}")
        })?;
      }
    }
  }

  Ok(())
}

fn set_owner_perm(
  path: &Path,
  uid: u32,
  gid: u32,
  perm: u32,
) -> anyhow::Result<()> {
  chown(path, Some(uid), Some(gid))
    .with_context(|| format!("Failed to chown {path:?}"))?;
  std::fs::set_permissions(
    path,
    std::fs::Permissions::from_mode(perm),
  )
  .with_context(|| format!("Failed to set permissions on {path:?}"))
}

#[cfg(test)]
mod tests {
  use std::time::Duration;

  use cicada_client::entities::filesystem::FilesystemId;

  use super::*;
  use crate::options::MountKind;

  #[test]
  fn prune_and_apply_mirror_source_exactly() {
    let root = std::env::temp_dir()
      .join(format!("cicada-tmpfs-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    // Entries not in the source, a folder where a file
    // is expected, and a file with stale contents.
    std::fs::write(root.join("extra.txt"), "extra").unwrap();
    std::fs::create_dir_all(root.join("extra-dir/nested")).unwrap();
    std::fs::create_dir(root.join("file.txt")).unwrap();
    std::fs::write(root.join("stale.txt"), "old").unwrap();

    let desired = HashMap::from([
      (
        PathBuf::from("file.txt"),
        RemoteNode {
          kind: NodeKind::File,
          perm: 0o644,
          data: b"contents".to_vec(),
        },
      ),
      (
        PathBuf::from("stale.txt"),
        RemoteNode {
          kind: NodeKind::File,
          perm: 0o600,
          data: b"new".to_vec(),
        },
      ),
      (
        PathBuf::from("sub"),
        RemoteNode {
          kind: NodeKind::Folder,
          perm: 0o755,
          data: Vec::new(),
        },
      ),
      (
        PathBuf::from("sub/nested.txt"),
        RemoteNode {
          kind: NodeKind::File,
          perm: 0o644,
          data: b"nested".to_vec(),
        },
      ),
    ]);

    let options = FilesystemMountOptions {
      name: "test".into(),
      id: FilesystemId("test".into()),
      path: None,
      mountpoint: root.clone(),
      kind: MountKind::Tmpfs,
      rw: true,
      interpolated: false,
      uid: None,
      gid: None,
      allow: Vec::new(),
      sync_interval: Duration::from_secs(60),
    };
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };

    prune(&root, Path::new(""), &desired).unwrap();
    apply(&options, &desired, uid, gid).unwrap();

    assert!(!root.join("extra.txt").exists());
    assert!(!root.join("extra-dir").exists());
    assert_eq!(
      std::fs::read(root.join("file.txt")).unwrap(),
      b"contents"
    );
    assert_eq!(
      std::fs::read(root.join("stale.txt")).unwrap(),
      b"new"
    );
    assert_eq!(
      std::fs::read(root.join("sub/nested.txt")).unwrap(),
      b"nested"
    );
    assert_eq!(
      root
        .join("stale.txt")
        .metadata()
        .unwrap()
        .permissions()
        .mode()
        & 0o777,
      0o600
    );

    // A second pass over an in-sync tree changes nothing.
    prune(&root, Path::new(""), &desired).unwrap();
    apply(&options, &desired, uid, gid).unwrap();
    assert_eq!(
      std::fs::read(root.join("file.txt")).unwrap(),
      b"contents"
    );

    std::fs::remove_dir_all(&root).unwrap();
  }
}
