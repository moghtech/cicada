use std::path::{Component, Path, PathBuf};

use anyhow::Context as _;
use cicada_client::{
  api::read::FindNodeMetadata,
  entities::{filesystem::FilesystemId, node::NodeListItem},
};

use crate::options::{FilesystemMountOptions, MountKind, Transport};

pub mod fuse;
pub mod kubernetes;
pub mod revoked;
pub mod safe;
pub mod target;
pub mod tmpfs;

/// NAME_MAX on Linux: the longest name, in bytes, a directory
/// entry holds. Creating a longer one fails with ENAMETOOLONG.
pub const NAME_MAX: usize = 255;

/// Whether `name` can be one entry of a directory on this device:
/// a single plain path component — not empty, not `.` or `..`,
/// without `/` or NUL, the rule Core applies to node names — of at
/// most [NAME_MAX] bytes, which Core does not limit. Any other
/// name would escape its directory, or fail to be written at all.
pub fn is_plain_file_name(name: &str) -> bool {
  !(name.is_empty()
    || name == "."
    || name == ".."
    || name.contains(['/', '\0'])
    || name.len() > NAME_MAX)
}

/// Context marker for mount errors that retrying cannot fix
/// (eg. missing privileges). Attach with `.context(Unrecoverable)`,
/// the mount loop checks for it with `downcast_ref`.
#[derive(Debug)]
pub struct Unrecoverable;

impl std::fmt::Display for Unrecoverable {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str("Unrecoverable")
  }
}

/// Context marker for a mount whose `remote=` path Core does not
/// serve this device: it is not in the filesystem, or not granted.
/// Attached where a mount looks its root up ([find_remote]), on
/// Core's own `403` or `404` for it. It is a refusal of what the
/// mount delivers, like the one for its filesystem: a synced mount
/// clears its target for it (see [crate::mount::run_sync_loop]), a
/// FUSE mount keeps looking, and who waits for the mounts is told
/// meanwhile (the refused marker). A grant, or a change to the
/// filesystem, brings the path: waiting does not.
#[derive(Debug)]
pub struct NoRemotePath(pub PathBuf);

impl std::fmt::Display for NoRemotePath {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(
      f,
      "remote={:?} is not in the filesystem, or not granted to this device",
      self.0
    )
  }
}

/// Whether `path`, a mount's `remote=`, names a node below the
/// filesystem's root: it has a plain component. `/` and `.` name
/// the root itself, like no path at all.
pub(crate) fn has_components(path: &Path) -> bool {
  path
    .components()
    .any(|component| matches!(component, Component::Normal(_)))
}

/// Locates the node at `path`, a mount's `remote=` path, by its
/// metadata ([FindNodeMetadata]: no contents are read, and nothing
/// is audited). Each component is looked up by its name in the
/// folder before it, from the filesystem's root down. Core serves
/// such a lookup to a device which lists the node, the way down to
/// a path it holds included: a grant on `certs/*` finds `certs`. A
/// read of the folder itself (a lookup by path) is refused to that
/// device, as the entry does not cover the folder. A leading `/`
/// and `.` mean nothing. A `..` is refused for good
/// ([Unrecoverable]): dropped, it would read `a/../b` as `a/b`.
///
/// The last component is looked up with `interpolated` and
/// `environments`, which Core checks the device is granted. They
/// are a FUSE mount's (its root is a folder: nothing is
/// interpolated for it); a synced mount, which may name a file,
/// asks without.
///
/// A component Core does not serve the device (`403` not granted,
/// `404` not there) makes the path a [NoRemotePath].
pub(crate) fn find_remote(
  transport: Transport,
  filesystem: &FilesystemId,
  path: &Path,
  interpolated: bool,
  environments: &[String],
) -> anyhow::Result<NodeListItem> {
  let mut names = Vec::new();
  for component in path.components() {
    match component {
      Component::Normal(name) => names.push(
        name
          .to_str()
          .with_context(|| format!("Invalid path {path:?}"))?,
      ),
      Component::RootDir | Component::CurDir => {}
      Component::ParentDir | Component::Prefix(_) => {
        return Err(
          anyhow::anyhow!(
            "remote={path:?} is not a path inside the filesystem | name the folder or file without '..'"
          )
          .context(Unrecoverable),
        );
      }
    }
  }
  let mut found: Option<NodeListItem> = None;
  let mut at = PathBuf::new();
  for (i, name) in names.iter().enumerate() {
    at.push(name);
    let parent = found.as_ref().map_or(1, |item| item.inode);
    let last = i + 1 == names.len();
    let item = crate::api(transport)
      .read(FindNodeMetadata::with_parent_name(
        filesystem.clone(),
        parent,
        *name,
        last && interpolated,
        if last {
          environments.to_vec()
        } else {
          Vec::new()
        },
      ))
      .map_err(|e| {
        let refused = crate::api::refused(&e);
        let e = e.context(format!("Failed to find node at {at:?}"));
        if refused {
          e.context(NoRemotePath(path.to_path_buf()))
        } else {
          e
        }
      })?;
    found = Some(item);
  }
  found.with_context(|| format!("Invalid path {path:?}"))
}

/// Mounts the filesystem and blocks until it is
/// unmounted (fuse) or shutdown (tmpfs). `pending`: see
/// [crate::mount::run_sync_loop].
pub fn mount(
  options: FilesystemMountOptions,
  ready: &'static crate::ready::Token,
  pending: &mut crate::hooks::SyncChanges,
) -> anyhow::Result<()> {
  match options.kind {
    // Reports changes through Core's events, see crate::hooks.
    MountKind::Fuse => {
      // FUSE will happily mount over a regular file, producing a
      // broken filesystem, so the mountpoint must be a directory.
      // fuser mounts by path, which it resolves again: the walk
      // here makes sure every directory on it below the mount root
      // is one nobody but root and periphery can change, so the
      // path still names the directory checked (see target).
      target::Target::ensure(
        &options.local_mountpoint,
        &crate::config::periphery_config().default_mount_root,
      )?
      .ensure_dir()?;
      fuse::FuseFs::mount(options, ready)
    }
    MountKind::Tmpfs => tmpfs::mount(options, ready, pending),
    // Reports changes through the object it writes, see
    // crate::hooks.
    MountKind::Kubernetes => {
      kubernetes::mount(options, ready, pending)
    }
  }
}

/// Unmounts every FUSE filesystem this process is mounting or
/// serving ([fuse::sessions]), which also ends their blocked mount
/// threads. Blocking. A FUSE mount which never came up has nothing
/// mounted, and is not asked for.
///
/// Tmpfs mounts are left in place (their lifecycle is independent of
/// this process). Their final push and clear is done by their own
/// mount thread once it observes shutdown, so nothing races the
/// sync state here.
#[instrument("UnmountAll")]
pub fn unmount_all() {
  let sessions = fuse::sessions();
  std::thread::scope(|s| {
    for mountpoint in &sessions {
      s.spawn(|| fuse::unmount::with_retries(mountpoint));
    }
  });
}

#[cfg(test)]
mod tests {
  use super::*;

  /// A `remote=` names a node below the root when it has a plain
  /// component: `/` and `.` are the root itself. One with a `..`
  /// names no path inside the filesystem, and is refused for good
  /// before Core is asked anything (dropped, `a/../b` would read as
  /// `a/b`).
  #[test]
  fn a_remote_path_is_plain_components_below_the_root() {
    for root in ["", "/", ".", "./"] {
      assert!(!has_components(Path::new(root)), "{root:?}");
    }
    for below in ["certs", "/certs/", "./a/b", "conf/config.yaml"] {
      assert!(has_components(Path::new(below)), "{below:?}");
    }
    let filesystem = FilesystemId(String::from("fs_test"));
    for path in ["a/../b", "..", "../certs"] {
      let e = find_remote(
        Transport::Ws,
        &filesystem,
        Path::new(path),
        false,
        &[],
      )
      .unwrap_err();
      assert!(e.downcast_ref::<Unrecoverable>().is_some(), "{e:#}");
      assert!(e.downcast_ref::<NoRemotePath>().is_none(), "{e:#}");
      assert!(format!("{e:#}").contains(".."), "{e:#}");
    }
  }

  #[test]
  fn plain_file_names_are_single_components_up_to_name_max() {
    assert!(is_plain_file_name("config.yaml"));
    assert!(is_plain_file_name(".hidden"));
    assert!(is_plain_file_name("..."));
    assert!(is_plain_file_name(&"a".repeat(NAME_MAX)));
    // Multi byte characters count as bytes.
    assert!(is_plain_file_name(&"é".repeat(NAME_MAX / 2)));
    assert!(!is_plain_file_name(&"é".repeat(NAME_MAX / 2 + 1)));
    assert!(!is_plain_file_name(&"a".repeat(NAME_MAX + 1)));
    assert!(!is_plain_file_name(""));
    assert!(!is_plain_file_name("."));
    assert!(!is_plain_file_name(".."));
    assert!(!is_plain_file_name("a/b"));
    assert!(!is_plain_file_name("/"));
    assert!(!is_plain_file_name("a\0b"));
  }
}
