use crate::options::{FilesystemMountOptions, MountKind};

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

/// Unmounts every configured FUSE filesystem, which also ends their
/// blocked mount threads. Blocking.
///
/// Tmpfs mounts are left in place (their lifecycle is independent of
/// this process). Their final push and clear is done by their own
/// mount thread once it observes shutdown, so nothing races the
/// sync state here.
#[instrument("UnmountAll")]
pub fn unmount_all() {
  // If the mount options were never loaded, nothing was mounted.
  // Loading them here would also make a blocking request to Core.
  let Some(all_options) =
    crate::config::loaded_filesystem_mount_options()
  else {
    return;
  };
  std::thread::scope(|s| {
    for options in all_options {
      s.spawn(|| match options.kind {
        MountKind::Fuse => {
          fuse::unmount::with_retries(&options.local_mountpoint)
        }
        // Nothing on the device.
        MountKind::Tmpfs | MountKind::Kubernetes => {}
      });
    }
  });
}

#[cfg(test)]
mod tests {
  use super::*;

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
