use std::{ffi::CString, os::unix::ffi::OsStrExt as _, path::Path};

use anyhow::Context as _;

use crate::{
  config::periphery_config, options::FilesystemMountOptions,
};

pub mod clear;
pub mod sync;
pub mod watch;

/// TMPFS_MAGIC from linux/magic.h
const TMPFS_MAGIC: i64 = 0x0102_1994;

/// Keeps a RAM backed directory synced to the source filesystem.
/// The mountpoint is used as is when it is already on a tmpfs (one
/// from a previous run, or a directory under a system tmpfs such as
/// /run), otherwise a tmpfs is mounted there. Blocks until shutdown, re-checking the mount
/// and re-syncing contents every `sync_interval`. On shutdown the
/// contents are cleared but the tmpfs itself is left mounted.
///
/// `pending` carries the changes of failed passes over to the next
/// attempt (see [crate::mount::run_sync_loop]).
pub fn mount(
  options: FilesystemMountOptions,
  ready: &crate::ready::Token,
  pending: &mut crate::hooks::SyncChanges,
) -> anyhow::Result<()> {
  let (uid, gid) = crate::options::owner(options.uid, options.gid);

  if !options.allow.is_empty() {
    warn!(
      "[TMPFS] Filesystem {}: 'allow' uids are ignored on tmpfs mounts, which only their owner reads | give the mount to the reading user with uid=, or use kind=fuse to let several uids in",
      options.name
    );
  }

  info!(
    "[TMPFS] Mounting {} ({}) to {:?} as {uid}:{gid} with envs={}, rw={}, sync={}s, clear_on_shutdown={}",
    options.name,
    options.filesystem.0,
    options.local_mountpoint,
    options.environments.join(","),
    options.rw,
    options.sync_interval.as_secs(),
    options.clear_on_shutdown
  );

  // Event-driven syncing: pushed change events (and reconnects)
  // wake the trigger; `sync_interval` is the reconcile bound when
  // no event arrives.
  let trigger = crate::ws::register_trigger(
    Some(options.filesystem.0.clone()),
    options.interpolated,
  );

  let mut syncer = sync::Syncer::new(&options, uid, gid);
  // With rw, local edits are watched so they push on the next
  // debounce instead of the next reconcile.
  let mut local_watch = watch::LocalWatch::new();
  let mount_ref = crate::hooks::MountRef::filesystem(&options);

  crate::mount::run_sync_loop(
    crate::mount::SyncLabel {
      desc: &format!("[TMPFS] Filesystem {}", options.name),
      kind: "tmpfs",
      name: &options.name,
      mount: &mount_ref,
    },
    options.transport,
    options.sync_interval,
    &trigger,
    ready,
    pending,
    |changes| {
      let outcome = syncer.sync(changes)?;
      // A local change that landed while the sync was running was
      // deliberately not pushed (the push planned from an earlier
      // scan). Sync again right away, rather than leaving the edit
      // sitting until the reconcile interval. It is the one wake
      // the syncer raises itself. A sync that changed nothing
      // locally never re-triggers, keeping the watcher's
      // self-quench intact.
      if outcome.changed_meanwhile {
        debug!(
          "[TMPFS] Filesystem {}: local changes landed during the sync, syncing again",
          options.name
        );
        trigger.wake();
      }
      Ok(())
    },
    || local_watch.ensure(&options, &trigger),
  )?;

  // Shutdown cleanup is owned by this thread, strictly after the last
  // sync: a concurrent clear while the flush scans local state would
  // look like every file was deleted locally and push deletions.
  if options.rw {
    // Every request of the flush would run into its full timeout
    // while the link is down, eating the shutdown budget that the
    // clear below needs, and pushing nothing either way. The
    // edits survive with clear=false (pushed on the next start),
    // and are lost with clear=true, exactly as when Core is
    // unreachable during a normal sync.
    if options.transport == crate::options::Transport::Ws
      && !crate::ws::is_connected()
    {
      warn!(
        "[TMPFS] Core is unreachable, skipping the final push of local changes for {}",
        options.name
      );
    } else {
      info!(
        "[TMPFS] Pushing final local changes for {}",
        options.name
      );
      if let Err(e) = syncer.flush() {
        error!(
          "[TMPFS] Failed to push final local changes for {} | {e:#}",
          options.name
        );
      }
    }
  }
  if options.clear_on_shutdown {
    clear::clear(&options.local_mountpoint);
  } else {
    info!(
      "[TMPFS] Leaving contents of {:?} in place (clear=false)",
      options.local_mountpoint
    );
  }

  Ok(())
}

/// Ensures the mountpoint is a RAM backed directory, mounting a
/// tmpfs if needed. Returns whether it is fresh (empty): a new mount
/// or a directory just created, as opposed to one being reused.
pub(super) fn ensure_dir_target(
  options: &FilesystemMountOptions,
  uid: u32,
  gid: u32,
) -> anyhow::Result<bool> {
  let mountpoint = &options.local_mountpoint;

  clear_conflicts(
    mountpoint,
    true,
    &periphery_config().default_mount_root,
  )?;
  let existed = mountpoint.exists();
  crate::filesystem::ensure_mountpoint_dir(mountpoint)?;

  // Already RAM backed: either a tmpfs from a previous run, or a
  // directory under an existing tmpfs such as /run. Use it as is,
  // no privileges needed. A directory just created under a parent
  // tmpfs is as fresh (empty) as a new mount.
  if is_on_tmpfs(mountpoint)? {
    if !existed {
      info!(
        "[TMPFS] Created {mountpoint:?} on existing tmpfs for {}",
        options.name
      );
    }
    return Ok(!existed);
  }

  let source = CString::new(options.name.as_str())
    .context("Filesystem name contains a null byte")?;
  let target = CString::new(mountpoint.as_os_str().as_bytes())
    .context("Mountpoint contains a null byte")?;
  let root_mode = root_mode(options.rw);
  let data =
    CString::new(format!("mode={root_mode:o},uid={uid},gid={gid}"))
      .expect("tmpfs mount data contains a null byte");

  let result = unsafe {
    libc::mount(
      source.as_ptr(),
      target.as_ptr(),
      c"tmpfs".as_ptr(),
      libc::MS_NOSUID | libc::MS_NODEV,
      data.as_ptr() as *const libc::c_void,
    )
  };
  if result != 0 {
    let e = std::io::Error::last_os_error();
    let permission = e.raw_os_error() == Some(libc::EPERM);
    let mut e = anyhow::Error::from(e);
    if permission {
      // Privileges will not appear by retrying.
      e = e.context(crate::filesystem::Unrecoverable);
    }
    return Err(e.context(format!(
      "[TMPFS] Failed to mount tmpfs at {mountpoint:?} | mounting tmpfs requires root or CAP_SYS_ADMIN, or use a mount root on an existing tmpfs such as /run/cicada"
    )));
  }

  info!(
    "[TMPFS] Mounted tmpfs for {} at {mountpoint:?}",
    options.name
  );

  Ok(true)
}

/// Ensures the parent of a single file target is a RAM backed
/// directory. A tmpfs can only be mounted on a directory, so file
/// targets must live on an existing tmpfs such as /run. Returns
/// whether the target is fresh (did not exist yet).
pub(super) fn ensure_file_target(
  options: &FilesystemMountOptions,
) -> anyhow::Result<bool> {
  let mountpoint = &options.local_mountpoint;
  let parent = mountpoint
    .parent()
    .filter(|parent| !parent.as_os_str().is_empty())
    .with_context(|| {
      format!("File target {mountpoint:?} has no parent directory")
    })?;
  clear_conflicts(
    mountpoint,
    false,
    &periphery_config().default_mount_root,
  )?;
  std::fs::create_dir_all(parent).with_context(|| {
    format!("Failed to create directory {parent:?}")
  })?;
  if !is_on_tmpfs(parent)? {
    return Err(
      anyhow::anyhow!(
        "[TMPFS] {parent:?} is not on a tmpfs | a single file target must be under an existing tmpfs, eg. default_mount_root = \"/run/cicada\""
      )
      .context(crate::filesystem::Unrecoverable),
    );
  }
  match mountpoint.symlink_metadata() {
    Ok(metadata) if metadata.is_file() => Ok(false),
    Ok(metadata) if metadata.is_dir() => Err(anyhow::anyhow!(
      "[TMPFS] {mountpoint:?} is a directory, but the source path is a file"
    )),
    Ok(_) => {
      // Symlink or special file: not ours, replace it.
      std::fs::remove_file(mountpoint).with_context(|| {
        format!("Failed to remove {mountpoint:?}")
      })?;
      Ok(true)
    }
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
    Err(e) => Err(e).with_context(|| {
      format!("Failed to read metadata of {mountpoint:?}")
    }),
  }
}

/// Removes entries left by an earlier configuration which are in the
/// way of `target`: a file where one of its parent directories must
/// be, or a file / directory of the wrong kind at the target itself
/// (eg. after switching a mount between a folder and a single file,
/// or moving a file target into a sub directory of its old name).
///
/// Only entries inside the default mount root are removed, as that
/// tree is owned by periphery and holds nothing but synced copies.
/// Anywhere else, a conflicting entry is an error.
pub(crate) fn clear_conflicts(
  target: &Path,
  want_dir: bool,
  root: &Path,
) -> anyhow::Result<()> {
  // Parents, outermost first.
  let mut parents = target.ancestors().skip(1).collect::<Vec<_>>();
  parents.reverse();
  for parent in parents {
    // Follows symlinks, a link to a directory is a fine parent.
    if let Ok(metadata) = parent.metadata()
      && !metadata.is_dir()
    {
      remove_stale(parent, root)?;
    }
  }
  if let Ok(metadata) = target.metadata()
    && metadata.is_dir() != want_dir
  {
    remove_stale(target, root)?;
  }
  Ok(())
}

fn remove_stale(path: &Path, root: &Path) -> anyhow::Result<()> {
  if !path.starts_with(root) || path == root {
    return Err(anyhow::anyhow!(
      "{path:?} is in the way of the mount target and outside the mount root {root:?} | refusing to remove it, please move it out of the way"
    ));
  }
  warn!(
    "[TMPFS] Removing {path:?} left by an earlier configuration, it is in the way of the mount target"
  );
  let metadata = path.symlink_metadata().with_context(|| {
    format!("Failed to read metadata of {path:?}")
  })?;
  let removed = if metadata.is_dir() {
    // Not std's remove_dir_all, which recurses once per level: the
    // old mount's user may have left a chain deep enough to
    // overflow the stack (see MAX_DEPTH).
    let (dir, name) = crate::filesystem::safe::Dir::of_target(path)?;
    dir.remove_all(name)
  } else {
    std::fs::remove_file(path)
  };
  removed.with_context(|| format!("Failed to remove {path:?}"))
}

/// Whether the path is RAM backed: its own tmpfs mount, or a
/// directory inside a larger tmpfs (eg. under /run or /dev/shm).
pub fn is_on_tmpfs(path: &Path) -> anyhow::Result<bool> {
  let cpath = CString::new(path.as_os_str().as_bytes())
    .context("Mountpoint contains a null byte")?;
  let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
  if unsafe { libc::statfs(cpath.as_ptr(), &mut stat) } != 0 {
    return Err(std::io::Error::last_os_error())
      .with_context(|| format!("Failed to statfs {path:?}"));
  }
  Ok(stat.f_type as i64 == TMPFS_MAGIC)
}

/// The mode of a file whose node has no `perm` in Cicada: its
/// owner's alone (the mount's `uid=`, or the Periphery user), so
/// other local users read nothing a mount delivers by default.
pub(super) const DEFAULT_FILE_PERM: u32 = 0o600;

/// The mode of a folder whose node has no `perm` in Cicada, and of
/// the mount directory itself (which has no node), entered by its
/// owner alone. Inside a directory mount, a `perm` set in Cicada
/// still applies to its own file or folder, and reaches no other
/// local user through this directory.
pub(super) const DEFAULT_FOLDER_PERM: u32 = 0o700;

/// The mode of the mount directory: [DEFAULT_FOLDER_PERM], write
/// bits off for a read-only mount.
fn root_mode(rw: bool) -> u32 {
  mask_rw(DEFAULT_FOLDER_PERM, rw)
}

/// Without rw, strip all write bits so mount users cannot modify
/// contents. Root ignores them when syncing; an unprivileged
/// periphery lifts its owner write bit for the duration of each of
/// its own writes and puts it back (see
/// [crate::filesystem::safe::WriteHold]).
fn mask_rw(perm: u32, rw: bool) -> u32 {
  if rw { perm } else { perm & !0o222 }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn clear_conflicts_replaces_stale_entries_inside_root_only() {
    let root = crate::test_util::temp_root("tmpfs-conflicts");

    // A file target was at root/Testo, now a directory is needed
    // there as parent of root/Testo/config.yaml.
    std::fs::write(root.join("Testo"), "old file target").unwrap();
    clear_conflicts(&root.join("Testo/config.yaml"), false, &root)
      .unwrap();
    assert!(!root.join("Testo").exists());

    // A directory mount was at root/Testo, now a file is wanted.
    std::fs::create_dir_all(root.join("Testo/inner")).unwrap();
    clear_conflicts(&root.join("Testo"), false, &root).unwrap();
    assert!(!root.join("Testo").exists());

    // A file is at root/Testo, now a directory is wanted.
    std::fs::write(root.join("Testo"), "file").unwrap();
    clear_conflicts(&root.join("Testo"), true, &root).unwrap();
    assert!(!root.join("Testo").exists());

    // Matching kinds are left alone.
    std::fs::create_dir_all(root.join("Testo")).unwrap();
    clear_conflicts(&root.join("Testo"), true, &root).unwrap();
    assert!(root.join("Testo").is_dir());

    // A stale directory holding a chain too deep for a recursive
    // walk on a mount thread's stack still goes (std's
    // remove_dir_all, release built, overflows it at 30k levels).
    {
      let mut level =
        crate::filesystem::safe::Dir::open(&root.join("Testo"))
          .unwrap();
      for _ in 0..30_000 {
        level.mkdir(std::ffi::OsStr::new("d"), 0o755).unwrap();
        level = level.open_dir(Path::new("d")).unwrap();
      }
    }
    let stale = root.clone();
    std::thread::Builder::new()
      .stack_size(2 << 20)
      .spawn(move || {
        clear_conflicts(&stale.join("Testo"), false, &stale).unwrap()
      })
      .unwrap()
      .join()
      .unwrap();
    assert!(!root.join("Testo").exists());

    // Outside the root, conflicts are errors, not removals.
    let outside = root.join("outside");
    std::fs::write(&outside, "keep").unwrap();
    let err =
      clear_conflicts(&outside.join("x"), true, &root.join("Testo"))
        .unwrap_err();
    assert!(err.to_string().contains("refusing to remove"));
    assert!(outside.exists());

    std::fs::remove_dir_all(&root).unwrap();
  }
}
