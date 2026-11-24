use std::{ffi::CString, path::Path};

use anyhow::Context as _;

use crate::{
  config::periphery_config,
  filesystem::{
    safe::{Dir, Kind},
    target::{Target, mount_tmpfs, on_tmpfs},
  },
  options::FilesystemMountOptions,
};

pub mod clear;
pub mod sync;
pub mod watch;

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

  // Shared by the sync and the revocation's clear, which run in
  // turn on this thread.
  let syncer =
    std::cell::RefCell::new(sync::Syncer::new(&options, uid, gid));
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
      let outcome = syncer.borrow_mut().sync(changes)?;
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
    crate::mount::Revocation {
      probe: || sync::fetch::probe(&options),
      clear: |changes: &mut crate::hooks::SyncChanges| {
        clear_revoked(&options, &syncer, uid, gid, changes);
        Ok(())
      },
      cleared: crate::filesystem::revoked::recorded(
        &options.local_mountpoint,
      ),
      forget: || {
        crate::filesystem::revoked::forget(&options.local_mountpoint)
      },
    },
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
      if let Err(e) = syncer.borrow_mut().flush() {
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

/// The clear of a mount Core no longer serves its filesystem to (see
/// [crate::mount::Revocation]): its record beside the target first
/// ([crate::filesystem::revoked]), then a fresh syncer, as after a
/// restart over a cleared target: no base (the clear removes the
/// persisted one), so the truncated files are never taken for local
/// edits and pushed back to Cicada, emptying its files once the
/// grant comes back, and the refill pulls; the contents read go with
/// it. Then the shutdown's clear. One which emptied contents is
/// recorded as a change of the target, for the change hooks. One
/// which found none to empty (a mount refused from its start, whose
/// target was never made, or a target cleared before) records
/// nothing: the target is as it was.
fn clear_revoked<'a>(
  options: &'a FilesystemMountOptions,
  syncer: &std::cell::RefCell<sync::Syncer<'a>>,
  uid: u32,
  gid: u32,
  changes: &mut crate::hooks::SyncChanges,
) {
  crate::filesystem::revoked::record_logged(
    &options.local_mountpoint,
  );
  *syncer.borrow_mut() = sync::Syncer::new(options, uid, gid);
  if clear::clear(&options.local_mountpoint) {
    changes.remove_entry(Path::new(""), true);
  }
}

/// Ensures the mountpoint is a RAM backed directory, mounting a
/// tmpfs if needed, and returns it opened (see
/// [crate::filesystem::target]: below the mount `root` it is
/// reached without following a symlink, and the tmpfs is mounted
/// on exactly the directory reached), with whether it is fresh
/// (empty): a new mount or a directory just created, as opposed to
/// one being reused. On success the target is the mount's own (see
/// [crate::mount::target_set_up]).
pub(super) fn ensure_dir_target(
  options: &FilesystemMountOptions,
  root: &Path,
  uid: u32,
  gid: u32,
) -> anyhow::Result<(bool, Dir)> {
  let mountpoint = &options.local_mountpoint;
  let target = Target::ensure(mountpoint, root)?;
  let created = target.ensure_dir()?;
  let dir = target.open_dir().with_context(|| {
    format!("Failed to open mountpoint {mountpoint:?}")
  })?;

  // Already RAM backed: either a tmpfs from a previous run, or a
  // directory under an existing tmpfs such as /run. Use it as is,
  // no privileges needed. A directory just created under a parent
  // tmpfs is as fresh (empty) as a new mount.
  if on_tmpfs(dir.as_file())
    .with_context(|| format!("Failed to statfs {mountpoint:?}"))?
  {
    if created {
      info!(
        "[TMPFS] Created {mountpoint:?} on existing tmpfs for {}",
        options.name
      );
    }
    crate::mount::target_set_up(mountpoint);
    return Ok((created, dir));
  }

  let source = CString::new(options.name.as_str())
    .context("Filesystem name contains a null byte")?;
  let root_mode = root_mode(options.rw);
  let data =
    CString::new(format!("mode={root_mode:o},uid={uid},gid={gid}"))
      .expect("tmpfs mount data contains a null byte");

  if let Err(e) = mount_tmpfs(&dir, &source, &data) {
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

  // The descriptor still names the directory underneath: the fresh
  // tmpfs is its name in the parent, looked up again.
  let dir = target.open_dir().with_context(|| {
    format!("Failed to open the tmpfs mounted at {mountpoint:?}")
  })?;
  check_reach(&dir, mountpoint)?;
  crate::mount::target_set_up(mountpoint);
  Ok((true, dir))
}

/// A tmpfs periphery mounted must reach the applications reading it.
/// In a container, a bind mount is private by default (docker's
/// `rprivate`, Kubernetes' `mountPropagation: None`): a tmpfs mounted
/// into it stays in periphery's own mount namespace, while the host
/// and every container binding the same directory keep seeing the
/// directory underneath, empty or stale. The sync would succeed,
/// the ready marker go up and the hooks fire over files nobody can
/// read. So a tmpfs that does not propagate, under a directory bound
/// in from elsewhere, is detached again and refused for good, the
/// fix in the error. One under a filesystem's own root (a host whose
/// root mount is private, the applications in its one namespace) is
/// only warned about.
fn check_reach(dir: &Dir, mountpoint: &Path) -> anyhow::Result<()> {
  match crate::filesystem::target::reach(dir) {
    Some(reach) if reach.shared => Ok(()),
    Some(reach) if reach.parent_bound => {
      if let Err(e) = crate::filesystem::target::unmount(dir) {
        warn!(
          "[TMPFS] Failed to detach the tmpfs at {mountpoint:?} again | {e}"
        );
      }
      Err(
        anyhow::anyhow!(
          "[TMPFS] A tmpfs mounted at {mountpoint:?} stays inside this periphery's mount namespace: the directory it is in is bound in without shared propagation, so the host and the containers binding the same directory keep seeing the empty directory underneath | bind the mount root with shared propagation (docker: `:rshared`, Kubernetes: `mountPropagation: Bidirectional`), or use a mount root on a tmpfs the applications share (the host's /run/cicada, a Kubernetes emptyDir with medium: Memory), where no tmpfs needs mounting"
        )
        .context(crate::filesystem::Unrecoverable),
      )
    }
    Some(_) => {
      warn!(
        "[TMPFS] The tmpfs mounted at {mountpoint:?} does not propagate to other mount namespaces (its parent mount is private) | fine for applications in this one (periphery on the host), invisible to containers binding the path"
      );
      Ok(())
    }
    None => {
      debug!(
        "[TMPFS] Cannot tell whether the tmpfs at {mountpoint:?} reaches other mount namespaces"
      );
      Ok(())
    }
  }
}

/// Ensures the parent of a single file target is a RAM backed
/// directory. A tmpfs can only be mounted on a directory, so file
/// targets must live on an existing tmpfs such as /run. Returns the
/// target reached (see [crate::filesystem::target]) with whether it
/// is fresh (did not exist yet). On success the target is the
/// mount's own (see [crate::mount::target_set_up]).
pub(super) fn ensure_file_target(
  options: &FilesystemMountOptions,
  root: &Path,
) -> anyhow::Result<(bool, Target)> {
  let mountpoint = &options.local_mountpoint;
  let target = Target::ensure(mountpoint, root)?;
  target.clear_conflict(false)?;
  let parent = mountpoint.parent().unwrap_or(Path::new("."));
  if !on_tmpfs(target.parent.as_file())
    .with_context(|| format!("Failed to statfs {parent:?}"))?
  {
    return Err(
      anyhow::anyhow!(
        "[TMPFS] {parent:?} is not on a tmpfs | a single file target must be under an existing tmpfs, eg. default_mount_root = \"/run/cicada\""
      )
      .context(crate::filesystem::Unrecoverable),
    );
  }
  let fresh = match target.parent.stat(&target.name) {
    Ok(stat) if stat.kind == Kind::File => false,
    Ok(stat) if stat.kind == Kind::Dir => {
      return Err(anyhow::anyhow!(
        "[TMPFS] {mountpoint:?} is a directory, but the source path is a file"
      ));
    }
    Ok(_) => {
      // Symlink or special file: not ours, replace it.
      target.parent.unlink(&target.name).with_context(|| {
        format!("Failed to remove {mountpoint:?}")
      })?;
      true
    }
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
    Err(e) => {
      return Err(e).with_context(|| {
        format!("Failed to read metadata of {mountpoint:?}")
      });
    }
  };
  crate::mount::target_set_up(mountpoint);
  Ok((fresh, target))
}

/// The mount's target reached for a step that changes nothing on
/// the way (see [crate::filesystem::target]).
pub(super) fn resolve_target(
  options: &FilesystemMountOptions,
) -> anyhow::Result<Target> {
  Target::resolve(
    &options.local_mountpoint,
    &periphery_config().default_mount_root,
  )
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

  /// Entries an earlier configuration left in the way of a target
  /// below the root go: a file where a directory is needed on the
  /// way or at the target, a directory where a file target goes.
  /// Outside the root, they are errors, not removals.
  #[test]
  fn stale_entries_in_the_way_go_inside_the_root_only() {
    let root = crate::tests::util::temp_root("tmpfs-conflicts");
    let target =
      |rel: &str| Target::ensure(&root.join(rel), &root).unwrap();

    // A file target was at root/Testo, now a directory is needed
    // there as parent of root/Testo/config.yaml.
    std::fs::write(root.join("Testo"), "old file target").unwrap();
    target("Testo/config.yaml").clear_conflict(false).unwrap();
    assert!(root.join("Testo").is_dir());

    // A directory mount was at root/Testo, now a file is wanted.
    std::fs::create_dir_all(root.join("Testo/inner")).unwrap();
    target("Testo").clear_conflict(false).unwrap();
    assert!(!root.join("Testo").exists());

    // A file is at root/Testo, now a directory is wanted.
    std::fs::write(root.join("Testo"), "file").unwrap();
    assert!(target("Testo").ensure_dir().unwrap());
    assert!(root.join("Testo").is_dir());

    // Matching kinds are left alone.
    std::fs::write(root.join("Testo/kept"), "kept").unwrap();
    assert!(!target("Testo").ensure_dir().unwrap());
    target("Testo").clear_conflict(true).unwrap();
    assert!(root.join("Testo/kept").exists());
    std::fs::remove_file(root.join("Testo/kept")).unwrap();

    // A stale directory holding a chain too deep for a recursive
    // walk on a mount thread's stack still goes (std's
    // remove_dir_all, release built, overflows it at 30k levels).
    {
      let mut level = Dir::open(&root.join("Testo")).unwrap();
      for _ in 0..30_000 {
        level.mkdir(std::ffi::OsStr::new("d"), 0o755).unwrap();
        level = level.open_dir(Path::new("d")).unwrap();
      }
    }
    let stale = root.clone();
    std::thread::Builder::new()
      .stack_size(2 << 20)
      .spawn(move || {
        Target::ensure(&stale.join("Testo"), &stale)
          .unwrap()
          .clear_conflict(false)
          .unwrap()
      })
      .unwrap()
      .join()
      .unwrap();
    assert!(!root.join("Testo").exists());

    // Outside the root, conflicts are errors, not removals: on the
    // way to the target, and at it.
    let outside = root.join("outside");
    std::fs::write(&outside, "keep").unwrap();
    let elsewhere = root.join("elsewhere");
    let err = Target::ensure(&outside.join("x"), &elsewhere)
      .err()
      .unwrap();
    assert!(err.to_string().contains("refusing to remove"), "{err}");
    let err = Target::ensure(&outside, &elsewhere)
      .unwrap()
      .ensure_dir()
      .unwrap_err();
    assert!(err.to_string().contains("refusing to remove"), "{err}");
    assert_eq!(std::fs::read(&outside).unwrap(), b"keep");

    std::fs::remove_dir_all(&root).unwrap();
  }

  /// Needs CAP_SYS_ADMIN, in a mount namespace whose mounts are
  /// private (`unshare -rm <test binary> --ignored --exact ...`): a
  /// tmpfs mounted into a directory bound in from elsewhere (the
  /// container case) is detached again and refused for good, with
  /// the fix; one under a filesystem's own root is kept.
  #[test]
  #[ignore]
  fn a_tmpfs_that_stays_in_this_namespace_is_refused() {
    let base = std::env::current_exe()
      .unwrap()
      .parent()
      .unwrap()
      .join(format!("cicada-tmpfs-reach-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let host = base.join("host");
    let root = base.join("root");
    std::fs::create_dir_all(&host).unwrap();
    std::fs::create_dir_all(&root).unwrap();
    let cpath = |path: &Path| {
      CString::new(path.as_os_str().as_encoded_bytes()).unwrap()
    };
    // The mount root, bound in like a container's volume.
    assert_eq!(
      unsafe {
        libc::mount(
          cpath(&host).as_ptr(),
          cpath(&root).as_ptr(),
          std::ptr::null(),
          libc::MS_BIND,
          std::ptr::null(),
        )
      },
      0
    );
    let options =
      crate::tests::util::filesystem_options(root.join("app"));
    let (uid, gid) = crate::options::owner(None, None);
    let err = ensure_dir_target(&options, &root, uid, gid)
      .err()
      .expect("the tmpfs was kept");
    assert!(
      err
        .downcast_ref::<crate::filesystem::Unrecoverable>()
        .is_some()
    );
    assert!(format!("{err:#}").contains("rshared"), "{err:#}");
    // Detached again.
    let app = Dir::open(&root.join("app")).unwrap();
    assert!(!on_tmpfs(app.as_file()).unwrap());
    drop(app);

    assert_eq!(unsafe { libc::umount(cpath(&root).as_ptr()) }, 0);
    std::fs::remove_dir_all(&base).unwrap();
  }

  /// Needs CAP_SYS_ADMIN: run as root, or in a user namespace
  /// (`unshare -rm <test binary> --ignored --exact ...`). The tmpfs
  /// goes on exactly the directory reached below the root, never
  /// where a symlink on the way pointed. Next to the test binary,
  /// which is on disk where the temp dir may be a tmpfs already.
  #[test]
  #[ignore]
  fn a_tmpfs_is_mounted_on_the_directory_reached() {
    let base = std::env::current_exe()
      .unwrap()
      .parent()
      .unwrap()
      .join(format!("cicada-tmpfs-mount-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("root");
    let outside = base.join("outside");
    std::fs::create_dir_all(outside.join("app")).unwrap();
    std::fs::create_dir_all(&root).unwrap();
    let on_disk = Dir::open(&root).unwrap();
    assert!(
      !on_tmpfs(on_disk.as_file()).unwrap(),
      "the test binary's directory is on a tmpfs"
    );
    // A link on the way, as the old mount's user would plant it.
    std::os::unix::fs::symlink(&outside, root.join("fs")).unwrap();
    let options =
      crate::tests::util::filesystem_options(root.join("fs/app"));
    let (uid, gid) = crate::options::owner(None, None);

    let (fresh, dir) =
      ensure_dir_target(&options, &root, uid, gid).unwrap();
    assert!(fresh);
    assert!(on_tmpfs(dir.as_file()).unwrap());
    assert!(root.join("fs").symlink_metadata().unwrap().is_dir());
    let outside_app = Dir::open(&outside.join("app")).unwrap();
    assert!(!on_tmpfs(outside_app.as_file()).unwrap());
    // The next pass reuses it.
    let (fresh, again) =
      ensure_dir_target(&options, &root, uid, gid).unwrap();
    assert!(!fresh);
    assert!(on_tmpfs(again.as_file()).unwrap());

    drop((dir, again));
    let path = CString::new(
      root.join("fs/app").into_os_string().into_encoded_bytes(),
    )
    .unwrap();
    assert_eq!(unsafe { libc::umount(path.as_ptr()) }, 0);
    std::fs::remove_dir_all(&base).unwrap();
  }
}
