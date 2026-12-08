use std::{
  ffi::CString,
  path::{Path, PathBuf},
};

use anyhow::Context as _;

use crate::{
  config::periphery_config,
  filesystem::{
    owned,
    safe::{Dir, Kind, MAX_DEPTH, MOVE_TMP_PREFIX},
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

  set_up_from_a_previous_start(&options);

  // Event-driven syncing: pushed change events (and reconnects)
  // wake the trigger; `sync_interval` is the reconcile bound when
  // no event arrives.
  let trigger = crate::ws::register_trigger(
    Some(options.filesystem.0.clone()),
    options.interpolated,
  );
  ready.woken_by(&trigger);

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
      clear_on_shutdown: options.clear_on_shutdown,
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
        clear_revoked(&options, &syncer, uid, gid, changes)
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
    crate::filesystem::cleared::clear_and_record(
      &options.local_mountpoint,
      || clear::clear(&options.local_mountpoint),
    );
  } else {
    info!(
      "[TMPFS] Leaving contents of {:?} in place (clear=false)",
      options.local_mountpoint
    );
  }

  Ok(())
}

/// Tells [crate::mount] that the mount set up its target. The
/// function does this only if a previous start made the target that
/// is there ([clear::left_by_a_previous_start]).
///
/// A sync sets up the target after its fetch, because the fetch
/// tells the kind of the target. With this function, a stop clears
/// the target also when no fetch of this start gets a response
/// (`clear_unfinished` in [crate::mount]).
fn set_up_from_a_previous_start(options: &FilesystemMountOptions) {
  if clear::left_by_a_previous_start(&options.local_mountpoint) {
    crate::mount::target_set_up(&options.local_mountpoint);
  }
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
///
/// The result is an error for a target that the clear does not
/// change ([clear::kept]). The function then writes no record. The
/// error has the context [crate::mount::Kept]: the loop tells it one
/// time for the refusal, as a warning.
fn clear_revoked<'a>(
  options: &'a FilesystemMountOptions,
  syncer: &std::cell::RefCell<sync::Syncer<'a>>,
  uid: u32,
  gid: u32,
  changes: &mut crate::hooks::SyncChanges,
) -> anyhow::Result<()> {
  if let Some(why) = clear::kept(&options.local_mountpoint) {
    return Err(anyhow::anyhow!(why).context(crate::mount::Kept));
  }
  crate::filesystem::revoked::record_logged(
    &options.local_mountpoint,
  );
  *syncer.borrow_mut() = sync::Syncer::new(options, uid, gid);
  if clear::clear(&options.local_mountpoint) {
    changes.remove_entry(Path::new(""), true);
  }
  Ok(())
}

/// Ensures the mountpoint is a RAM backed directory, mounting a
/// tmpfs if needed, and returns it opened (see
/// [crate::filesystem::target]: below the mount `root` it is
/// reached without following a symlink, and the tmpfs is mounted
/// on exactly the directory reached), with whether it is fresh
/// (empty): a new mount or a directory just created, as opposed to
/// one being reused. On success the mount set up its target (see
/// [crate::mount::target_set_up]).
///
/// `files` tells if the sync writes a file of the filesystem at a
/// path of the mount. The function uses it for a directory that is
/// not the directory of the mount ([refuse_foreign_tree]).
pub(super) fn ensure_dir_target(
  options: &FilesystemMountOptions,
  root: &Path,
  uid: u32,
  gid: u32,
  files: &dyn Fn(&Path) -> bool,
) -> anyhow::Result<(bool, Dir)> {
  let ram = ensure_ram_dir(
    &options.local_mountpoint,
    root,
    &options.name,
    root_mode(options.rw),
    uid,
    gid,
  )?;
  // A tmpfs that Periphery mounted now has nothing of a different
  // application.
  if !ram.mounted && !owned::own(&ram.target) {
    // A directory on a tmpfs that is not in the mount root, with no
    // record of a previous start: the sync state of a previous start
    // tells the same. Without it, the directory must have nothing
    // that the sync removes and that is not the mount's.
    let synced =
      sync::has_base(&ram.dir, &sync::base_file_name(None));
    if !synced {
      refuse_foreign_tree(
        &ram.dir,
        &options.local_mountpoint,
        files,
      )?;
    }
  }
  // Each sync makes sure of the record: the directory is possibly a
  // new one since the last sync.
  owned::adopt(&ram.target);
  crate::mount::target_set_up(&options.local_mountpoint);
  Ok((ram.created || ram.mounted, ram.dir))
}

/// Examines a directory on a tmpfs that is not the directory of its
/// mount ([owned::own]), before the sync changes it. This function
/// runs in the sync, after the fetch. `files` tells if the sync
/// writes a file of the filesystem at a path of the mount.
///
/// The sync removes each entry that the filesystem does not have. A
/// directory of a different application (`local=/run/nginx`) must
/// not get this. The directory can also have the files of the
/// previous start: Periphery keeps them with `clear=false`, and a
/// Periphery that stopped with no shutdown does not clear them.
/// Periphery cannot tell the two apart for one file. The rule is the
/// same as for a secret directory
/// (`refuse_foreign_files` in [crate::environment]):
///
/// - A file with contents must be a file of the filesystem that the
///   sync writes. A file that Core could not send is not such a
///   file.
/// - An empty file and a folder are no error. They stay after a
///   clear.
/// - An entry with a name that only a sync of Periphery makes is no
///   error ([internal_name]).
/// - A symbolic link or a special file is an error.
///
/// The file of an editor with contents is an error also with
/// `rw=true`. The sync does not remove such a file, but the
/// subsequent clear removes its contents.
///
/// The error is [Unrecoverable](crate::filesystem::Unrecoverable):
/// the sync changes nothing, and a new try does not correct it.
fn refuse_foreign_tree(
  dir: &Dir,
  mountpoint: &Path,
  files: &dyn Fn(&Path) -> bool,
) -> anyhow::Result<()> {
  match foreign_entry(dir, Path::new(""), 1, files) {
    Ok(None) => Ok(()),
    Ok(Some(Foreign::Contents(path))) => Err(
      anyhow::anyhow!(
        "[TMPFS] {mountpoint:?} holds {path:?}, a file with contents that the filesystem does not have | refusing to empty a directory that is not the mount's own: remove the file if a previous start of Periphery left it, or use an empty directory, then restart Periphery"
      )
      .context(crate::filesystem::Unrecoverable),
    ),
    Ok(Some(Foreign::Entry(path))) => Err(
      anyhow::anyhow!(
        "[TMPFS] {mountpoint:?} holds {path:?}, which a filesystem mount never creates | refusing to empty a directory that is not the mount's own: use an empty directory, then restart Periphery"
      )
      .context(crate::filesystem::Unrecoverable),
    ),
    Err(e) => Err(e).with_context(|| {
      format!("Failed to read directory {mountpoint:?}")
    }),
  }
}

/// An entry that [foreign_entry] found, with its path from the
/// directory of the mount.
enum Foreign {
  /// A file with contents that the filesystem does not have.
  Contents(PathBuf),
  /// An entry that is not a file or a folder, or a folder below the
  /// depth of a sync.
  Entry(PathBuf),
}

/// Tells if `name` is a name that only a sync of Periphery makes:
///
/// - the staging file of a write (`.<name>.cicada-sync`),
/// - the temporary name of a move (`.cicada-move-<...>`),
/// - the sync state and its temporary file (`.cicada-base`,
///   `.cicada-base.tmp`).
///
/// Such an entry can stay after a start of Periphery that stopped in
/// a sync. A different application does not make these names.
fn internal_name(name: &std::ffi::OsStr) -> bool {
  let text = name.to_string_lossy();
  (text.starts_with('.') && text.ends_with(".cicada-sync"))
    || text.starts_with(MOVE_TMP_PREFIX)
    || sync::is_base_file(name)
}

/// Finds an entry below `dir` that is an error for
/// [refuse_foreign_tree] (`rel` is the path of `dir` from the
/// directory of the mount).
fn foreign_entry(
  dir: &Dir,
  rel: &Path,
  depth: usize,
  files: &dyn Fn(&Path) -> bool,
) -> std::io::Result<Option<Foreign>> {
  for name in dir.entries()? {
    if internal_name(&name) {
      continue;
    }
    let path = rel.join(&name);
    let stat = match dir.stat(&name) {
      Ok(stat) => stat,
      // Gone since the listing.
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
      Err(e) => return Err(e),
    };
    match stat.kind {
      Kind::File if stat.size == 0 || files(&path) => {}
      Kind::File => return Ok(Some(Foreign::Contents(path))),
      Kind::Dir if depth < MAX_DEPTH => {
        let child = dir.open_dir(Path::new(&name))?;
        if let Some(found) =
          foreign_entry(&child, &path, depth + 1, files)?
        {
          return Ok(Some(found));
        }
      }
      _ => return Ok(Some(Foreign::Entry(path))),
    }
  }
  Ok(None)
}

/// A directory target that [ensure_ram_dir] made RAM backed.
pub(crate) struct RamDir {
  /// The target, as the function reached it.
  pub(crate) target: Target,
  /// The directory, opened.
  pub(crate) dir: Dir,
  /// TRUE if the function made the directory: it is empty.
  pub(crate) created: bool,
  /// TRUE if the function mounted a tmpfs on the directory: the
  /// tmpfs is empty, and it is the tmpfs of this Periphery.
  pub(crate) mounted: bool,
}

/// Makes sure that the directory at `mountpoint` is RAM backed, for
/// a tmpfs filesystem mount and for a secret directory. The function
/// makes the directory if it is not there. The function uses a
/// directory on a tmpfs as it is. Such a directory is a tmpfs of a
/// previous start, or it is in a tmpfs of the system such as /run.
/// On a different directory the function mounts a tmpfs with the
/// name `name`, the mode `mode` and the owner `uid:gid`. Periphery
/// writes no secret to a disk.
///
/// The tmpfs is on top of the entries that the directory has. The
/// applications do not see them after that, and the log has a
/// warning.
///
/// Below the mount `root` the function does not follow a symbolic
/// link. It mounts the tmpfs on the directory that it reached (refer
/// to [crate::filesystem::target]).
pub(crate) fn ensure_ram_dir(
  mountpoint: &Path,
  root: &Path,
  name: &str,
  mode: u32,
  uid: u32,
  gid: u32,
) -> anyhow::Result<RamDir> {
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
        "[TMPFS] Created {mountpoint:?} on existing tmpfs for {name}"
      );
    }
    return Ok(RamDir {
      target,
      dir,
      created,
      mounted: false,
    });
  }

  // What the directory has before the tmpfs is on top of it, told
  // after the mount.
  let below = dir.entries().map_or(0, |entries| entries.len());
  let source = CString::new(name)
    .context("The name of the mount contains a null byte")?;
  let data =
    CString::new(format!("mode={mode:o},uid={uid},gid={gid}"))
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

  info!("[TMPFS] Mounted tmpfs for {name} at {mountpoint:?}");
  if below > 0 {
    warn!(
      "[TMPFS] The tmpfs at {mountpoint:?} is on top of {below} entries of the directory | applications do not see them until the tmpfs is unmounted | use an empty directory as the mountpoint"
    );
  }

  // The descriptor still names the directory underneath: the fresh
  // tmpfs is its name in the parent, looked up again.
  let dir = target.open_dir().with_context(|| {
    format!("Failed to open the tmpfs mounted at {mountpoint:?}")
  })?;
  check_reach(&dir, mountpoint)?;
  Ok(RamDir {
    target,
    dir,
    created,
    mounted: true,
  })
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
/// is fresh (did not exist yet). On success the mount set up its
/// target (see [crate::mount::target_set_up]).
pub(super) fn ensure_file_target(
  options: &FilesystemMountOptions,
  root: &Path,
) -> anyhow::Result<(bool, Target)> {
  let mountpoint = &options.local_mountpoint;
  let target = Target::ensure(mountpoint, root)?;
  // Outside the root: a symbolic link, a special file or a directory
  // there is the operator's, and stops the mount. Below the root,
  // clear_conflict removes it.
  target.refuse_other_than_a_file()?;
  target.clear_conflict(false)?;
  ensure_ram_parent(&target, mountpoint)?;
  let fresh = match target.parent.stat(&target.name) {
    Ok(stat) if stat.kind == Kind::File => false,
    Ok(stat) if stat.kind == Kind::Dir => {
      return Err(anyhow::anyhow!(
        "[TMPFS] {mountpoint:?} is a directory, but the source path is a file"
      ));
    }
    Ok(_) => {
      // Symlink or special file below the root (one outside it is
      // refused above): not ours, replace it.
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

/// Makes sure that the directory of a file target is RAM backed, for
/// a file of a filesystem and for an env file. Periphery can mount a
/// tmpfs only on a directory, so the file must be in a directory on
/// a tmpfs. If it is not, the result is an error that a new try does
/// not correct.
pub(crate) fn ensure_ram_parent(
  target: &Target,
  mountpoint: &Path,
) -> anyhow::Result<()> {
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
  Ok(())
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

  /// A directory on a tmpfs that is not in the mount root can be the
  /// directory of a different application (`local=/run/nginx`). The
  /// sync does not use it before the mount knows that the directory
  /// is its own. The record of a previous start tells this, and the
  /// sync state of a previous start tells this. With no record, each
  /// file with contents must be a file of the filesystem: the files
  /// of a previous start are such files. A directory with only empty
  /// files and folders is also the directory of the mount.
  #[test]
  fn a_directory_of_a_different_application_is_refused() {
    let base = crate::tests::util::temp_root("tmpfs-foreign");
    let root = base.join("root");
    std::fs::create_dir_all(&root).unwrap();
    // On a disk the function mounts a tmpfs, which the test cannot.
    if !on_tmpfs(Dir::open(&root).unwrap().as_file()).unwrap() {
      std::fs::remove_dir_all(&base).unwrap();
      return;
    }
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    // A mount of a filesystem with the files `files`.
    let ensure_with =
      |mountpoint: &Path, rw: bool, files: &dyn Fn(&Path) -> bool| {
        ensure_dir_target(
          &FilesystemMountOptions {
            rw,
            ..crate::tests::util::filesystem_options(
              mountpoint.to_path_buf(),
            )
          },
          &root,
          uid,
          gid,
          files,
        )
        .map(|(fresh, _)| fresh)
      };
    // A mount of a filesystem with no file.
    let ensure =
      |mountpoint: &Path| ensure_with(mountpoint, false, &|_| false);
    let record =
      |name: &str| base.join(format!("run/.{name}.cicada-mount"));

    // A file with contents.
    let nginx = base.join("run/nginx");
    std::fs::create_dir_all(nginx.join("sub")).unwrap();
    std::fs::write(nginx.join("sub/nginx.pid"), "4242").unwrap();
    let err = ensure(&nginx).unwrap_err();
    assert!(
      err
        .downcast_ref::<crate::filesystem::Unrecoverable>()
        .is_some()
        && format!("{err:#}").contains(
          "holds \"sub/nginx.pid\", a file with contents that the filesystem does not have"
        ),
      "{err:#}"
    );
    assert_eq!(
      std::fs::read_to_string(nginx.join("sub/nginx.pid")).unwrap(),
      "4242"
    );
    assert!(!record("nginx").exists());

    // A symbolic link, also with no file beside it.
    let linked = base.join("run/linked");
    std::fs::create_dir_all(&linked).unwrap();
    std::os::unix::fs::symlink("/etc/hostname", linked.join("link"))
      .unwrap();
    let err = ensure(&linked).unwrap_err();
    assert!(
      format!("{err:#}").contains(
        "holds \"link\", which a filesystem mount never creates"
      ),
      "{err:#}"
    );
    assert!(linked.join("link").symlink_metadata().is_ok());

    // The files of a previous start, with no record: Periphery
    // could not write one, or the record went with a container.
    // Each file with contents is a file of the filesystem, and the
    // sync writes such a file.
    let previous = base.join("run/previous");
    std::fs::create_dir_all(previous.join("sub")).unwrap();
    std::fs::write(previous.join("sub/app.conf"), "contents")
      .unwrap();
    let has = |rel: &Path| rel == Path::new("sub/app.conf");
    assert!(!ensure_with(&previous, false, &has).unwrap());
    assert!(record("previous").is_file());
    // One file more with contents, which the filesystem does not
    // have: the sync removes such a file.
    let extra = base.join("run/extra");
    std::fs::create_dir_all(extra.join("sub")).unwrap();
    std::fs::write(extra.join("sub/app.conf"), "contents").unwrap();
    std::fs::write(extra.join("notes.txt"), "theirs").unwrap();
    let err = ensure_with(&extra, false, &has).unwrap_err();
    assert!(
      format!("{err:#}").contains(
        "holds \"notes.txt\", a file with contents that the filesystem does not have"
      ),
      "{err:#}"
    );
    assert!(!record("extra").exists());
    // A folder with the name of a file of the filesystem is not
    // that file.
    let folder = base.join("run/folder");
    std::fs::create_dir_all(folder.join("sub/app.conf")).unwrap();
    std::fs::write(folder.join("sub/app.conf/inner"), "theirs")
      .unwrap();
    assert!(ensure_with(&folder, false, &has).is_err());

    // The file of an editor with contents: the sync of a writable
    // mount does not remove it, but the clear after it removes its
    // contents. It is an error for each mount.
    let edited = base.join("run/edited");
    std::fs::create_dir_all(&edited).unwrap();
    std::fs::write(edited.join(".app.conf.swp"), "scratch").unwrap();
    for rw in [false, true] {
      let err = ensure_with(&edited, rw, &|_| false).unwrap_err();
      assert!(
        format!("{err:#}")
          .contains("holds \".app.conf.swp\", a file with contents"),
        "{rw}: {err:#}"
      );
    }
    assert!(!record("edited").exists());

    // What a sync of Periphery left when it stopped part way: the
    // staging file of a write, and the temporary name of a move with
    // a file in it. Only Periphery makes these names.
    let stopped = base.join("run/stopped");
    std::fs::create_dir_all(stopped.join(".cicada-move-remove-1"))
      .unwrap();
    std::fs::write(stopped.join(".app.conf.cicada-sync"), "half")
      .unwrap();
    std::fs::write(stopped.join(".cicada-move-remove-1/old"), "old")
      .unwrap();
    // The temporary file of the sync state, with no sync state.
    std::fs::write(stopped.join(".cicada-base.tmp"), "{").unwrap();
    assert!(!ensure_with(&stopped, false, &|_| false).unwrap());
    assert!(record("stopped").is_file());
    // A name that only ends the same is not such a name.
    let alike = base.join("run/alike");
    std::fs::create_dir_all(&alike).unwrap();
    std::fs::write(alike.join("app.cicada-sync"), "theirs").unwrap();
    assert!(ensure_with(&alike, false, &|_| false).is_err());

    // What a clear left of a previous start: empty files, and their
    // folders. The mount takes the directory, with its record.
    let cleared = base.join("run/cleared");
    std::fs::create_dir_all(cleared.join("sub")).unwrap();
    std::fs::write(cleared.join("sub/a.conf"), "").unwrap();
    assert!(!ensure(&cleared).unwrap());
    assert!(record("cleared").is_file());

    // The sync state of a previous start, with no record.
    let synced = base.join("run/synced");
    std::fs::create_dir_all(&synced).unwrap();
    std::fs::write(synced.join("app.conf"), "contents").unwrap();
    std::fs::write(synced.join(".cicada-base"), "{}").unwrap();
    ensure(&synced).unwrap();
    assert!(record("synced").is_file());

    // The record of a previous start: the files with contents are
    // the files of the mount.
    let recorded = base.join("run/recorded");
    assert!(ensure(&recorded).unwrap(), "made now: empty");
    std::fs::write(recorded.join("app.conf"), "contents").unwrap();
    owned::restarted(&Target::resolve(&recorded, &root).unwrap());
    ensure(&recorded).unwrap();

    // In the mount root, each directory is the directory of its
    // mount.
    let inside = root.join("app");
    std::fs::create_dir_all(&inside).unwrap();
    std::fs::write(inside.join("stale.conf"), "contents").unwrap();
    ensure(&inside).unwrap();

    crate::tests::util::remove_tree(&base).unwrap();
  }

  /// A mount knows the target of a previous start before its first
  /// fetch. A stop then clears that target also when Cicada gives no
  /// response in this start. The directory of a different application
  /// is not such a target.
  #[test]
  fn the_target_of_a_previous_start_is_set_up_before_a_fetch() {
    let base = crate::tests::util::temp_root("tmpfs-previous");
    let options = |name: &str| {
      crate::tests::util::filesystem_options(base.join(name))
    };
    let mount_root = &periphery_config().default_mount_root;

    // The directory of a previous start, with its record.
    let previous = options("previous");
    std::fs::create_dir_all(&previous.local_mountpoint).unwrap();
    let target = || {
      Target::resolve(&previous.local_mountpoint, mount_root).unwrap()
    };
    owned::adopt(&target());
    owned::restarted(&target());
    set_up_from_a_previous_start(&previous);
    assert!(crate::mount::is_set_up(&previous.local_mountpoint));

    // The directory of something else, and a target that is not
    // there.
    let foreign = options("foreign");
    std::fs::create_dir_all(&foreign.local_mountpoint).unwrap();
    for other in [&foreign, &options("missing")] {
      set_up_from_a_previous_start(other);
      assert!(!crate::mount::is_set_up(&other.local_mountpoint));
    }

    crate::tests::util::remove_tree(&base).unwrap();
  }

  /// The clear of a refusal does not change a directory that is not
  /// the directory of the mount. The result is the error that the
  /// loop tells one time ([crate::mount::Kept]). The function writes
  /// no record of a revocation.
  #[test]
  fn the_clear_of_a_refusal_keeps_a_directory_that_is_not_the_mounts_own()
   {
    let base = crate::tests::util::temp_root("tmpfs-kept");
    let nginx = base.join("nginx");
    std::fs::create_dir_all(&nginx).unwrap();
    std::fs::write(nginx.join("nginx.pid"), "4242").unwrap();
    let options =
      crate::tests::util::filesystem_options(nginx.clone());
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let syncer =
      std::cell::RefCell::new(sync::Syncer::new(&options, uid, gid));

    let mut changes = crate::hooks::SyncChanges::default();
    let kept =
      clear_revoked(&options, &syncer, uid, gid, &mut changes)
        .unwrap_err();
    assert!(
      kept.downcast_ref::<crate::mount::Kept>().is_some()
        && format!("{kept:#}").contains("Not clearing"),
      "{kept:#}"
    );
    assert_eq!(changes, crate::hooks::SyncChanges::default());
    assert_eq!(
      std::fs::read_to_string(nginx.join("nginx.pid")).unwrap(),
      "4242"
    );
    assert!(!base.join(".nginx.cicada-revoked").exists());

    crate::tests::util::remove_tree(&base).unwrap();
  }

  /// A single file target that is not in the mount root, where the
  /// operator has a symbolic link: the mount stops for good, and the
  /// link stays. Periphery removed it before. Below the root, a link
  /// in the place of the file is removed, and the target is fresh.
  #[test]
  fn a_symbolic_link_at_a_file_target_outside_the_root_stops_the_mount()
   {
    let base = crate::tests::util::temp_root("tmpfs-file-link");
    let root = base.join("root");
    std::fs::create_dir_all(&root).unwrap();
    // A file target must be on a tmpfs, which the test cannot mount.
    if !on_tmpfs(Dir::open(&base).unwrap().as_file()).unwrap() {
      std::fs::remove_dir_all(&base).unwrap();
      return;
    }
    let theirs = base.join("theirs.pem");
    std::fs::write(&theirs, "theirs").unwrap();
    let options = |mountpoint: PathBuf| FilesystemMountOptions {
      rw: false,
      ..crate::tests::util::filesystem_options(mountpoint)
    };

    let link = base.join("leaf.pem");
    std::os::unix::fs::symlink(&theirs, &link).unwrap();
    let err = ensure_file_target(&options(link.clone()), &root)
      .err()
      .expect("the link was taken");
    assert!(
      err
        .downcast_ref::<crate::filesystem::Unrecoverable>()
        .is_some()
        && format!("{err:#}")
          .contains("is a symbolic link or a special file"),
      "{err:#}"
    );
    assert!(link.symlink_metadata().unwrap().is_symlink());

    let below = root.join("leaf.pem");
    std::os::unix::fs::symlink(&theirs, &below).unwrap();
    let (fresh, _) =
      ensure_file_target(&options(below.clone()), &root).unwrap();
    assert!(fresh);
    assert!(below.symlink_metadata().is_err());
    assert_eq!(std::fs::read_to_string(&theirs).unwrap(), "theirs");

    crate::tests::util::remove_tree(&base).unwrap();
  }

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
    let err =
      ensure_dir_target(&options, &root, uid, gid, &|_| false)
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
      ensure_dir_target(&options, &root, uid, gid, &|_| false)
        .unwrap();
    assert!(fresh);
    assert!(on_tmpfs(dir.as_file()).unwrap());
    assert!(root.join("fs").symlink_metadata().unwrap().is_dir());
    let outside_app = Dir::open(&outside.join("app")).unwrap();
    assert!(!on_tmpfs(outside_app.as_file()).unwrap());
    // The next pass reuses it.
    let (fresh, again) =
      ensure_dir_target(&options, &root, uid, gid, &|_| false)
        .unwrap();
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
