//! Reaching a mount's target: the directory or file a mount writes,
//! mounts over or serves at its mountpoint.
//!
//! Below the mount root, nothing on the way to a target is the
//! operator's but the root itself. A directory there may be one an
//! earlier configuration left behind (they are kept by design, see
//! `default_mount_root`), owned by that mount's user: a tmpfs
//! mount's directory is chowned to its `uid=` every pass, and so is
//! a secret directory. Its owner can put a symlink where a newly
//! configured target's path continues, and root, resolving the path
//! normally, would follow it: mount a tmpfs over, chown, prune and
//! fill whatever directory the link names (`/usr/local/bin`, say).
//!
//! So a target below the root is reached from the root one
//! component at a time through directory descriptors, never
//! following a symlink ([Dir::open_dir]), and only through
//! directories nobody but root and this periphery can change (see
//! [trust]): the owner of one could otherwise swap the target itself
//! for a directory of their own, holding open the files the mount's
//! secrets are then written into. Whatever a mount does at its
//! target acts on what was resolved here, the directory holding it
//! ([Target::parent]) and its name there, or the target directory
//! opened from it ([Target::open_dir]), never on the path again.
//!
//! Outside the root, the configured mountpoint is the operator's
//! and is resolved normally: it may legitimately go through a
//! symlink. The directories on the way to it must be ones that only
//! root and this periphery can change, and the start warns for one
//! that is not ([changeable_by_others]).
//!
//! Also here, what every mount kind does at its target: whether it
//! is RAM backed ([on_tmpfs]), mounting a tmpfs on it
//! ([mount_tmpfs]) and emptying a directory target on shutdown
//! ([truncate_files]). The tmpfs and environment mounts both use
//! them; only the tmpfs mount's own clear (its sync state first)
//! lives with it.

use std::{
  ffi::{CStr, CString, OsStr, OsString},
  fs::{File, Permissions},
  io,
  os::{
    fd::AsRawFd as _,
    unix::fs::{MetadataExt as _, PermissionsExt as _},
  },
  path::{Component, Path, PathBuf},
};

use anyhow::Context as _;

use crate::filesystem::{
  Unrecoverable,
  safe::{Dir, Kind, MAX_DEPTH, truncate_file},
};

/// TMPFS_MAGIC from linux/magic.h
const TMPFS_MAGIC: i64 = 0x0102_1994;

/// The mode of the directories created on the way to a target, and
/// of a directory target itself until its mount asserts its own:
/// traversable by the mount's consumers, which may run as other
/// users, and writable by periphery alone. The umask can only take
/// bits away.
const DIR_MODE: u32 = 0o755;

/// Whether reaching a target ([Target::resolve]), or opening the
/// file there, failed for a directory or a file which is not there:
/// no sync ever reached the target, so nothing was written there (a
/// mount Core refused from its start, whose target is only made
/// once its source is known).
pub(crate) fn missing(e: &anyhow::Error) -> bool {
  e.chain().any(|e| {
    e.downcast_ref::<io::Error>()
      .is_some_and(|e| e.kind() == io::ErrorKind::NotFound)
  })
}

/// A mount's target as one step reaches it (the ensure before a
/// mount, a sync pass, the shutdown clear), see the module docs.
pub(crate) struct Target {
  /// The directory holding the target.
  pub(crate) parent: Dir,
  /// The target's name in [Target::parent].
  pub(crate) name: OsString,
  /// The configured mountpoint, for messages.
  path: PathBuf,
  /// The mount root, for messages.
  root: PathBuf,
  /// Whether the target is below the mount root, whose tree is
  /// periphery's: an entry in the way there is removed, anywhere
  /// else it is an error.
  below_root: bool,
}

impl Target {
  /// Reaches the target at `path` without changing anything on the
  /// way: a directory missing there is an error
  /// ([io::ErrorKind::NotFound]).
  pub(crate) fn resolve(
    path: &Path,
    root: &Path,
  ) -> anyhow::Result<Target> {
    Target::reach(path, root, false, own_uid())
  }

  /// Reaches the target at `path`, creating the directories missing
  /// on the way. Below the root, an entry of another kind where one
  /// of them goes was left by an earlier configuration (a file
  /// target where a directory is needed now, say): it is removed.
  pub(crate) fn ensure(
    path: &Path,
    root: &Path,
  ) -> anyhow::Result<Target> {
    Target::reach(path, root, true, own_uid())
  }

  /// [Target::resolve] / [Target::ensure] (`create`), trusting the
  /// directories owned by root or `own_uid`.
  fn reach(
    path: &Path,
    root: &Path,
    create: bool,
    own_uid: u32,
  ) -> anyhow::Result<Target> {
    let name = path
      .file_name()
      .with_context(|| {
        format!("Mountpoint {path:?} has no file name")
      })?
      .to_os_string();
    let below = path
      .strip_prefix(root)
      .ok()
      .and_then(Path::parent)
      .filter(|_| path != root);
    let Some(on_the_way) = below else {
      // The operator's path, resolved normally.
      let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
      if create && let Err(e) = std::fs::create_dir_all(parent) {
        // A file (or anything but a directory) where a directory
        // goes: not periphery's to remove outside the root.
        if let Some(blocking) = parent.ancestors().find(|ancestor| {
          std::fs::metadata(ancestor).is_ok_and(|m| !m.is_dir())
        }) {
          return Err(anyhow::anyhow!(
            "{blocking:?} is in the way of the mount target and outside the mount root {root:?} | refusing to remove it, please move it out of the way"
          ));
        }
        return Err(e).with_context(|| {
          format!("Failed to create directory {parent:?}")
        });
      }
      let parent = Dir::open(parent).with_context(|| {
        format!("Failed to open directory {parent:?}")
      })?;
      return Ok(Target {
        parent,
        name,
        path: path.to_path_buf(),
        root: root.to_path_buf(),
        below_root: false,
      });
    };
    let mut dir = Dir::open(root).with_context(|| {
      format!("Failed to open the mount root {root:?}")
    })?;
    let mut at = root.to_path_buf();
    for component in on_the_way.components() {
      let Component::Normal(step) = component else {
        return Err(anyhow::anyhow!(
          "Invalid mountpoint {path:?} | only plain names may follow the mount root"
        ));
      };
      at.push(step);
      dir = enter(&dir, step, &at, path, create, own_uid)?;
    }
    Ok(Target {
      parent: dir,
      name,
      path: path.to_path_buf(),
      root: root.to_path_buf(),
      below_root: true,
    })
  }

  pub(crate) fn path(&self) -> &Path {
    &self.path
  }

  pub(crate) fn below_root(&self) -> bool {
    self.below_root
  }

  /// What is at the target, `None` when nothing is. Below the root
  /// a symlink there is not followed (it is [Kind::Other]); outside
  /// it, the operator's mountpoint is.
  pub(crate) fn kind(&self) -> io::Result<Option<Kind>> {
    let kind = if self.below_root {
      self.parent.kind(&self.name)
    } else {
      std::fs::metadata(&self.path).map(|metadata| {
        if metadata.is_dir() {
          Kind::Dir
        } else if metadata.is_file() {
          Kind::File
        } else {
          Kind::Other
        }
      })
    };
    match kind {
      Ok(kind) => Ok(Some(kind)),
      Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
      Err(e) => Err(e),
    }
  }

  /// The target directory, opened: from [Target::parent] without
  /// following a symlink below the root, by its path outside it.
  pub(crate) fn open_dir(&self) -> io::Result<Dir> {
    if self.below_root {
      self.parent.open_dir(Path::new(&self.name))
    } else {
      Dir::open(&self.path)
    }
  }

  /// Refuses what is at a file target (an env file, a single file of
  /// a filesystem) that is not in the mount root, if it is not a
  /// regular file: a symbolic link, a special file or a directory.
  /// Outside the root the path is the operator's, and such an entry
  /// is not a file of the mount. Periphery writes a file target only
  /// as a regular file (never through a symbolic link), and it
  /// removes nothing outside the root that is not the mount's own
  /// (refer to [crate::filesystem::owned]). A new try does not
  /// correct this, so the error is [Unrecoverable], with the
  /// correction. Nothing at the target is no error. Below the root,
  /// [Target::clear_conflict] removes such an entry.
  pub(crate) fn refuse_other_than_a_file(
    &self,
  ) -> anyhow::Result<()> {
    if self.below_root {
      return Ok(());
    }
    let what = match self.parent.kind(&self.name) {
      Ok(Kind::File) => return Ok(()),
      Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
      Err(e) => {
        return Err(e).with_context(|| {
          format!("Failed to read metadata of {:?}", self.path)
        });
      }
      Ok(Kind::Dir) => "a directory",
      Ok(Kind::Other) => "a symbolic link or a special file",
    };
    Err(
      anyhow::anyhow!(
        "{:?} is {what}, where the mount writes a file | it is outside the mount root {:?}, and Periphery writes a file target only as a regular file and removes nothing there that is not a mount's own: replace it with a regular file, or remove it, then restart Periphery",
        self.path,
        self.root
      )
      .context(Unrecoverable),
    )
  }

  /// Clears an entry of the wrong kind at the target: a directory
  /// where a file goes (`want_dir` false), or a file where a
  /// directory goes. Below the root, a symlink or special file
  /// there is in the way of either. See [Target::remove_in_the_way].
  pub(crate) fn clear_conflict(
    &self,
    want_dir: bool,
  ) -> anyhow::Result<()> {
    let kind = self.kind().with_context(|| {
      format!("Failed to read metadata of {:?}", self.path)
    })?;
    if self.in_the_way(kind, want_dir) {
      self.remove_in_the_way()?;
    }
    Ok(())
  }

  /// Makes the target a directory: created when missing, an entry
  /// of another kind in its place cleared (see
  /// [Target::clear_conflict]), and a dead FUSE mount there
  /// detached. Returns whether it was created, so is empty.
  pub(crate) fn ensure_dir(&self) -> anyhow::Result<bool> {
    let kind = match self.kind() {
      Ok(kind) => kind,
      Err(_) => {
        // A dead FUSE mount left by an unclean exit fails every
        // lookup (ENOTCONN): detached the way FuseFs::mount cleans
        // up stale mounts, then looked at again.
        crate::filesystem::fuse::unmount::detach_stale(&self.path);
        self.kind().with_context(|| {
          format!(
            "Failed to read metadata of mountpoint {:?}",
            self.path
          )
        })?
      }
    };
    match kind {
      Some(Kind::Dir) => return Ok(false),
      kind if self.in_the_way(kind, true) => {
        self.remove_in_the_way()?
      }
      _ => {}
    }
    if self.below_root {
      self.parent.mkdir(&self.name, DIR_MODE)
    } else {
      std::fs::create_dir_all(&self.path)
    }
    .with_context(|| {
      format!("Failed to create mountpoint directory {:?}", self.path)
    })?;
    Ok(true)
  }

  fn in_the_way(&self, kind: Option<Kind>, want_dir: bool) -> bool {
    match kind {
      None => false,
      // Below the root: left by an earlier configuration.
      Some(Kind::Other) if self.below_root => true,
      Some(kind) => (kind == Kind::Dir) != want_dir,
    }
  }

  /// Removes what is at the target, in the way of the mount. Only
  /// below the root, as that tree is periphery's and holds nothing
  /// but synced copies. Anywhere else, it is an error.
  fn remove_in_the_way(&self) -> anyhow::Result<()> {
    if !self.below_root {
      return Err(anyhow::anyhow!(
        "{:?} is in the way of the mount target and outside the mount root {:?} | refusing to remove it, please move it out of the way",
        self.path,
        self.root
      ));
    }
    warn!(
      "Removing {:?} left by an earlier configuration, it is in the way of the mount target",
      self.path
    );
    // Through descriptors, not std's remove_dir_all, which recurses
    // once per level: the old mount's user may have left a chain
    // deep enough to overflow the stack (see MAX_DEPTH).
    self
      .parent
      .remove_all(&self.name)
      .with_context(|| format!("Failed to remove {:?}", self.path))
  }
}

/// Enters the directory `name` of `dir` (at `at`) on the way to
/// `target` below the root, never through a symlink, once [trust]
/// says it may be. With `create`, it is made first when missing, or
/// when an entry of another kind (left by an earlier configuration)
/// is in its place.
fn enter(
  dir: &Dir,
  name: &OsStr,
  at: &Path,
  target: &Path,
  create: bool,
  own_uid: u32,
) -> anyhow::Result<Dir> {
  match dir.kind(name) {
    Ok(Kind::Dir) => {}
    Ok(_) if create => {
      warn!(
        "Removing {at:?} left by an earlier configuration, it is in the way of the mount target {target:?}"
      );
      dir
        .unlink(name)
        .with_context(|| format!("Failed to remove {at:?}"))?;
      mkdir(dir, name, at)?;
    }
    Ok(_) => {
      return Err(io::Error::from_raw_os_error(libc::ENOTDIR))
        .with_context(|| {
          format!(
            "{at:?}, on the way to the mount target {target:?}, is not a directory"
          )
        });
    }
    Err(e) if e.kind() == io::ErrorKind::NotFound && create => {
      mkdir(dir, name, at)?
    }
    Err(e) => {
      return Err(e).with_context(|| {
        format!("Failed to read metadata of {at:?}")
      });
    }
  }
  let entered = dir
    .open_dir(Path::new(name))
    .with_context(|| format!("Failed to open directory {at:?}"))?;
  trust(&entered, at, target, own_uid)?;
  Ok(entered)
}

/// Creates the directory `name` (at `at`) in `dir`. One already
/// there is another mount creating the same directory at the same
/// time: fine, the caller looks at what it is next.
fn mkdir(dir: &Dir, name: &OsStr, at: &Path) -> anyhow::Result<()> {
  match dir.mkdir(name, DIR_MODE) {
    Err(e) if e.kind() != io::ErrorKind::AlreadyExists => Err(e)
      .with_context(|| format!("Failed to create directory {at:?}")),
    _ => Ok(()),
  }
}

/// Refuses a directory on the way to a target below the root
/// (`dir`, at `at`) that someone other than root and this periphery
/// (`own_uid`) could change. Owned by another user, it is most
/// likely what an earlier configuration left of a mount's own
/// directory, owned by that mount's `uid=`, who could put a
/// directory of their own where the target goes. Group or other
/// write permission on periphery's own directory (created under a
/// permissive umask by an earlier version) is taken off instead.
fn trust(
  dir: &Dir,
  at: &Path,
  target: &Path,
  own_uid: u32,
) -> anyhow::Result<()> {
  let metadata = dir
    .as_file()
    .metadata()
    .with_context(|| format!("Failed to read metadata of {at:?}"))?;
  let (owner, mode) = (metadata.uid(), metadata.mode() & 0o7777);
  if owner != own_uid && owner != 0 {
    return Err(
      anyhow::anyhow!(
        "Refusing to reach the mount target {target:?} through {at:?}, which is owned by uid {owner}: that user could redirect the mount | below the mount root, only directories owned by root or this periphery (uid {own_uid}) are traversed. It is likely left by an earlier configuration: remove it (or chown it to uid {own_uid}), then restart periphery"
      )
      .context(Unrecoverable),
    );
  }
  if mode & 0o022 == 0 {
    return Ok(());
  }
  if owner != own_uid {
    return Err(
      anyhow::anyhow!(
        "Refusing to reach the mount target {target:?} through {at:?}, which other users may write to (mode {mode:04o}) | below the mount root, only directories nobody but root and this periphery can change are traversed: chmod go-w it, then restart periphery"
      )
      .context(Unrecoverable),
    );
  }
  warn!(
    "Taking group / other write permission off {at:?} (mode {mode:04o}) | below the mount root, only periphery may change the directories on the way to a mount"
  );
  dir
    .as_file()
    .set_permissions(Permissions::from_mode(mode & !0o022))
    .with_context(|| format!("Failed to set permissions of {at:?}"))
}

/// The user periphery runs as, which owns what it creates.
fn own_uid() -> u32 {
  unsafe { libc::geteuid() }
}

/// Gets the directories on the way to a target that is not in the
/// mount root (`mountpoint`) which a user other than root and this
/// periphery can change, each with the cause: a different owner, or
/// write permission for the group or for each user (`/dev/shm` and
/// `/tmp` too: their sticky bit keeps the entries of a user, but a
/// different user makes a name there first).
///
/// Outside the root the path is the operator's, and periphery does
/// not refuse it. But such a user can make the target, or a
/// directory on the way, before periphery does, or put a symbolic
/// link in their place. Periphery then writes the secrets of the
/// mount where that user wants them, and changes the owner of what
/// is there. The start of periphery warns for each such directory.
///
/// The directories are the parent of the target and each directory
/// above it: as the path names them, and as they are with each
/// symbolic link resolved. A directory that is not there is not
/// examined: one above it is. Each directory is in the result one
/// time, the nearest first.
pub(crate) fn changeable_by_others(
  mountpoint: &Path,
) -> Vec<(PathBuf, String)> {
  let Some(parent) = mountpoint.parent() else {
    return Vec::new();
  };
  let periphery = own_uid();
  let resolved = parent
    .ancestors()
    .find_map(|dir| std::fs::canonicalize(dir).ok())
    .map(|dir| dir.ancestors().map(Path::to_path_buf).collect())
    .unwrap_or_else(Vec::new);
  let mut seen = std::collections::HashSet::new();
  let mut found = Vec::new();
  for dir in parent.ancestors().map(Path::to_path_buf).chain(resolved)
  {
    let Ok(metadata) = std::fs::metadata(&dir) else {
      continue;
    };
    if !metadata.is_dir()
      || !seen.insert((metadata.dev(), metadata.ino()))
    {
      continue;
    }
    let (owner, mode) = (metadata.uid(), metadata.mode() & 0o7777);
    let cause = if owner != 0 && owner != periphery {
      format!("owned by uid {owner}")
    } else if mode & 0o002 != 0 {
      format!("writable by each user, mode {mode:04o}")
    } else if mode & 0o020 != 0 {
      format!("writable by its group, mode {mode:04o}")
    } else {
      continue;
    };
    found.push((dir, cause));
  }
  found
}

/// Truncates every regular file under `dir` (the directory a mount
/// reached, described as `desc`) to zero length, recursing into
/// folders. Symlinks and special files are removed, they cannot
/// hold synced contents and are not preserved by sync anyway. The
/// walk goes through directory descriptors, so a symlink planted in
/// the tree is never followed out of it, and stops at [MAX_DEPTH]:
/// nothing is synced deeper.
///
/// Best effort: an entry that fails is warned about and the walk
/// goes on, so every other file is still cleared (one gone by then
/// needs no clearing); the failures make the error.
///
/// `held` is set when a file the walk emptied held contents, also
/// when another entry failed: a target of empty files (a mount
/// which never synced, or one the shutdown cleared) loses nothing,
/// which a revocation clear tells the change hooks from one it
/// emptied (see [crate::mount::Revocation]).
pub(crate) fn truncate_files(
  dir: &Dir,
  desc: &Path,
  held: &mut bool,
) -> anyhow::Result<()> {
  match truncate_all(dir, desc, 1, held) {
    0 => Ok(()),
    failed => Err(anyhow::anyhow!(
      "{failed} entries could not be cleared (see the warnings above)"
    )),
  }
}

/// [truncate_files] of `dir`, whose entries are `depth` levels
/// below the walk's start (described as `desc`). Returns how many
/// entries failed, each warned about.
fn truncate_all(
  dir: &Dir,
  desc: &Path,
  depth: usize,
  held: &mut bool,
) -> usize {
  let entries = match dir.entries() {
    Ok(entries) => entries,
    Err(e) => {
      warn!("Failed to read directory {desc:?} | {e}");
      return 1;
    }
  };
  let mut failed = 0;
  // Unprivileged, unlinking from a read-only directory (an ro
  // mount) needs its write bit: lifted on the first removal, put
  // back at the end.
  let mut hold = None;
  for name in entries {
    let path = desc.join(&name);
    let result = match dir.kind(&name) {
      Ok(Kind::Dir) if depth >= MAX_DEPTH => {
        warn!(
          "Not clearing below {path:?}: nested deeper than {MAX_DEPTH} directories, where nothing is synced"
        );
        Ok(())
      }
      Ok(Kind::Dir) => match dir.open_dir(Path::new(&name)) {
        Ok(child) => {
          failed += truncate_all(&child, &path, depth + 1, held);
          Ok(())
        }
        Err(e) => Err(anyhow::Error::from(e)),
      },
      Ok(Kind::File) => {
        truncate_file(dir, &name).map(|was_held| *held |= was_held)
      }
      Ok(Kind::Other) => {
        if hold.is_none() {
          hold = dir.hold_writable().map(Some).unwrap_or_else(|e| {
            warn!("Failed to make {desc:?} writable | {e}");
            None
          });
        }
        dir.unlink(&name).map_err(Into::into)
      }
      Err(e) => Err(e.into()),
    };
    match result {
      Ok(()) => {}
      // Gone since the listing: nothing left to clear.
      Err(e)
        if e.downcast_ref::<std::io::Error>().is_some_and(|e| {
          e.kind() == std::io::ErrorKind::NotFound
        }) => {}
      Err(e) => {
        warn!("Failed to clear {path:?} | {e:#}");
        failed += 1;
      }
    }
  }
  if let Some(hold) = hold
    && let Err(e) = hold.release()
  {
    warn!("Failed to put back the mode of {desc:?} | {e}");
    failed += 1;
  }
  failed
}

/// Tells if a clear can change the target in (or at) `dir`: only a
/// target on a tmpfs has the contents of a mount. A directory on a
/// disk is one that never had them, or the one that the tmpfs of a
/// mount was on top of before an unmount: a clear must not change
/// it. The clears of the environment mounts and of the tmpfs
/// filesystem mounts use this one rule. `tag` starts the log lines
/// (`[ENV]`, `[TMPFS]`).
pub(crate) fn clears(
  dir: &Dir,
  mountpoint: &Path,
  tag: &str,
) -> bool {
  match on_tmpfs(dir.as_file()) {
    Ok(true) => true,
    Ok(false) => {
      debug!(
        "{tag} {mountpoint:?} is not on a tmpfs, nothing to clear"
      );
      false
    }
    Err(e) => {
      warn!(
        "{tag} Failed to check whether {mountpoint:?} is on a tmpfs, not clearing | {e}"
      );
      false
    }
  }
}

/// Whether the open file or directory is RAM backed: a tmpfs of its
/// own, or inside one (eg. under /run or /dev/shm).
pub(crate) fn on_tmpfs(file: &File) -> io::Result<bool> {
  let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
  if unsafe { libc::fstatfs(file.as_raw_fd(), &mut stat) } != 0 {
    return Err(io::Error::last_os_error());
  }
  Ok(stat.f_type as i64 == TMPFS_MAGIC)
}

/// Mounts a fresh tmpfs (`source` in the mount table, options
/// `data`) over the directory `dir`, through its descriptor:
/// `/proc/self/fd/<n>` names to mount(2) exactly the directory
/// resolved, never a path looked up again. The descriptor still
/// names the directory underneath afterwards; the new tmpfs is
/// reached through the directory's name in its parent.
pub(crate) fn mount_tmpfs(
  dir: &Dir,
  source: &CStr,
  data: &CStr,
) -> io::Result<()> {
  let target = CString::new(format!(
    "/proc/self/fd/{}",
    dir.as_file().as_raw_fd()
  ))
  .expect("a descriptor path contains no null byte");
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
    return Err(io::Error::last_os_error());
  }
  Ok(())
}

/// Whether a mount reaches other mount namespaces (see [reach]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Reach {
  /// It propagates to its peers, in other mount namespaces
  /// (`shared:` in mountinfo). A mount made under a shared one is.
  pub(crate) shared: bool,
  /// Its parent mount is a directory bound in from elsewhere (its
  /// root is not its filesystem's own): whoever else binds that
  /// directory (the host, another container) sees what is under
  /// this mount unless it propagates.
  pub(crate) parent_bound: bool,
}

/// How the mount `dir` is the root of reaches other mount
/// namespaces, from `/proc/self/mountinfo`. `None` when it cannot
/// be told (no /proc).
pub(crate) fn reach(dir: &Dir) -> Option<Reach> {
  let fdinfo = std::fs::read_to_string(format!(
    "/proc/self/fdinfo/{}",
    dir.as_file().as_raw_fd()
  ))
  .ok()?;
  let id = fdinfo
    .lines()
    .find_map(|line| line.strip_prefix("mnt_id:"))?
    .trim()
    .parse()
    .ok()?;
  let mountinfo =
    std::fs::read_to_string("/proc/self/mountinfo").ok()?;
  reach_in(&mountinfo, id)
}

/// [reach] of the mount `id` in `mountinfo`: lines of `id parent
/// major:minor root mountpoint options [optional fields...] -
/// fstype source super_options`.
fn reach_in(mountinfo: &str, id: u64) -> Option<Reach> {
  let entry = |id: u64| {
    mountinfo
      .lines()
      .map(|line| line.split(' ').collect::<Vec<_>>())
      .find(|fields| {
        fields.first().and_then(|field| field.parse::<u64>().ok())
          == Some(id)
      })
  };
  let own = entry(id)?;
  let parent = own.get(1)?.parse::<u64>().ok()?;
  let shared = own
    .iter()
    .skip(6)
    .take_while(|field| **field != "-")
    .any(|field| field.starts_with("shared:"));
  let parent_bound = entry(parent)
    .and_then(|fields| fields.get(3).map(|root| *root != "/"))
    .unwrap_or(false);
  Some(Reach {
    shared,
    parent_bound,
  })
}

/// Detaches the mount `dir` is the root of (lazily: the descriptor
/// itself holds it), through its descriptor.
pub(crate) fn unmount(dir: &Dir) -> io::Result<()> {
  let target = CString::new(format!(
    "/proc/self/fd/{}",
    dir.as_file().as_raw_fd()
  ))
  .expect("a descriptor path contains no null byte");
  if unsafe { libc::umount2(target.as_ptr(), libc::MNT_DETACH) } != 0
  {
    return Err(io::Error::last_os_error());
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  fn temp_root(name: &str) -> PathBuf {
    crate::tests::util::temp_root(&format!("target-{name}"))
  }

  /// The test user owns everything a test creates: as periphery it
  /// trusts it, as anyone else not.
  fn me() -> u32 {
    own_uid()
  }

  /// A symlink anywhere below the mount root, on the way to a
  /// target or at the target itself, is never followed: resolving
  /// stops at it, and ensuring removes it (the tree below the root
  /// is periphery's) and makes a real directory in its place.
  /// Nothing outside the root is touched either way.
  #[test]
  fn symlinks_below_the_root_are_never_followed() {
    let base = temp_root("symlinks");
    let root = base.join("root");
    let outside = base.join("outside");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("keep"), "keep").unwrap();
    let untouched = || {
      let mut entries = std::fs::read_dir(&outside)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<Vec<_>>();
      entries.sort();
      assert_eq!(entries, [OsString::from("keep")]);
      assert_eq!(
        std::fs::read(outside.join("keep")).unwrap(),
        b"keep"
      );
    };

    // On the way: <root>/app is a link to a directory outside.
    std::os::unix::fs::symlink(&outside, root.join("app")).unwrap();
    let target = root.join("app/prod");
    let err = Target::resolve(&target, &root).err().unwrap();
    assert!(
      format!("{err:#}").contains("not a directory"),
      "{err:#}"
    );
    untouched();
    let reached = Target::ensure(&target, &root).unwrap();
    assert!(reached.below_root());
    assert!(root.join("app").symlink_metadata().unwrap().is_dir());
    assert!(reached.ensure_dir().unwrap());
    assert!(root.join("app/prod").is_dir());
    untouched();

    // At the target: <root>/app/prod is a link to it.
    std::fs::remove_dir(root.join("app/prod")).unwrap();
    std::os::unix::fs::symlink(&outside, root.join("app/prod"))
      .unwrap();
    let reached = Target::resolve(&target, &root).unwrap();
    assert_eq!(reached.kind().unwrap(), Some(Kind::Other));
    assert!(reached.open_dir().is_err());
    assert!(reached.ensure_dir().unwrap());
    assert!(
      root.join("app/prod").symlink_metadata().unwrap().is_dir()
    );
    untouched();

    // At a file target: <root>/app/.env is a link to a file.
    std::os::unix::fs::symlink(
      outside.join("keep"),
      root.join("app/.env"),
    )
    .unwrap();
    let reached =
      Target::ensure(&root.join("app/.env"), &root).unwrap();
    reached.clear_conflict(false).unwrap();
    assert_eq!(reached.kind().unwrap(), None);
    untouched();

    std::fs::remove_dir_all(&base).unwrap();
  }

  /// The finding this guards: a directory below the root left by an
  /// earlier configuration (a tmpfs mount's directory, owned by its
  /// `uid=`), whose owner put a symlink where a new target's path
  /// continues (`ln -s /usr/local/bin <root>/app/prod`). Periphery
  /// (here: a uid other than the test user's) refuses to go through
  /// a directory someone else owns, for good, without looking
  /// inside: nothing outside the root is touched, and the link is
  /// left alone.
  #[test]
  fn directories_others_own_are_never_traversed() {
    if me() == 0 {
      // Root trusts everything root owns.
      return;
    }
    let base = temp_root("foreign");
    let root = base.join("root");
    let outside = base.join("outside");
    std::fs::create_dir_all(root.join("app")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("tool"), "#!/bin/sh").unwrap();
    std::os::unix::fs::symlink(&outside, root.join("app/prod"))
      .unwrap();

    let periphery = me() + 1;
    for create in [false, true] {
      let err = Target::reach(
        &root.join("app/prod"),
        &root,
        create,
        periphery,
      )
      .err()
      .unwrap();
      assert!(err.downcast_ref::<Unrecoverable>().is_some());
      let message = format!("{err:#}");
      assert!(message.contains(&format!("{:?}", root.join("app"))));
      assert!(message.contains(&format!("owned by uid {}", me())));
    }
    // The same for a target further down, and for a file target.
    for target in ["app/prod/deeper", "app/prod/.env", "app/.env"] {
      assert!(
        Target::reach(&root.join(target), &root, true, periphery)
          .is_err(),
        "{target}"
      );
    }
    assert!(
      root
        .join("app/prod")
        .symlink_metadata()
        .unwrap()
        .is_symlink()
    );
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 1);

    // The target itself may be the mount user's (its directory
    // is theirs by design), and the root is the operator's.
    let reached =
      Target::reach(&root.join("app"), &root, false, periphery)
        .unwrap();
    assert_eq!(reached.kind().unwrap(), Some(Kind::Dir));
    // And periphery's own directories are trusted.
    assert!(
      Target::reach(&root.join("app/prod"), &root, false, me())
        .is_ok()
    );

    std::fs::remove_dir_all(&base).unwrap();
  }

  /// A directory on the way that other users may write to lets them
  /// swap the target for one of their own: periphery takes group /
  /// other write off its own (anyone else's is refused before that,
  /// see directories_others_own_are_never_traversed).
  #[test]
  fn writable_directories_of_periphery_on_the_way_are_closed() {
    if me() == 0 {
      return;
    }
    let root = temp_root("writable");
    std::fs::create_dir(root.join("app")).unwrap();
    let mode = |path: &Path| {
      std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
    };
    std::fs::set_permissions(
      root.join("app"),
      Permissions::from_mode(0o777),
    )
    .unwrap();
    Target::ensure(&root.join("app/prod/.env"), &root).unwrap();
    assert_eq!(mode(&root.join("app")), 0o755);
    // Directories created on the way are periphery's alone.
    assert_eq!(mode(&root.join("app/prod")) & 0o022, 0);

    std::fs::remove_dir_all(&root).unwrap();
  }

  /// A file target outside the mount root is a regular file or
  /// nothing. A symbolic link (also one with no file at its end), a
  /// special file or a directory there is the operator's: refused
  /// for good, with the correction, and left as it is. Below the
  /// root such an entry is not refused here: the ensure removes it.
  #[test]
  fn a_file_target_outside_the_root_is_a_regular_file_or_nothing() {
    let base = temp_root("file-slot");
    let root = base.join("root");
    let outside = base.join("outside");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("theirs.env"), "THEIRS=1\n").unwrap();
    let reach = |path: &Path| Target::ensure(path, &root).unwrap();
    let refused = |path: &Path| {
      reach(path).refuse_other_than_a_file().err().map(|e| {
        assert!(e.downcast_ref::<Unrecoverable>().is_some(), "{e:#}");
        format!("{e:#}")
      })
    };

    // A regular file, and nothing.
    assert_eq!(refused(&outside.join("theirs.env")), None);
    assert_eq!(refused(&outside.join("missing.env")), None);
    // A symbolic link, to a file or to nothing.
    std::os::unix::fs::symlink(
      outside.join("theirs.env"),
      outside.join("link.env"),
    )
    .unwrap();
    std::os::unix::fs::symlink(
      outside.join("gone"),
      outside.join("dangling.env"),
    )
    .unwrap();
    for link in ["link.env", "dangling.env"] {
      let why = refused(&outside.join(link)).unwrap();
      assert!(
        why.contains("is a symbolic link or a special file")
          && why.contains("then restart Periphery"),
        "{why}"
      );
      assert!(
        outside.join(link).symlink_metadata().unwrap().is_symlink()
      );
    }
    // A special file.
    let fifo = CString::new(
      outside
        .join("fifo.env")
        .into_os_string()
        .into_encoded_bytes(),
    )
    .unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    assert!(
      refused(&outside.join("fifo.env"))
        .unwrap()
        .contains("a symbolic link or a special file")
    );
    // A directory.
    std::fs::create_dir(outside.join("dir.env")).unwrap();
    assert!(
      refused(&outside.join("dir.env"))
        .unwrap()
        .contains("is a directory, where the mount writes a file")
    );
    assert_eq!(
      std::fs::read(outside.join("theirs.env")).unwrap(),
      b"THEIRS=1\n"
    );

    // Below the root: not refused, and the ensure removes it.
    std::os::unix::fs::symlink(
      outside.join("theirs.env"),
      root.join("app.env"),
    )
    .unwrap();
    let below = reach(&root.join("app.env"));
    below.refuse_other_than_a_file().unwrap();
    below.clear_conflict(false).unwrap();
    assert!(root.join("app.env").symlink_metadata().is_err());
    assert_eq!(
      std::fs::read(outside.join("theirs.env")).unwrap(),
      b"THEIRS=1\n"
    );

    std::fs::remove_dir_all(&base).unwrap();
  }

  /// Outside the mount root the mountpoint is the operator's: the
  /// path to it is resolved normally, a symlink on it included.
  #[test]
  fn outside_the_root_the_path_is_resolved_normally() {
    let base = temp_root("outside");
    let root = base.join("root");
    let real = base.join("real");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(real.join("secrets")).unwrap();
    std::os::unix::fs::symlink(&real, base.join("link")).unwrap();
    let target = base.join("link/secrets");
    let reached = Target::resolve(&target, &root).unwrap();
    assert!(!reached.below_root());
    assert_eq!(reached.kind().unwrap(), Some(Kind::Dir));
    reached.open_dir().unwrap();
    assert!(!reached.ensure_dir().unwrap());

    // Something in the way there is not periphery's to remove.
    std::fs::write(base.join("file"), "keep").unwrap();
    let reached = Target::ensure(&base.join("file"), &root).unwrap();
    let err = reached.ensure_dir().unwrap_err();
    assert!(err.to_string().contains("refusing to remove"), "{err}");
    assert_eq!(std::fs::read(base.join("file")).unwrap(), b"keep");

    std::fs::remove_dir_all(&base).unwrap();
  }

  /// Root only: the leftover directory really owned by another
  /// user (nobody), with the symlink inside it. A user namespace
  /// (`unshare -r`) maps no other uid to chown it to.
  #[test]
  #[ignore]
  fn a_leftover_directory_of_another_user_is_refused() {
    let base = temp_root("leftover");
    let root = base.join("root");
    let outside = base.join("outside");
    std::fs::create_dir_all(root.join("app")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, root.join("app/prod"))
      .unwrap();
    std::os::unix::fs::chown(root.join("app"), Some(65534), None)
      .unwrap();
    let err =
      Target::ensure(&root.join("app/prod"), &root).err().unwrap();
    assert!(err.downcast_ref::<Unrecoverable>().is_some());
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
    std::fs::remove_dir_all(&base).unwrap();
  }
  /// One entry failing (here a directory the walk cannot open)
  /// used to stop the whole shutdown clear, leaving every file the
  /// walk had not reached yet with its contents in RAM. Each
  /// failure is reported, and the walk goes on.
  #[test]
  fn clearing_goes_on_past_failing_entries() {
    // Root opens a directory whatever its mode.
    if unsafe { libc::geteuid() } == 0 {
      return;
    }
    let root = crate::tests::util::temp_root("clear-partial");
    std::fs::create_dir(root.join("sub")).unwrap();
    // Around the failing directory in any listing order.
    std::fs::write(root.join("sub/before.txt"), "secret").unwrap();
    std::fs::create_dir(root.join("sub/locked")).unwrap();
    std::fs::write(root.join("sub/locked/inner.txt"), "secret")
      .unwrap();
    std::fs::write(root.join("sub/after.txt"), "secret").unwrap();
    std::fs::write(root.join("top.txt"), "secret").unwrap();
    let mode = |path: &str, mode| {
      std::fs::set_permissions(
        root.join(path),
        std::fs::Permissions::from_mode(mode),
      )
      .unwrap()
    };
    mode("sub/locked", 0o000);

    let mut held = false;
    let e =
      truncate_files(&Dir::open(&root).unwrap(), &root, &mut held)
        .unwrap_err();
    assert!(
      format!("{e:#}").contains("could not be cleared"),
      "{e:#}"
    );
    for file in ["sub/before.txt", "sub/after.txt", "top.txt"] {
      assert_eq!(
        std::fs::read(root.join(file)).unwrap(),
        b"",
        "{file}"
      );
    }
    // What the walk emptied held contents, failure or not. The
    // emptied files hold none now: a second walk finds nothing to
    // take (and fails at the same directory).
    assert!(held);
    let mut held = false;
    truncate_files(&Dir::open(&root).unwrap(), &root, &mut held)
      .unwrap_err();
    assert!(!held);

    mode("sub/locked", 0o755);
    std::fs::remove_dir_all(&root).unwrap();
  }

  /// A mount propagates when it is shared; a private one under a
  /// directory bound in from elsewhere is what a container mounting
  /// a tmpfs into a plain bind mount gets.
  #[test]
  fn mountinfo_tells_how_far_a_mount_reaches() {
    let mountinfo = "\
22 1 259:3 / / rw,relatime shared:1 - ext4 /dev/root rw
28 22 0:25 / /run rw,nosuid shared:5 - tmpfs tmpfs rw
40 22 259:3 /srv/cicada /srv/cicada rw,relatime - ext4 /dev/root rw
41 40 0:50 / /srv/cicada/app rw,nosuid,nodev - tmpfs app rw,mode=700
42 28 0:51 / /run/cicada/app rw,nosuid,nodev shared:7 - tmpfs app rw
43 22 0:52 / /data rw master:3 - tmpfs data rw
44 43 0:53 / /data/app rw - tmpfs app rw
";
    // In a plain (private) bind: stays in this namespace.
    assert_eq!(
      reach_in(mountinfo, 41),
      Some(Reach {
        shared: false,
        parent_bound: true
      })
    );
    // Under a shared tmpfs: propagates.
    assert_eq!(
      reach_in(mountinfo, 42),
      Some(Reach {
        shared: true,
        parent_bound: false
      })
    );
    // A slave parent receives, never sends: not shared.
    assert_eq!(
      reach_in(mountinfo, 44),
      Some(Reach {
        shared: false,
        parent_bound: false
      })
    );
    assert_eq!(reach_in(mountinfo, 99), None);
  }

  /// A directory on the way to a target outside the mount root that
  /// a different user can change: writable by each user (with the
  /// sticky bit too, as `/dev/shm`), or by the group. A directory
  /// that is not there yet is not examined, the one above it is. A
  /// symbolic link on the way is resolved. Periphery's own
  /// directories with no group / other write permission are no such
  /// directory. The directories are next to the test binary, on a
  /// disk of the test user: the directories above them are the
  /// host's, and only the ones of the test are examined.
  #[test]
  fn directories_others_can_change_on_the_way_are_found() {
    let base = std::env::current_exe()
      .unwrap()
      .parent()
      .unwrap()
      .join(format!("cicada-open-dirs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    // Each mode is set: the umask of the test user can leave the
    // group write bit.
    std::fs::create_dir(&base).unwrap();
    std::fs::set_permissions(&base, Permissions::from_mode(0o755))
      .unwrap();
    let dir = |name: &str, mode: u32| {
      let path = base.join(name);
      std::fs::create_dir_all(&path).unwrap();
      std::fs::set_permissions(&path, Permissions::from_mode(mode))
        .unwrap();
      path
    };
    let open = dir("open", 0o777);
    let sticky = dir("sticky", 0o1777);
    let group = dir("group", 0o775);
    let closed = dir("closed", 0o755);
    std::os::unix::fs::symlink(&open, base.join("link")).unwrap();
    let found = |target: &str| {
      changeable_by_others(&base.join(target))
        .into_iter()
        .filter(|(dir, _)| dir.starts_with(&base))
        .map(|(dir, cause)| {
          (dir.strip_prefix(&base).unwrap().to_path_buf(), cause)
        })
        .collect::<Vec<_>>()
    };
    let one = |dir: &str, cause: &str| {
      vec![(PathBuf::from(dir), cause.to_string())]
    };

    assert_eq!(
      found("open/app.env"),
      one("open", "writable by each user, mode 0777")
    );
    assert_eq!(
      found("sticky/secrets"),
      one("sticky", "writable by each user, mode 1777")
    );
    assert_eq!(
      found("group/app.env"),
      one("group", "writable by its group, mode 0775")
    );
    assert_eq!(found("closed/app.env"), vec![]);
    // Not there yet: the directory above it.
    assert_eq!(
      found("open/app/prod/.env"),
      one("open", "writable by each user, mode 0777")
    );
    assert_eq!(found("closed/app/prod/.env"), vec![]);
    // Through a symbolic link, as it is resolved.
    assert_eq!(
      found("link/app.env"),
      one("link", "writable by each user, mode 0777")
    );
    // A closed directory below an open one: the open one is on the
    // way too.
    let below = open.join("closed");
    std::fs::create_dir(&below).unwrap();
    std::fs::set_permissions(&below, Permissions::from_mode(0o755))
      .unwrap();
    assert_eq!(
      found("open/closed/app.env"),
      one("open", "writable by each user, mode 0777")
    );
    drop((sticky, group, closed));

    std::fs::remove_dir_all(&base).unwrap();
  }
}
