//! Symlink-safe filesystem primitives for everything periphery
//! writes into a mount: tmpfs filesystem mounts (their sync, and
//! the shutdown clear) and environment mounts.
//!
//! Periphery usually runs as root while the mount tree is owned by
//! the mount uid, so anything it does *by path* is a race a mount
//! user can win: swap a file — or any directory above it — for a
//! symlink between the check and the use, and root follows the
//! link out of the mount, overwriting, chowning, chmodding or
//! reading whatever it points at (`/etc/shadow`, a sibling mount's
//! secrets). Everything here resolves paths one component at a
//! time relative to an open directory ([Dir]) with `O_NOFOLLOW` at
//! every step, and then acts on the file descriptor, never on the
//! name again. Relative paths are validated to plain components
//! (no `..`, no root), so nothing can address outside the anchor
//! directory either.

use std::{
  collections::{HashMap, hash_map::Entry},
  ffi::{CStr, CString, OsStr, OsString},
  fs::{File, Permissions},
  io::{self, Read as _, Seek as _, SeekFrom, Write as _},
  os::{
    fd::{AsRawFd as _, FromRawFd as _, IntoRawFd as _},
    unix::{
      ffi::{OsStrExt as _, OsStringExt as _},
      fs::{MetadataExt as _, PermissionsExt as _},
    },
  },
  path::{Component, Path},
  sync::{RwLock, RwLockReadGuard, RwLockWriteGuard},
};

use anyhow::Context as _;

use crate::filesystem::{NAME_MAX, Unrecoverable};

/// The lock that keeps the contents of a file stable for a reader.
/// A function that rewrites a file or truncates it holds this lock
/// for write ([contents_change]). [read_file_whole] holds it for
/// read. As a result, that reader gets the full contents from
/// before the write or from after the write, and not a part of
/// them.
static CONTENTS: RwLock<()> = RwLock::new(());

/// Holds [CONTENTS] for write while a function rewrites a file or
/// truncates it. If a thread stops while it holds the lock, the
/// lock has no incorrect state, because the lock contains no data.
fn contents_change() -> RwLockWriteGuard<'static, ()> {
  CONTENTS
    .write()
    .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Holds [CONTENTS] for read. Refer to [contents_change].
fn contents_stable() -> RwLockReadGuard<'static, ()> {
  CONTENTS
    .read()
    .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Prefix of the temporary names used while moving entries: a
/// tmpfs sync's moves, and the directories [Dir::remove_all] moves
/// up. Never pushed, see `tmpfs::sync::is_move_tmp`.
pub(crate) const MOVE_TMP_PREFIX: &str = ".cicada-move-";

/// Flags every open here carries: never follow a symlink at the
/// final component, never leak the fd into a child, and never wait:
/// a FIFO the mount user swaps in for a file (between a walk's kind
/// check and its open) would block the open until its other end
/// opens, hanging the sync or the shutdown clear. Regular files
/// and directories ignore the flag.
const BASE_FLAGS: i32 =
  libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;

/// How many directory levels below a mount periphery walks, syncs
/// and writes. Configuration is never nested this deep (paths that
/// deep are near PATH_MAX already, and Core's own walk of a remote
/// Cicada tree stops at the same depth), but a mount user makes a
/// chain of any depth in seconds (`mkdir d && cd d` in a loop).
/// Every walk of the local tree is bounded by it, in stack and in
/// descriptors held (one per level): one recursing all the way
/// down overflows a mount thread's stack, aborting the agent.
pub(crate) const MAX_DEPTH: usize = 256;

/// An open directory: the anchor every relative operation resolves
/// against.
pub(crate) struct Dir(File);

/// What an entry is, without following symlinks: a symlink (or
/// device, socket, ...) is `Other`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
  Dir,
  File,
  Other,
}

/// What [Dir::stat] found: the entry's kind and, for a regular
/// file, its size in bytes (0 for anything else).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Stat {
  pub(crate) kind: Kind,
  pub(crate) size: u64,
}

fn cstr(name: &OsStr) -> io::Result<CString> {
  CString::new(name.as_bytes()).map_err(|_| {
    io::Error::new(
      io::ErrorKind::InvalidInput,
      "path contains a null byte",
    )
  })
}

/// A relative path may only step *down*: plain components, nothing
/// else. Returns them in order.
fn components(rel: &Path) -> io::Result<Vec<&OsStr>> {
  rel
    .components()
    .map(|component| match component {
      Component::Normal(name) => Ok(name),
      other => Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("path component {other:?} is not allowed in {rel:?}"),
      )),
    })
    .collect()
}

/// Whether the error says the final component is a symlink.
pub(crate) fn is_symlink_error(e: &io::Error) -> bool {
  e.raw_os_error() == Some(libc::ELOOP)
}

/// Whether the error says the path does not lead to an entry:
/// nothing there, or a component above it is not a directory
/// (which includes a symlink the walk refused to follow).
pub(crate) fn is_absent(e: &io::Error) -> bool {
  e.kind() == io::ErrorKind::NotFound
    || is_symlink_error(e)
    || e.raw_os_error() == Some(libc::ENOTDIR)
}

fn openat(
  dir: &File,
  name: &OsStr,
  flags: i32,
  mode: u32,
) -> io::Result<File> {
  let name = cstr(name)?;
  let fd = unsafe {
    libc::openat(
      dir.as_raw_fd(),
      name.as_ptr(),
      flags | BASE_FLAGS,
      mode as libc::c_uint,
    )
  };
  if fd < 0 {
    return Err(io::Error::last_os_error());
  }
  Ok(unsafe { File::from_raw_fd(fd) })
}

fn check(result: libc::c_int) -> io::Result<()> {
  if result < 0 {
    Err(io::Error::last_os_error())
  } else {
    Ok(())
  }
}

/// Whether this process bypasses file modes (effective uid 0).
pub(crate) fn is_root() -> bool {
  unsafe { libc::geteuid() == 0 }
}

impl Dir {
  /// Opens `path` as a directory, resolved normally: the mount
  /// root, or a mountpoint outside it, both the operator's (and so
  /// may legitimately go through a symlink). Below the root a
  /// target is reached from the root without following any, see
  /// [crate::filesystem::target]; everything below a mount's own
  /// directory is resolved relative to it, see the module docs.
  pub(crate) fn open(path: &Path) -> io::Result<Dir> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
      .read(true)
      .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
      .open(path)
      .map(Dir)
  }

  pub(crate) fn as_file(&self) -> &File {
    &self.0
  }

  /// Owner write access on this directory for an unprivileged
  /// periphery, see [WriteHold].
  pub(crate) fn hold_writable(&self) -> io::Result<WriteHold> {
    WriteHold::hold(&self.0)
  }

  /// The directory at `rel` below this one (`""` is this one),
  /// each component opened without following symlinks.
  pub(crate) fn open_dir(&self, rel: &Path) -> io::Result<Dir> {
    let mut dir = Dir(self.0.try_clone()?);
    for name in components(rel)? {
      dir = Dir(openat(
        &dir.0,
        name,
        libc::O_RDONLY | libc::O_DIRECTORY,
        0,
      )?);
    }
    Ok(dir)
  }

  /// The file at `rel` below this one, opened with `flags` (and
  /// `mode` when creating). A symlink at the final component
  /// fails with `ELOOP` (see [is_symlink_error]), one higher up
  /// with `ENOTDIR` / `ELOOP` from the directory walk.
  pub(crate) fn open_file(
    &self,
    rel: &Path,
    flags: i32,
    mode: u32,
  ) -> io::Result<File> {
    let mut names = components(rel)?;
    let Some(name) = names.pop() else {
      return Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "empty file path",
      ));
    };
    let parent =
      self.open_dir(&names.iter().collect::<std::path::PathBuf>())?;
    openat(&parent.0, name, flags, mode)
  }

  /// Creates `name` fresh (`O_EXCL`) with `mode`, for writing.
  pub(crate) fn create_new(
    &self,
    name: &OsStr,
    mode: u32,
  ) -> io::Result<File> {
    openat(
      &self.0,
      name,
      libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
      mode,
    )
  }

  /// The kind of the entry `name` (one component), symlinks not
  /// followed. `NotFound` when there is none.
  pub(crate) fn kind(&self, name: &OsStr) -> io::Result<Kind> {
    self.stat(name).map(|stat| stat.kind)
  }

  /// [Dir::kind] plus the size of a regular file: the change hooks'
  /// first-sync rule asks whether a file held contents before a
  /// pass (see [crate::hooks::SyncChanges]).
  pub(crate) fn stat(&self, name: &OsStr) -> io::Result<Stat> {
    let name = cstr(name)?;
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    check(unsafe {
      libc::fstatat(
        self.0.as_raw_fd(),
        name.as_ptr(),
        &mut stat,
        libc::AT_SYMLINK_NOFOLLOW,
      )
    })?;
    let kind = match stat.st_mode & libc::S_IFMT {
      libc::S_IFDIR => Kind::Dir,
      libc::S_IFREG => Kind::File,
      _ => Kind::Other,
    };
    let size = match kind {
      Kind::File => stat.st_size.max(0) as u64,
      Kind::Dir | Kind::Other => 0,
    };
    Ok(Stat { kind, size })
  }

  /// Whether the entry `name` is a non-empty regular file, or a
  /// directory holding one anywhere below it (walked through
  /// descriptors, symlinks never followed): what the change hooks'
  /// first-sync rule asks before an entry is removed.
  pub(crate) fn holds_contents(
    &self,
    name: &OsStr,
  ) -> io::Result<bool> {
    self.holds_contents_except(name, Path::new(name), &|_| false)
  }

  /// [Dir::holds_contents], not counting the files `skip` names:
  /// `rel` is the path of the entry `name` as `skip` knows it, and
  /// each file below is passed as `rel` joined with its path from
  /// there. Periphery's own earlier writes are left out this way.
  /// A tree nested deeper than [MAX_DEPTH] is not walked to the
  /// bottom: an error.
  pub(crate) fn holds_contents_except(
    &self,
    name: &OsStr,
    rel: &Path,
    skip: &dyn Fn(&Path) -> bool,
  ) -> io::Result<bool> {
    self.holds_contents_below(name, rel, skip, 1)
  }

  /// [Dir::holds_contents_except] of an entry `depth` levels below
  /// where the walk started.
  fn holds_contents_below(
    &self,
    name: &OsStr,
    rel: &Path,
    skip: &dyn Fn(&Path) -> bool,
    depth: usize,
  ) -> io::Result<bool> {
    let stat = self.stat(name)?;
    match stat.kind {
      Kind::File => Ok(stat.size > 0 && !skip(rel)),
      Kind::Dir if depth >= MAX_DEPTH => {
        Err(io::Error::other(format!(
          "{rel:?} is nested deeper than {MAX_DEPTH} directories"
        )))
      }
      Kind::Dir => {
        let dir = self.open_dir(Path::new(name))?;
        for entry in dir.entries()? {
          if dir.holds_contents_below(
            &entry,
            &rel.join(&entry),
            skip,
            depth + 1,
          )? {
            return Ok(true);
          }
        }
        Ok(false)
      }
      Kind::Other => Ok(false),
    }
  }

  /// The entry names of this directory (`.` and `..` excluded),
  /// read through the descriptor.
  pub(crate) fn entries(&self) -> io::Result<Vec<OsString>> {
    // fdopendir takes ownership of the descriptor: hand it a dup.
    let fd = self.0.try_clone()?.into_raw_fd();
    let dirp = unsafe { libc::fdopendir(fd) };
    if dirp.is_null() {
      let e = io::Error::last_os_error();
      unsafe { libc::close(fd) };
      return Err(e);
    }
    // The dup shares the original's offset.
    unsafe { libc::rewinddir(dirp) };
    let mut names = Vec::new();
    let result = loop {
      // readdir signals the end and an error the same way (NULL):
      // errno tells them apart, so it is cleared first.
      unsafe { *libc::__errno_location() = 0 };
      let entry = unsafe { libc::readdir(dirp) };
      if entry.is_null() {
        let e = io::Error::last_os_error();
        break match e.raw_os_error() {
          Some(0) | None => Ok(()),
          _ => Err(e),
        };
      }
      let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }
        .to_bytes();
      if name != b"." && name != b".." {
        names.push(OsStr::from_bytes(name).to_os_string());
      }
    };
    unsafe { libc::closedir(dirp) };
    result.map(|()| names)
  }

  pub(crate) fn mkdir(
    &self,
    name: &OsStr,
    mode: u32,
  ) -> io::Result<()> {
    let name = cstr(name)?;
    check(unsafe {
      libc::mkdirat(
        self.0.as_raw_fd(),
        name.as_ptr(),
        mode as libc::mode_t,
      )
    })
  }

  /// Removes the non-directory entry `name` (a symlink is removed,
  /// never followed).
  pub(crate) fn unlink(&self, name: &OsStr) -> io::Result<()> {
    let name = cstr(name)?;
    check(unsafe {
      libc::unlinkat(self.0.as_raw_fd(), name.as_ptr(), 0)
    })
  }

  fn rmdir(&self, name: &OsStr) -> io::Result<()> {
    let name = cstr(name)?;
    check(unsafe {
      libc::unlinkat(
        self.0.as_raw_fd(),
        name.as_ptr(),
        libc::AT_REMOVEDIR,
      )
    })
  }

  /// Removes the entry `name` whatever it is, recursing into a
  /// directory through its descriptor (so a subdirectory swapped
  /// for a symlink mid-way is unlinked, not descended into).
  ///
  /// Never more than [MAX_DEPTH] levels down: a directory that deep
  /// is moved up into the directory being removed (it is going
  /// away all the same) and removed from there, so a chain of any
  /// depth goes, that many levels at a time.
  pub(crate) fn remove_all(&self, name: &OsStr) -> io::Result<()> {
    if self.kind(name)? != Kind::Dir {
      return self.unlink(name);
    }
    let top = self.open_dir(Path::new(name))?;
    // Emptying a read-only directory unprivileged needs its write
    // bit; it is about to go, so nothing to put back.
    let hold = top.hold_writable()?;
    let mut pending = top.entries()?;
    let mut moved = 0;
    while let Some(entry) = pending.pop() {
      top.remove_below(&entry, &top, 2, &mut pending, &mut moved)?;
    }
    self.rmdir(name)?;
    hold.discard();
    Ok(())
  }

  /// [Dir::remove_all] of this directory's entry `name`, `depth`
  /// levels below the parent of `top`, the directory being removed,
  /// whose entries left to remove are `pending`. A directory at
  /// [MAX_DEPTH] is not entered but moved up into `top`, under a
  /// free name (counting from `moved`) added to `pending`.
  fn remove_below(
    &self,
    name: &OsStr,
    top: &Dir,
    depth: usize,
    pending: &mut Vec<OsString>,
    moved: &mut usize,
  ) -> io::Result<()> {
    match self.kind(name)? {
      Kind::Dir if depth >= MAX_DEPTH => {
        // A move's temporary name: should the removal fail half
        // way, a scan never pushes it.
        let prefix = format!("{MOVE_TMP_PREFIX}remove-");
        let to = top.free_name(&prefix, moved)?;
        // Moving a directory to another parent rewrites its `..`:
        // unprivileged, that needs its write bit too.
        let _hold =
          self.open_dir(Path::new(name))?.hold_writable()?;
        self.rename(name, top, &to)?;
        pending.push(to);
        Ok(())
      }
      Kind::Dir => {
        let dir = self.open_dir(Path::new(name))?;
        let hold = dir.hold_writable()?;
        for entry in dir.entries()? {
          dir.remove_below(&entry, top, depth + 1, pending, moved)?;
        }
        self.rmdir(name)?;
        hold.discard();
        Ok(())
      }
      Kind::File | Kind::Other => self.unlink(name),
    }
  }

  /// A name free in this directory to move an entry to:
  /// `<prefix><n>`, `n` counting up from `next`.
  pub(crate) fn free_name(
    &self,
    prefix: &str,
    next: &mut usize,
  ) -> io::Result<OsString> {
    loop {
      let name = OsString::from(format!("{prefix}{next}"));
      *next += 1;
      match self.stat(&name) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
          return Ok(name);
        }
        Ok(_) => {}
        Err(e) => return Err(e),
      }
    }
  }

  /// Renames the entry `name` to `new_name` under `to`, replacing
  /// whatever is there (a symlink at the destination is replaced,
  /// never followed).
  pub(crate) fn rename(
    &self,
    name: &OsStr,
    to: &Dir,
    new_name: &OsStr,
  ) -> io::Result<()> {
    let name = cstr(name)?;
    let new_name = cstr(new_name)?;
    check(unsafe {
      libc::renameat(
        self.0.as_raw_fd(),
        name.as_ptr(),
        to.0.as_raw_fd(),
        new_name.as_ptr(),
      )
    })
  }
}

/// Sets ownership and permissions through the descriptor, skipping
/// the syscalls when they already match. The idempotence matters
/// beyond efficiency: chown and chmod fire inotify IN_ATTRIB even
/// when nothing changed, and apply asserts owner / perm on every
/// node every sync — done unconditionally, every sync would wake
/// the local change watcher ([crate::filesystem::tmpfs::watch]) and re-sync in
/// a loop, forever.
pub(crate) fn set_owner_perm(
  file: &File,
  uid: u32,
  gid: u32,
  perm: u32,
) -> anyhow::Result<()> {
  let metadata =
    file.metadata().context("Failed to read file metadata")?;
  if metadata.uid() != uid || metadata.gid() != gid {
    std::os::unix::fs::fchown(file, Some(uid), Some(gid))
      .map_err(|e| owner_error(e, metadata.uid(), uid, gid))?;
  }
  if metadata.mode() & 0o7777 != perm {
    file
      .set_permissions(std::fs::Permissions::from_mode(perm))
      .with_context(|| {
        format!("Failed to set permissions {perm:o}")
      })?;
  }
  Ok(())
}

/// The error of an `fchown` to `uid:gid` of a file that `owner`
/// owns. A Periphery that is not root can give its own file only to
/// itself and to one of its own groups. For a mount whose `uid=` or
/// `gid=` names a different one, each write gets `EPERM`, and a new
/// try gets it again. The error is then [Unrecoverable], with the
/// way out: the mount stops, and the refused marker tells the cause.
/// A file of a different user gets `EPERM` too. That user made the
/// file, and a new try can pass after a change of it: the error
/// stays one that the mount tries again.
fn owner_error(
  e: io::Error,
  owner: u32,
  uid: u32,
  gid: u32,
) -> anyhow::Error {
  // SAFETY: geteuid has no conditions, and it gives no error.
  let periphery = unsafe { libc::geteuid() };
  let cannot_give = e.raw_os_error() == Some(libc::EPERM)
    && !is_root()
    && owner == periphery;
  let e = anyhow::Error::from(e)
    .context(format!("Failed to set owner {uid}:{gid}"));
  if !cannot_give {
    return e;
  }
  e.context(Unrecoverable).context(format!(
    "Periphery runs as uid {periphery}, not as root, and giving the files of a mount to uid {uid} / gid {gid} needs root | run Periphery as root, or remove uid= / gid= from the mount spec (a gid= of a group of the Periphery user needs no root)"
  ))
}

/// Owner write access held on a file or directory, for an
/// unprivileged periphery.
///
/// Root ignores mode bits. Without root, the read-only modes of an
/// ro mount (0555 directories, 0444 files) lock periphery out of
/// its own tree: it cannot create, remove or rename entries in such
/// a directory, nor write such a file in place. Owning the inode is
/// enough to chmod it through a descriptor, so the owner write bit
/// is lifted for the duration of the write and the mode put back on
/// [WriteHold::release] — or on drop, so a failed step leaves
/// nothing writable behind. As root, or when the write bit is
/// already set, a hold does nothing at all: it is only ever taken
/// for a write that is going to happen, since an in-sync pass must
/// not touch anything (see [set_owner_perm]).
pub(crate) struct WriteHold(Option<(File, u32)>);

impl WriteHold {
  pub(crate) fn hold(file: &File) -> io::Result<WriteHold> {
    if is_root() {
      return Ok(WriteHold(None));
    }
    let mode = file.metadata()?.mode() & 0o7777;
    if mode & 0o200 != 0 {
      return Ok(WriteHold(None));
    }
    let file = file.try_clone()?;
    file.set_permissions(Permissions::from_mode(mode | 0o200))?;
    Ok(WriteHold(Some((file, mode))))
  }

  /// Puts the mode back.
  pub(crate) fn release(mut self) -> io::Result<()> {
    self.restore()
  }

  /// Keeps the lifted mode: the inode is gone, or the caller just
  /// asserted its final mode.
  pub(crate) fn discard(mut self) {
    self.0 = None;
  }

  fn restore(&mut self) -> io::Result<()> {
    match self.0.take() {
      Some((file, mode)) => {
        file.set_permissions(Permissions::from_mode(mode))
      }
      None => Ok(()),
    }
  }
}

impl Drop for WriteHold {
  fn drop(&mut self) {
    if let Err(e) = self.restore() {
      warn!("[TMPFS] Failed to put back a read-only mode | {e}");
    }
  }
}

/// The directories a sync step writes into, each held writable
/// (see [WriteHold]) from its first write until the step ends, so
/// a directory receiving many entries is lifted once, and a step
/// that fails half way puts every mode back on drop.
#[derive(Default)]
pub(crate) struct WriteHolds(HashMap<(u64, u64), WriteHold>);

impl WriteHolds {
  pub(crate) fn hold(&mut self, dir: &Dir) -> io::Result<()> {
    let metadata = dir.0.metadata()?;
    if let Entry::Vacant(entry) =
      self.0.entry((metadata.dev(), metadata.ino()))
    {
      entry.insert(dir.hold_writable()?);
    }
    Ok(())
  }

  pub(crate) fn release(self) -> io::Result<()> {
    for (_, hold) in self.0 {
      hold.release()?;
    }
    Ok(())
  }
}

/// The temp name a file is staged under before the rename into
/// place. Matches [crate::filesystem::tmpfs::sync::is_scratch]: never pushed, and — for rw
/// mounts — never pruned out from under a concurrent write.
fn staging_name(name: &OsStr) -> OsString {
  hidden_name(name, ".cicada-sync", NAME_MAX)
}

/// The hidden name `.<name><suffix>` the sync layer keeps next to
/// `name` for its own use (a staging file, the persisted base), at
/// most `max` bytes long: any name that fits a directory entry
/// must also fit its decoration, or the file could never be
/// written. Too long for it, the name keeps a prefix of itself,
/// then `~` and a hash of the whole name, so it stays distinct per
/// name and still starts with `.` and ends with `suffix`, which is
/// all the scratch / base file matchers
/// ([crate::filesystem::tmpfs::sync::is_scratch],
/// `tmpfs::sync::is_base_file`) and the reserved
/// secret file names go by.
pub(super) fn hidden_name(
  name: &OsStr,
  suffix: &str,
  max: usize,
) -> OsString {
  let bytes = name.as_bytes();
  if 1 + bytes.len() + suffix.len() <= max {
    let mut hidden = OsString::from(".");
    hidden.push(name);
    hidden.push(suffix);
    return hidden;
  }
  // 64 bits of the name's SHA-256, as 16 hex digits.
  use sha2::Digest as _;
  let hash = sha2::Sha256::digest(bytes)[..8]
    .iter()
    .map(|byte| format!("{byte:02x}"))
    .collect::<String>();
  let mut keep = max
    .saturating_sub(2 + hash.len() + suffix.len())
    .min(bytes.len());
  // Cut on a character boundary (a UTF-8 name stays UTF-8).
  while keep > 0 && keep < bytes.len() && bytes[keep] & 0xC0 == 0x80 {
    keep -= 1;
  }
  let mut hidden = Vec::with_capacity(max);
  hidden.push(b'.');
  hidden.extend_from_slice(&bytes[..keep]);
  hidden.push(b'~');
  hidden.extend_from_slice(hash.as_bytes());
  hidden.extend_from_slice(suffix.as_bytes());
  OsString::from_vec(hidden)
}

/// What [write_preserving_inode] did to the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriteOutcome {
  /// It already held the data: not touched, mtime kept.
  Unchanged,
  /// Nothing was there (or nothing rewritable in place): created
  /// by rename.
  Created,
  /// It held other bytes: rewritten in place. `previous_empty` is
  /// what the shutdown clear (a truncate) leaves behind, which the
  /// change hooks' first-sync rule tells apart from a real change
  /// (see [crate::hooks::SyncChanges]).
  Replaced { previous_empty: bool },
}

impl WriteOutcome {
  /// Whether the file's contents changed.
  pub(crate) fn changed(self) -> bool {
    !matches!(self, WriteOutcome::Unchanged)
  }
}

/// Writes `data` to the regular file `name` in `dir`, owned by
/// `uid:gid` with mode `perm`, and returns what it did to the
/// contents (see [WriteOutcome]).
///
/// An existing file is rewritten in place (truncate + write), so
/// its inode — and any bind mount of it into a container — is
/// preserved; readers may briefly observe a truncated file. An
/// unprivileged periphery rewrites its read-only files in place
/// too, see [rewrite_read_only]. A missing file is created
/// atomically, see [replace].
///
/// Never follows symlinks: a symlink at `name` is an error (the
/// caller's prune removes it, or the caller refuses it at a file
/// target outside the mount root; a race after that loses), and the
/// descriptor opened is the one that gets read, written, chowned
/// and chmodded. Nor hard links, nor a file of a different user: a
/// regular file with other names, or one that neither this
/// Periphery nor the mount's owner `uid` owns, is not the mount's
/// own (see [not_own]), and is replaced by rename, leaving its inode
/// as it was.
pub(crate) fn write_preserving_inode(
  dir: &Dir,
  name: &OsStr,
  data: &[u8],
  uid: u32,
  gid: u32,
  perm: u32,
) -> anyhow::Result<WriteOutcome> {
  // SAFETY: geteuid has no conditions, and it gives no error.
  let periphery = unsafe { libc::geteuid() };
  write_with_owners(dir, name, data, uid, gid, perm, [periphery, uid])
}

/// [write_preserving_inode], with `owners` the users whose files a
/// write may change in place: this Periphery and the mount's owner.
/// A test gives users of its own, because a test that is not root
/// cannot make a file of a different user.
fn write_with_owners(
  dir: &Dir,
  name: &OsStr,
  data: &[u8],
  uid: u32,
  gid: u32,
  perm: u32,
  owners: [u32; 2],
) -> anyhow::Result<WriteOutcome> {
  match dir.open_file(Path::new(name), libc::O_RDWR, 0) {
    Ok(mut file) => {
      let current = match current(&mut file, name, data, owners)? {
        Ok(current) => current,
        Err(not_own) => {
          drop(file);
          return replace_not_own(
            dir, name, data, uid, gid, perm, not_own,
          );
        }
      };
      let outcome = rewrite(&mut file, name, data, current)?;
      set_owner_perm(&file, uid, gid, perm).with_context(|| {
        format!("Failed to set owner / mode of {name:?}")
      })?;
      Ok(outcome)
    }
    Err(e) if is_symlink_error(&e) => Err(anyhow::anyhow!(
      "{name:?} is a symlink, refusing to write through it"
    )),
    // Unprivileged and no write bit: periphery's own read-only
    // file is still rewritten in place. One that is not its to
    // chmod is replaced instead.
    Err(e)
      if e.kind() == io::ErrorKind::PermissionDenied
        && !is_root() =>
    {
      match rewrite_read_only(
        dir, name, data, uid, gid, perm, owners,
      )? {
        Some(outcome) => Ok(outcome),
        None => replace_existing(dir, name, data, uid, gid, perm),
      }
    }
    // Not there, or not writable in place: replace by rename,
    // which never follows a symlink either.
    Err(e)
      if matches!(
        e.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
      ) =>
    {
      replace_existing(dir, name, data, uid, gid, perm)
    }
    Err(e) => {
      Err(e).with_context(|| format!("Failed to open {name:?}"))
    }
  }
}

/// What a regular file held before a write: its size, and whether
/// it held exactly the data about to be written.
struct Current {
  size: u64,
  same: bool,
}

/// How much of a file [same_bytes] (and [digest_file]) reads at a
/// time.
const COMPARE_CHUNK: usize = 64 * 1024;

/// Whether the regular file behind `metadata` has other names than
/// the one it was opened by: a hard link. Periphery only ever
/// creates a file by rename of a fresh one, so the mount's own
/// files have one name; a mount user owning the directory can put
/// a hard link to any file of the same filesystem under a wanted
/// name (any at all with `fs.protected_hardlinks=0`), and root
/// rewriting, chowning, truncating or pushing that inode would act
/// on the file outside the mount. Such a file is never read,
/// written, chowned or truncated: a write replaces the name, a
/// clear unlinks it, a read for the rw push leaves it unread. A
/// single file bind mounted onto a mountpoint has one name, and
/// keeps its inode.
fn is_linked(metadata: &std::fs::Metadata) -> bool {
  metadata.is_file() && metadata.nlink() > 1
}

/// Why a regular file at a name is not the mount's own: a write
/// does not change its inode, but replaces the name by rename (see
/// [replace_not_own]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NotOwn {
  /// It has other names ([is_linked]).
  Linked,
  /// A user other than this Periphery and the mount's owner owns
  /// it (its uid).
  Owner(u32),
}

/// Tells if the regular file behind `metadata` is not the mount's
/// own, and why. `owners` are the users whose files a write may
/// change in place: this Periphery and the mount's owner (`uid=`).
///
/// A file of a different user is that user's. The target of a mount
/// that is not in the mount root can be in a directory that other
/// users can write (`/dev/shm`), and such a user can make the file
/// at the target before Periphery does. A write in place would give
/// them the contents through a descriptor that they opened before,
/// and each subsequent value too, because a write in place keeps
/// the inode. Periphery writes no contents into the inode of such
/// a file.
fn not_own(
  metadata: &std::fs::Metadata,
  owners: [u32; 2],
) -> Option<NotOwn> {
  if is_linked(metadata) {
    return Some(NotOwn::Linked);
  }
  let owner = metadata.uid();
  (!owners.contains(&owner)).then_some(NotOwn::Owner(owner))
}

/// What the open regular file `name` holds, compared to `data`
/// (see [Current]), or why it is not the mount's own ([not_own]),
/// before anything is read. The file is the mount user's, so its
/// size is theirs to choose (a sparse 1 TiB file costs nothing to
/// make): it is compared first, and only a file of `data`'s length
/// is read, a chunk at a time against `data`. Nothing is ever
/// sized by the file.
fn current(
  file: &mut File,
  name: &OsStr,
  data: &[u8],
  owners: [u32; 2],
) -> anyhow::Result<Result<Current, NotOwn>> {
  let metadata = file
    .metadata()
    .with_context(|| format!("Failed to stat {name:?}"))?;
  if !metadata.is_file() {
    return Err(anyhow::anyhow!(
      "{name:?} is not a regular file, refusing to write it"
    ));
  }
  if let Some(not_own) = not_own(&metadata, owners) {
    return Ok(Err(not_own));
  }
  let size = metadata.len();
  let same = size == data.len() as u64
    && same_bytes(file, data)
      .with_context(|| format!("Failed to read {name:?}"))?;
  Ok(Ok(Current { size, same }))
}

/// Whether reading `file` on from its position yields exactly
/// `data` and then ends. At most `data.len() + 1` bytes are read,
/// into a buffer wiped afterwards: the file may hold a secret.
fn same_bytes(file: &mut File, data: &[u8]) -> io::Result<bool> {
  let mut chunk = zeroize::Zeroizing::new(vec![
    0u8;
    COMPARE_CHUNK
      .min(data.len() + 1)
  ]);
  let mut offset = 0;
  loop {
    // One byte past `data` is enough to tell the file is longer.
    let want = chunk.len().min(data.len() - offset + 1);
    let read = match file.read(&mut chunk[..want]) {
      Ok(read) => read,
      Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
      Err(e) => return Err(e),
    };
    if read == 0 {
      return Ok(offset == data.len());
    }
    if offset + read > data.len()
      || chunk[..read] != data[offset..offset + read]
    {
      return Ok(false);
    }
    offset += read;
  }
}

/// Rewrites the open file `name` in place when its contents
/// (`current`, see [current]) differ from `data`, and returns what
/// it did.
fn rewrite(
  file: &mut File,
  name: &OsStr,
  data: &[u8],
  current: Current,
) -> anyhow::Result<WriteOutcome> {
  if current.same {
    return Ok(WriteOutcome::Unchanged);
  }
  // A comparison may have moved the cursor; truncation does not
  // move it back.
  let _contents = contents_change();
  let written = file
    .set_len(0)
    .and_then(|()| file.seek(SeekFrom::Start(0)))
    .and_then(|_| file.write_all(data));
  if written.is_err() {
    // A write which stops part way (a full tmpfs) leaves no part of
    // the contents behind: whoever reads the file next would take
    // the part for the file. Empty, it is what a clear leaves.
    let _ = file.set_len(0);
  }
  written.with_context(|| format!("Failed to write {name:?}"))?;
  Ok(WriteOutcome::Replaced {
    previous_empty: current.size == 0,
  })
}

/// [rewrite] for a file periphery owns but has no write bit on
/// (an ro mount, or a read-only perm), unprivileged. Compared
/// through a read handle first, so an unchanged file is not
/// touched at all (see [set_owner_perm] on why that matters); the
/// owner write bit is lifted only to rewrite one that differs, and
/// the exact mode asserted right after. `None` when the file is not
/// periphery's to chmod, or cannot even be read. One that is not the
/// mount's own ([not_own]) is replaced, never chmodded.
fn rewrite_read_only(
  dir: &Dir,
  name: &OsStr,
  data: &[u8],
  uid: u32,
  gid: u32,
  perm: u32,
  owners: [u32; 2],
) -> anyhow::Result<Option<WriteOutcome>> {
  let rel = Path::new(name);
  let Ok(mut file) = dir.open_file(rel, libc::O_RDONLY, 0) else {
    return Ok(None);
  };
  let current = match current(&mut file, name, data, owners)? {
    Ok(current) => current,
    Err(not_own) => {
      drop(file);
      return replace_not_own(
        dir, name, data, uid, gid, perm, not_own,
      )
      .map(Some);
    }
  };
  if current.same {
    set_owner_perm(&file, uid, gid, perm).with_context(|| {
      format!("Failed to set owner / mode of {name:?}")
    })?;
    return Ok(Some(WriteOutcome::Unchanged));
  }
  let Ok(hold) = WriteHold::hold(&file) else {
    return Ok(None);
  };
  let contents = contents_change();
  let mut file = dir
    .open_file(rel, libc::O_WRONLY | libc::O_TRUNC, 0)
    .with_context(|| format!("Failed to open {name:?}"))?;
  let written = file.write_all(data);
  if written.is_err() {
    // As in [rewrite]: no part of the contents is left behind.
    let _ = file.set_len(0);
  }
  written.with_context(|| format!("Failed to write {name:?}"))?;
  drop(contents);
  set_owner_perm(&file, uid, gid, perm).with_context(|| {
    format!("Failed to set owner / mode of {name:?}")
  })?;
  hold.discard();
  Ok(Some(WriteOutcome::Replaced {
    previous_empty: current.size == 0,
  }))
}

/// Says that `name` is not the mount's own file ([not_own]) and is
/// `done` (replaced, unlinked) rather than written into or
/// truncated.
fn warn_not_own(name: &OsStr, not_own: NotOwn, done: &str) {
  match not_own {
    NotOwn::Linked => warn!(
      "{name:?} has other hard links, so it is not this mount's own file | it is {done}, and the file it links to left as it is"
    ),
    NotOwn::Owner(owner) => warn!(
      "{name:?} is a file of uid {owner}, which is not this Periphery or the owner of the mount, so it is not this mount's own file | it is {done}, and the file of that user left as it is | that user can write the directory of the target, or wrote the file before Periphery"
    ),
  }
}

/// [replace_existing] of a file that is not the mount's own
/// ([not_own]): the rename drops this name, and the inode keeps its
/// contents, owner and mode (under its other names, or for who holds
/// it open). Unprivileged, with the directory's write bit held for
/// the rename (a rewrite in place needs none, so the callers may not
/// have lifted it).
fn replace_not_own(
  dir: &Dir,
  name: &OsStr,
  data: &[u8],
  uid: u32,
  gid: u32,
  perm: u32,
  not_own: NotOwn,
) -> anyhow::Result<WriteOutcome> {
  warn_not_own(name, not_own, "replaced");
  let hold = if is_root() {
    None
  } else {
    Some(dir.hold_writable().with_context(|| {
      format!("Failed to make the directory of {name:?} writable")
    })?)
  };
  let outcome = replace_existing(dir, name, data, uid, gid, perm)?;
  if let Some(hold) = hold {
    hold.release().with_context(|| {
      format!(
        "Failed to put back the mode of the directory of {name:?}"
      )
    })?;
  }
  Ok(outcome)
}

/// [replace], reporting what it replaced: a regular file that was
/// there (not readable, or not periphery's to rewrite in place)
/// held contents or not; nothing at all is a creation.
fn replace_existing(
  dir: &Dir,
  name: &OsStr,
  data: &[u8],
  uid: u32,
  gid: u32,
  perm: u32,
) -> anyhow::Result<WriteOutcome> {
  let previous = dir
    .stat(name)
    .ok()
    .filter(|stat| stat.kind == Kind::File)
    .map(|stat| stat.size);
  replace(dir, name, data, uid, gid, perm)?;
  Ok(match previous {
    Some(size) => WriteOutcome::Replaced {
      previous_empty: size == 0,
    },
    None => WriteOutcome::Created,
  })
}

/// Creates `name` atomically: written to a private (0600) temp
/// file alongside, owner / mode applied, then renamed into place,
/// so readers never observe partial contents. A plain
/// `std::fs::write` would create at 0644 & ~umask, leaving secret
/// contents world readable until the mode is applied.
fn replace(
  dir: &Dir,
  name: &OsStr,
  data: &[u8],
  uid: u32,
  gid: u32,
  perm: u32,
) -> anyhow::Result<WriteOutcome> {
  let tmp = staging_name(name);
  // A file already at the temp name is a stale temp from a
  // crashed run: removed, and the create retried once.
  let mut file = match dir.create_new(&tmp, 0o600) {
    Ok(file) => file,
    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
      dir.unlink(&tmp).with_context(|| {
        format!("Failed to remove stale temp file {tmp:?}")
      })?;
      dir
        .create_new(&tmp, 0o600)
        .with_context(|| format!("Failed to create {tmp:?}"))?
    }
    Err(e) => {
      return Err(e)
        .with_context(|| format!("Failed to create {tmp:?}"));
    }
  };
  let staged = file
    .write_all(data)
    .with_context(|| format!("Failed to write {tmp:?}"))
    .and_then(|()| {
      set_owner_perm(&file, uid, gid, perm).with_context(|| {
        format!("Failed to set owner / mode of {tmp:?}")
      })
    })
    .and_then(|()| {
      dir.rename(&tmp, dir, name).with_context(|| {
        format!("Failed to rename {tmp:?} to {name:?}")
      })
    });
  if staged.is_err() {
    // The temp file has the contents, and the clear of a file
    // target does not find it: it goes with the write that failed.
    let _ = dir.unlink(&tmp);
  }
  staged?;
  Ok(WriteOutcome::Created)
}

/// What [read_file] (or [digest_file]) found: a regular file, read
/// (or hashed) or not.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FileRead<T = Vec<u8>> {
  /// Its mode, with every permission bit (setuid, setgid and sticky
  /// included, as [set_owner_perm] applies them), and its contents
  /// (what [digest_file] keeps of them: [Hashed]).
  Read { perm: u32, data: T },
  /// Larger than the limit asked for: its mode and size, its
  /// contents left unread.
  TooLarge { perm: u32, size: u64 },
  /// With other names ([is_linked]): maybe a file outside the
  /// mount, never read as the mount's own. Its mode only.
  Linked { perm: u32 },
}

/// What [digest_file] keeps of a file's contents: their length and
/// SHA-256.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Hashed {
  pub(crate) size: u64,
  pub(crate) digest: [u8; 32],
}

/// Reads the regular file `name` in `dir` without following a
/// symlink at any component, unless it is larger than `limit`
/// bytes or has other names (see [FileRead]). The file is the
/// mount user's, so its size is theirs to choose: nothing is sized
/// by it beyond the limit, and at most `limit + 1` bytes are read,
/// should it grow meanwhile. `Ok(None)` when there is no regular
/// file there.
pub(crate) fn read_file(
  dir: &Dir,
  name: &Path,
  limit: u64,
) -> anyhow::Result<Option<FileRead>> {
  read_regular(dir, name, limit, |reader, size| {
    let mut data = Vec::with_capacity(size.min(limit) as usize);
    reader.read_to_end(&mut data)?;
    let read = data.len() as u64;
    Ok((data, read))
  })
}

/// [read_file], but not while a function rewrites or truncates
/// the file (refer to [CONTENTS]). The Swarm secret driver reads
/// the files of the mounts with this function. A part of a file
/// must not become a secret of a task: after a write that stops
/// with an error, the file is empty.
///
/// The buffer has its full capacity before the read, and
/// `Zeroizing` erases the buffer when it drops.
pub(crate) fn read_file_whole(
  dir: &Dir,
  name: &Path,
  limit: u64,
) -> anyhow::Result<Option<FileRead<zeroize::Zeroizing<Vec<u8>>>>> {
  let _contents = contents_stable();
  read_regular(dir, name, limit, |reader, _| {
    // One byte over the limit, where the reader stops: the vector
    // never grows, so no copy of the contents is left unwiped.
    let mut data = zeroize::Zeroizing::new(Vec::with_capacity(
      limit.saturating_add(1) as usize,
    ));
    reader.read_to_end(&mut data)?;
    let read = data.len() as u64;
    Ok((data, read))
  })
}

/// [read_file], keeping only the length and SHA-256 of the
/// contents ([Hashed]): read a chunk at a time into a buffer wiped
/// afterwards (the file may hold a secret), never held whole. What
/// an rw sync's scans compare by, so a pass holds no local file's
/// contents but those it pushes (read again then, see
/// [crate::filesystem::tmpfs]'s push).
pub(crate) fn digest_file(
  dir: &Dir,
  name: &Path,
  limit: u64,
) -> anyhow::Result<Option<FileRead<Hashed>>> {
  use sha2::Digest as _;
  read_regular(dir, name, limit, |reader, size| {
    let mut hasher = sha2::Sha256::new();
    // Sized by the file as stated, within bounds: a small file
    // takes a small buffer, one that grows meanwhile is still read
    // in sizable chunks.
    let mut chunk = zeroize::Zeroizing::new(vec![
      0u8;
      size.saturating_add(1).clamp(4096, COMPARE_CHUNK as u64)
        as usize
    ]);
    let mut read = 0u64;
    loop {
      let n = match reader.read(&mut chunk) {
        Ok(n) => n,
        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
        Err(e) => return Err(e),
      };
      if n == 0 {
        break;
      }
      hasher.update(&chunk[..n]);
      read += n as u64;
    }
    Ok((
      Hashed {
        size: read,
        digest: hasher.finalize().into(),
      },
      read,
    ))
  })
}

/// The body of [read_file] and [digest_file]: opens `name`, refuses
/// what is no regular file, has other names or is over `limit`,
/// then hands `consume` a reader of at most `limit + 1` bytes and
/// the file's size as stated. `consume` returns what it keeps and
/// how many bytes it read: over the limit (grown since the stat),
/// the file is [FileRead::TooLarge] after all.
fn read_regular<T>(
  dir: &Dir,
  name: &Path,
  limit: u64,
  consume: impl FnOnce(&mut dyn io::Read, u64) -> io::Result<(T, u64)>,
) -> anyhow::Result<Option<FileRead<T>>> {
  let mut file = match dir.open_file(name, libc::O_RDONLY, 0) {
    Ok(file) => file,
    Err(e) if is_absent(&e) => return Ok(None),
    Err(e) => {
      return Err(e)
        .with_context(|| format!("Failed to open {name:?}"));
    }
  };
  let metadata = file
    .metadata()
    .with_context(|| format!("Failed to stat {name:?}"))?;
  if !metadata.is_file() {
    return Ok(None);
  }
  let perm = metadata.mode() & 0o7777;
  if is_linked(&metadata) {
    return Ok(Some(FileRead::Linked { perm }));
  }
  if metadata.len() > limit {
    return Ok(Some(FileRead::TooLarge {
      perm,
      size: metadata.len(),
    }));
  }
  let (data, read) = consume(
    &mut (&mut file).take(limit.saturating_add(1)),
    metadata.len(),
  )
  .with_context(|| format!("Failed to read {name:?}"))?;
  if read > limit {
    // Grown past the limit since the stat.
    return Ok(Some(FileRead::TooLarge { perm, size: read }));
  }
  Ok(Some(FileRead::Read { perm, data }))
}

/// Truncates the regular file `name` in `dir` to zero length,
/// keeping its inode. A symlink, or anything else that is not a
/// regular file, is left alone (and reported). One with other
/// names ([is_linked]) is unlinked instead: its other names keep
/// the inode as it was. The checks look at the descriptor opened,
/// before anything is truncated through it (never `O_TRUNC`, which
/// would truncate at the open).
///
/// Returns whether the file held contents: an empty one loses
/// nothing, which a revocation clear tells the change hooks from a
/// file it emptied (see [crate::mount::Revocation]).
pub(crate) fn truncate_file(
  dir: &Dir,
  name: &OsStr,
) -> anyhow::Result<bool> {
  let rel = Path::new(name);
  // The descriptor's inode, truncated when it is the mount's own
  // (the first answer), and whether it held contents (the second).
  let truncate = |file: &File| -> io::Result<(bool, bool)> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
      return Err(io::Error::other(
        "not a regular file, refusing to truncate it",
      ));
    }
    let held = metadata.len() > 0;
    if is_linked(&metadata) {
      return Ok((false, held));
    }
    let _contents = contents_change();
    file.set_len(0)?;
    Ok((true, held))
  };
  match dir.open_file(rel, libc::O_WRONLY, 0) {
    Ok(file) => truncate(&file),
    // Unprivileged, a read-only file (an ro mount) is truncated
    // with its owner write bit lifted, and put back after. One
    // with other names is never chmodded.
    Err(e)
      if e.kind() == io::ErrorKind::PermissionDenied
        && !is_root() =>
    {
      dir.open_file(rel, libc::O_RDONLY, 0).and_then(|file| {
        let metadata = file.metadata()?;
        if is_linked(&metadata) {
          return Ok((false, metadata.len() > 0));
        }
        let hold = WriteHold::hold(&file)?;
        let truncated =
          truncate(&dir.open_file(rel, libc::O_WRONLY, 0)?)?;
        hold.release()?;
        Ok(truncated)
      })
    }
    Err(e) => Err(e),
  }
  .and_then(|(truncated, held)| {
    if truncated {
      return Ok(held);
    }
    warn_not_own(name, NotOwn::Linked, "unlinked");
    let hold = if is_root() {
      None
    } else {
      Some(dir.hold_writable()?)
    };
    dir.unlink(name)?;
    hold.map_or(Ok(()), WriteHold::release)?;
    Ok(held)
  })
  .with_context(|| format!("Failed to truncate {name:?}"))
}

#[cfg(test)]
mod tests {
  use std::path::PathBuf;

  use super::*;

  fn temp_root(name: &str) -> PathBuf {
    crate::tests::util::temp_root(&format!("fs-{name}"))
  }

  /// A reader that uses [read_file_whole] gets the full contents
  /// of a file from before a rewrite or from after it. The reader
  /// does not get the file that is empty or not full during the
  /// rewrite. The clear at the shutdown is also a write of this
  /// type.
  #[test]
  fn a_whole_read_never_sees_a_write_in_place() {
    use std::sync::atomic::{AtomicBool, Ordering};
    const SIZE: usize = 1024 * 1024;
    let root = temp_root("whole-read");
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let name = OsStr::new("secret");
    let write = |dir: &Dir, fill: u8| {
      write_preserving_inode(
        dir,
        name,
        &vec![fill; SIZE],
        uid,
        gid,
        0o600,
      )
      .unwrap()
    };
    write(&Dir::open(&root).unwrap(), b'a');

    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
      let writer = scope.spawn(|| {
        let dir = Dir::open(&root).unwrap();
        for round in 0..200 {
          let outcome =
            write(&dir, if round % 2 == 0 { b'b' } else { b'a' });
          assert_eq!(
            outcome,
            WriteOutcome::Replaced {
              previous_empty: round % 20 == 10
            }
          );
          // Every twentieth round empties the file first, as the
          // shutdown clear does.
          if round % 20 == 9 {
            assert!(truncate_file(&dir, name).unwrap());
          }
        }
        done.store(true, Ordering::SeqCst);
      });
      let dir = Dir::open(&root).unwrap();
      let mut reads = 0u32;
      while !done.load(Ordering::SeqCst) {
        let Some(FileRead::Read { data, .. }) =
          read_file_whole(&dir, Path::new(name), 2 * SIZE as u64)
            .unwrap()
        else {
          panic!("the file is a regular file below the limit");
        };
        // Whole and of one write: or empty, between a clear and the
        // refill.
        assert!(
          data.is_empty() || data.len() == SIZE,
          "read {} bytes of a file of {SIZE}",
          data.len()
        );
        assert!(
          data.iter().all(|byte| *byte == data[0]),
          "read the bytes of two writes"
        );
        reads += 1;
      }
      writer.join().unwrap();
      assert!(reads > 0);
    });
    crate::tests::util::remove_tree(&root).unwrap();
  }

  /// The variable that starts the test
  /// [each_write_in_place_waits_for_the_reader_child].
  const LOCK_SITES_CHILD: &str = "CICADA_TEST_LOCK_SITES_CHILD";

  /// Each function that rewrites or truncates a file waits for a
  /// reader that holds the lock. The file does not change before
  /// the reader releases the lock.
  ///
  /// The test operates in a different process (the test binary
  /// again). The lock is the lock of the full process. In the same
  /// process, the tests that operate at the same time must wait for
  /// the lock too.
  #[test]
  fn each_write_in_place_waits_for_the_reader() {
    let child = format!(
      "{}::each_write_in_place_waits_for_the_reader_child",
      module_path!().split_once("::").unwrap().1
    );
    let output =
      std::process::Command::new(std::env::current_exe().unwrap())
        .args([
          child.as_str(),
          "--exact",
          "--ignored",
          "--test-threads=1",
        ])
        .env(LOCK_SITES_CHILD, "1")
        .output()
        .unwrap();
    let report = String::from_utf8_lossy(&output.stdout);
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{report}\n{errors}");
    assert!(report.contains("1 passed"), "{report}\n{errors}");
  }

  /// Refer to [each_write_in_place_waits_for_the_reader].
  #[test]
  #[ignore = "run by each_write_in_place_waits_for_the_reader"]
  fn each_write_in_place_waits_for_the_reader_child() {
    use std::time::Duration;
    if std::env::var_os(LOCK_SITES_CHILD).is_none() {
      return;
    }
    let root = temp_root("whole-read-sites");
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let read = |name: &str| std::fs::read(root.join(name)).unwrap();
    type Write = Box<dyn Fn(&Dir) + Send + Sync>;
    let rewrite = |name: &'static str, mode: u32| -> Write {
      Box::new(move |dir: &Dir| {
        write_preserving_inode(
          dir,
          OsStr::new(name),
          b"new",
          uid,
          gid,
          mode,
        )
        .unwrap();
      })
    };
    // The three places which change a file's contents in place: a
    // rewrite, a truncate, and the rewrite of a file without a
    // write bit (not as root, which opens it for writing anyway).
    let sites: [(&str, u32, Write, &[u8]); 3] = [
      ("rewritten", 0o600, rewrite("rewritten", 0o600), b"new"),
      (
        "truncated",
        0o600,
        Box::new(|dir: &Dir| {
          truncate_file(dir, OsStr::new("truncated")).unwrap();
        }),
        b"",
      ),
      ("read-only", 0o400, rewrite("read-only", 0o400), b"new"),
    ];
    for (name, mode, write, after) in &sites {
      if *mode == 0o400 && is_root() {
        continue;
      }
      std::fs::write(root.join(name), "old").unwrap();
      std::fs::set_permissions(
        root.join(name),
        Permissions::from_mode(*mode),
      )
      .unwrap();
      let reader = contents_stable();
      std::thread::scope(|scope| {
        let writer =
          scope.spawn(|| write(&Dir::open(&root).unwrap()));
        std::thread::sleep(Duration::from_millis(150));
        assert!(
          !writer.is_finished(),
          "{name}: the write did not wait for the reader"
        );
        assert_eq!(read(name), b"old", "{name}");
        drop(reader);
        writer.join().unwrap();
      });
      assert_eq!(read(name), *after, "{name}");
    }
    crate::tests::util::remove_tree(&root).unwrap();
  }

  #[test]
  fn never_follows_symlinks_at_any_component() {
    let root = temp_root("symlinks");
    let outside = root.join("outside");
    std::fs::create_dir_all(outside.join("dir")).unwrap();
    std::fs::write(outside.join("dir/secret"), "secret").unwrap();
    std::fs::write(outside.join("target"), "target").unwrap();
    let mount = root.join("mount");
    std::fs::create_dir(&mount).unwrap();
    std::os::unix::fs::symlink(
      outside.join("target"),
      mount.join("link"),
    )
    .unwrap();
    std::os::unix::fs::symlink(
      outside.join("dir"),
      mount.join("dirlink"),
    )
    .unwrap();
    let dir = Dir::open(&mount).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };

    // A symlink at the final component is refused, not written
    // through.
    let err = write_preserving_inode(
      &dir,
      OsStr::new("link"),
      b"x",
      uid,
      gid,
      0o600,
    )
    .unwrap_err();
    assert!(err.to_string().contains("symlink"), "{err:#}");
    assert_eq!(
      std::fs::read(outside.join("target")).unwrap(),
      b"target"
    );
    assert_eq!(dir.kind(OsStr::new("link")).unwrap(), Kind::Other);

    // Nor one higher up: the directory walk stops at it.
    assert!(dir.open_dir(Path::new("dirlink")).is_err());
    assert!(
      dir
        .open_file(Path::new("dirlink/secret"), libc::O_RDONLY, 0)
        .is_err()
    );
    assert_eq!(
      read_file(&dir, Path::new("dirlink/secret"), u64::MAX).unwrap(),
      None
    );
    assert_eq!(
      read_file(&dir, Path::new("link"), u64::MAX).unwrap(),
      None
    );

    // Removal unlinks the link itself.
    dir.remove_all(OsStr::new("dirlink")).unwrap();
    assert!(outside.join("dir/secret").exists());
    assert!(!mount.join("dirlink").exists());

    // Paths cannot step out of the anchor.
    assert!(dir.open_dir(Path::new("../outside")).is_err());
    assert!(dir.open_file(Path::new("/etc/hostname"), 0, 0).is_err());

    std::fs::remove_dir_all(&root).unwrap();
  }

  /// A hard link is a regular file, so `O_NOFOLLOW` does not tell
  /// it from the mount's own: a mount user owning the directory
  /// links a file from outside it (`/etc/shadow`, with
  /// `fs.protected_hardlinks=0`) under a wanted name, and root
  /// used to rewrite, chown and chmod that inode, push it (an rw
  /// mount), or truncate it (the shutdown clear). A file with
  /// other names is never the mount's own: a write replaces the
  /// name, a read for the push leaves it unread, a truncate unlinks
  /// the name. The outside file keeps its bytes, owner and mode.
  #[test]
  fn never_follows_hard_links() {
    let root = temp_root("hard-links");
    let outside = root.join("outside");
    std::fs::write(&outside, "outside").unwrap();
    std::fs::set_permissions(&outside, Permissions::from_mode(0o644))
      .unwrap();
    let before = outside.metadata().unwrap();
    let mount = root.join("mount");
    std::fs::create_dir(&mount).unwrap();
    let dir = Dir::open(&mount).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let link = |name: &str| {
      std::fs::hard_link(&outside, mount.join(name)).unwrap()
    };
    let untouched = || {
      let after = outside.metadata().unwrap();
      assert_eq!(std::fs::read(&outside).unwrap(), b"outside");
      assert_eq!(after.ino(), before.ino());
      assert_eq!(after.mode(), before.mode());
      assert_eq!(
        (after.uid(), after.gid()),
        (before.uid(), before.gid())
      );
    };

    // A write replaces the name: the mount's file is a new inode.
    link("secret");
    assert_eq!(
      write_preserving_inode(
        &dir,
        OsStr::new("secret"),
        b"pw",
        uid,
        gid,
        0o600
      )
      .unwrap(),
      WriteOutcome::Replaced {
        previous_empty: false
      }
    );
    untouched();
    assert_eq!(outside.metadata().unwrap().nlink(), 1);
    let secret = mount.join("secret").metadata().unwrap();
    assert_ne!(secret.ino(), before.ino());
    assert_eq!(secret.mode() & 0o7777, 0o600);
    assert_eq!(std::fs::read(mount.join("secret")).unwrap(), b"pw");
    // Even with the same bytes: a linked file is never compared.
    std::fs::remove_file(mount.join("secret")).unwrap();
    link("secret");
    assert!(matches!(
      write_preserving_inode(
        &dir,
        OsStr::new("secret"),
        b"outside",
        uid,
        gid,
        0o600
      )
      .unwrap(),
      WriteOutcome::Replaced { .. }
    ));
    untouched();

    // A read leaves it unread, with its mode only.
    link("pushed");
    assert_eq!(
      read_file(&dir, Path::new("pushed"), u64::MAX).unwrap(),
      Some(FileRead::Linked { perm: 0o644 })
    );

    // A truncate unlinks the name, which held contents.
    assert!(truncate_file(&dir, OsStr::new("pushed")).unwrap());
    assert!(!mount.join("pushed").exists());
    untouched();

    // A single name keeps the inode, as always.
    let single = mount.join("secret").metadata().unwrap().ino();
    write_preserving_inode(
      &dir,
      OsStr::new("secret"),
      b"pw2",
      uid,
      gid,
      0o600,
    )
    .unwrap();
    assert_eq!(
      mount.join("secret").metadata().unwrap().ino(),
      single
    );
    assert!(truncate_file(&dir, OsStr::new("secret")).unwrap());
    assert_eq!(mount.join("secret").metadata().unwrap().len(), 0);

    std::fs::remove_dir_all(&root).unwrap();
  }

  /// A write that makes a file and then stops with an error removes
  /// its staging file. That file has the contents, and the clear of
  /// a file target does not find it.
  #[test]
  fn a_write_that_stops_leaves_no_staging_file() {
    if is_root() {
      // Root can give a file to each user.
      return;
    }
    let root = temp_root("staging-gone");
    let dir = Dir::open(&root).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let err = write_preserving_inode(
      &dir,
      OsStr::new("token"),
      b"secret",
      uid + 1,
      gid,
      0o400,
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("owner"), "{err:#}");
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
    std::fs::remove_dir_all(&root).unwrap();
  }

  /// A Periphery that is not root cannot give its files to a
  /// different user, and a new try does not change that: the error is
  /// Unrecoverable, and it tells the way out. This is so for a new
  /// file, for a file that the write changes in place, and for the
  /// owner alone. Its own uid and gid are no error.
  #[test]
  fn an_owner_that_periphery_cannot_give_is_unrecoverable() {
    if is_root() {
      // Root can give a file to each user.
      return;
    }
    let root = temp_root("owner-not-given");
    let dir = Dir::open(&root).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let unrecoverable = |err: &anyhow::Error| {
      err.downcast_ref::<Unrecoverable>().is_some()
        && format!("{err:#}").contains("remove uid= / gid=")
        && format!("{err:#}").contains("Failed to set owner")
    };
    let write = |name: &str, uid: u32| {
      write_preserving_inode(
        &dir,
        OsStr::new(name),
        b"secret",
        uid,
        gid,
        0o400,
      )
    };

    // A new file, and a file that the write changes in place.
    let err = write("new", uid + 1).unwrap_err();
    assert!(unrecoverable(&err), "{err:#}");
    std::fs::write(root.join("present"), "old").unwrap();
    let err = write("present", uid + 1).unwrap_err();
    assert!(unrecoverable(&err), "{err:#}");
    // The owner alone.
    let file = File::open(root.join("present")).unwrap();
    let err = set_owner_perm(&file, uid + 1, gid, 0o600).unwrap_err();
    assert!(unrecoverable(&err), "{err:#}");
    // Periphery's own uid and gid.
    write("present", uid).unwrap();
    set_owner_perm(&file, uid, gid, 0o600).unwrap();

    std::fs::remove_dir_all(&root).unwrap();
  }

  /// The finding this guards: a different user makes the file at the
  /// target first (in `/dev/shm`, say) and holds it open. A write in
  /// place would give that user the secrets through the descriptor,
  /// and each subsequent value too. A file that neither Periphery nor
  /// the owner of the mount owns is replaced by rename: the
  /// descriptor keeps the contents of that user. The test cannot make
  /// a file of a different user, so it names the owners whose files a
  /// write changes in place ([write_with_owners]): its own uid is not
  /// one of them. `a_file_of_a_different_user_is_replaced_as_root`
  /// does the same as root, with a real file of a different user.
  #[test]
  fn a_file_of_a_different_user_never_gets_the_contents() {
    use std::io::Read as _;
    let root = temp_root("foreign-owner");
    let dir = Dir::open(&root).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let ino = |name: &str| root.join(name).metadata().unwrap().ino();
    let held = |file: &mut File| {
      let mut text = String::new();
      file.seek(SeekFrom::Start(0)).unwrap();
      file.read_to_string(&mut text).unwrap();
      text
    };
    let write = |name: &str, owners: [u32; 2]| {
      write_with_owners(
        &dir,
        OsStr::new(name),
        b"secret",
        uid,
        gid,
        0o400,
        owners,
      )
      .unwrap()
    };
    let others = [uid + 1, uid + 2];

    // A file that the write can open for writing.
    std::fs::write(root.join("token"), "theirs").unwrap();
    let before = ino("token");
    let mut theirs = File::open(root.join("token")).unwrap();
    assert_eq!(
      write("token", others),
      WriteOutcome::Replaced {
        previous_empty: false
      }
    );
    assert_eq!(std::fs::read(root.join("token")).unwrap(), b"secret");
    assert_ne!(ino("token"), before);
    assert_eq!(held(&mut theirs), "theirs");
    // Each subsequent write goes to the file of the mount.
    let mine = ino("token");
    assert_eq!(
      write_preserving_inode(
        &dir,
        OsStr::new("token"),
        b"rotated",
        uid,
        gid,
        0o400
      )
      .unwrap(),
      WriteOutcome::Replaced {
        previous_empty: false
      }
    );
    assert_eq!(ino("token"), mine);
    assert_eq!(held(&mut theirs), "theirs");

    // A file with no write bit: unprivileged, the write compares it
    // through a read handle first (see rewrite_read_only).
    std::fs::write(root.join("read-only"), "theirs").unwrap();
    std::fs::set_permissions(
      root.join("read-only"),
      Permissions::from_mode(0o444),
    )
    .unwrap();
    let before = ino("read-only");
    let mut theirs = File::open(root.join("read-only")).unwrap();
    write("read-only", others);
    assert_eq!(
      std::fs::read(root.join("read-only")).unwrap(),
      b"secret"
    );
    assert_ne!(ino("read-only"), before);
    assert_eq!(held(&mut theirs), "theirs");

    // The file of an owner is written in place: the descriptor that
    // the test holds is then the one of the mount's own file.
    std::fs::write(root.join("own"), "old").unwrap();
    let before = ino("own");
    let mut own = File::open(root.join("own")).unwrap();
    write("own", [uid + 1, uid]);
    assert_eq!(ino("own"), before);
    assert_eq!(held(&mut own), "secret");

    std::fs::remove_dir_all(&root).unwrap();
  }

  /// Root only (the docker step of `run test-periphery-privileged`):
  /// [a_file_of_a_different_user_never_gets_the_contents] with a
  /// real file of a different user, through
  /// [write_preserving_inode] and the owners it gives.
  #[test]
  #[ignore]
  fn a_file_of_a_different_user_is_replaced_as_root() {
    use std::io::Read as _;
    assert!(is_root(), "run as root");
    let root = temp_root("foreign-owner-root");
    let dir = Dir::open(&root).unwrap();
    let path = root.join("token");
    std::fs::write(&path, "theirs").unwrap();
    std::os::unix::fs::chown(&path, Some(1234), Some(1234)).unwrap();
    let before = path.metadata().unwrap().ino();
    let mut theirs = File::open(&path).unwrap();

    // Written for the owner 0, by Periphery as root.
    write_preserving_inode(
      &dir,
      OsStr::new("token"),
      b"secret",
      0,
      0,
      0o400,
    )
    .unwrap();
    let after = path.metadata().unwrap();
    assert_ne!(after.ino(), before);
    assert_eq!((after.uid(), after.mode() & 0o7777), (0, 0o400));
    assert_eq!(std::fs::read(&path).unwrap(), b"secret");
    let mut text = String::new();
    theirs.read_to_string(&mut text).unwrap();
    assert_eq!(text, "theirs");

    // The owner of the mount is that user: the file is the mount's,
    // and the write keeps its inode.
    std::os::unix::fs::chown(&path, Some(1234), Some(1234)).unwrap();
    let mine = path.metadata().unwrap().ino();
    write_preserving_inode(
      &dir,
      OsStr::new("token"),
      b"rotated",
      1234,
      1234,
      0o400,
    )
    .unwrap();
    assert_eq!(path.metadata().unwrap().ino(), mine);

    std::fs::remove_dir_all(&root).unwrap();
  }

  #[test]
  fn write_preserving_inode_keeps_inode_and_creates_privately() {
    let root = temp_root("write");
    let dir = Dir::open(&root).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let name = OsStr::new("file");

    assert_eq!(
      write_preserving_inode(&dir, name, b"v1", uid, gid, 0o600)
        .unwrap(),
      WriteOutcome::Created
    );
    let metadata = root.join("file").metadata().unwrap();
    assert_eq!(metadata.mode() & 0o777, 0o600);
    assert_eq!(std::fs::read(root.join("file")).unwrap(), b"v1");
    assert!(dir.entries().unwrap() == vec![OsString::from("file")]);
    assert_eq!(
      dir.stat(name).unwrap(),
      Stat {
        kind: Kind::File,
        size: 2
      }
    );

    // Same contents: untouched. Changed: rewritten in place.
    assert_eq!(
      write_preserving_inode(&dir, name, b"v1", uid, gid, 0o600)
        .unwrap(),
      WriteOutcome::Unchanged
    );
    assert_eq!(
      write_preserving_inode(&dir, name, b"v2", uid, gid, 0o640)
        .unwrap(),
      WriteOutcome::Replaced {
        previous_empty: false
      }
    );
    let after = root.join("file").metadata().unwrap();
    assert_eq!(after.ino(), metadata.ino());
    assert_eq!(after.mode() & 0o777, 0o640);
    assert_eq!(std::fs::read(root.join("file")).unwrap(), b"v2");

    // Refilling a file the shutdown clear truncated is told apart
    // from replacing real contents (the change hooks' first-sync
    // rule), and an empty file wanted empty is untouched. The
    // truncate says whether the file held contents: an empty one
    // loses nothing, and keeps its inode all the same.
    assert!(truncate_file(&dir, name).unwrap());
    assert_eq!(
      dir.stat(name).unwrap(),
      Stat {
        kind: Kind::File,
        size: 0
      }
    );
    assert!(!truncate_file(&dir, name).unwrap());
    assert_eq!(
      root.join("file").metadata().unwrap().ino(),
      after.ino()
    );
    assert_eq!(
      write_preserving_inode(&dir, name, b"v3", uid, gid, 0o640)
        .unwrap(),
      WriteOutcome::Replaced {
        previous_empty: true
      }
    );
    truncate_file(&dir, name).unwrap();
    assert_eq!(
      write_preserving_inode(&dir, name, b"", uid, gid, 0o640)
        .unwrap(),
      WriteOutcome::Unchanged
    );
    assert!(matches!(
      dir.stat(OsStr::new("missing")),
      Err(e) if e.kind() == io::ErrorKind::NotFound
    ));

    // What a removal takes with it: a directory holds contents
    // when any file below it does.
    std::fs::create_dir_all(root.join("tree/deep")).unwrap();
    std::fs::write(root.join("tree/deep/empty"), "").unwrap();
    assert!(!dir.holds_contents(OsStr::new("tree")).unwrap());
    std::fs::write(root.join("tree/deep/full"), "x").unwrap();
    assert!(dir.holds_contents(OsStr::new("tree")).unwrap());
    assert!(!dir.holds_contents(name).unwrap());
    assert!(matches!(
      dir.holds_contents(OsStr::new("missing")),
      Err(e) if e.kind() == io::ErrorKind::NotFound
    ));
    // Skipped files do not count, found by their path from `rel`.
    let skip_full = |path: &Path| path == Path::new("t/deep/full");
    assert!(
      !dir
        .holds_contents_except(
          OsStr::new("tree"),
          Path::new("t"),
          &skip_full
        )
        .unwrap()
    );
    assert!(
      dir
        .holds_contents_except(
          OsStr::new("tree"),
          Path::new("tree"),
          &skip_full
        )
        .unwrap()
    );

    // A stale staging file is replaced.
    std::fs::write(root.join(".other.cicada-sync"), "stale").unwrap();
    write_preserving_inode(
      &dir,
      OsStr::new("other"),
      b"o",
      uid,
      gid,
      0o644,
    )
    .unwrap();
    assert_eq!(std::fs::read(root.join("other")).unwrap(), b"o");
    assert!(!root.join(".other.cicada-sync").exists());

    std::fs::remove_dir_all(&root).unwrap();
  }

  /// The mount user can swap a FIFO in for a file between a walk's
  /// kind check and its open: an open waiting for the other end
  /// hung the sync thread (or the shutdown clear) for good. Opens
  /// never wait, and a FIFO is no regular file to read, truncate or
  /// rewrite.
  #[test]
  fn fifos_never_block_an_open() {
    let root = temp_root("fifo");
    let fifo =
      CString::new(root.join("fifo").as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);
    let dir = Dir::open(&root).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
      let name = OsStr::new("fifo");
      let uid = unsafe { libc::getuid() };
      let gid = unsafe { libc::getgid() };
      tx.send((
        read_file(&dir, Path::new(name), u64::MAX)
          .map_err(|e| e.to_string()),
        truncate_file(&dir, name).map_err(|e| e.to_string()),
        write_preserving_inode(&dir, name, b"x", uid, gid, 0o644)
          .map_err(|e| e.to_string()),
      ))
      .unwrap();
    });
    let (read, truncated, written) = rx
      .recv_timeout(std::time::Duration::from_secs(10))
      .expect("an open waited on the FIFO");
    assert_eq!(read, Ok(None));
    assert!(truncated.is_err());
    assert!(written.is_err());
    std::fs::remove_dir_all(&root).unwrap();
  }

  /// A chain of directories far deeper than any configuration
  /// used to overflow a mount thread's stack in these recursive
  /// walks, aborting the whole agent — again on every restart, as
  /// the chain stays. However deep, it is now removed, and the walk
  /// that only looks gives up with an error.
  #[test]
  fn deep_chains_are_removed_without_overflowing_the_stack() {
    use crate::tests::util::{deep_chain, on_mount_stack};
    let root = temp_root("deep");
    deep_chain(&root, 10_000, b"x");
    let dir = Dir::open(&root).unwrap();
    on_mount_stack(move || {
      let e = dir.holds_contents(OsStr::new("d")).unwrap_err();
      assert!(e.to_string().contains("deeper than"), "{e}");
      dir.remove_all(OsStr::new("d")).unwrap();
      assert!(dir.entries().unwrap().is_empty());
    });
    std::fs::remove_dir_all(&root).unwrap();
  }

  #[test]
  fn hidden_names_always_fit() {
    let suffix = ".cicada-sync";
    let hidden =
      |name: &str| hidden_name(OsStr::new(name), suffix, NAME_MAX);
    // Room for the decoration: the name as is.
    assert_eq!(hidden("config.yaml"), ".config.yaml.cicada-sync");
    let edge = "a".repeat(NAME_MAX - 1 - suffix.len());
    assert_eq!(hidden(&edge).len(), NAME_MAX);
    assert_eq!(hidden(&edge), format!(".{edge}{suffix}").as_str());

    // One byte more, up to NAME_MAX: shortened and hashed, still
    // matched as scratch, still distinct per name.
    for len in [edge.len() + 1, NAME_MAX] {
      let long = "a".repeat(len);
      let name = hidden(&long);
      assert!(name.len() <= NAME_MAX, "{}", name.len());
      let name = name.to_str().unwrap();
      assert!(name.starts_with(".aaaa") && name.ends_with(suffix));
      assert!(name.contains('~'));
      assert!(crate::filesystem::tmpfs::sync::is_scratch(
        OsStr::new(name)
      ));
      assert_eq!(hidden(&long), name, "deterministic");
    }
    let a = format!("{}a", "x".repeat(NAME_MAX - 1));
    let b = format!("{}b", "x".repeat(NAME_MAX - 1));
    assert_ne!(hidden(&a), hidden(&b));

    // Cut on a character boundary.
    let name = hidden(&"é".repeat(NAME_MAX / 2));
    assert!(name.len() <= NAME_MAX);
    assert!(name.to_str().is_some());
  }

  #[test]
  fn writes_names_up_to_name_max() {
    let root = temp_root("name-max");
    let dir = Dir::open(&root).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    // Created by rename from a staging file, whose decorated name
    // would be 13 bytes over NAME_MAX.
    let name = OsString::from("n".repeat(NAME_MAX));
    assert_eq!(
      write_preserving_inode(&dir, &name, b"v1", uid, gid, 0o600)
        .unwrap(),
      WriteOutcome::Created
    );
    assert_eq!(std::fs::read(root.join(&name)).unwrap(), b"v1");
    // No staging file left behind.
    assert_eq!(dir.entries().unwrap(), vec![name.clone()]);
    // A replace (the unwritable-in-place path) stages the same way.
    replace(&dir, &name, b"v2", uid, gid, 0o600).unwrap();
    assert_eq!(std::fs::read(root.join(&name)).unwrap(), b"v2");
    assert_eq!(dir.entries().unwrap(), vec![name]);

    std::fs::remove_dir_all(&root).unwrap();
  }

  /// The mount user decides how large a file in their mount is, and
  /// a sparse 1 TiB file costs nothing to make: a write used to read
  /// the current file whole into a buffer sized by it (an
  /// allocation failure aborts the agent, every mount with it), and
  /// so did a scan. A differing length is a change, written without
  /// reading; an equal one is compared a chunk at a time; a scan
  /// reads nothing over its limit.
  #[test]
  fn huge_sparse_files_are_never_read_whole() {
    let root = temp_root("sparse");
    let dir = Dir::open(&root).unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let name = OsStr::new("config.yaml");
    let path = root.join(name);
    let sparse = |len: u64| {
      std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .unwrap()
        .set_len(len)
        .unwrap()
    };
    let tib = 1 << 40;

    sparse(tib);
    assert_eq!(
      write_preserving_inode(&dir, name, b"a: 1", uid, gid, 0o600)
        .unwrap(),
      WriteOutcome::Replaced {
        previous_empty: false
      }
    );
    assert_eq!(std::fs::read(&path).unwrap(), b"a: 1");

    // Read-only (an ro mount, unprivileged): the same, through the
    // read handle.
    sparse(tib);
    std::fs::set_permissions(&path, Permissions::from_mode(0o400))
      .unwrap();
    assert!(
      write_preserving_inode(&dir, name, b"a: 1", uid, gid, 0o400)
        .unwrap()
        .changed()
    );
    assert_eq!(std::fs::read(&path).unwrap(), b"a: 1");

    // Same length: compared, not rewritten when equal.
    assert_eq!(
      write_preserving_inode(&dir, name, b"a: 1", uid, gid, 0o400)
        .unwrap(),
      WriteOutcome::Unchanged
    );
    assert!(
      write_preserving_inode(&dir, name, b"a: 2", uid, gid, 0o400)
        .unwrap()
        .changed()
    );
    // Longer than the data by a byte, or shorter: changed.
    let long = vec![b'x'; COMPARE_CHUNK * 2 + 1];
    for data in [&long[..], &long[..long.len() - 1], b"x"] {
      write_preserving_inode(&dir, name, data, uid, gid, 0o600)
        .unwrap();
      assert_eq!(std::fs::read(&path).unwrap(), data);
      assert_eq!(
        write_preserving_inode(&dir, name, data, uid, gid, 0o600)
          .unwrap(),
        WriteOutcome::Unchanged
      );
    }

    // A scan over its limit: the size and mode, nothing read.
    sparse(tib);
    assert_eq!(
      read_file(&dir, Path::new(name), 1 << 20).unwrap(),
      Some(FileRead::TooLarge {
        perm: 0o600,
        size: tib
      })
    );
    std::fs::write(&path, "small").unwrap();
    assert_eq!(
      read_file(&dir, Path::new(name), 5).unwrap(),
      Some(FileRead::Read {
        perm: 0o600,
        data: b"small".to_vec()
      })
    );
    assert!(matches!(
      read_file(&dir, Path::new(name), 4).unwrap(),
      Some(FileRead::TooLarge { size: 5, .. })
    ));

    // A digest scan reads the same way, a chunk at a time, and
    // keeps the SHA-256 and length only.
    use sha2::Digest as _;
    for data in [&long[..], b"small", b""] {
      std::fs::write(&path, data).unwrap();
      assert_eq!(
        digest_file(&dir, Path::new(name), 1 << 20).unwrap(),
        Some(FileRead::Read {
          perm: 0o600,
          data: Hashed {
            size: data.len() as u64,
            digest: sha2::Sha256::digest(data).into(),
          }
        })
      );
    }
    sparse(tib);
    assert_eq!(
      digest_file(&dir, Path::new(name), 1 << 20).unwrap(),
      Some(FileRead::TooLarge {
        perm: 0o600,
        size: tib
      })
    );

    std::fs::remove_dir_all(&root).unwrap();
  }
}
