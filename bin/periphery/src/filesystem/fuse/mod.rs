use std::{
  collections::{BTreeSet, HashMap},
  path::{Path, PathBuf},
  sync::{
    Arc, Mutex, MutexGuard, Weak,
    atomic::{AtomicU64, Ordering},
  },
  time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::Context as _;
use cicada_client::entities::{
  filesystem::FilesystemId,
  node::{NodeEntity, NodeKind, NodeListItem},
};
use zeroize::Zeroizing;

use crate::options::FilesystemMountOptions;

mod fuser_impl;
pub mod unmount;

/// A file's mode when its node has no `perm` (Core's default).
const DEFAULT_FILE_PERM: u16 = 0o644;

/// The mountpoints whose mount thread is in its FUSE session:
/// mounting, or serving. They are what a shutdown unmounts
/// ([crate::filesystem::unmount_all]), which also ends those
/// threads. A mount which never came up (Core refused its root,
/// say) has nothing mounted: `fusermount3` fails for it, and the
/// shutdown used to ask three times and once more lazily, two
/// seconds apart.
static SESSIONS: Mutex<BTreeSet<PathBuf>> =
  Mutex::new(BTreeSet::new());

fn sessions_lock() -> MutexGuard<'static, BTreeSet<PathBuf>> {
  SESSIONS.lock().unwrap_or_else(|e| e.into_inner())
}

/// The mountpoints in a session right now, see [SESSIONS].
pub fn sessions() -> Vec<PathBuf> {
  sessions_lock().iter().cloned().collect()
}

/// Whether the mount at `mountpoint` is in its session.
pub fn in_session(mountpoint: &Path) -> bool {
  sessions_lock().contains(mountpoint)
}

/// A mount thread's stay in [SESSIONS], left when dropped.
struct Session(PathBuf);

impl Session {
  /// Enters the session of the mount at `mountpoint`. Not once the
  /// shutdown began (`shutting_down`): its unmount has read the
  /// sessions, or reads them now, and a filesystem mounted after
  /// that would stay behind when the process exits. Asked under the
  /// lock the shutdown reads them under, which it takes after it
  /// began: a session it does not see never mounts.
  fn begin(
    mountpoint: &Path,
    shutting_down: impl FnOnce() -> bool,
  ) -> Option<Session> {
    let mut sessions = sessions_lock();
    if shutting_down() {
      return None;
    }
    sessions.insert(mountpoint.to_path_buf());
    Some(Session(mountpoint.to_path_buf()))
  }
}

impl Drop for Session {
  fn drop(&mut self) {
    sessions_lock().remove(&self.0);
  }
}

pub struct FuseFs {
  /// Core requests over this mount's configured transport.
  api: crate::api::Api,
  filesystem: FilesystemId,
  /// For when specific path not provided
  root: fuser::FileAttr,
  /// Whether working with filesystem pre or post secret interpolation.
  interpolated: bool,
  /// The secret environments to interpolate, in order.
  environments: Vec<String>,
  /// When non-empty, only these UIDs (plus the mounting user) may access files.
  /// The associated bool for each uid indicates whether user has write access.
  allowed_uids: HashMap<u32, bool>,
  /// Unique per mount. If the backend ever reuses an inode number,
  /// a distinct generation keeps stale kernel handles from
  /// resolving to the new node.
  generation: fuser::Generation,
  /// Marked once the kernel session is up (the `init` callback),
  /// ie. the filesystem is being served.
  ready: &'static crate::ready::Token,
  /// Open file handles, see [OpenFile]. Handed out by `open` /
  /// `create`, dropped by `release`.
  handles: Mutex<HashMap<u64, OpenFile>>,
  /// The next handle number. Never 0: that is the "no handle"
  /// value the root directory is opened with.
  next_handle: AtomicU64,
  /// The contents snapshot each open file's handles share, see
  /// [SharedSnapshots].
  snapshots: SharedSnapshots,
  /// Orders the handlers that change a file or its handles, per
  /// inode, see [InodeLocks].
  inode_locks: InodeLocks,
}

/// Per inode, the handlers that change a file or the state of its
/// handles (`write`, `flush`, `release`, `setattr`, a writing
/// `open`) run one at a time, as they did when one thread served
/// the whole mount: the kernel serializes the writes and truncates
/// of an inode itself, but not a `flush` (the close of a duplicate
/// descriptor) or a truncating `open` against them, and the bytes
/// held back on a handle (see [HeldTail]) rely on that order.
/// Everything else (lookups, attributes, listings, reads) runs
/// concurrently. Striped: inodes sharing a stripe merely wait on
/// each other.
struct InodeLocks(Box<[Mutex<()>]>);

impl InodeLocks {
  const STRIPES: usize = 64;

  fn new() -> InodeLocks {
    InodeLocks(
      (0..InodeLocks::STRIPES).map(|_| Mutex::new(())).collect(),
    )
  }

  /// Held for the whole handler, Core round trip included.
  fn lock(&self, ino: u64) -> std::sync::MutexGuard<'_, ()> {
    self.0[(ino % InodeLocks::STRIPES as u64) as usize]
      .lock()
      .unwrap_or_else(|e| e.into_inner())
  }
}

/// One open file, keyed by the handle the kernel passes back on
/// every read / write / getattr / release.
///
/// The kernel reads in chunks (128K typically), and every chunk
/// used to be a full `FindNode` — a content read Core audits and,
/// for interpolated mounts, re-resolves — so reading a file cost
/// one fetch per chunk. The contents are fetched once at `open`,
/// or taken from another open handle of the same file (see
/// [SharedSnapshots]), and served from here until `release`: `read`
/// slices them, `getattr` with a handle sizes from them. A write or
/// truncate on the inode drops every handle's snapshot (the next
/// read fetches afresh), and handles opened for writing start
/// without one.
///
/// Attribute-only operations without a handle (`lookup`, `getattr`
/// from `ls -l` / `stat`, the id lookups of `rename` / `unlink`)
/// go through `FindNodeMetadata`, which returns the node's `size`
/// — measured after interpolation on interpolated mounts — without
/// its contents, so they fetch nothing large and leave no audit
/// record. Only `open` and `read` (and a truncate) fetch contents.
///
/// A handle also tracks the save it is part of. The kernel hands a
/// save over in pieces — `open(O_TRUNC)`, one `write` per chunk, an
/// `ftruncate` — and each piece reaches Core as its own write, none
/// of them checkpointed: a partial file is no version worth
/// restoring. The handle is marked `dirty` instead, and the save
/// records its one checkpoint, of the final contents, when the
/// handle is closed (see [FuseFs::take_save]).
///
/// And it holds back the end of a write that stops inside a
/// multi-byte UTF-8 character ([HeldTail]): Core refuses contents
/// that are not valid UTF-8, and the kernel splits a large write
/// into chunks wherever the byte count falls, as buffered writers
/// (stdio, Python's io) cut their own flushes.
struct OpenFile {
  ino: u64,
  snapshot: Option<Arc<Snapshot>>,
  /// The incomplete character the last write through this handle
  /// ended with, reported written to the kernel but not sent yet.
  held: Option<HeldTail>,
  /// The contents changed through this handle since the last
  /// checkpoint it recorded.
  dirty: bool,
  /// A `write` (or `ftruncate`) went through this handle since the
  /// last checkpoint it recorded: the contents are no longer just
  /// what `create` / `open(O_TRUNC)` left.
  written: bool,
}

/// The 1 to 3 bytes a write ended with that start a multi-byte
/// UTF-8 character, held back on the handle (see [OpenFile])
/// because Core refuses a write leaving the contents invalid
/// UTF-8. The kernel was told they are written: the next write
/// through the handle picks them up when it continues right after
/// them (the rest of the character), and anything else — another
/// write, the close (`flush` / `release`), a truncate — sends them
/// first, as they are, when Core refuses them only if they really
/// are an incomplete character. A write over all of them, or a
/// truncate cutting them off, drops them instead. A flush only
/// tries ([FuseFs::flush_held]), and a failed write leaves them
/// held as it found them. Meanwhile they count towards the size
/// the mount reports and are served by reads (see
/// [overlay_held]).
///
/// A write that starts inside a character without a held start
/// (overwriting the middle of one in place) is still refused.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HeldTail {
  /// The file offset of the first held byte.
  offset: u64,
  bytes: Vec<u8>,
}

impl HeldTail {
  /// The offset right after the held bytes: where the write
  /// continuing them starts.
  fn end(&self) -> u64 {
    self.offset + self.bytes.len() as u64
  }
}

/// How many bytes at the end of `data` start a UTF-8 character
/// they do not complete (0 to 3): what a write has to hold back
/// for Core to accept the rest. 0 when `data` ends on a character
/// boundary, or with bytes that are not UTF-8 at all (those are
/// sent, and refused).
fn incomplete_utf8_tail(data: &[u8]) -> usize {
  // A character is at most 4 bytes: its start is one of the last
  // 3 bytes, or it is complete.
  for len in 1..=data.len().min(3) {
    let tail = &data[data.len() - len..];
    // Continuation bytes (10xxxxxx): the start is further back.
    if tail[0] & 0xC0 == 0x80 {
      continue;
    }
    return match std::str::from_utf8(tail) {
      // Cut short of a valid character: `error_len` is None.
      Err(e) if e.valid_up_to() == 0 && e.error_len().is_none() => {
        len
      }
      _ => 0,
    };
  }
  0
}

/// The bytes `[offset, offset + size)` of a file as the kernel was
/// told it is: `contents` (Core's) with the `held` tails of its
/// open handles written over them, a gap before one zero filled
/// the way Core fills it.
fn overlay_held(
  contents: &[u8],
  held: &[HeldTail],
  offset: u64,
  size: u32,
) -> Vec<u8> {
  let len = held
    .iter()
    .map(HeldTail::end)
    .fold(contents.len() as u64, u64::max);
  let start = offset.min(len);
  let end = offset.saturating_add(size as u64).min(len);
  let mut range = vec![0; (end - start) as usize];
  let from_contents = end.min(contents.len() as u64);
  if start < from_contents {
    range[..(from_contents - start) as usize].copy_from_slice(
      &contents[start as usize..from_contents as usize],
    );
  }
  for tail in held {
    for (pos, byte) in (tail.offset..).zip(&tail.bytes) {
      if (start..end).contains(&pos) {
        range[(pos - start) as usize] = *byte;
      }
    }
  }
  range
}

/// The save an open handle holds, taken off it by
/// [FuseFs::take_save] to be checkpointed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingSave {
  ino: u64,
}

/// An open file's contents snapshot: the node's attributes and its
/// bytes, taken out of the fetched entity so the handles hold only
/// what `read` and `getattr` serve, in a buffer wiped when the last
/// handle referencing it closes (or a write drops it). The kernel
/// keeps its own copy in the page cache after a reply; that is the
/// host's to protect, like a tmpfs.
struct Snapshot {
  attr: fuser::FileAttr,
  /// None when the node exists but its contents could not be
  /// produced (typically an encryption key awaiting initialization).
  data: Option<Zeroizing<Vec<u8>>>,
  /// When it was fetched: shared no longer than
  /// [SharedSnapshots::MAX_AGE] after.
  fetched: Instant,
}

impl Snapshot {
  fn new(node: NodeEntity, uid: u32, gid: u32) -> Snapshot {
    let attr = node_to_file_attr(&node, uid, gid);
    Snapshot {
      attr,
      data: node.data.map(|data| Zeroizing::new(data.into_bytes())),
      fetched: Instant::now(),
    }
  }
}

/// The contents snapshot of each open file, shared by its handles:
/// an `open` (or a `read` on a handle holding none) takes the one
/// another handle of the same inode holds, rather than fetching and
/// decrypting a copy of its own, one Core content read (audited)
/// each. Only weak references are kept here, so a snapshot is
/// dropped, and wiped, once the last handle holding it closes or a
/// write drops it, and the next open fetches afresh.
///
/// A shared snapshot stands until something may have changed the
/// file: a write through this mount ([FuseFs::invalidate]), or the
/// change events Core pushes for the filesystem (its environments
/// too, when interpolated), a reconnect and **Force sync**, all of
/// which mark `changes` (see [crate::ws::MountTrigger]) — and for
/// [SharedSnapshots::MAX_AGE] at most. Some changes are never
/// evented (a secret rotated in an external store behind a mapping,
/// which Core only notices when asked), so the events alone would
/// let one long open handle (a log shipper's) pin a stale snapshot
/// for every open after it, restarts of the application included.
/// Handles holding it keep reading it, so a reader never sees the
/// contents switch mid-file; later opens fetch. Nothing is shared
/// while no event could tell that a snapshot went stale (`live`):
/// the device websocket down, or Core told about only part of the
/// mounts (see [crate::ws::declaration_complete]).
struct SharedSnapshots {
  inner: Mutex<SharedInner>,
  changes: crate::ws::MountTrigger,
  /// Whether change events can reach this mount right now.
  live: fn() -> bool,
}

#[derive(Default)]
struct SharedInner {
  /// Bumped by every change learned of, so a fetch which started
  /// before it shares nothing ([SharedSnapshots::publish]).
  epoch: u64,
  by_inode: HashMap<u64, Weak<Snapshot>>,
}

impl SharedSnapshots {
  /// How long a snapshot is shared with later opens: the staleness
  /// the kernel's attribute cache allows anyway ([FuseFs::TTL]).
  const MAX_AGE: Duration = FuseFs::TTL;

  fn new(
    changes: crate::ws::MountTrigger,
    live: fn() -> bool,
  ) -> Self {
    SharedSnapshots {
      inner: Mutex::default(),
      changes,
      live,
    }
  }

  fn lock(&self) -> std::sync::MutexGuard<'_, SharedInner> {
    let mut inner =
      self.inner.lock().expect("shared snapshots lock poisoned");
    // A change pushed since the last look: whatever is shared may
    // be stale.
    if self.changes.take_dirty() {
      inner.epoch += 1;
      inner.by_inode.clear();
    }
    inner
  }

  /// The snapshot another handle of `ino` holds, if it is still
  /// current and may be shared. Otherwise the epoch to [publish] the
  /// fresh fetch under.
  ///
  /// [publish]: SharedSnapshots::publish
  fn lookup(&self, ino: u64) -> Result<Arc<Snapshot>, u64> {
    let inner = self.lock();
    if (self.live)()
      && let Some(snapshot) =
        inner.by_inode.get(&ino).and_then(Weak::upgrade)
      && snapshot.fetched.elapsed() < SharedSnapshots::MAX_AGE
    {
      return Ok(snapshot);
    }
    Err(inner.epoch)
  }

  /// Shares `snapshot`, fetched under `epoch`, with the opens that
  /// follow, unless a change came in since the fetch began: its
  /// contents may predate that change.
  fn publish(&self, ino: u64, snapshot: &Arc<Snapshot>, epoch: u64) {
    let mut inner = self.lock();
    if inner.epoch == epoch && (self.live)() {
      inner.by_inode.insert(ino, Arc::downgrade(snapshot));
    }
  }

  /// A write through this mount changed `ino`.
  fn invalidate(&self, ino: u64) {
    let mut inner = self.lock();
    inner.epoch += 1;
    inner.by_inode.remove(&ino);
  }

  /// Forgets `ino` once no handle holds its snapshot any more.
  fn prune(&self, ino: u64) {
    let mut inner = self.lock();
    if inner
      .by_inode
      .get(&ino)
      .is_some_and(|snapshot| snapshot.strong_count() == 0)
    {
      inner.by_inode.remove(&ino);
    }
  }
}

impl FuseFs {
  const TTL: Duration = Duration::from_secs(10);
  /// The threads serving a mount's requests. Every lookup,
  /// `getattr`, `open` and write is a Core round trip, so one
  /// thread queued every process using the mount behind the
  /// slowest of them (a large file, a slow secret store). Ordering
  /// per inode is kept where it matters (see [InodeLocks]).
  const SESSION_THREADS: usize = 4;
  /// The unit of `st_blocks`, which is always 512 bytes.
  const BLOCK_SIZE: u64 = 512;
  /// `st_blksize`, the preferred I/O size. Buffered writers size
  /// their buffer by it (glibc stdio up to 8 KiB, Python's io
  /// fully), and every buffer flush is a `write` reaching Core as
  /// one request that re-encrypts the whole file, so it matches
  /// the kernel's default FUSE write size (32 pages) rather than
  /// the 512 byte block unit.
  const IO_BLOCK_SIZE: u32 = 128 * 1024;

  pub fn mount(
    FilesystemMountOptions {
      name,
      filesystem: id,
      remote_path: path,
      local_mountpoint: mountpoint,
      rw,
      interpolated,
      environments,
      uid,
      gid,
      allow,
      transport,
      ..
    }: FilesystemMountOptions,
    ready: &'static crate::ready::Token,
  ) -> anyhow::Result<()> {
    let (uid, gid) = crate::options::owner(uid, gid);

    info!(
      "[FUSE] Mounting {name} ({}) to {mountpoint:?} as {uid}:{gid} with envs={}, rw={rw}",
      id.0,
      environments.join(",")
    );

    let root = if let Some(path) = path
      && crate::filesystem::has_components(&path)
    {
      // By its metadata, like the tmpfs mount's lookup: a device
      // granted the folder's contents (`<folder>/*`) lists the
      // folder, and reads nothing of it. With the mount's
      // interpolation, which Core checks the device is granted.
      let node = crate::filesystem::find_remote(
        transport,
        &id,
        &path,
        interpolated,
        &environments,
      )?;
      // The root is served as a directory (readdir / lookup go
      // through it), so a file there would be a broken session.
      // Retrying cannot fix the configuration: give up. A single
      // file is served by a tmpfs mount (`kind=tmpfs|path=<file>`).
      if !matches!(node.kind, NodeKind::Folder) {
        return Err(anyhow::anyhow!(
          "path={path:?} is a file | FUSE mount roots must be folders, use kind=tmpfs to deliver a single file"
        ))
        .context(crate::filesystem::Unrecoverable);
      }
      item_to_file_attr(&node, uid, gid)
    } else {
      let mounted_at = SystemTime::now();
      fuser::FileAttr {
        ino: fuser::INodeNo::ROOT,
        size: 0,
        blocks: 0,
        atime: mounted_at,
        mtime: mounted_at,
        ctime: mounted_at,
        crtime: mounted_at,
        kind: fuser::FileType::Directory,
        perm: 0o755,
        nlink: 2,
        uid,
        gid,
        rdev: 0,
        blksize: FuseFs::IO_BLOCK_SIZE,
        flags: 0,
      }
    };

    let config = FuseFs::session_config(name, rw);

    // The change events the shared snapshots must not outlive: the
    // filesystem's, and with interpolation its environments'.
    let changes =
      crate::ws::register_trigger(Some(id.0.clone()), interpolated);
    let fs = FuseFs {
      api: crate::api(transport),
      filesystem: id,
      root,
      interpolated,
      environments,
      allowed_uids: allow
        .iter()
        .cloned()
        .chain([(uid, rw)])
        .collect(),
      generation: fuser::Generation(
        SystemTime::now()
          .duration_since(UNIX_EPOCH)
          .unwrap_or_default()
          .as_secs(),
      ),
      ready,
      handles: Mutex::new(HashMap::new()),
      next_handle: AtomicU64::new(1),
      snapshots: SharedSnapshots::new(changes, change_events_live),
      inode_locks: InodeLocks::new(),
    };

    // Before mount, make sure any existing mount is cleaned up.
    // This may be possible if cicada periphery did not exit cleanly.
    // Without this, the situation would cause the mount to fail.
    unmount::detach_stale(&mountpoint);

    // In its session until the mount ends: what a shutdown
    // unmounts. One which began mounts nothing any more.
    let Some(_session) =
      Session::begin(&mountpoint, crate::should_shutdown)
    else {
      return Ok(());
    };
    fuser::mount(fs, mountpoint, &config)
      .context("Failed to mount FuseFs")
  }

  /// The session: the mount's name and mode, open to every uid the
  /// mount lets in (checked per request, see [FuseFs::check_access]),
  /// served by [FuseFs::SESSION_THREADS] threads reading the same
  /// device (no cloned descriptor per thread: an extra /dev/fuse
  /// open and an ioctl that could fail the mount, for little gain at
  /// this count).
  fn session_config(name: String, rw: bool) -> fuser::Config {
    let mut config = fuser::Config::default();
    config.mount_options = vec![
      fuser::MountOption::FSName(name),
      if rw {
        fuser::MountOption::RW
      } else {
        fuser::MountOption::RO
      },
    ];
    config.acl = fuser::SessionACL::All;
    config.n_threads = Some(FuseFs::SESSION_THREADS);
    config
  }

  fn check_access(
    &self,
    req: &fuser::Request,
    write_required: bool,
  ) -> bool {
    trace!("[FUSE] GOT CHECK ACCESS FROM UID: {}", Caller(req));
    uid_allowed(&self.allowed_uids, req.uid(), write_required)
  }

  /// The Cicada inode the kernel means by `ino`. The kernel always
  /// addresses the mount root as inode 1, which is the Cicada
  /// filesystem root only without `remote=`: with one, the root is
  /// that folder's inode. Every inode (or parent inode) the kernel
  /// hands over goes through here.
  fn resolve_ino(&self, ino: u64) -> u64 {
    resolve_ino(self.root.ino.0, ino)
  }

  fn node_to_file_attr(&self, node: &NodeEntity) -> fuser::FileAttr {
    node_to_file_attr(node, self.root.uid, self.root.gid)
  }

  /// [Self::node_to_file_attr] for a metadata-only node (a
  /// `FindNodeMetadata` response), sized by its `size`.
  fn item_to_file_attr(
    &self,
    item: &NodeListItem,
  ) -> fuser::FileAttr {
    item_to_file_attr(item, self.root.uid, self.root.gid)
  }

  /// Registers an open file, with its contents snapshot when it
  /// has one (read-only opens, fetched or shared, see
  /// [SharedSnapshots]), and returns the new handle. A handle that
  /// already changed the contents (`create`, an `open(O_TRUNC)` that
  /// truncated) starts `dirty`, though not `written`.
  fn open_handle(
    &self,
    ino: u64,
    snapshot: Option<Arc<Snapshot>>,
    dirty: bool,
  ) -> fuser::FileHandle {
    let fh = self.next_handle.fetch_add(1, Ordering::Relaxed);
    self.handles.lock().expect("handles lock poisoned").insert(
      fh,
      OpenFile {
        ino,
        snapshot,
        held: None,
        dirty,
        written: false,
      },
    );
    fuser::FileHandle(fh)
  }

  /// Whether `fh` is an open handle (not the root's 0, not one
  /// released already).
  fn is_open(&self, fh: fuser::FileHandle) -> bool {
    self
      .handles
      .lock()
      .expect("handles lock poisoned")
      .contains_key(&fh.0)
  }

  /// Marks the save of an open handle as pending a checkpoint: its
  /// contents were written through it. Unknown handles are left
  /// alone.
  fn mark_written(&self, fh: fuser::FileHandle) {
    if let Some(open) = self
      .handles
      .lock()
      .expect("handles lock poisoned")
      .get_mut(&fh.0)
    {
      open.dirty = true;
      open.written = true;
    }
  }

  /// Takes the pending save off an open handle, if its contents
  /// changed since its last checkpoint. It is clean afterwards: a
  /// later write marks it again.
  ///
  /// The release of the handle takes whatever is pending. A flush
  /// (every `close` of a descriptor of it) takes it only once
  /// something was written: a close before any write is typically
  /// a shell redirect (`cmd > file`) closing its duplicate of the
  /// descriptor after the open truncated the file and before the
  /// command writes, and a checkpoint then would be of the emptied
  /// file.
  fn take_save(
    &self,
    fh: fuser::FileHandle,
    flush: bool,
  ) -> Option<PendingSave> {
    let mut handles =
      self.handles.lock().expect("handles lock poisoned");
    let open = handles.get_mut(&fh.0)?;
    if !open.dirty || (flush && !open.written) {
      return None;
    }
    open.dirty = false;
    open.written = false;
    Some(PendingSave { ino: open.ino })
  }

  /// Puts back a save [Self::take_save] took whose checkpoint
  /// failed, so the handle's release tries again (the handle holds
  /// all it needs: `save` only says which one was taken).
  fn restore_save(&self, fh: fuser::FileHandle, _save: PendingSave) {
    if let Some(open) = self
      .handles
      .lock()
      .expect("handles lock poisoned")
      .get_mut(&fh.0)
    {
      open.dirty = true;
    }
  }

  fn snapshot(&self, node: NodeEntity) -> Arc<Snapshot> {
    Arc::new(Snapshot::new(node, self.root.uid, self.root.gid))
  }

  /// The contents snapshot of `ino` another open handle shares (see
  /// [SharedSnapshots]), or else the one `fetch` produces, shared
  /// from now on.
  fn shared_snapshot<E>(
    &self,
    ino: u64,
    fetch: impl FnOnce() -> Result<Arc<Snapshot>, E>,
  ) -> Result<Arc<Snapshot>, E> {
    match self.snapshots.lookup(ino) {
      Ok(shared) => Ok(shared),
      Err(epoch) => {
        let snapshot = fetch()?;
        self.snapshots.publish(ino, &snapshot, epoch);
        Ok(snapshot)
      }
    }
  }

  /// The contents snapshot of an open handle, if it holds one.
  fn handle_snapshot(
    &self,
    fh: fuser::FileHandle,
  ) -> Option<Arc<Snapshot>> {
    self
      .handles
      .lock()
      .expect("handles lock poisoned")
      .get(&fh.0)
      .and_then(|open| open.snapshot.clone())
  }

  /// Keeps a snapshot on an open handle which had none (opened for
  /// writing, or its snapshot dropped by a write since). Unknown
  /// handles (the root's 0) are left alone.
  fn attach_snapshot(
    &self,
    fh: fuser::FileHandle,
    snapshot: Arc<Snapshot>,
  ) {
    if let Some(open) = self
      .handles
      .lock()
      .expect("handles lock poisoned")
      .get_mut(&fh.0)
    {
      open.snapshot = Some(snapshot);
    }
  }

  /// Drops every handle's snapshot of `ino`, and stops sharing it:
  /// its contents changed.
  fn invalidate(&self, ino: u64) {
    for open in self
      .handles
      .lock()
      .expect("handles lock poisoned")
      .values_mut()
    {
      if open.ino == ino {
        open.snapshot = None;
      }
    }
    self.snapshots.invalidate(ino);
  }

  /// Takes the tail held back on `fh` (see [HeldTail]), with the
  /// inode of the handle.
  fn take_held(
    &self,
    fh: fuser::FileHandle,
  ) -> Option<(u64, HeldTail)> {
    let mut handles =
      self.handles.lock().expect("handles lock poisoned");
    let open = handles.get_mut(&fh.0)?;
    open.held.take().map(|held| (open.ino, held))
  }

  /// Holds `tail` back on `fh` until the write continuing it (see
  /// [HeldTail]). Unknown handles are left alone: a write through
  /// one never holds anything back.
  fn hold(&self, fh: fuser::FileHandle, tail: HeldTail) {
    if let Some(open) = self
      .handles
      .lock()
      .expect("handles lock poisoned")
      .get_mut(&fh.0)
    {
      open.held = Some(tail);
    }
  }

  /// Sends the tail held back on `fh` (see [HeldTail]) with `send`,
  /// for a `flush`, which only tries: the tail stays held when
  /// sending it fails. A flush comes with the close of every
  /// descriptor of the handle, a duplicate's or a child process's
  /// included, while another one may still be writing the rest of
  /// the character. The release sends it for good.
  fn flush_held(
    &self,
    fh: fuser::FileHandle,
    send: impl FnOnce(u64, HeldTail) -> Result<(), fuser::Errno>,
  ) -> Result<(), fuser::Errno> {
    let Some((ino, held)) = self.take_held(fh) else {
      return Ok(());
    };
    send(ino, held.clone()).inspect_err(|_| self.hold(fh, held))
  }

  /// Takes the tails every open handle of `ino` holds back, with
  /// their handles: they are sent before a truncate.
  fn take_held_of(
    &self,
    ino: u64,
  ) -> Vec<(fuser::FileHandle, HeldTail)> {
    self
      .handles
      .lock()
      .expect("handles lock poisoned")
      .iter_mut()
      .filter(|(_, open)| open.ino == ino)
      .filter_map(|(fh, open)| {
        open.held.take().map(|held| (fuser::FileHandle(*fh), held))
      })
      .collect()
  }

  /// The tails the open handles of `ino` hold back, for what the
  /// mount reports of the file: its size and contents.
  fn held_of(&self, ino: u64) -> Vec<HeldTail> {
    self
      .handles
      .lock()
      .expect("handles lock poisoned")
      .values()
      .filter(|open| open.ino == ino)
      .filter_map(|open| open.held.clone())
      .collect()
  }

  /// Sizes `attr` (a file's, as Core has it) by what the kernel was
  /// told is written: the bytes held back on its open handles
  /// included. Otherwise the kernel takes the smaller size for the
  /// file's, and an `O_APPEND` write lands before the held bytes.
  fn with_held_size(
    &self,
    mut attr: fuser::FileAttr,
  ) -> fuser::FileAttr {
    if let Some(end) =
      self.held_of(attr.ino.0).iter().map(HeldTail::end).max()
      && end > attr.size
    {
      attr.size = end;
      attr.blocks = end.div_ceil(FuseFs::BLOCK_SIZE);
    }
    attr
  }

  fn close_handle(&self, fh: fuser::FileHandle) {
    let closed = self
      .handles
      .lock()
      .expect("handles lock poisoned")
      .remove(&fh.0);
    // Its snapshot (dropped with it) may have been the file's last.
    if let Some(closed) = closed {
      let ino = closed.ino;
      drop(closed);
      self.snapshots.prune(ino);
    }
  }
}

/// Whether the change events a shared snapshot relies on reach the
/// mounts: the device websocket is up, and Core was told of every
/// filesystem and environment the mounts use (see [SharedSnapshots]).
fn change_events_live() -> bool {
  crate::ws::is_connected() && crate::ws::declaration_complete()
}

/// See [FuseFs::check_access]: whether a request from `uid` passes
/// the mount's allow list, for a write when `write_required`. A
/// request without a uid (see [Caller]) is on no list: refused.
fn uid_allowed(
  allowed_uids: &HashMap<u32, bool>,
  uid: Option<u32>,
  write_required: bool,
) -> bool {
  let allowed = uid.and_then(|uid| allowed_uids.get(&uid));
  match (allowed, write_required) {
    (None, _) => false,
    (Some(_), false) => true,
    (Some(rw), true) => *rw,
  }
}

/// The uid a request came from, for the logs. The kernel leaves it
/// out only on an idmapped mount, which takes a capability
/// (`FUSE_ALLOW_IDMAP`) these mounts do not ask for (see
/// `FuseFs::init`): every request is expected to carry one.
struct Caller<'a>(&'a fuser::Request);

impl std::fmt::Display for Caller<'_> {
  fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
    match self.0.uid() {
      Some(uid) => write!(f, "{uid}"),
      None => f.write_str("unknown uid"),
    }
  }
}

/// See [FuseFs::resolve_ino]: the kernel's root inode (1) is the
/// mount's `root`, any other inode passes through.
fn resolve_ino(root: u64, ino: u64) -> u64 {
  if ino == fuser::INodeNo::ROOT.0 {
    root
  } else {
    ino
  }
}

/// The attributes of a node with contents: sized by the contents
/// (the interpolated ones on an interpolated mount).
fn node_to_file_attr(
  node: &NodeEntity,
  uid: u32,
  gid: u32,
) -> fuser::FileAttr {
  let size = node
    .data
    .as_ref()
    .map(|data| data.len() as u64)
    .unwrap_or_default();
  file_attr(
    node.inode,
    node.kind,
    node.perm,
    size,
    node.created_at,
    node.updated_at,
    uid,
    gid,
  )
}

/// The attributes of a metadata-only node, sized by its `size`
/// (Core measures it after interpolation when asked to).
fn item_to_file_attr(
  item: &NodeListItem,
  uid: u32,
  gid: u32,
) -> fuser::FileAttr {
  file_attr(
    item.inode,
    item.kind,
    item.perm,
    item.size,
    item.created_at,
    item.updated_at,
    uid,
    gid,
  )
}

#[allow(clippy::too_many_arguments)]
fn file_attr(
  inode: u64,
  kind: NodeKind,
  perm: Option<u16>,
  size: u64,
  created_at: cicada_client::entities::Iso8601Timestamp,
  updated_at: cicada_client::entities::Iso8601Timestamp,
  uid: u32,
  gid: u32,
) -> fuser::FileAttr {
  let (kind, perm) = match kind {
    NodeKind::Folder => {
      (fuser::FileType::Directory, perm.unwrap_or(0o755))
    }
    NodeKind::File => (
      fuser::FileType::RegularFile,
      perm.unwrap_or(DEFAULT_FILE_PERM),
    ),
  };
  // Real mtime is load-bearing: the kernel invalidates cached pages
  // when it sees mtime change, so a constant mtime pins stale file
  // contents in the page cache after backend-side updates.
  let updated_at = SystemTime::from(updated_at);
  let created_at = SystemTime::from(created_at);
  fuser::FileAttr {
    ino: fuser::INodeNo(inode),
    size,
    blocks: size.div_ceil(FuseFs::BLOCK_SIZE),
    atime: updated_at,
    mtime: updated_at,
    ctime: updated_at,
    crtime: created_at,
    kind,
    perm,
    nlink: 1,
    uid,
    gid,
    rdev: 0,
    blksize: FuseFs::IO_BLOCK_SIZE,
    flags: 0,
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// A mount is in its session from just before it mounts until
  /// its mount ends: only then has a shutdown anything to unmount.
  /// One which gets there after the shutdown began never mounts.
  #[test]
  fn a_mount_is_in_its_session_while_it_mounts_or_serves() {
    let mountpoint = Path::new("/nonexistent/cicada-fuse-session");
    assert!(!in_session(mountpoint));
    let session = Session::begin(mountpoint, || false)
      .expect("no shutdown began");
    assert!(in_session(mountpoint));
    assert!(sessions().contains(&mountpoint.to_path_buf()));
    drop(session);
    assert!(!in_session(mountpoint));
    assert!(!sessions().contains(&mountpoint.to_path_buf()));

    assert!(Session::begin(mountpoint, || true).is_none());
    assert!(!in_session(mountpoint));
  }

  /// A mount serving `root` as its root inode. No Core request is
  /// made by the handle bookkeeping under test.
  fn fuse_fs(root: u64) -> FuseFs {
    let now = SystemTime::now();
    FuseFs {
      api: crate::api::Api::new(crate::options::Transport::Ws),
      filesystem: FilesystemId("fs".into()),
      root: fuser::FileAttr {
        ino: fuser::INodeNo(root),
        size: 0,
        blocks: 0,
        atime: now,
        mtime: now,
        ctime: now,
        crtime: now,
        kind: fuser::FileType::Directory,
        perm: 0o755,
        nlink: 2,
        uid: 0,
        gid: 0,
        rdev: 0,
        blksize: FuseFs::IO_BLOCK_SIZE,
        flags: 0,
      },
      interpolated: false,
      environments: Vec::new(),
      allowed_uids: HashMap::new(),
      generation: fuser::Generation(1),
      ready: crate::ready::Token::new("test".into()),
      handles: Mutex::new(HashMap::new()),
      next_handle: AtomicU64::new(1),
      snapshots: SharedSnapshots::new(
        crate::ws::unregistered_trigger(),
        || true,
      ),
      inode_locks: InodeLocks::new(),
    }
  }

  /// A contents snapshot of file `ino` holding `data`.
  fn test_snapshot(ino: u64, data: &str) -> Arc<Snapshot> {
    Arc::new(Snapshot {
      attr: file_attr(
        ino,
        NodeKind::File,
        None,
        data.len() as u64,
        Default::default(),
        Default::default(),
        0,
        0,
      ),
      data: Some(Zeroizing::new(data.as_bytes().to_vec())),
      fetched: Instant::now(),
    })
  }

  /// Opens of a file share one snapshot (one Core read, one
  /// decrypted copy) while a handle holds it. Once the last one
  /// closes it is gone, wiped, and the next open fetches.
  #[test]
  fn opens_of_a_file_share_one_snapshot() {
    let fs = fuse_fs(1);
    let fetches = std::cell::Cell::new(0);
    let fetch = || {
      fetches.set(fetches.get() + 1);
      Ok::<_, ()>(test_snapshot(5, "v1"))
    };
    let first = fs.shared_snapshot(5, fetch).unwrap();
    let a = fs.open_handle(5, Some(first.clone()), false);
    let second = fs.shared_snapshot(5, fetch).unwrap();
    assert!(Arc::ptr_eq(&first, &second));
    assert_eq!(fetches.get(), 1);
    let b = fs.open_handle(5, Some(second), false);
    // Another file has its own.
    let other = fs
      .shared_snapshot(6, || Ok::<_, ()>(test_snapshot(6, "x")))
      .unwrap();
    assert!(!Arc::ptr_eq(&first, &other));

    // Closing one handle leaves it shared by the other.
    fs.close_handle(a);
    assert!(Arc::ptr_eq(
      &fs.shared_snapshot(5, fetch).unwrap(),
      &first
    ));
    assert_eq!(fetches.get(), 1);
    // The last close drops it: the next open fetches.
    let weak = Arc::downgrade(&first);
    drop(first);
    fs.close_handle(b);
    assert!(weak.upgrade().is_none());
    assert!(
      !fs.snapshots.inner.lock().unwrap().by_inode.contains_key(&5)
    );
    fs.shared_snapshot(5, fetch).unwrap();
    assert_eq!(fetches.get(), 2);
  }

  /// A write through the mount ends the sharing: the file's handles
  /// drop their snapshot (their next read fetches), so does the next
  /// open, and a fetch a write lands during shares nothing, its
  /// contents maybe predating the write.
  #[test]
  fn a_write_stops_sharing_the_snapshot() {
    let fs = fuse_fs(1);
    let shared = fs
      .shared_snapshot(5, || Ok::<_, ()>(test_snapshot(5, "v1")))
      .unwrap();
    let fh = fs.open_handle(5, Some(shared), false);
    fs.invalidate(5);
    assert!(fs.handle_snapshot(fh).is_none());
    let fetched = std::cell::Cell::new(0);
    let fetch = || {
      fetched.set(fetched.get() + 1);
      Ok::<_, ()>(test_snapshot(5, "v2"))
    };
    let fresh = fs.shared_snapshot(5, fetch).unwrap();
    fs.attach_snapshot(fh, fresh);
    assert_eq!(fetched.get(), 1);
    // Shared again from there.
    fs.shared_snapshot(5, fetch).unwrap();
    assert_eq!(fetched.get(), 1);

    let straddling = fs
      .shared_snapshot(7, || {
        fs.invalidate(7);
        Ok::<_, ()>(test_snapshot(7, "maybe stale"))
      })
      .unwrap();
    let held = fs.open_handle(7, Some(straddling), false);
    assert!(fs.shared_snapshot(7, || Err(())).is_err());
    fs.close_handle(held);
    fs.close_handle(fh);
  }

  /// A change Core pushes for the filesystem (or a reconnect, or
  /// Force sync, which mark the mount's trigger the same way) ends
  /// the sharing too, as for a fetch it arrives during. The handles
  /// reading the old snapshot keep it, so no reader sees the
  /// contents switch mid-file.
  #[test]
  fn a_change_event_stops_sharing_snapshots() {
    let fs = fuse_fs(1);
    let old = fs
      .shared_snapshot(5, || Ok::<_, ()>(test_snapshot(5, "v1")))
      .unwrap();
    let fh = fs.open_handle(5, Some(old.clone()), false);
    fs.snapshots.changes.wake();
    let fetched = std::cell::Cell::new(0);
    let new = fs
      .shared_snapshot(5, || {
        fetched.set(fetched.get() + 1);
        Ok::<_, ()>(test_snapshot(5, "v2"))
      })
      .unwrap();
    assert_eq!(fetched.get(), 1);
    assert!(!Arc::ptr_eq(&old, &new));
    // The open handle reads on what it opened with.
    assert!(Arc::ptr_eq(&fs.handle_snapshot(fh).unwrap(), &old));
    // The fresh snapshot is the one shared now.
    let reopened = fs.open_handle(5, Some(new.clone()), false);
    assert!(Arc::ptr_eq(
      &fs.shared_snapshot(5, || Err(())).unwrap(),
      &new
    ));

    let straddling = fs
      .shared_snapshot(6, || {
        fs.snapshots.changes.wake();
        Ok::<_, ()>(test_snapshot(6, "maybe stale"))
      })
      .unwrap();
    let held = fs.open_handle(6, Some(straddling), false);
    assert!(fs.shared_snapshot(6, || Err(())).is_err());
    for handle in [fh, reopened, held] {
      fs.close_handle(handle);
    }
  }

  /// While the device websocket is down, no event could tell that a
  /// snapshot went stale: nothing is shared, every open fetches.
  #[test]
  fn nothing_is_shared_without_change_events() {
    let mut fs = fuse_fs(1);
    fs.snapshots =
      SharedSnapshots::new(crate::ws::unregistered_trigger(), || {
        false
      });
    let first = fs
      .shared_snapshot(5, || Ok::<_, ()>(test_snapshot(5, "v1")))
      .unwrap();
    let fh = fs.open_handle(5, Some(first.clone()), false);
    let fetched = std::cell::Cell::new(false);
    let second = fs
      .shared_snapshot(5, || {
        fetched.set(true);
        Ok::<_, ()>(test_snapshot(5, "v1"))
      })
      .unwrap();
    assert!(fetched.get());
    assert!(!Arc::ptr_eq(&first, &second));
    fs.close_handle(fh);
  }

  /// A snapshot is shared for [SharedSnapshots::MAX_AGE] at most:
  /// a change Core never pushes (a secret rotated in an external
  /// store) used to stay invisible to every later open while any
  /// handle held the old snapshot, a log shipper's keeping it for
  /// days.
  #[test]
  fn shared_snapshots_age_out() {
    let fs = fuse_fs(1);
    let fetch = |age: Duration| {
      move || {
        let mut snapshot = Arc::into_inner(test_snapshot(5, "v1"))
          .expect("a fresh snapshot");
        snapshot.fetched = Instant::now() - age;
        Ok::<_, ()>(Arc::new(snapshot))
      }
    };
    let young = fs.shared_snapshot(5, fetch(Duration::ZERO)).unwrap();
    let fh = fs.open_handle(5, Some(young.clone()), false);
    assert!(Arc::ptr_eq(
      &fs.shared_snapshot(5, || Err(())).unwrap(),
      &young
    ));
    fs.close_handle(fh);
    drop(young);

    let old = fs
      .shared_snapshot(
        5,
        fetch(SharedSnapshots::MAX_AGE + Duration::from_secs(1)),
      )
      .unwrap();
    let fh = fs.open_handle(5, Some(old.clone()), false);
    let fetched = std::cell::Cell::new(false);
    let fresh = fs
      .shared_snapshot(5, || {
        fetched.set(true);
        Ok::<_, ()>(test_snapshot(5, "v2"))
      })
      .unwrap();
    assert!(fetched.get());
    assert!(!Arc::ptr_eq(&old, &fresh));
    // The handle reads on what it opened with.
    assert!(Arc::ptr_eq(&fs.handle_snapshot(fh).unwrap(), &old));
    fs.close_handle(fh);
  }

  /// A mount is served by several threads (it was one, queueing
  /// every process on the mount behind each Core round trip).
  #[test]
  fn sessions_run_several_threads() {
    let config = FuseFs::session_config("app".into(), false);
    assert_eq!(config.n_threads, Some(FuseFs::SESSION_THREADS));
    const { assert!(FuseFs::SESSION_THREADS > 1) };
    assert_eq!(
      config.mount_options,
      [
        fuser::MountOption::FSName("app".into()),
        fuser::MountOption::RO
      ]
    );
    assert_eq!(config.acl, fuser::SessionACL::All);
  }

  /// A uid passes the allow list it is on, for a write only with
  /// write access. A request without a uid passes none.
  #[test]
  fn requests_pass_the_allow_list_by_uid() {
    let allowed = HashMap::from([(1000, true), (1001, false)]);
    assert!(uid_allowed(&allowed, Some(1000), false));
    assert!(uid_allowed(&allowed, Some(1000), true));
    assert!(uid_allowed(&allowed, Some(1001), false));
    assert!(!uid_allowed(&allowed, Some(1001), true));
    for write_required in [false, true] {
      assert!(!uid_allowed(&allowed, Some(1002), write_required));
      assert!(!uid_allowed(&allowed, None, write_required));
    }
  }

  /// The changing handlers of one inode run one at a time, those of
  /// other inodes alongside.
  #[test]
  fn inode_locks_order_one_inode_only() {
    let locks = Arc::new(InodeLocks::new());
    let held = locks.lock(5);
    let (tx, rx) = std::sync::mpsc::channel();
    for ino in [5, 6] {
      let (locks, tx) = (locks.clone(), tx.clone());
      std::thread::spawn(move || {
        let _guard = locks.lock(ino);
        tx.send(ino).unwrap();
      });
    }
    assert_eq!(rx.recv_timeout(Duration::from_secs(10)), Ok(6));
    assert!(rx.recv_timeout(Duration::from_millis(100)).is_err());
    drop(held);
    assert_eq!(rx.recv_timeout(Duration::from_secs(10)), Ok(5));
  }

  #[test]
  fn kernel_root_resolves_to_the_mount_root() {
    // No path=: the kernel's root is the filesystem root.
    let fs = fuse_fs(1);
    assert_eq!(fs.resolve_ino(1), 1);
    assert_eq!(fs.resolve_ino(7), 7);
    // path=conf (inode 57): the kernel's root is the folder, and
    // every other inode (the filesystem root included, which the
    // kernel never hands over as such) passes through.
    let fs = fuse_fs(57);
    assert_eq!(fs.resolve_ino(1), 57);
    assert_eq!(fs.resolve_ino(57), 57);
    assert_eq!(fs.resolve_ino(7), 7);
  }

  #[test]
  fn a_save_checkpoints_once_per_change() {
    let fs = fuse_fs(1);
    let flush = true;
    let release = false;

    // Opened for reading, or for writing without writing: no save.
    let fh = fs.open_handle(5, None, false);
    assert!(fs.is_open(fh));
    assert_eq!(fs.take_save(fh, flush), None);
    assert_eq!(fs.take_save(fh, release), None);

    // Any number of writes: one save, taken once.
    fs.mark_written(fh);
    fs.mark_written(fh);
    let save = PendingSave { ino: 5 };
    assert_eq!(fs.take_save(fh, flush), Some(save));
    assert_eq!(fs.take_save(fh, flush), None);
    assert_eq!(fs.take_save(fh, release), None);

    // Written again after a flush: another save.
    fs.mark_written(fh);
    assert_eq!(fs.take_save(fh, flush), Some(save));

    // A failed checkpoint is put back for the release.
    fs.restore_save(fh, save);
    assert_eq!(fs.take_save(fh, release), Some(save));

    fs.close_handle(fh);
    assert!(!fs.is_open(fh));
    fs.mark_written(fh);
    assert_eq!(fs.take_save(fh, release), None);
  }

  #[test]
  fn a_truncating_open_saves_on_the_close_after_its_writes() {
    let fs = fuse_fs(1);
    let flush = true;
    let release = false;
    let save = PendingSave { ino: 5 };

    // `printf x > file`: the shell opens with O_TRUNC (the open
    // truncates), closes its duplicate of the descriptor, then the
    // command writes and exits. Only the last close checkpoints,
    // the written contents.
    let fh = fs.open_handle(5, None, true);
    assert_eq!(fs.take_save(fh, flush), None);
    fs.mark_written(fh);
    assert_eq!(fs.take_save(fh, flush), Some(save));
    assert_eq!(fs.take_save(fh, release), None);

    // `: > file`: truncated, never written, the release records
    // the emptied file.
    let fh = fs.open_handle(5, None, true);
    assert_eq!(fs.take_save(fh, flush), None);
    assert_eq!(fs.take_save(fh, flush), None);
    assert_eq!(fs.take_save(fh, release), Some(save));
  }

  #[test]
  fn a_created_file_starts_its_save() {
    let fs = fuse_fs(1);
    let flush = true;
    let release = false;
    // `create` changed the contents already: closed without a
    // write, the release still checkpoints it, as a create would.
    let fh = fs.open_handle(9, None, true);
    let created = PendingSave { ino: 9 };
    assert_eq!(fs.take_save(fh, flush), None);
    assert_eq!(fs.take_save(fh, release), Some(created));
    fs.restore_save(fh, created);
    assert_eq!(fs.take_save(fh, release), Some(created));

    // Created and written: the flush records it.
    let fh = fs.open_handle(10, None, true);
    fs.mark_written(fh);
    assert_eq!(
      fs.take_save(fh, flush),
      Some(PendingSave { ino: 10 })
    );
    // Other handles are untouched.
    let other = fs.open_handle(9, None, false);
    assert_eq!(fs.take_save(other, release), None);
  }

  #[test]
  fn incomplete_utf8_tails_are_found() {
    let e_acute = "é".as_bytes(); // 2 bytes
    let euro = "€".as_bytes(); // 3 bytes
    let crab = "🦀".as_bytes(); // 4 bytes
    // Ending on a character boundary.
    assert_eq!(incomplete_utf8_tail(b""), 0);
    assert_eq!(incomplete_utf8_tail(b"abc"), 0);
    assert_eq!(incomplete_utf8_tail(e_acute), 0);
    assert_eq!(incomplete_utf8_tail(euro), 0);
    assert_eq!(incomplete_utf8_tail(crab), 0);
    assert_eq!(incomplete_utf8_tail("a🦀".as_bytes()), 0);
    // Cut inside a character: its start.
    assert_eq!(incomplete_utf8_tail(&e_acute[..1]), 1);
    assert_eq!(incomplete_utf8_tail(&euro[..1]), 1);
    assert_eq!(incomplete_utf8_tail(&euro[..2]), 2);
    assert_eq!(incomplete_utf8_tail(&crab[..1]), 1);
    assert_eq!(incomplete_utf8_tail(&crab[..2]), 2);
    assert_eq!(incomplete_utf8_tail(&crab[..3]), 3);
    let cut = [b"abc".as_slice(), &crab[..3]].concat();
    assert_eq!(incomplete_utf8_tail(&cut), 3);
    // Not UTF-8 at all (a stray continuation byte, an impossible
    // start, a start followed by ASCII): nothing held, sent to be
    // refused.
    assert_eq!(incomplete_utf8_tail(b"\xA9"), 0);
    assert_eq!(incomplete_utf8_tail(b"a\xFF"), 0);
    assert_eq!(incomplete_utf8_tail(b"\xC0"), 0);
    assert_eq!(incomplete_utf8_tail(b"\xE2a"), 0);
    assert_eq!(incomplete_utf8_tail(b"\xA9\xA9\xA9"), 0);
  }

  #[test]
  fn reads_include_held_bytes() {
    let held = |offset: u64, bytes: &[u8]| HeldTail {
      offset,
      bytes: bytes.to_vec(),
    };
    // Core has "caf", the first byte of `é` is held at 3.
    let tails = [held(3, b"\xC3")];
    assert_eq!(overlay_held(b"caf", &tails, 0, 100), b"caf\xC3");
    assert_eq!(overlay_held(b"caf", &tails, 2, 1), b"f");
    assert_eq!(overlay_held(b"caf", &tails, 3, 10), b"\xC3");
    assert_eq!(overlay_held(b"caf", &tails, 4, 10), b"");
    assert_eq!(overlay_held(b"caf", &tails, 99, 10), b"");
    // Held over existing contents, and past the end (zero filled
    // up to it, as Core fills a write past the end).
    assert_eq!(
      overlay_held(b"abcdef", &[held(1, b"\xE2\x82")], 0, 6),
      b"a\xE2\x82def"
    );
    assert_eq!(
      overlay_held(b"ab", &[held(4, b"\xC3")], 0, 10),
      b"ab\0\0\xC3"
    );
    // Nothing held: the plain range.
    assert_eq!(overlay_held(b"hello", &[], 1, 3), b"ell");
  }

  #[test]
  fn held_bytes_are_per_handle_and_size_the_file() {
    let fs = fuse_fs(1);
    let tail = HeldTail {
      offset: 10,
      bytes: vec![0xC3],
    };
    let fh = fs.open_handle(5, None, false);
    let other = fs.open_handle(5, None, false);
    let elsewhere = fs.open_handle(6, None, false);
    assert_eq!(fs.take_held(fh), None);

    fs.hold(fh, tail.clone());
    assert_eq!(fs.held_of(5), vec![tail.clone()]);
    assert!(fs.held_of(6).is_empty());
    // The file is as long as the kernel was told: past Core's 10
    // bytes by the held one, never shorter than Core's.
    let attr = |ino: u64, size: u64| {
      file_attr(
        ino,
        NodeKind::File,
        None,
        size,
        Default::default(),
        Default::default(),
        0,
        0,
      )
    };
    let sized = fs.with_held_size(attr(5, 10));
    assert_eq!((sized.size, sized.blocks), (11, 1));
    assert_eq!(fs.with_held_size(attr(5, 20)).size, 20);
    assert_eq!(fs.with_held_size(attr(6, 10)).size, 10);

    // Taken once, with the handle's inode.
    assert_eq!(fs.take_held(fh), Some((5, tail.clone())));
    assert_eq!(fs.take_held(fh), None);
    assert_eq!(fs.with_held_size(attr(5, 10)).size, 10);

    // A truncate takes what every handle of the file holds.
    fs.hold(fh, tail.clone());
    fs.hold(other, tail.clone());
    fs.hold(elsewhere, tail.clone());
    let mut taken = fs.take_held_of(5);
    taken.sort_by_key(|(fh, _)| fh.0);
    assert_eq!(
      taken,
      vec![(fh, tail.clone()), (other, tail.clone())]
    );
    assert!(fs.held_of(5).is_empty());
    assert_eq!(fs.held_of(6), vec![tail.clone()]);

    // Released handles hold nothing, and hold nothing more.
    fs.close_handle(elsewhere);
    assert!(fs.held_of(6).is_empty());
    fs.hold(elsewhere, tail);
    assert!(fs.held_of(6).is_empty());
  }

  /// A flush may come from a descriptor closed while another one of
  /// the same handle still writes (a child process's copy): a tail
  /// Core refuses then stays held for the write continuing it,
  /// rather than being lost and failing that write.
  #[test]
  fn a_refused_flush_keeps_the_held_tail() {
    let fs = fuse_fs(1);
    let tail = HeldTail {
      offset: 3,
      bytes: vec![0xC3],
    };
    let fh = fs.open_handle(5, None, false);
    // Nothing held: nothing sent.
    assert_eq!(
      fs.flush_held(fh, |_, _| panic!("nothing to send")),
      Ok(())
    );

    fs.hold(fh, tail.clone());
    assert_eq!(
      fs.flush_held(fh, |ino, sent| {
        assert_eq!((ino, &sent), (5, &tail));
        Err(fuser::Errno::EIO)
      }),
      Err(fuser::Errno::EIO)
    );
    assert_eq!(fs.held_of(5), vec![tail.clone()]);

    // Sent: no longer held.
    assert_eq!(fs.flush_held(fh, |_, _| Ok(())), Ok(()));
    assert!(fs.held_of(5).is_empty());
  }
}
