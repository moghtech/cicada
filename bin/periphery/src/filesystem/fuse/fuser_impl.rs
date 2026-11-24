use cicada_client::{
  api::{
    read::{FindNode, FindNodeMetadata, ListNodes},
    write::{
      CreateNode, DeleteNode, UpdateNode, UpdateNodeData,
      UpdateNodeDataBytes,
    },
  },
  entities::node::{NodeKind, NodeListItem},
  reqwest::StatusCode,
};
use fuser::*;

use crate::filesystem::fuse::{
  Caller, FuseFs, HeldTail, PendingSave, incomplete_utf8_tail,
  overlay_held,
};

/// The errno for a failed Core request: ENOTCONN when Core is
/// unreachable — instant over the websocket (requests fail fast
/// while the link is down), after the connect timeout over http —
/// EFBIG when the file is too large for the transport (over the
/// websocket, Core answers 413 in place of a response over the
/// message limit; over http, the request body was over Core's 2 MiB
/// limit or a proxy's, see [crate::api::too_large]), otherwise the
/// operation's own fallback.
fn errno_for(e: &anyhow::Error, fallback: Errno) -> Errno {
  if crate::api::core_unreachable(e) {
    Errno::ENOTCONN
  } else if crate::api::too_large(e) {
    Errno::EFBIG
  } else {
    fallback
  }
}

/// Whether Core answered the request with `status`.
fn has_status(e: &anyhow::Error, status: StatusCode) -> bool {
  e.downcast_ref::<StatusCode>() == Some(&status)
}

/// [errno_for] of a request addressing an inode the kernel handed
/// over (rather than a parent and a name): ESTALE when Core no
/// longer has the node (404). The kernel caches names for
/// [FuseFs::TTL], so one can still point at a node that is gone:
/// replaced by a rename over it (see [FuseFs::replace_file]) or
/// deleted from elsewhere. A path based call (`open`, `stat`, ...)
/// retries once with a fresh lookup on ESTALE, where ENOENT would
/// fail it outright.
fn errno_for_inode(e: &anyhow::Error, fallback: Errno) -> Errno {
  if has_status(e, StatusCode::NOT_FOUND) {
    Errno::ESTALE
  } else {
    errno_for(e, fallback)
  }
}

/// Whether Core answered a read of a file's contents (FindNode) with
/// what it answers for contents it cannot produce now: 409 (the
/// file's encryption key awaits initialization, or is archived) or
/// 503 (its KMS or key provider cannot be reached). The file exists:
/// an I/O failure (EIO), never a missing or stale file. (A Core from
/// before decision D28 served such a file with `data: null`, which
/// a read answers with EIO as well.)
fn contents_unavailable(e: &anyhow::Error) -> bool {
  has_status(e, StatusCode::CONFLICT)
    || has_status(e, StatusCode::SERVICE_UNAVAILABLE)
}

/// [errno_for_inode] of a read of a file's contents: EIO for the
/// answers of [contents_unavailable].
fn contents_errno(e: &anyhow::Error, fallback: Errno) -> Errno {
  if contents_unavailable(e) {
    Errno::EIO
  } else {
    errno_for_inode(e, fallback)
  }
}

/// The errno for a failed request creating or renaming an entry by
/// name (create, mkdir, rename): EEXIST when the name was taken
/// meanwhile, by another process or device (409), ENOENT when a
/// node or the destination folder is gone (404). Tolerant callers
/// (`mkdir -p`, an `O_CREAT` retry) rely on those, where EIO fails
/// them.
fn entry_errno(e: &anyhow::Error) -> Errno {
  if has_status(e, StatusCode::CONFLICT) {
    Errno::EEXIST
  } else if has_status(e, StatusCode::NOT_FOUND) {
    Errno::ENOENT
  } else {
    errno_for(e, Errno::EIO)
  }
}

/// The largest size a truncate grows a file to. Every write's
/// response carries the whole file back, JSON escaped, and a byte
/// escapes to at most six (`\u0000` for the zeros a truncate
/// fills in): capped at an eighth of
/// [cicada_client::ws::MAX_MESSAGE_BYTES], the file always comes
/// back over the device websocket in one message, where a larger
/// one would take the connection down.
const MAX_GROWN_SIZE: u64 =
  (cicada_client::ws::MAX_MESSAGE_BYTES / 8) as u64;

/// What a truncate of a file to a new size comes down to (see
/// [FuseFs::truncate]).
#[derive(Debug, PartialEq, Eq)]
enum TruncatePlan {
  /// The file already has that size: nothing is written.
  Unchanged,
  /// A one byte write at `offset`, the new last byte, which Core
  /// zero fills up to.
  Grow { offset: u64 },
  /// Growing past [MAX_GROWN_SIZE]: refused with EFBIG.
  TooBig,
  /// Cut down to the new size.
  Shrink,
}

fn plan_truncate(current: u64, new_size: u64) -> TruncatePlan {
  match new_size.cmp(&current) {
    std::cmp::Ordering::Equal => TruncatePlan::Unchanged,
    std::cmp::Ordering::Greater if new_size > MAX_GROWN_SIZE => {
      TruncatePlan::TooBig
    }
    std::cmp::Ordering::Greater => TruncatePlan::Grow {
      offset: new_size - 1,
    },
    std::cmp::Ordering::Less => TruncatePlan::Shrink,
  }
}

/// Whether a write sending its bytes from `start`, to a file Core
/// holds `size` bytes of, grows the file past [MAX_GROWN_SIZE] by
/// zero filling the gap before `start`: Core fills it, as for the
/// truncate this amounts to, so it is refused the same way (see
/// [plan_truncate]), with EFBIG.
fn grows_past_limit(start: u64, size: u64) -> bool {
  start > size && start > MAX_GROWN_SIZE
}

/// Renames Core has no equivalent for: swapping two names
/// (`RENAME_EXCHANGE`) and overlay whiteouts (`RENAME_WHITEOUT`).
fn unsupported_rename(flags: RenameFlags) -> bool {
  flags.intersects(
    RenameFlags::RENAME_EXCHANGE | RenameFlags::RENAME_WHITEOUT,
  )
}

/// What a rename comes down to, by POSIX rules, given the node
/// already holding the destination name (if any).
#[derive(Debug, PartialEq, Eq)]
enum RenamePlan {
  /// The destination name is free: rename / move the node.
  Move,
  /// Source and destination are the same node: nothing to do.
  Noop,
  /// A file over a file, see [FuseFs::replace_file].
  ReplaceFile,
  /// A folder over a folder: the destination is removed (refused
  /// with ENOTEMPTY unless it is empty, see
  /// [FuseFs::remove_empty_folder]), then the source moves in.
  /// Not atomic: a failed move leaves the destination folder
  /// archived.
  ReplaceFolder,
  /// Refused with this errno.
  Refuse(Errno),
}

/// What a `write` of `data` at `offset` comes down to, given the
/// incomplete character the handle holds back from its last write
/// (see [HeldTail]).
#[derive(Debug, PartialEq, Eq)]
struct WritePlan {
  /// Held bytes this write neither continues nor overwrites: sent
  /// first, as they are.
  send_held: Option<HeldTail>,
  /// What goes to Core, at its offset: the held bytes this write
  /// continues, then the write, less an incomplete character it
  /// ends with. None when that leaves nothing.
  send: Option<(u64, Vec<u8>)>,
  /// The incomplete character the write ends with, held back for
  /// the next one (only with `can_hold`).
  hold: Option<HeldTail>,
  /// The held bytes the write takes over, continuing them or
  /// writing over them whole: held again should sending `send`
  /// fail, since the failed write changes nothing and the kernel
  /// still counts them written.
  taken: Option<HeldTail>,
}

fn plan_write(
  held: Option<HeldTail>,
  offset: u64,
  data: &[u8],
  can_hold: bool,
) -> WritePlan {
  let mut start = offset;
  let mut bytes = Vec::with_capacity(data.len() + 3);
  let (send_held, taken) = match held {
    // The rest of the character (and on): sent together.
    Some(held) if held.end() == offset => {
      start = held.offset;
      bytes.extend_from_slice(&held.bytes);
      (None, Some(held))
    }
    // Overwritten whole by this write: never sent.
    Some(held)
      if offset <= held.offset
        && offset.saturating_add(data.len() as u64) >= held.end() =>
    {
      (None, Some(held))
    }
    held => (held, None),
  };
  bytes.extend_from_slice(data);
  let tail = if can_hold {
    incomplete_utf8_tail(&bytes)
  } else {
    0
  };
  let tail = bytes.split_off(bytes.len() - tail);
  let hold = (!tail.is_empty()).then(|| HeldTail {
    offset: start + bytes.len() as u64,
    bytes: tail,
  });
  WritePlan {
    send_held,
    send: (!bytes.is_empty()).then_some((start, bytes)),
    hold,
    taken,
  }
}

/// Sends the tails `held` back on a file's handles (see [HeldTail])
/// before a truncate to `new_size`, each with `send`: every one the
/// truncate leaves a byte of, whatever became of the others, since
/// the kernel was told they are all written. Those it cuts off
/// entirely are dropped. The first failure is the truncate's.
fn send_held_before_truncate(
  held: Vec<(FileHandle, HeldTail)>,
  new_size: u64,
  mut send: impl FnMut(FileHandle, HeldTail) -> Result<(), Errno>,
) -> Result<(), Errno> {
  let mut result = Ok(());
  for (fh, tail) in held {
    if new_size > tail.offset
      && let Err(errno) = send(fh, tail)
    {
      result = result.and(Err(errno));
    }
  }
  result
}

/// Whether an `unlink` (`rmdir: false`) or `rmdir` may remove a
/// node of `kind`, by POSIX rules: `unlink` removes files only
/// (EISDIR), `rmdir` folders only (ENOTDIR), and only empty ones,
/// which [FuseFs::remove_empty_folder] checks. The kernel checks
/// the kind against its cached entry first, which can be up to
/// [FuseFs::TTL] old.
fn check_remove(kind: NodeKind, rmdir: bool) -> Result<(), Errno> {
  match (kind, rmdir) {
    (NodeKind::File, false) | (NodeKind::Folder, true) => Ok(()),
    (NodeKind::Folder, false) => Err(Errno::EISDIR),
    (NodeKind::File, true) => Err(Errno::ENOTDIR),
  }
}

/// Whether a node with mode `perm` is executable (or, a folder,
/// searchable) for `access(X_OK)`. By the owner's bit: the mount
/// presents every node as owned by the mounting user, and the uids
/// `allow=` grants get the owner's access, not the group's or
/// others'.
fn executable(perm: u16) -> bool {
  perm & 0o100 != 0
}

fn plan_rename(
  source: &NodeListItem,
  existing: Option<&NodeListItem>,
  flags: RenameFlags,
) -> RenamePlan {
  let Some(existing) = existing else {
    return RenamePlan::Move;
  };
  if existing.id.0 == source.id.0 {
    return RenamePlan::Noop;
  }
  if flags.contains(RenameFlags::RENAME_NOREPLACE) {
    return RenamePlan::Refuse(Errno::EEXIST);
  }
  match (source.kind, existing.kind) {
    (NodeKind::File, NodeKind::File) => RenamePlan::ReplaceFile,
    (NodeKind::Folder, NodeKind::Folder) => RenamePlan::ReplaceFolder,
    (NodeKind::File, NodeKind::Folder) => {
      RenamePlan::Refuse(Errno::EISDIR)
    }
    (NodeKind::Folder, NodeKind::File) => {
      RenamePlan::Refuse(Errno::ENOTDIR)
    }
  }
}

impl Filesystem for FuseFs {
  fn init(
    &mut self,
    _req: &Request,
    config: &mut KernelConfig,
  ) -> std::io::Result<()> {
    // `open(O_TRUNC)` arrives as one `open` carrying the flag,
    // instead of an `open` and a handle-less `setattr`, so the
    // truncate belongs to the handle's save and records no
    // checkpoint of its own (see [super::OpenFile]). Every kernel
    // since 2.6.24 supports it.
    if let Err(unsupported) =
      config.add_capabilities(InitFlags::FUSE_ATOMIC_O_TRUNC)
    {
      warn!(
        "[FUSE] Kernel lacks {unsupported:?} | open(O_TRUNC) records a checkpoint of the emptied file"
      );
    }
    // Not asked for: `FUSE_HANDLE_KILLPRIV_V2` (the kernel keeps
    // clearing suid / sgid itself, so the `kill_suid_gid` of `open`,
    // `create` and `setattr` is never set) and `FUSE_ALLOW_IDMAP`
    // (every request carries its caller's uid, see [Caller]).

    // The kernel session is up: the filesystem is being served.
    self.ready.ready();
    Ok(())
  }

  fn access(
    &self,
    req: &Request,
    INodeNo(ino): INodeNo,
    mask: AccessFlags,
    reply: ReplyEmpty,
  ) {
    trace!("GOT ACCESS FROM UID: {}", Caller(req));
    // `test -w` / access(W_OK) must agree with what a write
    // would get: a uid granted read-only access is refused.
    if !self.check_access(req, mask.contains(AccessFlags::W_OK)) {
      debug!("DENY ACCESS to {}", Caller(req));
      reply.error(Errno::EACCES);
      return;
    }
    // `test -x` / access(X_OK) (and `cd`, which asks the same of a
    // folder) must agree with the mode the node is listed with.
    if mask.contains(AccessFlags::X_OK) {
      match self.perm(ino) {
        Ok(perm) if executable(perm) => {}
        Ok(perm) => {
          debug!(
            "DENY ACCESS(X_OK) to {} | mode {perm:o} | inode: {ino}",
            Caller(req)
          );
          reply.error(Errno::EACCES);
          return;
        }
        Err(errno) => {
          reply.error(errno);
          return;
        }
      }
    }
    reply.ok();
  }

  // ======
  //  READ
  // ======

  fn readdir(
    &self,
    req: &fuser::Request,
    INodeNo(ino): INodeNo,
    _fh: FileHandle,
    offset: u64,
    mut reply: fuser::ReplyDirectory,
  ) {
    if !self.check_access(req, false) {
      debug!("DENY READDIR to {}", Caller(req));
      reply.error(Errno::EACCES);
      return;
    }
    let ino = self.resolve_ino(ino);
    let nodes = match self
      .api
      .read(ListNodes::all(self.filesystem.clone(), ino))
    {
      Ok(node) => node,
      Err(e) => {
        debug!(
          "READDIR FAILED: Could not list children nodes | inode: {ino} | {e:#}"
        );
        reply.error(errno_for(&e, Errno::ENOENT));
        return;
      }
    };

    let mut entries = vec![
      (ino, FileType::Directory, "."),
      (ino, FileType::Directory, ".."),
    ];

    entries.extend(nodes.iter().map(|node| {
      let kind = match node.kind {
        NodeKind::Folder => FileType::Directory,
        NodeKind::File => FileType::RegularFile,
      };
      (node.inode, kind, node.name.as_str())
    }));

    for (i, (ino, kind, name)) in
      entries.into_iter().enumerate().skip(offset as usize)
    {
      // i + 1 means the index of the next entry
      if reply.add(INodeNo(ino), (i + 1) as u64, kind, name) {
        break;
      }
    }

    reply.ok();
  }

  fn lookup(
    &self,
    req: &fuser::Request,
    INodeNo(parent): INodeNo,
    name: &std::ffi::OsStr,
    reply: fuser::ReplyEntry,
  ) {
    if !self.check_access(req, false) {
      debug!("DENY LOOKUP to {}", Caller(req));
      reply.error(Errno::EACCES);
      return;
    }
    let parent = self.resolve_ino(parent);
    let Some(name) = name.to_str() else {
      debug!("LOOKUP FAILED: Name {name:?} is not valid UTF-8");
      reply.error(Errno::ENOENT);
      return;
    };
    // Attributes only: the metadata read sizes the file (after
    // interpolation on an interpolated mount) without its contents.
    let attr = match self.api.read(
      FindNodeMetadata::with_parent_name(
        self.filesystem.clone(),
        parent,
        name,
        self.interpolated,
        self.environments.clone(),
      ),
    ) {
      Ok(node) => self.with_held_size(self.item_to_file_attr(&node)),
      Err(e) => {
        debug!(
          "LOOKUP FAILED: Could not find node | Parent: {parent} | Name: {name} | {e:#}"
        );
        reply.error(errno_for(&e, Errno::ENOENT));
        return;
      }
    };
    reply.entry(&FuseFs::TTL, &attr, self.generation);
  }

  fn getattr(
    &self,
    req: &fuser::Request,
    INodeNo(ino): INodeNo,
    fh: Option<FileHandle>,
    reply: fuser::ReplyAttr,
  ) {
    if !self.check_access(req, false) {
      debug!("DENY GETATTR to {}", Caller(req));
      reply.error(Errno::EACCES);
      return;
    }
    let ino = self.resolve_ino(ino);
    // handle root case
    if ino == 1 {
      reply.attr(&FuseFs::TTL, &self.root);
      return;
    }
    // fstat on an open file: the snapshot it reads from is what
    // it should be sized by, and costs no fetch.
    if let Some(snapshot) = fh.and_then(|fh| self.handle_snapshot(fh))
    {
      reply.attr(&FuseFs::TTL, &self.with_held_size(snapshot.attr));
      return;
    }
    // No handle (`ls -l`, `stat`): attributes only, see lookup.
    let attr = match self.api.read(FindNodeMetadata::with_inode(
      self.filesystem.clone(),
      ino,
      self.interpolated,
      self.environments.clone(),
    )) {
      Ok(node) => self.with_held_size(self.item_to_file_attr(&node)),
      Err(e) => {
        debug!(
          "GETATTR FAILED: Could not find node | inode: {ino} | {e:#}"
        );
        reply.error(errno_for_inode(&e, Errno::ENOENT));
        return;
      }
    };
    reply.attr(&FuseFs::TTL, &attr);
  }

  fn read(
    &self,
    req: &fuser::Request,
    INodeNo(ino): INodeNo,
    fh: FileHandle,
    offset: u64,
    size: u32,
    _flags: OpenFlags,
    _lock_owner: Option<LockOwner>,
    reply: fuser::ReplyData,
  ) {
    if !self.check_access(req, false) {
      debug!("DENY READ to {}", Caller(req));
      reply.error(Errno::EACCES);
      return;
    }
    let ino = self.resolve_ino(ino);
    // Root inode has no data
    if ino == 1 {
      reply.error(Errno::ENOENT);
      return;
    }
    // The snapshot taken at open, else (opened for writing, or
    // dropped by a write since) the one another handle of the file
    // shares, or one fetched now: kept on the handle either way.
    let snapshot = match self.handle_snapshot(fh) {
      Some(snapshot) => snapshot,
      None => match self.shared_snapshot(ino, || {
        self
          .api
          .read(FindNode::with_inode(
            self.filesystem.clone(),
            ino,
            self.interpolated,
            self.environments.clone(),
          ))
          .map(|node| self.snapshot(node))
      }) {
        Ok(snapshot) => {
          self.attach_snapshot(fh, snapshot.clone());
          snapshot
        }
        Err(e) if contents_unavailable(&e) => {
          warn!(
            "READ FAILED: The contents are not available (encryption key not initialized?) | inode: {ino} | {e:#}"
          );
          reply.error(Errno::EIO);
          return;
        }
        Err(e) => {
          debug!(
            "READ FAILED: Could not find node | inode: {ino} | {e:#}"
          );
          reply.error(errno_for_inode(&e, Errno::ENOENT));
          return;
        }
      },
    };
    match &snapshot.data {
      Some(bytes) => {
        // Bytes held back on a handle are part of the file as the
        // kernel knows it (see HeldTail).
        let held = self.held_of(ino);
        if !held.is_empty() {
          reply.data(&zeroize::Zeroizing::new(overlay_held(
            bytes, &held, offset, size,
          )));
          return;
        }
        // Reply with exactly the requested range. The kernel reads
        // in chunks, so replying with the full contents corrupts
        // any read at a nonzero offset.
        let start = offset.min(bytes.len() as u64) as usize;
        let end = offset
          .saturating_add(size as u64)
          .min(bytes.len() as u64) as usize;
        reply.data(&bytes[start..end]);
      }
      // The node exists but its contents could not be produced
      // (typically an encryption key awaiting initialization): an
      // I/O failure rather than a missing file. The kernel reads in
      // chunks, so this is once per `read` call, not per file.
      None => {
        warn!(
          "READ FAILED: No data available for node (encryption key not initialized?) | inode: {ino}"
        );
        reply.error(Errno::EIO);
      }
    }
  }

  fn open(
    &self,
    req: &fuser::Request,
    INodeNo(ino): INodeNo,
    flags: OpenFlags,
    _kill_suid_gid: bool,
    reply: ReplyOpen,
  ) {
    // O_TRUNC reaches `open` (FUSE_ATOMIC_O_TRUNC, see `init`),
    // and needs write access even on an O_RDONLY open, as it does
    // in the kernel's own permission check.
    let truncate = flags.0 & libc::O_TRUNC != 0;
    let writing =
      truncate || !matches!(flags.acc_mode(), OpenAccMode::O_RDONLY);
    if !self.check_access(req, writing) {
      debug!("DENY OPEN to {}", Caller(req));
      reply.error(Errno::EACCES);
      return;
    }
    let ino = self.resolve_ino(ino);
    // Root inode
    if ino == 1 {
      reply.opened(FileHandle(0), FopenFlags::empty());
      return;
    }
    // A writing open may truncate (see InodeLocks).
    let _ordered = writing.then(|| self.inode_locks.lock(ino));
    // A writing open starts without a snapshot (the first read
    // after a write fetches afresh), so it only needs to know the
    // node exists: a metadata read, which fetches no contents and
    // leaves no audit record.
    if writing {
      let item = match self.raw_metadata(ino) {
        Ok(item) => item,
        Err(e) => {
          debug!(
            "OPEN FAILED: Could not find node | inode: {ino} | {e:#}"
          );
          reply.error(errno_for_inode(&e, Errno::ENOENT));
          return;
        }
      };
      // O_TRUNC empties the file as the first step of the save
      // the handle makes: no checkpoint of the empty file, the
      // handle records one of the final contents when closed.
      let truncated = truncate && item.size > 0;
      if truncated {
        if let Err(e) = self.api.write_discarding(UpdateNodeData {
          id: item.id,
          data: String::new(),
          checkpoint: Some(false),
          interpolated: self.interpolated,
          environments: self.environments.clone(),
          ..Default::default()
        }) {
          error!(
            "OPEN FAILED: Could not truncate node | inode: {ino} | {e:#}"
          );
          reply.error(errno_for_inode(&e, Errno::EIO));
          return;
        }
        self.invalidate(ino);
      }
      if truncate {
        // Bytes other handles hold back (see HeldTail) are cut
        // off with the rest, as by any truncate to 0.
        drop(self.take_held_of(ino));
      }
      let fh = self.open_handle(ino, None, truncated);
      reply.opened(fh, FopenFlags::empty());
      return;
    }
    // Verifies the node exists, and is the one fetch a read-only
    // open pays (none while another handle of the file shares its
    // snapshot, see SharedSnapshots): every read of this handle is
    // served from it.
    match self.shared_snapshot(ino, || {
      self
        .api
        .read(FindNode::with_inode(
          self.filesystem.clone(),
          ino,
          self.interpolated,
          self.environments.clone(),
        ))
        .map(|node| self.snapshot(node))
    }) {
      Ok(snapshot) => {
        let fh = self.open_handle(ino, Some(snapshot), false);
        reply.opened(fh, FopenFlags::empty());
      }
      Err(e) if contents_unavailable(&e) => {
        warn!(
          "OPEN FAILED: The contents are not available (encryption key not initialized?) | inode: {ino} | {e:#}"
        );
        reply.error(Errno::EIO);
      }
      Err(e) => {
        debug!(
          "OPEN FAILED: Could not find node | inode: {ino} | {e:#}"
        );
        reply.error(errno_for_inode(&e, Errno::ENOENT));
      }
    }
  }

  fn flush(
    &self,
    _req: &fuser::Request,
    INodeNo(ino): INodeNo,
    fh: FileHandle,
    _lock_owner: LockOwner,
    reply: ReplyEmpty,
  ) {
    let _ordered = self.inode_locks.lock(self.resolve_ino(ino));
    // Writes go straight to Core, so nothing is buffered but an
    // incomplete character a write ended with (see HeldTail): sent
    // now, so `close` fails (EIO) when Core refuses it. A flush
    // comes with the close of every descriptor of the handle (a
    // duplicate, a child process's inherited copy), maybe while
    // another one is still writing the rest of the character, so
    // it only tries: a refused character stays held for that
    // write, and the release sends it for good. The save stays
    // pending for the release as well. Otherwise a flush completes
    // the save written through the handle with its checkpoint,
    // before `close` returns. The contents are in Core either way,
    // so a failed checkpoint is not a failed close.
    if let Err(errno) = self.flush_held(fh, |ino, held| {
      self.send_held(ino, fh, held, "FLUSH")
    }) {
      reply.error(errno);
      return;
    }
    self.finish_save(fh, true);
    reply.ok();
  }

  fn release(
    &self,
    _req: &fuser::Request,
    INodeNo(ino): INodeNo,
    fh: FileHandle,
    _flags: OpenFlags,
    _lock_owner: Option<LockOwner>,
    _flush: bool,
    reply: ReplyEmpty,
  ) {
    let _ordered = self.inode_locks.lock(self.resolve_ino(ino));
    // What no flush took: a truncate on open or a create without a
    // write after it, writes after the last flush (through an
    // mmap), or a flush whose checkpoint failed. Bytes still held
    // back go first, a failure only logged: nothing is told.
    if let Some((ino, held)) = self.take_held(fh) {
      self.send_held(ino, fh, held, "RELEASE").ok();
    }
    self.finish_save(fh, false);
    self.close_handle(fh);
    reply.ok();
  }

  // =======
  // WRITE
  // =======

  fn create(
    &self,
    req: &fuser::Request,
    INodeNo(parent): INodeNo,
    name: &std::ffi::OsStr,
    mode: u32,
    _umask: u32,
    _flags: i32,
    _kill_suid_gid: bool,
    // Nodes have no owner of their own: each is listed as the
    // mount's (see [FuseFs::node_to_file_attr]).
    _owner: Owner,
    reply: ReplyCreate,
  ) {
    if !self.check_access(req, true) {
      debug!("DENY CREATE to {}", Caller(req));
      reply.error(Errno::EACCES);
      return;
    }
    let parent = self.resolve_ino(parent);
    let Some(name) = name.to_str() else {
      debug!("CREATE FAILED: Name {name:?} is not valid UTF-8");
      reply.error(Errno::EINVAL);
      return;
    };
    let perm = (mode & 0o7777) as u16;
    match self.api.write(CreateNode {
      filesystem: self.filesystem.clone(),
      parent,
      name: name.to_string(),
      perm: Some(perm),
      kind: NodeKind::File,
      data: Some(String::new()),
      // Created empty, then written: the handle records the one
      // checkpoint of the save, of the contents it closes with.
      checkpoint: Some(false),
      interpolated: self.interpolated,
      environments: self.environments.clone(),
      ..Default::default()
    }) {
      Ok(node) => {
        let attr = self.node_to_file_attr(&node);
        // Created empty: the snapshot is exact until a write
        // drops it.
        let inode = node.inode;
        let fh =
          self.open_handle(inode, Some(self.snapshot(node)), true);
        reply.created(
          &FuseFs::TTL,
          &attr,
          self.generation,
          fh,
          FopenFlags::empty(),
        );
      }
      Err(e) => {
        error!(
          "CREATE FAILED: Could not create node | parent: {parent} | name: {name} | {e:#}"
        );
        reply.error(entry_errno(&e));
      }
    }
  }

  fn mkdir(
    &self,
    req: &fuser::Request,
    INodeNo(parent): INodeNo,
    name: &std::ffi::OsStr,
    mode: u32,
    _umask: u32,
    _owner: Owner,
    reply: fuser::ReplyEntry,
  ) {
    if !self.check_access(req, true) {
      debug!("DENY MKDIR to {}", Caller(req));
      reply.error(Errno::EACCES);
      return;
    }
    let parent = self.resolve_ino(parent);
    let Some(name) = name.to_str() else {
      debug!("MKDIR FAILED: Name {name:?} is not valid UTF-8");
      reply.error(Errno::EINVAL);
      return;
    };
    let perm = (mode & 0o7777) as u16;
    match self.api.write(CreateNode {
      filesystem: self.filesystem.clone(),
      parent,
      name: name.to_string(),
      perm: Some(perm),
      kind: NodeKind::Folder,
      interpolated: self.interpolated,
      environments: self.environments.clone(),
      ..Default::default()
    }) {
      Ok(node) => {
        let attr = self.node_to_file_attr(&node);
        reply.entry(&FuseFs::TTL, &attr, self.generation);
      }
      Err(e) => {
        error!(
          "MKDIR FAILED: Could not create folder | parent: {parent} | name: {name} | {e:#}"
        );
        reply.error(entry_errno(&e));
      }
    }
  }

  fn write(
    &self,
    req: &fuser::Request,
    INodeNo(ino): INodeNo,
    fh: FileHandle,
    offset: u64,
    data: &[u8],
    _write_flags: WriteFlags,
    _flags: OpenFlags,
    _lock_owner: Option<LockOwner>,
    reply: ReplyWrite,
  ) {
    if !self.check_access(req, true) {
      debug!("DENY WRITE to {}", Caller(req));
      reply.error(Errno::EACCES);
      return;
    }
    let ino = self.resolve_ino(ino);
    let _ordered = self.inode_locks.lock(ino);

    // A write through no known handle (never expected) has nowhere
    // to hold an incomplete character back: sent as is.
    let plan = plan_write(
      self.take_held(fh).map(|(_, held)| held),
      offset,
      data,
      self.is_open(fh),
    );
    // Past the limit only: the size takes a request.
    if let Some((start, _)) = &plan.send
      && *start > MAX_GROWN_SIZE
    {
      let refused = match self.raw_metadata(ino) {
        Ok(node) if grows_past_limit(*start, node.size) => {
          error!(
            "WRITE FAILED: Refusing to zero fill node from {} to {start} bytes, over the {MAX_GROWN_SIZE} byte limit of a truncate | inode: {ino}",
            node.size
          );
          Some(Errno::EFBIG)
        }
        Ok(_) => None,
        Err(e) => {
          error!(
            "WRITE FAILED: Could not find node | inode: {ino} | {e:#}"
          );
          Some(errno_for_inode(&e, Errno::EIO))
        }
      };
      if let Some(errno) = refused {
        // Nothing was sent: what the handle held stays held.
        if let Some(held) = plan.send_held.or(plan.taken) {
          self.hold(fh, held);
        }
        reply.error(errno);
        return;
      }
    }
    if let Some(held) = plan.send_held
      && let Err(errno) = self.send_held(ino, fh, held, "WRITE")
    {
      reply.error(errno);
      return;
    }
    if let Some((start, bytes)) = plan.send
      && let Err(e) = self.write_bytes(ino, fh, start, bytes)
    {
      error!(
        "WRITE FAILED: Could not update node data | inode: {ino} | {e:#}"
      );
      if let Some(held) = plan.taken {
        self.hold(fh, held);
      }
      reply.error(errno_for_inode(&e, Errno::EIO));
      return;
    }
    if let Some(held) = plan.hold {
      self.hold(fh, held);
    }
    // All of it, the held bytes included: the kernel must not
    // write them again.
    reply.written(data.len() as u32);
  }

  fn setattr(
    &self,
    req: &fuser::Request,
    INodeNo(ino): INodeNo,
    mode: Option<u32>,
    _uid: Option<u32>,
    _gid: Option<u32>,
    size: Option<u64>,
    _atime: Option<fuser::TimeOrNow>,
    _mtime: Option<fuser::TimeOrNow>,
    _ctime: Option<std::time::SystemTime>,
    fh: Option<FileHandle>,
    _crtime: Option<std::time::SystemTime>,
    _chgtime: Option<std::time::SystemTime>,
    _bkuptime: Option<std::time::SystemTime>,
    _flags: Option<fuser::BsdFileFlags>,
    _kill_suid_gid: bool,
    reply: fuser::ReplyAttr,
  ) {
    if !self.check_access(req, true) {
      debug!("DENY SETATTR to {}", Caller(req));
      reply.error(Errno::EACCES);
      return;
    }
    let ino = self.resolve_ino(ino);
    if ino == 1 {
      reply.attr(&FuseFs::TTL, &self.root);
      return;
    }
    let _ordered = self.inode_locks.lock(ino);

    // Bytes held back on the file's handles (see HeldTail) are
    // written before its size changes, so the truncate sizes the
    // file the kernel knows, unless it cuts them off entirely.
    if let Some(new_size) = size
      && let Err(errno) = send_held_before_truncate(
        self.take_held_of(ino),
        new_size,
        |held_fh, held| self.send_held(ino, held_fh, held, "SETATTR"),
      )
    {
      reply.error(errno);
      return;
    }

    // The id and the raw size are needed up front: contents are
    // fetched only when a truncate shrinks the file.
    let node = match self.raw_metadata(ino) {
      Ok(node) => node,
      Err(e) => {
        debug!(
          "SETATTR FAILED: Could not find node | inode: {ino} | {e:#}"
        );
        reply.error(errno_for_inode(&e, Errno::ENOENT));
        return;
      }
    };

    // Handle permission change
    let perm = mode.map(|m| (m & 0o7777) as u16);
    if perm.is_some()
      && let Err(e) = self.api.write_discarding(UpdateNode {
        id: node.id.clone(),
        perm,
        ..Default::default()
      })
    {
      error!(
        "SETATTR FAILED: Could not update permissions | inode: {ino} | {e:#}"
      );
      reply.error(errno_for(&e, Errno::EIO));
      return;
    }

    // Handle truncate. None: the size is unchanged, nothing
    // written.
    if let Some(new_size) = size
      && let Some(result) = self.truncate(&node, new_size, fh)
    {
      match result {
        Ok(node) => {
          let attr = self.node_to_file_attr(&node);
          reply.attr(&FuseFs::TTL, &attr);
        }
        Err(errno) => reply.error(errno),
      }
      return;
    }

    // Re-read the updated attributes for the response
    match self.api.read(FindNodeMetadata::with_inode(
      self.filesystem.clone(),
      ino,
      self.interpolated,
      self.environments.clone(),
    )) {
      Ok(node) => {
        let attr = self.with_held_size(self.item_to_file_attr(&node));
        reply.attr(&FuseFs::TTL, &attr);
      }
      Err(e) => {
        error!(
          "SETATTR FAILED: Could not re-read node | inode: {ino} | {e:#}"
        );
        reply.error(errno_for(&e, Errno::EIO));
      }
    }
  }

  // ========
  // DELETE
  // ========

  fn unlink(
    &self,
    req: &fuser::Request,
    INodeNo(parent): INodeNo,
    name: &std::ffi::OsStr,
    reply: fuser::ReplyEmpty,
  ) {
    self.remove_node(req, parent, name, reply, false);
  }

  fn rmdir(
    &self,
    req: &fuser::Request,
    INodeNo(parent): INodeNo,
    name: &std::ffi::OsStr,
    reply: fuser::ReplyEmpty,
  ) {
    self.remove_node(req, parent, name, reply, true);
  }

  fn rename(
    &self,
    req: &fuser::Request,
    INodeNo(parent): INodeNo,
    name: &std::ffi::OsStr,
    INodeNo(newparent): INodeNo,
    newname: &std::ffi::OsStr,
    flags: RenameFlags,
    // The owner of a whiteout (`RENAME_WHITEOUT`), refused below.
    _owner: Option<Owner>,
    reply: fuser::ReplyEmpty,
  ) {
    if !self.check_access(req, true) {
      debug!("DENY RENAME to {}", Caller(req));
      reply.error(Errno::EACCES);
      return;
    }
    if unsupported_rename(flags) {
      debug!("RENAME FAILED: Unsupported flags {flags:?}");
      reply.error(Errno::EINVAL);
      return;
    }
    // Both parents: on a `remote=` mount, a move into the mount root
    // targets the path's folder, not the filesystem root.
    let parent = self.resolve_ino(parent);
    let newparent = self.resolve_ino(newparent);
    let Some(name) = name.to_str() else {
      debug!("RENAME FAILED: Name {name:?} is not valid UTF-8");
      reply.error(Errno::EINVAL);
      return;
    };
    let Some(newname) = newname.to_str() else {
      debug!(
        "RENAME FAILED: New name {newname:?} is not valid UTF-8"
      );
      reply.error(Errno::EINVAL);
      return;
    };
    let node = match self.child_metadata(parent, name, "RENAME") {
      Ok(node) => node,
      Err(errno) => {
        reply.error(errno);
        return;
      }
    };
    // The node already holding the destination name, if any.
    let existing = match self.api.read(
      FindNodeMetadata::with_parent_name(
        self.filesystem.clone(),
        newparent,
        newname,
        false,
        Vec::new(),
      ),
    ) {
      Ok(existing) => Some(existing),
      Err(e) if has_status(&e, StatusCode::NOT_FOUND) => None,
      Err(e) => {
        error!(
          "RENAME FAILED: Could not look up destination | parent: {newparent} | name: {newname} | {e:#}"
        );
        reply.error(errno_for(&e, Errno::EIO));
        return;
      }
    };
    let result =
      match (plan_rename(&node, existing.as_ref(), flags), &existing)
      {
        (RenamePlan::Noop, _) => Ok(()),
        (RenamePlan::Refuse(errno), _) => Err(errno),
        (RenamePlan::ReplaceFile, Some(existing)) => {
          self.replace_file(&node, existing)
        }
        (RenamePlan::ReplaceFolder, Some(existing)) => self
          .remove_empty_folder(existing, "RENAME")
          .and_then(|()| {
            self.move_node(&node, parent, name, newparent, newname)
          }),
        // Move, the only plan without a destination node.
        _ => self.move_node(&node, parent, name, newparent, newname),
      };
    match result {
      Ok(()) => reply.ok(),
      // Failed requests were logged where they failed.
      Err(errno) => {
        debug!(
          "RENAME FAILED: {name:?} -> {newname:?} | parent: {parent} -> {newparent} | {errno:?}"
        );
        reply.error(errno);
      }
    }
  }
}

impl FuseFs {
  /// Writes `data` at `offset` of the file `ino`, one piece of the
  /// save open on `fh`: checkpointed once, when the handle closes
  /// (see [super::OpenFile]). A write through no known handle
  /// (never expected) checkpoints by the node's mode instead.
  ///
  /// The response, the node with its contents, is not needed:
  /// a file too large to send back over the websocket is written
  /// all the same (see [crate::api::Api::write_discarding]).
  fn write_bytes(
    &self,
    ino: u64,
    fh: FileHandle,
    offset: u64,
    data: Vec<u8>,
  ) -> anyhow::Result<()> {
    let in_save = self.is_open(fh);
    self.api.write_discarding(UpdateNodeDataBytes {
      filesystem: self.filesystem.clone(),
      inode: ino,
      data,
      offset,
      checkpoint: in_save.then_some(false),
      interpolated: self.interpolated,
      environments: self.environments.clone(),
      ..Default::default()
    })?;
    self.invalidate(ino);
    self.mark_written(fh);
    Ok(())
  }

  /// Writes bytes held back on `fh` (see [HeldTail]) as they are,
  /// before whatever comes next on the file (`op`, for the log).
  /// Core refuses them (EIO) when they really are an incomplete
  /// character. Either way they are no longer held, unless the
  /// caller holds them again (a flush, see [FuseFs::flush_held]):
  /// a failure is reported once, by the operation that sent them.
  fn send_held(
    &self,
    ino: u64,
    fh: FileHandle,
    held: HeldTail,
    op: &str,
  ) -> Result<(), Errno> {
    self
      .write_bytes(ino, fh, held.offset, held.bytes)
      .map_err(|e| {
        error!(
          "{op} FAILED: Could not write the incomplete UTF-8 character an earlier write ended with | inode: {ino} | {e:#}"
        );
        errno_for_inode(&e, Errno::EIO)
      })
  }

  /// The raw metadata of the node `ino`: no contents, no
  /// interpolation.
  fn raw_metadata(&self, ino: u64) -> anyhow::Result<NodeListItem> {
    self.api.read(FindNodeMetadata::with_inode(
      self.filesystem.clone(),
      ino,
      false,
      Vec::new(),
    ))
  }

  /// The raw metadata of `parent`'s entry `name` (see
  /// [Self::raw_metadata]): all a rename or a removal needs, its id
  /// and kind. A failure is logged as `op`'s and comes back as the
  /// errno to reply with, ENOENT for a node Core does not have.
  fn child_metadata(
    &self,
    parent: u64,
    name: &str,
    op: &str,
  ) -> Result<NodeListItem, Errno> {
    self
      .api
      .read(FindNodeMetadata::with_parent_name(
        self.filesystem.clone(),
        parent,
        name,
        false,
        Vec::new(),
      ))
      .map_err(|e| {
        debug!(
          "{op} FAILED: Could not find node | parent: {parent} | name: {name} | {e:#}"
        );
        errno_for(&e, Errno::ENOENT)
      })
  }

  /// The mode of the node the kernel means by `ino`, a metadata
  /// read (see [super::OpenFile]) except for the root without
  /// `remote=`, which is no node.
  fn perm(&self, ino: u64) -> Result<u16, Errno> {
    let ino = self.resolve_ino(ino);
    if ino == 1 {
      return Ok(self.root.perm);
    }
    self
      .raw_metadata(ino)
      .map(|item| self.item_to_file_attr(&item).perm)
      .map_err(|e| {
        debug!(
          "ACCESS FAILED: Could not find node | inode: {ino} | {e:#}"
        );
        errno_for_inode(&e, Errno::ENOENT)
      })
  }

  /// Records the checkpoint of the save pending on `fh`, if its
  /// contents changed since the last one (see [Self::take_save]),
  /// for a `flush` or the release. A failure is logged and, on a
  /// flush, put back for the handle's release to try again, unless
  /// the node is gone: renamed over another file (its contents
  /// moved there, see [Self::replace_file]) or deleted meanwhile.
  fn finish_save(&self, fh: FileHandle, flush: bool) {
    let Some(save) = self.take_save(fh, flush) else {
      return;
    };
    let Err(e) = self.checkpoint_save(save) else {
      return;
    };
    if has_status(&e, StatusCode::NOT_FOUND) {
      debug!(
        "Saved node is gone, no checkpoint | inode: {} | {e:#}",
        save.ino
      );
    } else if flush {
      warn!(
        "Could not checkpoint saved contents, retrying on release | inode: {} | {e:#}",
        save.ino
      );
      self.restore_save(fh, save);
    } else {
      warn!(
        "Could not checkpoint saved contents | inode: {} | {e:#}",
        save.ino
      );
    }
  }

  /// Records the one checkpoint of a save made through a handle
  /// (see [super::OpenFile]): an `UpdateNodeDataBytes` writing no
  /// bytes leaves the contents as they are and checkpoints them
  /// the way any write does, by the node's checkpointing mode
  /// (the writes of the save skipped theirs). Unnamed, a created
  /// file's too: Core names a create's checkpoint only when the
  /// request names it, so the retention prunes it like any other
  /// (a name would keep it forever).
  fn checkpoint_save(&self, save: PendingSave) -> anyhow::Result<()> {
    self.api.write_discarding(UpdateNodeDataBytes {
      filesystem: self.filesystem.clone(),
      inode: save.ino,
      data: Vec::new(),
      offset: 0,
      checkpoint: None,
      interpolated: self.interpolated,
      environments: self.environments.clone(),
      ..Default::default()
    })
  }

  /// Sets the size of the file `node` (a metadata read, sized by
  /// its raw contents) to `new_size`. None when it already has
  /// that size: nothing is written, so no checkpoint or change
  /// event either. Growing zero fills in Core (a one byte write
  /// at the new end), so periphery never allocates the new size,
  /// up to [MAX_GROWN_SIZE] (EFBIG past it, well below Core's own
  /// file size limit).
  ///
  /// An `ftruncate` (`fh` of an open handle) is part of the save
  /// the handle makes, checkpointed when it closes. A `truncate`
  /// by path is a change of its own, checkpointed by the node's
  /// mode.
  fn truncate(
    &self,
    node: &NodeListItem,
    new_size: u64,
    fh: Option<FileHandle>,
  ) -> Option<Result<cicada_client::entities::node::NodeEntity, Errno>>
  {
    let ino = node.inode;
    let handle = fh.filter(|fh| self.is_open(*fh));
    let checkpoint = handle.map(|_| false);
    let result = match plan_truncate(node.size, new_size) {
      TruncatePlan::Unchanged => return None,
      TruncatePlan::TooBig => {
        error!(
          "SETATTR FAILED: Refusing to grow node to {new_size} bytes, over the {MAX_GROWN_SIZE} byte limit of a truncate | inode: {ino}"
        );
        Err(Errno::EFBIG)
      }
      TruncatePlan::Grow { offset } => self
        .api
        .write(UpdateNodeDataBytes {
          filesystem: self.filesystem.clone(),
          inode: ino,
          data: vec![0],
          offset,
          checkpoint,
          interpolated: self.interpolated,
          environments: self.environments.clone(),
          ..Default::default()
        })
        .map_err(|e| {
          error!(
            "SETATTR FAILED: Could not grow node to {new_size} bytes | inode: {ino} | {e:#}"
          );
          errno_for_inode(&e, Errno::EIO)
        }),
      TruncatePlan::Shrink => self.shrink(node, new_size, checkpoint),
    };
    if result.is_ok() {
      self.invalidate(ino);
      if let Some(fh) = handle {
        self.mark_written(fh);
      }
    }
    Some(result)
  }

  /// Cuts the file `node` down to its first `new_size` bytes, of
  /// the raw contents (never the interpolated ones, which must not
  /// be written back).
  fn shrink(
    &self,
    node: &NodeListItem,
    new_size: u64,
    checkpoint: Option<bool>,
  ) -> Result<cicada_client::entities::node::NodeEntity, Errno> {
    let ino = node.inode;
    let current = match self.api.read(FindNode::with_inode(
      self.filesystem.clone(),
      ino,
      false,
      Vec::new(),
    )) {
      Ok(node) => node.data.ok_or_else(|| {
        warn!(
          "SETATTR FAILED: No data available for node (encryption key not initialized?) | inode: {ino}"
        );
        Errno::EIO
      })?,
      Err(e) => {
        debug!(
          "SETATTR FAILED: Could not read node for truncate | inode: {ino} | {e:#}"
        );
        return Err(contents_errno(&e, Errno::ENOENT));
      }
    };
    let mut current = current.into_bytes();
    current.truncate(new_size as usize);
    let Ok(truncated) = String::from_utf8(current) else {
      debug!(
        "SETATTR FAILED: Truncated data is not valid UTF-8 | inode: {ino}"
      );
      return Err(Errno::EINVAL);
    };
    self
      .api
      .write(UpdateNodeData {
        id: node.id.clone(),
        data: truncated,
        checkpoint,
        interpolated: self.interpolated,
        environments: self.environments.clone(),
        ..Default::default()
      })
      .map_err(|e| {
        error!(
          "SETATTR FAILED: Could not truncate node | inode: {ino} | {e:#}"
        );
        errno_for_inode(&e, Errno::EIO)
      })
  }

  /// A rename to a free name: the node keeps its id and inode and
  /// only its parent and / or name change.
  fn move_node(
    &self,
    node: &NodeListItem,
    parent: u64,
    name: &str,
    newparent: u64,
    newname: &str,
  ) -> Result<(), Errno> {
    self
      .api
      .write_discarding(UpdateNode {
        id: node.id.clone(),
        parent: (newparent != parent).then_some(newparent),
        name: (newname != name).then(|| newname.to_string()),
        ..Default::default()
      })
      .map_err(|e| {
        error!(
          "RENAME FAILED: Could not rename node | parent: {parent} | name: {name} | {e:#}"
        );
        entry_errno(&e)
      })
  }

  /// Renames the file `source` over the file `existing` the way an
  /// rw tmpfs mount syncs the same rename (the atomic save of
  /// `sed -i` and most editors: write a temp file, rename it over
  /// the original): `existing` keeps its node — id, checkpoint
  /// history, per node modes — and takes the source's contents
  /// (one data change, checkpointed by its mode) and mode, then
  /// the source is deleted, which archives it like an unlink.
  ///
  /// The kernel now resolves the name to the source's inode until
  /// its cached entry expires. That inode is gone from Core, so an
  /// operation on it fails with ESTALE ([errno_for_inode]), and
  /// the kernel retries a path based one with a fresh lookup,
  /// which finds `existing`.
  ///
  /// Not atomic: a failure part way leaves both files, `existing`
  /// possibly with the new contents already.
  fn replace_file(
    &self,
    source: &NodeListItem,
    existing: &NodeListItem,
  ) -> Result<(), Errno> {
    // Raw contents: they are what gets stored. (An rw mount is
    // never interpolated anyway.)
    let data = match self.api.read(FindNode::with_inode(
      self.filesystem.clone(),
      source.inode,
      false,
      Vec::new(),
    )) {
      Ok(node) => node.data.ok_or_else(|| {
        warn!(
          "RENAME FAILED: No data available for node (encryption key not initialized?) | inode: {}",
          source.inode
        );
        Errno::EIO
      })?,
      Err(e) => {
        error!(
          "RENAME FAILED: Could not read node | inode: {} | {e:#}",
          source.inode
        );
        // Its contents unavailable (409, 503): an I/O failure, not
        // a name taken meanwhile (EEXIST, entry_errno's 409).
        return Err(if contents_unavailable(&e) {
          Errno::EIO
        } else {
          entry_errno(&e)
        });
      }
    };
    if let Err(e) = self.api.write_discarding(UpdateNodeData {
      id: existing.id.clone(),
      data,
      interpolated: self.interpolated,
      environments: self.environments.clone(),
      ..Default::default()
    }) {
      error!(
        "RENAME FAILED: Could not replace node contents | inode: {} | {e:#}",
        existing.inode
      );
      return Err(entry_errno(&e));
    }
    self.invalidate(existing.inode);
    let perm = |item: &NodeListItem| {
      item.perm.unwrap_or(super::DEFAULT_FILE_PERM)
    };
    if perm(source) != perm(existing)
      && let Err(e) = self.api.write_discarding(UpdateNode {
        id: existing.id.clone(),
        perm: Some(perm(source)),
        ..Default::default()
      })
    {
      error!(
        "RENAME FAILED: Could not update node permissions | inode: {} | {e:#}",
        existing.inode
      );
      return Err(entry_errno(&e));
    }
    if let Err(e) = self.api.write_discarding(DeleteNode {
      id: source.id.clone(),
      move_children: None,
      interpolated: self.interpolated,
      environments: self.environments.clone(),
    }) {
      error!(
        "RENAME FAILED: Could not delete renamed node | inode: {} | {e:#}",
        source.inode
      );
      return Err(entry_errno(&e));
    }
    self.invalidate(source.inode);
    Ok(())
  }

  /// Makes way for a folder renamed over the folder `existing`,
  /// which POSIX only allows when it is empty (ENOTEMPTY
  /// otherwise): it is deleted (archived, like an rmdir) so the
  /// source folder can move in, keeping its inode.
  ///
  /// Not atomic: a failed move afterwards leaves the destination
  /// folder archived (restorable by hand), like [Self::replace_file]
  /// leaves both files. It is not restored automatically: a
  /// `RestoreNode` brings back the folder's whole archived subtree,
  /// files deleted from it earlier included, and after a move that
  /// timed out but committed, or lost a race for the name, it would
  /// come back as a second ` (restored)` folder.
  ///
  /// `rmdir` removes a folder the same way (`op` names the
  /// operation in the log). The emptiness check and the delete are
  /// two requests: a child created in between is archived with the
  /// folder, where a local filesystem would refuse the rmdir.
  fn remove_empty_folder(
    &self,
    existing: &NodeListItem,
    op: &str,
  ) -> Result<(), Errno> {
    let children = self
      .api
      .read(ListNodes {
        limit: Some(1),
        ..ListNodes::all(self.filesystem.clone(), existing.inode)
      })
      .map_err(|e| {
        error!(
          "{op} FAILED: Could not list folder | inode: {} | {e:#}",
          existing.inode
        );
        errno_for(&e, Errno::EIO)
      })?;
    if !children.is_empty() {
      debug!(
        "{op} FAILED: Folder is not empty | inode: {}",
        existing.inode
      );
      return Err(Errno::ENOTEMPTY);
    }
    self
      .api
      .write_discarding(DeleteNode {
        id: existing.id.clone(),
        move_children: None,
        interpolated: self.interpolated,
        environments: self.environments.clone(),
      })
      .map_err(|e| {
        error!(
          "{op} FAILED: Could not delete folder | inode: {} | {e:#}",
          existing.inode
        );
        entry_errno(&e)
      })
  }

  /// Shared body of unlink and `rmdir`: the node goes the way of
  /// a deleted one in Cicada (archived, see DeleteNode), once
  /// POSIX allows it ([check_remove]). An rmdir removes an empty
  /// folder only (ENOTEMPTY otherwise, see
  /// [Self::remove_empty_folder]), where deleting the node would
  /// take its whole subtree with it like an `rm -r`.
  fn remove_node(
    &self,
    req: &Request,
    parent: u64,
    name: &std::ffi::OsStr,
    reply: fuser::ReplyEmpty,
    rmdir: bool,
  ) {
    let op = if rmdir { "RMDIR" } else { "UNLINK" };
    if !self.check_access(req, true) {
      debug!("DENY {op} to {}", Caller(req));
      reply.error(Errno::EACCES);
      return;
    }
    let parent = self.resolve_ino(parent);
    let Some(name) = name.to_str() else {
      debug!("{op} FAILED: Name {name:?} is not valid UTF-8");
      reply.error(Errno::EINVAL);
      return;
    };
    let node = match self.child_metadata(parent, name, op) {
      Ok(node) => node,
      Err(errno) => {
        reply.error(errno);
        return;
      }
    };
    if let Err(errno) = check_remove(node.kind, rmdir) {
      debug!(
        "{op} FAILED: {name:?} is a {:?} | parent: {parent} | {errno:?}",
        node.kind
      );
      reply.error(errno);
      return;
    }
    if rmdir {
      match self.remove_empty_folder(&node, op) {
        Ok(()) => reply.ok(),
        Err(errno) => reply.error(errno),
      }
      return;
    }
    match self.api.write_discarding(DeleteNode {
      id: node.id,
      move_children: None,
      interpolated: self.interpolated,
      environments: self.environments.clone(),
    }) {
      Ok(()) => reply.ok(),
      Err(e) => {
        error!(
          "{op} FAILED: Could not delete node | parent: {parent} | name: {name} | {e:#}"
        );
        reply.error(errno_for(&e, Errno::EIO));
      }
    }
  }
}

#[cfg(test)]
mod tests {
  use cicada_client::entities::{
    filesystem::FilesystemId, node::NodeId,
  };

  use super::*;

  fn item(id: &str, kind: NodeKind) -> NodeListItem {
    NodeListItem {
      checkpoint_retention: None,
      id: NodeId(id.into()),
      filesystem: FilesystemId("fs".into()),
      inode: 2,
      parent: 1,
      name: id.into(),
      perm: None,
      kind,
      checkpointing: Default::default(),
      interpolation: Default::default(),
      encryption_key: None,
      encryption_key_name: None,
      synced_oid: None,
      size: 0,
      archived: None,
      created_at: Default::default(),
      updated_at: Default::default(),
    }
  }

  fn status(status: StatusCode) -> anyhow::Error {
    anyhow::anyhow!("Core said no").context(status)
  }

  #[test]
  fn rename_plans_follow_posix() {
    let file = item("a", NodeKind::File);
    let other_file = item("b", NodeKind::File);
    let folder = item("c", NodeKind::Folder);
    let other_folder = item("d", NodeKind::Folder);
    let none = RenameFlags::empty();

    assert_eq!(plan_rename(&file, None, none), RenamePlan::Move);
    assert_eq!(
      plan_rename(&file, None, RenameFlags::RENAME_NOREPLACE),
      RenamePlan::Move
    );
    assert_eq!(
      plan_rename(&file, Some(&file), none),
      RenamePlan::Noop
    );
    // `sed -i`, `mv a b` over an existing b: replaced.
    assert_eq!(
      plan_rename(&file, Some(&other_file), none),
      RenamePlan::ReplaceFile
    );
    assert_eq!(
      plan_rename(&folder, Some(&other_folder), none),
      RenamePlan::ReplaceFolder
    );
    assert_eq!(
      plan_rename(&file, Some(&folder), none),
      RenamePlan::Refuse(Errno::EISDIR)
    );
    assert_eq!(
      plan_rename(&folder, Some(&file), none),
      RenamePlan::Refuse(Errno::ENOTDIR)
    );
    // `mv -n`: never replaces.
    assert_eq!(
      plan_rename(
        &file,
        Some(&other_file),
        RenameFlags::RENAME_NOREPLACE
      ),
      RenamePlan::Refuse(Errno::EEXIST)
    );
  }

  /// A write at a far offset (`dd seek=`, `pwrite`) has Core zero
  /// fill the gap: past the truncate limit, the file could no
  /// longer come back over the websocket. Refused like the truncate
  /// it amounts to; writes at or before the end never are.
  #[test]
  fn writes_past_the_end_obey_the_truncate_limit() {
    assert!(grows_past_limit(MAX_GROWN_SIZE + 1, 0));
    assert!(grows_past_limit(12 << 20, 1024));
    // Up to the limit, like a truncate.
    assert!(!grows_past_limit(MAX_GROWN_SIZE, 0));
    assert!(!grows_past_limit(4096, 0));
    // At or before the end of a file already past it: no gap.
    assert!(!grows_past_limit(
      MAX_GROWN_SIZE + 10,
      MAX_GROWN_SIZE + 10
    ));
    assert!(!grows_past_limit(
      MAX_GROWN_SIZE + 1,
      MAX_GROWN_SIZE + 10
    ));
  }

  #[test]
  fn truncate_plans_grow_shrink_or_leave_the_file() {
    // Rewriting (and checkpointing) an unchanged size was the bug.
    assert_eq!(plan_truncate(0, 0), TruncatePlan::Unchanged);
    assert_eq!(plan_truncate(10, 10), TruncatePlan::Unchanged);
    // Growing writes the new last byte (Vec::truncate never grew).
    assert_eq!(
      plan_truncate(10, 20),
      TruncatePlan::Grow { offset: 19 }
    );
    assert_eq!(plan_truncate(0, 1), TruncatePlan::Grow { offset: 0 });
    assert_eq!(
      plan_truncate(0, MAX_GROWN_SIZE),
      TruncatePlan::Grow {
        offset: MAX_GROWN_SIZE - 1
      }
    );
    assert_eq!(
      plan_truncate(0, MAX_GROWN_SIZE + 1),
      TruncatePlan::TooBig
    );
    assert_eq!(plan_truncate(20, 10), TruncatePlan::Shrink);
    assert_eq!(plan_truncate(20, 0), TruncatePlan::Shrink);
    // A file already past the cap still shrinks.
    assert_eq!(
      plan_truncate(MAX_GROWN_SIZE + 10, MAX_GROWN_SIZE + 1),
      TruncatePlan::Shrink
    );
  }

  #[test]
  fn exchange_and_whiteout_renames_are_unsupported() {
    assert!(!unsupported_rename(RenameFlags::empty()));
    assert!(!unsupported_rename(RenameFlags::RENAME_NOREPLACE));
    assert!(unsupported_rename(RenameFlags::RENAME_EXCHANGE));
    assert!(unsupported_rename(RenameFlags::RENAME_WHITEOUT));
  }

  #[test]
  fn inode_requests_for_gone_nodes_are_stale() {
    assert_eq!(
      errno_for_inode(&status(StatusCode::NOT_FOUND), Errno::ENOENT),
      Errno::ESTALE
    );
    assert_eq!(
      errno_for_inode(&status(StatusCode::FORBIDDEN), Errno::EIO),
      Errno::EIO
    );
    assert_eq!(
      errno_for_inode(&anyhow::anyhow!("no status"), Errno::ENOENT),
      Errno::ENOENT
    );
  }

  /// A file whose contents Core cannot produce now (its key awaits
  /// initialization: 409 since D28, where Core used to serve it
  /// with `data: null`; its KMS unreachable: 503) reads, opens and
  /// truncates as an I/O failure, never as a missing or stale file;
  /// everything else maps as for any inode request.
  #[test]
  fn unavailable_contents_are_eio() {
    for answer in
      [StatusCode::CONFLICT, StatusCode::SERVICE_UNAVAILABLE]
    {
      assert!(contents_unavailable(&status(answer)));
      assert_eq!(
        contents_errno(&status(answer), Errno::ENOENT),
        Errno::EIO
      );
    }
    // Before: open / read mapped a 409 to their fallback.
    assert_eq!(
      errno_for_inode(&status(StatusCode::CONFLICT), Errno::ENOENT),
      Errno::ENOENT
    );
    assert_eq!(
      contents_errno(&status(StatusCode::NOT_FOUND), Errno::ENOENT),
      Errno::ESTALE
    );
    assert_eq!(
      contents_errno(&status(StatusCode::FORBIDDEN), Errno::ENOENT),
      Errno::ENOENT
    );
    assert!(!contents_unavailable(&status(StatusCode::NOT_FOUND)));
  }

  /// Create, mkdir and rename all map Core's answers this way: a
  /// create racing another writer for the name (409) used to fail
  /// with EIO, as did one whose folder was gone (404).
  #[test]
  fn entry_conflicts_are_eexist() {
    assert_eq!(
      entry_errno(&status(StatusCode::CONFLICT)),
      Errno::EEXIST
    );
    assert_eq!(
      entry_errno(&status(StatusCode::NOT_FOUND)),
      Errno::ENOENT
    );
    assert_eq!(
      entry_errno(&status(StatusCode::INTERNAL_SERVER_ERROR)),
      Errno::EIO
    );
  }

  #[test]
  fn too_large_responses_are_efbig() {
    // Core answers 413 in place of a response over the websocket
    // message limit: the file is too big for the transport, not an
    // I/O failure.
    let too_large = status(StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(errno_for(&too_large, Errno::EIO), Errno::EFBIG);
    assert_eq!(
      errno_for_inode(&too_large, Errno::ENOENT),
      Errno::EFBIG
    );
    assert_eq!(entry_errno(&too_large), Errno::EFBIG);
    assert_eq!(
      errno_for(&status(StatusCode::BAD_REQUEST), Errno::EIO),
      Errno::EIO
    );
  }

  #[test]
  fn unlink_removes_files_and_rmdir_folders() {
    assert_eq!(check_remove(NodeKind::File, false), Ok(()));
    assert_eq!(check_remove(NodeKind::Folder, true), Ok(()));
    // Archiving a folder takes its subtree with it: never for an
    // unlink, and an rmdir checks it is empty first.
    assert_eq!(
      check_remove(NodeKind::Folder, false),
      Err(Errno::EISDIR)
    );
    assert_eq!(
      check_remove(NodeKind::File, true),
      Err(Errno::ENOTDIR)
    );
  }

  #[test]
  fn execute_access_follows_the_owner_bit() {
    for perm in [0o755, 0o700, 0o100, 0o744] {
      assert!(executable(perm), "{perm:o}");
    }
    // Group / other bits are not the mounting user's.
    for perm in [0o644, 0o600, 0o000, 0o655, 0o611, 0o4644] {
      assert!(!executable(perm), "{perm:o}");
    }
  }

  fn held(offset: u64, bytes: &[u8]) -> HeldTail {
    HeldTail {
      offset,
      bytes: bytes.to_vec(),
    }
  }

  #[test]
  fn writes_hold_back_an_incomplete_last_character() {
    let e_acute = "é".as_bytes(); // [0xC3, 0xA9]
    // Whole characters: sent as they are.
    assert_eq!(
      plan_write(None, 0, "café".as_bytes(), true),
      WritePlan {
        send_held: None,
        send: Some((0, "café".as_bytes().to_vec())),
        hold: None,
        taken: None,
      }
    );
    // A chunk ending inside `é`: its first byte waits...
    let first = plan_write(None, 0, b"caf\xC3", true);
    assert_eq!(
      first,
      WritePlan {
        send_held: None,
        send: Some((0, b"caf".to_vec())),
        hold: Some(held(3, &e_acute[..1])),
        taken: None,
      }
    );
    // ... and goes out with the rest of the character, at its own
    // offset, when the next chunk continues it. Should that fail,
    // the byte is held again: the kernel still counts it written.
    assert_eq!(
      plan_write(first.hold, 4, b"\xA9 au lait", true),
      WritePlan {
        send_held: None,
        send: Some((3, "é au lait".as_bytes().to_vec())),
        hold: None,
        taken: Some(held(3, &e_acute[..1])),
      }
    );
    // A chunk that is only part of a character sends nothing.
    let emoji = "🦀".as_bytes();
    let plan =
      plan_write(Some(held(7, &emoji[..1])), 8, &emoji[1..3], true);
    assert_eq!(
      plan,
      WritePlan {
        send_held: None,
        send: None,
        hold: Some(held(7, &emoji[..3])),
        taken: Some(held(7, &emoji[..1])),
      }
    );
    // Somewhere else: the held bytes go first, as they are (and
    // Core refuses them unless they complete what is there).
    assert_eq!(
      plan_write(Some(held(3, &e_acute[..1])), 10, b"x", true),
      WritePlan {
        send_held: Some(held(3, &e_acute[..1])),
        send: Some((10, b"x".to_vec())),
        hold: None,
        taken: None,
      }
    );
    // Overwritten whole by the write: dropped, never sent (unless
    // the write fails, which leaves them held).
    assert_eq!(
      plan_write(Some(held(3, &e_acute[..1])), 0, b"coco", true),
      WritePlan {
        send_held: None,
        send: Some((0, b"coco".to_vec())),
        hold: None,
        taken: Some(held(3, &e_acute[..1])),
      }
    );
    // Without a handle to hold it on: sent as is.
    assert_eq!(
      plan_write(None, 0, b"caf\xC3", false),
      WritePlan {
        send_held: None,
        send: Some((0, b"caf\xC3".to_vec())),
        hold: None,
        taken: None,
      }
    );
    // Bytes that are no UTF-8 at all are not held: Core refuses.
    assert_eq!(plan_write(None, 0, b"a\xFF", true).hold, None);
  }

  /// A truncate sends the tails of every handle of the file before
  /// it, all of them even when one is refused: the kernel was told
  /// they are written.
  #[test]
  fn a_truncate_sends_every_held_tail() {
    let tails = vec![
      (FileHandle(1), held(3, b"\xC3")),
      (FileHandle(2), held(10, b"\xE2\x82")),
      (FileHandle(3), held(20, b"\xF0")),
    ];
    let mut sent = Vec::new();
    let result =
      send_held_before_truncate(tails.clone(), 15, |fh, tail| {
        sent.push(fh);
        match fh.0 {
          1 => Err(Errno::EIO),
          _ => {
            assert_eq!(tail, held(10, b"\xE2\x82"));
            Err(Errno::ENOTCONN)
          }
        }
      });
    // The first failure is the truncate's. The tail at 20 is cut
    // off entirely: dropped, never sent.
    assert_eq!(result, Err(Errno::EIO));
    assert_eq!(sent, vec![FileHandle(1), FileHandle(2)]);
    assert_eq!(
      send_held_before_truncate(tails, 100, |_, _| Ok(())),
      Ok(())
    );
    assert_eq!(
      send_held_before_truncate(Vec::new(), 0, |_, _| Err(
        Errno::EIO
      )),
      Ok(())
    );
  }

  /// The reported bug: any non-ASCII text larger than one kernel
  /// chunk (or than a buffered writer's buffer) failed with EIO
  /// whenever a cut fell inside a character. Every cut of such a
  /// text, fed through the write path into a stand-in for Core that
  /// refuses what Core refuses, stores the text exactly.
  #[test]
  fn text_cut_anywhere_reaches_core_whole() {
    let text = "naïve café — 日本語 🦀 ok\n".repeat(3);
    let text = text.as_bytes();
    for chunk in 1..=9 {
      let mut core = Vec::<u8>::new();
      let mut write = |offset: u64, bytes: &[u8]| {
        let mut next = core.clone();
        let end = offset as usize + bytes.len();
        if next.len() < end {
          next.resize(end, 0);
        }
        next[offset as usize..end].copy_from_slice(bytes);
        // Core's splice_file_bytes: contents must stay text.
        std::str::from_utf8(&next).expect("Core refuses this write");
        core = next;
      };
      let mut hold = None;
      for (i, data) in text.chunks(chunk).enumerate() {
        let plan =
          plan_write(hold.take(), (i * chunk) as u64, data, true);
        assert_eq!(plan.send_held, None, "chunk {chunk}");
        if let Some((offset, bytes)) = plan.send {
          write(offset, &bytes);
        }
        hold = plan.hold;
      }
      // The text ends on a whole character: nothing left held.
      assert_eq!(hold, None, "chunk {chunk}");
      assert_eq!(core, text, "chunk {chunk}");
    }
  }
}
