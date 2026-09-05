use std::{
  collections::HashMap,
  sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
  },
  time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::Context as _;
use cicada_client::{
  api::read::FindNodeWithPath,
  entities::{
    filesystem::FilesystemId,
    node::{NodeEntity, NodeKind, NodeListItem},
  },
};
use zeroize::Zeroizing;

use crate::options::FilesystemMountOptions;

mod fuser_impl;
pub mod unmount;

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
}

/// One open file, keyed by the handle the kernel passes back on
/// every read / write / getattr / release.
///
/// The kernel reads in chunks (128K typically), and every chunk
/// used to be a full `FindNode` — a content read Core audits and,
/// for interpolated mounts, re-resolves — so reading a file cost
/// one fetch per chunk. The contents are fetched once at `open`
/// and served from here until `release`: `read` slices them,
/// `getattr` with a handle sizes from them. A write or truncate on
/// the inode drops every handle's snapshot (the next read fetches
/// afresh), and handles opened for writing start without one.
///
/// Attribute-only operations without a handle (`lookup`, `getattr`
/// from `ls -l` / `stat`, the id lookups of `rename` / `unlink`)
/// go through `FindNodeMetadata`, which returns the node's `size`
/// — measured after interpolation on interpolated mounts — without
/// its contents, so they fetch nothing large and leave no audit
/// record. Only `open` and `read` (and a truncate) fetch contents.
struct OpenFile {
  ino: u64,
  snapshot: Option<Arc<Snapshot>>,
}

/// An open handle's contents snapshot: the node's attributes and
/// its bytes, taken out of the fetched entity so the handle holds
/// only what `read` and `getattr` serve, in a buffer wiped when
/// the last handle referencing it closes (or a write drops it).
/// The kernel keeps its own copy in the page cache after a reply;
/// that is the host's to protect, like a tmpfs.
struct Snapshot {
  attr: fuser::FileAttr,
  /// None when the node exists but its contents could not be
  /// produced (typically an encryption key awaiting initialization).
  data: Option<Zeroizing<Vec<u8>>>,
}

impl Snapshot {
  fn new(node: NodeEntity, uid: u32, gid: u32) -> Snapshot {
    let attr = node_to_file_attr(&node, uid, gid);
    Snapshot {
      attr,
      data: node.data.map(|data| Zeroizing::new(data.into_bytes())),
    }
  }
}

impl FuseFs {
  const TTL: Duration = Duration::from_secs(10);
  const BLOCK_SIZE: u64 = 512;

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
    let uid = uid.unwrap_or_else(|| unsafe { libc::getuid() });
    let gid = gid.unwrap_or_else(|| unsafe { libc::getgid() });

    info!(
      "[FUSE] Mounting {name} ({}) to {mountpoint:?} as {uid}:{gid} with envs={}, rw={rw}",
      id.0,
      environments.join(",")
    );

    let root = if let Some(path) = path
      && path.components().count() > 0
    {
      let node = crate::api(transport).read(FindNodeWithPath {
        filesystem: id.clone(),
        path: path.clone(),
        interpolated,
        environments: environments.clone(),
      })?;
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
      node_to_file_attr(&node, uid, gid)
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
        blksize: FuseFs::BLOCK_SIZE as u32,
        flags: 0,
      }
    };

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
    };

    // Before mount, make sure any existing mount is cleaned up.
    // This may be possible if cicada periphery did not exit cleanly.
    // Without this, the situation would cause the mount to fail.
    // Failed output is ignored, it is expected to fail because
    // usually the mount won't exist.
    //
    // If the normal unmount fails (EBUSY when processes still hold
    // files inside a dead mount), fall back to a lazy unmount, which
    // detaches the old mount and frees the path for the fresh one.
    match unmount::unmount(&mountpoint, false, true) {
      Ok(status) if status.success() => {}
      _ => {
        unmount::unmount(&mountpoint, true, true).ok();
      }
    }

    fuser::mount(fs, mountpoint, &config)
      .context("Failed to mount FuseFs")
  }

  fn check_access(
    &self,
    req: &fuser::Request,
    write_required: bool,
  ) -> bool {
    trace!("[FUSE] GOT CHECK ACCESS FROM UID: {}", req.uid());
    match (self.allowed_uids.get(&req.uid()), write_required) {
      (None, _) => false,
      (Some(_), false) => true,
      (Some(rw), true) => *rw,
    }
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

  /// Registers an open file, with its contents when they were
  /// fetched (read-only opens), and returns the new handle.
  fn open_handle(
    &self,
    ino: u64,
    node: Option<NodeEntity>,
  ) -> fuser::FileHandle {
    let fh = self.next_handle.fetch_add(1, Ordering::Relaxed);
    self.handles.lock().expect("handles lock poisoned").insert(
      fh,
      OpenFile {
        ino,
        snapshot: node.map(|node| Arc::new(self.snapshot(node))),
      },
    );
    fuser::FileHandle(fh)
  }

  fn snapshot(&self, node: NodeEntity) -> Snapshot {
    Snapshot::new(node, self.root.uid, self.root.gid)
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

  /// Stores freshly fetched contents on an open handle (a handle
  /// opened for writing, or one whose snapshot a write dropped).
  /// Unknown handles (the root's 0) are left alone.
  fn cache_snapshot(
    &self,
    fh: fuser::FileHandle,
    node: NodeEntity,
  ) -> Arc<Snapshot> {
    let snapshot = Arc::new(self.snapshot(node));
    if let Some(open) = self
      .handles
      .lock()
      .expect("handles lock poisoned")
      .get_mut(&fh.0)
    {
      open.snapshot = Some(snapshot.clone());
    }
    snapshot
  }

  /// Drops every handle's snapshot of `ino`: its contents changed.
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
  }

  fn close_handle(&self, fh: fuser::FileHandle) {
    self
      .handles
      .lock()
      .expect("handles lock poisoned")
      .remove(&fh.0);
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
    NodeKind::File => {
      (fuser::FileType::RegularFile, perm.unwrap_or(0o644))
    }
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
    blksize: FuseFs::BLOCK_SIZE as u32,
    flags: 0,
  }
}
