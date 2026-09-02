use std::{
  collections::HashMap,
  time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::Context as _;
use cicada_client::{
  api::read::FindNodeWithPath,
  entities::{
    filesystem::FilesystemId,
    node::{NodeEntity, NodeKind},
  },
};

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
        path,
        interpolated,
        environments: environments.clone(),
      })?;
      node_to_file_attr(node, uid, gid)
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

  fn node_to_file_attr(&self, node: NodeEntity) -> fuser::FileAttr {
    node_to_file_attr(node, self.root.uid, self.root.gid)
  }
}

fn node_to_file_attr(
  node: NodeEntity,
  uid: u32,
  gid: u32,
) -> fuser::FileAttr {
  let size = node
    .data
    .as_ref()
    .map(|data| data.len() as u64)
    .unwrap_or_default();
  let (kind, perm) = match node.kind {
    NodeKind::Folder => {
      (fuser::FileType::Directory, node.perm.unwrap_or(0o755))
    }
    NodeKind::File => {
      (fuser::FileType::RegularFile, node.perm.unwrap_or(0o644))
    }
  };
  // Real mtime is load-bearing: the kernel invalidates cached pages
  // when it sees mtime change, so a constant mtime pins stale file
  // contents in the page cache after backend-side updates.
  let updated_at = SystemTime::from(node.updated_at);
  let created_at = SystemTime::from(node.created_at);
  fuser::FileAttr {
    ino: fuser::INodeNo(node.inode),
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
