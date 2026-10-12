//! Fixtures shared by the tests of several modules.

use std::{
  ffi::OsStr,
  path::{Path, PathBuf},
  time::Duration,
};

use cicada_client::entities::filesystem::FilesystemId;

use crate::{
  filesystem::safe::Dir,
  options::{FilesystemMountOptions, MountKind, Transport},
};

/// A fresh, empty directory for one test: `cicada-<name>-<pid>` in
/// the temp dir, emptied first (a run that failed leaves its own
/// behind). Tests run in parallel, so `name` must be unique across
/// the crate: callers prefix it with their module.
pub fn temp_root(name: &str) -> PathBuf {
  let root = std::env::temp_dir()
    .join(format!("cicada-{name}-{}", std::process::id()));
  let _ = std::fs::remove_dir_all(&root);
  std::fs::create_dir_all(&root).unwrap();
  root
}

/// An rw tmpfs mount of the filesystem `test` at `mountpoint`, over
/// the websocket.
pub fn filesystem_options(
  mountpoint: PathBuf,
) -> FilesystemMountOptions {
  FilesystemMountOptions {
    name: "test".into(),
    filesystem: FilesystemId("test".into()),
    remote_path: None,
    local_mountpoint: mountpoint,
    kind: MountKind::Tmpfs,
    kubernetes: None,
    rw: true,
    interpolated: false,
    environments: Vec::new(),
    uid: None,
    gid: None,
    allow: Vec::new(),
    sync_interval: Duration::from_secs(60),
    clear_on_shutdown: true,
    transport: Transport::Ws,
  }
}

/// A chain of `depth` nested directories `d/d/d/...` below
/// `root` (the mount user's `mkdir d && cd d` in a loop), with
/// `leaf` in a file `f` at its bottom. Built through descriptors:
/// past a couple thousand levels its path is over PATH_MAX.
pub fn deep_chain(root: &Path, depth: usize, leaf: &[u8]) {
  use std::io::Write as _;
  let mut level = Dir::open(root).unwrap();
  for _ in 0..depth {
    level.mkdir(OsStr::new("d"), 0o755).unwrap();
    level = level.open_dir(Path::new("d")).unwrap();
  }
  level
    .create_new(OsStr::new("f"), 0o644)
    .unwrap()
    .write_all(leaf)
    .unwrap();
}

/// Runs `f` on a thread with a mount thread's stack: std's
/// default 2 MiB, which tokio's blocking pool keeps (test threads
/// get 16 MiB, see .cargo/config.toml). A walk recursing once per
/// directory level overflows it on a [deep_chain].
pub fn on_mount_stack<T: Send + 'static>(
  f: impl FnOnce() -> T + Send + 'static,
) -> T {
  std::thread::Builder::new()
    .stack_size(2 << 20)
    .spawn(f)
    .unwrap()
    .join()
    .unwrap()
}
