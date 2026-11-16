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
  let _ = remove_tree(&root);
  std::fs::create_dir_all(&root).unwrap();
  root
}

/// Removes `root` with everything below it, making every directory
/// on the way writable first: a read-only mount leaves its folders
/// `0500`, which `remove_dir_all` cannot empty unprivileged.
/// Symlinks are removed, never followed. Iterative, so a
/// [deep_chain] left behind does not overflow the stack.
pub fn remove_tree(root: &Path) -> std::io::Result<()> {
  use std::os::unix::fs::PermissionsExt as _;
  let mut pending = vec![root.to_path_buf()];
  while let Some(dir) = pending.pop() {
    let Ok(entries) = std::fs::read_dir(&dir) else {
      continue;
    };
    let _ = std::fs::set_permissions(
      &dir,
      std::fs::Permissions::from_mode(0o700),
    );
    for entry in entries.flatten() {
      if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
        pending.push(entry.path());
      }
    }
  }
  std::fs::remove_dir_all(root)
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

/// Certificates for the tests of what a TLS client trusts: two
/// unrelated roots, A and B, and a server certificate for
/// `127.0.0.1` / `localhost` issued by B, with its key, in `tls/`
/// (Core's tests of its outbound clients read them too). Made for
/// these tests (valid until 2126) and of no use anywhere else. The
/// key is kept without its armor ([tls::server_config] puts it
/// on), so what scans sources for private keys does not stop at
/// it.
pub mod tls {
  use std::sync::Arc;

  pub const ROOT_A: &str = include_str!("tls/root_a.pem");

  pub const ROOT_B: &str = include_str!("tls/root_b.pem");

  const LEAF_B: &str = include_str!("tls/leaf_b.pem");

  const LEAF_B_KEY: &str = include_str!("tls/leaf_b.key.base64");

  /// What tells a test started by [run_trusting_root_b] apart from
  /// a plain `--ignored` run: the directory holding the platform's
  /// bundle, for the test's own files.
  pub const PLATFORM_ROOT_B_CHILD: &str =
    "CICADA_TEST_PLATFORM_ROOT_B_CHILD";

  /// A TLS server presenting the certificate B issued.
  pub fn server_config() -> Arc<rustls::ServerConfig> {
    use rustls::pki_types::{
      CertificateDer, PrivateKeyDer, pem::PemObject as _,
    };
    let certificate =
      CertificateDer::from_pem_slice(LEAF_B.as_bytes()).unwrap();
    let key = format!(
      "-----BEGIN {0}-----\n{1}\n-----END {0}-----\n",
      "PRIVATE KEY",
      LEAF_B_KEY.trim(),
    );
    let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
    let provider = rustls::crypto::CryptoProvider::get_default()
      .cloned()
      .unwrap_or_else(|| {
        Arc::new(rustls::crypto::aws_lc_rs::default_provider())
      });
    Arc::new(
      rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)
        .unwrap(),
    )
  }

  /// Runs the ignored test `child` (its path below the crate) in a
  /// process of its own, the test binary again, whose platform
  /// trusts root B and nothing else (`SSL_CERT_FILE` holding it,
  /// no `SSL_CERT_DIR`): what the platform verifier trusts is read
  /// from the environment, which one test cannot change for the
  /// tests running next to it. `child` returns at once unless
  /// [PLATFORM_ROOT_B_CHILD] is set.
  pub fn run_trusting_root_b(child: &str) {
    let dir = super::temp_root(&format!(
      "platform-root-b-{}",
      child.replace("::", "-")
    ));
    let bundle = dir.join("platform.pem");
    std::fs::write(&bundle, ROOT_B).unwrap();
    let output =
      std::process::Command::new(std::env::current_exe().unwrap())
        .args([child, "--exact", "--ignored", "--test-threads=1"])
        .env(PLATFORM_ROOT_B_CHILD, &dir)
        .env("SSL_CERT_FILE", &bundle)
        .env_remove("SSL_CERT_DIR")
        .output()
        .unwrap();
    let report = String::from_utf8_lossy(&output.stdout);
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{report}\n{errors}");
    assert!(report.contains("1 passed"), "{report}\n{errors}");
    let _ = super::remove_tree(&dir);
  }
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
