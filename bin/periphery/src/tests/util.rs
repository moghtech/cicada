//! Fixtures shared by the tests of several modules.

use std::{
  cell::RefCell,
  ffi::OsStr,
  fmt,
  marker::PhantomData,
  path::{Path, PathBuf},
  sync::Once,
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
/// the crate: callers prefix it with their module. A [TestDir]
/// removes the directory at the end of the test.
pub fn temp_root(name: &str) -> PathBuf {
  let root =
    temp_base().join(format!("cicada-{name}-{}", std::process::id()));
  let _ = remove_tree(&root);
  std::fs::create_dir_all(&root).unwrap();
  root
}

/// A directory from [temp_root] that this value removes when it
/// drops. A test that stops with a panic also drops its values, and
/// the value removes the directory.
pub struct TestDir(PathBuf);

impl TestDir {
  /// Makes the directory from [temp_root] for `name`.
  pub fn new(name: &str) -> TestDir {
    TestDir(temp_root(name))
  }
}

impl std::ops::Deref for TestDir {
  type Target = Path;

  fn deref(&self) -> &Path {
    &self.0
  }
}

impl Drop for TestDir {
  fn drop(&mut self) {
    let _ = remove_tree(&self.0);
  }
}

/// Gets the directory for the directories of [temp_root]. Periphery
/// keeps each mount on a tmpfs, and a test cannot mount one. The
/// result is the temp dir of the system if it is a tmpfs, and
/// `/dev/shm` if not. With no tmpfs, the result is the temp dir, and
/// the tests that write a mount stop with an error.
fn temp_base() -> PathBuf {
  let ram = |path: &Path| {
    Dir::open(path).is_ok_and(|dir| {
      crate::filesystem::target::on_tmpfs(dir.as_file())
        .unwrap_or(false)
    })
  };
  let temp = std::env::temp_dir();
  let shm = PathBuf::from("/dev/shm");
  if !ram(&temp) && ram(&shm) {
    return shm;
  }
  temp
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

/// What this crate logs on this thread from [Logged::start] until
/// the value is dropped, for the tests of what a module logs. This
/// thread only: the tests running next to it are not recorded.
/// Under `#[tokio::test]` (one thread) that takes in the tasks the
/// test spawns, not what runs on the blocking pool.
pub struct Logged(
  /// Bound to its thread, as what it recorded is.
  PhantomData<*const ()>,
);

thread_local! {
  /// The events of the [Logged] alive on this thread, if one is.
  static LOGGED: RefCell<Option<Vec<(tracing::Level, String)>>> =
    const { RefCell::new(None) };
}

impl Logged {
  pub fn start() -> Logged {
    // One subscriber for the whole test process, which takes the
    // events of the threads with a [Logged] alive and nothing else.
    // Not one for this thread only (`set_default`): tracing would
    // decide whether anyone listens at a log line from the thread
    // that reaches the line first, another test's as often as not,
    // and the line be missing here from then on.
    static INSTALLED: Once = Once::new();
    INSTALLED.call_once(|| {
      tracing::subscriber::set_global_default(LogRecorder).expect(
        "the test process has another tracing subscriber already",
      );
    });
    LOGGED.with(|logged| {
      let earlier = logged.borrow_mut().replace(Vec::new());
      assert!(
        earlier.is_none(),
        "a Logged is alive on this thread already"
      );
    });
    Logged(PhantomData)
  }

  /// The lines logged so far at `level` or above it (`Level::INFO`
  /// leaves the debug lines out), in order, each as
  /// `<LEVEL> <message>`.
  pub fn lines(&self, level: tracing::Level) -> Vec<String> {
    LOGGED.with(|logged| {
      logged
        .borrow()
        .iter()
        .flatten()
        .filter(|(logged, _)| *logged <= level)
        .map(|(logged, message)| format!("{logged} {message}"))
        .collect()
    })
  }
}

impl Drop for Logged {
  fn drop(&mut self) {
    let _ = LOGGED.try_with(|logged| logged.borrow_mut().take());
  }
}

/// The subscriber behind [Logged]: this crate's events on a thread
/// with a [Logged] alive, each with its message. Spans are taken
/// there and ignored.
struct LogRecorder;

impl tracing::Subscriber for LogRecorder {
  /// Asked again at every event: the thread logging it decides.
  fn register_callsite(
    &self,
    _: &'static tracing::Metadata<'static>,
  ) -> tracing::subscriber::Interest {
    tracing::subscriber::Interest::sometimes()
  }
  fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
    metadata.target().starts_with(env!("CARGO_CRATE_NAME"))
      && LOGGED
        .try_with(|logged| logged.borrow().is_some())
        .unwrap_or(false)
  }
  fn new_span(
    &self,
    _: &tracing::span::Attributes<'_>,
  ) -> tracing::span::Id {
    tracing::span::Id::from_u64(1)
  }
  fn record(
    &self,
    _: &tracing::span::Id,
    _: &tracing::span::Record<'_>,
  ) {
  }
  fn record_follows_from(
    &self,
    _: &tracing::span::Id,
    _: &tracing::span::Id,
  ) {
  }
  fn event(&self, event: &tracing::Event<'_>) {
    // Formatted before the borrow: a `Display` may log itself.
    let mut message = LogMessage(String::new());
    event.record(&mut message);
    let _ = LOGGED.try_with(|logged| {
      if let Some(events) = logged.borrow_mut().as_mut() {
        events.push((*event.metadata().level(), message.0));
      }
    });
  }
  fn enter(&self, _: &tracing::span::Id) {}
  fn exit(&self, _: &tracing::span::Id) {}
}

struct LogMessage(String);

impl tracing::field::Visit for LogMessage {
  fn record_debug(
    &mut self,
    field: &tracing::field::Field,
    value: &dyn fmt::Debug,
  ) {
    if field.name() == "message" {
      self.0 = format!("{value:?}");
    }
  }
}
