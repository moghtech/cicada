//! The declared mounts of this Periphery.
//!
//! A mount of the configuration comes from a mount spec, and
//! Periphery reads the specs one time, when it starts. A declared
//! mount comes from the thing that uses it. A Docker Swarm secret
//! gives its source in its labels ([swarm]). A Kubernetes Secret or
//! ConfigMap gives its source in its annotations ([kubernetes]). As a
//! result, the configuration of Periphery does not change for a new
//! application.
//!
//! A declared mount operates as each other mount. It has the same
//! sync, it gets the same change events from Core, and it clears its
//! target when Core rejects it. These are the differences:
//!
//! * It starts and stops while Periphery operates ([ensure],
//!   [remove]).
//! * The ready marker does not wait for it, and the refused marker
//!   does not tell it ([crate::ready::Token::detached]).
//! * A change of its target can restart the workloads that use it.
//!   The secret or the object must have the label or the annotation
//!   for this ([restart]).

use std::{
  collections::HashMap,
  path::{Path, PathBuf},
  sync::{
    Arc, LazyLock, Mutex, MutexGuard,
    atomic::{AtomicBool, Ordering},
  },
  time::{Duration, Instant},
};

use anyhow::anyhow;
use cicada_client::api::ws::MountInfo;

use crate::{
  hooks::{MountRef, SyncChanges},
  options::{
    EnvironmentMountOptions, FilesystemMountOptions, MountKind,
    Transport,
  },
  ready::{Observer, Token},
};

pub mod kubernetes;
pub mod restart;
pub mod swarm;

/// The maximum number of declared mounts. Each mount has one thread
/// (refer to `max_blocking_threads` in `main`).
pub const MAX_MOUNTS: usize = 1024;

/// The options of a declared mount.
#[derive(Debug, Clone)]
pub enum Options {
  Filesystem(Box<FilesystemMountOptions>),
  Environment(Box<EnvironmentMountOptions>),
}

impl Options {
  /// The name of the mount in the log, as a mount of the
  /// configuration has it (`filesystem app-config`).
  pub fn label(&self) -> String {
    match self {
      Options::Filesystem(options) => {
        format!("filesystem {}", options.name)
      }
      Options::Environment(options) => options.label(),
    }
  }

  pub fn mountpoint(&self) -> &Path {
    match self {
      Options::Filesystem(options) => &options.local_mountpoint,
      Options::Environment(options) => &options.local_mountpoint,
    }
  }

  fn transport(&self) -> Transport {
    match self {
      Options::Filesystem(options) => options.transport,
      Options::Environment(options) => options.transport,
    }
  }

  fn mount_info(&self) -> MountInfo {
    match self {
      Options::Filesystem(options) => options.mount_info(),
      Options::Environment(options) => options.mount_info(),
    }
  }

  /// The Kubernetes object that the mount writes, if it writes one.
  pub fn object(&self) -> Option<&crate::kubernetes::ObjectTarget> {
    match self {
      Options::Filesystem(options) => options.kubernetes.as_ref(),
      Options::Environment(options) => options.kubernetes.as_ref(),
    }
  }

  /// The mount as the change hooks and the run reports see it.
  pub fn mount_ref(&self) -> MountRef {
    match self {
      Options::Filesystem(options) => MountRef::filesystem(options),
      Options::Environment(options) => MountRef::environment(options),
    }
  }

  /// Starts the mount one time. The function ends only after the
  /// mount stopped (refer to [crate::mount::keep_mounted]).
  fn run(
    &self,
    ready: &Token,
    pending: &mut SyncChanges,
  ) -> anyhow::Result<()> {
    match self {
      Options::Filesystem(options) => match options.kind {
        MountKind::Tmpfs => crate::filesystem::tmpfs::mount(
          (**options).clone(),
          ready,
          pending,
        ),
        MountKind::Kubernetes => {
          crate::filesystem::kubernetes::mount(
            (**options).clone(),
            ready,
            pending,
          )
        }
        MountKind::Fuse => Err(
          anyhow!("A declared mount cannot be a FUSE mount")
            .context(crate::filesystem::Unrecoverable),
        ),
      },
      Options::Environment(options) => {
        crate::environment::mount(options, ready, pending)
      }
    }
  }
}

/// A declared mount before it starts: the result of the function
/// that [ensure] gets.
pub struct Planned {
  pub options: Options,
  /// The text that tells one declaration from a different
  /// declaration with the same key ([Declared::declaration]).
  pub declaration: String,
  /// Gets each change of the target of the mount (refer to
  /// [crate::ready::Token::changed]).
  pub observer: Option<Observer>,
  /// A directory that Periphery made only for this mount. Periphery
  /// removes it after the mount stops.
  pub directory: Option<PathBuf>,
}

/// The state of a declared mount.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
  /// The mount has no result at this time.
  Starting,
  /// The mount completed a sync, and it is not in the refused
  /// state.
  Synced,
  /// The mount is in the refused state, with this cause
  /// ([crate::ready::Token::refused]). Core rejects the mount, or
  /// the environments do not have a secret that `keys=` names.
  Rejected(String),
  /// The mount completed no sync, and its last start stopped with
  /// this error. Periphery tries again.
  Failed(String),
  /// The mount stopped with an error that a new start cannot correct.
  GaveUp(String),
}

/// One declared mount.
pub struct Declared {
  /// The name of the mount in the registry. Two things that declare
  /// the same source have the same key, and use one mount.
  pub key: String,
  /// Refer to [Planned::declaration].
  pub declaration: String,
  pub options: Options,
  pub token: Token,
  directory: Option<PathBuf>,
  gave_up: Mutex<Option<String>>,
  ended: AtomicBool,
  task: Mutex<Option<tokio::task::JoinHandle<()>>>,
  /// The last time when something asked for the mount.
  asked: Mutex<Instant>,
  /// `true` after Core applied a declaration with the mount
  /// ([acknowledged]).
  acknowledged: AtomicBool,
  /// The last time of [Declared::retry].
  retried: Mutex<Option<Instant>>,
}

/// The shortest time between two calls of [Declared::retry] that
/// have an effect.
const RETRY_INTERVAL: Duration = Duration::from_secs(1);

impl Declared {
  pub fn state(&self) -> State {
    if let Some(why) = lock(&self.gave_up).clone() {
      return State::GaveUp(why);
    }
    match self.token.refusal() {
      Some(why) => State::Rejected(why),
      None if self.token.synced() => State::Synced,
      None => match self.token.failure() {
        Some(why) => State::Failed(why),
        None => State::Starting,
      },
    }
  }

  /// Tells if the thread of the mount ended.
  pub fn ended(&self) -> bool {
    self.ended.load(Ordering::SeqCst)
  }

  /// Records that something asked for the mount at this time.
  pub fn touch(&self) {
    *lock(&self.asked) = Instant::now();
  }

  /// The time since something asked for the mount.
  pub fn idle(&self) -> Duration {
    lock(&self.asked).elapsed()
  }

  /// Makes a mount that has no files try again immediately, because a
  /// task gets a secret of it at this time. Without this, a mount
  /// that stopped with an error waits before each new start, and the
  /// wait increases to minutes. The function has an effect one time
  /// in [RETRY_INTERVAL] at most. The result is `true` if the mount
  /// tries again.
  pub fn retry(&self) -> bool {
    let mut retried = lock(&self.retried);
    if retried.is_some_and(|last| last.elapsed() < RETRY_INTERVAL) {
      return false;
    }
    *retried = Some(Instant::now());
    self.token.retry_now();
    true
  }

  /// Removes the directory that Periphery made for the mount. The
  /// mount cleared its files before. If Periphery mounted a tmpfs
  /// at the target of the mount, the function removes that tmpfs
  /// first.
  fn clean(&self) {
    use std::os::unix::ffi::OsStrExt as _;

    let Some(directory) = &self.directory else {
      return;
    };
    if let Ok(target) = std::ffi::CString::new(
      self.options.mountpoint().as_os_str().as_bytes(),
    ) {
      // The result is an error if the target is not a mount, which
      // is the usual condition.
      unsafe {
        libc::umount2(
          target.as_ptr(),
          libc::MNT_DETACH | libc::UMOUNT_NOFOLLOW,
        );
      }
    }
    match std::fs::remove_dir_all(directory) {
      Ok(()) => {}
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
      Err(e) => warn!(
        "[DECLARED] Failed to remove the directory {directory:?} of {} | {e}",
        self.options.label()
      ),
    }
  }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
  mutex.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Default)]
struct Registry {
  /// The mounts in operation, by key.
  mounts: HashMap<String, Arc<Declared>>,
  /// The mounts that were told to stop, until their threads end.
  ending: Vec<Arc<Declared>>,
}

static REGISTRY: LazyLock<Mutex<Registry>> =
  LazyLock::new(Mutex::default);

/// The lock for the declaration of the mounts to Core
/// ([redeclare]).
static DECLARE: Mutex<()> = Mutex::new(());

/// The mounts that something declares and that did not start, by
/// their key: Core does not give their source to the device at this
/// time ([want]).
static WANTED: LazyLock<Mutex<HashMap<String, MountInfo>>> =
  LazyLock::new(Mutex::default);

/// The task that restarts workloads ([restart::worker]).
static WORKER: Mutex<Option<tokio::task::JoinHandle<()>>> =
  Mutex::new(None);

/// The longest time that the shutdown waits for the restarts that
/// are in the queue.
const RESTARTS_WAIT: Duration = Duration::from_secs(5);

/// Tells if this Periphery can have declared mounts: it is a Swarm
/// secret driver, or it finds Kubernetes objects.
pub fn enabled() -> bool {
  crate::swarm::is_driver() || kubernetes::enabled()
}

/// The things that declare mounts for this Periphery, for the log.
pub fn sources() -> String {
  let mut sources = Vec::new();
  if crate::swarm::is_driver() {
    sources.push("Swarm secrets");
  }
  if kubernetes::enabled() {
    sources.push("Kubernetes objects");
  }
  sources.join(", ")
}

/// Removes what the declared mounts of a previous Periphery left on
/// this device. The mounts of the configuration call this function
/// before a declared mount can start.
pub fn prepare() {
  if crate::swarm::is_driver() {
    swarm::remove_stale();
  }
}

/// Tells the tasks that find declared mounts that the access of this
/// device possibly changed: Core sent an event for all the mounts, or
/// the link connected again. A source that Core rejected before can
/// be available at this time.
pub fn access_changed() {
  kubernetes::resync();
}

/// Starts the tasks that find the things that declare mounts, and
/// the task that restarts workloads. The mounts of the configuration
/// started before.
pub fn start() {
  if !enabled() {
    return;
  }
  *lock(&WORKER) = Some(tokio::spawn(restart::worker()));
  if crate::swarm::is_driver() {
    tokio::spawn(swarm::reconcile_loop());
  }
  kubernetes::start();
}

/// Sends the declaration of all the mounts to Core: the mounts of
/// the configuration, and the declared mounts. Core sends the change
/// events of a mount only if the declaration contains the mount.
pub fn redeclare() {
  let Some(mut mounts) = crate::mount::configured_mount_infos()
  else {
    return;
  };
  // Two calls at the same time must not send their lists in the
  // opposite sequence: the last list that Core gets must be the
  // last list that was made.
  let _declare = lock(&DECLARE);
  mounts.extend(
    lock(&REGISTRY)
      .mounts
      .values()
      .map(|mount| mount.options.mount_info()),
  );
  mounts.extend(lock(&WANTED).values().cloned());
  crate::ws::set_mounts(mounts);
}

/// Puts a mount that did not start into the declaration of the
/// device. Core examines the declaration after each change of the
/// access of the device. If the source of `mount` becomes available,
/// Core sends an event for all the mounts. The task that finds the
/// mount then tries again immediately ([access_changed]). Without
/// this, Core sends no event for a source that no mount of the device
/// uses.
pub fn want(key: &str, mount: MountInfo) {
  {
    let mut wanted = lock(&WANTED);
    if wanted.get(key) == Some(&mount) {
      return;
    }
    wanted.insert(key.to_string(), mount);
  }
  redeclare();
}

/// Removes the mount with this key from the mounts that did not
/// start ([want]): the mount started, or no thing declares it.
pub fn unwant(key: &str) {
  if lock(&WANTED).remove(key).is_some() {
    redeclare();
  }
}

/// Core applied a declaration with `mounts`, and sends the change
/// events of these mounts from this time. A change that came between
/// the first sync of a new mount and this time has no event. Because
/// of this, each mount that is new in `mounts` syncs one more time.
/// The link to Core calls this function (refer to `on_hello` in
/// [crate::ws]).
pub fn acknowledged(mounts: &[MountInfo]) {
  let new = lock(&REGISTRY)
    .mounts
    .values()
    .filter(|mount| {
      let info = mount.options.mount_info();
      !mount.acknowledged.load(Ordering::SeqCst)
        && mounts.iter().any(|applied| {
          applied.mountpoint == info.mountpoint
            && applied.kind == info.kind
        })
    })
    .cloned()
    .collect::<Vec<_>>();
  for mount in new {
    mount.acknowledged.store(true, Ordering::SeqCst);
    mount.token.retry_now();
  }
}

/// The number of declared mounts in operation.
pub fn count() -> usize {
  lock(&REGISTRY).mounts.len()
}

/// Removes the files of the declared mounts when the shutdown did
/// not complete in its time limit (refer to
/// [crate::mount::clear_all]). The threads of the mounts possibly
/// operate at this time. The process stops immediately after.
pub fn clear_all() {
  let mounts = {
    let registry = lock(&REGISTRY);
    registry
      .mounts
      .values()
      .chain(registry.ending.iter())
      .cloned()
      .collect::<Vec<_>>()
  };
  for mount in mounts {
    mount.clean();
  }
}

/// Gets the mount with this key, if it is in operation.
pub fn get(key: &str) -> Option<Arc<Declared>> {
  lock(&REGISTRY).mounts.get(key).cloned()
}

/// Gets the mounts in operation with a key that starts with
/// `prefix`.
pub fn with_prefix(prefix: &str) -> Vec<Arc<Declared>> {
  lock(&REGISTRY)
    .mounts
    .values()
    .filter(|mount| mount.key.starts_with(prefix))
    .cloned()
    .collect()
}

/// Gets the mount with this key, and starts it if it is not in
/// operation. `plan` makes the options of a new mount. It can send
/// requests to Core, and it must be called from a blocking thread.
///
/// A mount that gave up is not in operation: the function starts a
/// new mount for the key.
pub fn ensure(
  key: &str,
  plan: impl FnOnce() -> anyhow::Result<Planned>,
) -> anyhow::Result<Arc<Declared>> {
  if !crate::mount::started() {
    return Err(anyhow!(
      "the mounts of this Periphery did not start"
    ));
  }
  if crate::should_shutdown() {
    return Err(anyhow!("this Periphery is in its shutdown"));
  }
  if let Some(mount) = get(key)
    && !mount.ended()
  {
    return Ok(mount);
  }
  // Not with the lock: the plan can wait for an answer from Core.
  let planned = plan()?;
  let mut registry = lock(&REGISTRY);
  registry.ending.retain(|mount| !mount.ended());
  match registry.mounts.get(key) {
    // A different thread started the mount in the time of the plan.
    Some(mount) if !mount.ended() => return Ok(mount.clone()),
    Some(_) => {
      registry.mounts.remove(key);
    }
    None => {}
  }
  if registry.mounts.len() >= MAX_MOUNTS {
    return Err(anyhow!(
      "this Periphery has {MAX_MOUNTS} declared mounts, which is the maximum"
    ));
  }
  let label = planned.options.label();
  let configured = match planned.options.object() {
    Some(target) => crate::mount::configured_object(
      target.kind,
      &target.namespace,
      &target.name,
    ),
    None => crate::mount::configured_at(planned.options.mountpoint()),
  };
  if let Some(configured) = configured {
    return Err(anyhow!(
      "{label} has the same target as the mount {configured} of the configuration | remove the mount spec, or the declaration"
    ));
  }
  let mount = Arc::new(Declared {
    key: key.to_string(),
    declaration: planned.declaration,
    token: Token::detached(label.clone(), planned.observer),
    options: planned.options,
    directory: planned.directory,
    gave_up: Mutex::new(None),
    ended: AtomicBool::new(false),
    task: Mutex::new(None),
    asked: Mutex::new(Instant::now()),
    acknowledged: AtomicBool::new(false),
    retried: Mutex::new(None),
  });
  registry.mounts.insert(key.to_string(), mount.clone());
  drop(registry);
  info!("[DECLARED] Starting {label} | {key}");
  let running = mount.clone();
  let task = tokio::task::spawn_blocking(move || {
    // Also after a panic: a mount with a thread that stopped must
    // not look as a mount in operation.
    struct Ended(Arc<Declared>);
    impl Drop for Ended {
      fn drop(&mut self) {
        if std::thread::panicking() {
          *lock(&self.0.gave_up) =
            Some("the thread of the mount stopped".to_string());
        }
        self.0.ended.store(true, Ordering::SeqCst);
      }
    }
    let _ended = Ended(running.clone());
    let label = running.options.label();
    crate::mount::keep_mounted(
      &label,
      running.options.transport(),
      &running.token,
      |pending| running.options.run(&running.token, pending),
      |why| *lock(&running.gave_up) = Some(why.to_string()),
    );
    running.clean();
  });
  *lock(&mount.task) = Some(task);
  lock(&WANTED).remove(key);
  redeclare();
  Ok(mount)
}

/// Stops the mount with this key. The mount clears its files as in
/// the shutdown, and a Kubernetes object stays as it is. The result
/// is `true` if the mount was in operation.
pub fn remove(key: &str) -> bool {
  let mut registry = lock(&REGISTRY);
  let Some(mount) = registry.mounts.remove(key) else {
    return false;
  };
  info!("[DECLARED] Stopping {} | {key}", mount.options.label());
  mount.token.stop();
  registry.ending.retain(|mount| !mount.ended());
  registry.ending.push(mount);
  drop(registry);
  redeclare();
  true
}

/// Waits until the restarts in the queue ran, for the time
/// [RESTARTS_WAIT] at most, and until all the declared mounts
/// stopped. The shutdown of the process started before: each mount
/// clears its files and ends.
pub async fn shutdown() {
  // The restarts first: a restart that waits in the queue is for a
  // change that the workloads did not get (refer to
  // [restart::worker]).
  let worker = lock(&WORKER).take();
  if let Some(mut worker) = worker
    && tokio::time::timeout(RESTARTS_WAIT, &mut worker)
      .await
      .is_err()
  {
    worker.abort();
    warn!(
      "[DECLARED] The restarts did not complete in {}s, stopping them",
      RESTARTS_WAIT.as_secs()
    );
  }
  let tasks = {
    let mut registry = lock(&REGISTRY);
    let registry = &mut *registry;
    registry
      .mounts
      .values()
      .chain(registry.ending.iter())
      .filter_map(|mount| lock(&mount.task).take())
      .collect::<Vec<_>>()
  };
  if tasks.is_empty() {
    return;
  }
  debug!("[DECLARED] Waiting for {} declared mount(s)", tasks.len());
  for task in tasks {
    if let Err(e) = task.await {
      error!("[DECLARED] The task of a declared mount failed | {e}");
    }
  }
}

/// Makes a short text that is different for each `key`, for the
/// names of directories. The text has only hexadecimal digits.
pub fn short_hash(key: &str) -> String {
  use sha2::Digest as _;
  let digest = sha2::Sha256::digest(key.as_bytes());
  data_encoding::HEXLOWER.encode(&digest[..10])
}

/// Reads the options of a mount spec that a Swarm secret or a
/// Kubernetes workload declares. `rest` is the text after the first
/// `|` of the spec, with `|` between the options. Each option is a
/// name of `allowed`, `=`, and a value. `cause` tells why the
/// declaration cannot give a name, if it has a cause for that name
/// (refer to `not_for_a_secret` in [swarm]). The result has the
/// options in the sequence of the spec. A name two times is an
/// error.
///
/// The parsers of the two types of declarations read their options
/// with this function. As a result, they have the same rules and the
/// same messages. A message starts with `spec` (`the label
/// cicada.environment`, `the spec of app/prod`), and `by` is what
/// declares the spec (`a secret`, `a workload`). The text of an
/// option that is not known is not in a message: it is possibly a
/// secret value in the incorrect place. Only a text that reads as a
/// name is shown ([crate::spec::reads_as_key]).
pub fn read_options<'a>(
  rest: &'a str,
  allowed: &[&str],
  cause: impl Fn(&str) -> Option<&'static str>,
  spec: &str,
  by: &str,
) -> Result<Vec<(&'a str, &'a str)>, String> {
  let mut options = Vec::new();
  for option in rest.split('|').map(str::trim) {
    if option.is_empty() {
      continue;
    }
    let name = option.split('=').next().unwrap_or_default().trim();
    if let Some(why) = cause(name) {
      return Err(format!(
        "{spec} has the option '{name}', which {by} cannot give | {why}"
      ));
    }
    if !allowed.contains(&name) {
      return Err(format!(
        "{spec} has an option that {by} cannot give{} | the options are: {}",
        if crate::spec::reads_as_key(name) {
          format!(" ('{name}')")
        } else {
          String::new()
        },
        allowed.join(", ")
      ));
    }
    let Some((_, value)) = option.split_once('=') else {
      return Err(format!(
        "{spec} has the option '{name}' with no value | give it as {name}=<value>"
      ));
    };
    options.push((name, value.trim()));
  }
  let mut names =
    options.iter().map(|(name, _)| *name).collect::<Vec<_>>();
  names.sort_unstable();
  if let Some(pair) = names.windows(2).find(|pair| pair[0] == pair[1])
  {
    return Err(format!(
      "{spec} has the option '{}' two times | give each option one time",
      pair[0]
    ));
  }
  Ok(options)
}

#[cfg(test)]
mod tests {
  use super::*;

  /// The parsers of the two types of declarations read the options
  /// of a spec with one function: a mistake gets the same message in
  /// a Swarm label and in the annotation of a Kubernetes workload. A
  /// known option with no value is told as such, and not as an
  /// option that the declaration cannot give.
  #[test]
  fn the_options_of_a_declaration_have_one_set_of_rules() {
    let allowed = &["secret", "sync", "transport"];
    let read = |rest: &'static str| {
      read_options(
        rest,
        allowed,
        |name| (name == "uid").then_some("set it in the service"),
        "the spec of app/prod",
        "a workload",
      )
    };
    assert_eq!(
      read(" sync = 30s |secret=app|"),
      Ok(vec![("sync", "30s"), ("secret", "app")])
    );
    assert_eq!(read(""), Ok(Vec::new()));
    for (rest, want) in [
      (
        "sync",
        "the spec of app/prod has the option 'sync' with no value | give it as sync=<value>",
      ),
      (
        "secret=a|sync=1s|secret=b",
        "the spec of app/prod has the option 'secret' two times | give each option one time",
      ),
      (
        "snyc=30s",
        "the spec of app/prod has an option that a workload cannot give ('snyc') | the options are: secret, sync, transport",
      ),
      (
        "Bearer s3cr3t=",
        "the spec of app/prod has an option that a workload cannot give | the options are: secret, sync, transport",
      ),
      (
        "uid=1000",
        "the spec of app/prod has the option 'uid', which a workload cannot give | set it in the service",
      ),
    ] {
      assert_eq!(read(rest).unwrap_err(), want, "{rest}");
    }
    // A Swarm label: the same rules, with its own words and causes.
    let label = |spec: &str| {
      let labels = HashMap::from([(
        swarm::ENVIRONMENT_LABEL.to_string(),
        spec.to_string(),
      )]);
      swarm::Source::of(&swarm::Asked::of(Some(&labels)).unwrap())
        .unwrap_err()
    };
    assert_eq!(
      label("app/prod|sync"),
      "the label cicada.environment has the option 'sync' with no value | give it as sync=<value>"
    );
    assert_eq!(
      label("app/prod|sync=1s|sync=2s"),
      "the label cicada.environment has the option 'sync' two times | give each option one time"
    );
  }

  /// The hash of a key is a short name for a directory. It is the
  /// same for the same key, and different for different keys.
  #[test]
  fn the_hash_of_a_key_is_a_directory_name() {
    let hash = short_hash("swarm:dir:app/prod");
    assert_eq!(hash.len(), 20);
    assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(hash, short_hash("swarm:dir:app/prod"));
    assert_ne!(hash, short_hash("swarm:dir:app/staging"));
  }

  /// The state of a declared mount comes from its token: no result,
  /// then an error, then a mount that Core rejects, then a sync.
  #[test]
  fn the_state_follows_the_token() {
    let options = Options::Environment(Box::new(
      EnvironmentMountOptions::parse(
        "app/prod|kind=dir|mount=/mounts/declared-state",
      )
      .unwrap(),
    ));
    let mount = Declared {
      key: "test".to_string(),
      declaration: String::new(),
      token: Token::detached(options.label(), None),
      options,
      directory: None,
      gave_up: Mutex::new(None),
      ended: AtomicBool::new(false),
      task: Mutex::new(None),
      asked: Mutex::new(Instant::now()),
      acknowledged: AtomicBool::new(false),
      retried: Mutex::new(None),
    };
    assert_eq!(mount.state(), State::Starting);
    mount.token.failed("Core is unreachable");
    assert_eq!(
      mount.state(),
      State::Failed("Core is unreachable".to_string())
    );
    mount.token.refused("not granted");
    assert_eq!(
      mount.state(),
      State::Rejected("not granted".to_string())
    );
    mount.token.ready();
    assert_eq!(mount.state(), State::Synced);
    // Core rejects a mount that completed a sync: the mount gives
    // the cause until it completes one more sync.
    mount.token.refused("gone");
    assert_eq!(mount.state(), State::Rejected("gone".to_string()));
    mount.token.ready();
    assert_eq!(mount.state(), State::Synced);
    *lock(&mount.gave_up) = Some("not on a tmpfs".to_string());
    assert_eq!(
      mount.state(),
      State::GaveUp("not on a tmpfs".to_string())
    );
    assert!(!mount.token.stopped());
    mount.token.stop();
    assert!(mount.token.stopped());

    // A mount tries again one time in the interval at most, and
    // each result of the mount is counted.
    assert!(!mount.token.take_retry());
    assert!(mount.retry());
    assert!(!mount.retry());
    assert!(mount.token.take_retry());
    assert!(!mount.token.take_retry());
    let results = mount.token.results();
    mount.token.failed("again");
    assert_eq!(mount.token.results(), results + 1);
  }
}
