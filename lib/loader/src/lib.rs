//! # Cicada Loader
//!
//! Lets an application load its configuration straight from Cicada,
//! with secrets interpolated: no Periphery agent or mount needed.
//! The process authenticates as a Cicada **device** with its own
//! key pair (generated on first use), onboarding itself with an
//! onboarding key when Core does not know it yet. From there it is
//! a device like any other: granted access through its groups,
//! listed on the device page, rotating its key on a schedule or on
//! request, recovering with a recovery key, receiving change
//! notifications.
//!
//! Everything is configured through `CICADA_...` environment
//! variables, see [config::Env]; the loader is initialized once per
//! process on the first load and reused after that.
//!
//! ## Loading
//!
//! A `cicada://` path names what to load and the environments to
//! load it with, in one string (the syntax is this crate's, see
//! [CicadaPath]; a `mogh_config` path list takes the same): the
//! filesystem (name or id) first, then the file inside it, then the
//! secret environments to interpolate with under `?env=`, each by id
//! or path. Environments form a tree and a child inherits its
//! parents, so `app/prod` alone covers `app` too; `+` layers several
//! in order, later wins (a child always over its ancestors). The
//! reserved path `.env` is the environments themselves, rendered as
//! an env file. For `.env`, `&keys=DB_PASSWORD+DB_USER` loads only
//! the named secrets, and a change of a different secret does not
//! change the entry. `,` between the names works too, but not in a
//! comma separated path list, which cuts the path at it.
//!
//! ```no_run
//! # fn main() -> anyhow::Result<()> {
//! // The contents of a file, interpolated.
//! let contents = cicada_loader::load_path(
//!   "cicada://my-app/config.yaml?env=app/prod",
//! )?;
//!
//! // The same read into a struct by the file's format (toml, yaml,
//! // json or an env file), with the coercions `mogh_config` applies
//! // to every source, see [load_as].
//! #[derive(serde::Deserialize)]
//! struct AppConfig {
//!   port: u16,
//! }
//! let config: AppConfig = cicada_loader::load_path_as(
//!   "cicada://my-app/config.yaml?env=app/prod",
//! )?;
//!
//! // The environments themselves, read into a struct the way
//! // `mogh_config` reads a `cicada://.env` source: names lowercased,
//! // dots nesting, values coerced (see [load_env_as]).
//! #[derive(serde::Deserialize)]
//! struct AppEnv {
//!   db_password: String,
//!   port: u16,
//! }
//! let env: AppEnv =
//!   cicada_loader::load_path_as("cicada://.env?env=app/prod")?;
//!
//! // Or with the path inside Cicada and the environments apart.
//! let contents = cicada_loader::load(
//!   std::path::Path::new("my-app/config.yaml"),
//!   vec!["app/prod".into()],
//! )?;
//! let env: AppEnv =
//!   cicada_loader::load_env_as(vec!["app/prod".into()])?;
//! # let _ = (contents, config.port, env.db_password, env.port);
//! # Ok(()) }
//! ```
//!
//! [CicadaPath::parse] holds a parsed path for an application which
//! wants to look at it (its filesystem, its environments) or load it
//! more than once; [is_cicada_path] tells one from a local path.
//!
//! ## Background
//!
//! Loads alone need no background: each one is a signed http
//! request to Core. The background thread adds what Periphery has:
//! the websocket link to Core with pushed change notifications,
//! scheduled key rotation and Core's device commands (rotate key,
//! force sync). It starts on its own, once per process, the first
//! time something needs it: a change hook ([on_change],
//! [subscribe]), `CICADA_EXIT_ON_CHANGE` / `CICADA_SIGNAL_ON_CHANGE`,
//! `CICADA_KEY_ROTATION_INTERVAL`, or a device key which expires
//! under a max age (only the background is sure to rotate it in
//! time). [spawn] starts it for anything else, and hands back the
//! running one either way, with [Handle::shutdown] and
//! [Handle::join]; [background_running] tells whether it runs.
//! Without it the key is checked as the loads come (as often as the
//! background would, see `CICADA_KEY_ROTATION_INTERVAL`) and rotated
//! when due. With it running and connected, loads serve a cache the
//! background keeps current (while the link is down they fetch
//! directly again), and [on_change] / [subscribe] tell the
//! application when loaded contents changed, which only a real
//! content change does (or Core refusing an entry it served
//! before). `CICADA_EXIT_ON_CHANGE` shuts the process down instead,
//! for restart-managed containers, and logs why first: a warning,
//! or a line on stderr when the application's `tracing` subscriber
//! does not take it (none installed yet, this crate's target left
//! out). Before the signal or the exit, the loader also sends a
//! report to Cicada for the Hook Runs section of the device page.
//! Everything loaded stays cached for the process lifetime,
//! so the background can compare and declare it, unless Core
//! refuses it on a refresh (see [load]).
//!
//! ```no_run
//! # fn main() -> anyhow::Result<()> {
//! // Registering a hook starts the background.
//! cicada_loader::on_change(|change| {
//!   println!("configuration changed: {change}");
//! });
//! # Ok(()) }
//! ```
//!
//! Errors are [anyhow::Error]s carrying the failing step as
//! context (an unreachable Core, a device Core does not know and
//! no onboarding key, a missing file); the crate never panics on
//! a bad environment.

use std::{
  path::Path,
  sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
  },
  time::Duration,
};

use anyhow::Context as _;
use cicada_client::{
  device::{Device, DeviceConfig, MaxAge, rotation::OnDemand},
  sync::CicadaClient,
};
use serde::de::DeserializeOwned;
use tracing::warn;
use zeroize::Zeroizing;

mod background;
mod cache;
pub mod config;
mod env;
mod exit;
mod notify;
mod path;
mod typed;

// Used by the `watch` example only; the lint runs per target.
#[cfg(test)]
use mogh_logger as _;

pub use background::{Handle, background_running, spawn};
pub use config::{ExitOnChange, Signal};
pub use env::{EnvVar, load_env, load_env_as, load_env_vars};
pub use notify::{
  Change, Changes, Loaded, Trigger, on_change, subscribe,
};
pub use path::{CicadaPath, SCHEME, is_cicada_path};

use crate::{
  cache::{Cache, EnvForm, Fetch as _, Key},
  config::Env,
  path::Target,
};

/// The process wide loader.
pub(crate) struct Loader {
  env: Env,
  device: Arc<Device>,
  cache: Cache,
  /// What the startup rotation check learned, for the rotation
  /// supervisor's schedule.
  startup_max_age: MaxAge,
  /// The rotation supervisor's checks, made as the loads come while
  /// the background (which runs the supervisor) does not run.
  rotation: OnDemand,
  /// The parsed `CICADA_SYNC_INTERVAL`.
  sync_interval: Option<Duration>,
  /// Whether Core subscribes the link to the change events of every
  /// loaded entry (see [cicada_client::device::Link::set_mounts]):
  /// only then may loads trust the cache.
  events_complete: AtomicBool,
  /// Serializes [Loader::declare_all]: of concurrent declarations,
  /// the last one sent covers every entry stored before it, and
  /// `events_complete` matches it.
  declaring: Mutex<()>,
}

static LOADER: OnceLock<Loader> = OnceLock::new();
/// Serializes the first initialization: concurrent first loads (a
/// config library loading several paths from several threads) wait
/// for the one in flight instead of each onboarding.
static INIT: Mutex<()> = Mutex::new(());
/// The device of an initialization Core did not let through, with
/// the configuration it was made from. The next load goes on with
/// it, so what it knows of Core's answers is not asked for again: a
/// recovery key Core refused, an answer which still stands. Every
/// refusal counts against the address of this process, and a load
/// which is tried again in a loop would use them up.
static STARTED: Mutex<Option<(DeviceConfig, Arc<Device>)>> =
  Mutex::new(None);

/// Loads a `cicada://` path: the file it names, interpolated with
/// the environments of its `?env=` query (read as written without
/// one), or for `cicada://.env` the environments themselves in
/// `.env` syntax. The syntax is
/// [CicadaPath]'s, the one a `mogh_config` path list takes; a path
/// which does not parse is an error before anything is asked of
/// Core. The rest is [load]'s: the initialization, the blocking,
/// the cache.
///
/// ```no_run
/// # fn main() -> anyhow::Result<()> {
/// let yaml = cicada_loader::load_path(
///   "cicada://my-app/config.yaml?env=app/prod+eu",
/// )?;
/// let env_file = cicada_loader::load_path("cicada://.env?env=app/prod")?;
/// # let _ = (yaml, env_file);
/// # Ok(()) }
/// ```
pub fn load_path(path: &str) -> anyhow::Result<String> {
  CicadaPath::parse(path)?.load()
}

/// [load_path] read into `T` by the file's format, see [load_as]:
/// `cicada://my-app/config.toml?env=app/prod` parses as toml,
/// `cicada://.env?env=app/prod` as an env file the way [load_env_as]
/// reads it.
///
/// ```no_run
/// # fn main() -> anyhow::Result<()> {
/// #[derive(serde::Deserialize)]
/// struct AppConfig {
///   port: u16,
///   db_password: String,
/// }
/// let config: AppConfig = cicada_loader::load_path_as(
///   "cicada://my-app/config.toml?env=app/prod",
/// )?;
/// let secrets: AppConfig =
///   cicada_loader::load_path_as("cicada://.env?env=app/prod")?;
/// # let _ = (config.port, secrets.db_password);
/// # Ok(()) }
/// ```
pub fn load_path_as<T: DeserializeOwned>(
  path: &str,
) -> anyhow::Result<T> {
  CicadaPath::parse(path)?.load_as()
}

/// Loads the file at `path` from Cicada, interpolated with the
/// given secret environments (in order, later ones winning on
/// secret name collisions). An empty list interpolates with no
/// environment: a file without placeholders loads as written.
/// [load_path] takes both in one `cicada://` string.
///
/// The first component of `path` names the filesystem (name or
/// id), the rest is the file's path inside it: `my-app/config.yaml`
/// and `/my-app/config.yaml` both load `config.yaml` at the root of
/// filesystem `my-app`. The path `.env` is reserved: it loads the
/// environments themselves in `.env` syntax, see [load_env]. A path
/// is taken as written: one holding `..` is refused, as is one which
/// is not valid unicode, before anything is asked of Core.
///
/// If needed, performs the one time initialization of the loader
/// from the environment (see [cicada]). Safe to call from any
/// thread, concurrently; blocking, so under an async runtime it
/// belongs in a blocking task.
///
/// Without the background running every call fetches from Core.
/// With it running and its link to Core connected, a path loaded
/// before is served from the cache the background keeps current
/// (see [on_change] for when it changes), and a new path is fetched
/// and added to it. While the link is down (Core unreachable, the
/// device disabled), loads fetch directly again, so a refused device
/// is refused here too rather than served stale secrets. An entry
/// Core refuses (its grant revoked, the file or environment gone),
/// on a refresh or on a load which asked Core, leaves the cache, so
/// loading it again returns that refusal, also once the link is
/// back; Core refusing the device itself (disabled, or not from its
/// address) takes every entry out at once. Only Core's own answer
/// does: a proxy's page in its place leaves the cache as it is.
/// Past 256 loaded entries with more filesystems and
/// environments than Core can be told about, or with an environment
/// stack of more than 64 environments, every load fetches.
pub fn load(
  path: &Path,
  environments: Vec<String>,
) -> anyhow::Result<String> {
  let target = Target::parse(path)
    .with_context(|| format!("Invalid path {path:?}"))?;
  load_target(&target, environments, Vec::new())
}

/// [load] read into `T` by the file's format, the way `mogh_config`
/// reads the same source, so a struct fills the same whether the
/// application lists `cicada://` paths with `mogh_config` or loads
/// them here. The file's name picks the format: toml, yaml / yml or
/// json by extension, or an env file (`.env`, `*.env`, and the
/// reserved `.env` path) by [mogh_env_parser]'s rules, as
/// [load_env_as] reads one (names lowercased and nested on dots).
/// The document is read into a json value and then into `T` with
/// string values coerced into the fields' types
/// ([mogh_env_parser::Lenient]: numbers and booleans trimmed, a
/// boolean in any case, comma separated lists, `Option`, unit enum
/// variants), so a `port: "8080"` fills a `u16`. A document holding
/// nothing (blank, comments only, a yaml or json `null`) is an empty
/// object, so `#[serde(default)]` fields take their defaults; a
/// file of another type is an error, and [load] gives its contents.
///
/// Errors name the path, the location and what was expected, never
/// a value: the contents hold the secrets Core interpolated into
/// them, and an error tends to end up in a log.
pub fn load_as<T: DeserializeOwned>(
  path: &Path,
  environments: Vec<String>,
) -> anyhow::Result<T> {
  let target = Target::parse(path)
    .with_context(|| format!("Invalid path {path:?}"))?;
  load_target_as(&target, environments, Vec::new())
}

/// [load] of a parsed path, see there. `keys` selects the secrets
/// of `.env` ([CicadaPath::keys]). [CicadaPath::parse] rejects
/// `keys=` on a file.
pub(crate) fn load_target(
  target: &Target,
  environments: Vec<String>,
  keys: Vec<String>,
) -> anyhow::Result<String> {
  let loader = loader()?;
  match target {
    Target::EnvFile => loader.load_env_file(environments, keys),
    Target::File { filesystem, path } => {
      debug_assert!(keys.is_empty(), "keys= on a file");
      loader.load_file(Key::File {
        filesystem: filesystem.clone(),
        path: path.clone(),
        environments,
      })
    }
  }
}

/// [load_as] of a parsed path, see there. The environments go
/// through [env::deserialize_env] from a zeroized buffer, as
/// [load_env_as] reads them; a file through [typed::parse_as] by
/// its name, from a buffer zeroized when dropped too (only the typed
/// result outlives the call).
pub(crate) fn load_target_as<T: DeserializeOwned>(
  target: &Target,
  environments: Vec<String>,
  keys: Vec<String>,
) -> anyhow::Result<T> {
  let loader = loader()?;
  match target {
    Target::EnvFile => {
      let file = loader.env_file(environments.clone(), keys)?;
      env::deserialize_env(&environments, &file)
    }
    Target::File { filesystem, path } => {
      debug_assert!(keys.is_empty(), "keys= on a file");
      let contents = Zeroizing::new(loader.load_file(Key::File {
        filesystem: filesystem.clone(),
        path: path.clone(),
        environments,
      })?);
      typed::parse_as(&target.path(), &contents)
    }
  }
}

/// The process wide Cicada client, initialized on the first call
/// from the environment ([config::Env]). This includes the key
/// generation, the authentication check and the device onboarding
/// when necessary. Take it per request: a key rotation replaces it
/// with one signing with the new key. It is the blocking client:
/// under an async runtime, use it inside
/// `tokio::task::spawn_blocking`.
pub fn cicada() -> anyhow::Result<Arc<CicadaClient>> {
  loader()?.device.client()
}

/// The loader, initialized on the first call. Blocking.
pub(crate) fn loader() -> anyhow::Result<&'static Loader> {
  if let Some(loader) = LOADER.get() {
    loader.check_key();
    return Ok(loader);
  }
  let _initializing = INIT.lock().unwrap_or_else(|e| e.into_inner());
  if let Some(loader) = LOADER.get() {
    return Ok(loader);
  }
  let env = Env::from_env()?;
  let sync_interval = env.sync_interval()?;
  let device = started_device(env.device_config()?)?;
  // A key rotation a previous run left half done is finished first,
  // and a key already past its interval (or near its expiry)
  // rotated, over plain http, before anything else. A short lived
  // process never reaches the background's checks, so this is
  // where it rotates. Quiet when the device is not onboarded yet.
  let startup_max_age = device.rotation_startup_blocking();
  device.ensure_access()?;
  *STARTED.lock().unwrap_or_else(|e| e.into_inner()) = None;
  let loader = LOADER.get_or_init(|| Loader {
    rotation: OnDemand::new(&device, startup_max_age),
    env,
    device,
    cache: Cache::default(),
    startup_max_age,
    sync_interval,
    events_complete: AtomicBool::new(true),
    declaring: Mutex::new(()),
  });
  // After the loader is set: a hook registered meanwhile sees it
  // initialized and starts the background, or this does (fences,
  // see [background::wanted]).
  std::sync::atomic::fence(Ordering::SeqCst);
  match loader.background_needed() {
    Some(reason) => background::auto_start(reason),
    None => loader.warn_unrotatable_key(),
  }
  Ok(loader)
}

/// Whether the loader is initialized (a load or [spawn] did).
pub(crate) fn initialized() -> bool {
  LOADER.get().is_some()
}

/// The device of `config`: the one an earlier initialization made
/// (which Core did not let through), unless the environment changed
/// since, or the key file did.
fn started_device(
  config: DeviceConfig,
) -> anyhow::Result<Arc<Device>> {
  let mut started = STARTED.lock().unwrap_or_else(|e| e.into_inner());
  if let Some((started, device)) = &*started
    && *started == config
    && device.key_file_is_current()
  {
    return Ok(device.clone());
  }
  let device = Arc::new(
    Device::new(config.clone(), background::SHUTDOWN.clone())
      .context("Invalid CICADA_... environment")?,
  );
  *started = Some((config, device.clone()));
  Ok(device)
}

impl Loader {
  /// The key check of a load while the background does not run (it
  /// checks on its own schedule then): the rotation supervisor's
  /// check, when one is due by its schedule ([OnDemand]).
  fn check_key(&self) {
    if !background_running() {
      self.rotation.check(&self.device);
    }
  }

  /// What needs the background at the first load, if anything: the
  /// environment ([Env::background_implied]), a key which expires
  /// under a max age (the background rotates it in time, a load only
  /// when one comes, see [Self::check_key]), or a change hook
  /// registered before the load ([background::is_wanted]).
  fn background_needed(&self) -> Option<&'static str> {
    if self.env.cicada_exit_on_change.is_on() {
      return Some("CICADA_EXIT_ON_CHANGE");
    }
    if self.env.background_implied() {
      return Some("CICADA_KEY_ROTATION_INTERVAL");
    }
    if self.device.key_not_rotatable().is_none()
      && matches!(self.startup_max_age, MaxAge::Known(Some(_)))
    {
      return Some("the device key expires under a max age");
    }
    if background::is_wanted() {
      return Some("change hooks registered");
    }
    None
  }

  /// Warns at the first load about a key nothing can rotate before
  /// it expires: one which is not a file expires whatever the loader
  /// does.
  ///
  /// A key file in `/run/secrets/` also cannot rotate
  /// ([NotRotatable::DockerSecret](cicada_client::device::rotation::NotRotatable::DockerSecret)).
  /// The device makes this decision
  /// ([Device::warn_if_unrotatable_key_expires]).
  fn warn_unrotatable_key(&self) {
    self.device.warn_if_unrotatable_key_expires();
  }

  /// Whether loads serve the cache: the background keeps it current
  /// only while its link to Core is up, and only for entries whose
  /// change events Core pushes.
  fn cache_serves(&self) -> bool {
    background_running()
      && self.device.link().is_connected()
      && self.events_complete.load(Ordering::SeqCst)
  }

  /// Declares what was loaded to Core, so the device page shows it
  /// and Core pushes the change events it concerns. Stored until
  /// the link connects, then sent as a repeat Hello.
  fn declare_all(&self) {
    // Snapshot, declaration and flag in one step: an older snapshot
    // declared after a newer one would drop an entry from what Core
    // subscribes, and the flag must describe the last declaration.
    let _declaring =
      self.declaring.lock().unwrap_or_else(|e| e.into_inner());
    let complete =
      self.device.link().set_mounts(self.cache.mount_infos());
    self.events_complete.store(complete, Ordering::SeqCst);
  }

  /// [Self::declare_all] for a newly loaded entry, which the
  /// background also refreshes once Core knows it.
  fn declare(&self, key: &Key) {
    background::declared(key.clone());
    self.declare_all();
  }

  /// A load of `key` (its fetch under `ticket`) failed with `e`:
  /// one Core refused drops the entry from the cache (every entry,
  /// where Core refused the device itself), and from what is
  /// declared to Core ([Cache::refused_load]).
  fn refused(
    &self,
    key: &Key,
    ticket: cache::Ticket,
    e: &anyhow::Error,
  ) {
    if self.cache.refused_load(key, ticket, e) {
      if cicada_client::device::device_refused(e) {
        warn!(
          "Core refused this device, dropped every loaded entry from the cache | {e:#}"
        );
      } else if env::lacks_secrets(e) {
        warn!(
          "{} lost a secret that keys= names, dropped it from the cache | {e:#}",
          key.loaded()
        );
      } else {
        warn!(
          "Core refused {}, dropped it from the cache | {e:#}",
          key.loaded()
        );
      }
      self.declare_all();
    }
  }

  fn load_file(&self, key: Key) -> anyhow::Result<String> {
    if self.cache_serves()
      && let Some(contents) = self.cache.cached_file(&key)
    {
      return Ok(contents.to_string());
    }
    let known_id = self.cache.filesystem_id(&key);
    let ticket = self.cache.ticket();
    let (filesystem_id, contents) = self
      .device
      .file(&key, known_id.as_ref())
      .inspect_err(|e| self.refused(&key, ticket, e))?;
    let result = contents.to_string();
    if self.cache.store_file(
      key.clone(),
      ticket,
      filesystem_id,
      contents,
    ) {
      self.declare(&key);
    }
    Ok(result)
  }

  fn load_env_file(
    &self,
    environments: Vec<String>,
    keys: Vec<String>,
  ) -> anyhow::Result<String> {
    Ok(self.env_file(environments, keys)?.to_string())
  }

  /// The environments in `.env` syntax, in a buffer zeroized when
  /// dropped: [env::load_env_as] parses it and keeps only the typed
  /// result.
  fn env_file(
    &self,
    environments: Vec<String>,
    keys: Vec<String>,
  ) -> anyhow::Result<Zeroizing<String>> {
    no_environments(&environments)?;
    let key = Key::Env {
      environments,
      keys: keys.clone(),
    };
    if self.cache_serves()
      && let Some(contents) = self.cache.cached_env_file(&key)
    {
      return Ok(contents);
    }
    let ticket = self.cache.ticket();
    let contents =
      cache::fetch_env_file(&*self.device, key.environments(), &keys)
        .inspect_err(|e| self.refused(&key, ticket, e))?;
    if self.cache.store_env(
      key.clone(),
      ticket,
      EnvForm::File,
      Some(contents.clone()),
      None,
    ) {
      self.declare(&key);
    }
    Ok(contents)
  }

  fn load_env_vars(
    &self,
    environments: Vec<String>,
    keys: Vec<String>,
  ) -> anyhow::Result<Vec<EnvVar>> {
    no_environments(&environments)?;
    let key = Key::Env {
      environments,
      keys: keys.clone(),
    };
    if self.cache_serves()
      && let Some(vars) = self.cache.cached_env_vars(&key)
    {
      return Ok(vars);
    }
    let ticket = self.cache.ticket();
    let vars =
      cache::fetch_env_vars(&*self.device, key.environments(), &keys)
        .inspect_err(|e| self.refused(&key, ticket, e))?;
    if self.cache.store_env(
      key.clone(),
      ticket,
      EnvForm::Vars,
      None,
      Some(vars.clone()),
    ) {
      self.declare(&key);
    }
    Ok(vars)
  }
}

/// Core refuses an empty environment list; say why before asking.
fn no_environments(environments: &[String]) -> anyhow::Result<()> {
  if environments.is_empty() {
    anyhow::bail!(
      "No environments given: name at least one, as in `cicada://.env?env=app/prod`"
    );
  }
  Ok(())
}

/// The public types which gain fields or variants over time are
/// `#[non_exhaustive]`, so that a release can add to them without a
/// break: `mogh_config` re-exports this crate, and a loader minor
/// ships as a `mogh_config` minor. The doctests here pin it. An
/// application reads the fields and matches with `..` and a `_` arm,
/// which compiles; it cannot build these types or match them
/// exhaustively, each of which fails to compile. Only doctests
/// compile this module.
#[cfg(doctest)]
mod growing_types {
  /// The way that works, and keeps working when a field or a
  /// variant is added:
  ///
  /// ```no_run
  /// fn read(
  ///   change: &cicada_loader::Change,
  ///   var: &cicada_loader::EnvVar,
  ///   exit: cicada_loader::ExitOnChange,
  /// ) {
  ///   println!("{:?}", change.trigger);
  ///   for loaded in &change.loaded {
  ///     match loaded {
  ///       cicada_loader::Loaded::File { filesystem, .. } => {
  ///         println!("{filesystem}")
  ///       }
  ///       cicada_loader::Loaded::Environments { keys, .. } => {
  ///         println!("{keys:?}")
  ///       }
  ///       _ => {}
  ///     }
  ///   }
  ///   println!("{} {}", var.name, var.description);
  ///   match exit {
  ///     cicada_loader::ExitOnChange::Off => {}
  ///     _ => println!("on"),
  ///   }
  /// }
  /// ```
  struct Readable;

  /// A [Loaded](crate::Loaded) variant is not built outside the
  /// crate, so a new field breaks no application:
  ///
  /// ```compile_fail
  /// let _ = cicada_loader::Loaded::File {
  ///   filesystem: String::new(),
  ///   path: std::path::PathBuf::new(),
  ///   environments: Vec::new(),
  /// };
  /// ```
  ///
  /// ```compile_fail
  /// let _ = cicada_loader::Loaded::Environments {
  ///   environments: Vec::new(),
  ///   keys: Vec::new(),
  /// };
  /// ```
  ///
  /// Nor matched without `..`:
  ///
  /// ```compile_fail
  /// fn keys(loaded: &cicada_loader::Loaded) -> usize {
  ///   match loaded {
  ///     cicada_loader::Loaded::Environments { environments: _, keys } => {
  ///       keys.len()
  ///     }
  ///     _ => 0,
  ///   }
  /// }
  /// ```
  struct LoadedVariants;

  /// A [Change](crate::Change) is not built outside the crate:
  ///
  /// ```compile_fail
  /// let _ = cicada_loader::Change {
  ///   loaded: Vec::new(),
  ///   trigger: cicada_loader::Trigger::Event,
  /// };
  /// ```
  struct ChangeStruct;

  /// An [EnvVar](crate::EnvVar) is not built outside the crate:
  ///
  /// ```compile_fail
  /// let _ = cicada_loader::EnvVar {
  ///   name: String::new(),
  ///   value: Default::default(),
  ///   description: String::new(),
  /// };
  /// ```
  struct EnvVarStruct;

  /// [ExitOnChange](crate::ExitOnChange) is not matched without a
  /// `_` arm:
  ///
  /// ```compile_fail
  /// fn on(exit: cicada_loader::ExitOnChange) -> bool {
  ///   match exit {
  ///     cicada_loader::ExitOnChange::Off => false,
  ///     cicada_loader::ExitOnChange::Code(_) => true,
  ///     cicada_loader::ExitOnChange::Signal(_) => true,
  ///   }
  /// }
  /// ```
  struct ExitOnChangeEnum;
}

#[cfg(test)]
mod tests {
  use super::*;

  /// A device Core did not let through is the one the next load
  /// goes on with (what Core answered it is not asked for again),
  /// unless the environment changed since.
  #[test]
  fn a_started_device_is_kept_for_the_next_load() {
    let config = |name: &str| DeviceConfig {
      address: String::from("http://127.0.0.1:1"),
      // Exactly 32 raw bytes: mogh_pki 4 refuses a shorter inline
      // key.
      private_key: String::from("the-32-byte-key-of-loader-tests!"),
      device_name: name.to_string(),
      ..DeviceConfig::default()
    };
    let first = started_device(config("first")).unwrap();
    let again = started_device(config("first")).unwrap();
    assert!(Arc::ptr_eq(&first, &again));
    // Another onboarding key, name, address: another device.
    let other = started_device(config("other")).unwrap();
    assert!(!Arc::ptr_eq(&first, &other));
    assert!(Arc::ptr_eq(
      &other,
      &started_device(config("other")).unwrap()
    ));
    // A key file replaced behind the device (a key restored from a
    // backup while the application keeps trying): the next load
    // starts on what the file holds, as a restart would.
    let dir = std::env::temp_dir()
      .join(format!("cicada-loader-started-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let key_file = dir.join("loader.key");
    let on_file = DeviceConfig {
      private_key: format!("file:{}", key_file.display()),
      ..config("on-file")
    };
    let first = started_device(on_file.clone()).unwrap();
    assert!(Arc::ptr_eq(
      &first,
      &started_device(on_file.clone()).unwrap()
    ));
    let public_key = first.keys().load().public.clone();
    std::fs::remove_file(&key_file).unwrap();
    let replaced = started_device(on_file.clone()).unwrap();
    assert!(!Arc::ptr_eq(&first, &replaced));
    assert_ne!(replaced.keys().load().public, public_key);
    assert!(Arc::ptr_eq(
      &replaced,
      &started_device(on_file.clone()).unwrap()
    ));
    // The same where the file holds another key now.
    let other_file = dir.join("other.key");
    let other = Device::new(
      DeviceConfig {
        private_key: format!("file:{}", other_file.display()),
        ..config("other-file")
      },
      background::SHUTDOWN.clone(),
    )
    .unwrap();
    std::fs::copy(&other_file, &key_file).unwrap();
    let restored = started_device(on_file.clone()).unwrap();
    assert!(!Arc::ptr_eq(&replaced, &restored));
    assert_eq!(
      restored.keys().load().public,
      other.keys().load().public
    );
    assert!(Arc::ptr_eq(
      &restored,
      &started_device(on_file.clone()).unwrap()
    ));

    // An environment no device can be made from is an error, and
    // not kept.
    let invalid = DeviceConfig {
      address: String::new(),
      ..on_file.clone()
    };
    assert!(started_device(invalid).is_err());
    assert!(Arc::ptr_eq(
      &restored,
      &started_device(on_file).unwrap()
    ));
    let _ = std::fs::remove_dir_all(&dir);
  }
}
