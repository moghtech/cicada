//! The mounts that Docker Swarm secrets declare.
//!
//! A secret of the Swarm secret driver ([crate::swarm]) gives its
//! source in its labels. The configuration of Periphery has no mount
//! spec for it:
//!
//! * [ENVIRONMENT_LABEL] is an environment mount spec (`app/prod`, or
//!   `base,app/prod`). With the label [SECRET_LABEL], the value of
//!   the secret is the secret with that name. Without it, the value
//!   is the `.env` file of the environments. The spec can name the
//!   secrets of that file with `keys=`.
//! * [FILESYSTEM_LABEL] is a filesystem mount spec
//!   (`app-config|env=app/prod`). The label [FILE_LABEL] gives the
//!   path of a file in the mount.
//! * [RESTART_LABEL] with the value `true` tells Periphery to restart
//!   the services that use the secret each time its value changes,
//!   also when a deploy gives the secret labels with a new source
//!   ([Sources]). The value can give the options of the restart after
//!   `true` ([restart::Tuning]).
//!
//! A spec in a label can give each option of a mount that is for the
//! source or for the sync ([ENVIRONMENT_OPTIONS],
//! [FILESYSTEM_OPTIONS]). The other options are for the files of a
//! mount on a device. A secret cannot give them, because no task
//! reads the files of its mount ([not_for_a_secret]).
//!
//! The secrets with the same source use one mount ([Source::key]).
//! The mount starts when the first task gets a secret ([file()]), and
//! it stays in operation. A task that starts while Periphery cannot
//! connect to Core gets the last contents.
//!
//! With the API of the container engine (`container_host`), Periphery
//! also reads the list of the secrets of the swarm
//! ([reconcile_loop]). It reads the list when it starts, when the
//! engine tells an event of a secret, and at intervals. It starts the
//! mounts of the secrets that no task asked for, and it stops the
//! mounts that no secret declares. It gives a warning for each secret
//! with labels that the driver rejects ([newly_rejected]). It finds
//! the secrets that a deploy gave labels with a new source ([Sources]).
//! The API is necessary for the restarts.

use std::{
  collections::{HashMap, HashSet},
  path::{Component, Path, PathBuf},
  sync::{
    Arc, OnceLock,
    atomic::{AtomicU64, Ordering},
  },
  time::{Duration, Instant},
};

use anyhow::{Context as _, anyhow};
use cicada_client::{
  api::read::ListFilesystems,
  reqwest::{Client, StatusCode},
};
use serde::{Deserialize, de::DeserializeOwned};
use tokio::sync::Notify;
use zeroize::Zeroizing;

use super::{Options, Planned, State, restart};
use crate::{
  config::periphery_config,
  filesystem::{
    safe::{self, FileRead},
    target::{self, Target},
  },
  hooks::{ContainerHost, SyncChanges},
  options::{EnvironmentMountOptions, FilesystemMountOptions},
};

/// The label of a Swarm secret that gives an environment mount spec
/// as its source.
pub const ENVIRONMENT_LABEL: &str = "cicada.environment";
/// The label of a Swarm secret that gives a filesystem mount spec as
/// its source.
pub const FILESYSTEM_LABEL: &str = "cicada.filesystem";
/// The label of a Swarm secret that gives the name of one secret of
/// its environments ([ENVIRONMENT_LABEL]).
pub const SECRET_LABEL: &str = "cicada.secret";
/// The label of a Swarm secret that gives the path of its file in
/// its filesystem ([FILESYSTEM_LABEL]).
pub const FILE_LABEL: &str = "cicada.file";
/// The label of a Swarm secret that tells Periphery to restart the
/// services that use it, each time its value changes, also when its
/// labels give a new source ([Sources]). The value is `true` or
/// `false`, and then the options of the restart
/// ([restart::Tuning::parse]).
pub const RESTART_LABEL: &str = "cicada.restart";

/// The directory in the mount root that contains the mounts of the
/// secrets.
const DIRECTORY: &str = ".cicada-declared";
/// The name of the target of a mount in the directory of the mount.
const TARGET: &str = "mount";
/// The start of the key of each mount that a Swarm secret declares.
const KEY_PREFIX: &str = "swarm:";

/// The options that the spec of [ENVIRONMENT_LABEL] can give. These
/// are all the options of an environment mount that are not for its
/// files on a device ([not_for_a_secret]).
const ENVIRONMENT_OPTIONS: &[&str] =
  &["keys", "key", "sync", "interval", "transport"];
/// The options that the spec of [FILESYSTEM_LABEL] can give. These
/// are all the options of a filesystem mount that are not for its
/// files on a device ([not_for_a_secret]).
const FILESYSTEM_OPTIONS: &[&str] = &[
  "remote",
  "path",
  "folder",
  "file",
  "env",
  "envs",
  "environments",
  "interpolated",
  "sync",
  "interval",
  "transport",
];

/// Tells why the spec of a secret cannot give the mount option
/// `name`. The result is `None` if `name` is not such an option.
///
/// These are the options for the files of a mount on a device: their
/// path, their owner, their mode, and what Periphery does with them.
/// The files of the mount of a secret stay in Periphery. Swarm writes
/// the file of the secret in each task, with the path, the owner and
/// the mode that the service gives.
fn not_for_a_secret(name: &str) -> Option<&'static str> {
  Some(match name {
    "uid" | "gid" | "mode" | "perm" => {
      "Swarm writes the file of a secret in the task: set uid, gid and mode in the secrets entry of the service"
    }
    "local" | "mount" => {
      "the files of the mount stay in Periphery: set target in the secrets entry of the service for the path of the file in the task"
    }
    "kind" | "type" | "format" => {
      "the labels of the secret give its value: one secret (cicada.secret), the .env file, or a file of a filesystem (cicada.file)"
    }
    "rw" => {
      "a task cannot write to a secret: for the files without their secrets, use interpolated=false"
    }
    "clear" => {
      "Periphery always removes the files of the mount when it stops"
    }
    "allow" => "the option is only for a FUSE mount",
    _ => return None,
  })
}

/// The longest time that a task waits for the start of the mounts
/// of this Periphery and for the first result of a new mount,
/// together. The time is less than the time limit of a request of
/// the engine ([crate::swarm]).
const FIRST_RESULT_WAIT: Duration = Duration::from_secs(7);
/// The time between two reads of the list of secrets, when no event
/// of the engine tells a change ([Engine::secret_events]).
const RECONCILE_INTERVAL: Duration = Duration::from_secs(60);
/// The time between two looks at the mounts of the new sources of
/// secrets whose labels changed, while a restart waits for the first
/// sync of such a mount ([Sources]).
const SOURCE_CHECK: Duration = Duration::from_secs(1);
/// The time limit of one stream of events of the engine. After this
/// time, Periphery opens a new stream.
const EVENTS_TIMEOUT: Duration = Duration::from_secs(3600);
/// The wait before Periphery opens a new stream of events after an
/// error.
const EVENTS_RETRY: Duration = Duration::from_secs(5);
/// A mount that no secret declares stops after no task asked for it
/// for this time. A new secret is possibly not in the list that
/// Periphery read a short time before.
const KEEP_UNUSED: Duration = Duration::from_secs(180);
/// How many times Periphery tries to find the services that use a
/// changed secret.
const FIND_ATTEMPTS: u32 = 3;
/// The time limit of a request to the container engine.
const ENGINE_TIMEOUT: Duration = Duration::from_secs(10);
/// The largest list that Periphery reads from the container engine,
/// in bytes.
const LIST_LIMIT: usize = 32 << 20;

/// The labels of a secret that Periphery reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Asked {
  /// The label [FILE_LABEL].
  pub file: Option<String>,
  /// The label [SECRET_LABEL].
  pub secret: Option<String>,
  /// The label [ENVIRONMENT_LABEL].
  pub environment: Option<String>,
  /// The label [FILESYSTEM_LABEL].
  pub filesystem: Option<String>,
  /// The label [RESTART_LABEL]: the options of the restart. The
  /// value is `None` if the label does not tell Periphery to restart
  /// the services.
  pub restart: Option<restart::Tuning>,
}

impl Asked {
  /// Reads the labels of a secret. An empty label is the same as no
  /// label. The result is an error if the value of [RESTART_LABEL] is
  /// not correct.
  pub fn of(
    labels: Option<&HashMap<String, String>>,
  ) -> Result<Asked, String> {
    let label = |name: &str| {
      labels
        .and_then(|labels| labels.get(name))
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .map(str::to_string)
    };
    let restart = match label(RESTART_LABEL) {
      None => None,
      Some(value) => {
        restart::Tuning::parse(&value).map_err(|problem| {
          format!(
            "the label {RESTART_LABEL} has {} | {}",
            problem.what, problem.hint
          )
        })?
      }
    };
    Ok(Asked {
      file: label(FILE_LABEL),
      secret: label(SECRET_LABEL),
      environment: label(ENVIRONMENT_LABEL),
      filesystem: label(FILESYSTEM_LABEL),
      restart,
    })
  }

  /// The text for the log: the file and the source that the secret
  /// gives.
  pub fn describe(&self) -> String {
    let file = self.file.as_deref();
    match (&self.environment, &self.filesystem) {
      (Some(environment), _) => match &self.secret {
        Some(secret) => {
          format!("secret {secret:?} of environment {environment}")
        }
        None => format!("the .env file of environment {environment}"),
      },
      (None, Some(filesystem)) => match file {
        Some(file) => format!("{file:?} of filesystem {filesystem}"),
        None => format!("the file of filesystem {filesystem}"),
      },
      // Not for a secret: [Source::of] rejects these labels.
      (None, None) => "no source".to_string(),
    }
  }
}

/// The type of mount that a secret declares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
  /// The `.env` file of environments.
  EnvFile,
  /// The directory with one file for each secret of environments.
  Directory,
  /// The files of a filesystem.
  Filesystem,
}

/// The source that a secret declares: its mount, and its file in
/// the mount.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
  kind: Kind,
  /// The environments (`base,app/prod`) or the filesystem of the
  /// spec.
  subject: String,
  /// The options of the spec, in the sequence of their names.
  options: Vec<(String, String)>,
  /// The path of the file in the target of the mount. `None` is the
  /// target itself: the `.env` file, or the one file of a
  /// filesystem mount with a file as its `remote=`.
  file: Option<PathBuf>,
  /// The name of the one secret of the environments that the value
  /// is ([SECRET_LABEL]), as the label gives it.
  secret: Option<String>,
}

/// The target of the mount in [Source::check]. No mount uses it.
const CHECK_TARGET: &str = "/cicada-check-of-a-label";

impl Source {
  /// Gets the source that the labels of a secret declare. The
  /// result is an error with the cause for labels that are not
  /// correct, and for labels that give no source. No mount of the
  /// configuration gives a secret.
  pub fn of(asked: &Asked) -> Result<Source, String> {
    let (kind, label, spec, allowed) = match (
      &asked.environment,
      &asked.filesystem,
    ) {
      (Some(_), Some(_)) => {
        return Err(format!(
          "the secret has the labels {ENVIRONMENT_LABEL} and {FILESYSTEM_LABEL} | a secret has one source"
        ));
      }
      // A secret of an environment has a name, and a file of a
      // filesystem has a path: each has its label.
      (Some(_), None) if asked.file.is_some() => {
        return Err(format!(
          "the secret has the labels {ENVIRONMENT_LABEL} and {FILE_LABEL} | with an environment, the label {SECRET_LABEL} gives the name of one secret"
        ));
      }
      (None, Some(_)) if asked.secret.is_some() => {
        return Err(format!(
          "the secret has the labels {FILESYSTEM_LABEL} and {SECRET_LABEL} | with a filesystem, the label {FILE_LABEL} gives the path of a file"
        ));
      }
      (None, None) if asked.secret.is_some() => {
        return Err(format!(
          "the label {SECRET_LABEL} gives the name of one secret of an environment, and the secret has no label {ENVIRONMENT_LABEL}"
        ));
      }
      (None, None) if asked.file.is_some() => {
        return Err(format!(
          "the label {FILE_LABEL} gives the path of a file in a filesystem, and the secret has no label {FILESYSTEM_LABEL} | for a secret of an environment, use {ENVIRONMENT_LABEL} with {SECRET_LABEL}"
        ));
      }
      (None, None) => {
        return Err(format!(
          "the secret has no label {ENVIRONMENT_LABEL} or {FILESYSTEM_LABEL} | a secret gives its source in its labels: {ENVIRONMENT_LABEL} with {SECRET_LABEL}, or {FILESYSTEM_LABEL} with {FILE_LABEL}"
        ));
      }
      (Some(spec), None) => (
        if asked.secret.is_some() {
          Kind::Directory
        } else {
          Kind::EnvFile
        },
        ENVIRONMENT_LABEL,
        spec,
        ENVIRONMENT_OPTIONS,
      ),
      (None, Some(spec)) => {
        (Kind::Filesystem, FILESYSTEM_LABEL, spec, FILESYSTEM_OPTIONS)
      }
    };
    let (subject, rest) = match spec.split_once('|') {
      Some((subject, rest)) => (subject.trim(), rest),
      None => (spec.trim(), ""),
    };
    let subject = match kind {
      Kind::Filesystem => subject.to_string(),
      // The same environments are the same mount, also with a
      // different separator or with spaces.
      Kind::EnvFile | Kind::Directory => subject
        .split([',', '+'])
        .map(str::trim)
        .filter(|environment| !environment.is_empty())
        .collect::<Vec<_>>()
        .join(","),
    };
    if subject.is_empty() {
      return Err(format!(
        "the label {label} gives no {}",
        match kind {
          Kind::Filesystem => "filesystem",
          _ => "environment",
        }
      ));
    }
    // The rules of the options are the same as for the annotations
    // of a Kubernetes workload ([super::read_options]).
    let mut options = super::read_options(
      rest,
      allowed,
      not_for_a_secret,
      &format!("the label {label}"),
      "a secret",
    )?
    .into_iter()
    .map(|(name, value)| (name.to_string(), value.to_string()))
    .collect::<Vec<_>>();
    canonical_keys(kind == Kind::Directory, label, &mut options)?;
    options.sort();
    // A control character in a label can make a false line in the
    // log of Periphery.
    for (label, text) in [
      (label, Some(spec.as_str())),
      (FILE_LABEL, asked.file.as_deref()),
      (SECRET_LABEL, asked.secret.as_deref()),
    ] {
      if text.is_some_and(|text| text.chars().any(char::is_control)) {
        return Err(format!(
          "the label {label} has a control character"
        ));
      }
    }
    let file = match kind {
      Kind::EnvFile => None,
      // The directory of the secrets of the environments has one
      // file for each secret, with a name that only that secret
      // has ([crate::environment::exact_file_name]). Each name of a
      // secret has such a file name: Swarm gives the value whole,
      // so the name need not be a file name.
      Kind::Directory => asked.secret.as_deref().map(|name| {
        PathBuf::from(crate::environment::exact_file_name(name))
      }),
      Kind::Filesystem => {
        asked.file.as_deref().map(relative_file).transpose()?
      }
    };
    let source = Source {
      kind,
      subject,
      options,
      file,
      secret: match kind {
        Kind::Directory => asked.secret.clone(),
        Kind::EnvFile | Kind::Filesystem => None,
      },
    };
    source.check(label)?;
    Ok(source)
  }

  /// Examines the options of the spec of the source, with no request
  /// to Core. The target is [`CHECK_TARGET`], an absolute path as
  /// the target that [Source::plan] gives. With an absolute target,
  /// the parser does not examine the name of the filesystem as a
  /// directory name. An error in the options is an error of the label
  /// `label`. A new try does not correct it, and the secret is
  /// refused with the cause. [Source::plan] reads the same spec with
  /// the target of the mount.
  fn check(&self, label: &str) -> Result<(), String> {
    let error = match self.kind {
      Kind::EnvFile | Kind::Directory => {
        let kind = if self.kind == Kind::Directory {
          "dir"
        } else {
          "file"
        };
        EnvironmentMountOptions::parse(&format!(
          "{}|kind={kind}|local={CHECK_TARGET}|clear=true",
          self.spec()
        ))
        .err()
      }
      Kind::Filesystem => FilesystemMountOptions::parse(
        &format!(
          "{}|kind=tmpfs|rw=false|local={CHECK_TARGET}|clear=true",
          self.spec()
        ),
        &[],
      )
      .err()
      .filter(|e| {
        e.downcast_ref::<crate::options::NotListed>().is_none()
      }),
    };
    match error {
      Some(e) => Err(format!(
        "the label {label} has a spec that Periphery cannot read | {e:#}"
      )),
      None => Ok(()),
    }
  }

  /// The mount spec of the source: its subject and its options.
  /// The option `keys` has the name and the sequence that
  /// [canonical_keys] gives.
  fn spec(&self) -> String {
    let mut spec = self.subject.clone();
    for (name, value) in &self.options {
      spec.push_str(&format!("|{name}={value}"));
    }
    spec
  }

  /// The key of the mount of the source in the registry
  /// ([super::ensure]). Two secrets with the same key use one mount.
  pub fn key(&self) -> String {
    let kind = match self.kind {
      Kind::EnvFile => "env",
      Kind::Directory => "dir",
      Kind::Filesystem => "filesystem",
    };
    format!("{KEY_PREFIX}{kind}:{}", self.spec())
  }

  /// Makes the options of the mount of the source. For a filesystem,
  /// the function gets the list of the filesystems from Core. As a
  /// result, a filesystem that the device gets access to is available
  /// at the next request.
  fn plan(&self) -> anyhow::Result<Planned> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let key = self.key();
    let root = &periphery_config().default_mount_root;
    // A new directory for each mount: a mount that stops removes
    // only its directory, also if a mount with the same key started
    // after it.
    let directory = declared_root().join(format!(
      "{}-{}",
      super::short_hash(&key),
      NEXT.fetch_add(1, Ordering::SeqCst)
    ));
    let target = directory.join(TARGET);
    let target_text = target
      .to_str()
      .filter(|text| !text.contains('|'))
      .with_context(|| {
        format!(
          "default_mount_root {root:?} cannot be in a mount spec"
        )
      })?;
    let key_for_observer = key.clone();
    let observer: crate::ready::Observer =
      Box::new(move |changes, first, _rejected| {
        changed(&key_for_observer, changes, first)
      });
    let options = match self.kind {
      Kind::EnvFile | Kind::Directory => {
        let kind = if self.kind == Kind::Directory {
          "dir"
        } else {
          "file"
        };
        let mut options = EnvironmentMountOptions::parse(&format!(
          "{}|kind={kind}|local={target_text}|clear=true",
          self.spec()
        ))?;
        // The driver reads the file of a secret by the exact name
        // of the secret ([Source::file]). With the folded names of
        // a usual secret directory, a name could get the file of a
        // different secret.
        options.exact_names = self.kind == Kind::Directory;
        Options::Environment(Box::new(options))
      }
      Kind::Filesystem => {
        let filesystems =
          crate::api(crate::options::unbound_transport())
            .read(ListFilesystems::all())
            .context("Failed to list the filesystems of Core")?;
        let spec = format!(
          "{}|kind=tmpfs|rw=false|local={target_text}|clear=true",
          self.spec()
        );
        match FilesystemMountOptions::parse(&spec, &filesystems) {
          Ok(options) => Options::Filesystem(Box::new(options)),
          Err(e)
            if e
              .downcast_ref::<crate::options::NotListed>()
              .is_some() =>
          {
            return Err(anyhow!(
              "Core lists no filesystem {:?} for this device | it is not there, or the device has no access to it",
              crate::spec::shown_name(&self.subject)
            ));
          }
          Err(e) => return Err(e),
        }
      }
    };
    Ok(Planned {
      options,
      declaration: key,
      observer: Some(observer),
      directory: Some(directory),
    })
  }

  /// The path of the file of the secret in the mount at
  /// `mountpoint`.
  fn path_in(&self, mountpoint: &Path) -> PathBuf {
    match &self.file {
      Some(file) => mountpoint.join(file),
      None => mountpoint.to_path_buf(),
    }
  }

  /// The cause for a secret whose file `path` is not in its mount.
  /// The directory of the secrets of the environments has a file
  /// for each secret of the environments, and for no other name: the
  /// environments do not have the secret that the label names.
  fn absent(&self, path: &Path) -> String {
    match &self.secret {
      Some(name) => format!(
        "the environments {} have no secret {name:?} | add the secret in Cicada, or correct the label {SECRET_LABEL}",
        self.subject
      ),
      None => format!("there is no file at {path:?}"),
    }
  }

  /// Tells if a sync with the changes `changes` wrote a new value of
  /// the secret in the mount at `mountpoint`. This occurs if the sync
  /// wrote the file of the secret, or moved a file or a folder to its
  /// path, and the file has contents. A rename of a different file
  /// of a shared filesystem is no new value of this secret. A file
  /// that the sync removed, or that a clear emptied, is not a new
  /// value. A restart cannot give such a secret to a task, and the
  /// tasks in operation keep the value that they have.
  fn changed_in(
    &self,
    changes: &SyncChanges,
    mountpoint: &Path,
  ) -> bool {
    let relative = self.file.clone().unwrap_or_default();
    (changes.wrote(&relative) || changes.moved_onto(&relative))
      && std::fs::symlink_metadata(self.path_in(mountpoint))
        .is_ok_and(|metadata| {
          metadata.is_file() && metadata.len() > 0
        })
  }
}

/// The directory of the declared mounts of this driver. Each driver
/// name has a different directory. As a result, two drivers on one
/// node can use the same mount root, and a driver that starts removes
/// only its directory ([remove_stale]). The name of a driver can be
/// the name of a directory (refer to `check_name` in [crate::swarm]).
fn declared_root() -> PathBuf {
  let config = periphery_config();
  config
    .default_mount_root
    .join(DIRECTORY)
    .join(config.swarm_secret_driver.trim())
}

/// Gets the path in a mount that the label `cicada.file` gives. The
/// path can only go down from the target of the mount, and it
/// cannot give an internal file of the sync.
fn relative_file(label: &str) -> Result<PathBuf, String> {
  let mut relative = PathBuf::new();
  for component in Path::new(label).components() {
    match component {
      Component::RootDir => {}
      Component::Normal(name)
        if internal(&name.to_string_lossy()) =>
      {
        return Err(format!(
          "{label:?} is a file that Periphery keeps for its own use"
        ));
      }
      Component::Normal(name) => relative.push(name),
      _ => {
        return Err(format!(
          "{label:?} is not a plain path: no '.' or '..' components"
        ));
      }
    }
  }
  if relative.as_os_str().is_empty() {
    return Err(format!("the label {FILE_LABEL} gives no file"));
  }
  Ok(relative)
}

/// Reads the value of a secret that declares `source`. The function
/// starts the mount of the source if it is not in operation. A mount
/// that has no files tries again immediately: the cause of its error
/// is possibly gone. Then the function waits for the next result of
/// the mount. The result is the contents of the file, or a message
/// with the cause if the driver rejects the secret. The caller is on
/// a blocking thread.
///
/// The socket of the driver opens before the mounts of this
/// Periphery start ([crate::mount::started]). A request that comes
/// in that time waits for them. The engine takes an answer with an
/// error as final for the task, and an update of a service stops
/// when one of its tasks does not start. The engine waits only for a
/// socket that is not there. The two waits together take the time
/// [FIRST_RESULT_WAIT] at most.
pub fn file(source: &Source) -> Result<Zeroizing<Vec<u8>>, String> {
  file_within(
    source,
    Instant::now() + FIRST_RESULT_WAIT,
    crate::mount::started,
  )
}

/// Refer to [fn@file]. The waits end at `deadline`, and `started`
/// tells if the mounts of this Periphery started.
fn file_within(
  source: &Source,
  deadline: Instant,
  started: impl Fn() -> bool,
) -> Result<Zeroizing<Vec<u8>>, String> {
  if !wait_until(deadline, started) {
    return Err(
      "the mounts of this Periphery did not start".to_string(),
    );
  }
  let key = source.key();
  if super::get(&key).is_none() && super::count() >= super::MAX_MOUNTS
  {
    stop_unused();
  }
  let mount = super::ensure(&key, || source.plan())
    .map_err(|e| format!("{e:#}"))?;
  mount.touch();
  let results = mount.token.results();
  let retried =
    matches!(mount.state(), State::Failed(_) | State::Rejected(_))
      && mount.retry();
  wait_until(deadline, || {
    if retried {
      mount.token.results() != results
    } else {
      mount.state() != State::Starting
    }
  });
  let root = &periphery_config().default_mount_root;
  let mountpoint = mount.options.mountpoint();
  let label = mount.options.label();
  checked_read(
    || match mount.state() {
      State::Synced => None,
      State::Rejected(why) => Some(rejected_message(&label, why)),
      State::Starting => {
        Some(format!("{label} did not complete its first sync"))
      }
      State::Failed(why) | State::GaveUp(why) => Some(format!(
        "{label} did not complete its first sync | {why}"
      )),
    },
    || read_value(source, mountpoint, root),
  )
}

/// Waits until `done` tells `true`, until `deadline`, or until the
/// shutdown starts. The result is the last answer of `done`. The
/// caller is on a blocking thread.
fn wait_until(deadline: Instant, done: impl Fn() -> bool) -> bool {
  loop {
    if done() {
      return true;
    }
    if Instant::now() >= deadline || crate::should_shutdown() {
      return false;
    }
    std::thread::sleep(Duration::from_millis(10));
  }
}

/// Reads the value of a secret that declares `source` from the mount
/// at `mountpoint`, with the mount root `root`. The result is the
/// contents of the file of the secret, or the cause for which the
/// driver rejects the secret.
fn read_value(
  source: &Source,
  mountpoint: &Path,
  root: &Path,
) -> Result<Zeroizing<Vec<u8>>, String> {
  // The messages give the file as the secret gives it, and not the
  // directory that Periphery made for the mount.
  let plain = |message: String| {
    message
      .replace(&format!("{}/", mountpoint.display()), "")
      .replace(
        &mountpoint.display().to_string(),
        "the target of the mount",
      )
  };
  if source.file.is_none() && mountpoint.is_dir() {
    return Err(format!(
      "the secret has no label {FILE_LABEL}, and its source is a folder | give the path of a file in the folder"
    ));
  }
  let path = source.path_in(mountpoint);
  read_in(&path, mountpoint, root).map_err(|unread| match unread {
    Unread::Absent => plain(source.absent(&path)),
    Unread::Refused(why) => plain(why),
  })
}

/// Makes the message for a secret of the mount `label` that is in
/// the refused state for the cause `why` ([State::Rejected]).
///
/// Core refuses the source of the mount, or the environments do not
/// have a secret that `keys=` names, or Core cannot read a request
/// of the mount, or the mount cannot use its target on the device.
/// In the last three conditions Core refuses nothing, and the
/// message is the cause. Refer to
/// [crate::mount::tells_missing_secret],
/// [crate::mount::tells_cannot_read], and
/// [crate::mount::tells_unusable_target].
fn rejected_message(label: &str, why: String) -> String {
  if crate::mount::tells_missing_secret(&why)
    || crate::mount::tells_cannot_read(&why)
    || crate::mount::tells_unusable_target(&why)
  {
    why
  } else {
    format!("Core refuses {label} | {why}")
  }
}

/// Examines the option `keys=` (or `key=`) in the `options` of the
/// spec of the label `label`. The option selects the secrets of the
/// `.env` file of a secret.
///
/// The same secrets are the same mount ([Source::key]). As a result,
/// the option gets the name `keys`, and its names get one sequence
/// with no spaces: `key= B ,A` becomes `keys=A,B`.
///
/// These conditions are errors:
///
/// * a secret with the label for one secret (`one_secret`), which
///   has the value of that secret,
/// * the option more than one time,
/// * a value with no name,
/// * a name that the `.env` file cannot have
///   ([mogh_env_parser::representable_env_name]).
fn canonical_keys(
  one_secret: bool,
  label: &str,
  options: &mut [(String, String)],
) -> Result<(), String> {
  let mut found = options
    .iter_mut()
    .filter(|(name, _)| crate::options::selects_secrets(name));
  let Some((name, value)) = found.next() else {
    return Ok(());
  };
  if one_secret {
    return Err(format!(
      "the label {label} has the option '{name}', and the label {SECRET_LABEL} gives the secret | {name}= selects the secrets of the .env file of a secret with no label {SECRET_LABEL}"
    ));
  }
  if found.next().is_some() {
    return Err(format!(
      "the label {label} gives {name}= more than one time | give the names of the secrets in one {name}=, with ',' between them"
    ));
  }
  let names = crate::options::canonical_key_names(value);
  if names.is_empty() {
    return Err(format!(
      "the label {label} gives {name}= with no name | give the names of the secrets with ',' between them"
    ));
  }
  // The name is not in the message: it is possibly a secret value
  // that is in the incorrect label.
  if !names
    .split(',')
    .all(mogh_env_parser::representable_env_name)
  {
    return Err(format!(
      "the label {label} gives {name}= with a name that the .env file cannot have | {}",
      crate::options::NOT_AN_ENV_NAME
    ));
  }
  *value = names;
  *name = "keys".to_string();
  Ok(())
}

/// The largest value that Swarm accepts for a secret, in bytes.
/// Swarm rejects a value of `500 * 1024` bytes or more.
pub const MAX_SECRET_SIZE: u64 = 500 * 1024 - 1;

/// Tells if `name` is one of the names that the sync and the
/// markers use in a mount: `.cicada-base`, `.<file>.cicada-sync`,
/// `.cicada-move-<n>`, `.<file>.cicada-revoked`, `.cicada-ready`.
fn internal(name: &str) -> bool {
  name.starts_with('.') && name.contains(".cicada-")
}

/// Reads a file with `read`, if the mount of the file gives files
/// at this time. `refused` tells the state of that mount: `None`
/// for a mount that gives files, and the cause for each other
/// mount. The result is then that cause.
///
/// The function gets the state again after the read. Core can
/// reject a mount while the read operates, and the mount then
/// clears its files. The state of the mount after the read tells if
/// the driver gives the contents.
fn checked_read(
  refused: impl Fn() -> Option<String>,
  read: impl FnOnce() -> Result<Zeroizing<Vec<u8>>, String>,
) -> Result<Zeroizing<Vec<u8>>, String> {
  if let Some(why) = refused() {
    return Err(why);
  }
  let contents = read();
  match refused() {
    Some(why) => Err(why),
    None => contents,
  }
}

/// Why [read_in] gives no contents.
#[derive(Debug, PartialEq, Eq)]
enum Unread {
  /// There is no file at the path: the mount does not have it, or
  /// the target of the mount is not there.
  Absent,
  /// The file cannot be the value of a secret, or the read stopped
  /// with an error: the cause.
  Refused(String),
}

/// Reads the file at `path` of the mount at `mountpoint`, with the
/// mount root `root`. The path is the mountpoint (an environment
/// file) or is below it. The read does not follow a symbolic link,
/// and does not see a file while the sync rewrites it
/// ([safe::read_file_whole]).
fn read_in(
  path: &Path,
  mountpoint: &Path,
  root: &Path,
) -> Result<Zeroizing<Vec<u8>>, Unread> {
  let refused = |why: String| Err(Unread::Refused(why));
  let target = match Target::resolve(mountpoint, root) {
    Ok(target) => target,
    Err(e) if target::missing(&e) => return Err(Unread::Absent),
    Err(e) => {
      return refused(format!(
        "failed to reach {mountpoint:?}: {e:#}"
      ));
    }
  };
  let Ok(below) = path.strip_prefix(mountpoint) else {
    return refused(format!(
      "{path:?} is not in the mount at {mountpoint:?}"
    ));
  };
  let read = if below.as_os_str().is_empty() {
    safe::read_file_whole(
      &target.parent,
      Path::new(&target.name),
      MAX_SECRET_SIZE,
    )
  } else {
    match target.open_dir() {
      Ok(directory) => {
        safe::read_file_whole(&directory, below, MAX_SECRET_SIZE)
      }
      Err(e) if safe::is_absent(&e) => return Err(Unread::Absent),
      Err(e) => {
        return refused(format!(
          "failed to open {mountpoint:?}: {e}"
        ));
      }
    }
  };
  match read {
    Ok(Some(FileRead::Read { data, .. })) => {
      if data.is_empty() {
        refused(format!(
          "{path:?} is empty, and Swarm accepts no empty secret"
        ))
      } else {
        Ok(data)
      }
    }
    Ok(Some(FileRead::TooLarge { size, .. })) => refused(format!(
      "{path:?} has {size} bytes, and Swarm accepts less than {} bytes",
      MAX_SECRET_SIZE + 1
    )),
    Ok(Some(FileRead::Linked { .. })) => refused(format!(
      "{path:?} has other hard links, and is not a file of the mount"
    )),
    Ok(None) => Err(Unread::Absent),
    Err(e) => refused(format!("{e:#}")),
  }
}

/// Stops the mount of a Swarm secret that no task used for the
/// longest time. Periphery has the maximum number of declared mounts,
/// and a new mount is necessary for a task. Without the API of the
/// container engine, Periphery cannot tell which mounts have no
/// secret ([reconcile_loop]).
fn stop_unused() {
  if let Some(mount) = super::with_prefix(KEY_PREFIX)
    .into_iter()
    .max_by_key(|mount| mount.idle())
  {
    super::remove(&mount.key);
  }
}

/// Gives a warning for a secret with [RESTART_LABEL] if the label has
/// no effect: Periphery has no API of the container engine. The
/// warning comes one time.
pub fn warn_if_no_restart(asked: &Asked) {
  static NO_ENGINE: std::sync::Once = std::sync::Once::new();
  if asked.restart.is_some() && engine().is_none() {
    NO_ENGINE.call_once(|| {
      warn!(
        "[SWARM] A secret has the label {RESTART_LABEL}, and this Periphery has no API of the container engine: Periphery cannot restart the services | mount the socket of the engine, or set container_host"
      )
    });
  }
}

/// Removes the directories of the declared mounts of a Periphery
/// that operated before. A Periphery that stopped without a clean
/// shutdown did not remove them. No declared mount is in operation
/// at this time.
pub fn remove_stale() {
  let directory = declared_root();
  match std::fs::remove_dir_all(&directory) {
    Ok(()) => {
      info!(
        "[SWARM] Removed the declared mounts of a previous run at {directory:?}"
      )
    }
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
    Err(e) => warn!(
      "[SWARM] Failed to remove the declared mounts of a previous run at {directory:?} | {e}"
    ),
  }
}

/// A sync changed the target of the mount with the key `key`. The
/// first sync of a mount writes new files: no task has other
/// contents from this mount, and no service restarts. After that,
/// Periphery restarts the services that use a changed secret with
/// [RESTART_LABEL].
fn changed(key: &str, changes: &SyncChanges, first: bool) {
  if first {
    return;
  }
  let (key, changes) = (key.to_string(), changes.clone());
  tokio::spawn(async move {
    for attempt in 1..=FIND_ATTEMPTS {
      match restart_users(&key, &changes).await {
        Ok(()) => return,
        Err(e) if attempt == FIND_ATTEMPTS => error!(
          "[SWARM] Failed to find the services that use a changed secret, and they do not restart for this change | {key} | {e:#}"
        ),
        Err(e) => {
          warn!(
            "[SWARM] Failed to find the services that use a changed secret, trying again | {key} | {e:#}"
          );
          tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(u64::from(attempt))) => {}
            _ = crate::device::SHUTDOWN.triggered() => return,
          }
        }
      }
    }
  });
}

/// Puts a restart in the queue for each service that uses a changed
/// secret with [RESTART_LABEL]. A secret changed if it declares the
/// mount with the key `key`, and `changes` changed its file.
async fn restart_users(
  key: &str,
  changes: &SyncChanges,
) -> anyhow::Result<()> {
  let Some(engine) = engine() else {
    return Ok(());
  };
  let Some(mount) = super::get(key) else {
    return Ok(());
  };
  let secrets = engine.secrets().await?.declared;
  let changed = secrets
    .iter()
    .filter(|secret| {
      secret.asked.restart.is_some()
        && secret.source.key() == key
        && secret
          .source
          .changed_in(changes, mount.options.mountpoint())
    })
    .collect::<Vec<_>>();
  if changed.is_empty() {
    return Ok(());
  }
  let services = engine.services().await?;
  for (service, used) in users(&changed, &services) {
    let Some(limits) = restart_limits(&used) else {
      continue;
    };
    let secret = &used[0].name;
    match restart::Workload::service(&service, limits.timeout) {
      Ok(workload) => restart::request(
        workload,
        limits,
        &format!("secret {secret}"),
        &mount.options.mount_ref(),
      ),
      Err(e) => warn!(
        "[SWARM] Cannot restart the service {service} for the secret {secret} | {e:#}"
      ),
    }
  }
  Ok(())
}

/// Gets the limits of the restart of a service that uses `secrets`.
/// The secrets of one service can give different options of the
/// restart. The restart then has the largest value of each option.
/// The result is `None` if no secret has [RESTART_LABEL].
fn restart_limits(
  secrets: &[&DeclaredSecret],
) -> Option<restart::Limits> {
  secrets
    .iter()
    .filter_map(|secret| secret.asked.restart)
    .map(|tuning| tuning.limits(crate::hooks::SERVICE_TIMEOUT))
    .reduce(restart::Limits::longest)
}

/// Finds the services that use one or more of `secrets`. Each
/// result is the name of a service, with its secrets that are in
/// `secrets`, in the sequence of `secrets`.
fn users<'a>(
  secrets: &[&'a DeclaredSecret],
  services: &[ServiceUse],
) -> Vec<(String, Vec<&'a DeclaredSecret>)> {
  services
    .iter()
    .filter_map(|service| {
      let used = secrets
        .iter()
        .copied()
        .filter(|secret| service.secrets.contains(&secret.id))
        .collect::<Vec<_>>();
      (!used.is_empty()).then(|| (service.name.clone(), used))
    })
    .collect()
}

/// A secret of the swarm that this driver gives, and that declares
/// its source.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DeclaredSecret {
  id: String,
  name: String,
  asked: Asked,
  source: Source,
}

/// A service of the swarm, with the ids of the secrets that it uses.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ServiceUse {
  name: String,
  secrets: Vec<String>,
}

#[derive(Deserialize)]
struct SecretJson {
  #[serde(rename = "ID", default)]
  id: String,
  #[serde(rename = "Spec", default)]
  spec: SecretSpec,
}

#[derive(Default, Deserialize)]
struct SecretSpec {
  #[serde(rename = "Name", default)]
  name: String,
  #[serde(rename = "Labels", default)]
  labels: Option<HashMap<String, String>>,
  #[serde(rename = "Driver", default)]
  driver: Option<DriverJson>,
}

#[derive(Deserialize)]
struct DriverJson {
  #[serde(rename = "Name", default)]
  name: String,
}

#[derive(Deserialize)]
struct ServiceJson {
  #[serde(rename = "Spec", default)]
  spec: ServiceSpec,
}

#[derive(Default, Deserialize)]
struct ServiceSpec {
  #[serde(rename = "Name", default)]
  name: String,
  #[serde(rename = "TaskTemplate", default)]
  task_template: Option<TaskTemplate>,
}

#[derive(Deserialize)]
struct TaskTemplate {
  #[serde(rename = "ContainerSpec", default)]
  container_spec: Option<ContainerSpec>,
}

#[derive(Deserialize)]
struct ContainerSpec {
  #[serde(rename = "Secrets", default)]
  secrets: Option<Vec<SecretRef>>,
}

#[derive(Deserialize)]
struct SecretRef {
  #[serde(rename = "SecretID", default)]
  id: String,
}

/// The secrets of the swarm that this driver gives.
#[derive(Debug, Default, PartialEq, Eq)]
struct Listed {
  /// The secrets that declare their source.
  declared: Vec<DeclaredSecret>,
  /// The secrets with labels that the driver rejects: the name of
  /// each secret, and the cause. Such a secret has no mount, and no
  /// task gets it.
  rejected: Vec<(String, String)>,
  /// The ids of all the secrets of this driver: the secrets that
  /// declare their source, and the secrets that the driver rejects.
  ids: Vec<String>,
}

/// Gets the secrets of `driver` from the list of secrets that the
/// engine gives.
fn secrets_of(secrets: Vec<SecretJson>, driver: &str) -> Listed {
  let mut listed = Listed::default();
  for secret in secrets.into_iter().filter(|secret| {
    secret
      .spec
      .driver
      .as_ref()
      .is_some_and(|of| of.name == driver)
  }) {
    listed.ids.push(secret.id.clone());
    let read = Asked::of(secret.spec.labels.as_ref())
      .and_then(|asked| Ok((Source::of(&asked)?, asked)));
    match read {
      Ok((source, asked)) => listed.declared.push(DeclaredSecret {
        id: secret.id,
        name: secret.spec.name,
        asked,
        source,
      }),
      // The driver gives the same cause to a task that asks for the
      // secret.
      Err(why) => listed.rejected.push((secret.spec.name, why)),
    }
  }
  listed
}

/// The start of the key of a secret in the messages that
/// [reconcile_loop] gave ([newly_rejected]).
const REJECTED_PREFIX: &str = "secret:";

/// Finds the secrets in `rejected` that have no message at this
/// time. Such a secret is new, or it has a new cause. `told` has the
/// last message for each secret. The function removes the message of
/// a secret that is not in `rejected`: the secret is gone, or its
/// labels are correct. As a result, each cause gives one warning.
/// The warning comes when the driver finds the secret. It does not
/// come only when a task uses the secret.
fn newly_rejected<'a>(
  rejected: &'a [(String, String)],
  told: &mut HashMap<String, String>,
) -> Vec<&'a (String, String)> {
  let key = |name: &str| format!("{REJECTED_PREFIX}{name}");
  let now = rejected
    .iter()
    .map(|(name, _)| key(name))
    .collect::<HashSet<_>>();
  told.retain(|told, _| {
    !told.starts_with(REJECTED_PREFIX) || now.contains(told)
  });
  rejected
    .iter()
    .filter(|(name, why)| {
      told.insert(key(name), why.clone()).as_ref() != Some(why)
    })
    .collect()
}

fn service_uses(services: Vec<ServiceJson>) -> Vec<ServiceUse> {
  services
    .into_iter()
    .map(|service| ServiceUse {
      name: service.spec.name,
      secrets: service
        .spec
        .task_template
        .and_then(|template| template.container_spec)
        .and_then(|container| container.secrets)
        .unwrap_or_default()
        .into_iter()
        .map(|secret| secret.id)
        .collect(),
    })
    .collect()
}

/// The API of the container engine, for the lists of the secrets and
/// of the services of the swarm. A manager node answers these
/// requests.
struct Engine {
  host: ContainerHost,
  client: Client,
  /// The name of the secret driver that this Periphery is.
  driver: String,
}

impl Engine {
  async fn get<T: DeserializeOwned>(
    &self,
    path: &str,
  ) -> anyhow::Result<T> {
    let response =
      self.client.get(self.host.url(path)).send().await.map_err(
        |e| {
          anyhow!(
            "the request {path} to the container engine failed | {}",
            e.without_url()
          )
        },
      )?;
    let status = response.status();
    let body = crate::bounded::body_start(response, LIST_LIMIT).await;
    if status == StatusCode::SERVICE_UNAVAILABLE {
      return Err(anyhow!(NotManager(crate::kubernetes::excerpt(
        &body
      ))));
    }
    if !status.is_success() {
      return Err(anyhow!(
        "the container engine answered {status} to {path} | {}",
        crate::kubernetes::excerpt(&body)
      ));
    }
    serde_json::from_str(&body).map_err(|e| {
      anyhow!(
        "the answer of the container engine to {path} is not correct ({} bytes) | {e}",
        body.len()
      )
    })
  }

  /// Reads the events of the secrets of the swarm from the engine,
  /// and calls `on_event` for each event: a secret is new, changed,
  /// or removed. Only a manager node has these events. The function
  /// ends with an error when the stream ends.
  async fn secret_events(
    &self,
    mut on_event: impl FnMut(),
  ) -> anyhow::Result<()> {
    let mut response = self
      .client
      .get(self.host.url("/events"))
      .query(&[("filters", r#"{"type":["secret"]}"#)])
      .timeout(EVENTS_TIMEOUT)
      .send()
      .await
      .map_err(|e| {
        anyhow!(
          "the request /events to the container engine failed | {}",
          e.without_url()
        )
      })?;
    let status = response.status();
    if !status.is_success() {
      let body = crate::bounded::body_start(response, 64 << 10).await;
      return Err(anyhow!(
        "the container engine answered {status} to /events | {}",
        crate::kubernetes::excerpt(&body)
      ));
    }
    loop {
      match response.chunk().await {
        // Each event is one line.
        Ok(Some(chunk)) => {
          if chunk.contains(&b'\n') {
            on_event();
          }
        }
        Ok(None) => {
          return Err(anyhow!(
            "the container engine ended the stream of events"
          ));
        }
        Err(e) => {
          return Err(anyhow!(
            "the stream of events stopped | {}",
            e.without_url()
          ));
        }
      }
    }
  }

  async fn secrets(&self) -> anyhow::Result<Listed> {
    let secrets = self.get::<Vec<SecretJson>>("/secrets").await?;
    Ok(secrets_of(secrets, &self.driver))
  }

  async fn services(&self) -> anyhow::Result<Vec<ServiceUse>> {
    self
      .get::<Vec<ServiceJson>>("/services")
      .await
      .map(service_uses)
  }
}

/// The error of an engine that is not a manager of a swarm at this
/// time, with the start of its answer.
#[derive(Debug)]
struct NotManager(String);

impl std::fmt::Display for NotManager {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(
      f,
      "the container engine is not a Swarm manager | {}",
      self.0
    )
  }
}

impl std::error::Error for NotManager {}

/// Gets the API of the container engine of this Periphery, if it
/// has one (refer to [ContainerHost::available]).
fn engine() -> Option<&'static Engine> {
  static ENGINE: OnceLock<Option<Engine>> = OnceLock::new();
  ENGINE
    .get_or_init(|| {
      let config = periphery_config();
      let built = ContainerHost::available(&config.container_host)
        .and_then(|host| {
          host
            .map(|host| {
              anyhow::Ok(Engine {
                client: host.client(ENGINE_TIMEOUT)?,
                host,
                driver: config.swarm_secret_driver.trim().to_string(),
              })
            })
            .transpose()
        });
      match built {
        Ok(engine) => engine,
        Err(e) => {
          warn!(
            "[SWARM] Cannot use the API of the container engine | {e:#}"
          );
          None
        }
      }
    })
    .as_ref()
}

/// The sources of the secrets of this driver, from one list of the
/// secrets of the swarm to the next ([reconcile_loop]).
///
/// A stack deploy changes the labels of an existing secret in place:
/// Swarm keeps the secret and its id, the services do not change,
/// and Swarm replaces no task. The tasks in operation keep the value
/// of the previous source, and a task that starts gets the value of
/// the new source. For a secret with [RESTART_LABEL], Periphery
/// restarts the services that use it when the mount of the new
/// source completed its first sync, as for a new value of the
/// secret. The source is all that gives the value: the mount
/// ([Source::key]) and the file in it, so a new [SECRET_LABEL] or
/// [FILE_LABEL] is a new source too.
#[derive(Debug, Default)]
struct Sources {
  /// The last source of each secret of this driver, by the id of the
  /// secret. A secret with labels that the driver rejects at this
  /// time keeps its last source.
  known: HashMap<String, Source>,
  /// The secrets with a new source and [RESTART_LABEL], by their id.
  /// Their services restart when the mount of the new source
  /// completed its first sync.
  waiting: HashMap<String, DeclaredSecret>,
}

impl Sources {
  /// Records a list of the secrets of this driver: `declared` has
  /// the secrets with their sources, and `ids` has the ids of all
  /// its secrets, the secrets with labels that the driver rejects
  /// included. The first list of a driver gives no change: a change
  /// while no driver operated restarts nothing.
  fn listed(&mut self, declared: &[DeclaredSecret], ids: &[String]) {
    for secret in declared {
      let previous =
        self.known.insert(secret.id.clone(), secret.source.clone());
      let moved =
        previous.is_some_and(|previous| previous != secret.source);
      let restarts = secret.asked.restart.is_some();
      if moved {
        info!(
          "[SWARM] The labels of the secret {} give a new source: {} | {}",
          secret.name,
          secret.asked.describe(),
          if restarts {
            "its services restart when that source completed its first sync"
          } else {
            "the tasks in operation keep the previous value, and a task that starts gets the new one"
          }
        );
      }
      if restarts && (moved || self.waiting.contains_key(&secret.id))
      {
        // Also with the same source: the labels possibly give other
        // options of the restart now.
        self.waiting.insert(secret.id.clone(), secret.clone());
      } else {
        self.waiting.remove(&secret.id);
      }
    }
    let ids = ids.iter().map(String::as_str).collect::<HashSet<_>>();
    // A secret that is gone. Swarm does not use its id again.
    self.known.retain(|id, _| ids.contains(id.as_str()));
    // A secret with labels that the driver rejects at this time: no
    // task can get it, and a restart cannot give it.
    let declared = declared
      .iter()
      .map(|secret| secret.id.as_str())
      .collect::<HashSet<_>>();
    self.waiting.retain(|id, _| declared.contains(id.as_str()));
  }

  /// Tells if the restart of a secret waits for the first sync of
  /// its new source.
  fn waits(&self) -> bool {
    !self.waiting.is_empty()
  }

  /// Gets the secrets whose restart can run: the mount of their new
  /// source completed its first sync. `synced` tells this for the
  /// key of a mount ([Source::key]).
  fn due(
    &self,
    synced: impl Fn(&str) -> bool,
  ) -> Vec<DeclaredSecret> {
    let mut due = self
      .waiting
      .values()
      .filter(|secret| synced(&secret.source.key()))
      .cloned()
      .collect::<Vec<_>>();
    due.sort_by(|a, b| a.name.cmp(&b.name));
    due
  }

  /// Records that the restarts of `secrets` are in the queue.
  fn requested(&mut self, secrets: &[DeclaredSecret]) {
    for secret in secrets {
      self.waiting.remove(&secret.id);
    }
  }
}

/// The key of the message of [restart_due] in the messages of
/// [reconcile_loop].
const LABELS_TOLD: &str = "labels";

/// Puts the restarts of the secrets in `sources` whose new source
/// completed its first sync in the queue. A secret whose services
/// the driver cannot find stays, and the next look tries again.
async fn restart_due(
  engine: &Engine,
  sources: &mut Sources,
  told: &mut HashMap<String, String>,
) {
  let due = sources.due(|key| {
    super::get(key)
      .is_some_and(|mount| mount.state() == State::Synced)
  });
  if due.is_empty() {
    return;
  }
  match restart_for_labels(engine, &due).await {
    Ok(()) => {
      told.remove(LABELS_TOLD);
      sources.requested(&due);
    }
    Err(e) => {
      let message = format!("{e:#}");
      if told.insert(LABELS_TOLD.to_string(), message.clone())
        != Some(message.clone())
      {
        warn!(
          "[SWARM] Failed to find the services of the secrets with new labels, trying again | {message}"
        );
      }
    }
  }
}

/// Puts a restart in the queue for each service that uses one of
/// `secrets`. The labels of each of these secrets give a new source,
/// and the mount of that source completed its first sync
/// ([Sources]). Each restart has the options that [RESTART_LABEL] of
/// its secret gives.
async fn restart_for_labels(
  engine: &Engine,
  secrets: &[DeclaredSecret],
) -> anyhow::Result<()> {
  let services = engine.services().await?;
  for (service, secret, limits) in label_restarts(secrets, &services)
  {
    let Some(mount) = super::get(&secret.source.key()) else {
      continue;
    };
    match restart::Workload::service(&service, limits.timeout) {
      Ok(workload) => restart::request(
        workload,
        limits,
        &format!("labels of secret {}", secret.name),
        &mount.options.mount_ref(),
      ),
      Err(e) => warn!(
        "[SWARM] Cannot restart the service {service} for the labels of the secret {} | {e:#}",
        secret.name
      ),
    }
  }
  Ok(())
}

/// Gets the restarts for `secrets`, whose labels give a new source:
/// each service that uses one of them, with the secret and the
/// options of the restart that its [RESTART_LABEL] gives. A service
/// with two such secrets has two restarts, which the queue makes one
/// ([restart::request]).
fn label_restarts<'a>(
  secrets: &'a [DeclaredSecret],
  services: &[ServiceUse],
) -> Vec<(String, &'a DeclaredSecret, restart::Limits)> {
  let secrets = secrets.iter().collect::<Vec<_>>();
  users(&secrets, services)
    .into_iter()
    .flat_map(|(service, used)| {
      used.into_iter().filter_map(move |secret| {
        let limits =
          secret.asked.restart?.limits(crate::hooks::SERVICE_TIMEOUT);
        Some((service.clone(), secret, limits))
      })
    })
    .collect()
}

/// Keeps the declared mounts the same as the secrets of the swarm,
/// until the shutdown starts. The function reads the list of secrets
/// when an event of the engine tells a change ([follow_events]), and
/// each [RECONCILE_INTERVAL]. It starts the mount of each secret that
/// declares a source, and it stops each mount that no secret
/// declares. It gives a warning for each secret with labels that the
/// driver rejects. When the labels of a secret with [RESTART_LABEL]
/// give a new source, it restarts the services of the secret after
/// the first sync of that source ([Sources]).
pub async fn reconcile_loop() {
  let Some(engine) = engine() else {
    info!(
      "[SWARM] This Periphery has no API of the container engine | the mount of a secret starts when a task asks for the secret, and the label {RESTART_LABEL} has no effect | mount the socket of the engine, or set container_host"
    );
    return;
  };
  let changed = Arc::new(Notify::new());
  tokio::spawn(follow_events(engine, changed.clone()));
  // The last message for each mount and for the list, to give a
  // message one time.
  let mut told = HashMap::<String, String>::new();
  let mut sources = Sources::default();
  let mut list = true;
  let mut next_list = tokio::time::Instant::now();
  loop {
    if list {
      next_list = tokio::time::Instant::now() + RECONCILE_INTERVAL;
      match engine.secrets().await {
        Ok(secrets) => {
          told.remove("");
          for (name, why) in
            newly_rejected(&secrets.rejected, &mut told)
          {
            warn!(
              "[SWARM] The driver gives no value for the secret {name} | {why}"
            );
          }
          reconcile(&secrets.declared, &mut told).await;
          sources.listed(&secrets.declared, &secrets.ids);
        }
        Err(e) => {
          let message = format!("{e:#}");
          if told.insert(String::new(), message.clone())
            != Some(message.clone())
          {
            if e.downcast_ref::<NotManager>().is_some() {
              debug!("[SWARM] No list of secrets | {message}");
            } else {
              warn!(
                "[SWARM] Failed to read the list of secrets | {message}"
              );
            }
          }
        }
      }
    }
    restart_due(engine, &mut sources, &mut told).await;
    // While a restart waits for the first sync of a new source, the
    // loop looks at the mount each [SOURCE_CHECK], with no new list.
    list = tokio::select! {
      _ = tokio::time::sleep_until(next_list) => true,
      _ = changed.notified() => true,
      _ = tokio::time::sleep(SOURCE_CHECK), if sources.waits() => false,
      _ = crate::device::SHUTDOWN.triggered() => return,
    };
  }
}

/// Follows the events of the secrets of the swarm until the shutdown
/// starts, and tells `changed` each event. Then [reconcile_loop]
/// reads the list of secrets immediately. Without the events (the
/// engine is not a manager, or a proxy rejects them), the list at
/// intervals stays.
async fn follow_events(
  engine: &'static Engine,
  changed: Arc<Notify>,
) {
  let mut told = None::<String>;
  loop {
    let ended = tokio::select! {
      ended = engine.secret_events(|| changed.notify_one()) => ended,
      _ = crate::device::SHUTDOWN.triggered() => return,
    };
    if let Err(e) = ended {
      let message = format!("{e:#}");
      if told.as_ref() != Some(&message) {
        debug!(
          "[SWARM] The events of the secrets stopped, opening the stream again | {message}"
        );
        told = Some(message);
      }
    }
    tokio::select! {
      _ = tokio::time::sleep(EVENTS_RETRY) => {}
      _ = crate::device::SHUTDOWN.triggered() => return,
    }
  }
}

/// Does the work of [reconcile_loop] one time, with the list
/// `secrets`.
async fn reconcile(
  secrets: &[DeclaredSecret],
  told: &mut HashMap<String, String>,
) {
  let mut wanted = HashSet::new();
  for secret in secrets {
    let key = secret.source.key();
    if !wanted.insert(key.clone()) || super::get(&key).is_some() {
      continue;
    }
    let source = secret.source.clone();
    let started = tokio::task::spawn_blocking(move || {
      super::ensure(&source.key(), || source.plan()).map(|_| ())
    })
    .await
    .unwrap_or_else(|e| Err(anyhow!("the task failed: {e}")));
    match started {
      Ok(()) => {
        told.remove(&key);
      }
      Err(e) => {
        let message = format!("{e:#}");
        if told.insert(key, message.clone()) != Some(message.clone())
        {
          warn!(
            "[SWARM] No mount for the secret {} | {message}",
            secret.name
          );
        }
      }
    }
  }
  for mount in super::with_prefix(KEY_PREFIX) {
    if !wanted.contains(&mount.key) && mount.idle() > KEEP_UNUSED {
      super::remove(&mount.key);
    }
  }
  // The message of a mount that no secret declares at this time.
  told.retain(|key, _| {
    !key.starts_with(KEY_PREFIX) || wanted.contains(key)
  });
}

#[cfg(test)]
mod tests {
  use super::*;

  fn labels(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
      .iter()
      .map(|(name, value)| (name.to_string(), value.to_string()))
      .collect()
  }

  fn source(pairs: &[(&str, &str)]) -> Result<Source, String> {
    Source::of(&Asked::of(Some(&labels(pairs)))?)
  }

  /// The options of the spec of a label are examined when the labels
  /// are read. An error in them refuses the secret with the cause: a
  /// new try of the mount does not correct it.
  #[test]
  fn an_error_in_the_options_of_a_label_refuses_the_secret() {
    for (spec, words) in [
      ("app/prod|sync=5min", "Invalid sync=5min"),
      ("app/prod|transport=htp", "Invalid transport=htp"),
      (
        "app/prod|sync=30|interval=40",
        "sync= and interval= are two names",
      ),
    ] {
      let e = source(&[("cicada.environment", spec)]).unwrap_err();
      assert!(
        e.starts_with(
          "the label cicada.environment has a spec that Periphery cannot read | "
        ) && e.contains(words),
        "{spec}: {e}"
      );
    }
    for (spec, words) in [
      ("app-config|sync=5min", "Invalid sync=5min"),
      (
        "app-config|interpolated=flase",
        "Invalid interpolated=flase",
      ),
      ("app-config|sync=0", "the minimum is one second"),
      (
        "app-config|remote=a|path=b",
        "remote= and path= are two names",
      ),
    ] {
      let e = source(&[
        ("cicada.filesystem", spec),
        ("cicada.file", "config.yaml"),
      ])
      .unwrap_err();
      assert!(
        e.starts_with(
          "the label cicada.filesystem has a spec that Periphery cannot read | "
        ) && e.contains(words),
        "{spec}: {e}"
      );
    }
    // An option two times is told before the spec is read.
    assert_eq!(
      source(&[("cicada.environment", "app/prod|sync=30|sync=40")])
        .unwrap_err(),
      "the label cicada.environment has the option 'sync' two times | give each option one time"
    );
    // Correct options, and a filesystem that Core lists at the plan
    // of the mount: a source.
    assert!(
      source(&[
        ("cicada.filesystem", "app-config|sync=5m|env=app/prod"),
        ("cicada.file", "config.yaml"),
      ])
      .is_ok()
    );
    assert!(
      source(&[(
        "cicada.environment",
        "app/prod|sync=5m|transport=http"
      )])
      .is_ok()
    );
    // A value with the next option in it, with no `|` between them.
    let e = source(&[(
      "cicada.environment",
      "app/prod|sync=5m transport=http",
    )])
    .unwrap_err();
    assert!(e.contains("its value has 'transport=' in it"), "{e}");
    // The check uses an absolute target, as the plan of the mount
    // does: the name of the filesystem is not a directory name there.
    // A long name is not an error of the label.
    let long = "x".repeat(300);
    assert!(
      source(&[
        ("cicada.filesystem", long.as_str()),
        ("cicada.file", "config.yaml"),
      ])
      .is_ok()
    );
  }

  /// A secret gives its source in one label. With an environment, the
  /// label `cicada.secret` selects one secret, and no such label
  /// selects the `.env` file.
  #[test]
  fn the_labels_of_a_secret_give_its_source() {
    assert_eq!(Asked::of(None).unwrap(), Asked::default());

    let directory = source(&[
      ("cicada.environment", " base + app/prod "),
      ("cicada.secret", "DB_PASSWORD"),
    ])
    .unwrap();
    assert_eq!(directory.kind, Kind::Directory);
    assert_eq!(directory.key(), "swarm:dir:base,app/prod");
    assert_eq!(directory.file, Some(PathBuf::from("DB_PASSWORD")));
    assert_eq!(
      directory.path_in(Path::new("/run/cicada/x/mount")),
      Path::new("/run/cicada/x/mount/DB_PASSWORD")
    );

    let env_file =
      source(&[("cicada.environment", "base,app/prod")]).unwrap();
    assert_eq!(env_file.kind, Kind::EnvFile);
    assert_eq!(env_file.key(), "swarm:env:base,app/prod");
    assert_eq!(
      env_file.path_in(Path::new("/run/cicada/x/mount")),
      Path::new("/run/cicada/x/mount")
    );

    // `keys=` selects the secrets of the `.env` file of a secret.
    let selected = source(&[(
      "cicada.environment",
      "app/prod|keys=DB_PASSWORD,DB_USER",
    )])
    .unwrap();
    assert_eq!(selected.kind, Kind::EnvFile);
    assert_eq!(
      selected.key(),
      "swarm:env:app/prod|keys=DB_PASSWORD,DB_USER"
    );
    // A secret with the label for one secret has the value of that
    // secret: `keys=` has no effect there, and it is an error.
    for option in ["keys=DB_PASSWORD", "key=DB_PASSWORD"] {
      let e = source(&[
        ("cicada.environment", &format!("app/prod|{option}")),
        ("cicada.secret", "DB_PASSWORD"),
      ])
      .unwrap_err();
      assert!(
        e.contains("the label cicada.secret gives the secret"),
        "{option}: {e}"
      );
    }

    // The message for a secret of a mount in the refused state.
    assert_eq!(
      rejected_message(
        "secret directory billing",
        "not granted".to_string()
      ),
      "Core refuses secret directory billing | not granted"
    );
    let lacking = format!(
      "[ENV] Environment file app/prod (keys=DB_USER): {} | the environments app/prod have no secret \"DB_USER\"",
      crate::mount::MISSING_SECRET
    );
    assert_eq!(
      rejected_message("environment file app/prod", lacking.clone()),
      lacking
    );
    // Core cannot read a request of the mount: Core refuses nothing,
    // and the message is the cause.
    let unread = format!(
      "Failed to mount filesystem app | {} | 422 Unprocessable Entity: Unknown request type",
      crate::mount::CORE_CANNOT_READ
    );
    assert_eq!(
      rejected_message("filesystem app", unread.clone()),
      unread
    );
    // The mount cannot use its target on the device: Core refuses
    // nothing, and the message is the cause.
    let unusable = format!(
      "[ENV] Secret directory billing: {} | Unrecoverable: [TMPFS] \"/srv/cicada\" is not on a tmpfs",
      crate::mount::TARGET_UNUSABLE
    );
    assert_eq!(
      rejected_message("secret directory billing", unusable.clone()),
      unusable
    );
    // The same secrets are the same mount: the names have one
    // sequence, and the option has one name.
    for spec in [
      "app/prod|keys=DB_USER,DB_PASSWORD",
      "app/prod|key= DB_PASSWORD , DB_USER,DB_PASSWORD,",
    ] {
      assert_eq!(
        source(&[("cicada.environment", spec)]).unwrap().key(),
        selected.key(),
        "{spec}"
      );
    }
    for (spec, want) in [
      ("app/prod|keys=A|key=B", "gives keys= more than one time"),
      ("app/prod|key=A|keys=B", "gives key= more than one time"),
      ("app/prod|keys=A|keys=B", "has the option 'keys' two times"),
      ("app/prod|keys=", "gives keys= with no name"),
      ("app/prod|key= , ", "gives key= with no name"),
      ("app/prod|keys", "has the option 'keys' with no value"),
      (
        "app/prod|keys=DB_PASSWORD,#OLD",
        "gives keys= with a name that the .env file cannot have",
      ),
      (
        "app/prod|key=A=B",
        "gives key= with a name that the .env file cannot have",
      ),
    ] {
      let e = source(&[("cicada.environment", spec)]).unwrap_err();
      assert!(e.contains(want), "{spec}: {e}");
      assert!(e.starts_with("the label cicada.environment "), "{e}");
    }

    // The options have one sequence: the same source is one mount.
    let filesystem = source(&[
      (
        "cicada.filesystem",
        "app-config| remote = conf |env=app/prod",
      ),
      ("cicada.file", "/nginx/site.conf"),
    ])
    .unwrap();
    assert_eq!(filesystem.kind, Kind::Filesystem);
    assert_eq!(
      filesystem.key(),
      "swarm:filesystem:app-config|env=app/prod|remote=conf"
    );
    assert_eq!(
      filesystem.file,
      Some(PathBuf::from("nginx/site.conf"))
    );
    assert_eq!(
      source(&[
        ("cicada.filesystem", "app-config|env=app/prod|remote=conf"),
        ("cicada.file", "other"),
      ])
      .unwrap()
      .key(),
      filesystem.key()
    );
  }

  /// A secret must give one source, and it cannot give the path of
  /// a file in a mount of the configuration. The message of an option
  /// that is not known does not contain its value.
  #[test]
  fn labels_that_are_not_correct_are_refused() {
    for (pairs, want) in [
      (
        vec![],
        "the secret has no label cicada.environment or cicada.filesystem",
      ),
      (
        vec![("com.docker.stack.namespace", "site")],
        "a secret gives its source in its labels",
      ),
      (
        vec![("cicada.restart", "true")],
        "the secret has no label cicada.environment or cicada.filesystem",
      ),
      (
        vec![("cicada.file", "app/prod/DB_PASSWORD")],
        "the label cicada.file gives the path of a file in a filesystem, and the secret has no label cicada.filesystem | for a secret of an environment, use cicada.environment with cicada.secret",
      ),
      (
        vec![
          ("cicada.environment", "app"),
          ("cicada.filesystem", "fs"),
        ],
        "one source",
      ),
      (
        vec![("cicada.environment", " | sync=30s")],
        "no environment",
      ),
      (vec![("cicada.filesystem", "|remote=conf")], "no filesystem"),
      (
        vec![
          ("cicada.environment", "app"),
          ("cicada.file", "DB_PASSWORD"),
        ],
        "the label cicada.secret gives the name of one secret",
      ),
      (
        vec![
          ("cicada.filesystem", "fs"),
          ("cicada.secret", "DB_PASSWORD"),
        ],
        "the label cicada.file gives the path of a file",
      ),
      (
        vec![("cicada.secret", "DB_PASSWORD")],
        "the secret has no label cicada.environment",
      ),
      (
        vec![("cicada.environment", "app|snyc=30s")],
        "an option that a secret cannot give ('snyc') | the options are: keys, key, sync, interval, transport",
      ),
      (
        vec![("cicada.environment", "app|sync")],
        "the label cicada.environment has the option 'sync' with no value | give it as sync=<value>",
      ),
      (
        vec![("cicada.filesystem", "fs"), ("cicada.file", "../b")],
        "not a plain path",
      ),
      (
        vec![
          ("cicada.filesystem", "fs"),
          ("cicada.file", ".x.cicada-sync"),
        ],
        "for its own use",
      ),
      (
        vec![
          ("cicada.environment", "app"),
          ("cicada.restart", "yes"),
        ],
        "\"true\" or \"false\"",
      ),
      (
        vec![("cicada.environment", "app\nprod")],
        "the label cicada.environment has a control character",
      ),
      (
        vec![
          ("cicada.filesystem", "fs"),
          ("cicada.file", "a\u{1b}[0m"),
        ],
        "the label cicada.file has a control character",
      ),
    ] {
      let error = source(&pairs).unwrap_err();
      assert!(error.contains(want), "{pairs:?}: {error}");
    }
    let error =
      source(&[("cicada.environment", "app|Bearer s3cr3t=")])
        .unwrap_err();
    assert!(!error.contains("s3cr3t"), "{error}");

    // The internal files of the sync, also in a folder.
    for file in [
      ".cicada-base",
      ".config.yaml.cicada-base",
      "conf/.config.yaml.cicada-sync",
      ".cicada-move-1/config.yaml",
      "..env.cicada-revoked",
      "/.cicada-ready",
    ] {
      let error =
        source(&[("cicada.filesystem", "fs"), ("cicada.file", file)])
          .unwrap_err();
      assert!(error.contains("own use"), "{file}: {error}");
    }
    for file in ["/", "conf/..", "./a"] {
      assert!(
        source(&[("cicada.filesystem", "fs"), ("cicada.file", file)])
          .is_err(),
        "{file}"
      );
    }

    // The name of a secret that is not a file name has the file name
    // that the directory of the environment gives to it.
    let exact = source(&[
      ("cicada.environment", "app"),
      ("cicada.secret", "db/password"),
    ])
    .unwrap();
    assert_eq!(exact.file, Some(PathBuf::from("db%2Fpassword")));
    assert_eq!(exact.secret.as_deref(), Some("db/password"));
    // A name that no file can have, or that is the name of an
    // internal file of the sync, is the name of a secret all the
    // same: Swarm gives the value whole.
    for name in [".x.cicada-sync", &"k".repeat(300)] {
      let source = source(&[
        ("cicada.environment", "app"),
        ("cicada.secret", name),
      ])
      .unwrap();
      assert_eq!(
        source.file,
        Some(PathBuf::from(crate::environment::exact_file_name(
          name
        )))
      );
    }
  }

  /// A spec in a label can give each option of a mount, or the
  /// driver tells why a secret cannot give that option. No option of
  /// a mount is in the two groups, and none is in no group.
  #[test]
  fn each_mount_option_is_for_a_label_or_has_a_cause() {
    for (params, allowed) in [
      (crate::options::ENVIRONMENT_PARAMS, ENVIRONMENT_OPTIONS),
      (crate::options::FILESYSTEM_PARAMS, FILESYSTEM_OPTIONS),
    ] {
      for param in params {
        assert_ne!(
          allowed.contains(param),
          not_for_a_secret(param).is_some(),
          "{param}"
        );
      }
      for option in allowed {
        assert!(params.contains(option), "{option}");
        assert!(not_for_a_secret(option).is_none(), "{option}");
      }
    }
  }

  /// The driver rejects an option for the files of a mount on a
  /// device, and the message tells where the service gives the same
  /// thing. The test uses the two labels: an option of a different
  /// type of mount gets the same message.
  #[test]
  fn an_option_for_the_files_gives_the_cause() {
    for (option, want) in [
      ("uid=1000", "set uid, gid and mode in the secrets entry"),
      ("gid=1000", "set uid, gid and mode in the secrets entry"),
      ("mode=0400", "set uid, gid and mode in the secrets entry"),
      ("perm=0400", "set uid, gid and mode in the secrets entry"),
      ("local=/etc", "set target in the secrets entry"),
      ("mount=app", "set target in the secrets entry"),
      ("kind=fuse", "the labels of the secret give its value"),
      ("type=tmpfs", "the labels of the secret give its value"),
      ("format=dir", "the labels of the secret give its value"),
      (
        "rw=true",
        "a task cannot write to a secret: for the files without their secrets, use interpolated=false",
      ),
      ("clear=false", "always removes the files"),
      ("allow=1000", "only for a FUSE mount"),
      // Without a value: the name is sufficient.
      ("uid", "set uid, gid and mode in the secrets entry"),
    ] {
      let name = option.split('=').next().unwrap();
      for (label, pairs) in [
        (
          "cicada.environment",
          vec![(
            "cicada.environment",
            format!("app|sync=30s|{option}"),
          )],
        ),
        (
          "cicada.filesystem",
          vec![
            ("cicada.filesystem", format!("fs|{option}|env=app")),
            ("cicada.file", "a".to_string()),
          ],
        ),
      ] {
        let pairs = pairs
          .iter()
          .map(|(name, value)| (*name, value.as_str()))
          .collect::<Vec<_>>();
        let error = source(&pairs).unwrap_err();
        assert!(
          error.starts_with(&format!(
            "the label {label} has the option '{name}', which a secret cannot give | "
          )) && error.contains(want),
          "{option}: {error}"
        );
      }
    }
  }

  /// The label `cicada.restart` is `true` or `false`, with capital
  /// letters or without. The options of the restart come after
  /// `true`. The driver rejects a secret with a value that is not
  /// correct.
  #[test]
  fn the_restart_label_gives_the_options_of_the_restart() {
    let asked = |value: &str| {
      Asked::of(Some(&labels(&[("cicada.restart", value)])))
        .map(|asked| asked.restart)
    };
    let plain = Some(restart::Tuning::default());
    assert_eq!(asked("true"), Ok(plain));
    assert_eq!(asked(" True "), Ok(plain));
    assert_eq!(asked("false"), Ok(None));
    assert_eq!(asked(""), Ok(None));
    assert_eq!(Asked::of(Some(&labels(&[]))).unwrap().restart, None);
    assert_eq!(
      asked("true|debounce=30s|retries=5|timeout=1m"),
      Ok(Some(restart::Tuning {
        debounce: Some(Duration::from_secs(30)),
        retries: Some(5),
        timeout: Some(Duration::from_secs(60)),
      }))
    );
    for (value, want) in [
      (
        "yes",
        "the label cicada.restart has the value \"yes\" | use \"true\" or \"false\"",
      ),
      (
        "true|signal=HUP",
        "the label cicada.restart has an option that is not known ('signal') | the options are: debounce, retries, timeout",
      ),
      (
        "true|debounce=soon",
        "the label cicada.restart has the option 'debounce' with the value \"soon\" | give a time, for example debounce=30s",
      ),
    ] {
      assert_eq!(asked(value), Err(want.to_string()), "{value}");
    }
  }

  fn secret_json(
    id: &str,
    name: &str,
    driver: Option<&str>,
    labels: serde_json::Value,
  ) -> serde_json::Value {
    let mut spec =
      serde_json::json!({ "Name": name, "Labels": labels });
    if let Some(driver) = driver {
      spec["Driver"] = serde_json::json!({ "Name": driver });
    }
    serde_json::json!({ "ID": id, "Version": { "Index": 7 }, "Spec": spec })
  }

  /// Periphery reads the secrets of its driver that declare a
  /// source, and the secrets that each service uses.
  #[test]
  fn the_lists_of_the_engine_give_the_users_of_a_secret() {
    let secrets: Vec<SecretJson> = serde_json::from_value(serde_json::json!([
      secret_json("s1", "site_db_password", Some("cicada"), serde_json::json!({
        "cicada.environment": "app/prod", "cicada.secret": "DB_PASSWORD", "cicada.restart": "true",
      })),
      secret_json("s2", "site_api_key", Some("cicada"), serde_json::json!({
        "cicada.environment": "app/prod", "cicada.secret": "API_KEY",
      })),
      // The path of a file without its filesystem: no source.
      secret_json("s3", "site_plain", Some("cicada"), serde_json::json!({
        "cicada.file": "app/prod/KEY",
      })),
      // A different driver, and a secret with a value in the swarm.
      secret_json("s4", "other_driver", Some("vault"), serde_json::json!({
        "cicada.environment": "app/prod",
      })),
      secret_json("s5", "stored", None, serde_json::Value::Null),
      // Labels that are not correct.
      secret_json("s6", "broken", Some("cicada"), serde_json::json!({
        "cicada.environment": "app/prod|local=/etc",
      })),
    ]))
    .unwrap();
    let listed = secrets_of(secrets, "cicada");
    // The ids of all the secrets of the driver, also of the secrets
    // with labels that it rejects ([Sources]).
    assert_eq!(listed.ids, ["s1", "s2", "s3", "s6"]);
    let declared = listed.declared;
    assert_eq!(
      declared
        .iter()
        .map(|secret| secret.id.as_str())
        .collect::<Vec<_>>(),
      ["s1", "s2"]
    );
    assert!(declared[0].asked.restart.is_some());
    assert!(declared[1].asked.restart.is_none());
    assert_eq!(declared[0].source.key(), declared[1].source.key());
    // The secrets of this driver with labels that it rejects, each
    // with the cause that a task gets.
    assert_eq!(
      listed.rejected,
      [
        (
          "site_plain".to_string(),
          "the label cicada.file gives the path of a file in a filesystem, and the secret has no label cicada.filesystem | for a secret of an environment, use cicada.environment with cicada.secret".to_string()
        ),
        (
          "broken".to_string(),
          "the label cicada.environment has the option 'local', which a secret cannot give | the files of the mount stay in Periphery: set target in the secrets entry of the service for the path of the file in the task".to_string()
        ),
      ]
    );

    let services = service_uses(
      serde_json::from_value(serde_json::json!([
        { "ID": "v1", "Spec": { "Name": "site_app", "TaskTemplate": {
          "ContainerSpec": { "Image": "app", "Secrets": [
            { "SecretID": "s2", "SecretName": "site_api_key" },
            { "SecretID": "s1", "SecretName": "site_db_password" },
          ] },
        } } },
        { "ID": "v2", "Spec": { "Name": "site_worker", "TaskTemplate": {
          "ContainerSpec": { "Image": "app", "Secrets": [
            { "SecretID": "s2", "SecretName": "site_api_key" },
          ] },
        } } },
        { "ID": "v3", "Spec": { "Name": "site_static", "TaskTemplate": {
          "ContainerSpec": { "Image": "nginx" },
        } } },
        { "ID": "v4", "Spec": { "Name": "plugin", "TaskTemplate": {} } },
      ]))
      .unwrap(),
    );
    assert_eq!(services.len(), 4);
    let names = |secrets: &[&DeclaredSecret]| {
      users(secrets, &services)
        .into_iter()
        .map(|(service, used)| {
          let used = used
            .iter()
            .map(|secret| secret.name.as_str())
            .collect::<Vec<_>>()
            .join(",");
          format!("{service}: {used}")
        })
        .collect::<Vec<_>>()
    };
    assert_eq!(
      names(&[&declared[0]]),
      ["site_app: site_db_password"]
    );
    assert_eq!(
      names(&[&declared[1], &declared[0]]),
      [
        "site_app: site_api_key,site_db_password",
        "site_worker: site_api_key",
      ]
    );
    assert!(names(&[]).is_empty());

    // The secrets of one service give different options of the
    // restart: the restart has the largest value of each option, in
    // each sequence of the secrets. A secret without the label gives
    // no option.
    let with = |restart: &str| {
      let mut secret = declared[0].clone();
      secret.asked = Asked::of(Some(&labels(&[
        ("cicada.environment", "app/prod"),
        ("cicada.restart", restart),
      ])))
      .unwrap();
      secret
    };
    let patient = with("true|debounce=30s|retries=1|timeout=20s");
    let stubborn = with("true|debounce=5s|retries=9|timeout=1m");
    let largest = restart::Limits {
      debounce: Duration::from_secs(30),
      retries: 9,
      timeout: Duration::from_secs(60),
    };
    assert_eq!(
      restart_limits(&[&patient, &stubborn, &declared[1]]),
      Some(largest)
    );
    assert_eq!(
      restart_limits(&[&declared[1], &stubborn, &patient]),
      Some(largest)
    );
    assert_eq!(
      restart_limits(&[&patient]),
      Some(restart::Limits {
        debounce: Duration::from_secs(30),
        retries: 1,
        timeout: Duration::from_secs(20),
      })
    );
    assert_eq!(restart_limits(&[&declared[1]]), None);
    assert_eq!(restart_limits(&[]), None);
  }

  /// A stack deploy that changes the labels of a secret keeps the
  /// secret and its id. The driver tells the new source from the
  /// source of its last list. The services of a secret with the
  /// restart label restart when the mount of the new source completed
  /// its first sync. A secret with no restart label, the first list
  /// of a driver, and new options of the restart restart nothing.
  #[test]
  fn new_labels_restart_the_services_after_the_first_sync() {
    let secret = |id: &str, pairs: &[(&str, &str)]| {
      let asked = Asked::of(Some(&labels(pairs))).unwrap();
      DeclaredSecret {
        id: id.to_string(),
        name: format!("site_{id}"),
        source: Source::of(&asked).unwrap(),
        asked,
      }
    };
    let db = |environment: &str, name: &str, restart: &str| {
      secret(
        "s1",
        &[
          ("cicada.environment", environment),
          ("cicada.secret", name),
          ("cicada.restart", restart),
        ],
      )
    };
    let ids = |ids: &[&str]| {
      ids.iter().map(|id| id.to_string()).collect::<Vec<_>>()
    };
    let none = |_: &str| false;
    let synced = |secret: &DeclaredSecret| {
      let key = secret.source.key();
      move |mount: &str| mount == key
    };
    let mut sources = Sources::default();

    // The first list, and the same labels again: no change.
    let staging = db("app/staging", "DB_PASSWORD", "true");
    sources.listed(std::slice::from_ref(&staging), &ids(&["s1"]));
    assert!(!sources.waits());
    sources.listed(std::slice::from_ref(&staging), &ids(&["s1"]));
    assert!(!sources.waits());
    // Other options of the restart: the same source.
    let patient =
      db("app/staging", "DB_PASSWORD", "true|debounce=30s");
    sources.listed(std::slice::from_ref(&patient), &ids(&["s1"]));
    assert!(!sources.waits());

    // A new environment: the restart waits for the first sync of the
    // mount of the new source, and not for a different mount.
    let prod = db("app/prod", "DB_PASSWORD", "true");
    sources.listed(std::slice::from_ref(&prod), &ids(&["s1"]));
    assert!(sources.waits());
    assert!(sources.due(none).is_empty());
    assert!(sources.due(synced(&staging)).is_empty());
    assert_eq!(
      sources.due(synced(&prod)),
      std::slice::from_ref(&prod)
    );
    sources.requested(&sources.due(synced(&prod)));
    assert!(!sources.waits());

    // A new name of the secret: the same mount, a different file.
    // The mount completed its sync before, and the restart is due at
    // once.
    let renamed = db("app/prod", "DB_PASSWORD_V2", "true");
    assert_eq!(renamed.source.key(), prod.source.key());
    sources.listed(std::slice::from_ref(&renamed), &ids(&["s1"]));
    assert_eq!(
      sources.due(synced(&renamed)),
      std::slice::from_ref(&renamed)
    );
    sources.requested(std::slice::from_ref(&renamed));

    // With no restart label, a new source restarts nothing.
    let quiet = db("app/qa", "DB_PASSWORD", "false");
    sources.listed(std::slice::from_ref(&quiet), &ids(&["s1"]));
    assert!(!sources.waits());

    // Two changes before the first sync: the restart waits for the
    // newest source, with the options that its labels give now.
    let first = db("app/one", "DB_PASSWORD", "true");
    let second = db("app/two", "DB_PASSWORD", "true|retries=5");
    sources.listed(std::slice::from_ref(&first), &ids(&["s1"]));
    sources.listed(std::slice::from_ref(&second), &ids(&["s1"]));
    assert!(sources.due(synced(&first)).is_empty());
    assert_eq!(
      sources.due(synced(&second)),
      std::slice::from_ref(&second)
    );
    let fast = db("app/two", "DB_PASSWORD", "true|retries=1");
    sources.listed(std::slice::from_ref(&fast), &ids(&["s1"]));
    assert_eq!(
      sources.due(synced(&fast)),
      std::slice::from_ref(&fast)
    );
    // The restart label goes away before the sync: no restart.
    let off = db("app/two", "DB_PASSWORD", "false");
    sources.listed(std::slice::from_ref(&off), &ids(&["s1"]));
    assert!(!sources.waits());

    // Labels that the driver rejects for a time: no restart while it
    // gives no value, and the last source that it gave stays. Labels
    // that give that source again are no change. A different source
    // is a change from it.
    let back = db("app/back", "DB_PASSWORD", "true");
    sources.listed(std::slice::from_ref(&back), &ids(&["s1"]));
    assert!(sources.waits());
    sources.listed(&[], &ids(&["s1"]));
    assert!(!sources.waits());
    sources.listed(std::slice::from_ref(&back), &ids(&["s1"]));
    assert!(!sources.waits());
    sources.listed(&[], &ids(&["s1"]));
    let fixed = db("app/fixed", "DB_PASSWORD", "true");
    sources.listed(std::slice::from_ref(&fixed), &ids(&["s1"]));
    assert_eq!(
      sources.due(synced(&fixed)),
      std::slice::from_ref(&fixed)
    );

    // A secret that is gone is forgotten. A new secret with the same
    // name has a new id, and its first list is no change.
    sources.listed(&[], &[]);
    assert!(!sources.waits() && sources.known.is_empty());
    let mut again = db("app/staging", "DB_PASSWORD", "true");
    again.id = "s9".to_string();
    sources.listed(std::slice::from_ref(&again), &ids(&["s9"]));
    assert!(!sources.waits());

    // The secrets of one list each have their own state.
    let other = secret(
      "s2",
      &[
        ("cicada.filesystem", "app-config"),
        ("cicada.file", "a.yaml"),
        ("cicada.restart", "true"),
      ],
    );
    let other_moved = secret(
      "s2",
      &[
        ("cicada.filesystem", "app-config"),
        ("cicada.file", "b.yaml"),
        ("cicada.restart", "true"),
      ],
    );
    sources.listed(&[again.clone(), other], &ids(&["s9", "s2"]));
    sources.listed(
      &[again.clone(), other_moved.clone()],
      &ids(&["s9", "s2"]),
    );
    assert_eq!(sources.due(|_| true), [other_moved]);
  }

  /// Each service that uses a secret with new labels gets a restart
  /// with the options of the restart label of that secret. A service
  /// that uses two such secrets gets a restart for each, which the
  /// queue makes one.
  #[test]
  fn new_labels_restart_each_service_of_the_secret() {
    let secret = |id: &str, restart: &str| {
      let asked = Asked::of(Some(&labels(&[
        ("cicada.environment", "app/prod"),
        ("cicada.secret", id),
        ("cicada.restart", restart),
      ])))
      .unwrap();
      DeclaredSecret {
        id: id.to_string(),
        name: format!("site_{id}"),
        source: Source::of(&asked).unwrap(),
        asked,
      }
    };
    let due = [
      secret("s1", "true|debounce=30s|retries=1"),
      secret("s2", "true"),
    ];
    let services = [
      ServiceUse {
        name: "site_app".to_string(),
        secrets: vec!["s2".to_string(), "s1".to_string()],
      },
      ServiceUse {
        name: "site_worker".to_string(),
        secrets: vec!["s1".to_string()],
      },
      ServiceUse {
        name: "site_static".to_string(),
        secrets: vec!["s3".to_string()],
      },
    ];
    let restarts = label_restarts(&due, &services)
      .into_iter()
      .map(|(service, secret, limits)| {
        (
          service,
          secret.name.clone(),
          limits.debounce,
          limits.retries,
        )
      })
      .collect::<Vec<_>>();
    let default_debounce = crate::config::hook_debounce();
    assert_eq!(
      restarts,
      [
        (
          "site_app".to_string(),
          "site_s1".to_string(),
          Duration::from_secs(30),
          1
        ),
        (
          "site_app".to_string(),
          "site_s2".to_string(),
          default_debounce,
          crate::hooks::DEFAULT_RETRIES
        ),
        (
          "site_worker".to_string(),
          "site_s1".to_string(),
          Duration::from_secs(30),
          1
        ),
      ]
    );
  }

  /// Periphery gives one warning for each secret with labels that
  /// the driver rejects, and one more after the cause changed. A
  /// secret that is gone, or that has correct labels, has no message:
  /// the same error gives a warning again after that.
  #[test]
  fn a_rejected_secret_is_told_one_time() {
    let rejected = |entries: &[(&str, &str)]| {
      entries
        .iter()
        .map(|(name, why)| (name.to_string(), why.to_string()))
        .collect::<Vec<_>>()
    };
    let mut told = HashMap::new();
    // The messages of the list and of a mount stay.
    told.insert(String::new(), "no list".to_string());
    told.insert("swarm:env:app".to_string(), "no mount".to_string());
    let names = |rejected: &[(String, String)],
                 told: &mut HashMap<String, String>| {
      newly_rejected(rejected, told)
        .into_iter()
        .map(|(name, _)| name.clone())
        .collect::<Vec<_>>()
    };

    let first =
      rejected(&[("site_plain", "no source"), ("broken", "local")]);
    assert_eq!(names(&first, &mut told), ["site_plain", "broken"]);
    assert!(names(&first, &mut told).is_empty());
    // A new cause for one secret.
    let changed =
      rejected(&[("site_plain", "no source"), ("broken", "uid")]);
    assert_eq!(names(&changed, &mut told), ["broken"]);
    // The labels of one secret are correct, and then not correct
    // again.
    let corrected = rejected(&[("broken", "uid")]);
    assert!(names(&corrected, &mut told).is_empty());
    assert_eq!(names(&changed, &mut told), ["site_plain"]);
    assert!(names(&[], &mut told).is_empty());
    assert_eq!(told.len(), 2);
    assert!(
      told.contains_key("") && told.contains_key("swarm:env:app")
    );
  }

  /// A secret has a new value if the sync wrote its file and the
  /// file has contents.
  #[test]
  fn a_secret_changes_with_its_file() {
    use crate::filesystem::safe::WriteOutcome;

    let root =
      crate::tests::util::temp_root("declared-swarm-changed");
    std::fs::write(root.join("DB_PASSWORD"), "new value").unwrap();
    std::fs::write(root.join("KEPT"), "value").unwrap();
    std::fs::write(root.join("EMPTIED"), "").unwrap();
    let of = |file: &str| {
      source(&[
        ("cicada.environment", "app"),
        ("cicada.secret", file),
      ])
      .unwrap()
    };
    let replaced = WriteOutcome::Replaced {
      previous_empty: false,
    };

    let mut written = SyncChanges::default();
    written.record(Path::new("DB_PASSWORD"), replaced, 9);
    assert!(of("DB_PASSWORD").changed_in(&written, &root));
    assert!(!of("KEPT").changed_in(&written, &root));

    // A file that the sync removed, and a file that a clear emptied,
    // are no new value: no task can get such a secret.
    let mut removed = SyncChanges::default();
    removed.remove_entry(Path::new("GONE"), true);
    removed.record(Path::new("EMPTIED"), replaced, 0);
    assert!(!of("GONE").changed_in(&removed, &root));
    assert!(!of("EMPTIED").changed_in(&removed, &root));
    assert!(!of("KEPT").changed_in(&removed, &root));

    // The `.env` file is the target itself.
    let env_file = source(&[("cicada.environment", "app")]).unwrap();
    let mut rewritten = SyncChanges::default();
    rewritten.record(
      Path::new(""),
      WriteOutcome::Replaced {
        previous_empty: false,
      },
      5,
    );
    assert!(env_file.changed_in(&rewritten, &root.join("KEPT")));
    assert!(
      !env_file
        .changed_in(&SyncChanges::default(), &root.join("KEPT"))
    );

    // The secrets of several stacks with one filesystem share its
    // mount. A rename puts a different file at the path of a secret,
    // itself or with its folder. A rename of a different file of the
    // filesystem is no new value.
    std::fs::create_dir_all(root.join("crm")).unwrap();
    std::fs::write(root.join("crm/app.yaml"), "crm").unwrap();
    std::fs::create_dir_all(root.join("shop")).unwrap();
    std::fs::write(root.join("shop/app.yaml"), "shop").unwrap();
    let file_of = |file: &str| {
      source(&[
        ("cicada.filesystem", "shared-config"),
        ("cicada.file", file),
      ])
      .unwrap()
    };
    let (crm, shop) =
      (file_of("crm/app.yaml"), file_of("shop/app.yaml"));
    let moved = |to: &str| {
      let mut changes = SyncChanges::default();
      changes.moved_to(Path::new(to));
      changes
    };
    let elsewhere = moved("crm/legacy.yaml");
    assert!(!crm.changed_in(&elsewhere, &root));
    assert!(!shop.changed_in(&elsewhere, &root));
    let onto = moved("crm/app.yaml");
    assert!(crm.changed_in(&onto, &root));
    assert!(!shop.changed_in(&onto, &root));
    let folder = moved("crm");
    assert!(crm.changed_in(&folder, &root));
    assert!(!shop.changed_in(&folder, &root));
    // A folder with a name that starts with the name of the folder of
    // the secret is a different folder.
    assert!(!crm.changed_in(&moved("cr"), &root));
    let _ = std::fs::remove_dir_all(&root);
  }

  /// The driver gives the contents of a file only if the mount
  /// gives files before the read and after the read. If Core
  /// rejects the mount while the read operates, the driver gives
  /// the cause, and not the contents.
  #[test]
  fn the_state_of_the_mount_after_the_read_decides() {
    let rejected = || {
      Some(
        "Core refuses secret directory billing | not granted"
          .to_string(),
      )
    };
    let key = || Ok(Zeroizing::new(b"key1".to_vec()));

    // The mount gives files before the read and after the read.
    let reads = std::cell::Cell::new(0);
    let read = checked_read(
      || None,
      || {
        reads.set(reads.get() + 1);
        key()
      },
    );
    assert_eq!(read.unwrap().as_slice(), b"key1");
    assert_eq!(reads.get(), 1);

    // Core rejects the mount while the read operates: no contents,
    // also when the read got them.
    for contents in [key(), Err("there is no file".to_string())] {
      let asked = std::cell::Cell::new(0);
      let read = checked_read(
        || {
          asked.set(asked.get() + 1);
          if asked.get() == 1 { None } else { rejected() }
        },
        || contents,
      );
      assert_eq!(read.unwrap_err(), rejected().unwrap());
      assert_eq!(asked.get(), 2);
    }

    // A mount that gives no files: the function does no read.
    let read = checked_read(rejected, || {
      panic!("a read of a mount that gives no files")
    });
    assert_eq!(read.unwrap_err(), rejected().unwrap());

    // An error of the read stays, if the mount gives files.
    let read =
      checked_read(|| None, || Err("there is no file".to_string()));
    assert_eq!(read.unwrap_err(), "there is no file");
  }

  /// The driver reads the files of the mounts below the mount
  /// root. The test uses a file in a directory mount, and the file
  /// of an environment file mount. The driver gives the cause when
  /// Swarm cannot accept a file. It does not follow a link out of
  /// the mount.
  #[test]
  fn files_are_read_from_the_mounts() {
    let root = crate::tests::util::temp_root("swarm-read");
    let outside = crate::tests::util::temp_root("swarm-read-outside");
    std::fs::write(outside.join("shadow"), "root:x").unwrap();
    let directory = root.join("app-config");
    std::fs::create_dir_all(directory.join("nested")).unwrap();
    std::fs::write(directory.join("config.yaml"), "db: pw1\n")
      .unwrap();
    std::fs::write(directory.join("nested/deep.yaml"), "deep")
      .unwrap();
    std::fs::write(directory.join("empty"), "").unwrap();
    std::fs::write(
      directory.join("limit"),
      vec![b'a'; MAX_SECRET_SIZE as usize],
    )
    .unwrap();
    std::fs::write(
      directory.join("large"),
      vec![b'a'; MAX_SECRET_SIZE as usize + 1],
    )
    .unwrap();
    std::os::unix::fs::symlink(
      outside.join("shadow"),
      directory.join("link"),
    )
    .unwrap();
    std::os::unix::fs::symlink(
      &outside,
      directory.join("linked-dir"),
    )
    .unwrap();
    std::fs::hard_link(
      outside.join("shadow"),
      directory.join("hard"),
    )
    .unwrap();
    let env_file = root.join("app/prod/.env");
    std::fs::create_dir_all(env_file.parent().unwrap()).unwrap();
    std::fs::write(&env_file, "DB_PASSWORD=pw1\n").unwrap();

    let read = |rel: &str| {
      read_in(&directory.join(rel), &directory, &root)
        .map(|data| String::from_utf8(data.to_vec()).unwrap())
    };
    assert_eq!(read("config.yaml").unwrap(), "db: pw1\n");
    assert_eq!(read("nested/deep.yaml").unwrap(), "deep");
    assert_eq!(
      read("limit").unwrap().len(),
      MAX_SECRET_SIZE as usize
    );
    for (rel, why) in [
      ("empty", "is empty"),
      (
        "large",
        "has 512000 bytes, and Swarm accepts less than 512000 bytes",
      ),
      ("hard", "other hard links"),
    ] {
      let Err(Unread::Refused(error)) = read(rel) else {
        panic!("{rel}: not refused");
      };
      assert!(error.contains(why), "{rel}: {error}");
    }
    for rel in [
      "missing",
      "nested",
      "nested/missing/deep.yaml",
      // A link is not followed: at the end of the path, or on the
      // way.
      "link",
      "linked-dir/shadow",
    ] {
      assert_eq!(read(rel), Err(Unread::Absent), "{rel}");
    }
    // The file of an environment file mount is its mountpoint.
    assert_eq!(
      read_in(&env_file, &env_file, &root).unwrap().to_vec(),
      b"DB_PASSWORD=pw1\n"
    );
    // A mount whose target is not there (its first sync did not
    // come) has no file.
    let later = root.join("later");
    assert_eq!(
      read_in(&later.join("config.yaml"), &later, &root),
      Err(Unread::Absent)
    );
    assert_eq!(
      read_in(
        &root.join("gone/.env"),
        &root.join("gone/.env"),
        &root
      ),
      Err(Unread::Absent)
    );
    crate::tests::util::remove_tree(&root).unwrap();
    crate::tests::util::remove_tree(&outside).unwrap();
  }

  /// The socket of the driver opens before the mounts of Periphery
  /// start. A request in that time waits for them: the engine takes
  /// a refusal as final for the task. The request is refused only if
  /// the mounts do not start in its time. (The mounts of a test never
  /// start, so the registry then refuses with the same cause.)
  #[test]
  fn a_request_waits_for_the_mounts_to_start() {
    use std::sync::atomic::AtomicUsize;
    let source = source(&[
      ("cicada.environment", "app/prod"),
      ("cicada.secret", "DB_PASSWORD"),
    ])
    .unwrap();
    let wait = Duration::from_millis(300);
    let begin = Instant::now();
    let refused =
      file_within(&source, begin + wait, || false).unwrap_err();
    assert!(begin.elapsed() >= wait, "{:?}", begin.elapsed());
    assert_eq!(refused, "the mounts of this Periphery did not start");

    // The mounts start at the tenth look, while the request waits:
    // the request goes on from that time.
    let looks = AtomicUsize::new(0);
    let begin = Instant::now();
    let refused =
      file_within(&source, begin + Duration::from_secs(30), || {
        looks.fetch_add(1, Ordering::SeqCst) + 1 >= 10
      })
      .unwrap_err();
    assert_eq!(looks.load(Ordering::SeqCst), 10);
    assert!(
      begin.elapsed() >= Duration::from_millis(90),
      "{:?}",
      begin.elapsed()
    );
    assert_eq!(refused, "the mounts of this Periphery did not start");
  }

  /// The label `cicada.secret` gives the secret with that exact name.
  /// The directory of the environments has a file for each secret
  /// (refer to `exact_dir_files_write_each_secret` in
  /// [crate::environment]). A name that folds onto the name of a
  /// different secret does not get the file of that secret. A name
  /// with no secret gets the cause, also when the name of a
  /// different secret folds onto it.
  #[test]
  fn a_secret_of_an_environment_is_its_exact_secret() {
    let root = crate::tests::util::temp_root("swarm-exact");
    let mountpoint = root.join("mount");
    std::fs::create_dir_all(&mountpoint).unwrap();
    // The files of the directory for the secrets `app/db` and
    // `app_db`.
    let write = |name: &str, value: &str| {
      let file = crate::environment::exact_file_name(name);
      std::fs::write(mountpoint.join(file), value).unwrap()
    };
    write("app/db", "vault path");
    write("app_db", "test key");
    let value = |name: &str| {
      let source = source(&[
        ("cicada.environment", "app/prod"),
        ("cicada.secret", name),
      ])
      .unwrap();
      read_value(&source, &mountpoint, &root)
        .map(|data| String::from_utf8(data.to_vec()).unwrap())
    };
    assert_eq!(value("app/db").unwrap(), "vault path");
    assert_eq!(value("app_db").unwrap(), "test key");
    // `app_db` is not a secret of the environments any more.
    std::fs::remove_file(mountpoint.join("app_db")).unwrap();
    assert_eq!(value("app/db").unwrap(), "vault path");
    assert_eq!(
      value("app_db").unwrap_err(),
      "the environments app/prod have no secret \"app_db\" | add the secret in Cicada, or correct the label cicada.secret"
    );
    // The mount of the secrets of the environments writes these file
    // names. The `.env` file of the environments is a usual mount.
    let exact_names = |labels: &[(&str, &str)]| match source(labels)
      .unwrap()
      .plan()
      .unwrap()
      .options
    {
      Options::Environment(options) => options.exact_names,
      Options::Filesystem(_) => panic!("an environment mount"),
    };
    assert!(exact_names(&[
      ("cicada.environment", "app/prod"),
      ("cicada.secret", "app/db"),
    ]));
    assert!(!exact_names(&[("cicada.environment", "app/prod")]));
    crate::tests::util::remove_tree(&root).unwrap();
  }

  /// Periphery gets only the events of the secrets from the engine,
  /// and tells each event. The end of the stream is an error: the
  /// caller opens the stream again.
  #[tokio::test]
  async fn the_events_of_the_engine_tell_a_new_secret() {
    use crate::hooks::testing::{received, serve_unix};

    let directory =
      crate::tests::util::temp_root("declared-swarm-events");
    let socket = directory.join("engine.sock");
    let created = r#"{"Type":"secret","Action":"create","Actor":{"ID":"s1","Attributes":{"name":"site_db_password"}},"scope":"swarm","time":1}"#;
    let removed = r#"{"Type":"secret","Action":"remove","Actor":{"ID":"s1","Attributes":{"name":"site_db_password"}},"scope":"swarm","time":2}"#;
    let events: &'static str =
      Box::leak(format!("{created}\n{removed}\n").into_boxed_str());
    let mut seen = serve_unix(
      &socket,
      vec![(200, events), (503, r#"{"message":"no events"}"#)],
    )
    .await;
    let host = ContainerHost::Unix(socket);
    let engine = Engine {
      client: host.client(ENGINE_TIMEOUT).unwrap(),
      host,
      driver: "cicada".to_string(),
    };

    let mut told = 0;
    let ended = engine.secret_events(|| told += 1).await.unwrap_err();
    assert!(told >= 1, "{told}");
    assert!(
      format!("{ended:#}").contains("ended the stream"),
      "{ended:#}"
    );
    let request = received(&mut seen).await;
    assert_eq!(request.method, "GET");
    assert!(
      request.path.contains("/events?filters=")
        && request.path.contains("secret"),
      "{}",
      request.path
    );

    // An engine that gives no events: the list at intervals stays.
    let mut told = 0;
    let refused =
      engine.secret_events(|| told += 1).await.unwrap_err();
    assert_eq!(told, 0);
    assert!(format!("{refused:#}").contains("503"), "{refused:#}");
    let _ = std::fs::remove_dir_all(&directory);
  }
}
