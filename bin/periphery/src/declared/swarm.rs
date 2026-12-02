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
//!   the services that use the secret each time its value changes.
//!   The value can give the options of the restart after `true`
//!   ([restart::Tuning]).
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
//! with labels that the driver rejects ([newly_rejected]). The API is
//! necessary for the restarts.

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
/// services that use it, each time its value changes. The value is
/// `true` or `false`, and then the options of the restart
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

/// The longest time that a task waits for the first result of a new
/// mount. The time is less than the time limit of a request of the
/// engine ([crate::swarm]).
const FIRST_RESULT_WAIT: Duration = Duration::from_secs(7);
/// The time between two reads of the list of secrets, when no event
/// of the engine tells a change ([Engine::secret_events]).
const RECONCILE_INTERVAL: Duration = Duration::from_secs(60);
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
    let mut options = Vec::new();
    for option in rest.split('|').map(str::trim) {
      if option.is_empty() {
        continue;
      }
      let name = option.split('=').next().unwrap_or_default().trim();
      if let Some(why) = not_for_a_secret(name) {
        return Err(format!(
          "the label {label} has the option '{name}', which a secret cannot give | {why}"
        ));
      }
      let known = allowed.contains(&name);
      let Some((_, value)) = option.split_once('=').filter(|_| known)
      else {
        if known {
          return Err(format!(
            "the label {label} has the option '{name}' with no value | give it as {name}=<value>"
          ));
        }
        // The text of the option is not in the message: it is
        // possibly a secret value that is in the incorrect label.
        return Err(format!(
          "the label {label} has an option that a secret cannot give{} | the options are: {}",
          if crate::options::reads_as_key(name) {
            format!(" ('{name}')")
          } else {
            String::new()
          },
          allowed.join(", ")
        ));
      };
      options.push((name.to_string(), value.trim().to_string()));
    }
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
      // The directory of an environment has one file for each
      // secret. The file has the name of the secret, and a name
      // that cannot be a file name has `_` for each `/`.
      Kind::Directory => asked
        .secret
        .as_deref()
        .map(|name| {
          crate::environment::file_name_of_secret(name)
            .map(PathBuf::from)
            .ok_or_else(|| {
              format!(
                "the label {SECRET_LABEL} gives a name that the file of a secret cannot have"
              )
            })
        })
        .transpose()?,
      Kind::Filesystem => {
        asked.file.as_deref().map(relative_file).transpose()?
      }
    };
    let source = Source {
      kind,
      subject,
      options,
      file,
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
          "env"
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
          "env"
        };
        Options::Environment(Box::new(
          EnvironmentMountOptions::parse(&format!(
            "{}|kind={kind}|local={target_text}|clear=true",
            self.spec()
          ))?,
        ))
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
              crate::options::shown_name(&self.subject)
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

  /// Tells if a sync with the changes `changes` wrote a new value of
  /// the secret in the mount at `mountpoint`. This occurs if the sync
  /// wrote or moved the file of the secret, and the file has
  /// contents. A file that the sync removed, or that a clear emptied,
  /// is not a new value. A restart cannot give such a secret to a
  /// task, and the tasks in operation keep the value that they have.
  fn changed_in(
    &self,
    changes: &SyncChanges,
    mountpoint: &Path,
  ) -> bool {
    let relative = self.file.clone().unwrap_or_default();
    (changes.wrote(&relative) || changes.moved > 0)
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
        if crate::swarm::internal(&name.to_string_lossy()) =>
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
/// the mount, for the time [FIRST_RESULT_WAIT] at most. The result
/// is the contents of the file, or a message with the cause if the
/// driver rejects the secret. The caller is on a blocking thread.
pub fn file(source: &Source) -> Result<Zeroizing<Vec<u8>>, String> {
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
  let deadline = Instant::now() + FIRST_RESULT_WAIT;
  while Instant::now() < deadline && !crate::should_shutdown() {
    let waits = if retried {
      mount.token.results() == results
    } else {
      mount.state() == State::Starting
    };
    if !waits {
      break;
    }
    std::thread::sleep(Duration::from_millis(10));
  }
  let root = &periphery_config().default_mount_root;
  let mountpoint = mount.options.mountpoint().to_path_buf();
  let path = source.path_in(&mountpoint);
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
  let label = mount.options.label();
  crate::swarm::checked_read(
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
    || {
      if source.file.is_none() && mountpoint.is_dir() {
        return Err(format!(
          "the secret has no label {FILE_LABEL}, and its source is a folder | give the path of a file in the folder"
        ));
      }
      crate::swarm::read_in(&path, &mountpoint, root).map_err(plain)
    },
  )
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

/// Keeps the declared mounts the same as the secrets of the swarm,
/// until the shutdown starts. The function reads the list of secrets
/// when an event of the engine tells a change ([follow_events]), and
/// each [RECONCILE_INTERVAL]. It starts the mount of each secret that
/// declares a source, and it stops each mount that no secret
/// declares. It gives a warning for each secret with labels that the
/// driver rejects.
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
  loop {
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
    tokio::select! {
      _ = tokio::time::sleep(RECONCILE_INTERVAL) => {}
      _ = changed.notified() => {}
      _ = crate::device::SHUTDOWN.triggered() => return,
    }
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
      (
        "app/prod|sync=30|sync=40",
        "it gives sync= more than one time",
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
      ("app/prod|keys=A|keys=B", "gives keys= more than one time"),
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
          ("cicada.secret", ".x.cicada-sync"),
        ],
        "cannot have",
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
    let folded = source(&[
      ("cicada.environment", "app"),
      ("cicada.secret", "db/password"),
    ])
    .unwrap();
    assert_eq!(folded.file, Some(PathBuf::from("db_password")));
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
    let _ = std::fs::remove_dir_all(&root);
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
