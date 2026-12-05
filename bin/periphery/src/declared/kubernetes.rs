//! The mounts that Kubernetes workloads declare.
//!
//! With `kubernetes_discover`, Periphery reads the annotations of the
//! Deployments, StatefulSets, DaemonSets, CronJobs and Jobs in the
//! namespaces of that setting ([OwnerKind]). A workload gives the
//! Secrets and the ConfigMaps that it uses in its annotations, as
//! mount specs:
//!
//! * [ENVIRONMENTS]: environment mount specs
//!   (`app/prod|secret=app`). Each spec is one Secret with the
//!   secrets of its environments.
//! * [FILESYSTEMS]: filesystem mount specs
//!   (`app-config|configmap=app-config|env=app/prod`). Each spec is
//!   one Secret or ConfigMap with the files of its filesystem.
//! * [RESTART] with the value `true`: Periphery restarts the workload
//!   each time the contents of its objects change. The value can give
//!   the options of the restart after `true` ([restart::Tuning]). A
//!   CronJob and a Job do not restart: each new pod of them reads the
//!   objects when it starts.
//!
//! Periphery makes each object, with the workload as its owner, and
//! keeps it in sync. Kubernetes starts a pod only after the objects
//! that it uses are there. As a result, a pod does not start without
//! its configuration: an object comes into the cluster with its
//! keys. Kubernetes deletes the object with its workload.
//!
//! Each object is the target of one mount, as a mount of the
//! configuration with `kind=kubernetes`. The mount starts when a
//! workload declares the object, and stops when no workload declares
//! it. Workloads that declare the same object with the same spec use
//! one mount, and each of them is an owner. If workloads declare one
//! object with different specs, the object keeps its spec while a
//! workload declares it. A workload that comes later with a different
//! spec gets a warning, and does not change the object. Without a
//! workload with the spec of the object, the oldest workload gives
//! the spec ([choose]).
//!
//! Periphery deletes an object that it made when no workload declares
//! it any more, while a workload that declared it is still in the
//! cluster: the annotation of the workload went, its spec gives a
//! different name, or the Role of Periphery lost the optional rule
//! for its type ([DROPPED]). The workload is an owner of such an
//! object, and Kubernetes keeps it. Without the delete, the object
//! keeps the keys of a source that Periphery does not sync any more,
//! and a revocation in Cicada does not get to it
//! ([crate::kubernetes::Kubernetes::delete_undeclared]). A workload
//! that is deleted, or in its deletion, gives no such delete:
//! Kubernetes deletes the objects of a deleted workload, or keeps
//! them for an orphan delete. A declaration that goes while no
//! Periphery operates is not seen: the next Periphery does not know
//! the object.
//!
//! Periphery also deletes an object when Core rejects its source, and
//! makes it again when Core gives the source again. That refill
//! restarts the workloads with the restart annotation only if the
//! same Periphery process deleted the object. No record of the delete
//! stays for a new Periphery: it takes the refill as the first sync
//! of the object, which restarts nothing.
//!
//! One workload gives [MAX_WORKLOAD_SPECS] specs at most, and the
//! workloads of one namespace declare [MAX_NAMESPACE_OBJECTS] objects
//! at most. A sync interval in a spec (`sync=`, `interval=`) is never
//! shorter than `default_sync_interval` ([sync_floor]). The mounts of
//! this Periphery are for all the namespaces of `kubernetes_discover`,
//! and the workloads of one namespace must not take them from the
//! others, or ask Core and the Kubernetes API more often than the
//! operator permits.
//!
//! An object can have owners that are gone: a workload was deleted
//! and made again with the same name. The sync of the mount adds an
//! owner to an object only if each owner that the object has is in
//! the cluster. If one of them is gone, the sync makes the object
//! again ([crate::kubernetes::Kubernetes::sync_object]). Kubernetes
//! possibly deletes the object of a workload that is gone.
//!
//! For each namespace and each type of workload, one task reads the
//! list of the workloads and then watches their events ([watch]).
//! When a watch ends, the next watch starts where it stopped. The
//! task reads the list again after an error, and when the access of
//! the device possibly changed ([resync]).
//!
//! The rule for the CronJobs and the Jobs is optional in the Role of
//! Periphery. Without the rule, Periphery does not read their
//! annotations. It tells this one time, and tries the list again
//! after [RETRY_NOT_PERMITTED] ([Follow]).

use std::{
  collections::{BTreeMap, BTreeSet, HashMap, HashSet},
  sync::{
    Arc, LazyLock, Mutex, MutexGuard,
    atomic::{AtomicU64, Ordering},
  },
  time::{Duration, Instant},
};

use anyhow::{Context as _, anyhow};
use cicada_client::{
  api::{
    read::ListFilesystems,
    ws::{MountInfo, MountKind},
  },
  entities::filesystem::FilesystemRecord,
};
use tokio::sync::Notify;

use super::{Options, Planned, restart};
use crate::{
  config::periphery_config,
  kubernetes::{
    Kubernetes, ObjectKind, ObjectTarget, Owner, OwnerKind,
    Undeclared, WatchEvent, WorkloadKind, WorkloadMeta,
  },
  options::{EnvironmentMountOptions, FilesystemMountOptions},
};

/// The annotation of a workload with its environment mount specs.
/// Two specs have `;` or a line break between them.
pub const ENVIRONMENTS: &str = "cicada.moghtech.com/environments";
/// The annotation of a workload with its filesystem mount specs.
pub const FILESYSTEMS: &str = "cicada.moghtech.com/filesystems";
/// The annotation of a workload that tells Periphery to restart the
/// workload each time the contents of its objects change. The value
/// is `true` or `false`, and then the options of the restart
/// ([restart::Tuning::parse]). The annotation has no effect on a
/// CronJob and on a Job ([OwnerKind::rollout]).
pub const RESTART: &str = "cicada.moghtech.com/restart";

/// The options that an environment mount spec of a workload can
/// give. The namespace is the namespace of the workload.
const ENVIRONMENT_OPTIONS: &[&str] = &[
  "secret",
  "name",
  "secret_type",
  "keys",
  "key",
  "sync",
  "interval",
  "transport",
];
/// The options that a filesystem mount spec of a workload can give.
const FILESYSTEM_OPTIONS: &[&str] = &[
  "secret",
  "configmap",
  "secret_type",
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

/// The start of the key of each mount that a workload declares.
const KEY_PREFIX: &str = "kubernetes:";
/// The most mount specs that one workload gives in its annotations.
/// Each spec is a mount, and the mounts of this Periphery are for all
/// the namespaces of `kubernetes_discover` ([super::MAX_MOUNTS]). An
/// application needs some objects: a workload with more specs takes
/// the mounts of the others. Periphery does not use the specs after
/// this number, and tells this as a problem of the workload.
const MAX_WORKLOAD_SPECS: usize = 64;
/// The most objects that the workloads of one namespace declare, for
/// the same cause: one namespace must not take the mounts of the
/// others. A spec that gives an object past this number is not used,
/// and is a problem of its workload ([cap_namespace]).
const MAX_NAMESPACE_OBJECTS: usize = 256;
/// The first wait after a list that stopped with an error.
const MIN_BACKOFF: Duration = Duration::from_secs(1);
/// The longest wait after a list that stopped with an error.
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// A list and its watch, or a watch, that end before this time get a
/// pause before the next list or watch.
const MIN_WATCH: Duration = Duration::from_secs(5);
/// While the mount of an object did not start, Periphery tries it
/// again after this time ([retry]).
const RETRY_UNRESOLVED: Duration = Duration::from_secs(15);
/// The mount of an object that gave up starts again at the first
/// list or try ([retry]) after this time. A change of the annotations
/// of a workload starts it immediately.
const RETRY_GAVE_UP: Duration = Duration::from_secs(300);
/// The wait before the next list of a type of workload, after the
/// Kubernetes API rejected [NOT_PERMITTED_AFTER] lists of it in
/// sequence. The rule for the type is optional in the Role of
/// Periphery ([OwnerKind::not_permitted]).
const RETRY_NOT_PERMITTED: Duration = Duration::from_secs(300);
/// The number of lists in sequence that the Kubernetes API rejects
/// before Periphery tells that the Role has no rule for a type
/// ([Follow::stopped]). A rejected list can come while the Role
/// changes.
const NOT_PERMITTED_AFTER: u32 = 3;
/// The type of workload with the task that tries the mounts again
/// that did not start ([retry]). One task of a namespace does this
/// for the objects of all the types ([examined]).
const RETRIES_UNRESOLVED: OwnerKind = OwnerKind::Deployment;

/// Reads `kubernetes_discover`: the namespaces in which Periphery
/// reads the workloads. `None` in the result is all namespaces
/// (`*`), and it is then the only entry. An entry that is not `*`
/// and not the name of a namespace is an error.
fn namespaces_of(
  setting: &[String],
) -> anyhow::Result<Vec<Option<String>>> {
  let mut namespaces = Vec::new();
  for entry in setting.iter().map(|entry| entry.trim()) {
    if entry.is_empty() {
      continue;
    }
    if entry == "*" {
      return Ok(vec![None]);
    }
    if !crate::kubernetes::valid_label(entry) {
      return Err(anyhow!(
        "Invalid kubernetes_discover entry {entry:?} | an entry is the name of a namespace (a lowercase DNS label), or * for all namespaces"
      ));
    }
    let entry = Some(entry.to_string());
    if !namespaces.contains(&entry) {
      namespaces.push(entry);
    }
  }
  Ok(namespaces)
}

/// Makes sure that `kubernetes_discover` is correct. Periphery
/// calls this function when it starts.
pub fn check_config() -> anyhow::Result<()> {
  namespaces_of(&periphery_config().kubernetes_discover).map(|_| ())
}

/// The namespaces of this Periphery ([namespaces_of]).
fn namespaces() -> Vec<Option<String>> {
  namespaces_of(&periphery_config().kubernetes_discover)
    .unwrap_or_default()
}

/// Tells if this Periphery reads the workloads of a cluster.
pub fn enabled() -> bool {
  !namespaces().is_empty()
}

/// The number of lists that the ready marker waits for
/// ([crate::ready::init]): the first list of each type of workload
/// with a necessary rule in the Role ([OwnerKind::optional]), in each
/// namespace of `kubernetes_discover`. Without these lists, Periphery
/// makes no object.
pub fn first_lists() -> usize {
  first_lists_of(&namespaces())
}

/// [first_lists] for the namespaces of `kubernetes_discover`
/// ([namespaces_of]).
fn first_lists_of(namespaces: &[Option<String>]) -> usize {
  namespaces.len()
    * OwnerKind::ALL
      .iter()
      .filter(|kind| !kind.optional())
      .count()
}

/// One object that a workload declares: a Secret or a ConfigMap, and
/// the mount spec that gives its keys.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Declaration {
  /// The key of the mount of the object in the registry
  /// ([super::ensure]): `kubernetes:<kind>:<namespace>/<name>`.
  key: String,
  /// The object, for the messages: `Secret apps/app`.
  object: String,
  /// `true` for a filesystem mount spec.
  filesystem: bool,
  /// The mount spec as Periphery reads it. The options have the
  /// sequence of their names. `kind=kubernetes` and the namespace of
  /// the workload are at its end.
  spec: String,
  /// The mount as Core gets it while the mount did not start
  /// ([super::want]). Only a filesystem mount has it: Core does not
  /// list each filesystem for the device.
  wanted: Option<MountInfo>,
  /// The text of a problem of the workload, if its spec gives a sync
  /// interval shorter than `default_sync_interval`: the spec has that
  /// setting in its place ([sync_floor]).
  floored: Option<String>,
}

/// The sync interval that a spec of a workload gets in place of
/// `value` (the value of `sync=` or `interval=`), if `value` is
/// shorter than `default_sync_interval`. A workload cannot make this
/// Periphery ask Core and the Kubernetes API for its objects more
/// often than the operator permits for each mount: all the namespaces
/// of `kubernetes_discover` share this Periphery. The changes come by
/// the events of Core, and this interval is only for a change that no
/// event tells. A value that is not a time is not changed: the parser
/// of the spec refuses it.
fn sync_floor(value: &str) -> Option<String> {
  let floor = crate::options::default_sync_interval();
  crate::options::parse_duration(value)
    .ok()
    // A time of zero is not a sync interval: the parser refuses it.
    .filter(|interval| !interval.is_zero() && *interval < floor)
    .map(|_| format!("{}s", floor.as_secs()))
}

/// What a workload declares.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Workload {
  owner: Owner,
  namespace: String,
  /// The time when the cluster made the workload
  /// ([WorkloadMeta::created]). Of two workloads that declare one
  /// object differently, the older workload gives the spec ([choose]).
  created: Option<chrono::DateTime<chrono::Utc>>,
  /// The workload is in its deletion ([WorkloadMeta::deleting]).
  deleting: bool,
  /// `true` if its namespace had no room for some of its specs
  /// ([cap_namespace]). Such a workload gets its specs when room
  /// comes ([readmit]).
  capped: bool,
  /// The value of [RESTART]: the options of the restart. The value
  /// is `None` if the annotation does not tell Periphery to restart
  /// the workload, and for a workload that has no rollout.
  restart: Option<restart::Tuning>,
  declarations: Vec<Declaration>,
  /// The causes for which Periphery does not use an annotation or a
  /// spec of the workload.
  problems: Vec<String>,
  /// The text of the three annotations ([annotations_of]).
  annotations: [Option<String>; 3],
}

/// The text of the annotations of a workload that Periphery reads.
/// Periphery reads the specs again only after this text changed: a
/// workload gives an event for each change of its status.
fn annotations_of(workload: &WorkloadMeta) -> [Option<String>; 3] {
  [ENVIRONMENTS, FILESYSTEMS, RESTART]
    .map(|annotation| workload.annotations.get(annotation).cloned())
}

/// A workload that Periphery restarts: its type, its namespace, its
/// name, and the options of the restart.
type Restarted = (WorkloadKind, String, String, restart::Tuning);

/// The workloads to restart for one object. The list changes while
/// the mount of the object operates.
type RestartList = Arc<Mutex<Vec<Restarted>>>;

fn kind_key(kind: ObjectKind) -> &'static str {
  match kind {
    ObjectKind::Secret => "secret",
    ObjectKind::ConfigMap => "configmap",
  }
}

/// The key of the mount of the object `kind` `namespace`/`name`.
fn object_key(
  kind: ObjectKind,
  namespace: &str,
  name: &str,
) -> String {
  format!("{KEY_PREFIX}{}:{namespace}/{name}", kind_key(kind))
}

/// The namespace in the key of a mount ([object_key]).
fn namespace_of(key: &str) -> &str {
  key
    .strip_prefix(KEY_PREFIX)
    .and_then(|rest| rest.split_once(':'))
    .and_then(|(_, object)| object.split_once('/'))
    .map_or("", |(namespace, _)| namespace)
}

/// The key of a workload in [WORKLOADS].
fn workload_key(workload: &WorkloadMeta) -> String {
  format!(
    "{}/{}/{}",
    workload.namespace, workload.kind, workload.name
  )
}

/// Reads one mount spec of a workload in `namespace`: an environment
/// mount spec, or a filesystem mount spec (`filesystem`). A workload
/// can give only some options: the object is in its namespace, and
/// Periphery writes no files. The result is an error with the cause
/// for a spec that Periphery does not use.
fn declaration(
  namespace: &str,
  filesystem: bool,
  spec: &str,
) -> Result<Declaration, String> {
  // A control character can make a false line in the log.
  if spec.chars().any(char::is_control) {
    return Err("a spec has a control character".to_string());
  }
  let allowed = if filesystem {
    FILESYSTEM_OPTIONS
  } else {
    ENVIRONMENT_OPTIONS
  };
  let (subject, rest) = match spec.split_once('|') {
    Some((subject, rest)) => (subject.trim(), rest),
    None => (spec.trim(), ""),
  };
  if subject.is_empty() {
    return Err(format!(
      "a spec gives no {}",
      if filesystem {
        "filesystem"
      } else {
        "environment"
      }
    ));
  }
  // The source is examined before each message that has it: a spec
  // with `,` in the position of each `|` has its parameters there.
  let source = if filesystem {
    crate::options::no_parameter_in_the_filesystem(subject)
  } else {
    crate::options::no_parameter_in_the_environments(subject)
  };
  if let Err(e) = source {
    return Err(format!("{e:#}"));
  }
  // The source for a message: a text with `=` is not shown. It is
  // possibly not a name (the text after a `;` in the annotation).
  let named = crate::spec::shown_name(subject);
  // The rules of the options are the same as for the labels of a
  // Swarm secret ([super::read_options]).
  let mut options = super::read_options(
    rest,
    allowed,
    |_| None,
    &format!("the spec of {named}"),
    "a workload",
  )?;
  options.sort();
  let mut full = subject.to_string();
  let mut floored = None;
  for (name, value) in &options {
    // The same secrets are the same spec, also with the names in a
    // different sequence or with the second spelling: two workloads
    // can then declare one Secret.
    if crate::options::selects_secrets(name) {
      full.push_str(&format!(
        "|keys={}",
        crate::options::canonical_key_names(value)
      ));
    } else if matches!(*name, "sync" | "interval")
      && let Some(floor) = sync_floor(value)
    {
      floored = Some(format!(
        "the spec of {named} gives {name}={}, and Periphery syncs it each {floor}: a workload cannot give a time shorter than default_sync_interval",
        crate::spec::shown(value)
      ));
      full.push_str(&format!("|{name}={floor}"));
    } else {
      full.push_str(&format!("|{name}={value}"));
    }
  }
  full.push_str(&format!("|kind=kubernetes|namespace={namespace}"));
  let option = |name: &str| {
    options
      .iter()
      .find(|(option, _)| *option == name)
      .map(|(_, value)| *value)
  };
  let (kind, name, wanted) = if filesystem {
    // The name of the object must be in the spec: Periphery knows
    // the name of the filesystem only after Core lists it.
    let (kind, name) = match (option("secret"), option("configmap")) {
      (Some(name), None) => (ObjectKind::Secret, name),
      (None, Some(name)) => (ObjectKind::ConfigMap, name),
      (None, None) => {
        return Err(format!(
          "the spec of {named} gives no object | give the name of the Secret with secret=, or the name of the ConfigMap with configmap="
        ));
      }
      (Some(_), Some(_)) => {
        return Err(format!(
          "the spec of {named} has secret= and configmap= | a spec is one object"
        ));
      }
    };
    if !crate::kubernetes::valid_name(name) {
      return Err(format!(
        "the spec of {named} gives the name \"{}\" | the name of an object is a lowercase DNS subdomain name",
        crate::spec::shown(name)
      ));
    }
    // The options of the spec are examined here, with no list of the
    // filesystems of Core: an error in them is an error of the
    // annotation, and a new try does not correct it. If the plan of
    // the mount found it, the workload was listed again without end.
    if let Err(e) = FilesystemMountOptions::parse(&full, &[])
      && e.downcast_ref::<crate::options::NotListed>().is_none()
    {
      return Err(format!("{e:#}"));
    }
    let environments = ["env", "envs", "environments"]
      .iter()
      .find_map(|name| option(name))
      .unwrap_or_default()
      .split([',', '+'])
      .map(str::trim)
      .filter(|environment| !environment.is_empty())
      .map(str::to_string)
      .collect();
    let wanted = MountInfo {
      filesystem: Some(subject.to_string()),
      environments,
      kind: match kind {
        ObjectKind::Secret => MountKind::KubernetesSecret,
        ObjectKind::ConfigMap => MountKind::KubernetesConfigMap,
      },
      mountpoint: format!("{namespace}/{name}"),
      rw: false,
    };
    (kind, name.to_string(), Some(wanted))
  } else {
    // The parser of the mount specs gives the name of the Secret,
    // also when the spec has no `secret=`.
    let parsed = EnvironmentMountOptions::parse(&full)
      .map_err(|e| format!("{e:#}"))?;
    let target = parsed.kubernetes.ok_or_else(|| {
      format!("the spec of {named} gives no Secret")
    })?;
    (target.kind, target.name, None)
  };
  Ok(Declaration {
    key: object_key(kind, namespace, &name),
    object: format!("{kind} {namespace}/{name}"),
    filesystem,
    spec: full,
    wanted,
    floored,
  })
}

/// Reads what a workload declares in its annotations. Periphery uses
/// the first [MAX_WORKLOAD_SPECS] specs, those of [ENVIRONMENTS]
/// first, and the others are a problem of the workload.
fn read(workload: &WorkloadMeta) -> Workload {
  let mut declarations = Vec::<Declaration>::new();
  let mut problems = Vec::new();
  let mut given = 0;
  for (annotation, filesystem) in
    [(ENVIRONMENTS, false), (FILESYSTEMS, true)]
  {
    let Some(specs) = workload.annotations.get(annotation) else {
      continue;
    };
    for spec in specs
      .split([';', '\n'])
      .map(str::trim)
      .filter(|spec| !spec.is_empty())
    {
      given += 1;
      if given > MAX_WORKLOAD_SPECS {
        continue;
      }
      match declaration(&workload.namespace, filesystem, spec) {
        Ok(declaration)
          if declarations
            .iter()
            .any(|known| known.key == declaration.key) =>
        {
          problems.push(format!(
            "{annotation}: two specs give the {}",
            declaration.object
          ));
        }
        Ok(declaration) => {
          if let Some(floored) = &declaration.floored {
            problems.push(format!("{annotation}: {floored}"));
          }
          declarations.push(declaration);
        }
        Err(why) => problems.push(format!("{annotation}: {why}")),
      }
    }
  }
  if given > MAX_WORKLOAD_SPECS {
    problems.push(format!(
      "the annotations give {given} specs, and a workload gives {MAX_WORKLOAD_SPECS} at most: Periphery does not use the last {} of them",
      given - MAX_WORKLOAD_SPECS
    ));
  }
  let restart = match workload
    .annotations
    .get(RESTART)
    .map(|value| value.trim())
    .filter(|value| !value.is_empty())
  {
    None => None,
    Some(value) => match restart::Tuning::parse(value) {
      Ok(restart) => restart,
      Err(problem) => {
        problems.push(format!(
          "{RESTART} has {}, and Periphery does not restart the workload | {}",
          problem.what, problem.hint
        ));
        None
      }
    },
  };
  // A CronJob and a Job have no rollout. Each new pod of them reads
  // the objects when it starts.
  let restart = restart.filter(|_| workload.kind.rollout().is_some());
  Workload {
    owner: Owner {
      kind: workload.kind,
      name: workload.name.clone(),
      uid: workload.uid.clone(),
    },
    namespace: workload.namespace.clone(),
    created: workload.created,
    deleting: workload.deleting,
    capped: false,
    restart,
    declarations,
    problems,
    annotations: annotations_of(workload),
  }
}

/// The workloads that declare an object or have an annotation that is
/// not correct, by their key ([workload_key]). If two workloads
/// declare one object with different specs, [choose] gives the spec.
static WORKLOADS: LazyLock<Mutex<BTreeMap<String, Workload>>> =
  LazyLock::new(Mutex::default);

/// The spec that an object got at its last settle, by the key of its
/// mount ([choose]). A different spec does not replace it while a
/// workload declares it.
static CHOSEN: LazyLock<Mutex<HashMap<String, Incumbent>>> =
  LazyLock::new(Mutex::default);

/// The keys of the objects that a workload declared and does not
/// declare any more, while the workload is still in the cluster: its
/// annotation changed ([record]), or Periphery cannot read its type
/// any more ([forget_kind]). If no workload declares such an object,
/// its settle deletes it ([delete_undeclared]). A key stays here until
/// that settle, also after a settle that an event did not complete,
/// and after a delete that failed: the next try deletes it ([retry]).
static DROPPED: LazyLock<Mutex<HashSet<String>>> =
  LazyLock::new(Mutex::default);

/// The spec that an object has: the mount spec and its type, as
/// [Declaration] has them.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Incumbent {
  spec: String,
  filesystem: bool,
}

impl Incumbent {
  fn of(declaration: &Declaration) -> Incumbent {
    Incumbent {
      spec: declaration.spec.clone(),
      filesystem: declaration.filesystem,
    }
  }

  /// Tells if `declaration` gives this spec.
  fn is(&self, declaration: &Declaration) -> bool {
    declaration.spec == self.spec
      && declaration.filesystem == self.filesystem
  }
}

/// Chooses the workload that gives the spec of an object, of the
/// workloads that declare the object (`declaring`). The result is that
/// workload with its declaration, and `None` if no workload declares
/// the object.
///
/// The spec that the object has (`incumbent`) stays while a workload
/// declares it: a workload that comes later with a different spec
/// does not change the object of a different workload. Without such a
/// workload, the oldest workload gives the spec ([Workload::created]).
/// Of two workloads with the same time, the workload with the smaller
/// id gives it. A workload cannot choose these two values. It can
/// choose its name and its type, and the sequence of the keys of
/// [WORKLOADS] comes from them. Of the workloads with the chosen spec,
/// the result is the oldest one, for the messages.
fn choose<'a>(
  declaring: &'a [(Workload, Declaration)],
  incumbent: Option<&Incumbent>,
) -> Option<&'a (Workload, Declaration)> {
  let age = |(workload, _): &&(Workload, Declaration)| {
    age_key(workload.created, &workload.owner.uid)
  };
  incumbent
    .and_then(|incumbent| {
      declaring
        .iter()
        .filter(|(_, declaration)| incumbent.is(declaration))
        .min_by_key(age)
    })
    .or_else(|| declaring.iter().min_by_key(age))
}

/// The workloads to restart for each object, by the key of its
/// mount. The observer of a mount reads the list at each change: a
/// new mount is not necessary for a change of [RESTART].
static RESTARTS: LazyLock<Mutex<HashMap<String, RestartList>>> =
  LazyLock::new(Mutex::default);

/// The last message about each workload and each object, by its
/// key. Periphery gives a message one time, and again after it
/// changed.
static TOLD: LazyLock<Mutex<HashMap<String, String>>> =
  LazyLock::new(Mutex::default);

/// The keys of the objects with a mount that did not start: Core did
/// not list the filesystem of the object, or Periphery could not
/// connect to Core. While the set has a key of a namespace, the task
/// of that namespace tries the mount again after [RETRY_UNRESOLVED]
/// ([retry]).
static UNRESOLVED: LazyLock<Mutex<HashSet<String>>> =
  LazyLock::new(Mutex::default);

/// One object gets its mount at a time ([settle]): the tasks of the
/// different types of workload can declare the same object.
static SETTLE: tokio::sync::Mutex<()> =
  tokio::sync::Mutex::const_new(());

static RESYNC: Notify = Notify::const_new();

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
  mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// Makes each task read its list again, also a task that waits
/// after an error. The access of the device in Core possibly
/// changed: a filesystem that Core did not list before can be in the
/// list at this time.
pub fn resync() {
  RESYNCS.fetch_add(1, Ordering::SeqCst);
  RESYNC.notify_waiters();
}

/// The number of calls of [resync]. A list of the filesystems of
/// Core from before a resync is not used after it ([Filesystems]).
static RESYNCS: AtomicU64 = AtomicU64::new(0);

/// The time in which the plans of the mounts use one list of the
/// filesystems of Core ([Filesystems]).
const FILESYSTEMS_FOR: Duration = Duration::from_secs(5);

/// The filesystems that Core lists for this device, for the plans of
/// the mounts of filesystem specs ([plan]). A list of the workloads,
/// or a try of the mounts that did not start, settles many objects
/// one after the other ([settle_from]). Their plans use one list of
/// Core for [FILESYSTEMS_FOR], and not one list for each spec. A
/// [resync] ends the use of a list: Core then possibly lists more.
#[derive(Default)]
struct Filesystems {
  /// The list, the time when Core gave it, and the value of
  /// [RESYNCS] at that time.
  list: Option<(Instant, u64, Arc<Vec<FilesystemRecord>>)>,
}

impl Filesystems {
  /// The list of the filesystems at the time `now`, after `resyncs`
  /// calls of [resync]. `fetch` gets a new list from Core if the
  /// last list is too old or from before a resync. An error is not
  /// kept: the next plan asks Core again.
  fn get(
    &mut self,
    now: Instant,
    resyncs: u64,
    fetch: impl FnOnce() -> anyhow::Result<Vec<FilesystemRecord>>,
  ) -> anyhow::Result<Arc<Vec<FilesystemRecord>>> {
    if let Some((at, of, list)) = &self.list
      && *of == resyncs
      && now.saturating_duration_since(*at) < FILESYSTEMS_FOR
    {
      return Ok(list.clone());
    }
    let list = Arc::new(fetch()?);
    self.list = Some((now, resyncs, list.clone()));
    Ok(list)
  }
}

/// The list of [Filesystems] for the plans. The plans come one at a
/// time ([SETTLE]): the lock is held while Core gives a new list.
static LISTED_FILESYSTEMS: LazyLock<Mutex<Filesystems>> =
  LazyLock::new(Mutex::default);

/// Tells if `namespace` is the namespace of a task, or if the task
/// is for all namespaces (`None`).
fn in_scope(of_task: Option<&str>, namespace: &str) -> bool {
  of_task.is_none_or(|of_task| of_task == namespace)
}

/// Gives a warning one time for each message of a key.
fn tell(key: &str, message: String) {
  if is_new(key, &message) {
    warn!("[K8S] {message}");
  }
}

/// Tells if `message` is not the last message of `key`, and records
/// it as the last message ([TOLD]).
fn is_new(key: &str, message: &str) -> bool {
  let mut told = lock(&TOLD);
  if told.get(key).map(String::as_str) == Some(message) {
    return false;
  }
  told.insert(key.to_string(), message.to_string());
  true
}

/// Records what a workload declares at this time, and starts or
/// stops the mounts of the objects for which this changes something.
/// The events of a workload come also when only its status changes:
/// the function then does nothing.
async fn apply(workload: WorkloadMeta) {
  for object in record(workload) {
    settle(&object).await;
  }
}

/// Records what a workload declares at this time in [WORKLOADS]. The
/// result has the keys of the objects for which this changes
/// something, in the sequence of the keys: the objects that the
/// workload declares, and the objects that it declared. The result
/// is empty if nothing changed. The caller settles these objects
/// ([settle_from]).
fn record(workload: WorkloadMeta) -> BTreeSet<String> {
  let key = workload_key(&workload);
  let annotations = annotations_of(&workload);
  let unchanged = match lock(&WORKLOADS).get(&key) {
    Some(known) => {
      known.annotations == annotations
        && known.owner.uid == workload.uid
        && known.deleting == workload.deleting
    }
    None => annotations.iter().all(Option::is_none),
  };
  if unchanged {
    return BTreeSet::new();
  }
  let mut new = read(&workload);
  let declares =
    !new.declarations.is_empty() || !new.problems.is_empty();
  // The room of the namespace is examined under the same lock as the
  // insert: two tasks can record workloads of one namespace.
  let old = {
    let mut workloads = lock(&WORKLOADS);
    if declares {
      new.capped = cap_namespace(&mut new, &workloads, &key);
      workloads.insert(key.clone(), new.clone())
    } else {
      workloads.remove(&key)
    }
  };
  if old.as_ref() == Some(&new) || (old.is_none() && !declares) {
    return BTreeSet::new();
  }
  tell_problems(&key, &new);
  // A workload in its deletion goes with its objects, or leaves them
  // for an orphan delete: Kubernetes decides.
  if !workload.deleting {
    lock(&DROPPED).extend(
      old
        .iter()
        .flat_map(|old| old.declarations.iter())
        .filter(|declared| {
          !new
            .declarations
            .iter()
            .any(|declaration| declaration.key == declared.key)
        })
        .map(|declared| declared.key.clone()),
    );
  }
  let mut changed = old
    .iter()
    .flat_map(|old| old.declarations.iter())
    .chain(new.declarations.iter())
    .map(|declaration| declaration.key.clone())
    .collect::<BTreeSet<_>>();
  changed.extend(readmit(&workload.namespace));
  changed
}

/// Tells the problems of `workload` (key `key` in [WORKLOADS]) one
/// time, and forgets the last message when it has none.
fn tell_problems(key: &str, workload: &Workload) {
  if workload.problems.is_empty() {
    lock(&TOLD).remove(key);
  } else {
    tell(
      key,
      format!(
        "The {} {}/{} has an annotation that Periphery does not use | {}",
        workload.owner.kind,
        workload.namespace,
        workload.owner.name,
        workload.problems.join(" | ")
      ),
    );
  }
}

/// Keeps the declarations of `workload` that its namespace has room
/// for ([MAX_NAMESPACE_OBJECTS]), and makes the others a problem of
/// the workload. `known` is [WORKLOADS], with the entry of the
/// workload before this change at `key`, which does not count.
///
/// An object that a different workload of the namespace declares
/// takes no more room. The objects that the workload declared before
/// get the room before its new objects: a change of its annotations
/// does not lose them. A list records the oldest workloads first
/// ([reconcile]). The result is `true` if the namespace had no room
/// for a declaration.
fn cap_namespace(
  workload: &mut Workload,
  known: &BTreeMap<String, Workload>,
  key: &str,
) -> bool {
  let others = known
    .iter()
    .filter(|(other, other_workload)| {
      other.as_str() != key
        && other_workload.namespace == workload.namespace
    })
    .flat_map(|(_, other)| other.declarations.iter())
    .map(|declaration| declaration.key.as_str())
    .collect::<HashSet<_>>();
  let before = known
    .get(key)
    .into_iter()
    .flat_map(|before| before.declarations.iter())
    .map(|declaration| declaration.key.as_str())
    .collect::<HashSet<_>>();
  let mut room = MAX_NAMESPACE_OBJECTS.saturating_sub(others.len());
  let mut kept = workload
    .declarations
    .iter()
    .map(|declaration| others.contains(declaration.key.as_str()))
    .collect::<Vec<_>>();
  for from_before in [true, false] {
    for (index, declaration) in
      workload.declarations.iter().enumerate()
    {
      if kept[index]
        || before.contains(declaration.key.as_str()) != from_before
        || room == 0
      {
        continue;
      }
      room -= 1;
      kept[index] = true;
    }
  }
  let mut refused = Vec::new();
  let declarations = std::mem::take(&mut workload.declarations);
  for (declaration, kept) in declarations.into_iter().zip(kept) {
    if kept {
      workload.declarations.push(declaration);
    } else {
      refused.push(declaration.object);
    }
  }
  if refused.is_empty() {
    return false;
  }
  const SHOWN: usize = 5;
  let more = refused.len().saturating_sub(SHOWN);
  refused.truncate(SHOWN);
  workload.problems.push(format!(
    "the workloads of the namespace {} declare {MAX_NAMESPACE_OBJECTS} objects, the most that Periphery serves in a namespace: Periphery does not use the specs of the {}{}",
    workload.namespace,
    refused.join(", the "),
    if more > 0 {
      format!(", and of {more} more objects")
    } else {
      String::new()
    }
  ));
  true
}

/// Gives the room that the namespace `namespace` has at this time to
/// its workloads that had no room for some specs ([cap_namespace]),
/// the oldest first. The result has the keys of the objects that
/// this changes, for the caller to settle.
fn readmit(namespace: &str) -> BTreeSet<String> {
  let mut workloads = lock(&WORKLOADS);
  let mut capped = workloads
    .iter()
    .filter(|(_, workload)| {
      workload.capped && workload.namespace == namespace
    })
    .map(|(key, workload)| (key.clone(), workload.clone()))
    .collect::<Vec<_>>();
  capped.sort_by_key(|(_, workload)| {
    age_key(workload.created, &workload.owner.uid)
  });
  let mut changed = BTreeSet::new();
  for (key, old) in capped {
    let mut new = read(&meta_of(&old));
    new.capped = cap_namespace(&mut new, &workloads, &key);
    if new == old {
      continue;
    }
    changed.extend(
      old
        .declarations
        .iter()
        .chain(new.declarations.iter())
        .map(|declaration| declaration.key.clone()),
    );
    tell_problems(&key, &new);
    workloads.insert(key, new);
  }
  changed
}

/// The order of the workloads by age ([WorkloadMeta::created]): a
/// workload with no time comes after each workload with a time, and
/// of two workloads with the same time, the one with the smaller id
/// comes first.
fn age_key(
  created: Option<chrono::DateTime<chrono::Utc>>,
  uid: &str,
) -> (bool, Option<chrono::DateTime<chrono::Utc>>, String) {
  (created.is_none(), created, uid.to_string())
}

/// The workload of `workload` as a list gives it, with the
/// annotations that Periphery reads ([read]).
fn meta_of(workload: &Workload) -> WorkloadMeta {
  WorkloadMeta {
    kind: workload.owner.kind,
    namespace: workload.namespace.clone(),
    name: workload.owner.name.clone(),
    uid: workload.owner.uid.clone(),
    created: workload.created,
    deleting: workload.deleting,
    annotations: [ENVIRONMENTS, FILESYSTEMS, RESTART]
      .into_iter()
      .zip(workload.annotations.iter())
      .filter_map(|(annotation, value)| {
        Some((annotation.to_string(), value.clone()?))
      })
      .collect(),
  }
}

/// Removes a workload that was deleted, and stops the mounts of the
/// objects that no other workload declares. Kubernetes deletes the
/// objects of the workload.
async fn gone(workload: &WorkloadMeta) {
  for object in unrecord(&workload_key(workload), false) {
    settle(&object).await;
  }
}

/// Forgets the workloads of `kind` in `namespace` (or in all
/// namespaces): the Role of Periphery has no rule for their type at
/// this time ([Follow::stopped]). Periphery cannot follow them, and
/// they are possibly still in the cluster: the objects that no other
/// workload declares go as after a change of their annotations
/// ([DROPPED]).
async fn forget_kind(kind: OwnerKind, namespace: Option<&str>) {
  let keys = lock(&WORKLOADS)
    .iter()
    .filter(|(_, workload)| {
      workload.owner.kind == kind
        && in_scope(namespace, &workload.namespace)
    })
    .map(|(key, _)| key.clone())
    .collect::<Vec<_>>();
  let mut objects = BTreeSet::new();
  for key in keys {
    objects.extend(unrecord(&key, true));
  }
  for object in objects {
    settle(&object).await;
  }
}

/// Removes the workload with this key from [WORKLOADS]. With
/// `dropped`, the workload is possibly still in the cluster, and its
/// objects go into [DROPPED]: else the workload was deleted, and
/// Kubernetes deletes them. The result has the keys of the objects
/// that it declared, and of the objects that this gives room to
/// ([readmit]), for the caller to settle ([settle_from]).
fn unrecord(key: &str, dropped: bool) -> BTreeSet<String> {
  let old = lock(&WORKLOADS).remove(key);
  lock(&TOLD).remove(key);
  let Some(old) = old else {
    return BTreeSet::new();
  };
  let mut changed = old
    .declarations
    .iter()
    .map(|declaration| declaration.key.clone())
    .collect::<BTreeSet<_>>();
  if dropped && !old.deleting {
    lock(&DROPPED).extend(changed.iter().cloned());
  }
  changed.extend(readmit(&old.namespace));
  changed
}

/// Why [settle_from] examines an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cause {
  /// An event of a workload that declares the object, or that
  /// declared it.
  Event,
  /// A list of the workloads ([reconcile]).
  List,
}

/// What [settle_from] does with the mount that an object has.
#[derive(Debug, PartialEq, Eq)]
enum Existing {
  /// The mount operates as the workloads declare it.
  Keep,
  /// The mount gave up a short time before, and a list examines it.
  Wait,
  /// The mount stops, and a new mount starts.
  Replace,
}

/// Finds what [settle_from] does with the mount that an object has.
/// `same` tells if the mount is as the workloads declare it. `ended`
/// has the time since something used the mount, if the mount ended.
///
/// A mount that gave up starts again at a list only after
/// [RETRY_GAVE_UP]. The cause is in the cluster (an object that
/// Periphery did not make), and each start gives the same error
/// line. An event of a workload starts the mount again immediately.
fn existing(
  same: bool,
  ended: Option<Duration>,
  cause: Cause,
) -> Existing {
  match (same, ended) {
    (true, None) => Existing::Keep,
    (true, Some(idle))
      if cause == Cause::List && idle < RETRY_GAVE_UP =>
    {
      Existing::Wait
    }
    _ => Existing::Replace,
  }
}

/// Makes the mount of one object the same as the workloads declare
/// it, after an event of a workload ([settle_from]).
async fn settle(key: &str) {
  settle_from(key, Cause::Event, false).await;
}

/// Makes the mount of one object the same as the workloads declare it
/// at this time. The object has a mount while one workload or more
/// declare it. Each workload that declares it with the spec of the
/// mount is an owner of the object. Such a workload restarts for a
/// change if its annotation tells this.
///
/// [choose] gives the spec. With `again`, the spec of the last settle
/// does not stay: the oldest workload gives the spec. The first list
/// of each type of workload settles the objects of its workloads in
/// this way ([reconcile]). Before that list, a settle knows only the
/// workloads of the other types, and its spec is possibly not the
/// spec of the oldest workload.
async fn settle_from(key: &str, cause: Cause, again: bool) {
  let _settling = SETTLE.lock().await;
  let declaring = lock(&WORKLOADS)
    .values()
    .filter_map(|workload| {
      workload
        .declarations
        .iter()
        .find(|declaration| declaration.key == key)
        .map(|declaration| (workload.clone(), declaration.clone()))
    })
    .collect::<Vec<_>>();
  let conflict = format!("{key}#source");
  let incumbent = if again {
    None
  } else {
    lock(&CHOSEN).get(key).cloned()
  };
  let Some((first, chosen)) =
    choose(&declaring, incumbent.as_ref()).cloned()
  else {
    // The mount stops before the delete: it must not write the
    // object after the delete.
    super::remove(key);
    super::unwant(key);
    lock(&RESTARTS).remove(key);
    lock(&UNRESOLVED).remove(key);
    lock(&CHOSEN).remove(key);
    {
      let mut told = lock(&TOLD);
      told.remove(key);
      told.remove(&conflict);
    }
    if lock(&DROPPED).contains(key) {
      delete_undeclared(key).await;
    }
    return;
  };
  // A workload declares the object: a delete is not for it.
  lock(&DROPPED).remove(key);
  let chosen_spec = Incumbent::of(&chosen);
  lock(&CHOSEN).insert(key.to_string(), chosen_spec.clone());
  let name = |workload: &Workload| {
    format!(
      "{} {}/{}",
      workload.owner.kind, workload.namespace, workload.owner.name
    )
  };
  let same = |declaration: &Declaration| chosen_spec.is(declaration);
  let others = declaring
    .iter()
    .filter(|(_, declaration)| !same(declaration))
    .map(|(workload, _)| name(workload))
    .collect::<Vec<_>>();
  if others.is_empty() {
    lock(&TOLD).remove(&conflict);
  } else {
    tell(
      &conflict,
      format!(
        "The {} has different specs in the annotations of its workloads | Periphery uses the spec of the {}, and not the spec of the {}",
        chosen.object,
        name(&first),
        others.join(", ")
      ),
    );
  }
  let users = declaring
    .iter()
    .filter(|(_, declaration)| same(declaration))
    .map(|(workload, _)| workload)
    .collect::<Vec<_>>();
  let owners = users
    .iter()
    .map(|user| user.owner.clone())
    .collect::<Vec<_>>();
  let restarted =
    lock(&RESTARTS).entry(key.to_string()).or_default().clone();
  *lock(&restarted) = users
    .iter()
    .filter_map(|user| {
      Some((
        user.owner.kind.rollout()?,
        user.namespace.clone(),
        user.owner.name.clone(),
        user.restart?,
      ))
    })
    .collect();
  // A new owner is a new mount: the first sync of the mount writes
  // the owner to the object.
  let declaration = format!(
    "{} owners={:?}",
    chosen.spec,
    owners.iter().map(|owner| &owner.uid).collect::<Vec<_>>()
  );
  if let Some(mount) = super::get(key) {
    let same = mount.declaration == declaration;
    let ended = mount.ended().then(|| mount.idle());
    match existing(same, ended, cause) {
      Existing::Keep => {
        // An event that stopped before its end possibly did not
        // remove the key from these two maps.
        lock(&UNRESOLVED).remove(key);
        lock(&TOLD).remove(key);
        return;
      }
      Existing::Wait => return,
      Existing::Replace => {
        super::remove(key);
      }
    }
  }
  // Before the wait for the plan: if the task of an event stops in
  // that wait, the task that tries the mounts again finds the key.
  lock(&UNRESOLVED).insert(key.to_string());
  let (planned_key, planned) = (key.to_string(), chosen.clone());
  let started = tokio::task::spawn_blocking(move || {
    super::ensure(&planned_key, || {
      plan(&planned, owners, declaration, restarted)
    })
    .map(|_| ())
  })
  .await
  .unwrap_or_else(|e| Err(anyhow!("the task failed: {e}")));
  match started {
    Ok(()) => {
      lock(&UNRESOLVED).remove(key);
      lock(&TOLD).remove(key);
    }
    Err(e) => {
      tell(
        key,
        format!("No mount for the {} | {e:#}", chosen.object),
      );
      // In the declaration of the device, the mount makes Core send
      // an event when the device gets access to the filesystem.
      if let Some(wanted) = chosen.wanted {
        super::want(key, wanted);
      }
    }
  }
}

/// Deletes the object of `key`, which no workload declares any more,
/// while a workload that declared it is possibly still in the cluster
/// ([DROPPED], [crate::kubernetes::Kubernetes::delete_undeclared]).
/// An object of a mount of the configuration stays. After an error,
/// the key stays in [DROPPED], and the next try deletes the object
/// ([retry]).
async fn delete_undeclared(key: &str) {
  let done = || {
    lock(&DROPPED).remove(key);
  };
  let Some(target) = target_of(key) else {
    return done();
  };
  if let Some(configured) = crate::mount::configured_object(
    target.kind,
    &target.namespace,
    &target.name,
  ) {
    debug!(
      "[K8S] The {target} stays: the mount {configured} of the configuration writes it"
    );
    return done();
  }
  let kubernetes = match crate::kubernetes::client() {
    Ok(kubernetes) => kubernetes,
    // No workload comes without a client: refer to [start].
    Err(_) => return done(),
  };
  match kubernetes.delete_undeclared(&target).await {
    Ok(Undeclared::Deleted) => {
      info!(
        "[K8S] Deleted the {target}: no workload declares it any more"
      );
      done();
    }
    Ok(Undeclared::Absent) => {
      debug!("[K8S] The {target} is not there: nothing to delete");
      done();
    }
    Ok(Undeclared::Kept(why)) => {
      debug!("[K8S] The {target} stays: {why}");
      done();
    }
    Err(e) => tell(
      key,
      format!(
        "Failed to delete the {target}, which no workload declares any more: Periphery tries again | {e:#}"
      ),
    ),
  }
}

/// The object of the mount with the key `key` ([object_key]), as the
/// delete of [delete_undeclared] names it.
fn target_of(key: &str) -> Option<ObjectTarget> {
  let (kind, object) =
    key.strip_prefix(KEY_PREFIX)?.split_once(':')?;
  let (namespace, name) = object.split_once('/')?;
  let kind = match kind {
    "secret" => ObjectKind::Secret,
    "configmap" => ObjectKind::ConfigMap,
    _ => return None,
  };
  Some(ObjectTarget {
    kind,
    namespace: namespace.to_string(),
    name: name.to_string(),
    secret_type: String::new(),
    annotations: Vec::new(),
    owners: Vec::new(),
  })
}

/// Makes the options of the mount of an object from its mount spec.
/// For a filesystem, the function gets the list of the filesystems
/// from Core. The caller is on a blocking thread.
fn plan(
  declared: &Declaration,
  owners: Vec<Owner>,
  declaration: String,
  restarted: RestartList,
) -> anyhow::Result<Planned> {
  let options = if declared.filesystem {
    let filesystems = lock(&LISTED_FILESYSTEMS).get(
      Instant::now(),
      RESYNCS.load(Ordering::SeqCst),
      || {
        crate::api(crate::options::unbound_transport())
          .read(ListFilesystems::all())
          .context("Failed to list the filesystems of Core")
      },
    )?;
    let mut options =
      FilesystemMountOptions::parse(&declared.spec, &filesystems)
        .map_err(|e| {
          match e.downcast_ref::<crate::options::NotListed>() {
            Some(not_listed) => anyhow!(
              "Core lists no filesystem {:?} for this device | it is not there, or the device has no access to it",
              crate::spec::shown_name(&not_listed.filesystem)
            ),
            None => e,
          }
        })?;
    if let Some(target) = options.kubernetes.as_mut() {
      target.owners = owners;
    }
    Options::Filesystem(Box::new(options))
  } else {
    let mut options = EnvironmentMountOptions::parse(&declared.spec)?;
    if let Some(target) = options.kubernetes.as_mut() {
      target.owners = owners;
    }
    Options::Environment(Box::new(options))
  };
  let mount = options.mount_ref();
  let cause = declared.object.clone();
  let target = options.object().cloned();
  // The rule of the change hooks: the first sync of a mount restarts
  // a workload only if the object had other keys before. The pods of
  // a new workload wait for the object, and get its first keys.
  // While Core rejects the source, the object is not there: new pods
  // of a restart could not start.
  let observer: crate::ready::Observer =
    Box::new(move |changes, first, rejected| {
      if rejected {
        return;
      }
      // The object was not there: the pods that use it waited.
      if changes.made()
        && let Some(target) = &target
        && let Ok(runtime) = tokio::runtime::Handle::try_current()
      {
        runtime.spawn(start_waiting_pods(target.clone()));
      }
      if !changes.fires(first) {
        return;
      }
      for (kind, namespace, name, tuning) in lock(&restarted).clone()
      {
        let limits =
          tuning.limits(crate::kubernetes::DEFAULT_TIMEOUT);
        restart::request(
          restart::Workload::rollout(
            kind,
            &namespace,
            &name,
            limits.timeout,
          ),
          limits,
          &cause,
          &mount,
        );
      }
    });
  Ok(Planned {
    options,
    declaration,
    observer: Some(observer),
    directory: None,
  })
}

/// Makes the pods that waited for the object of `target` start
/// immediately ([Kubernetes::start_waiting_pods]). Periphery made the
/// object a moment before.
///
/// The Role of Periphery gives the verbs for this or not. Without
/// them, the pods start at the next try of the kubelet, and Periphery
/// tells this one time for each namespace.
async fn start_waiting_pods(target: ObjectTarget) {
  let Ok(kubernetes) = crate::kubernetes::client() else {
    return;
  };
  let namespace = &target.namespace;
  let message = match kubernetes.start_waiting_pods(&target).await {
    Ok(started) if started.rejected.is_empty() => return,
    Ok(started) => format!(
      "Periphery cannot start each pod of the namespace {namespace} that waited for a new object: a pod that it cannot start waits for the next try of the kubelet | the Kubernetes API rejects {}",
      started.rejected.join(", and ")
    ),
    Err(e) => format!(
      "Periphery cannot start the pods of the namespace {namespace} that waited for a new object: they start at the next try of the kubelet | {e:#}"
    ),
  };
  if is_new(&format!("pods:{namespace}"), &message) {
    info!("[K8S] {message}");
  }
}

/// Starts the tasks that read the workloads, one for each namespace
/// and each type of workload. Without a Kubernetes API, the setting
/// cannot have an effect: Periphery does not write the ready marker.
pub fn start() {
  let namespaces = namespaces();
  if namespaces.is_empty() {
    return;
  }
  let kubernetes = match crate::kubernetes::client() {
    Ok(kubernetes) => kubernetes,
    Err(e) => {
      let why = format!(
        "kubernetes_discover is set, and this Periphery has no Kubernetes API | {e:#}"
      );
      error!("{why}");
      crate::ready::given_up("kubernetes_discover", &why);
      return;
    }
  };
  info!(
    "[K8S] Reading the annotations {ENVIRONMENTS} and {FILESYSTEMS} of the workloads in {}",
    namespaces
      .iter()
      .map(|namespace| namespace
        .as_deref()
        .unwrap_or("all namespaces"))
      .collect::<Vec<_>>()
      .join(", ")
  );
  for namespace in namespaces {
    for kind in OwnerKind::ALL {
      tokio::spawn(watch(
        kubernetes,
        namespace.clone(),
        kind,
        &RESYNC,
      ));
    }
  }
}

/// A line for the log of the task of one type of workload.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Told {
  Info(String),
  Warning(String),
}

/// What the task of one type of workload does after a list or a
/// watch that stopped with an error ([Follow::stopped]).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Stopped {
  /// The wait before the next list.
  pause: Duration,
  /// The line for the log. The value is `None` if the log has the
  /// line. It is also `None` for the first rejected lists of a type
  /// with an optional rule.
  told: Option<Told>,
  /// The task forgets the workloads of its type ([forget_kind]).
  /// Periphery cannot follow them. If no other workload declares one
  /// of their objects, its mount stops, and Periphery deletes the
  /// object.
  forget: bool,
  /// The cause for the refused marker: the Role of Periphery has no
  /// list of a type with a necessary rule ([OwnerKind::optional]).
  /// Periphery does its work only with these lists, and waiting does
  /// not give the rule. The first list that the API gives lifts it
  /// ([crate::ready::discover_listed]).
  refused: Option<String>,
}

/// The state of the task of one type of workload between its lists:
/// the wait after an error, and the last line of the log. The type
/// does no I/O.
struct Follow {
  kind: OwnerKind,
  /// The workloads of the task, for the log (`jobs in apps`).
  scope: String,
  /// The wait after the next error.
  backoff: Duration,
  /// The last error that the log has.
  failed: Option<String>,
  /// The number of lists in sequence that the Kubernetes API
  /// rejected, for a type with an optional rule.
  rejected: u32,
  /// `true` after Periphery told that the Role has no rule for the
  /// type, until the API gives a list ([Self::listed]).
  no_rule: bool,
}

impl Follow {
  fn new(kind: OwnerKind, namespace: Option<&str>) -> Follow {
    Follow {
      kind,
      scope: format!(
        "{}s in {}",
        kind,
        namespace.unwrap_or("all namespaces")
      ),
      backoff: MIN_BACKOFF,
      failed: None,
      rejected: 0,
      no_rule: false,
    }
  }

  /// Records a list (`at_list`) or a watch that stopped with `error`.
  ///
  /// If the Kubernetes API rejects the list of a type with an
  /// optional rule, the Role has no rule for the type
  /// ([OwnerKind::not_permitted]). The first rejected lists get a
  /// new try after a short wait, with no line: the Role possibly
  /// changes at that time. After [NOT_PERMITTED_AFTER] rejected
  /// lists in sequence, Periphery tells this one time and forgets
  /// the workloads of the type. It then tries the list again after
  /// [RETRY_NOT_PERMITTED].
  ///
  /// Each other error gets a warning one time, and a wait that
  /// increases to [MAX_BACKOFF].
  fn stopped(
    &mut self,
    error: &anyhow::Error,
    at_list: bool,
  ) -> Stopped {
    let message = format!("{error:#}");
    let new = self.failed.as_ref() != Some(&message);
    if at_list && self.kind.not_permitted(error) {
      self.rejected += 1;
      if self.rejected < NOT_PERMITTED_AFTER {
        return Stopped {
          pause: MIN_BACKOFF * 2u32.pow(self.rejected - 1),
          told: None,
          forget: false,
          refused: None,
        };
      }
      let told = new.then(|| {
        Told::Info(format!(
          "Periphery does not read the annotations of the {}: its Role has no rule for them, and the rule is optional | Periphery tries again after {} minutes | {message}",
          self.scope,
          RETRY_NOT_PERMITTED.as_secs() / 60
        ))
      });
      self.failed = Some(message);
      self.no_rule = true;
      return Stopped {
        pause: RETRY_NOT_PERMITTED,
        told,
        forget: true,
        refused: None,
      };
    }
    self.rejected = 0;
    let refused = (at_list
      && !self.kind.optional()
      && crate::kubernetes::is_forbidden(error))
    .then(|| {
      format!(
        "Periphery cannot read the annotations of the {}: its Role has no list of them | {message}",
        self.scope
      )
    });
    let told = new.then(|| {
      Told::Warning(format!(
        "Failed to follow the {}, trying again | {message}",
        self.scope
      ))
    });
    self.failed = Some(message);
    let pause = self.backoff;
    self.backoff = (self.backoff * 2).min(MAX_BACKOFF);
    Stopped {
      pause,
      told,
      forget: false,
      refused,
    }
  }

  /// Records a list that the Kubernetes API gave. The result is a
  /// line for the log if Periphery told before that the Role has no
  /// rule for the type.
  fn listed(&mut self) -> Option<String> {
    self.rejected = 0;
    std::mem::take(&mut self.no_rule).then(|| {
      self.failed = None;
      format!(
        "Periphery reads the annotations of the {}: its Role has the rule for them",
        self.scope
      )
    })
  }

  /// Records a watch that the API server ended with no error. The
  /// result is a line for the log if the log has an error from
  /// before.
  fn watched(&mut self) -> Option<String> {
    self.backoff = MIN_BACKOFF;
    self
      .failed
      .take()
      .map(|_| format!("Periphery follows the {} again", self.scope))
  }
}

/// Keeps the mounts the same as the workloads of `kind` in
/// `namespace` (or in all namespaces) declare them, until the
/// shutdown starts. The function reads the list of the workloads,
/// and then watches their events. When the API server ends a watch,
/// the next watch starts from the last resource version of that
/// watch, with no list. The function reads the list again only after
/// a [resync], after an error, and when the API server does not have
/// the version of the watch any more ([crate::kubernetes::Expired]).
/// [Follow] gives the wait and the line for the log after an error.
/// A resync also ends that wait.
///
/// The task of [RETRIES_UNRESOLVED] also tries the mounts again that
/// did not start, and the mounts that gave up, each
/// [RETRY_UNRESOLVED] ([retry]).
///
/// `resynced` is [RESYNC]: a test gives one of its own.
async fn watch(
  kubernetes: &'static Kubernetes,
  namespace: Option<String>,
  kind: OwnerKind,
  resynced: &'static Notify,
) {
  let namespace = namespace.as_deref();
  let mut follow = Follow::new(kind, namespace);
  // The name of the task in the refused marker.
  let marked = format!("kubernetes_discover {}", follow.scope);
  // `true` until the first list that the API server gives.
  let mut first = true;
  // `true` after the ready marker counted the first list of the task
  // ([first_lists]).
  let mut counted = kind.optional();
  // The version that the next watch starts from. Without one, the
  // task reads the list first.
  let mut resume = None::<String>;
  // The last try of the mounts that did not start ([retry]).
  let mut retrying = None::<tokio::task::JoinHandle<()>>;
  loop {
    // `true` for a watch from the version of the watch before it.
    let mut resumed = false;
    if crate::should_shutdown() {
      return;
    }
    // Before the list: a resync that comes after this line ends the
    // watch that follows the list.
    let resynced = resynced.notified();
    tokio::pin!(resynced);
    resynced.as_mut().enable();
    let started = tokio::time::Instant::now();
    // An error has `true` with it if the list stopped, and `false`
    // if the watch stopped.
    let ended = 'ended: {
      let version = match resume.take() {
        Some(version) => {
          resumed = true;
          version
        }
        None => {
          match kubernetes.list_workloads(namespace, kind).await {
            Ok((workloads, version)) => {
              if let Some(line) = follow.listed() {
                info!("[K8S] {line}");
              }
              reconcile(kind, namespace, workloads, first).await;
              first = false;
              // The ready marker waits for the first list of each
              // type with a necessary rule: without it, Periphery
              // makes no object ([first_lists]). A refusal of a list
              // before goes.
              crate::ready::discover_listed(&marked, !counted);
              counted = true;
              version
            }
            Err(e) => break 'ended Some(Err((e, true))),
          }
        }
      };
      let watch = kubernetes.watch_workloads(
        namespace,
        kind,
        &version,
        async |event| match event {
          WatchEvent::Present(workload) => apply(workload).await,
          WatchEvent::Gone(workload) => gone(&workload).await,
        },
      );
      tokio::pin!(watch);
      loop {
        tokio::select! {
          ended = &mut watch => {
            break Some(ended.map_err(|e| (e, false)));
          }
          // The access of the device possibly changed: the next
          // list comes immediately.
          _ = &mut resynced => break None,
          // The cause that stopped a mount from starting is
          // possibly gone, and no event tells this. One task of a
          // namespace does this for all its objects. The try is a
          // task of its own: a settle waits for the lock that an
          // event of this watch possibly has ([SETTLE]).
          _ = tokio::time::sleep(RETRY_UNRESOLVED) => {
            if kind == RETRIES_UNRESOLVED
              && retrying.as_ref().is_none_or(|task| task.is_finished())
              && !retried(namespace).is_empty()
            {
              retrying = Some(tokio::spawn(retry(
                namespace.map(str::to_string),
              )));
            }
          }
          _ = crate::device::SHUTDOWN.triggered() => return,
        }
      }
    };
    let pause = match ended {
      None => None,
      Some(Ok(version)) => {
        if let Some(line) = follow.watched() {
          info!("[K8S] {line}");
        }
        resume = Some(version);
        // An API server that ends each watch immediately must not
        // get the next watch without a pause.
        (started.elapsed() < MIN_WATCH).then_some(MIN_BACKOFF)
      }
      // The API server keeps the versions of a short time only. The
      // list gives a version that it has: this is no error. A watch
      // from the version of the watch before it, which the API server
      // rejects at its start, also gets a list: the list tells the
      // cause as at the start of the task (a Role with no rule for
      // the type, for example).
      Some(Err((e, false)))
        if crate::kubernetes::is_expired(&e)
          || (resumed && crate::kubernetes::is_refusal(&e)) =>
      {
        debug!(
          "[K8S] Periphery reads the list of the {} again | {e:#}",
          follow.scope
        );
        (started.elapsed() < MIN_WATCH).then_some(MIN_BACKOFF)
      }
      Some(Err((e, at_list))) => {
        let stopped = follow.stopped(&e, at_list);
        match &stopped.told {
          Some(Told::Info(line)) => info!("[K8S] {line}"),
          Some(Told::Warning(line)) => warn!("[K8S] {line}"),
          None => {}
        }
        if let Some(why) = &stopped.refused {
          crate::ready::discover_refused(&marked, why);
        }
        if stopped.forget {
          // Each workload of the type that Periphery knows is gone
          // from its state. The next list that the API server gives
          // is a first list again: the workloads of the type are new
          // to Periphery.
          forget_kind(kind, namespace).await;
          first = true;
        }
        Some(stopped.pause)
      }
    };
    if let Some(pause) = pause {
      tokio::select! {
        _ = tokio::time::sleep(pause) => {}
        // A resync ends the wait: the next list comes immediately.
        _ = &mut resynced => resume = None,
        _ = crate::device::SHUTDOWN.triggered() => return,
      }
    }
  }
}

/// The objects in `namespace` (or in each namespace) with a mount
/// that did not start ([UNRESOLVED]), with a mount that gave up, or
/// that no workload declares any more and that a delete did not
/// remove ([DROPPED]), in the sequence of their keys. The cause that
/// stopped such a mount or delete is possibly gone, and no event
/// tells this ([retry]).
fn retried(namespace: Option<&str>) -> Vec<String> {
  let mut waiting = super::with_prefix(KEY_PREFIX)
    .into_iter()
    .filter(|mount| mount.ended())
    .map(|mount| mount.key.clone())
    .collect::<Vec<_>>();
  waiting.extend(lock(&DROPPED).iter().cloned());
  retried_of(namespace, &lock(&UNRESOLVED), &waiting)
}

/// [retried] with the keys of the objects with a mount that did not
/// start (`unresolved`), and of the other objects to try again
/// (`waiting`).
fn retried_of(
  namespace: Option<&str>,
  unresolved: &HashSet<String>,
  waiting: &[String],
) -> Vec<String> {
  unresolved
    .iter()
    .chain(waiting)
    .filter(|key| in_scope(namespace, namespace_of(key)))
    .cloned()
    .collect::<BTreeSet<_>>()
    .into_iter()
    .collect()
}

/// Tries the mounts of the objects of [retried] in `namespace` (or in
/// each namespace) again, and the deletes that failed. The workloads
/// that declare them are in [WORKLOADS]: no list is necessary. A
/// mount that gave up starts again only after [RETRY_GAVE_UP]
/// ([existing]).
async fn retry(namespace: Option<String>) {
  let keys = retried(namespace.as_deref());
  if keys.is_empty() {
    return;
  }
  debug!(
    "[K8S] Periphery tries the mounts of {} objects in {} again: they did not start, they gave up, or their delete failed",
    keys.len(),
    namespace.as_deref().unwrap_or("all namespaces")
  );
  for key in keys {
    settle_from(&key, Cause::List, false).await;
  }
}

/// Makes the mounts the same as `workloads`: the list of the
/// workloads of `kind` in `namespace`, or in all namespaces
/// ([reconciled]). `first` tells that this is the first list of the
/// task that the API server gave.
///
/// The task records each workload of the list before it settles an
/// object: the sequence of the list does not decide which workload
/// gives the spec of an object ([choose]). The first list settles the
/// objects of its workloads again ([settle_from]).
async fn reconcile(
  kind: OwnerKind,
  namespace: Option<&str>,
  workloads: Vec<WorkloadMeta>,
  first: bool,
) {
  let present =
    workloads.iter().map(workload_key).collect::<HashSet<_>>();
  // The oldest workloads first: they get the room of a namespace
  // before the others ([cap_namespace]).
  let mut workloads = workloads;
  workloads
    .sort_by_key(|workload| age_key(workload.created, &workload.uid));
  let mut changed = BTreeSet::new();
  for workload in workloads {
    changed.extend(record(workload));
  }
  let unresolved = lock(&UNRESOLVED).clone();
  let mounts = super::with_prefix(KEY_PREFIX)
    .iter()
    .map(|mount| mount.key.clone())
    .collect::<Vec<_>>();
  let changes = reconciled(
    kind,
    namespace,
    &present,
    &lock(&WORKLOADS),
    &unresolved,
    &mounts,
  );
  for key in &changes.deleted {
    changed.extend(unrecord(key, false));
  }
  for (object, cause, again) in
    settles(&changed, &changes.objects, first)
  {
    settle_from(&object, cause, again).await;
  }
}

/// The settles of a list ([reconcile]), each object one time, in the
/// sequence of the keys. An object for which the list changed a
/// workload (`changed`: a workload that is new, changed or deleted)
/// is settled as after an event of that workload. The first list of
/// the task settles these objects again (`again`, refer to
/// [settle_from]). Each other object that the task examines
/// (`examined`) is settled as after a list.
fn settles(
  changed: &BTreeSet<String>,
  examined: &[String],
  first: bool,
) -> Vec<(String, Cause, bool)> {
  changed
    .iter()
    .chain(examined)
    .cloned()
    .collect::<BTreeSet<_>>()
    .into_iter()
    .map(|key| {
      if changed.contains(&key) {
        (key, Cause::Event, first)
      } else {
        (key, Cause::List, false)
      }
    })
    .collect()
}

/// What a list of the workloads of one type changes ([reconciled]).
#[derive(Debug, Default, PartialEq, Eq)]
struct Reconciled {
  /// The keys of the workloads of the type that were deleted, in
  /// the sequence of the keys.
  deleted: Vec<String>,
  /// The keys of the objects that the task examines ([settle]), in
  /// the sequence of the keys.
  objects: Vec<String>,
}

/// Finds what a list of the workloads of `kind` in `namespace` (or
/// in all namespaces) changes. `present` has the keys of the
/// workloads of the list. `known` is [WORKLOADS] after the task
/// applied the workloads of the list. `mounts` has the key of each
/// mount of a Kubernetes object.
///
/// * A workload of the type that is not in the list was deleted.
/// * The task examines the objects of [examined], and each mount in
///   its scope. A list ends the watch, and an event of that watch
///   possibly stops before its end. A mount is then not as the
///   workloads declare it: it has a previous spec or previous
///   owners, or no workload declares it.
fn reconciled(
  kind: OwnerKind,
  namespace: Option<&str>,
  present: &HashSet<String>,
  known: &BTreeMap<String, Workload>,
  unresolved: &HashSet<String>,
  mounts: &[String],
) -> Reconciled {
  let deleted = known
    .iter()
    .filter(|(key, workload)| {
      workload.owner.kind == kind
        && in_scope(namespace, &workload.namespace)
        && !present.contains(*key)
    })
    .map(|(key, _)| key.clone())
    .collect();
  let mut objects = examined(kind, namespace, known, unresolved);
  objects.extend(
    mounts
      .iter()
      .filter(|key| in_scope(namespace, namespace_of(key)))
      .cloned(),
  );
  let mut objects = objects.into_iter().collect::<Vec<_>>();
  objects.sort();
  Reconciled { deleted, objects }
}

/// The objects that the task of `kind` examines after a list: the
/// objects that the workloads of the task declare. The task of
/// [RETRIES_UNRESOLVED] also examines the objects of all the types
/// with a mount that did not start (`unresolved`). `known` is
/// [WORKLOADS].
fn examined(
  kind: OwnerKind,
  namespace: Option<&str>,
  known: &BTreeMap<String, Workload>,
  unresolved: &HashSet<String>,
) -> HashSet<String> {
  let mut objects = known
    .values()
    .filter(|workload| {
      workload.owner.kind == kind
        && in_scope(namespace, &workload.namespace)
    })
    .flat_map(|workload| workload.declarations.iter())
    .map(|declaration| declaration.key.clone())
    .collect::<HashSet<_>>();
  if kind == RETRIES_UNRESOLVED {
    objects.extend(
      unresolved
        .iter()
        .filter(|key| in_scope(namespace, namespace_of(key)))
        .cloned(),
    );
  }
  objects
}

#[cfg(test)]
mod tests {
  use super::*;

  fn workload(annotations: &[(&str, &str)]) -> WorkloadMeta {
    WorkloadMeta {
      kind: OwnerKind::Deployment,
      namespace: "apps".to_string(),
      name: "app".to_string(),
      uid: "uid-app".to_string(),
      created: None,
      deleting: false,
      annotations: annotations
        .iter()
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect(),
    }
  }

  /// A time of the API server, in seconds after a fixed time.
  fn at(seconds: i64) -> Option<chrono::DateTime<chrono::Utc>> {
    chrono::DateTime::from_timestamp(1_800_000_000 + seconds, 0)
  }

  /// What `workload` declares: one spec of a Secret in its
  /// annotation, and the time when the cluster made it.
  fn declarer(
    kind: OwnerKind,
    name: &str,
    created: Option<chrono::DateTime<chrono::Utc>>,
    spec: &str,
  ) -> (Workload, Declaration) {
    let declared = read(&WorkloadMeta {
      created,
      ..workload_of(kind, name, &[(ENVIRONMENTS, spec)])
    });
    let declaration = declared.declarations[0].clone();
    (declared, declaration)
  }

  /// The names of the workloads in the result of [choose].
  fn chosen_by(
    declaring: &[(Workload, Declaration)],
    incumbent: Option<&Incumbent>,
  ) -> Option<String> {
    choose(declaring, incumbent).map(|(workload, declaration)| {
      format!("{} {}", workload.owner.name, declaration.spec)
    })
  }

  /// Of workloads that declare one object with different specs, a
  /// workload that comes later does not get the object: the spec of
  /// the object stays while a workload declares it. Without such a
  /// workload, the oldest workload gives the spec, and the smaller
  /// id if the times are the same. The name and the type of a
  /// workload (the sequence of the keys) do not change the result.
  #[test]
  fn a_later_workload_does_not_get_the_object_of_a_different_one() {
    let app = declarer(
      OwnerKind::Deployment,
      "app",
      at(0),
      "app/prod|secret=app",
    );
    let twin = declarer(
      OwnerKind::Deployment,
      "twin",
      at(60),
      " app/prod | secret = app ",
    );
    // A later workload, with a key before the key of `app`.
    let rival = declarer(
      OwnerKind::CronJob,
      "a-rival",
      at(120),
      "other/env|secret=app",
    );
    let key_of =
      |kind, name| workload_key(&workload_of(kind, name, &[]));
    assert!(
      key_of(OwnerKind::CronJob, "a-rival")
        < key_of(OwnerKind::Deployment, "app")
    );
    let prod = "app/prod|secret=app|kind=kubernetes|namespace=apps";
    let other = "other/env|secret=app|kind=kubernetes|namespace=apps";
    // In the sequence of the keys of WORKLOADS.
    let declaring = [rival.clone(), app.clone(), twin.clone()];
    let incumbent = Incumbent::of(&app.1);
    assert_eq!(
      chosen_by(&declaring, Some(&incumbent)),
      Some(format!("app {prod}"))
    );
    // Without a spec from before (a new Periphery), the oldest
    // workload gives the spec.
    assert_eq!(
      chosen_by(&declaring, None),
      Some(format!("app {prod}"))
    );
    // The spec stays while a workload declares it: here the newer
    // of its two workloads, after the older one went.
    assert_eq!(
      chosen_by(&[rival.clone(), twin.clone()], Some(&incumbent)),
      Some(format!("twin {prod}"))
    );
    // The spec of the object stays also against older workloads with
    // a different spec: here the spec of the rival, after the older
    // workloads changed theirs.
    let rivals = Incumbent::of(&rival.1);
    assert_eq!(
      chosen_by(&declaring, Some(&rivals)),
      Some(format!("a-rival {other}"))
    );
    // No workload declares the spec of the object any more: the
    // oldest workload gives the spec.
    let gone = Incumbent {
      spec: "gone/env|secret=app|kind=kubernetes|namespace=apps"
        .to_string(),
      filesystem: false,
    };
    assert_eq!(
      chosen_by(&declaring, Some(&gone)),
      Some(format!("app {prod}"))
    );
    // The same spec of a filesystem is a different spec.
    let as_files = Incumbent {
      filesystem: true,
      ..incumbent.clone()
    };
    assert_eq!(
      chosen_by(&[rival.clone(), twin.clone()], Some(&as_files)),
      Some(format!("twin {prod}"))
    );
    // The same time: the smaller id. No time: after each time.
    let first_id = declarer(
      OwnerKind::Deployment,
      "zz",
      at(0),
      "other/env|secret=app",
    );
    let unknown =
      declarer(OwnerKind::CronJob, "aa", None, "x/env|secret=app");
    assert_eq!(
      chosen_by(&[unknown.clone(), app.clone(), first_id], None),
      Some(format!("app {prod}"))
    );
    assert_eq!(
      chosen_by(&[unknown.clone(), rival.clone()], None),
      Some(format!("a-rival {other}"))
    );
    assert_eq!(chosen_by(&[], Some(&incumbent)), None);
  }

  /// The plans of the mounts of filesystem specs use one list of the
  /// filesystems of Core for a short time: a try of many specs that
  /// did not start asks Core one time, and not one time for each
  /// spec. A resync, and the end of that time, give a new list. An
  /// error is not kept.
  #[test]
  fn plans_share_one_list_of_the_filesystems() {
    let mut filesystems = Filesystems::default();
    let mut fetched = 0;
    let start = Instant::now();
    let mut get = |filesystems: &mut Filesystems, at, resyncs| {
      filesystems
        .get(start + at, resyncs, || {
          fetched += 1;
          Ok(Vec::new())
        })
        .unwrap()
    };
    let first = get(&mut filesystems, Duration::ZERO, 0);
    for at in [1, 2, 4] {
      let again = get(&mut filesystems, Duration::from_secs(at), 0);
      assert!(Arc::ptr_eq(&first, &again), "{at}");
    }
    // A resync: the access of the device possibly changed.
    let after_resync =
      get(&mut filesystems, Duration::from_secs(4), 1);
    assert!(!Arc::ptr_eq(&first, &after_resync));
    // The time of the list is over.
    let later = get(
      &mut filesystems,
      Duration::from_secs(4) + FILESYSTEMS_FOR,
      1,
    );
    assert!(!Arc::ptr_eq(&after_resync, &later));
    drop(get);
    assert_eq!(fetched, 3);
    // An error of Core is not kept.
    let mut failing = Filesystems::default();
    assert!(
      failing
        .get(start, 0, || Err(anyhow!("Core is unreachable")))
        .is_err()
    );
    assert!(failing.get(start, 0, || Ok(Vec::new())).is_ok());
  }

  /// After a watch that the API server ended, the next watch starts
  /// from the last version of that watch, with no list. A version
  /// that the API server does not have any more gives a list, and
  /// then a watch from the version of the list. A watch from the
  /// version before it that the API server rejects also gives a
  /// list.
  #[tokio::test]
  async fn a_watch_starts_where_the_watch_before_it_stopped() {
    let leak = |text: String| -> &'static str {
      Box::leak(text.into_boxed_str())
    };
    let list = |version: &str| {
      leak(
        serde_json::json!({
          "metadata": { "resourceVersion": version, "continue": "" },
          "items": [],
        })
        .to_string(),
      )
    };
    let bookmark = leak(format!(
      "{}\n",
      serde_json::json!({ "type": "BOOKMARK", "object": { "metadata": { "resourceVersion": "30" } } })
    ));
    let expired = leak(format!(
      "{}\n",
      serde_json::json!({ "type": "ERROR", "object": { "kind": "Status", "code": 410, "message": "too old resource version: 30 (45)" } })
    ));
    let (api, mut seen) = crate::hooks::testing::serve(vec![
      (200, list("11")),
      (200, bookmark),
      // A watch that ends with no event.
      (200, ""),
      (200, expired),
      (200, list("50")),
      (200, ""),
      (403, r#"{"kind":"Status","code":403}"#),
      (200, list("70")),
      (200, ""),
    ])
    .await;
    let dir = crate::tests::util::TestDir::new("declared-watch");
    let token = dir.join("token");
    std::fs::write(&token, "sa-token\n").unwrap();
    let kubernetes: &'static Kubernetes = Box::leak(Box::new(
      Kubernetes::new(&api, token, None, None).unwrap(),
    ));
    static RESYNCED: Notify = Notify::const_new();
    // The type has no workload with annotations in the tests: the
    // lists settle no object.
    let task = tokio::spawn(watch(
      kubernetes,
      Some("watch-test".to_string()),
      OwnerKind::StatefulSet,
      &RESYNCED,
    ));
    let mut paths = Vec::new();
    for _ in 0..9 {
      paths
        .push(crate::hooks::testing::received(&mut seen).await.path);
    }
    task.abort();
    let base = "/apis/apps/v1/namespaces/watch-test/statefulsets";
    let watch = |version: &str| {
      format!(
        "{base}?watch=1&resourceVersion={version}&timeoutSeconds=300&allowWatchBookmarks=true"
      )
    };
    assert_eq!(
      paths,
      [
        format!("{base}?limit=100"),
        watch("11"),
        watch("30"),
        watch("30"),
        format!("{base}?limit=100"),
        watch("50"),
        watch("50"),
        format!("{base}?limit=100"),
        watch("70"),
      ]
    );
  }

  /// The try of the mounts that did not start, and of the mounts that
  /// gave up: the objects of its namespace, each one time, in the
  /// sequence of the keys.
  #[test]
  fn a_try_examines_the_mounts_that_did_not_start_or_gave_up() {
    let key = |namespace, name| {
      object_key(ObjectKind::Secret, namespace, name)
    };
    let unresolved = HashSet::from([
      key("apps", "late"),
      key("other", "far"),
      key("apps", "both"),
    ]);
    let ended = [key("apps", "theirs"), key("apps", "both")];
    assert_eq!(
      retried_of(Some("apps"), &unresolved, &ended),
      [
        key("apps", "both"),
        key("apps", "late"),
        key("apps", "theirs")
      ]
    );
    assert_eq!(
      retried_of(None, &unresolved, &ended),
      [
        key("apps", "both"),
        key("apps", "late"),
        key("apps", "theirs"),
        key("other", "far"),
      ]
    );
    assert!(
      retried_of(Some("empty"), &unresolved, &ended).is_empty()
    );
  }

  /// A workload with `count` Secrets of one environment in its
  /// annotation, `prefix0` to `prefix<count - 1>`, in `namespace`.
  fn many(
    namespace: &str,
    name: &str,
    prefix: &str,
    count: usize,
  ) -> WorkloadMeta {
    let specs = (0..count)
      .map(|index| format!("app/prod|secret={prefix}{index}"))
      .collect::<Vec<_>>()
      .join("; ");
    WorkloadMeta {
      namespace: namespace.to_string(),
      name: name.to_string(),
      uid: format!("uid-{namespace}-{name}"),
      ..workload(&[(ENVIRONMENTS, &specs)])
    }
  }

  /// A workload gives [MAX_WORKLOAD_SPECS] specs at most: Periphery
  /// uses the first ones, those of the environments first, and the
  /// others are a problem of the workload.
  #[test]
  fn a_workload_gives_its_specs_to_a_limit() {
    assert_eq!(MAX_WORKLOAD_SPECS, 64);
    let mut meta = many("apps", "app", "s", MAX_WORKLOAD_SPECS + 4);
    meta.annotations.insert(
      FILESYSTEMS.to_string(),
      "app-config|configmap=late".to_string(),
    );
    let declared = read(&meta);
    assert_eq!(declared.declarations.len(), MAX_WORKLOAD_SPECS);
    assert_eq!(declared.declarations[63].object, "Secret apps/s63");
    assert_eq!(
      declared.problems,
      [
        "the annotations give 69 specs, and a workload gives 64 at most: Periphery does not use the last 5 of them"
      ]
    );
    // At the limit: no problem.
    let declared =
      read(&many("apps", "app", "s", MAX_WORKLOAD_SPECS));
    assert_eq!(declared.declarations.len(), MAX_WORKLOAD_SPECS);
    assert!(declared.problems.is_empty(), "{:?}", declared.problems);
  }

  /// A sync interval of a workload is never shorter than
  /// `default_sync_interval`: the spec gets that time, and the shorter
  /// time is a problem of the workload. A longer time stays. A time of
  /// zero is an error of the spec, as for a mount of the
  /// configuration.
  #[test]
  fn a_sync_interval_of_a_workload_is_not_shorter_than_the_setting() {
    let floor = crate::options::default_sync_interval().as_secs();
    assert!(floor > 1, "{floor}");
    for name in ["sync", "interval"] {
      let short = declaration(
        "apps",
        false,
        &format!("app/prod|secret=app|{name}=1s"),
      )
      .unwrap();
      // The options have the sequence of their names.
      let want = if name == "sync" {
        format!(
          "app/prod|secret=app|sync={floor}s|kind=kubernetes|namespace=apps"
        )
      } else {
        format!(
          "app/prod|interval={floor}s|secret=app|kind=kubernetes|namespace=apps"
        )
      };
      assert_eq!(short.spec, want);
      assert_eq!(
        short.floored.as_deref(),
        Some(
          format!(
            "the spec of app/prod gives {name}=1s, and Periphery syncs it each {floor}s: a workload cannot give a time shorter than default_sync_interval"
          )
          .as_str()
        )
      );
    }
    // Two workloads with different short times declare one Secret.
    assert_eq!(
      declaration("apps", false, "app/prod|secret=app|sync=1s")
        .unwrap()
        .spec,
      declaration("apps", false, "app/prod|secret=app|sync=2s")
        .unwrap()
        .spec
    );
    let long = declaration(
      "apps",
      true,
      &format!("certs|secret=tls|sync={}s", floor + 1),
    )
    .unwrap();
    assert!(long.spec.contains(&format!("|sync={}s|", floor + 1)));
    assert_eq!(long.floored, None);
    let zero =
      declaration("apps", false, "app/prod|secret=app|sync=0")
        .unwrap_err();
    assert!(zero.contains("the minimum is one second"), "{zero}");
    // The workload uses the spec, and tells the problem.
    let declared = read(&workload(&[(
      ENVIRONMENTS,
      "app/prod|secret=app|sync=10s",
    )]));
    assert_eq!(declared.declarations.len(), 1);
    assert_eq!(declared.problems.len(), 1);
    assert!(
      declared.problems[0].starts_with(
        "cicada.moghtech.com/environments: the spec of app/prod gives sync=10s"
      ),
      "{:?}",
      declared.problems
    );
  }

  /// The workloads of a namespace declare [MAX_NAMESPACE_OBJECTS]
  /// objects at most. An object of a different workload takes no
  /// more room. The objects that a workload declared before get the
  /// room before its new objects. A spec with no room is a problem of
  /// its workload. The objects of a different namespace do not count.
  #[test]
  fn a_namespace_gives_its_objects_to_a_limit() {
    assert_eq!(MAX_NAMESPACE_OBJECTS, 256);
    let mut full = read(&many("apps", "full", "o", 1));
    full.declarations = (0..MAX_NAMESPACE_OBJECTS - 2)
      .map(|index| {
        declaration(
          "apps",
          false,
          &format!("app/prod|secret=o{index}"),
        )
        .unwrap()
      })
      .collect();
    let mut elsewhere = read(&many("other", "far", "o", 1));
    elsewhere.declarations = (1000..1100)
      .map(|index| {
        declaration(
          "other",
          false,
          &format!("app/prod|secret=o{index}"),
        )
        .unwrap()
      })
      .collect();
    let mut known = BTreeMap::new();
    known.insert("apps/deployment/full".to_string(), full);
    known.insert("other/deployment/far".to_string(), elsewhere);
    let names = |workload: &Workload| {
      workload
        .declarations
        .iter()
        .map(|declaration| declaration.object.clone())
        .collect::<Vec<_>>()
    };

    // Two objects of `full`, and four new objects: room for two.
    let mut new = read(&workload(&[(
      ENVIRONMENTS,
      "app/prod|secret=n1; app/prod|secret=o0; app/prod|secret=n2; app/prod|secret=n3; app/prod|secret=o1; app/prod|secret=n4",
    )]));
    assert!(cap_namespace(&mut new, &known, "apps/deployment/app"));
    assert_eq!(
      names(&new),
      [
        "Secret apps/n1",
        "Secret apps/o0",
        "Secret apps/n2",
        "Secret apps/o1"
      ]
    );
    assert_eq!(
      new.problems,
      [
        "the workloads of the namespace apps declare 256 objects, the most that Periphery serves in a namespace: Periphery does not use the specs of the Secret apps/n3, the Secret apps/n4"
      ]
    );

    // The workload declared `n3` before: `n3` keeps its room, and
    // `n1` and `n2` share the last one.
    let mut before =
      read(&workload(&[(ENVIRONMENTS, "app/prod|secret=n3")]));
    before.declarations[0] =
      declaration("apps", false, "app/prod|secret=n3").unwrap();
    known.insert("apps/deployment/app".to_string(), before);
    let mut again = read(&workload(&[(
      ENVIRONMENTS,
      "app/prod|secret=n1; app/prod|secret=n2; app/prod|secret=n3",
    )]));
    assert!(cap_namespace(&mut again, &known, "apps/deployment/app"));
    assert_eq!(names(&again), ["Secret apps/n1", "Secret apps/n3"]);
    assert!(again.problems[0].ends_with("the Secret apps/n2"));

    // With room, nothing changes.
    known.remove("apps/deployment/full");
    let mut room = read(&workload(&[(
      ENVIRONMENTS,
      "app/prod|secret=n1; app/prod|secret=n2",
    )]));
    assert!(!cap_namespace(&mut room, &known, "apps/deployment/app"));
    assert_eq!(names(&room).len(), 2);
    assert!(room.problems.is_empty());
  }

  /// A workload that had no room in its namespace gets it when room
  /// comes: here, when a different workload goes. The result of the
  /// change has its objects, for the settles.
  #[test]
  fn room_that_comes_goes_to_the_workloads_that_waited() {
    let namespace = "room-test";
    let full_key = format!("{namespace}/deployment/full");
    // `full` takes each place of the namespace.
    let mut full = read(&many(namespace, "full", "f", 1));
    full.declarations = (0..MAX_NAMESPACE_OBJECTS)
      .map(|index| {
        declaration(
          namespace,
          false,
          &format!("app/prod|secret=f{index}"),
        )
        .unwrap()
      })
      .collect();
    lock(&WORKLOADS).insert(full_key.clone(), full);
    let waits = many(namespace, "waits", "w", 2);
    let waits_key = workload_key(&waits);
    record(waits);
    let recorded = lock(&WORKLOADS).get(&waits_key).cloned().unwrap();
    assert!(recorded.capped);
    assert!(recorded.declarations.is_empty());
    assert_eq!(recorded.problems.len(), 1);

    // `full` goes: `waits` gets its two objects.
    let changed = unrecord(&full_key, false);
    let recorded = lock(&WORKLOADS).get(&waits_key).cloned().unwrap();
    assert!(!recorded.capped);
    assert_eq!(recorded.declarations.len(), 2);
    assert!(recorded.problems.is_empty());
    for name in ["w0", "w1"] {
      assert!(
        changed.contains(&object_key(
          ObjectKind::Secret,
          namespace,
          name
        )),
        "{changed:?}"
      );
    }
    assert!(!lock(&TOLD).contains_key(&waits_key));
    unrecord(&waits_key, false);
  }

  /// A workload that does not declare an object any more, and that is
  /// still in the cluster, puts the object into [DROPPED]: the settle
  /// deletes it if no other workload declares it. A workload that was
  /// deleted, or that is in its deletion, does not: Kubernetes decides
  /// for its objects. A type that Periphery cannot read any more puts
  /// the objects of its workloads into [DROPPED] too.
  #[test]
  fn a_declaration_that_goes_marks_its_object_for_the_delete() {
    let namespace = "drop-test";
    let key =
      |name: &str| object_key(ObjectKind::Secret, namespace, name);
    let both = WorkloadMeta {
      namespace: namespace.to_string(),
      uid: "uid-drop-web".to_string(),
      name: "web".to_string(),
      ..workload(&[(
        ENVIRONMENTS,
        "app/prod|secret=one; app/prod|secret=two",
      )])
    };
    let web = workload_key(&both);
    record(both.clone());
    assert!(!lock(&DROPPED).contains(&key("one")));
    // `two` goes from the annotation.
    let one = WorkloadMeta {
      annotations: HashMap::from([(
        ENVIRONMENTS.to_string(),
        "app/prod|secret=one".to_string(),
      )]),
      ..both.clone()
    };
    let changed = record(one.clone());
    assert!(changed.contains(&key("two")), "{changed:?}");
    assert!(lock(&DROPPED).contains(&key("two")));
    assert!(!lock(&DROPPED).contains(&key("one")));
    // In its deletion, the workload drops `one`: no mark.
    let deleting = WorkloadMeta {
      deleting: true,
      annotations: HashMap::new(),
      ..one.clone()
    };
    record(deleting);
    assert!(!lock(&DROPPED).contains(&key("one")));
    assert!(!lock(&WORKLOADS).contains_key(&web));
    // A workload that is deleted: no mark.
    record(one.clone());
    unrecord(&web, false);
    assert!(!lock(&DROPPED).contains(&key("one")));
    // A type that Periphery cannot read any more: a mark.
    record(one);
    unrecord(&web, true);
    assert!(lock(&DROPPED).contains(&key("one")));
    let mut dropped = lock(&DROPPED);
    dropped.remove(&key("one"));
    dropped.remove(&key("two"));
  }

  /// The object of a key, for a delete.
  #[test]
  fn the_key_of_a_mount_names_its_object() {
    let target =
      target_of(&object_key(ObjectKind::ConfigMap, "apps", "conf"))
        .unwrap();
    assert_eq!(target.to_string(), "ConfigMap apps/conf");
    assert_eq!(
      target_of(&object_key(ObjectKind::Secret, "apps", "a.b"))
        .unwrap()
        .to_string(),
      "Secret apps/a.b"
    );
    for key in
      ["swarm:dir:app", "kubernetes:pod:apps/x", "kubernetes:"]
    {
      assert!(target_of(key).is_none(), "{key}");
    }
  }

  /// A list settles each object one time. An object of a workload
  /// that the list changed is settled as after an event, and the
  /// first list of the task settles it again: before that list, a
  /// settle did not know the workloads of the type. The other
  /// objects are settled as after a list.
  #[test]
  fn the_first_list_settles_the_objects_of_its_workloads_again() {
    let changed = BTreeSet::from(["b".to_string(), "a".to_string()]);
    let examined = ["c".to_string(), "a".to_string()];
    assert_eq!(
      settles(&changed, &examined, true),
      [
        ("a".to_string(), Cause::Event, true),
        ("b".to_string(), Cause::Event, true),
        ("c".to_string(), Cause::List, false),
      ]
    );
    assert_eq!(
      settles(&changed, &examined, false),
      [
        ("a".to_string(), Cause::Event, false),
        ("b".to_string(), Cause::Event, false),
        ("c".to_string(), Cause::List, false),
      ]
    );
  }

  /// The setting gives namespaces, or `*` for all of them. An entry
  /// that is not the name of a namespace stops the start.
  #[test]
  fn the_setting_gives_the_namespaces() {
    let of = |entries: &[&str]| {
      namespaces_of(
        &entries.iter().map(|e| e.to_string()).collect::<Vec<_>>(),
      )
    };
    assert_eq!(of(&[]).unwrap(), []);
    assert_eq!(of(&[" ", ""]).unwrap(), []);
    assert_eq!(
      of(&["apps", " team-a ", "apps"]).unwrap(),
      [Some("apps".to_string()), Some("team-a".to_string())]
    );
    assert_eq!(of(&["apps", "*"]).unwrap(), [None]);
    for entry in ["Apps", "a/b", "team_a", "*.apps"] {
      let error = format!("{:#}", of(&[entry]).unwrap_err());
      assert!(error.contains("kubernetes_discover"), "{error}");
    }
  }

  /// The ready marker waits for the first list of each type of
  /// workload with a necessary rule, in each namespace of the
  /// setting: three types, and not the CronJobs and the Jobs.
  #[test]
  fn the_ready_marker_waits_for_the_lists_of_the_necessary_types() {
    let of = |entries: &[&str]| {
      first_lists_of(
        &namespaces_of(
          &entries.iter().map(|e| e.to_string()).collect::<Vec<_>>(),
        )
        .unwrap(),
      )
    };
    assert_eq!(of(&[]), 0);
    assert_eq!(of(&["apps"]), 3);
    assert_eq!(of(&["apps", "team-a"]), 6);
    assert_eq!(of(&["apps", "*"]), 3);
  }

  /// The annotations of a workload are mount specs. Each spec is one
  /// object in the namespace of the workload, and Periphery reads
  /// the spec as a `kind=kubernetes` mount spec of its
  /// configuration.
  #[test]
  fn the_annotations_of_a_workload_are_mount_specs() {
    let declared = read(&workload(&[
      (
        ENVIRONMENTS,
        "app/prod|secret=app; base,shared | sync = 1h\nother",
      ),
      (
        FILESYSTEMS,
        "app-config| env=app/prod |configmap=app-config;certs|secret=tls|remote=prod",
      ),
      (RESTART, " True "),
    ]));
    assert_eq!(declared.problems, Vec::<String>::new());
    assert_eq!(declared.restart, Some(restart::Tuning::default()));
    assert_eq!(
      declared.owner,
      Owner {
        kind: OwnerKind::Deployment,
        name: "app".to_string(),
        uid: "uid-app".to_string(),
      }
    );
    assert_eq!(
      declared
        .declarations
        .iter()
        .map(|declaration| (
          declaration.key.as_str(),
          declaration.object.as_str(),
          declaration.spec.as_str()
        ))
        .collect::<Vec<_>>(),
      [
        (
          "kubernetes:secret:apps/app",
          "Secret apps/app",
          "app/prod|secret=app|kind=kubernetes|namespace=apps"
        ),
        // The name of a Secret without `secret=` comes from its
        // environments.
        (
          "kubernetes:secret:apps/base-shared",
          "Secret apps/base-shared",
          "base,shared|sync=1h|kind=kubernetes|namespace=apps"
        ),
        (
          "kubernetes:secret:apps/other",
          "Secret apps/other",
          "other|kind=kubernetes|namespace=apps"
        ),
        (
          "kubernetes:configmap:apps/app-config",
          "ConfigMap apps/app-config",
          "app-config|configmap=app-config|env=app/prod|kind=kubernetes|namespace=apps"
        ),
        (
          "kubernetes:secret:apps/tls",
          "Secret apps/tls",
          "certs|remote=prod|secret=tls|kind=kubernetes|namespace=apps"
        ),
      ]
    );
    // Core gets the mount of a filesystem while it did not start.
    let wanted = declared.declarations[3].wanted.as_ref().unwrap();
    assert_eq!(wanted.filesystem.as_deref(), Some("app-config"));
    assert_eq!(wanted.environments, ["app/prod"]);
    assert_eq!(wanted.kind, MountKind::KubernetesConfigMap);
    assert_eq!(wanted.mountpoint, "apps/app-config");
    assert!(declared.declarations[0].wanted.is_none());
    assert_eq!(namespace_of(&declared.declarations[0].key), "apps");

    // A workload with no annotation declares no object.
    let bare = read(&workload(&[("note", "x")]));
    assert!(bare.declarations.is_empty() && bare.problems.is_empty());
    assert_eq!(bare.restart, None);
  }

  /// A workload cannot give the namespace or the type of the mount,
  /// and a filesystem spec must give the name of its object. A spec
  /// that is not correct does not stop the other specs. The message
  /// of an option that is not known does not contain its value.
  #[test]
  fn specs_that_are_not_correct_are_not_used() {
    for (annotation, spec, want) in [
      (
        ENVIRONMENTS,
        "app/prod|namespace=kube-system",
        "('namespace')",
      ),
      (ENVIRONMENTS, "app/prod|kind=dir", "('kind')"),
      (ENVIRONMENTS, "app/prod|local=/etc", "('local')"),
      (ENVIRONMENTS, "|secret=app", "gives no environment"),
      (
        ENVIRONMENTS,
        "app/prod|secret=Not_A_Name",
        "secret=Not_A_Name",
      ),
      (FILESYSTEMS, "app-config", "gives no object"),
      (
        FILESYSTEMS,
        "app-config|secret=a|configmap=b",
        "a spec is one object",
      ),
      (FILESYSTEMS, "app-config|configmap=A", "lowercase DNS"),
      (FILESYSTEMS, "app-config|configmap=a|rw=true", "('rw')"),
      (FILESYSTEMS, "app-config|configmap=a|ns=other", "('ns')"),
      (
        ENVIRONMENTS,
        "app/prod|secret=a|secret=b",
        "the option 'secret' two times",
      ),
      (ENVIRONMENTS, "app\u{1b}[0m", "control character"),
    ] {
      let declared = read(&workload(&[(annotation, spec)]));
      assert!(declared.declarations.is_empty(), "{spec}");
      assert_eq!(declared.problems.len(), 1, "{spec}");
      assert!(
        declared.problems[0].starts_with(annotation)
          && declared.problems[0].contains(want),
        "{spec}: {:?}",
        declared.problems
      );
    }
    let declared = read(&workload(&[
      (
        ENVIRONMENTS,
        "app/prod|secret=app; app/prod|Bearer s3cr3t=; other|secret=app",
      ),
      (RESTART, "yes"),
    ]));
    assert_eq!(declared.declarations.len(), 1);
    assert_eq!(declared.problems.len(), 3);
    assert_eq!(declared.restart, None);
    assert!(
      !declared.problems.join(" ").contains("s3cr3t"),
      "{:?}",
      declared.problems
    );
    assert!(
      declared.problems[1]
        .contains("two specs give the Secret apps/app")
    );
    assert!(declared.problems[2].contains("\"true\" or \"false\""));
  }

  /// A workload can give each option of a `kind=kubernetes` mount
  /// spec that has an effect on an object. It cannot give the
  /// namespace and the type of the mount: the mount gets these two
  /// from the workload. The options for files have no effect on an
  /// object.
  #[test]
  fn a_workload_can_give_each_option_of_an_object() {
    // The namespace of the workload, and `kind=kubernetes`.
    const FROM_WORKLOAD: &[&str] =
      &["namespace", "ns", "kind", "format", "type"];
    // A `kind=kubernetes` mount spec rejects these options, or they
    // do nothing: an object is not a file.
    const FOR_FILES: &[&str] = &[
      "local", "mount", "rw", "uid", "gid", "mode", "perm", "allow",
      "clear",
    ];
    for (gives, takes) in [
      (
        ENVIRONMENT_OPTIONS,
        crate::options::ENVIRONMENT_KUBERNETES_PARAMS,
      ),
      (
        FILESYSTEM_OPTIONS,
        crate::options::FILESYSTEM_KUBERNETES_PARAMS,
      ),
    ] {
      let mut gives = gives.to_vec();
      let mut expected = takes
        .iter()
        .copied()
        .filter(|name| {
          !FROM_WORKLOAD.contains(name) && !FOR_FILES.contains(name)
        })
        .collect::<Vec<_>>();
      gives.sort_unstable();
      expected.sort_unstable();
      assert_eq!(gives, expected);
    }
    // The mount spec of the object has the options of the workload.
    let typed = declaration(
      "apps",
      false,
      "auth|secret=auth|secret_type=kubernetes.io/basic-auth|transport=http",
    )
    .unwrap();
    assert_eq!(
      typed.spec,
      "auth|secret=auth|secret_type=kubernetes.io/basic-auth|transport=http|kind=kubernetes|namespace=apps"
    );
    let files = declaration(
      "apps",
      true,
      "certs|secret=tls|secret_type=kubernetes.io/tls|interpolated=false|sync=1h",
    )
    .unwrap();
    assert_eq!(
      files.spec,
      "certs|interpolated=false|secret=tls|secret_type=kubernetes.io/tls|sync=1h|kind=kubernetes|namespace=apps"
    );
    // A workload can select the secrets of its Secret.
    let selected = declaration(
      "apps",
      false,
      "app/prod|secret=db|keys=DB_PASSWORD,DB_USER",
    )
    .unwrap();
    assert_eq!(
      selected.spec,
      "app/prod|keys=DB_PASSWORD,DB_USER|secret=db|kind=kubernetes|namespace=apps"
    );
    assert_eq!(selected.object, "Secret apps/db");
    // The second spelling of the option, and a different sequence
    // of the names. The same secrets are the same spec: two
    // workloads can then declare one Secret.
    let one = declaration(
      "apps",
      false,
      "app/prod|secret=db|key=DB_PASSWORD",
    )
    .unwrap();
    assert_eq!(
      one.spec,
      "app/prod|keys=DB_PASSWORD|secret=db|kind=kubernetes|namespace=apps"
    );
    let again = declaration(
      "apps",
      false,
      "app/prod|secret=db|key= DB_USER ,DB_PASSWORD,DB_USER",
    )
    .unwrap();
    assert_eq!(again.spec, selected.spec);
    // The two spellings in one spec, and two names with one key.
    for (spec, why) in [
      (
        "app/prod|secret=db|keys=API_KEY|key=DB_PASSWORD",
        "keys= more than one time",
      ),
      ("app/prod|secret=db|keys=app/db,app_db", "get the same key"),
    ] {
      let problem = declaration("apps", false, spec).unwrap_err();
      assert!(problem.contains(why), "{spec}: {problem}");
    }
    let no_names =
      declaration("apps", false, "app/prod|secret=db|keys=")
        .unwrap_err();
    assert!(no_names.contains("it gives no name"), "{no_names}");
    // `keys=` selects secrets of an environment. A filesystem spec
    // selects its files with `remote=`.
    let for_files =
      declaration("apps", true, "certs|secret=tls|keys=tls.crt")
        .unwrap_err();
    assert!(
      for_files.contains("an option that a workload cannot give"),
      "{for_files}"
    );
  }

  fn workload_of(
    kind: OwnerKind,
    name: &str,
    annotations: &[(&str, &str)],
  ) -> WorkloadMeta {
    WorkloadMeta {
      kind,
      name: name.to_string(),
      uid: format!("uid-{name}"),
      ..workload(annotations)
    }
  }

  /// A CronJob and a Job declare objects as the other workloads do.
  /// They do not restart: the annotation for the restart has no
  /// effect on them. A value of that annotation that is not correct
  /// is a problem for each type of workload.
  #[test]
  fn a_cronjob_and_a_job_declare_objects_and_do_not_restart() {
    for kind in [OwnerKind::CronJob, OwnerKind::Job] {
      let meta = workload_of(
        kind,
        "report",
        &[
          (ENVIRONMENTS, "app/prod|secret=report"),
          (FILESYSTEMS, "app-config|configmap=report-config"),
          (RESTART, "true|debounce=30s"),
        ],
      );
      let declared = read(&meta);
      assert_eq!(declared.problems, Vec::<String>::new(), "{kind}");
      assert_eq!(declared.restart, None, "{kind}");
      assert_eq!(declared.owner.kind, kind);
      assert_eq!(
        declared
          .declarations
          .iter()
          .map(|declaration| declaration.object.as_str())
          .collect::<Vec<_>>(),
        ["Secret apps/report", "ConfigMap apps/report-config"]
      );
      assert_eq!(workload_key(&meta), format!("apps/{kind}/report"));

      let bad =
        read(&workload_of(kind, "report", &[(RESTART, "yes")]));
      assert_eq!(bad.problems.len(), 1, "{kind}");
      assert!(
        bad.problems[0].contains("\"true\" or \"false\""),
        "{:?}",
        bad.problems
      );
    }
    // A Deployment with the same annotations restarts.
    let deployment = read(&workload_of(
      OwnerKind::Deployment,
      "report",
      &[
        (ENVIRONMENTS, "app/prod|secret=report"),
        (RESTART, "true|debounce=30s"),
      ],
    ));
    assert_eq!(
      deployment.restart.and_then(|tuning| tuning.debounce),
      Some(Duration::from_secs(30))
    );
  }

  /// The options of a filesystem spec are examined when the
  /// annotation is read, as the options of an environment spec are.
  /// An error in them is a problem of the workload: the plan of the
  /// mount does not find it again at each list.
  #[test]
  fn an_error_in_the_options_of_a_spec_is_a_problem_of_the_workload()
  {
    for (spec, words) in [
      ("certs|secret=tls|sync=5min", "Invalid sync=5min"),
      (
        "certs|secret=tls|interpolated=flase",
        "Invalid interpolated=flase",
      ),
      (
        "certs|secret=tls|remote=a|path=b",
        "remote= and path= are two names",
      ),
      (
        "certs|configmap=conf|secret_type=x",
        "Invalid secret_type= with configmap=",
      ),
      ("certs|secret=tls|transport=htp", "Invalid transport=htp"),
      ("certs|secret=tls|sync=0", "the minimum is one second"),
    ] {
      let problem = declaration("apps", true, spec).unwrap_err();
      assert!(problem.contains(words), "{spec}: {problem}");
    }
    for (spec, words) in [
      ("app/prod|secret=app|sync=5min", "Invalid sync=5min"),
      ("app/prod|secret=app|transport=htp", "Invalid transport=htp"),
      (
        "app/prod|secret=app|name=app",
        "secret= and name= are two names",
      ),
    ] {
      let problem = declaration("apps", false, spec).unwrap_err();
      assert!(problem.contains(words), "{spec}: {problem}");
    }
    // The name of the object is in the problem only when it reads as
    // one value.
    let problem =
      declaration("apps", true, "certs|secret=Tls x=tok3n")
        .unwrap_err();
    assert!(
      problem.contains("gives the name \"<not shown: ")
        && !problem.contains("tok3n"),
      "{problem}"
    );
    // The source of a spec is examined before each message that has
    // it, and a name of `keys=` after the names are sorted.
    for (filesystem, spec, words) in [
      (
        true,
        "app-config,configmap=app-config,token=tok3n",
        "the text before its first '|' has 'configmap=' in it",
      ),
      (
        false,
        "app/prod,secret=app,token=tok3n",
        "the text before its first '|' has 'secret=' in it",
      ),
      (
        false,
        "app/prod,secret=app,token=tok3n|bogus=1",
        "the text before its first '|' has 'secret=' in it",
      ),
      (false, "token=tok3n", "no environment has '=' in its name"),
      // The text after a `;` in the annotation is a spec.
      (
        true,
        "token=tok3n",
        "the spec of <not shown: 11 characters> gives no object",
      ),
      (
        true,
        "uid=1000",
        "the text before its first '|' has 'uid=' in it",
      ),
      (
        false,
        "certs/prod|secret=web-tls|keys=tls.crt,tls.key,secret_type=kubernetes.io/tls",
        "Invalid spec parameter keys= | its value has 'secret_type=' in it",
      ),
    ] {
      let problem =
        declaration("apps", filesystem, spec).unwrap_err();
      assert!(
        problem.contains(words) && !problem.contains("tok3n"),
        "{spec}: {problem}"
      );
    }
    // The name of a filesystem can have `=` and a space.
    assert!(
      declaration("apps", true, "Grafana (env=prod)|secret=grafana")
        .is_ok()
    );
    // Correct options, and a filesystem that Core lists at the plan
    // of the mount: a declaration.
    assert!(
      declaration(
        "apps",
        true,
        "certs|secret=tls|sync=5m|remote=conf"
      )
      .is_ok()
    );
  }

  /// One task of a namespace tries the mounts again that did not
  /// start, for the objects of all the types of workload. Each other
  /// task examines only the objects of its type.
  #[test]
  fn one_task_tries_the_objects_of_all_types_again() {
    let mut known = BTreeMap::new();
    for (kind, name, spec) in [
      (OwnerKind::Deployment, "app", "app/prod|secret=app"),
      (OwnerKind::CronJob, "report", "app/prod|secret=report"),
      (OwnerKind::Job, "migrate", "app/prod|secret=migrate"),
    ] {
      let meta = workload_of(kind, name, &[(ENVIRONMENTS, spec)]);
      known.insert(workload_key(&meta), read(&meta));
    }
    let key = |namespace: &str, name: &str| {
      object_key(ObjectKind::Secret, namespace, name)
    };
    // The mount of the Secret of the CronJob did not start. The
    // same is true for one object in a different namespace.
    let unresolved =
      HashSet::from([key("apps", "report"), key("other", "late")]);
    let examined = |kind: OwnerKind, namespace: Option<&str>| {
      let mut objects =
        super::examined(kind, namespace, &known, &unresolved)
          .into_iter()
          .collect::<Vec<_>>();
      objects.sort();
      objects
    };
    assert_eq!(RETRIES_UNRESOLVED, OwnerKind::Deployment);
    assert_eq!(
      examined(OwnerKind::Deployment, Some("apps")),
      [key("apps", "app"), key("apps", "report")]
    );
    assert_eq!(
      examined(OwnerKind::CronJob, Some("apps")),
      [key("apps", "report")]
    );
    assert_eq!(
      examined(OwnerKind::Job, Some("apps")),
      [key("apps", "migrate")]
    );
    assert_eq!(
      examined(OwnerKind::StatefulSet, Some("apps")),
      Vec::<String>::new()
    );
    // The task for all namespaces, and the task of a namespace with
    // no workload that this Periphery knows.
    assert_eq!(
      examined(OwnerKind::Deployment, None),
      [
        key("apps", "app"),
        key("apps", "report"),
        key("other", "late")
      ]
    );
    assert_eq!(
      examined(OwnerKind::Deployment, Some("other")),
      [key("other", "late")]
    );
    assert_eq!(
      examined(OwnerKind::Job, Some("other")),
      Vec::<String>::new()
    );
  }

  /// The rule for the CronJobs and the Jobs is optional in the Role.
  /// The first rejected lists get a new try after a short wait: the
  /// Role possibly changes at that time. After three rejected lists
  /// in sequence, Periphery tells one time that it does not read the
  /// annotations of the type. It forgets the workloads of the type,
  /// and tries again after 5 minutes. When the API gives the list,
  /// one line tells this.
  #[test]
  fn a_type_with_no_rule_in_the_role_is_told_one_time() {
    let forbidden = crate::kubernetes::rejected(403);
    let failed = crate::kubernetes::rejected(500);
    let mut follow = Follow::new(OwnerKind::Job, Some("apps"));
    let fast = |seconds: u64| Stopped {
      pause: Duration::from_secs(seconds),
      told: None,
      forget: false,
      refused: None,
    };
    let waits = Stopped {
      pause: RETRY_NOT_PERMITTED,
      told: None,
      forget: true,
      refused: None,
    };
    assert_eq!(NOT_PERMITTED_AFTER, 3);
    assert_eq!(RETRY_NOT_PERMITTED, Duration::from_secs(300));
    assert_eq!(follow.stopped(&forbidden, true), fast(1));
    assert_eq!(follow.stopped(&forbidden, true), fast(2));

    let third = follow.stopped(&forbidden, true);
    assert_eq!((third.pause, third.forget), (waits.pause, true));
    let Some(Told::Info(line)) = &third.told else {
      panic!("{third:?}");
    };
    assert!(
      line.starts_with(
        "Periphery does not read the annotations of the jobs in apps: its Role has no rule for them, and the rule is optional | Periphery tries again after 5 minutes | "
      ) && line.contains("403 Forbidden"),
      "{line}"
    );
    // Each subsequent rejected list: no line, and the same wait.
    for _ in 0..3 {
      assert_eq!(follow.stopped(&forbidden, true), waits);
    }

    // The Role gets the rule.
    let reads = "Periphery reads the annotations of the jobs in apps: its Role has the rule for them";
    assert_eq!(follow.listed().as_deref(), Some(reads));
    assert_eq!(follow.listed(), None);
    assert_eq!(follow.watched(), None);

    // Two rejected lists, and then a list that the API gives: no
    // line, and the count starts again.
    assert_eq!(follow.stopped(&forbidden, true), fast(1));
    assert_eq!(follow.stopped(&forbidden, true), fast(2));
    assert_eq!(follow.listed(), None);
    assert_eq!(follow.stopped(&forbidden, true), fast(1));
    // A different error also starts the count again.
    assert!(matches!(
      follow.stopped(&failed, true).told,
      Some(Told::Warning(_))
    ));
    assert_eq!(follow.stopped(&forbidden, true), fast(1));
    assert_eq!(follow.stopped(&forbidden, true), fast(2));
    let told = follow.stopped(&forbidden, true);
    assert!(matches!(told.told, Some(Told::Info(_))), "{told:?}");

    // After Periphery told that the Role has no rule, a different
    // error does not hide the line of the list that the API gives.
    assert!(matches!(
      follow.stopped(&failed, true).told,
      Some(Told::Warning(_))
    ));
    assert_eq!(follow.listed().as_deref(), Some(reads));
    assert_eq!(follow.listed(), None);
  }

  /// Each other error gets a warning one time, and a wait that
  /// increases to its limit:
  ///
  /// * An error of a type with a necessary rule.
  /// * A watch that the API rejects.
  /// * A list with a status that is not 403.
  #[test]
  fn an_error_of_a_list_or_a_watch_gets_a_warning_and_a_longer_wait()
  {
    let forbidden = crate::kubernetes::rejected(403);
    let mut follow = Follow::new(OwnerKind::Deployment, None);
    let first = follow.stopped(&forbidden, true);
    assert_eq!((first.pause, first.forget), (MIN_BACKOFF, false));
    let Some(Told::Warning(line)) = &first.told else {
      panic!("{first:?}");
    };
    assert!(
      line.starts_with(
        "Failed to follow the deployments in all namespaces, trying again | "
      ) && line.contains("403 Forbidden"),
      "{line}"
    );
    // The rule for the Deployments is necessary: the refused marker
    // tells that the Role has no list of them, at each rejected list.
    let refused = |stopped: &Stopped| {
      stopped.refused.as_deref().is_some_and(|why| {
        why.starts_with(
          "Periphery cannot read the annotations of the deployments in all namespaces: its Role has no list of them | ",
        ) && why.contains("403 Forbidden")
      })
    };
    assert!(refused(&first), "{first:?}");
    let mut pauses = Vec::new();
    for _ in 0..6 {
      let again = follow.stopped(&forbidden, true);
      assert_eq!((&again.told, again.forget), (&None, false));
      assert!(refused(&again), "{again:?}");
      pauses.push(again.pause.as_secs());
    }
    assert_eq!(pauses, [2, 4, 8, 16, 30, 30]);
    // A different error is a new line, and no refusal: waiting can
    // help.
    let other =
      follow.stopped(&crate::kubernetes::rejected(500), true);
    assert!(matches!(other.told, Some(Told::Warning(_))));
    assert_eq!(other.refused, None);
    // A watch that the API rejects is no refusal: the list after it
    // tells.
    assert_eq!(follow.stopped(&forbidden, false).refused, None);
    // The rule for the Deployments is necessary: no line for it.
    assert_eq!(follow.listed(), None);

    // A watch that the API server ended with no error.
    assert_eq!(
      follow.watched().as_deref(),
      Some(
        "Periphery follows the deployments in all namespaces again"
      )
    );
    assert_eq!(follow.watched(), None);
    assert_eq!(follow.stopped(&forbidden, true).pause, MIN_BACKOFF);

    // A type with an optional rule: only a list with the status 403
    // tells that the Role has no rule.
    for (status, at_list) in
      [(403, false), (401, true), (404, true), (500, true)]
    {
      let error = crate::kubernetes::rejected(status);
      let mut follow = Follow::new(OwnerKind::CronJob, Some("apps"));
      for (pause, line) in [(1, true), (2, false), (4, false)] {
        let stopped = follow.stopped(&error, at_list);
        assert_eq!(stopped.pause.as_secs(), pause, "{status}");
        assert!(!stopped.forget, "{status}");
        assert_eq!(
          matches!(stopped.told, Some(Told::Warning(_))),
          line,
          "{status}: {:?}",
          stopped.told
        );
      }
      assert_eq!(follow.listed(), None, "{status}");
    }
  }

  /// A list makes the mounts the same as the workloads declare
  /// them. A workload of the type that is not in the list was
  /// deleted. The task examines each object of its workloads, and
  /// each mount in its scope. A mount possibly has a previous spec
  /// or previous owners, if an event stopped before its end. A mount
  /// that no workload declares is one of them.
  #[test]
  fn a_list_examines_the_objects_and_the_mounts_of_its_task() {
    let mut known = BTreeMap::new();
    for (kind, namespace, name) in [
      (OwnerKind::Deployment, "apps", "app"),
      (OwnerKind::Deployment, "apps", "old"),
      (OwnerKind::Job, "apps", "migrate"),
      (OwnerKind::Deployment, "other", "far"),
    ] {
      let spec = format!("app/prod|secret={name}");
      let meta = WorkloadMeta {
        namespace: namespace.to_string(),
        ..workload_of(kind, name, &[(ENVIRONMENTS, &spec)])
      };
      known.insert(workload_key(&meta), read(&meta));
    }
    let key =
      |name: &str| object_key(ObjectKind::Secret, "apps", name);
    let far = object_key(ObjectKind::Secret, "other", "far");
    let elsewhere = object_key(ObjectKind::Secret, "other", "stale");
    let keys = |keys: &[&str]| {
      keys
        .iter()
        .map(|key| key.to_string())
        .collect::<HashSet<_>>()
    };
    let none = HashSet::new();
    let mounts = [
      key("app"),
      key("old"),
      key("migrate"),
      far.clone(),
      // No workload declares these two mounts.
      key("stale"),
      elsewhere.clone(),
    ];

    // The list of the Deployments of one namespace has `app`, and
    // not `old`. The Deployment of the other namespace is not a
    // workload of this task.
    let present = keys(&["apps/deployment/app"]);
    assert_eq!(
      reconciled(
        OwnerKind::Deployment,
        Some("apps"),
        &present,
        &known,
        &none,
        &mounts
      ),
      Reconciled {
        deleted: vec!["apps/deployment/old".to_string()],
        objects: vec![
          key("app"),
          key("migrate"),
          key("old"),
          key("stale")
        ],
      }
    );
    // The task for all namespaces, with the same list.
    assert_eq!(
      reconciled(
        OwnerKind::Deployment,
        None,
        &present,
        &known,
        &none,
        &mounts
      ),
      Reconciled {
        deleted: vec![
          "apps/deployment/old".to_string(),
          "other/deployment/far".to_string()
        ],
        objects: vec![
          key("app"),
          key("migrate"),
          key("old"),
          key("stale"),
          far.clone(),
          elsewhere.clone()
        ],
      }
    );

    // The list of the Jobs has the Job. The task also examines the
    // mounts of the objects that the Deployments declare.
    let of_jobs = |present: &HashSet<String>, mounts: &[String]| {
      reconciled(
        OwnerKind::Job,
        Some("apps"),
        present,
        &known,
        &none,
        mounts,
      )
    };
    assert_eq!(
      of_jobs(&keys(&["apps/job/migrate"]), &mounts),
      Reconciled {
        deleted: Vec::new(),
        objects: vec![
          key("app"),
          key("migrate"),
          key("old"),
          key("stale")
        ],
      }
    );
    // A list with no workloads: Periphery forgets the Job. The task
    // uses this list when the Role has no rule for the type.
    assert_eq!(of_jobs(&none, &mounts).deleted, ["apps/job/migrate"]);
    // An object with no mount: only the task of its type examines
    // it.
    assert_eq!(of_jobs(&none, &[]).objects, [key("migrate")]);
    assert_eq!(
      reconciled(
        OwnerKind::CronJob,
        Some("apps"),
        &none,
        &known,
        &none,
        &[]
      ),
      Reconciled::default()
    );

    // The task that tries the mounts again that did not start gets
    // the objects of the other types.
    let unresolved = keys(&[&key("migrate")]);
    assert_eq!(
      reconciled(
        OwnerKind::Deployment,
        Some("apps"),
        &present,
        &known,
        &unresolved,
        &[]
      )
      .objects,
      [key("app"), key("migrate"), key("old")]
    );
  }

  /// A mount in operation stays if it is as the workloads declare
  /// it. A mount with a different declaration stops, and a new mount
  /// starts. A mount that gave up starts again at a list only after
  /// some time, and an event of a workload starts it again
  /// immediately.
  #[test]
  fn a_mount_that_gave_up_waits_at_a_list_and_not_at_an_event() {
    let short = RETRY_GAVE_UP - Duration::from_secs(1);
    assert_eq!(RETRY_GAVE_UP, Duration::from_secs(300));
    for cause in [Cause::Event, Cause::List] {
      assert_eq!(existing(true, None, cause), Existing::Keep);
      assert_eq!(existing(false, None, cause), Existing::Replace);
      assert_eq!(
        existing(false, Some(Duration::ZERO), cause),
        Existing::Replace
      );
      assert_eq!(
        existing(true, Some(RETRY_GAVE_UP), cause),
        Existing::Replace
      );
    }
    for idle in [Duration::ZERO, short] {
      assert_eq!(
        existing(true, Some(idle), Cause::List),
        Existing::Wait
      );
      assert_eq!(
        existing(true, Some(idle), Cause::Event),
        Existing::Replace
      );
    }
  }

  /// The keys of the workloads have their namespace first, and a
  /// task for one namespace does not use the objects of a different
  /// namespace.
  #[test]
  fn keys_and_namespaces() {
    assert_eq!(workload_key(&workload(&[])), "apps/deployment/app");
    assert_eq!(
      object_key(ObjectKind::ConfigMap, "apps", "app-config"),
      "kubernetes:configmap:apps/app-config"
    );
    assert_eq!(
      namespace_of("kubernetes:secret:team-a/app"),
      "team-a"
    );
    assert_eq!(namespace_of("swarm:dir:app/prod"), "");
    assert!(in_scope(None, "apps"));
    assert!(in_scope(Some("apps"), "apps"));
    assert!(!in_scope(Some("app"), "apps"));
  }
}
