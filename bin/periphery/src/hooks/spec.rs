//! The hook spec grammar, one string per hook like the mount specs:
//!
//! ```text
//! <mounts>|<action>=<target>|<param>=<value>|...
//! ```
//!
//! `<mounts>` selects which mounts trigger the hook: `,`-separated
//! filesystem names, environment mount names (the environments
//! joined with `+`, eg. `app+prod`), absolute mountpoints, paths
//! relative to `default_mount_root`, or `*` for every mount. Exactly
//! one action follows: `container=` ([super::container]), `service=`
//! ([super::service]), `http=` ([super::http]), `exec=`
//! ([super::exec]), `process=` ([super::signal]) or `rollout=`
//! ([super::rollout]), each with its own parameters, plus the common
//! `debounce=` and `retries=`.

use std::{
  fmt,
  path::{Path, PathBuf},
  time::Duration,
};

use anyhow::anyhow;
use cicada_client::entities::config::{
  REDACTED, periphery::sanitize_hook_spec,
};

use super::{
  HookChange, MountRef, RunOutput, container::ContainerAction,
  exec::ExecAction, http::HttpAction, rollout::RolloutAction,
  service::ServiceAction, signal::KillAction,
};
use crate::options::{
  parse_bool_value, parse_duration, parse_kv_pairs, reads_as_key,
};

/// What parsing a spec needs from the periphery config.
pub struct ParseContext<'a> {
  pub default_mount_root: &'a Path,
  /// `container_host`, blank finding the engine's socket (see
  /// [super::container::ContainerHost::configured]).
  pub container_host: &'a str,
  /// Every configured mount's mountpoint: what is below one (or
  /// below the root) is a Cicada filesystem's content, not the
  /// operator's (see [HttpAction::parse]).
  pub mountpoints: &'a [PathBuf],
}

/// A parsed hook spec.
#[derive(Debug, Clone)]
pub struct Hook {
  /// The spec with credentials redacted, for every log line.
  pub label: String,
  pub selectors: Vec<MountSelector>,
  pub action: ActionSpec,
  /// The `debounce=` override of `hook_debounce_ms` (see
  /// [parse_hook_duration]).
  pub debounce: Option<Duration>,
  /// The `retries=` override of the default retry count.
  pub retries: Option<u32>,
}

/// One entry of a spec's mount list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MountSelector {
  /// `*`
  All,
  /// A name (filesystem, or `+`-joined environments), or a path
  /// relative to the mount root: `path` is the latter resolved.
  Named { name: String, path: PathBuf },
  /// An absolute mountpoint.
  Mountpoint(PathBuf),
}

impl MountSelector {
  pub fn matches(&self, mount: &MountRef) -> bool {
    match self {
      MountSelector::All => true,
      MountSelector::Named { name, path } => {
        mount.name == *name
          || mount.mountpoint == *path
          // A Kubernetes Secret mount, named `<namespace>/<name>`
          // (never a path on the device).
          || mount.mountpoint == Path::new(name)
      }
      MountSelector::Mountpoint(path) => mount.mountpoint == *path,
    }
  }
}

/// The action a hook runs.
#[derive(Clone)]
pub enum ActionSpec {
  Container(ContainerAction),
  Service(ServiceAction),
  Http(HttpAction),
  Exec(ExecAction),
  Kill(KillAction),
  Rollout(RolloutAction),
  #[cfg(test)]
  Test(TestAction),
}

#[cfg(test)]
pub(super) type TestAction = std::sync::Arc<
  dyn Fn(
      HookChange,
    )
      -> futures_util::future::BoxFuture<'static, anyhow::Result<()>>
    + Send
    + Sync,
>;

const ACTION_KEYS: [&str; 6] =
  ["container", "service", "http", "exec", "process", "rollout"];

/// Every key a hook spec takes: the actions, their parameters (see
/// [ActionSpec::params_hint]) and the common ones.
const SPEC_KEYS: [&str; 22] = [
  "container",
  "service",
  "http",
  "exec",
  "process",
  "rollout",
  "namespace",
  "signal",
  "timeout",
  "t",
  "host",
  "all",
  "method",
  "header",
  "bearer",
  "body",
  "content_type",
  "insecure",
  "ca",
  "unix",
  "debounce",
  "retries",
];

/// A hook spec as every log line and span shows it (the hook's
/// label, the startup config, a parse failure):
/// [sanitize_hook_spec], which redacts the values of the keys
/// carrying credentials (`bearer=`, `header=`, the `http=` url's,
/// `host=`), of the spec with every segment that is no hook
/// parameter cut down first. Such a segment is a typo, possibly of
/// a credential that lost its key (`Authorization: Bearer ...`
/// without `header=`): its value is never shown, nor its key unless
/// it reads as a parameter name ([reads_as_key]).
pub fn hook_label(spec: &str) -> String {
  let mut segments = spec.trim().split('|');
  let selectors = segments.next().unwrap_or_default().to_string();
  let segments = segments.map(|segment| {
    let segment = segment.trim();
    match segment.split_once('=') {
      Some((key, _)) if SPEC_KEYS.contains(&key.trim()) => {
        segment.to_string()
      }
      Some((key, _)) if reads_as_key(key.trim()) => {
        format!("{}={REDACTED}", key.trim())
      }
      _ if segment.is_empty() => String::new(),
      _ => REDACTED.to_string(),
    }
  });
  sanitize_hook_spec(
    &std::iter::once(selectors)
      .chain(segments)
      .collect::<Vec<_>>()
      .join("|"),
  )
}

impl ActionSpec {
  /// One attempt. `Ok` means done, including "warned and gave up"
  /// (a container that does not exist, a webhook answering 404):
  /// nothing a retry would fix. `Err` is worth retrying: a 5xx, a
  /// connection failure, a timeout, a non-zero exit. What the
  /// attempt has to show for itself (an exec's output, a response,
  /// the containers acted on) goes to `output`, shipped to Core
  /// with the run's report.
  ///
  /// An action logs what the run's own lines do not say: a warning,
  /// a command's output, that there was nothing to do. That it
  /// worked is logged once, by the run with its duration (see
  /// [super::run_once]): the action's own line for it is a debug
  /// one.
  pub async fn run(
    &self,
    change: &HookChange,
    output: &RunOutput,
  ) -> anyhow::Result<()> {
    match self {
      ActionSpec::Container(action) => {
        action.run(change, output).await
      }
      ActionSpec::Service(action) => action.run(change, output).await,
      ActionSpec::Http(action) => action.run(change, output).await,
      ActionSpec::Exec(action) => action.run(change, output).await,
      ActionSpec::Kill(action) => action.run(change, output).await,
      ActionSpec::Rollout(action) => action.run(change, output).await,
      #[cfg(test)]
      ActionSpec::Test(action) => action(change.clone()).await,
    }
  }

  /// A change of a mount the hook selects is on disk: told as the
  /// dispatcher takes the change's report, before the wave it joins
  /// runs. For an action which compares what it finds at its run
  /// with what was there at the change, which a `service=` restart
  /// does (see [ServiceAction::changed]).
  pub fn changed(&self) {
    if let ActionSpec::Service(action) = self {
      action.changed();
    }
  }

  /// One line for logs and spans, eg. `container restart app`.
  pub fn describe(&self) -> String {
    match self {
      ActionSpec::Container(action) => action.describe(),
      ActionSpec::Service(action) => action.describe(),
      ActionSpec::Http(action) => action.describe(),
      ActionSpec::Exec(action) => action.describe(),
      ActionSpec::Kill(action) => action.describe(),
      ActionSpec::Rollout(action) => action.describe(),
      #[cfg(test)]
      ActionSpec::Test(_) => "test".to_string(),
    }
  }

  /// How long the dispatcher lets one attempt run before counting
  /// it as failed: the action's own timeout plus slack for the rest
  /// of what it does (reading token and url files). None for
  /// container, whose requests each carry their own timeout: an
  /// attempt takes one restart per container a label matches, and
  /// how many is only known once it runs. The same for the tasks a
  /// service hook signals.
  pub fn timeout_bound(&self) -> Option<Duration> {
    let slack = Duration::from_secs(5);
    match self {
      ActionSpec::Container(_) => None,
      ActionSpec::Service(action) => action.timeout_bound(slack),
      ActionSpec::Http(action) => Some(action.timeout + slack),
      ActionSpec::Exec(action) => Some(action.timeout + slack),
      ActionSpec::Kill(_) => Some(super::signal::TIMEOUT_BOUND),
      ActionSpec::Rollout(action) => Some(action.timeout + slack),
      #[cfg(test)]
      ActionSpec::Test(_) => Some(Duration::from_secs(30)),
    }
  }

  /// The parameters the action takes, for the unknown-key warning.
  fn params_hint(&self) -> &'static str {
    match self {
      ActionSpec::Container(_) => {
        "container= hooks take signal=, timeout= (or t=), host=, all=, debounce=, retries="
      }
      ActionSpec::Service(_) => {
        "service= hooks take signal=, timeout=, host=, debounce=, retries="
      }
      ActionSpec::Http(_) => {
        "http= hooks take method=, header=, bearer=, body=, content_type=, timeout=, insecure=, ca=, unix=, debounce=, retries="
      }
      ActionSpec::Exec(_) => {
        "exec= hooks take timeout=, debounce=, retries="
      }
      ActionSpec::Kill(_) => {
        "process= hooks take signal=, debounce=, retries="
      }
      ActionSpec::Rollout(_) => {
        "rollout= hooks take namespace=, timeout=, debounce=, retries="
      }
      #[cfg(test)]
      ActionSpec::Test(_) => "",
    }
  }
}

impl fmt::Debug for ActionSpec {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.describe())
  }
}

/// A spec's parameters, as the action parsers consume them: a key
/// is fetched once ([HookParams::one], the last of repeated values
/// wins with a warning, values never logged) or as every value
/// ([HookParams::all], for `header=`); whatever was never fetched is
/// unknown and warned about at the end.
pub(super) struct HookParams<'a> {
  pairs: Vec<(&'a str, &'a str)>,
  used: Vec<&'a str>,
}

impl<'a> HookParams<'a> {
  pub(super) fn new(rest: &'a str) -> HookParams<'a> {
    HookParams {
      pairs: parse_kv_pairs(rest),
      used: Vec::new(),
    }
  }

  pub(super) fn has(&self, key: &str) -> bool {
    self.pairs.iter().any(|(k, _)| *k == key)
  }

  /// The value of `key`, the last one when repeated.
  pub(super) fn one(&mut self, key: &'a str) -> Option<&'a str> {
    self.used.push(key);
    let values = self.values_of(key);
    if values.len() > 1 {
      warn!(
        "Hook spec parameter '{key}' is set more than once | using the last one"
      );
    }
    values.last().copied()
  }

  /// Every value of `key`, in order.
  pub(super) fn all(&mut self, key: &'a str) -> Vec<&'a str> {
    self.used.push(key);
    self.values_of(key)
  }

  fn values_of(&self, key: &str) -> Vec<&'a str> {
    self
      .pairs
      .iter()
      .filter(|(k, _)| *k == key)
      .map(|(_, v)| *v)
      .collect()
  }

  /// A boolean parameter, like the mount specs' (a typo warns and
  /// keeps the default).
  pub(super) fn bool(&mut self, key: &'a str, default: bool) -> bool {
    parse_bool_value(key, self.one(key), default)
  }

  /// A duration parameter (see [parse_hook_duration]), a typo
  /// warns and keeps the default.
  pub(super) fn duration(
    &mut self,
    key: &'a str,
    default: Duration,
  ) -> Duration {
    match self.one(key) {
      None => default,
      Some(value) => parse_hook_duration(value).unwrap_or_else(|e| {
        warn!(
          "Invalid hook spec parameter {key}={value}, using {default:?} | {e:#}"
        );
        default
      }),
    }
  }

  /// Warns about every parameter nothing consumed, by its key, and
  /// only when that reads as a parameter name ([reads_as_key]).
  pub(super) fn finish(self, hint: &str) {
    let mut warned = Vec::new();
    for (key, _) in &self.pairs {
      if !self.used.contains(key) && !warned.contains(key) {
        if reads_as_key(key) {
          warn!(
            "Ignoring unknown hook spec parameter '{key}=' | {hint}"
          );
        } else {
          warn!(
            "Ignoring an unknown hook spec parameter (its key is not shown: it does not read as a parameter name) | {hint}"
          );
        }
        warned.push(key);
      }
    }
  }
}

/// A hook duration (`debounce=`, and the `timeout=` of `http=` and
/// `exec=`): the mount specs' syntax (`90` = seconds, `30s`, `5m`,
/// `2h`, `1d`) plus milliseconds (`500ms`), since the global
/// `hook_debounce_ms` goes below a second too.
fn parse_hook_duration(value: &str) -> anyhow::Result<Duration> {
  let value = value.trim();
  if let Some(ms) = value.strip_suffix("ms") {
    return ms
      .trim()
      .parse::<u64>()
      .map(Duration::from_millis)
      .map_err(|e| {
        anyhow!("Invalid duration value in {value} | {e}")
      });
  }
  parse_duration(value)
}

impl Hook {
  pub fn parse(
    spec: &str,
    ctx: &ParseContext<'_>,
  ) -> anyhow::Result<Hook> {
    let spec = spec.trim();
    let Some((selectors, rest)) = spec.split_once('|') else {
      return Err(anyhow!(
        "No action in hook spec | expected <mounts>|<action>=<target>|param=value, eg. app|container=app"
      ));
    };
    let selectors = selectors.trim();
    if selectors.contains('=') {
      return Err(anyhow!(
        "Hook spec starts with a parameter instead of the mounts it applies to | start it with mount names (or * for every mount), then '|'"
      ));
    }
    let selectors =
      parse_selectors(selectors, ctx.default_mount_root)?;

    let mut params = HookParams::new(rest.trim());
    let actions = ACTION_KEYS
      .iter()
      .copied()
      .filter(|key| params.has(key))
      .collect::<Vec<_>>();
    let key = match actions.as_slice() {
      [] => {
        return Err(anyhow!(
          "No action in hook spec | one of container=, service=, http=, exec=, process= or rollout= is required"
        ));
      }
      [key] => *key,
      keys => {
        return Err(anyhow!(
          "More than one action in hook spec ({}) | one action per hook, add another spec for the other",
          keys.join(", ")
        ));
      }
    };
    let target = params.one(key).unwrap_or_default().trim();
    if target.is_empty() {
      return Err(anyhow!(
        "Empty {key}= in hook spec | {}",
        target_hint(key)
      ));
    }
    let action = match key {
      "container" => ActionSpec::Container(ContainerAction::parse(
        target,
        &mut params,
        ctx,
      )?),
      "service" => ActionSpec::Service(ServiceAction::parse(
        target,
        &mut params,
        ctx,
      )?),
      "http" => {
        ActionSpec::Http(HttpAction::parse(target, &mut params, ctx)?)
      }
      "exec" => {
        ActionSpec::Exec(ExecAction::parse(target, &mut params)?)
      }
      "process" => {
        ActionSpec::Kill(KillAction::parse(target, &mut params)?)
      }
      "rollout" => ActionSpec::Rollout(RolloutAction::parse(
        target,
        &mut params,
      )?),
      _ => unreachable!("every action key is matched"),
    };

    let debounce = params.one("debounce").and_then(|value| {
      parse_hook_duration(value)
        .inspect_err(|e| {
          warn!(
            "Invalid hook spec parameter debounce={value}, using hook_debounce_ms | {e:#}"
          )
        })
        .ok()
    });
    let retries = params.one("retries").and_then(|value| {
      value
        .trim()
        .parse::<u32>()
        .inspect_err(|e| {
          warn!(
            "Invalid hook spec parameter retries={value}, using the default | {e}"
          )
        })
        .ok()
    });
    params.finish(action.params_hint());

    Ok(Hook {
      label: hook_label(spec),
      selectors,
      action,
      debounce,
      retries,
    })
  }

  /// Whether the hook runs when this mount changes.
  pub fn matches(&self, mount: &MountRef) -> bool {
    self
      .selectors
      .iter()
      .any(|selector| selector.matches(mount))
  }
}

fn target_hint(key: &str) -> &'static str {
  match key {
    "container" => "give it a container name, or label:<key>=<value>",
    "service" => {
      "give it the name of a Swarm service, a stack's being <stack>_<service>"
    }
    "http" => {
      "give it the url to call, or file:<path> of a file holding it"
    }
    "exec" => "give it the command line to run",
    "rollout" => {
      "give it the workload to restart, eg. rollout=deployment/app"
    }
    _ => {
      "give it a command name, pid:<pid> or pidfile:<path>, eg. process=nginx"
    }
  }
}

/// The `,`-separated mount list before the first `|`.
fn parse_selectors(
  selectors: &str,
  root: &Path,
) -> anyhow::Result<Vec<MountSelector>> {
  let entries = selectors
    .split(',')
    .map(str::trim)
    .filter(|entry| !entry.is_empty())
    .collect::<Vec<_>>();
  if entries.is_empty() {
    return Err(anyhow!(
      "No mounts in hook spec | name the mounts before the first '|', or * for every mount"
    ));
  }
  if entries.contains(&"*") {
    return Ok(vec![MountSelector::All]);
  }
  Ok(
    entries
      .into_iter()
      .map(|entry| {
        if entry.starts_with('/') {
          MountSelector::Mountpoint(PathBuf::from(entry))
        } else {
          MountSelector::Named {
            name: entry.to_string(),
            path: root.join(entry),
          }
        }
      })
      .collect(),
  )
}

#[cfg(test)]
mod tests {
  use cicada_client::api::ws::MountKind;

  use super::{
    super::{
      container::ContainerTarget,
      http::{UrlSource, ValueSource},
      signal::KillTarget,
    },
    *,
  };

  /// `rollout=` names a workload, a deployment unless the kind is
  /// given, in an optional namespace, both held to the API's name
  /// rules; its keys carry no credential, so the label keeps them.
  #[test]
  fn rollout_specs_name_a_workload() {
    use crate::kubernetes::WorkloadKind;
    let parse = |spec: &str| Hook::parse(spec, &ctx());
    let hook = parse("app/prod|rollout=app").unwrap();
    let ActionSpec::Rollout(action) = &hook.action else {
      panic!("{:?}", hook.action)
    };
    assert_eq!(action.kind, WorkloadKind::Deployment);
    assert_eq!(action.name, "app");
    assert_eq!(action.namespace, None);
    assert_eq!(action.timeout, crate::kubernetes::DEFAULT_TIMEOUT);
    assert_eq!(action.describe(), "rollout restart deployment/app");
    assert_eq!(hook.label, "app/prod|rollout=app");

    let hook = parse(
      "*|rollout=statefulset/db|namespace=data|timeout=30s|retries=1",
    )
    .unwrap();
    let ActionSpec::Rollout(action) = &hook.action else {
      panic!("{:?}", hook.action)
    };
    assert_eq!(action.kind, WorkloadKind::StatefulSet);
    assert_eq!(action.name, "db");
    assert_eq!(action.namespace.as_deref(), Some("data"));
    assert_eq!(action.timeout, Duration::from_secs(30));
    assert_eq!(hook.retries, Some(1));
    assert_eq!(
      hook.label,
      "*|rollout=statefulset/db|namespace=data|timeout=30s|retries=1"
    );
    assert_eq!(
      action.describe(),
      "rollout restart statefulset/db in data"
    );
    assert_eq!(
      hook.action.timeout_bound(),
      Some(Duration::from_secs(35))
    );

    for spec in [
      "app|rollout=pod/x",
      "app|rollout=Deploy",
      "app|rollout=deployment/App",
      "app|rollout=app|namespace=a.b",
      "app|rollout=app|container=app",
      "app|rollout=",
    ] {
      assert!(parse(spec).is_err(), "{spec}");
    }
  }

  /// `service=` names a Swarm service, held to Swarm's name rule:
  /// restarted through the engine's API, or with `signal=` its
  /// tasks signaled. Its `host=` is the container one's, and is
  /// shown as that one is.
  #[test]
  fn service_specs_name_a_swarm_service() {
    use super::super::container::ContainerHost;
    let hook = parse("app+prod|service=stack_app").unwrap();
    let ActionSpec::Service(action) = &hook.action else {
      panic!("{:?}", hook.action)
    };
    assert_eq!(action.name, "stack_app");
    assert!(action.signal.is_none());
    assert_eq!(action.timeout, Duration::from_secs(10));
    assert_eq!(
      action.host,
      ContainerHost::Unix(PathBuf::from("/var/run/docker.sock"))
    );
    assert_eq!(hook.action.describe(), "service restart stack_app");
    assert_eq!(hook.label, "app+prod|service=stack_app");
    // Three times the read and the update, each at its timeout.
    assert_eq!(
      hook.action.timeout_bound(),
      Some(Duration::from_secs(65))
    );

    let hook = parse(
      "*|service= stack_app |signal=usr1|timeout=3s|host=tcp://u:p@proxy|debounce=10s|retries=1",
    )
    .unwrap();
    let ActionSpec::Service(action) = &hook.action else {
      panic!("{:?}", hook.action)
    };
    assert_eq!(action.name, "stack_app");
    assert_eq!(action.signal.as_ref().unwrap().name, "SIGUSR1");
    assert_eq!(action.timeout, Duration::from_secs(3));
    assert_eq!(
      action.host,
      ContainerHost::Http("http://proxy:2375".into())
    );
    assert_eq!(
      hook.action.describe(),
      "service kill -s SIGUSR1 stack_app"
    );
    // One request for each task: no bound over them all.
    assert_eq!(hook.action.timeout_bound(), None);
    assert_eq!(hook.debounce, Some(Duration::from_secs(10)));
    assert_eq!(hook.retries, Some(1));
    let marker = sanitize_hook_spec("x|bearer=y")
      ["x|bearer=".len()..]
      .to_string();
    assert_eq!(
      hook.label,
      format!(
        "*|service=stack_app|signal=usr1|timeout=3s|host=tcp://{marker}@proxy|debounce=10s|retries=1"
      )
    );

    for spec in [
      "app|service=stack.app",
      "app|service=-app",
      "app|service=app-",
      "app|service=stack/app",
      "app|service=label:cicada.reload=true",
      "app|service=app|signal=WHATEVER",
      "app|service=app|host=proxy:2375",
      "app|service=app|container=app",
      "app|service=",
    ] {
      assert!(parse(spec).is_err(), "{spec}");
    }
    assert!(
      format!("{:#}", parse("app|service=").unwrap_err())
        .contains("<stack>_<service>")
    );
  }

  fn ctx() -> ParseContext<'static> {
    ParseContext {
      default_mount_root: Path::new("/run/cicada"),
      container_host: "unix:///var/run/docker.sock",
      mountpoints: &[],
    }
  }

  fn parse(spec: &str) -> anyhow::Result<Hook> {
    Hook::parse(spec, &ctx())
  }

  fn mount(
    kind: MountKind,
    name: &str,
    mountpoint: &str,
  ) -> MountRef {
    MountRef {
      kind,
      name: name.to_string(),
      mountpoint: PathBuf::from(mountpoint),
      filesystem: None,
      environments: Vec::new(),
      rw: false,
      uid: None,
    }
  }

  #[test]
  fn selectors_match_names_and_mountpoints() {
    let fs = mount(MountKind::Tmpfs, "app", "/run/cicada/app");
    let env = mount(
      MountKind::EnvFile,
      "app+app/prod",
      "/run/cicada/app-app-prod/.env",
    );
    let custom = mount(MountKind::SecretDir, "db", "/srv/db/secrets");

    let all = parse("*|exec=true").unwrap();
    assert_eq!(all.selectors, vec![MountSelector::All]);
    assert!(
      all.matches(&fs) && all.matches(&env) && all.matches(&custom)
    );
    // `*` anywhere in the list means everything.
    assert_eq!(
      parse("app, *|exec=true").unwrap().selectors,
      vec![MountSelector::All]
    );

    let named = parse(" app , app+app/prod |exec=true").unwrap();
    assert_eq!(named.selectors.len(), 2);
    assert!(named.matches(&fs));
    assert!(named.matches(&env));
    assert!(!named.matches(&custom));

    // A relative path resolves under the mount root; an absolute
    // one matches the mountpoint itself.
    let by_path = parse("app-app-prod/.env|exec=true").unwrap();
    assert!(by_path.matches(&env));
    assert!(!by_path.matches(&fs));
    let absolute = parse("/srv/db/secrets|exec=true").unwrap();
    assert_eq!(
      absolute.selectors,
      vec![MountSelector::Mountpoint(PathBuf::from(
        "/srv/db/secrets"
      ))]
    );
    assert!(absolute.matches(&custom));
    assert!(!absolute.matches(&fs));

    // The name is tried before the path: a filesystem named like
    // a directory under the root is found by name either way.
    let other = mount(MountKind::Tmpfs, "other", "/elsewhere/other");
    assert!(parse("other|exec=true").unwrap().matches(&other));
  }

  #[test]
  fn spec_shape_errors() {
    let err = |spec: &str| parse(spec).unwrap_err().to_string();
    assert!(err("app").contains("No action"));
    assert!(
      err("container=app|signal=HUP")
        .contains("starts with a parameter")
    );
    assert!(err("app|signal=HUP").contains("No action"));
    assert!(
      err("app|container=app|http=http://x")
        .contains("More than one action")
    );
    assert!(err("app|container=").contains("Empty container="));
    assert!(err(" , |exec=true").contains("No mounts"));
    assert!(err("app|process=nginx").contains("signal"));
    assert!(err("app|exec=sh -c 'unterminated").contains("exec="));
    assert!(err("app|exec=''").contains("exec="));
    assert!(parse("app|http=https://u:p@x/|bearer=t").is_err());
    assert!(
      parse("app|http=https://u:p@x/|header=Authorization: Basic x")
        .is_err()
    );
    // Credentials alone are Basic authentication, and allowed.
    assert!(parse("app|http=https://u:p@x/").is_ok());
  }

  #[test]
  fn parses_every_action_and_the_common_params() {
    let container = parse("app|container=my-app|signal=hup|timeout=20|all=true|debounce=2s|retries=1").unwrap();
    assert_eq!(container.debounce, Some(Duration::from_secs(2)));
    assert_eq!(container.retries, Some(1));
    let ActionSpec::Container(action) = &container.action else {
      panic!("{:?}", container.action);
    };
    assert_eq!(action.target, ContainerTarget::Name("my-app".into()));
    assert_eq!(action.signal.as_ref().unwrap().name, "SIGHUP");
    assert_eq!(action.stop_timeout, Some(20));
    assert!(action.all);
    assert_eq!(
      container.action.describe(),
      "container kill -s SIGHUP my-app"
    );

    let label = parse("*|container=label:cicada.reload=app").unwrap();
    let ActionSpec::Container(action) = &label.action else {
      panic!("{:?}", label.action);
    };
    assert_eq!(
      action.target,
      ContainerTarget::Label {
        key: "cicada.reload".into(),
        value: Some("app".into())
      }
    );
    assert!(action.signal.is_none());
    assert!(!action.all);
    assert_eq!(
      label.action.describe(),
      "container restart label:cicada.reload=app"
    );
    let ActionSpec::Container(action) =
      parse("*|container=label:cicada.reload").unwrap().action
    else {
      unreachable!();
    };
    assert_eq!(
      action.target,
      ContainerTarget::Label {
        key: "cicada.reload".into(),
        value: None
      }
    );
    assert!(parse("*|container=bad name").is_err());
    assert!(parse("*|container=-bad").is_err());
    assert!(parse("*|container=label:=x").is_err());
    assert!(parse("*|container=app|signal=WHATEVER").is_err());

    let http = parse("app|http=https://prom:9090/-/reload|method=post|header=X-One: 1|header=X-Two: file:/etc/two|bearer=file:/run/token|body={\"at\":\"{{now}}\"}|content_type=application/json|timeout=3s|insecure=true").unwrap();
    let ActionSpec::Http(action) = &http.action else {
      panic!("{:?}", http.action);
    };
    assert_eq!(
      action.url,
      UrlSource::Literal(
        "https://prom:9090/-/reload".parse().unwrap()
      )
    );
    assert_eq!(action.method, cicada_client::reqwest::Method::POST);
    assert_eq!(action.headers.len(), 2);
    assert_eq!(action.headers[0].0.as_str(), "x-one");
    assert_eq!(action.headers[0].1, ValueSource::Literal("1".into()));
    assert_eq!(
      action.headers[1].1,
      ValueSource::File(PathBuf::from("/etc/two"))
    );
    assert_eq!(
      action.bearer,
      Some(ValueSource::File(PathBuf::from("/run/token")))
    );
    assert_eq!(
      action.body,
      Some(ValueSource::Literal(String::from(
        "{\"at\":\"{{now}}\"}"
      )))
    );
    assert_eq!(action.timeout, Duration::from_secs(3));
    assert!(action.insecure);
    assert_eq!(
      http.action.describe(),
      "POST https://prom:9090/-/reload (insecure)"
    );
    // The default method, and a repeated single-value key keeps
    // the last value.
    let ActionSpec::Http(action) =
      parse("app|http=http://x/|method=PUT|method=patch")
        .unwrap()
        .action
    else {
      unreachable!();
    };
    assert_eq!(action.method, cicada_client::reqwest::Method::PATCH);
    let ActionSpec::Http(action) =
      parse("app|http=http://x/").unwrap().action
    else {
      unreachable!();
    };
    assert_eq!(action.method, cicada_client::reqwest::Method::POST);
    assert_eq!(action.timeout, Duration::from_secs(10));
    assert!(parse("app|http=ftp://x/").is_err());
    assert!(parse("app|http=not a url").is_err());
    assert!(parse("app|http=http://x/|method=NO SUCH").is_err());
    assert!(parse("app|http=http://x/|header=NoColon").is_err());
    assert!(parse("app|http=http://x/|header=Bad Name: v").is_err());
    assert!(
      parse(
        "app|http=http://x/|bearer=t|header=Authorization: Basic x"
      )
      .is_err()
    );
    assert!(
      parse(
        "app|http=http://x/|content_type=a/b|header=Content-Type: c/d"
      )
      .is_err()
    );
    assert!(
      parse("app|http=http://x/|ca=/nonexistent/ca.crt").is_err()
    );

    let exec =
      parse("app|exec=sh -c \"echo 'a b'\" tail|timeout=5m").unwrap();
    let ActionSpec::Exec(action) = &exec.action else {
      panic!("{:?}", exec.action);
    };
    assert_eq!(action.argv, vec!["sh", "-c", "echo 'a b'", "tail"]);
    assert_eq!(action.timeout, Duration::from_secs(300));
    // The description round-trips through the same splitter.
    let described = exec.action.describe();
    assert!(described.starts_with("exec "), "{described}");
    assert_eq!(
      shell_words::split(&described["exec ".len()..]).unwrap(),
      action.argv
    );

    let kill = parse("app|process=nginx|signal=usr1").unwrap();
    let ActionSpec::Kill(action) = &kill.action else {
      panic!("{:?}", kill.action);
    };
    assert_eq!(action.signal.name, "SIGUSR1");
    assert_eq!(action.signal.number, libc::SIGUSR1);
    assert_eq!(action.target, KillTarget::Comm("nginx".into()));
    assert_eq!(kill.action.describe(), "kill -SIGUSR1 comm nginx");
    let ActionSpec::Kill(action) =
      parse("app|process=pidfile:/run/app.pid|signal=15")
        .unwrap()
        .action
    else {
      unreachable!();
    };
    assert_eq!(action.signal.number, 15);
    assert_eq!(
      action.target,
      KillTarget::PidFile(PathBuf::from("/run/app.pid"))
    );
    let ActionSpec::Kill(action) =
      parse("app|process=pid:4242|signal=SIGTERM").unwrap().action
    else {
      unreachable!();
    };
    assert_eq!(action.target, KillTarget::Pid(4242));
    // The signal is required: nothing to fall back on.
    assert!(
      format!("{:#}", parse("app|process=nginx").unwrap_err())
        .contains("signal=")
    );
    assert!(parse("app|process=pid:0|signal=HUP").is_err());
    // The namespace's init: never stopped by a config change.
    assert!(parse("app|process=pid:1|signal=HUP").is_err());
    assert!(parse("app|process=pid:abc|signal=HUP").is_err());
    assert!(
      parse(&format!(
        "app|process=pid:{}|signal=HUP",
        std::process::id()
      ))
      .is_err()
    );
    assert!(parse("app|process=pid:4242|signal=99").is_err());
    assert!(parse("app|process=pidfile:|signal=HUP").is_err());
    assert!(parse("app|process=|signal=HUP").is_err());

    // Unknown and invalid common params warn but parse.
    let lenient =
      parse("app|exec=true|bogus=1|debounce=soon|retries=many")
        .unwrap();
    assert_eq!(lenient.debounce, None);
    assert_eq!(lenient.retries, None);
  }

  #[test]
  fn hook_durations_take_milliseconds() {
    let debounce =
      |spec: &str| parse(spec).unwrap().debounce.unwrap_or_default();
    assert_eq!(
      debounce("app|exec=true|debounce=250ms"),
      Duration::from_millis(250)
    );
    assert_eq!(
      debounce("app|exec=true|debounce=1500ms"),
      Duration::from_millis(1500)
    );
    // A bare number is seconds, like every other duration.
    assert_eq!(
      debounce("app|exec=true|debounce=2"),
      Duration::from_secs(2)
    );
    assert_eq!(
      debounce("app|exec=true|debounce=1m"),
      Duration::from_secs(60)
    );
    assert!(
      parse("app|exec=true|debounce=1.5s")
        .unwrap()
        .debounce
        .is_none()
    );
    assert!(
      parse("app|exec=true|debounce=ms")
        .unwrap()
        .debounce
        .is_none()
    );
    let ActionSpec::Exec(action) =
      parse("app|exec=true|timeout=500ms").unwrap().action
    else {
      unreachable!();
    };
    assert_eq!(action.timeout, Duration::from_millis(500));
    let ActionSpec::Http(action) =
      parse("app|http=http://x/|timeout=2500ms").unwrap().action
    else {
      unreachable!();
    };
    assert_eq!(action.timeout, Duration::from_millis(2500));
  }

  #[test]
  fn label_is_the_sanitized_spec() {
    let marker = sanitize_hook_spec("x|bearer=y")
      ["x|bearer=".len()..]
      .to_string();
    let hook =
      parse("app|http=https://x/hook?token=1|bearer=secret|header=X-Token: t")
        .unwrap();
    assert_eq!(
      hook.label,
      format!(
        "app|http=https://x/hook?{marker}|bearer={marker}|header=X-Token: {marker}"
      )
    );
    assert!(!hook.label.contains("secret"));
    // Credentials in the url (Basic authentication) are hidden too,
    // replaced by the marker (mogh_logger's redact_url_credentials).
    let basic = parse("app|http=https://u:p@x/hook?token=1").unwrap();
    assert_eq!(
      basic.label,
      format!("app|http=https://{marker}@x/hook?{marker}")
    );
    assert!(!basic.label.contains("u:p@"));
    // So are the container host='s: every credential-bearing key the
    // parser accepts (bearer, header, http, host) is covered.
    let container =
      parse("app|container=app|host=tcp://u:p@proxy:2375").unwrap();
    assert_eq!(
      container.label,
      format!("app|container=app|host=tcp://{marker}@proxy:2375")
    );
    // And a password the url parser cannot find.
    let odd = parse("app|http=https://a:b/c@x/hook").unwrap_err();
    assert!(!format!("{odd:#}").contains("b/c"), "{odd:#}");
    assert_eq!(
      sanitize_hook_spec("app|http=https://a:b/c@x/hook"),
      format!("app|http=https://{marker}@x/hook")
    );
    // A url file is a path, not a secret: kept as given.
    let file =
      parse("app|http=file:/nonexistent/webhook.url|method=PUT")
        .unwrap();
    assert_eq!(
      file.label,
      "app|http=file:/nonexistent/webhook.url|method=PUT"
    );
  }

  /// A segment the parser does not know is a typo, maybe of a
  /// credential that lost its key: its value used to be logged
  /// verbatim, at startup and on every run. Neither it nor (unless
  /// it reads as one) its key is shown now.
  #[test]
  fn labels_never_show_unknown_segments() {
    for (spec, shown, hidden) in [
      (
        "app|http=https://api.example/reload|Authorization: Bearer eyJhbGciOi.p.s",
        "app|http=https://api.example/reload|".to_string() + REDACTED,
        "eyJ",
      ),
      (
        "app|http=https://x/|bearer:tok3n",
        "app|http=https://x/|".to_string() + REDACTED,
        "tok3n",
      ),
      (
        "app|http=https://x/|token=tok3n",
        format!("app|http=https://x/|token={REDACTED}"),
        "tok3n",
      ),
      (
        "app|http=https://x/|headers=X-Key: k3y",
        format!("app|http=https://x/|headers={REDACTED}"),
        "k3y",
      ),
      (
        "app|http=https://x/|dGhpcyBpcyBhIHRva2VuIQ==",
        "app|http=https://x/|".to_string() + REDACTED,
        "dGhp",
      ),
    ] {
      let hook = parse(spec).unwrap();
      assert_eq!(hook.label, shown);
      assert!(!hook.label.contains(hidden), "{}", hook.label);
      assert_eq!(hook_label(spec), shown);
    }
    // Known parameters are shown as before.
    assert_eq!(
      hook_label(
        "app|process=pidfile:/run/app.pid|signal=HUP|retries=2"
      ),
      "app|process=pidfile:/run/app.pid|signal=HUP|retries=2"
    );
  }

  #[test]
  fn http_url_from_a_file() {
    let dir = crate::tests::util::temp_root("hook-spec-url");
    let file = dir.join("webhook.url");
    let spec = format!("app|http=file:{}", file.display());

    // Read at parse time: a url the file holds is checked then,
    // and a bad one refuses the spec, naming only the file.
    std::fs::write(
      &file,
      "https://hooks.slack.com/services/T0/B0/token-one\n",
    )
    .unwrap();
    let hook = parse(&spec).unwrap();
    let ActionSpec::Http(action) = &hook.action else {
      panic!("{:?}", hook.action);
    };
    assert_eq!(action.url, UrlSource::File(file.clone()));
    assert_eq!(hook.label, spec);
    assert_eq!(
      hook.action.describe(),
      format!("POST file:{}", file.display())
    );
    for bad in [
      "ftp://host/token-two",
      "not a url token-two",
      "https://host:99999/token-two",
    ] {
      std::fs::write(&file, bad).unwrap();
      let err = format!("{:#}", parse(&spec).unwrap_err());
      assert!(
        err.contains("webhook.url") && !err.contains("token-"),
        "{err}"
      );
    }
    // Credentials in the url next to bearer= are refused too.
    std::fs::write(&file, "https://u:token-three@host/hook").unwrap();
    assert!(parse(&spec).is_ok());
    let err = format!(
      "{:#}",
      parse(&format!("{spec}|bearer=t")).unwrap_err()
    );
    assert!(
      err.contains("credentials") && !err.contains("token-"),
      "{err}"
    );

    // A file not there yet, or empty (a mount this periphery has
    // not synced yet), keeps the hook: its runs fail until the
    // file holds a url.
    std::fs::write(&file, " \n").unwrap();
    assert!(parse(&spec).is_ok());
    std::fs::remove_file(&file).unwrap();
    assert!(parse(&spec).is_ok());
    // A url file needs its path.
    assert!(
      format!("{:#}", parse("app|http=file: ").unwrap_err())
        .contains("Empty path")
    );
    std::fs::remove_dir_all(&dir).unwrap();
  }

  /// The url of `http=file:` is read from the file each run: inside
  /// a mount, it is a Cicada filesystem's content, which its
  /// writers (or, rw, the mount's local user) set. Local
  /// credentials (bearer=, header=) or a local API (unix=) then go
  /// wherever they point, which the operator chose by sourcing the
  /// url there: parsed, with a startup warning, not refused.
  #[test]
  fn url_files_in_mounts_take_local_credentials() {
    let mountpoints = [PathBuf::from("/srv/ops")];
    let ctx = ParseContext {
      mountpoints: &mountpoints,
      ..ctx()
    };
    let parse = |spec: &str| Hook::parse(spec, &ctx);
    for url_file in
      ["/run/cicada/ops/rollout.url", "/srv/ops/hook.url"]
    {
      for local in [
        "bearer=file:/var/run/secrets/kubernetes.io/serviceaccount/token",
        "header=X-Api-Key: secret-key",
        "unix=/var/run/docker.sock",
      ] {
        let spec = format!("app|http=file:{url_file}|{local}");
        assert!(parse(&spec).is_ok(), "{spec}");
      }
      // The url alone (a Slack or Portainer webhook managed in
      // Cicada) is the common case, with a body too.
      assert!(
        parse(&format!(
          "app|http=file:{url_file}|body={{{{mounts}}}}"
        ))
        .is_ok()
      );
    }
    // Outside the mounts, the file is the operator's.
    assert!(
      parse(
        "app|http=file:/etc/cicada/hook.url|bearer=t|unix=/run/x.sock"
      )
      .is_ok()
    );
  }
}
