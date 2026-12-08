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
use cicada_client::{
  entities::config::{REDACTED, periphery::sanitize_hook_spec},
  reqwest::header::HeaderName,
};

use super::{
  HookChange, MountRef, RunOutput, container::ContainerAction,
  exec::ExecAction, http::HttpAction, rollout::RolloutAction,
  service::ServiceAction, signal::KillAction,
};
use crate::{
  options::parse_duration,
  spec::{
    SEPARATORS, cause, names_for_an_error, parameter_in_a_value,
    parse_bool_value, parse_kv_pairs, reads_as_a_url, reads_as_key,
    second_parameter_error, shown, shown_in_a_label,
  },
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

/// Finds a second parameter in the value of the parameter `key` of
/// a hook spec. A second parameter is a parameter of a hook at the
/// start of a word after the first word ([parameter_in_a_value]).
/// Each value that is not free text is examined.
///
/// * A command (`exec=`), the body of a request and the value of a
///   header are free text. Only the path of `file:` is examined
///   there.
/// * The url of `http=` is examined only after a space and after
///   `\`: a url can have `,` and `;`. Its query is not examined: a
///   text in a query can have a space and `=`.
/// * A content type has its parameters after `;`
///   (`text/plain; charset=utf-8`). Each part between two `;` is
///   examined.
/// * A label of a container (`label:<key>=<value>`) is examined
///   after `label:`. Its key can have the name of a parameter.
fn second_parameter(key: &str, value: &str) -> Option<&'static str> {
  let known = |text: &str, separators: &[char]| {
    parameter_in_a_value(text, &SPEC_KEYS, separators)
  };
  let of_a_file = |value: &str| {
    value
      .trim()
      .strip_prefix("file:")
      .and_then(|path| known(path.trim(), &SEPARATORS))
  };
  match key {
    "exec" => None,
    "body" => of_a_file(value),
    "header" => of_a_file(value.split_once(':')?.1),
    "http" if !value.starts_with("file:") => known(
      value.find(['?', '#']).map_or(value, |at| &value[..at]),
      &['\\'],
    ),
    "content_type" => value
      .split(';')
      .find_map(|part| known(part.trim(), &SEPARATORS)),
    "container" => known(
      value.strip_prefix("label:").map_or(value, str::trim),
      &SEPARATORS,
    ),
    _ => known(value, &SEPARATORS),
  }
}

/// Tells if the label of a hook spec does not show the value of the
/// parameter `key` ([hook_label]). The label shows a value only when
/// the value reads as a value of its parameter. A different text
/// possibly has a credential in it, for example from a spec with no
/// `|` before its next parameter (`timeout=5s bearer=...`).
///
/// * No value with a second parameter in it is shown
///   ([second_parameter]). The parser rejects such a spec, and its
///   label goes to the log and to the refused marker.
/// * A command and the body of a request are the text of the
///   operator: they are shown. [sanitize_hook_spec] hides the value
///   of `bearer=`.
/// * A header is shown only when its name is the name of a header.
///   [sanitize_hook_spec] then hides its value.
/// * A path can have a space. It is shown only when it has no `=`:
///   the value of `ca=`, `unix=` and `process=`, and the path of
///   `file:`.
/// * A url (`http=`, `host=`) is shown only when it reads as one url
///   ([reads_as_a_url]).
/// * The target of `rollout=` and the name of a container are shown
///   only when they read as one value ([shown_in_a_label]). Such a
///   name can be long. A label of a container
///   (`label:<key>=<value>`) can have a space in its value. It has
///   one `=`, and no space in its key.
/// * A part of a content type has no space in it, and one `=` at
///   most. Its first part has no `=`.
/// * The value of each other parameter is one short word: a time, a
///   number, `true` or `false`, or a name. It is shown only when it
///   reads as one value ([shown]).
fn hidden_in_a_label(key: &str, value: &str) -> bool {
  if second_parameter(key, value).is_some() {
    return true;
  }
  let a_path =
    |path: &str| !path.contains(|c: char| c == '=' || c.is_control());
  // A value that is the path of a file, and that does not read as a
  // path.
  let not_a_file = |value: &str| {
    value
      .trim()
      .strip_prefix("file:")
      .is_some_and(|path| !a_path(path))
  };
  match key {
    "exec" => false,
    "body" | "bearer" => not_a_file(value),
    "header" => match value.split_once(':') {
      Some((name, value)) => {
        HeaderName::from_bytes(name.trim().as_bytes()).is_err()
          || not_a_file(value)
      }
      None => true,
    },
    "http" => match value.strip_prefix("file:") {
      Some(path) => !a_path(path),
      None => !reads_as_a_url(value),
    },
    "host" => !reads_as_a_url(value),
    "rollout" => shown_in_a_label(value) != value,
    "container" => match value.strip_prefix("label:") {
      Some(label) => {
        let (name, value) =
          label.split_once('=').unwrap_or((label, ""));
        value.contains('=')
          || label.contains(char::is_control)
          || name.trim().contains(|c: char| {
            c.is_whitespace() || SEPARATORS.contains(&c)
          })
      }
      None => shown_in_a_label(value) != value,
    },
    "process" | "ca" | "unix" => !a_path(value),
    "content_type" => {
      let mut parts = value.split(';').map(str::trim);
      let media_type = parts.next().unwrap_or_default();
      value.contains(char::is_control)
        || media_type
          .contains(|c: char| c.is_whitespace() || c == '=')
        || parts.any(|part| {
          part.contains(char::is_whitespace)
            || part.matches('=').count() > 1
        })
    }
    _ => shown(value) != value,
  }
}

/// A hook spec as every log line and span shows it (the hook's
/// label, the startup config, a parse failure):
/// [sanitize_hook_spec], which redacts the values of the keys
/// carrying credentials (`bearer=`, `header=`, the `http=` url's,
/// `host=`), of the spec with every segment that is no hook
/// parameter cut down first. Such a segment is a typo, possibly of
/// a credential that lost its key (`Authorization: Bearer ...`
/// without `header=`): its value is never shown, nor its key unless
/// it reads as a parameter name ([reads_as_key]).
///
/// A text with no `|` is not a hook spec, and a first segment with
/// `=` is not a list of mounts. Such a text is possibly a part of a
/// value that `;` cut in `CICADA_HOOKS` (`header=Cookie: a=1; b=2`):
/// it is not shown. The value of a parameter is not shown when it
/// possibly has the next parameter in it ([hidden_in_a_label]).
pub fn hook_label(spec: &str) -> String {
  let Some((selectors, rest)) = spec.trim().split_once('|') else {
    return REDACTED.to_string();
  };
  let selectors = if selectors.contains('=') {
    REDACTED.to_string()
  } else {
    selectors.to_string()
  };
  let segments = rest.split('|').map(|segment| {
    let segment = segment.trim();
    match segment.split_once('=') {
      Some((key, value))
        if SPEC_KEYS.contains(&key.trim())
          && hidden_in_a_label(key.trim(), value.trim()) =>
      {
        format!("{}={REDACTED}", key.trim())
      }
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

  /// Tells if the hook runs for a refill
  /// ([super::HookTrigger::Refill]). Only a `container=` hook runs for
  /// it. The engine gives the time that each container started. The
  /// hook restarts the containers that started while the target had
  /// no contents. The other hooks have no such time to compare.
  pub fn acts_on_refill(&self) -> bool {
    match self {
      ActionSpec::Container(_) => true,
      #[cfg(test)]
      ActionSpec::Test(_) => true,
      ActionSpec::Service(_)
      | ActionSpec::Http(_)
      | ActionSpec::Exec(_)
      | ActionSpec::Kill(_)
      | ActionSpec::Rollout(_) => false,
    }
  }

  /// Tells if a run for the refill `refill` has work to do. It has
  /// work if a target started in the time of the refill. It also has
  /// work if the engine did not tell when a target started. The
  /// result is `Ok(false)` if no target started in that time. The
  /// dispatcher then does not start the run (refer to
  /// [super::run_once]).
  ///
  /// An error starts the run, and the run tells the error. A hook that
  /// does not run for a refill ([ActionSpec::acts_on_refill]) has no
  /// work.
  pub async fn refill_needed(
    &self,
    refill: &super::Refill,
  ) -> anyhow::Result<bool> {
    match self {
      ActionSpec::Container(action) => {
        action.refill_needed(refill).await
      }
      #[cfg(test)]
      ActionSpec::Test(_) => Ok(true),
      ActionSpec::Service(_)
      | ActionSpec::Http(_)
      | ActionSpec::Exec(_)
      | ActionSpec::Kill(_)
      | ActionSpec::Rollout(_) => Ok(false),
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

  /// The parameters of the action, for the error of an unknown
  /// parameter.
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

/// The parameter of a hook spec that can be in the spec more than
/// one time ([HookParams::all]).
const REPEATABLE: &str = "header";

/// The parameters of a hook spec, as the parsers of the actions read
/// them. A parser reads a parameter with [HookParams::one], or each
/// value of `header=` with [HookParams::all]. An error shows a value
/// only when the value reads as one value ([shown]). A parameter that
/// no parser read is an error at the end ([HookParams::finish]).
pub(super) struct HookParams<'a> {
  pairs: Vec<(&'a str, &'a str)>,
  used: Vec<&'a str>,
}

impl<'a> HookParams<'a> {
  /// Reads the parameters of a hook spec (`rest`). A parameter with
  /// no `=` is an error ([parse_kv_pairs]). A value with a second
  /// parameter in it is also an error: the `|` before that parameter
  /// is not there ([second_parameter]). A parameter that is in the
  /// spec two times is also an error, but not `header=`
  /// ([REPEATABLE]). Only one of the two values can have an effect.
  pub(super) fn new(rest: &'a str) -> anyhow::Result<HookParams<'a>> {
    let pairs = parse_kv_pairs(rest)?;
    for (key, value) in &pairs {
      if let Some(found) = second_parameter(key, value) {
        let e = second_parameter_error(key, found);
        // A url with a space is a url: the error tells how to write
        // the space, if the text is one url.
        return Err(
          if *key == "http" && !value.starts_with("file:") {
            anyhow!("{e} (write %20 for a space in a url)")
          } else {
            e
          },
        );
      }
    }
    for (index, (key, _)) in pairs.iter().enumerate() {
      if *key != REPEATABLE
        && pairs[..index].iter().any(|(known, _)| known == key)
      {
        return Err(if reads_as_key(key) {
          anyhow!(
            "Invalid hook spec | it gives {key}= more than one time: give it one time"
          )
        } else {
          anyhow!(
            "Invalid hook spec | it gives a parameter more than one time (not shown: it does not read as a parameter name)"
          )
        });
      }
    }
    Ok(HookParams {
      pairs,
      used: Vec::new(),
    })
  }

  pub(super) fn has(&self, key: &str) -> bool {
    self.pairs.iter().any(|(k, _)| *k == key)
  }

  /// The value of `key`. A spec gives a parameter one time
  /// ([HookParams::new]).
  pub(super) fn one(&mut self, key: &'a str) -> Option<&'a str> {
    self.used.push(key);
    self.values_of(key).last().copied()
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

  /// Reads a boolean parameter, as the mount specs do: a value that
  /// is not `true` or `false` is an error.
  pub(super) fn bool(
    &mut self,
    key: &'a str,
    default: bool,
  ) -> anyhow::Result<bool> {
    parse_bool_value(key, self.one(key), default)
  }

  /// Reads a parameter that gives a time ([parse_hook_duration]).
  /// The result is `default` for a spec with no such parameter. A
  /// value that is not a time is an error.
  pub(super) fn duration(
    &mut self,
    key: &'a str,
    default: Duration,
  ) -> anyhow::Result<Duration> {
    match self.one(key) {
      None => Ok(default),
      Some(value) => parse_hook_duration(value).map_err(|e| {
        anyhow!(
          "Invalid hook spec parameter {key}={} | {}",
          shown(value),
          cause(value, &e, "expected a time like 500ms, 30s or 5m")
        )
      }),
    }
  }

  /// Rejects a spec that has a parameter that no parser read. An
  /// error in the spelling of a parameter (`signl=HUP`) must not
  /// give a hook with a different effect. The error shows a
  /// parameter only when it reads as a parameter name
  /// ([reads_as_key]). `hint` tells the parameters of the action.
  pub(super) fn finish(self, hint: &str) -> anyhow::Result<()> {
    let mut unknown = Vec::new();
    for (key, _) in &self.pairs {
      if !self.used.contains(key) && !unknown.contains(key) {
        unknown.push(*key);
      }
    }
    if unknown.is_empty() {
      return Ok(());
    }
    Err(anyhow!(
      "The hook does not take the spec parameter(s) {} | {hint}",
      names_for_an_error(&unknown)
    ))
  }
}

/// A hook duration (`debounce=`, and the `timeout=` of `http=` and
/// `exec=`): the mount specs' syntax (`90` = seconds, `30s`, `5m`,
/// `2h`, `1d`) plus milliseconds (`500ms`), since the global
/// `hook_debounce_ms` goes below a second too.
pub(crate) fn parse_hook_duration(
  value: &str,
) -> anyhow::Result<Duration> {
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

/// The end of the error of a text that does not start as a hook
/// spec: no `|` in it, or a first segment with `=`. In a text of
/// specs (`CICADA_HOOKS`, the `HOOKS` line of an env file) `;` and
/// newlines separate the specs, also inside a value. The spec of
/// such a value ends there, and the rest of the value comes to the
/// parser as a spec of its own, eg. `charset=utf-8` of
/// `content_type=text/plain; charset=utf-8`. The parser cannot tell
/// where a spec came from, so the error says what possibly
/// happened.
const CUT_BY_A_SEPARATOR: &str = "in CICADA_HOOKS a ';' or a newline ends a spec, also in a value: if this is the rest of such a value, give that hook in the hooks list of a config file";

impl Hook {
  pub fn parse(
    spec: &str,
    ctx: &ParseContext<'_>,
  ) -> anyhow::Result<Hook> {
    let spec = spec.trim();
    let Some((selectors, rest)) = spec.split_once('|') else {
      return Err(anyhow!(
        "No action in hook spec | expected <mounts>|<action>=<target>|param=value, eg. app|container=app | {CUT_BY_A_SEPARATOR}"
      ));
    };
    let selectors = selectors.trim();
    if selectors.contains('=') {
      return Err(anyhow!(
        "Hook spec starts with a parameter instead of the mounts it applies to | start it with mount names (or * for every mount), then '|' | {CUT_BY_A_SEPARATOR}"
      ));
    }
    let selectors =
      parse_selectors(selectors, ctx.default_mount_root)?;

    let mut params = HookParams::new(rest.trim())?;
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

    let debounce = params
      .one("debounce")
      .map(|value| {
        parse_hook_duration(value).map_err(|e| {
          anyhow!(
            "Invalid hook spec parameter debounce={} | {}",
            shown(value),
            cause(value, &e, "expected a time like 500ms, 30s or 5m")
          )
        })
      })
      .transpose()?;
    let retries = params
      .one("retries")
      .map(|value| {
        value.trim().parse::<u32>().map_err(|e| {
          anyhow!(
            "Invalid hook spec parameter retries={} | {e}",
            shown(value)
          )
        })
      })
      .transpose()?;
    params.finish(action.params_hint())?;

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

  /// In CICADA_HOOKS a `;` or a newline separates two specs, also
  /// inside a value. The rest of such a value comes to the parser
  /// as a spec of its own, whose error says what possibly happened:
  /// the label of such a text shows nothing of it, and the operator
  /// reads one refused spec more than the hooks they gave.
  #[test]
  fn the_rest_of_a_value_cut_by_a_separator_is_told() {
    let hooks = "app|http=http://x/|content_type=text/plain; charset=utf-8\n\
      app|http=http://x/|content_type=text/plain; charset=utf-8|retries=1\n\
      nginx|exec=sh -c 'nginx -t; nginx -s reload'";
    let rests = hooks
      .lines()
      .flat_map(|line| line.split(';').skip(1))
      .collect::<Vec<_>>();
    assert_eq!(
      rests,
      [
        " charset=utf-8",
        " charset=utf-8|retries=1",
        " nginx -s reload'"
      ]
    );
    for rest in rests {
      let error = format!("{:#}", parse(rest).unwrap_err());
      assert!(
        error.contains(
          "in CICADA_HOOKS a ';' or a newline ends a spec, also in a value"
        ),
        "{rest}: {error}"
      );
      // The label shows nothing of the cut value.
      assert!(hook_label(rest).starts_with(REDACTED), "{rest}");
    }
    // A spec that starts as one, but has no action, is told what it
    // lacks only.
    let error = format!("{:#}", parse("app|signal=HUP").unwrap_err());
    assert!(!error.contains("CICADA_HOOKS"), "{error}");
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
    // A method in small letters, and the default method.
    let ActionSpec::Http(action) =
      parse("app|http=http://x/|method=patch").unwrap().action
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
  }

  /// Periphery rejects a hook spec that it cannot read in full.
  /// Such a spec has an unknown parameter, a parameter with no `=`,
  /// a parameter two times, or a value that is not correct. If
  /// Periphery only gave a warning, the hook has an effect that the
  /// spec does not give: `signl=HUP` restarts the container.
  #[test]
  fn a_hook_spec_that_periphery_cannot_read_is_an_error() {
    for (spec, words) in [
      (
        "app|container=web|signl=HUP",
        "The hook does not take the spec parameter(s) 'signl=' | container= hooks take",
      ),
      ("app|exec=true|bogus=1|other=2", "'bogus=', 'other='"),
      ("app|exec=true|method=PUT", "'method=' | exec= hooks take"),
      (
        "app|process=nginx|signal=HUP|timeout=5s",
        "'timeout=' | process= hooks take",
      ),
      (
        "app|rollout=deployment/app|all=true",
        "'all=' | rollout= hooks take",
      ),
      (
        "app|service=stack_app|all=true",
        "'all=' | service= hooks take",
      ),
      (
        "app|http=http://x/|signal=HUP",
        "'signal=' | http= hooks take",
      ),
      (
        "app|exec=true|retries",
        "Invalid spec parameter 'retries' | it has no value",
      ),
      (
        "app|http=http://x/|method=PUT|method=patch",
        "it gives method= more than one time",
      ),
      (
        "app|exec=true|debounce=1s|debounce=2s",
        "it gives debounce= more than one time",
      ),
      (
        "app|exec=true|debounce=soon",
        "Invalid hook spec parameter debounce=soon |",
      ),
      (
        "app|exec=true|debounce=1.5s",
        "Invalid hook spec parameter debounce=1.5s |",
      ),
      (
        "app|exec=true|debounce=ms",
        "Invalid hook spec parameter debounce=ms |",
      ),
      (
        "app|exec=true|retries=many",
        "Invalid hook spec parameter retries=many |",
      ),
      (
        "app|exec=true|retries=-1",
        "Invalid hook spec parameter retries=-1 |",
      ),
      (
        "app|exec=true|timeout=soon",
        "Invalid hook spec parameter timeout=soon |",
      ),
      (
        "app|http=http://x/|timeout=1x",
        "Invalid hook spec parameter timeout=1x |",
      ),
      (
        "app|http=http://x/|insecure=yes",
        "Invalid insecure=yes | expected true or false",
      ),
      ("app|container=web|all=1", "Invalid all=1 |"),
      (
        "app|container=web|timeout=soon",
        "Invalid hook spec parameter timeout=soon |",
      ),
      (
        "app|container=web|t=soon",
        "Invalid hook spec parameter t=soon |",
      ),
      (
        "app|container=web|timeout=5|t=6",
        "timeout= and t= are two names of one parameter",
      ),
      (
        "app|rollout=deployment/app|timeout=x",
        "Invalid hook spec parameter timeout=x |",
      ),
      (
        "app|service=stack_app|timeout=x",
        "Invalid hook spec parameter timeout=x |",
      ),
    ] {
      let e = parse(spec).unwrap_err();
      assert!(format!("{e:#}").contains(words), "{spec}: {e:#}");
    }
    // `header=` is the one parameter that a spec gives more than one
    // time.
    assert!(
      parse("app|http=http://x/|header=A: 1|header=B: 2").is_ok()
    );
    // A parameter that does not read as a parameter name is not in
    // the error: it is possibly a credential.
    for spec in [
      "app|http=http://x/|Authorization: Bearer eyJhbGciOi.p.s",
      "app|http=http://x/|dGhpcyBpcyBhIHRva2VuIQ==",
      "app|http=http://x/|dGhpcyBp=1|dGhpcyBp=2",
    ] {
      let message = format!("{:#}", parse(spec).unwrap_err());
      assert!(
        message.contains("not shown")
          && !message.contains("eyJ")
          && !message.contains("dGhp"),
        "{spec}: {message}"
      );
    }
    // Each correct value is read as before.
    let hook = parse(
      "app|container=web|signal=HUP|all=TRUE|t=30|debounce=5s|retries=0",
    )
    .unwrap();
    assert_eq!(hook.debounce, Some(Duration::from_secs(5)));
    assert_eq!(hook.retries, Some(0));
    let hook = parse("app|container=web|timeout=30").unwrap();
    assert_eq!((hook.debounce, hook.retries), (None, None));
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
    assert!(parse("app|exec=true|debounce=1.5s").is_err());
    assert!(parse("app|exec=true|debounce=ms").is_err());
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
      // The parser refuses the spec. Its error and the label of the
      // spec go to the log and to the refused marker: the two do not
      // show the segment.
      let error = format!("{:#}", parse(spec).unwrap_err());
      assert!(!error.contains(hidden), "{error}");
      let label = hook_label(spec);
      assert_eq!(label, shown);
      assert!(!label.contains(hidden), "{label}");
    }
    // A value that has the next parameter in it, with no `|` between
    // them: the label and the error do not show it.
    let merged = "app|http=https://x/|timeout=5s bearer=tok3n";
    assert_eq!(
      hook_label(merged),
      format!("app|http=https://x/|timeout={REDACTED}")
    );
    let error = format!("{:#}", parse(merged).unwrap_err());
    assert!(
      error.contains(
        "Invalid spec parameter timeout= | its value has 'bearer=' in it: put '|' before bearer="
      ) && !error.contains("tok3n"),
      "{error}"
    );
    // A space before `=`, a name with capital letters, and `\` in
    // the position of `|`.
    for (spec, words) in [
      (
        "app|rollout=deployment/app  namespace = tok3n",
        "rollout= | its value has 'namespace=' in it",
      ),
      (
        "app|http=https://x/hook bearer=tok3n",
        "http= | its value has 'bearer=' in it: put '|' before bearer= (write %20 for a space in a url)",
      ),
      (
        "app|http=/-/reload|unix=/run/x.sock\\bearer=tok3n",
        "unix= | its value has 'bearer=' in it",
      ),
      (
        "app|http=https://x/hook\\bearer=tok3n",
        "http= | its value has 'bearer=' in it",
      ),
    ] {
      let error = format!("{:#}", parse(spec).unwrap_err());
      let label = hook_label(spec);
      assert!(
        error.contains(words)
          && !error.contains("tok3n")
          && !label.contains("tok3n"),
        "{spec}: {error} | {label}"
      );
    }
    // A word with `=` that is not a parameter of a hook is a part of
    // the value. A url can have a space in its query, a label of a
    // container can have spaces at its `=`, and a path can have `=`.
    let telegram = "app|http=https://api.example/bot1/send?chat_id=42&text=config changed&parse_mode=HTML";
    assert!(parse(telegram).is_ok());
    assert_eq!(
      hook_label(telegram),
      format!("app|http=https://api.example/bot1/send?{REDACTED}")
    );
    for spec in [
      "app|container=label: cicada.reload=true",
      "app|container=label:cicada.reload = true",
      "app|container=label: host=web",
      "app|http=http://x/|body=file: /run/a=b.json",
    ] {
      assert!(parse(spec).is_ok(), "{spec}");
    }
    assert_eq!(
      second_parameter(
        "ca",
        "/etc/ssl/CN=Internal Root CA,O=Example.pem"
      ),
      None
    );
    // The label does not show a path or a host with `=`, a label of
    // a container with a second `=`, and a url with `=` before its
    // query: Periphery cannot tell such a text from two values.
    for (spec, key) in [
      ("app|http=http://x/|ca=/etc/ca.pem&bearer=tok3n", "ca"),
      ("app|http=http://x/|unix=/run/x.sock token=tok3n", "unix"),
      (
        "app|container=web|host=tcp://proxy:2375&bearer=tok3n",
        "host",
      ),
      ("app|container=label:role=web token=tok3n", "container"),
      ("app|http=https://x/hook&token=tok3n", "http"),
      ("app|http=https://x/hook#token=tok3n", "http"),
      ("app|http=https://x/hook?a=1#token=tok3n", "http"),
      ("app|http=http://x/|body=file:/run/a=b.json", "body"),
      (
        "app|http=http://x/|content_type=application/json,token=tok3n",
        "content_type",
      ),
      (
        "app|http=http://x/|content_type=application/json&bearer=tok3n",
        "content_type",
      ),
      ("app|container=label:cicada.reload token=tok3n", "container"),
      // A name with capital letters is not a parameter: the parser
      // accepts the spec.
      ("app|http=https://x/hook Bearer=tok3n", "http"),
    ] {
      let label = hook_label(spec);
      assert!(
        label.ends_with(&format!("|{key}={REDACTED}")),
        "{spec}: {label}"
      );
      if let Err(e) = parse(spec) {
        assert!(!format!("{e:#}").contains("tok3n"), "{spec}: {e:#}");
      }
    }
    // The query of a url is not examined: a text in it can have a
    // space and `=`. The label does not show the query.
    for url in [
      "app|http=https://ntfy.example/ops?title=Cicada&message=reloaded service=nginx",
      "app|http=https://x/hook?a=1 bearer=tok3n",
    ] {
      assert!(parse(url).is_ok(), "{url}");
      assert!(
        hook_label(url).ends_with(&format!("?{REDACTED}")),
        "{url}: {}",
        hook_label(url)
      );
    }
    // A url can have `,`, `;` and `=`: a second parameter is found
    // in it only after a space.
    for url in [
      "app|http=http://x/a,method=b",
      "app|http=http://x/a?b=c;method=d",
    ] {
      assert!(parse(url).is_ok(), "{url}");
    }
    assert_eq!(
      hook_label("app|http=http://x/a,b;c"),
      "app|http=http://x/a,b;c"
    );
    // A content type has its parameters after `;`.
    for spec in [
      "app|http=http://x/|content_type=text/plain; charset=utf-8",
      "app|http=http://x/|content_type=text/calendar; method=REQUEST;charset=utf-8",
    ] {
      assert!(parse(spec).is_ok(), "{spec}");
      assert_eq!(hook_label(spec), spec);
    }
    // A label of a container can have `=` and a space. The name of
    // a container is one word.
    let labelled = "app|container=label:role=web server|signal=HUP";
    assert!(parse(labelled).is_ok());
    assert_eq!(hook_label(labelled), labelled);
    let merged = "app|container=label:role=web,all=tok3n";
    assert!(parse(merged).is_err());
    assert_eq!(
      hook_label(merged),
      format!("app|container={REDACTED}")
    );
    // The name of a workload and the name of a container can be
    // longer than a value that an error shows.
    for spec in [
      format!("app|rollout=daemonset/{}", "n".repeat(60)),
      format!("app|container={}", "c".repeat(70)),
    ] {
      assert!(parse(&spec).is_ok(), "{spec}");
      assert_eq!(hook_label(&spec), spec);
    }
    // The value of each other parameter with one word is short: the
    // label does not show a long word, as the error does not.
    for (spec, key) in [
      (
        format!(
          "app|rollout=deployment/app|namespace={}",
          "t".repeat(125)
        ),
        "namespace",
      ),
      (format!("app|service={}", "t".repeat(125)), "service"),
      (
        format!("app|http=http://x/|method={}@", "T".repeat(125)),
        "method",
      ),
      (
        format!("app|container=web|signal={}", "T".repeat(65)),
        "signal",
      ),
    ] {
      let error = format!("{:#}", parse(&spec).unwrap_err());
      assert!(
        error.contains("<not shown: ")
          && hook_label(&spec)
            .ends_with(&format!("|{key}={REDACTED}")),
        "{spec}: {error}"
      );
    }
    // The label shows a command and the body of a request as they
    // are.
    for spec in [
      "app|exec=env timeout=5 true",
      "app|http=http://x/|body=a timeout=5",
    ] {
      assert_eq!(hook_label(spec), spec);
    }
    // A command, the body of a request and the value of a header are
    // free text.
    for spec in [
      "app|exec=env timeout=5 true",
      "app|http=http://x/|body=a timeout=5",
      "app|http=http://x/|header=X-A: v timeout=5",
    ] {
      assert!(parse(spec).is_ok(), "{spec}");
    }
    // The path of `file:` is not free text, and a token is not.
    for (spec, words) in [
      (
        "app|http=http://x/|body=file:/run/body timeout=tok3n",
        "body= | its value has 'timeout=' in it",
      ),
      (
        "app|http=http://x/|header=X-A: file:/run/a,bearer=tok3n",
        "header= | its value has 'bearer=' in it",
      ),
      (
        "app|http=http://x/|bearer=file:/run/token method=tok3n",
        "bearer= | its value has 'method=' in it",
      ),
      (
        "app|http=file:/run/url,bearer=tok3n",
        "http= | its value has 'bearer=' in it",
      ),
      (
        "app|http=http://x/|bearer=tok3n timeout=5s",
        "bearer= | its value has 'timeout=' in it",
      ),
    ] {
      let error = format!("{:#}", parse(spec).unwrap_err());
      let label = hook_label(spec);
      assert!(
        error.contains(words)
          && !error.contains("tok3n")
          && !label.contains("tok3n"),
        "{spec}: {error} | {label}"
      );
    }
    // A second word with no `=`: the errors that show a value show
    // it only when it reads as one value.
    for (spec, key) in [
      ("app|exec=true|debounce=1s tok3n", "debounce"),
      ("app|exec=true|retries=2 tok3n", "retries"),
      ("app|container=web|t=5 tok3n", "t"),
      ("app|container=web|all=true tok3n", "all"),
      ("app|container=web|signal=HUP tok3n", "signal"),
      ("app|http=http://x/|method=POST tok3n", "method"),
      ("app|http=http://x/|insecure=true tok3n", "insecure"),
      ("app|container=web tok3n", "container"),
      ("app|service=stack_app tok3n", "service"),
      ("app|rollout=deployment/app tok3n", "rollout"),
      ("app|rollout=job/app tok3n", "rollout"),
      (
        "app|rollout=deployment/app|namespace=apps tok3n",
        "namespace",
      ),
      ("app|container=web|host=tcp://proxy:2375 tok3n", "host"),
      ("app|container=web|host=ftp://proxy tok3n", "host"),
      ("app|container=web|host=tcp:// tok3n", "host"),
      ("app|http=x/hook tok3n", "http"),
    ] {
      let error = format!("{:#}", parse(spec).unwrap_err());
      let label = hook_label(spec);
      assert!(
        error.contains("<not shown: ")
          && !error.contains("tok3n")
          && label.ends_with(&format!("|{key}={REDACTED}")),
        "{spec}: {error} | {label}"
      );
    }
    // A pid, the path of a certificate file, the name of a header
    // and a content type that are not correct. The label does not
    // show the name of a header that is not the name of a header,
    // and not a content type with a second word.
    for (spec, hidden) in [
      ("app|process=pid:12 tok3n|signal=HUP", false),
      ("app|http=http://x/|ca=/nonexistent/ca tok3n", false),
      ("app|http=http://x/|header=Bad Name tok3n: v", true),
      ("app|http=http://x/|content_type=a\u{7f} tok3n", true),
    ] {
      let error = format!("{:#}", parse(spec).unwrap_err());
      assert!(
        error.contains("<not shown: ") && !error.contains("tok3n"),
        "{spec:?}: {error}"
      );
      assert_eq!(
        !hook_label(spec).contains("tok3n"),
        hidden,
        "{spec:?}"
      );
    }
    assert_eq!(
      hook_label("app|http=http://x/|content_type=text/plain tok3n"),
      format!("app|http=http://x/|content_type={REDACTED}")
    );
    // A value with a second parameter in it is not shown, also when
    // it reads as a value of its parameter in each other way.
    for (spec, key) in [
      (
        "app|http=http://x/|content_type=text/plain; x,bearer=tok3n",
        "content_type",
      ),
      (
        "app|container=web|host=tcp://proxy:2375?x bearer=tok3n",
        "host",
      ),
    ] {
      assert!(parse(spec).is_err(), "{spec}");
      assert!(
        hook_label(spec).ends_with(&format!("|{key}={REDACTED}")),
        "{spec}: {}",
        hook_label(spec)
      );
    }
    // The label shows no value with a control character.
    for (spec, key) in [
      ("app|http=http://x/|unix=/run/x\u{7}.sock", "unix"),
      (
        "app|http=http://x/|content_type=text/plain\u{7}",
        "content_type",
      ),
      ("app|http=file:/run/x\u{7}.url", "http"),
      ("app|http=http://x/\u{7}", "http"),
      ("app|container=label:a\u{7}b", "container"),
      // `\` is the key of `|`: a url with it is not shown.
      ("app|http=https://x/hook\\tok3n", "http"),
    ] {
      assert!(
        hook_label(spec).ends_with(&format!("|{key}={REDACTED}")),
        "{spec:?}: {}",
        hook_label(spec)
      );
    }
    // A text that is not a hook spec is possibly a part of a value
    // that `;` cut in CICADA_HOOKS: the label shows nothing of it.
    for text in ["b=2", "HttpOnly", ""] {
      assert_eq!(hook_label(text), REDACTED, "{text:?}");
    }
    // The label of a correct spec has each value.
    for spec in [
      "app|container=label:cicada.reload=true|signal=HUP|all=true",
      "app|service=stack_app|timeout=30s",
      "app|rollout=statefulset/db|namespace=apps|debounce=500ms",
    ] {
      assert_eq!(hook_label(spec), spec);
    }
    assert_eq!(
      hook_label("a=1|container=web"),
      format!("{REDACTED}|container=web")
    );
    // The label of a hook is the label of its spec.
    assert_eq!(
      parse("app|process=pidfile:/run/app.pid|signal=HUP|retries=2")
        .unwrap()
        .label,
      hook_label(
        "app|process=pidfile:/run/app.pid|signal=HUP|retries=2"
      )
    );
    // Known parameters are shown as before.
    assert_eq!(
      hook_label(
        "app|process=pidfile:/run/app.pid|signal=HUP|retries=2"
      ),
      "app|process=pidfile:/run/app.pid|signal=HUP|retries=2"
    );
  }

  /// A correct value of each parameter of a hook spec. Each sample
  /// also has the other parameters that a spec with this parameter
  /// must have. `body=`, `header=`, `bearer=` and `http=` are there
  /// two times: with a text, and with the path of a file.
  const SAMPLES: [(&str, &str, &str); 29] = [
    ("container", "web", ""),
    ("container", "label:role=web", ""),
    ("container", "label:cicada.reload", ""),
    ("content_type", "application/json", "http=http://x/"),
    ("service", "stack_app", ""),
    ("http", "https://x/hook", ""),
    ("http", "file:/run/webhook.url", ""),
    ("exec", "true", ""),
    ("process", "nginx", "signal=HUP"),
    ("rollout", "deployment/app", ""),
    ("namespace", "apps", "rollout=deployment/app"),
    ("signal", "HUP", "container=web"),
    ("timeout", "5s", "exec=true"),
    ("t", "5", "container=web"),
    ("host", "tcp://proxy:2375", "container=web"),
    ("all", "true", "container=web"),
    ("method", "PUT", "http=http://x/"),
    ("header", "X-A: v", "http=http://x/"),
    ("header", "X-A: file:/run/a", "http=http://x/"),
    ("bearer", "s3cret", "http=http://x/"),
    ("bearer", "file:/run/token", "http=http://x/"),
    ("body", "a", "http=http://x/"),
    ("body", "file:/run/body", "http=http://x/"),
    (
      "content_type",
      "text/plain; charset=utf-8",
      "http=http://x/",
    ),
    ("insecure", "true", "http=http://x/"),
    ("ca", "/etc/ca.pem", "http=http://x/"),
    ("unix", "/run/x.sock", "http=http://x/"),
    ("debounce", "1s", "exec=true"),
    ("retries", "2", "exec=true"),
  ];

  /// No value of a hook spec has a second parameter of a hook in it,
  /// after a space, `,`, `;` or `\`. The parser rejects the spec,
  /// and the error and the label do not show the text. A word with
  /// `=` that is not a parameter is not always an error, but no
  /// label and no error shows it. The test tells each value that is
  /// not examined: the text of the operator, and a text that
  /// Periphery cannot tell from a correct value.
  #[test]
  fn no_value_of_a_hook_spec_has_a_second_parameter() {
    for key in SPEC_KEYS {
      assert!(
        SAMPLES.iter().any(|(sample, _, _)| *sample == key),
        "{key} has no sample"
      );
    }
    for (key, value, rest) in SAMPLES {
      let spec = |value: &str| match rest {
        "" => format!("app|{key}={value}"),
        rest => format!("app|{rest}|{key}={value}"),
      };
      // The label of a correct spec shows each value: only the
      // credentials are hidden.
      let correct = spec(value);
      assert_eq!(
        hook_label(&correct),
        sanitize_hook_spec(&correct),
        "{correct}"
      );
      let a_file = value.contains("file:");
      let a_url = key == "http" && !a_file;
      // A command, the body of a request and the value of a header
      // are the text of the operator.
      let free = key == "exec"
        || (matches!(key, "body" | "header") && !a_file);
      for separator in [" ", ",", ";", "\t", "\\", " , "] {
        // A parameter of a hook. A url can have `,` and `;`, and a
        // content type has its parameters after `;`.
        let known = spec(&format!("{value}{separator}bearer=tok3n"));
        let as_a_correct_value = (a_url
          && matches!(separator, "," | ";"))
          || (key == "content_type" && separator == ";");
        if free || as_a_correct_value {
          assert!(parse(&known).is_ok(), "{known:?}");
        } else {
          let error = format!("{:#}", parse(&known).unwrap_err());
          assert!(
            error.contains(&format!(
              "Invalid spec parameter {key}= | its value has 'bearer=' in it: put '|' before bearer="
            )) && !error.contains("tok3n"),
            "{known:?}: {error}"
          );
        }
        // A word with `=` that is not a parameter. The parser can
        // accept it.
        let other = spec(&format!("{value}{separator}x=tok3n"));
        if let Err(e) = parse(&other) {
          assert!(
            !format!("{e:#}").contains("tok3n"),
            "{other:?}: {e:#}"
          );
        }
        // The label shows the two texts only as free text, and as
        // a parameter of a content type.
        let shows = (key == "exec" || (key == "body" && !a_file))
          || (key == "content_type" && separator == ";");
        for spec in [&known, &other] {
          assert_eq!(
            hook_label(spec).contains("tok3n"),
            shows,
            "{spec:?}: {}",
            hook_label(spec)
          );
        }
      }
      // A second word with no `=`. An error does not show it. The
      // label shows it only where a value can have a space: free
      // text, a path, and a label of a container.
      let spec = spec(&format!("{value} tok3n"));
      if let Err(e) = parse(&spec) {
        assert!(
          !format!("{e:#}").contains("tok3n"),
          "{spec:?}: {e:#}"
        );
      }
      let with_a_space =
        matches!(key, "exec" | "process" | "ca" | "unix")
          || (key == "body" && !a_file)
          || a_file
          || (value.starts_with("label:") && value.contains('='));
      assert_eq!(
        hook_label(&spec).contains("tok3n"),
        with_a_space,
        "{spec:?}: {}",
        hook_label(&spec)
      );
    }
  }

  /// An error of the parser does not show the path of a url file
  /// with `=`: it is possibly a path and a second text.
  #[test]
  fn the_path_of_a_url_file_with_an_equals_sign_is_not_shown() {
    let dir = crate::tests::util::temp_root("hook-spec-odd-url");
    let file = dir.join("hook token=tok3n.url");
    std::fs::write(&file, "not a url").unwrap();
    let spec = format!("app|http=file:{}", file.display());
    let error = format!("{:#}", parse(&spec).unwrap_err());
    assert!(
      error.contains("Invalid url in http=file:<not shown: ")
        && !error.contains("tok3n"),
      "{error}"
    );
    assert!(!hook_label(&spec).contains("tok3n"));
    // A path with no `=` is in the error.
    let plain = dir.join("hook.url");
    std::fs::write(&plain, "not a url").unwrap();
    let error = format!(
      "{:#}",
      parse(&format!("app|http=file:{}", plain.display()))
        .unwrap_err()
    );
    assert!(
      error.contains(&format!(
        "Invalid url in http=file:{}",
        plain.display()
      )),
      "{error}"
    );
    let _ = std::fs::remove_dir_all(&dir);
  }

  #[test]
  fn http_url_from_a_file() {
    let dir = crate::tests::util::temp_root("hook-spec-url");
    let file = dir.join("webhook.url");
    let spec = format!("app|http=file:{}", file.display());

    // Read at parse time: a url the file holds is checked then,
    // and a bad one refuses the spec, naming only the file. This
    // file is outside the mounts, the operator's: one inside a
    // mount only warns (a_bad_url_in_a_mount_only_warns_at_startup).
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

  /// At startup, a url file inside a mount holds what an earlier run
  /// of the mount synced: the mount writes it again after the hooks
  /// are parsed, and a hook is parsed once per process. A url there
  /// that the hook cannot call keeps the hook, with a warning, as a
  /// file not there yet does. Refused, the hook stayed refused (and
  /// Periphery unhealthy) after the url was fixed in Cicada and
  /// synced. Outside the mounts the file is the operator's, and a
  /// bad url in it still refuses the spec.
  #[test]
  fn a_bad_url_in_a_mount_only_warns_at_startup() {
    use crate::tests::util::Logged;
    let dir = crate::tests::util::temp_root("hook-spec-mounted-url");
    let file = dir.join("SLACK_WEBHOOK_URL");
    let mountpoints = [dir.clone()];
    let mounted = ParseContext {
      mountpoints: &mountpoints,
      ..ctx()
    };
    for (url, rest) in [
      // No scheme, as a writer of the secret may store it.
      ("hooks.slack.com/services/T0/B0/token-one", ""),
      ("ftp://host/token-two", ""),
      // Credentials next to bearer=.
      ("https://u:token-three@host/hook", "|bearer=t"),
    ] {
      std::fs::write(&file, url).unwrap();
      let spec = format!("app|http=file:{}{rest}", file.display());
      let logged = Logged::start();
      let parsed = Hook::parse(&spec, &mounted);
      let warned = logged.lines(tracing::Level::WARN);
      drop(logged);
      assert!(parsed.is_ok(), "{spec}: {:#}", parsed.unwrap_err());
      assert!(
        warned.iter().any(|line| {
          line.contains("Invalid url in http=file:")
            && line.ends_with("the hook fails until it holds a url")
        }),
        "{spec}: {warned:#?}"
      );
      assert!(
        warned.iter().all(|line| !line.contains("token-")),
        "{warned:#?}"
      );
      // The same file outside the mounts is refused.
      let err = format!("{:#}", parse(&spec).unwrap_err());
      assert!(
        err.contains("Invalid url in http=file:")
          && !err.contains("token-"),
        "{spec}: {err}"
      );
    }
    // A url it can call: no warning about the url.
    std::fs::write(&file, "https://hooks.example/reload").unwrap();
    let logged = Logged::start();
    let spec = format!("app|http=file:{}", file.display());
    assert!(Hook::parse(&spec, &mounted).is_ok());
    assert!(logged.lines(tracing::Level::WARN).is_empty());
    drop(logged);
    std::fs::remove_dir_all(&dir).unwrap();
  }
}
