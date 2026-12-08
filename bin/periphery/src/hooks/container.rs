//! The `container=` action: restart a container, or send it a signal,
//! through the container engine's API. That is the Docker Engine
//! API, the one engine API with more than one implementation:
//! Docker's own, and Podman's compatibility API (`podman system
//! service`). OCI standardizes the runtime, the images and the
//! registries, not an engine API; containerd and CRI-O serve none
//! over HTTP (`rollout=` and `exec=` cover them). Built on the same
//! http client as [super::http]: a kill is `POST
//! /containers/{id}/kill?signal=`, a restart `POST
//! /containers/{id}/restart`, a `label:` target a filtered `GET
//! /containers/json`.
//!
//! The API is reached at `container_host` (or the spec's `host=`),
//! found when blank (see [ContainerHost::configured]): the socket
//! itself (`unix:///var/run/docker.sock`,
//! `unix:///run/podman/podman.sock`; root equivalent, since whoever
//! talks to it can start a privileged container) or a socket proxy
//! such as tecnativa/docker-socket-proxy limiting what periphery may
//! do (`POST=1 ALLOW_RESTARTS=1` permits exactly stop, restart and
//! kill by name; `label:` targeting also needs `CONTAINERS=1`, which
//! opens the container list, inspect, create and exec).
//!
//! A container a label matches is not restarted when it is a task
//! of a Docker Swarm service: the engine starts it again while
//! Swarm, which saw its task end, starts a replacement, and the old
//! one keeps running beside it, a task of no service. Restarting a
//! service is asked of Swarm (`service=`, see [super::service]). A
//! signal reaches a task like any other container. A container
//! named is not looked up: a task's name ends with its id, which no
//! hook names for long.
//!
//! For a refill (refer to [super::Refill]), the hook restarts only the
//! containers that started while the targets had no contents. The
//! inspect of each container (`GET /containers/{id}/json`) gives the
//! time that it started. A socket proxy must let Periphery get the
//! inspect (`CONTAINERS=1`), also for a container that the spec names.
//! If the engine does not give the time, the hook does not restart the
//! container, and it gives a warning. A refill does not start a
//! container that does not run: for example, a person stopped it.
//! This is important when the time of the refill has no start: the
//! start time of each stopped container is then in that time.

use std::{
  fmt,
  os::unix::fs::FileTypeExt as _,
  path::PathBuf,
  sync::OnceLock,
  time::{Duration, SystemTime},
};

use anyhow::{Context as _, anyhow};
use cicada_client::reqwest::{self, Client, Response, StatusCode};
use serde::Deserialize;

use super::{
  HookChange, HookTrigger, ParseContext, Refill, RunOutput,
  http::{body_start, excerpt},
  show_time,
  signal::{Signal, parse_signal},
  spec::HookParams,
};

/// Every request path starts with this. Empty selects the engine's
/// current API version; Docker documents that as deprecated, so a
/// pinned `/v1.41` is a one-line change here (Podman's compatibility
/// API takes the same prefix).
const API_PREFIX: &str = "";
/// The sockets a blank `container_host` looks for, in this order:
/// Docker's (which the `podman-docker` package links to Podman's),
/// rootful Podman's, then rootless Podman's under the runtime
/// directory of Periphery's own user (see [candidate_sockets]).
const DOCKER_SOCKET: &str = "/var/run/docker.sock";
const PODMAN_SOCKET: &str = "/run/podman/podman.sock";
const ROOTLESS_PODMAN_SOCKET: &str = "podman/podman.sock";
/// Every request but a restart: listing and killing answer at once.
#[cfg(not(test))]
const CLIENT_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(test)]
const CLIENT_TIMEOUT: Duration = Duration::from_secs(2);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// A restart answers once the container stopped and started again:
/// its request may take the stop timeout (`timeout=`) plus this.
#[cfg(not(test))]
const START_MARGIN: Duration = Duration::from_secs(30);
#[cfg(test)]
const START_MARGIN: Duration = Duration::from_secs(3);
/// How long a restart without `timeout=` may take. The container's
/// own stop timeout applies then (compose `stop_grace_period`, 10s
/// when unset), which periphery cannot read without an inspect a
/// socket proxy may deny.
#[cfg(not(test))]
const RESTART_CEILING: Duration = Duration::from_secs(300);
#[cfg(test)]
const RESTART_CEILING: Duration = Duration::from_secs(6);
/// `tcp://host` without a port, as the docker CLI reads it.
const DEFAULT_PORT: u16 = 2375;
/// The label Swarm puts on the container of a task: the name of the
/// task's service.
const SWARM_SERVICE_LABEL: &str = "com.docker.swarm.service.name";

#[derive(Debug, Clone)]
pub struct ContainerAction {
  pub target: ContainerTarget,
  /// `signal=`: kill with it instead of restarting.
  pub signal: Option<Signal>,
  /// `timeout=`: seconds a restart waits for the container to stop
  /// before killing it (the API's `t`). Unset, the container's own
  /// stop timeout applies.
  pub stop_timeout: Option<u64>,
  /// `all=`: a label also matches stopped containers, which a
  /// restart then starts.
  pub all: bool,
  pub host: ContainerHost,
  client: Client,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContainerTarget {
  Name(String),
  Label {
    key: String,
    value: Option<String>,
  },
  /// The tasks of a Swarm service which run on the engine's own
  /// node, found by the label Swarm puts on them: what a `service=`
  /// hook signals (see [ContainerAction::signal_tasks]). No
  /// `container=` spec parses to it.
  Tasks(String),
}

impl fmt::Display for ContainerTarget {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      ContainerTarget::Name(name) => f.write_str(name),
      ContainerTarget::Label {
        key,
        value: Some(value),
      } => write!(f, "label:{key}={value}"),
      ContainerTarget::Label { key, value: None } => {
        write!(f, "label:{key}")
      }
      ContainerTarget::Tasks(service) => {
        write!(f, "the tasks of service {service}")
      }
    }
  }
}

/// Where the engine's API is: `DOCKER_HOST` / `CONTAINER_HOST`
/// syntax, see [Self::parse].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContainerHost {
  Unix(PathBuf),
  /// The base url, no trailing slash.
  Http(String),
}

impl ContainerHost {
  /// The configured `container_host`, or blank the first engine
  /// socket of [candidate_sockets] which exists, found and logged
  /// once. None existing, the Docker socket stands: the hook parses,
  /// and each run reports the missing socket.
  pub fn configured(value: &str) -> anyhow::Result<ContainerHost> {
    if !value.trim().is_empty() {
      return ContainerHost::parse(value).context(
        "Invalid container_host in the periphery config or environment",
      );
    }
    static FOUND: OnceLock<ContainerHost> = OnceLock::new();
    Ok(
      FOUND
        .get_or_init(|| {
          let candidates = candidate_sockets(
            std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
          );
          match autodetect(&candidates) {
            Some(path) => {
              info!(
                "[HOOK] container: container_host is unset, using the engine socket at {}",
                path.display()
              );
              ContainerHost::Unix(path)
            }
            None => {
              warn!(
                "[HOOK] container: container_host is unset, and no engine socket exists at {} | set container_host, or bind the socket into the container",
                candidates
                  .iter()
                  .map(|path| path.display().to_string())
                  .collect::<Vec<_>>()
                  .join(", ")
              );
              ContainerHost::Unix(PathBuf::from(DOCKER_SOCKET))
            }
          }
        })
        .clone(),
    )
  }

  /// Gets the API of the container engine, if this Periphery has
  /// one: the configured `container_host`, or the first engine
  /// socket that is there. The result is `None` when the setting
  /// is empty and no engine socket is there. This function gives
  /// no warning for that, because the API is not necessary for
  /// the caller.
  pub(crate) fn available(
    value: &str,
  ) -> anyhow::Result<Option<ContainerHost>> {
    if value.trim().is_empty() {
      let candidates = candidate_sockets(
        std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
      );
      if autodetect(&candidates).is_none() {
        return Ok(None);
      }
    }
    ContainerHost::configured(value).map(Some)
  }

  /// `DOCKER_HOST` / `CONTAINER_HOST` syntax: `unix:///path.sock` (or
  /// a bare absolute path), `tcp://host[:2375]`, `http(s)://host:port`.
  pub fn parse(host: &str) -> anyhow::Result<ContainerHost> {
    let host = host.trim();
    if let Some(path) = host.strip_prefix("unix://") {
      if path.is_empty() {
        return Err(anyhow!(
          "Invalid container host {host:?} | no socket path"
        ));
      }
      return Ok(ContainerHost::Unix(PathBuf::from(path)));
    }
    if host.starts_with('/') {
      return Ok(ContainerHost::Unix(PathBuf::from(host)));
    }
    if let Some(rest) = host.strip_prefix("tcp://") {
      let rest = rest.trim_end_matches('/');
      if rest.is_empty() {
        return Err(anyhow!(
          "Invalid container host {:?} | no address",
          crate::spec::shown_url(host)
        ));
      }
      let address = rest.rsplit_once('@').map_or(rest, |(_, a)| a);
      let url = if has_port(address) {
        format!("http://{rest}")
      } else {
        format!("http://{rest}:{DEFAULT_PORT}")
      };
      return http_base(&url, host).map(ContainerHost::Http);
    }
    if host.starts_with("http://") || host.starts_with("https://") {
      return http_base(host, host).map(ContainerHost::Http);
    }
    Err(anyhow!(
      "Invalid container host {:?} | expected unix:///path/to/engine.sock, tcp://host:2375 or http://host:2375",
      crate::spec::shown_url(host)
    ))
  }

  /// The host of a hook: its spec's `host=`, else the configured
  /// one ([Self::configured]).
  pub(super) fn of(
    params: &mut HookParams<'_>,
    ctx: &ParseContext<'_>,
  ) -> anyhow::Result<ContainerHost> {
    match params.one("host") {
      Some(host) => ContainerHost::parse(host),
      None => ContainerHost::configured(ctx.container_host),
    }
  }

  /// The base of every request url: the host part is ignored on a
  /// unix socket, but the url needs one.
  fn base(&self) -> &str {
    match self {
      ContainerHost::Unix(_) => "http://docker",
      ContainerHost::Http(base) => base,
    }
  }

  /// The url of an API path (`/containers/json`) on this host.
  pub(crate) fn url(&self, path: &str) -> String {
    format!("{}{API_PREFIX}{path}", self.base())
  }

  /// A client for the API on this host, `timeout` bounding each of
  /// its requests which sets no other.
  pub(crate) fn client(
    &self,
    timeout: Duration,
  ) -> anyhow::Result<Client> {
    let mut builder = Client::builder()
      .timeout(timeout)
      .connect_timeout(CONNECT_TIMEOUT)
      .redirect(reqwest::redirect::Policy::none());
    if let ContainerHost::Unix(path) = self {
      builder = builder.unix_socket(path.clone());
    }
    builder
      .build()
      .context("Failed to build the container API client")
  }
}

/// The base url of a tcp:// or http(s):// host (`host`, as given,
/// for messages): no trailing slash, no query, and no credentials.
/// Those would end up in log lines, and the daemon takes none, so
/// both schemes drop them alike with a warning.
fn http_base(url: &str, host: &str) -> anyhow::Result<String> {
  let mut url = reqwest::Url::parse(url).map_err(|e| {
    anyhow!(
      "Invalid container host {:?} | {e}",
      crate::spec::shown_url(host)
    )
  })?;
  if !url.username().is_empty() || url.password().is_some() {
    warn!(
      "Ignoring the credentials in container host {:?} | the engine's API takes none, and they would be logged",
      crate::spec::shown_url(host)
    );
  }
  let _ = url.set_username("");
  let _ = url.set_password(None);
  url.set_query(None);
  url.set_fragment(None);
  Ok(url.to_string().trim_end_matches('/').to_string())
}

/// Whether `host[:port]` ends in a port, an IPv6 literal in brackets
/// (`[::1]`, `[::1]:2376`) included.
fn has_port(address: &str) -> bool {
  let after_host = match address.rsplit_once(']') {
    Some((_, rest)) => rest,
    None => address,
  };
  matches!(
    after_host.rsplit_once(':'),
    Some((_, port))
      if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit())
  )
}

/// Docker's container name rule, Podman's too, and what the socket
/// proxy's path filter accepts.
fn valid_container_name(name: &str) -> bool {
  let mut chars = name.chars();
  name.len() >= 2
    && chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
    && chars.all(|c| {
      c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')
    })
}

#[derive(Deserialize)]
struct ContainerSummary {
  #[serde(rename = "Id")]
  id: String,
  #[serde(rename = "Names", default)]
  names: Vec<String>,
  /// Read for one label alone: whatever else an engine answers here
  /// (`null` for a container without labels) is no label.
  #[serde(rename = "Labels", default)]
  labels: serde_json::Value,
}

/// What [ContainerAction::resolve] came to.
enum Listed {
  Found(Vec<Found>),
  /// The engine refused the list in a way a retry would not change
  /// (warned about): what it answered.
  Refused(String),
}

/// A container to act on.
struct Found {
  /// What the API is asked by: the id a list gave, else the name.
  id: String,
  /// For the log lines.
  name: String,
  /// The Swarm service it is a task of, when a list told its
  /// labels.
  service: Option<String>,
}

#[derive(Deserialize)]
struct ApiError {
  message: String,
}

/// The inspect of a container, as far as a refill reads it.
#[derive(Deserialize)]
struct Inspected {
  #[serde(rename = "State", default)]
  state: InspectedState,
}

#[derive(Default, Deserialize)]
struct InspectedState {
  /// The status of the container, for example `running`, `created`
  /// or `exited`.
  #[serde(rename = "Status", default)]
  status: String,
  /// `true` if the container runs. Docker also gives `true` while it
  /// waits to start the container again (`restarting`).
  #[serde(rename = "Running", default)]
  running: bool,
  /// `true` while the engine waits to start the container again,
  /// because of its restart policy.
  #[serde(rename = "Restarting", default)]
  restarting: bool,
  /// The time that the container started, in RFC 3339. Docker and
  /// Podman give the zero time of Go (`0001-01-01T00:00:00Z`) for a
  /// container that did not start.
  #[serde(rename = "StartedAt", default)]
  started_at: String,
}

/// When a container started, from its inspect
/// ([ContainerAction::started]).
#[derive(Debug, PartialEq, Eq)]
enum StartTime {
  /// The container runs, or the engine waits to start it again. It
  /// started at this time.
  At(SystemTime),
  /// The container does not run. The text is its status, for example
  /// `exited`. A refill does not start the container.
  Stopped(String),
  /// The engine has no such container.
  Gone,
  /// The engine did not give the time. `denied` is `true` for a
  /// status of 403, for example from a socket proxy. `why` is the
  /// response.
  Untold { denied: bool, why: String },
}

/// Reads the start time of a container from the state of its
/// inspect (`state`).
fn start_time(state: &InspectedState) -> StartTime {
  if !state.running && !state.restarting {
    return StartTime::Stopped(state.status.clone());
  }
  let text = &state.started_at;
  match chrono::DateTime::parse_from_rfc3339(text) {
    Ok(at) if at.timestamp() > 0 => {
      StartTime::At(SystemTime::from(at))
    }
    Ok(_) => StartTime::Untold {
      denied: false,
      why: format!("the start time {text:?} is the zero time"),
    },
    Err(e) => StartTime::Untold {
      denied: false,
      why: format!("the start time {text:?} is not a time: {e}"),
    },
  }
}

/// Gives the warning that the engine did not give the time that the
/// container `name` started. `why` is the response. If `denied` is
/// `true`, the warning also gives the procedure for a socket proxy.
/// `verb` is the name of the hook operation, for example `restart`.
fn warn_untold(name: &str, why: &str, denied: bool, verb: &str) {
  if denied {
    warn!(
      "[HOOK] container: cannot tell when {name} started ({why}), nothing to {verb} for the refill | a socket proxy must allow the inspect (tecnativa/docker-socket-proxy: CONTAINERS=1)"
    );
  } else {
    warn!(
      "[HOOK] container: cannot tell when {name} started ({why}), nothing to {verb} for the refill"
    );
  }
}

/// The text of a response with the status `status` and the error
/// message `message` ([error_message]). A response with no body has
/// its status as the message. The text then shows the status one
/// time.
fn answered(status: StatusCode, message: String) -> String {
  if message == status.to_string() {
    message
  } else {
    format!("{status}: {message}")
  }
}

/// Reads the stop timeout of a container hook, in seconds: the
/// value of `timeout=` or of `t=` (`key`). A value that is not a
/// time is an error, with the name that the spec gives.
fn stop_timeout(key: &str, value: &str) -> anyhow::Result<u64> {
  crate::options::parse_duration(value)
    .map(|timeout| timeout.as_secs())
    .map_err(|e| {
      anyhow!(
        "Invalid hook spec parameter {key}={} | {}",
        crate::spec::shown(value),
        crate::spec::cause(
          value,
          &e,
          "expected a time like 30s or 5m"
        )
      )
    })
}

impl ContainerAction {
  pub(super) fn parse(
    target: &str,
    params: &mut HookParams<'_>,
    ctx: &ParseContext<'_>,
  ) -> anyhow::Result<ContainerAction> {
    let target = match target.strip_prefix("label:") {
      Some(label) => {
        let label = label.trim();
        let (key, value) = match label.split_once('=') {
          Some((key, value)) => {
            (key.trim(), Some(value.trim().to_string()))
          }
          None => (label, None),
        };
        if key.is_empty() {
          return Err(anyhow!(
            "Invalid container=label: | the label has no key: expected label:<key>=<value> or label:<key>"
          ));
        }
        ContainerTarget::Label {
          key: key.to_string(),
          value,
        }
      }
      None => {
        if !valid_container_name(target) {
          return Err(anyhow!(
            "Invalid container={} | a container name is letters, digits, '_', '.' and '-', or use label:<key>=<value>",
            crate::spec::shown(target)
          ));
        }
        ContainerTarget::Name(target.to_string())
      }
    };
    let host = ContainerHost::of(params, ctx)?;
    let signal =
      params.one("signal").map(parse_signal).transpose()?;
    // `timeout=` and `t=` are two names of one parameter.
    let stop_timeout = match (params.one("timeout"), params.one("t"))
    {
      (Some(_), Some(_)) => {
        return Err(anyhow!(
          "Invalid hook spec | timeout= and t= are two names of one parameter: give one of them"
        ));
      }
      (Some(value), None) => Some(stop_timeout("timeout", value)?),
      (None, Some(value)) => Some(stop_timeout("t", value)?),
      (None, None) => None,
    };
    let all = params.bool("all", false)?;
    let client = host.client(CLIENT_TIMEOUT)?;

    Ok(ContainerAction {
      target,
      signal,
      stop_timeout,
      all,
      host,
      client,
    })
  }

  /// What a `service=` hook with `signal=` runs: `signal` to the
  /// tasks of the Swarm service which run on the node of the engine
  /// at `host`, its other nodes' tasks being their own Periphery's.
  pub(super) fn signal_tasks(
    service: &str,
    signal: Signal,
    host: ContainerHost,
    client: Client,
  ) -> ContainerAction {
    ContainerAction {
      target: ContainerTarget::Tasks(service.to_string()),
      signal: Some(signal),
      stop_timeout: None,
      all: false,
      host,
      client,
    }
  }

  pub fn describe(&self) -> String {
    match &self.signal {
      Some(signal) => {
        format!("container kill -s {signal} {}", self.target)
      }
      None => format!("container restart {}", self.target),
    }
  }

  pub async fn run(
    &self,
    change: &HookChange,
    output: &RunOutput,
  ) -> anyhow::Result<()> {
    let containers = match (self.resolve().await?, &self.target) {
      (Listed::Found(containers), _) => containers,
      // Whether a task runs here was not told.
      (Listed::Refused(answer), ContainerTarget::Tasks(service)) => {
        output.push(format!(
          "the engine refused to list the tasks of service {service} on its node ({answer})"
        ));
        return Ok(());
      }
      (Listed::Refused(_), _) => Vec::new(),
    };
    if containers.is_empty() {
      match &self.target {
        // Every node's Periphery runs the hook, and a service has
        // tasks on some of the nodes: nothing is wrong here.
        ContainerTarget::Tasks(service) => info!(
          "[HOOK] service: no task of {service} runs on this node, nothing to {}",
          self.verb()
        ),
        target => warn!(
          "[HOOK] container: no container matches {target} | nothing to {}",
          self.verb()
        ),
      }
      output.push(match &self.target {
        ContainerTarget::Tasks(service) => format!(
          "no task of service {service} runs on this node, nothing to {}",
          self.verb()
        ),
        target => format!(
          "no container matches {target}, nothing to {}",
          self.verb()
        ),
      });
      return Ok(());
    }
    // A refill: only the containers that started while the targets
    // had no contents read them empty.
    let containers = match change.trigger {
      HookTrigger::Refill(refill) => {
        self.started_in(&refill, containers, output).await?
      }
      HookTrigger::Sync | HookTrigger::Event => containers,
    };
    // One after another, a rolling restart of label-matched
    // replicas. Each request carries its own timeout, which bounds
    // the attempt (the dispatcher sets none for container).
    let mut failed = None;
    for Found { id, name, service } in containers {
      // A task of a Swarm service: see the module docs. Told by the
      // labels of a list; a task named in full (`app.1.<task id>`,
      // a name which goes with the task) is not looked up for them.
      if let (None, Some(service)) = (&self.signal, &service) {
        warn!(
          "[HOOK] container: {name} is a task of the Swarm service {service}, not restarting it | the engine would start it again beside the replacement Swarm starts for it: restart the service with service={service}, or signal its tasks with signal="
        );
        output.push(format!(
          "container {name} is a task of the Swarm service {service}, not restarted | use service={service}"
        ));
        continue;
      }
      if let Err(e) = self.act(&id, &name, output).await {
        failed.get_or_insert(e);
      }
    }
    // A retry hits the ones that succeeded again: a spare restart
    // beats a container left on stale configuration.
    failed.map_or(Ok(()), Err)
  }

  /// Tells if a run for the refill `refill` has work to do (refer to
  /// [super::spec::ActionSpec::refill_needed]). The run then tells the
  /// result for each container: this function writes no log line at
  /// the info level.
  ///
  /// If the engine rejects the list of a `label:` target, the list
  /// gives a warning ([ContainerAction::resolve]). If the engine
  /// rejects the inspect of a container (status 403), this function
  /// gives the warning. For example, an operator selected a socket
  /// proxy that does not let Periphery get the inspect. A run cannot
  /// find more, and a report at each start of Periphery has no use.
  /// The result is then `false`.
  pub(super) async fn refill_needed(
    &self,
    refill: &Refill,
  ) -> anyhow::Result<bool> {
    let containers = match self.resolve().await? {
      Listed::Found(containers) => containers,
      Listed::Refused(_) => return Ok(false),
    };
    for container in &containers {
      match self.started(&container.id).await? {
        StartTime::At(at) if refill.contains(at) => return Ok(true),
        StartTime::Untold { denied: true, why } => {
          warn_untold(&container.name, &why, true, &self.verb())
        }
        StartTime::Untold { denied: false, .. } => return Ok(true),
        StartTime::At(_)
        | StartTime::Stopped(_)
        | StartTime::Gone => {}
      }
    }
    Ok(false)
  }

  /// Gets the containers of `containers` that started in the time of
  /// the refill `refill`: these containers read an empty target. For
  /// each other container, the function gives the cause in the log
  /// and in `output`: the hook does not restart it.
  async fn started_in(
    &self,
    refill: &Refill,
    containers: Vec<Found>,
    output: &RunOutput,
  ) -> anyhow::Result<Vec<Found>> {
    let verb = self.verb();
    let mut started = Vec::new();
    for container in containers {
      let name = container.name.clone();
      match self.started(&container.id).await? {
        StartTime::At(at) if refill.contains(at) => {
          debug!(
            "[HOOK] container: {name} started at {} while the mounts had no contents",
            show_time(at)
          );
          output.push(format!(
            "container {name} started at {}, while the mounts had no contents",
            show_time(at)
          ));
          started.push(container);
        }
        StartTime::At(at) => {
          let when = if at < refill.until {
            "before the mounts were cleared"
          } else {
            "after the mounts were filled"
          };
          info!(
            "[HOOK] container: {name} started at {}, {when}: nothing to {verb}",
            show_time(at)
          );
          output.push(format!(
            "container {name} started at {}, {when}: nothing to {verb}",
            show_time(at)
          ));
        }
        StartTime::Stopped(status) => {
          let status = if status.is_empty() {
            "not running".to_string()
          } else {
            status
          };
          info!(
            "[HOOK] container: {name} is {status}, nothing to {verb}"
          );
          output.push(format!(
            "container {name} is {status}, nothing to {verb}"
          ));
        }
        StartTime::Gone => {
          info!(
            "[HOOK] container: no such container: {name}, nothing to {verb}"
          );
          output.push(format!("no such container: {name}"));
        }
        StartTime::Untold { denied, why } => {
          warn_untold(&name, &why, denied, &verb);
          output.push(format!(
            "cannot tell when container {name} started ({why}), not acted on"
          ));
        }
      }
    }
    Ok(started)
  }

  /// Gets the time that the container `id` started, from its inspect
  /// (`GET /containers/{id}/json`). The result is an error if the
  /// engine sends no response, or a response with a status of 5xx. A
  /// run then tries again.
  async fn started(&self, id: &str) -> anyhow::Result<StartTime> {
    let url = self.url(&format!("/containers/{id}/json"));
    let response =
      self.client.get(&url).send().await.map_err(|e| {
        anyhow!(
          "container: failed to inspect {id} | {}",
          e.without_url()
        )
      })?;
    let status = response.status();
    match status.as_u16() {
      200 => {}
      404 => return Ok(StartTime::Gone),
      400..=499 => {
        return Ok(StartTime::Untold {
          denied: status == StatusCode::FORBIDDEN,
          why: answered(status, error_message(response).await),
        });
      }
      _ => {
        return Err(anyhow!(
          "container: inspecting {id} failed | {status}: {}",
          error_message(response).await
        ));
      }
    }
    let inspected =
      response.json::<Inspected>().await.map_err(|e| {
        anyhow!(
          "container: unexpected inspect of {id} | {}",
          e.without_url()
        )
      })?;
    Ok(start_time(&inspected.state))
  }

  /// How long a restart request may take: the stop timeout plus
  /// the start, or [RESTART_CEILING] when the container's own stop
  /// timeout applies.
  fn restart_timeout(&self) -> Duration {
    match self.stop_timeout {
      Some(t) => Duration::from_secs(t).saturating_add(START_MARGIN),
      None => RESTART_CEILING,
    }
  }

  fn verb(&self) -> String {
    match &self.signal {
      Some(signal) => format!("send {signal}"),
      None => "restart".to_string(),
    }
  }

  fn url(&self, path: &str) -> String {
    self.host.url(path)
  }

  /// The containers to act on: the one named, or the ones a list
  /// by label gives.
  async fn resolve(&self) -> anyhow::Result<Listed> {
    let filter = match &self.target {
      ContainerTarget::Name(name) => {
        return Ok(Listed::Found(vec![Found {
          id: name.clone(),
          name: name.clone(),
          service: None,
        }]));
      }
      ContainerTarget::Label {
        key,
        value: Some(value),
      } => format!("{key}={value}"),
      ContainerTarget::Label { key, value: None } => key.clone(),
      ContainerTarget::Tasks(service) => {
        format!("{SWARM_SERVICE_LABEL}={service}")
      }
    };
    let filters =
      serde_json::json!({ "label": [filter] }).to_string();
    let url = self.url("/containers/json");
    let response = self
      .client
      .get(&url)
      .query(&[
        ("all", if self.all { "true" } else { "false" }),
        ("filters", filters.as_str()),
      ])
      .send()
      .await
      .map_err(|e| {
        anyhow!(
          "container: failed to list containers | {}",
          e.without_url()
        )
      })?;
    let status = response.status();
    if !status.is_success() {
      let message = error_message(response).await;
      // An answer without a body has its status for a message.
      let answer = answered(status, message.clone());
      return match status.as_u16() {
        403 => {
          match &self.target {
            // The manager's proxy, as likely as not, which a
            // restart asks. Opening it up would signal the tasks
            // of the manager's node from every node.
            ContainerTarget::Tasks(service) => warn!(
              "[HOOK] service: listing the tasks of {service} denied ({status}: {message}) | a signal reaches the tasks on the node of the engine asked, so ask this node's own: bind its socket and give the hook host=unix:///var/run/docker.sock (a proxy in front of it must allow CONTAINERS=1)"
            ),
            _ => warn!(
              "[HOOK] container: listing containers by label denied ({status}: {message}) | a socket proxy must allow it for label targeting (tecnativa/docker-socket-proxy: CONTAINERS=1), or target the container by name"
            ),
          }
          Ok(Listed::Refused(answer))
        }
        400..=499 => {
          match &self.target {
            ContainerTarget::Tasks(service) => warn!(
              "[HOOK] service: listing the tasks of {service} failed ({status}: {message}), not retrying"
            ),
            _ => warn!(
              "[HOOK] container: listing containers failed ({status}: {message}), not retrying"
            ),
          }
          Ok(Listed::Refused(answer))
        }
        _ => Err(anyhow!(
          "container: listing containers failed | {status}: {message}"
        )),
      };
    }
    let containers = response
      .json::<Vec<ContainerSummary>>()
      .await
      .map_err(|e| {
      anyhow!(
        "container: unexpected container list | {}",
        e.without_url()
      )
    })?;
    Ok(Listed::Found(
      containers
        .into_iter()
        .map(|container| {
          let name = container
            .names
            .first()
            .map(|name| name.trim_start_matches('/').to_string())
            .unwrap_or_else(|| {
              container.id.chars().take(12).collect()
            });
          let service = container
            .labels
            .get(SWARM_SERVICE_LABEL)
            .and_then(serde_json::Value::as_str)
            .map(String::from);
          Found {
            id: container.id,
            name,
            service,
          }
        })
        .collect(),
    ))
  }

  async fn act(
    &self,
    id: &str,
    name: &str,
    output: &RunOutput,
  ) -> anyhow::Result<()> {
    let (request, what) = match &self.signal {
      Some(signal) => (
        self.client.post(format!(
          "{}?signal={signal}",
          self.url(&format!("/containers/{id}/kill"))
        )),
        format!("send {signal} to container {name}"),
      ),
      None => {
        let mut url = self.url(&format!("/containers/{id}/restart"));
        if let Some(t) = self.stop_timeout {
          url.push_str(&format!("?t={t}"));
        }
        // The daemon answers once the container is back up.
        (
          self.client.post(url).timeout(self.restart_timeout()),
          format!("restart container {name}"),
        )
      }
    };
    let response = request.send().await.map_err(|e| {
      anyhow!("container: failed to {what} | {}", e.without_url())
    })?;
    let status = response.status();
    match status.as_u16() {
      204 => {
        debug!("[HOOK] container: {what}: done");
        output.push(format!("{what}: done"));
        Ok(())
      }
      304 => {
        info!("[HOOK] container: {what}: already done");
        output.push(format!("{what}: already done"));
        Ok(())
      }
      409 => {
        let message = error_message(response).await;
        info!(
          "[HOOK] container: container {name} is not running, nothing to {} | {message}",
          self.verb(),
        );
        output.push(format!(
          "container {name} is not running, nothing to {}",
          self.verb()
        ));
        Ok(())
      }
      // A task listed a moment ago: Swarm replaced it meanwhile,
      // and its replacement started into the files as they are.
      404 if matches!(self.target, ContainerTarget::Tasks(_)) => {
        info!(
          "[HOOK] service: the task {name} is gone, nothing to {}",
          self.verb()
        );
        output.push(format!(
          "the task {name} is gone, nothing to {}",
          self.verb()
        ));
        Ok(())
      }
      404 => {
        warn!(
          "[HOOK] container: no such container: {name} | check the name / label of the hook"
        );
        output.push(format!("no such container: {name}"));
        Ok(())
      }
      403 => {
        let message = error_message(response).await;
        warn!(
          "[HOOK] container: {what}: denied ({message}) | a socket proxy must allow it (tecnativa/docker-socket-proxy: POST=1 ALLOW_RESTARTS=1, and CONTAINERS=1 for label targeting)"
        );
        output.push(format!("{what}: denied ({message})"));
        Ok(())
      }
      400..=499 => {
        let message = error_message(response).await;
        warn!(
          "[HOOK] container: {what}: {status}, not retrying | {message}"
        );
        output.push(format!(
          "{what}: {status}, not retrying | {message}"
        ));
        Ok(())
      }
      _ => Err(anyhow!(
        "container: {what}: {status} | {}",
        error_message(response).await
      )),
    }
  }
}

/// The engine's `{"message": ...}` error body (Docker's and Podman's
/// alike), or an excerpt of whatever came back.
pub(super) async fn error_message(response: Response) -> String {
  let status: StatusCode = response.status();
  let body = body_start(response).await;
  error_message_of(status, &body)
}

/// [error_message] of a body already read.
pub(super) fn error_message_of(
  status: StatusCode,
  body: &str,
) -> String {
  match serde_json::from_str::<ApiError>(body) {
    Ok(error) => error.message,
    Err(_) if body.trim().is_empty() => status.to_string(),
    Err(_) => excerpt(body),
  }
}

/// The sockets a blank `container_host` looks for, in order: Docker's
/// ([DOCKER_SOCKET], which the `podman-docker` package links to
/// Podman's), rootful Podman's ([PODMAN_SOCKET]), then rootless
/// Podman's under `runtime_dir` (`$XDG_RUNTIME_DIR`, else `/run/user/`
/// of Periphery's own uid).
fn candidate_sockets(runtime_dir: Option<PathBuf>) -> Vec<PathBuf> {
  let runtime_dir = runtime_dir.unwrap_or_else(|| {
    let uid = unsafe { libc::getuid() };
    PathBuf::from(format!("/run/user/{uid}"))
  });
  vec![
    PathBuf::from(DOCKER_SOCKET),
    PathBuf::from(PODMAN_SOCKET),
    runtime_dir.join(ROOTLESS_PODMAN_SOCKET),
  ]
}

/// The first of `candidates` which is a socket. A bind mount of a
/// socket the host never had is a directory, passed over.
fn autodetect(candidates: &[PathBuf]) -> Option<PathBuf> {
  candidates
    .iter()
    .find(|path| {
      std::fs::metadata(path)
        .is_ok_and(|metadata| metadata.file_type().is_socket())
    })
    .cloned()
}

#[cfg(test)]
mod tests {
  use super::{
    super::{
      HookTrigger,
      http::testing::{received, serve, serve_after},
      spec::HookParams,
    },
    *,
  };

  fn action(target: &str, rest: &str, host: &str) -> ContainerAction {
    let ctx = ParseContext {
      default_mount_root: std::path::Path::new("/run/cicada"),
      container_host: host,
      mountpoints: &[],
    };
    let mut params = HookParams::new(rest).unwrap();
    ContainerAction::parse(target, &mut params, &ctx).unwrap()
  }

  fn change() -> HookChange {
    HookChange {
      mounts: Vec::new(),
      trigger: HookTrigger::Sync,
    }
  }

  #[test]
  fn hosts_parse_in_docker_host_syntax() {
    assert_eq!(
      ContainerHost::parse("unix:///var/run/docker.sock").unwrap(),
      ContainerHost::Unix(PathBuf::from("/var/run/docker.sock"))
    );
    assert_eq!(
      ContainerHost::parse("/run/podman/podman.sock").unwrap(),
      ContainerHost::Unix(PathBuf::from("/run/podman/podman.sock"))
    );
    assert_eq!(
      ContainerHost::parse("tcp://proxy").unwrap(),
      ContainerHost::Http("http://proxy:2375".into())
    );
    assert_eq!(
      ContainerHost::parse("tcp://proxy:2376/").unwrap(),
      ContainerHost::Http("http://proxy:2376".into())
    );
    assert_eq!(
      ContainerHost::parse("http://127.0.0.1:2375/").unwrap(),
      ContainerHost::Http("http://127.0.0.1:2375".into())
    );
    assert_eq!(
      ContainerHost::parse("tcp://[::1]").unwrap(),
      ContainerHost::Http("http://[::1]:2375".into())
    );
    assert_eq!(
      ContainerHost::parse("tcp://[::1]:2376").unwrap(),
      ContainerHost::Http("http://[::1]:2376".into())
    );
    // Credentials are dropped whatever the scheme: the daemon
    // takes none, and they would be logged.
    assert_eq!(
      ContainerHost::parse("http://u:p@host:2375/?x=1").unwrap(),
      ContainerHost::Http("http://host:2375".into())
    );
    assert_eq!(
      ContainerHost::parse("tcp://u:p@proxy:2375").unwrap(),
      ContainerHost::Http("http://proxy:2375".into())
    );
    assert_eq!(
      ContainerHost::parse("tcp://u:p@proxy").unwrap(),
      ContainerHost::Http("http://proxy:2375".into())
    );
    assert_eq!(
      ContainerHost::parse("tcp://u:2376@proxy").unwrap(),
      ContainerHost::Http("http://proxy:2375".into())
    );
    let err = ContainerHost::parse("tcp://u:secret@").unwrap_err();
    assert!(!format!("{err:#}").contains("secret"), "{err:#}");
    assert!(ContainerHost::parse("unix://").is_err());
    assert!(ContainerHost::parse("tcp://").is_err());
    assert!(ContainerHost::parse("proxy:2375").is_err());
    assert!(ContainerHost::parse("ssh://host").is_err());

    // The spec's host= overrides the configured one.
    let overridden =
      action("app", "host=tcp://other", "unix:///x.sock");
    assert_eq!(
      overridden.host,
      ContainerHost::Http("http://other:2375".into())
    );
    let configured = action("app", "", "tcp://cfg:2375");
    assert_eq!(
      configured.host,
      ContainerHost::Http("http://cfg:2375".into())
    );
  }

  #[test]
  fn container_names() {
    assert!(valid_container_name("app"));
    assert!(valid_container_name("my_app.v2-x"));
    assert!(valid_container_name("0123abcd"));
    assert!(!valid_container_name("a"));
    assert!(!valid_container_name("-app"));
    assert!(!valid_container_name("app name"));
    assert!(!valid_container_name("app/x"));
  }

  /// A blank `container_host` takes the first of the candidate
  /// sockets which exists and is a socket: a bind mount of a socket
  /// the host never had is a directory, passed over. None, and the
  /// Docker socket stands, the hook parsing either way.
  #[test]
  fn a_blank_host_finds_the_first_engine_socket() {
    let root = crate::tests::util::temp_root("container-autodetect");
    let missing = root.join("missing.sock");
    let dir = root.join("dir.sock");
    std::fs::create_dir(&dir).unwrap();
    let podman = root.join("podman.sock");
    let _podman =
      std::os::unix::net::UnixListener::bind(&podman).unwrap();
    let later = root.join("later.sock");
    let _later =
      std::os::unix::net::UnixListener::bind(&later).unwrap();
    assert_eq!(
      autodetect(&[
        missing.clone(),
        dir.clone(),
        podman.clone(),
        later
      ]),
      Some(podman)
    );
    assert_eq!(autodetect(&[missing, dir]), None);
    assert!(matches!(
      ContainerHost::configured(" ").unwrap(),
      ContainerHost::Unix(_)
    ));
    assert_eq!(
      candidate_sockets(Some(PathBuf::from("/run/user/1000"))),
      [
        PathBuf::from("/var/run/docker.sock"),
        PathBuf::from("/run/podman/podman.sock"),
        PathBuf::from("/run/user/1000/podman/podman.sock"),
      ]
    );
    let own = candidate_sockets(None);
    assert!(own[2].starts_with("/run/user/"), "{own:?}");
    let _ = std::fs::remove_dir_all(&root);
  }

  #[tokio::test]
  async fn kill_and_restart_by_name() {
    let (base, mut requests) = serve(vec![
      (204, ""),
      (409, r#"{"message":"Container app is not running"}"#),
      (404, r#"{"message":"No such container: app"}"#),
      (403, ""),
      (500, "boom"),
      (204, ""),
    ])
    .await;

    let kill = action("app", "signal=HUP", &base);
    kill.run(&change(), &RunOutput::new()).await.unwrap();
    let request = requests.recv().await.unwrap();
    assert_eq!(request.method, "POST");
    assert_eq!(request.path, "/containers/app/kill?signal=SIGHUP");

    // Not running, missing, denied: done, no retry.
    kill.run(&change(), &RunOutput::new()).await.unwrap();
    requests.recv().await.unwrap();
    kill.run(&change(), &RunOutput::new()).await.unwrap();
    requests.recv().await.unwrap();
    kill.run(&change(), &RunOutput::new()).await.unwrap();
    requests.recv().await.unwrap();
    // A daemon error is retried.
    let err = kill
      .run(&change(), &RunOutput::new())
      .await
      .unwrap_err()
      .to_string();
    assert!(err.contains("500") && err.contains("boom"), "{err}");
    requests.recv().await.unwrap();

    let restart = action("app", "timeout=5", &base);
    restart.run(&change(), &RunOutput::new()).await.unwrap();
    let request = requests.recv().await.unwrap();
    assert_eq!(request.path, "/containers/app/restart?t=5");
  }

  /// A restart answers once the container is back up: the request
  /// waits for the stop timeout plus the start, not the timeout of
  /// the other requests (which would count it failed, and the retry
  /// restart the container again). The test build shortens the
  /// three constants (a paused clock races the real sockets).
  #[tokio::test]
  async fn a_restart_waits_for_its_stop_timeout() {
    let delay = CLIENT_TIMEOUT + Duration::from_secs(1);
    let (restart_base, mut requests) =
      serve_after(delay, vec![(204, "")]).await;
    let (ceiling_base, _ceiling_requests) =
      serve_after(delay, vec![(204, "")]).await;
    let (kill_base, _kill_requests) =
      serve_after(delay, vec![(204, "")]).await;

    let restart = action("app", "timeout=2", &restart_base);
    assert_eq!(
      restart.restart_timeout(),
      Duration::from_secs(2) + START_MARGIN
    );
    // Without timeout=, the container's own stop timeout applies,
    // bounded by the ceiling.
    let ceiling = action("app", "", &ceiling_base);
    assert_eq!(ceiling.restart_timeout(), RESTART_CEILING);
    // A kill answers at once, and keeps the short timeout.
    let kill = action("app", "signal=HUP", &kill_base);

    let change = change();
    let output = RunOutput::new();
    let (restarted, ceilinged, killed) = tokio::join!(
      restart.run(&change, &output),
      ceiling.run(&change, &output),
      kill.run(&change, &output)
    );
    restarted.unwrap();
    ceilinged.unwrap();
    assert!(killed.is_err());
    assert_eq!(
      requests.recv().await.unwrap().path,
      "/containers/app/restart?t=2"
    );
  }

  #[tokio::test]
  async fn label_targets_resolve_through_the_list() {
    let (base, mut requests) = serve(vec![
      (
        200,
        r#"[{"Id":"aaaa","Names":["/one"]},{"Id":"bbbb","Names":[]}]"#,
      ),
      (204, ""),
      (204, ""),
      (200, "[]"),
      (403, ""),
    ])
    .await;

    let action = action("label:cicada.reload=app", "", &base);
    action.run(&change(), &RunOutput::new()).await.unwrap();
    let list = requests.recv().await.unwrap();
    assert_eq!(list.method, "GET");
    let (path, query) = list.path.split_once('?').unwrap();
    assert_eq!(path, "/containers/json");
    let query = query
      .split('&')
      .map(|kv| kv.split_once('=').unwrap())
      .collect::<Vec<_>>();
    assert_eq!(query[0], ("all", "false"));
    let filters: serde_json::Value =
      serde_json::from_str(&percent_decode(query[1].1)).unwrap();
    assert_eq!(
      filters,
      serde_json::json!({ "label": ["cicada.reload=app"] })
    );
    assert_eq!(
      requests.recv().await.unwrap().path,
      "/containers/aaaa/restart"
    );
    assert_eq!(
      requests.recv().await.unwrap().path,
      "/containers/bbbb/restart"
    );

    // No match: nothing posted. Denied: nothing posted either.
    action.run(&change(), &RunOutput::new()).await.unwrap();
    requests.recv().await.unwrap();
    action.run(&change(), &RunOutput::new()).await.unwrap();
    requests.recv().await.unwrap();
    assert!(requests.try_recv().is_err());
  }

  /// A container a label matches is not restarted when it is a
  /// task of a Swarm service: the engine would start it again
  /// beside the replacement Swarm starts for it. The hook says so,
  /// naming the action which restarts the service, and restarts
  /// what else the label matches, whatever an engine answers for
  /// such a container's labels. A signal reaches a task like any
  /// container.
  #[tokio::test]
  async fn a_swarm_task_is_signaled_but_never_restarted() {
    const LIST: &str = r#"[
      {"Id":"aaaa","Names":["/stack_web.1.x1"],"Labels":{"cicada.reload":"true","com.docker.swarm.service.name":"stack_web","com.docker.swarm.task.id":"x1"}},
      {"Id":"bbbb","Names":["/plain"],"Labels":{"cicada.reload":"true"}},
      {"Id":"cccc","Names":["/bare"],"Labels":null},
      {"Id":"dddd","Names":["/odd"],"Labels":["no","map"]}
    ]"#;
    let (base, mut requests) = serve(vec![
      (200, LIST),
      (204, ""),
      (204, ""),
      (204, ""),
      (200, LIST),
      (204, ""),
      (204, ""),
      (204, ""),
      (204, ""),
    ])
    .await;

    let restart = action("label:cicada.reload", "", &base);
    let logged = crate::tests::util::Logged::start();
    let output = RunOutput::new();
    restart.run(&change(), &output).await.unwrap();
    assert!(
      received(&mut requests)
        .await
        .path
        .starts_with("/containers/json?")
    );
    assert_eq!(
      received(&mut requests).await.path,
      "/containers/bbbb/restart"
    );
    assert_eq!(
      received(&mut requests).await.path,
      "/containers/cccc/restart"
    );
    assert_eq!(
      received(&mut requests).await.path,
      "/containers/dddd/restart"
    );
    let warned = logged.lines(tracing::Level::WARN);
    assert_eq!(warned.len(), 1, "{warned:#?}");
    assert!(
      warned[0].starts_with(
        "WARN [HOOK] container: stack_web.1.x1 is a task of the Swarm service stack_web, not restarting it"
      ) && warned[0].contains("service=stack_web"),
      "{warned:#?}"
    );
    let reported = output.text().unwrap();
    assert!(
      reported.contains(
        "container stack_web.1.x1 is a task of the Swarm service stack_web, not restarted | use service=stack_web"
      ) && reported.contains("restart container plain: done")
        && reported.contains("restart container bare: done"),
      "{reported}"
    );
    drop(logged);

    let signal = action("label:cicada.reload", "signal=HUP", &base);
    signal.run(&change(), &RunOutput::new()).await.unwrap();
    received(&mut requests).await;
    for id in ["aaaa", "bbbb", "cccc", "dddd"] {
      assert_eq!(
        received(&mut requests).await.path,
        format!("/containers/{id}/kill?signal=SIGHUP")
      );
    }
    assert!(requests.try_recv().is_err());
  }

  /// A time of these tests: `secs` seconds after 2027-01-15T08:00:00Z.
  fn at(secs: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000 + secs)
  }

  /// The inspect of a container that runs and that started at [at]
  /// `secs`, as the engine sends it.
  fn inspect_at(secs: u64) -> &'static str {
    Box::leak(
      format!(
        r#"{{"Id":"x","State":{{"Status":"running","Running":true,"StartedAt":"{}"}}}}"#,
        show_time(at(secs))
      )
      .into_boxed_str(),
    )
  }

  /// The refill of these tests: the mounts were empty from [at] 10 to
  /// [at] 20.
  fn refill_change() -> HookChange {
    HookChange {
      mounts: Vec::new(),
      trigger: HookTrigger::Refill(Refill {
        since: Some(at(10)),
        until: at(20),
      }),
    }
  }

  /// Docker gives the start time in UTC, Podman with the offset of the
  /// host. The two engines give the zero time of Go for a container
  /// that did not start. A container that does not run has no start
  /// time for a refill: its status gives the cause. Docker tells that
  /// a container runs while it waits to start it again.
  #[test]
  fn start_times_of_docker_and_podman() {
    let read = |json: &str| {
      start_time(
        &serde_json::from_str::<Inspected>(json).unwrap().state,
      )
    };
    let started = SystemTime::UNIX_EPOCH
      + Duration::new(1_800_000_015, 123_456_789);
    assert_eq!(
      read(
        r#"{"State":{"Status":"running","Running":true,"Restarting":false,"StartedAt":"2027-01-15T08:00:15.123456789Z"}}"#
      ),
      StartTime::At(started)
    );
    assert_eq!(
      read(
        r#"{"State":{"Status":"running","Running":true,"StartedAt":"2027-01-15T09:00:15.123456789+01:00"}}"#
      ),
      StartTime::At(started)
    );
    assert_eq!(
      read(
        r#"{"State":{"Status":"restarting","Running":true,"Restarting":true,"StartedAt":"2027-01-15T08:00:15.123456789Z"}}"#
      ),
      StartTime::At(started)
    );
    assert_eq!(
      read(
        r#"{"State":{"Status":"created","Running":false,"StartedAt":"0001-01-01T00:00:00Z"}}"#
      ),
      StartTime::Stopped("created".to_string())
    );
    assert_eq!(
      read(
        r#"{"State":{"Status":"exited","Running":false,"StartedAt":"2027-01-15T08:00:15Z"}}"#
      ),
      StartTime::Stopped("exited".to_string())
    );
    assert_eq!(read("{}"), StartTime::Stopped(String::new()));
    for started in ["0001-01-01T00:00:00Z", "", "yesterday"] {
      let json = format!(
        r#"{{"State":{{"Status":"running","Running":true,"StartedAt":"{started}"}}}}"#
      );
      assert!(
        matches!(
          read(&json),
          StartTime::Untold { denied: false, .. }
        ),
        "{started:?}"
      );
    }
  }

  /// A refill restarts only the containers that started while the
  /// mounts had no contents. For each other container, the run gives
  /// the cause:
  /// - The container started before the clear or after the sync.
  /// - The container does not run.
  /// - The engine does not have the container.
  /// - The engine did not give the start time. This gives a warning,
  ///   with the procedure for a socket proxy.
  ///
  /// A container that stopped after it started in that time stays
  /// stopped.
  #[tokio::test]
  async fn a_refill_restarts_only_the_containers_started_while_empty()
  {
    const LIST: &str = r#"[
      {"Id":"aaaa","Names":["/before"]},
      {"Id":"bbbb","Names":["/during"]},
      {"Id":"cccc","Names":["/after"]},
      {"Id":"dddd","Names":["/created"]},
      {"Id":"eeee","Names":["/stopped"]},
      {"Id":"ffff","Names":["/gone"]},
      {"Id":"gggg","Names":["/denied"]}
    ]"#;
    let (base, mut requests) = serve(vec![
      (200, LIST),
      (200, inspect_at(5)),
      (200, inspect_at(15)),
      (200, inspect_at(25)),
      (
        200,
        r#"{"State":{"Status":"created","Running":false,"StartedAt":"0001-01-01T00:00:00Z"}}"#,
      ),
      (
        200,
        r#"{"State":{"Status":"exited","Running":false,"StartedAt":"2027-01-15T08:00:15Z"}}"#,
      ),
      (404, r#"{"message":"No such container: ffff"}"#),
      (403, ""),
      (204, ""),
    ])
    .await;
    let restart = action("label:cicada.reload", "", &base);
    let logged = crate::tests::util::Logged::start();
    let output = RunOutput::new();
    restart.run(&refill_change(), &output).await.unwrap();

    assert!(
      received(&mut requests)
        .await
        .path
        .starts_with("/containers/json?")
    );
    for id in ["aaaa", "bbbb", "cccc", "dddd", "eeee", "ffff", "gggg"]
    {
      assert_eq!(
        received(&mut requests).await.path,
        format!("/containers/{id}/json")
      );
    }
    let only = received(&mut requests).await;
    assert_eq!(
      (only.method.as_str(), only.path.as_str()),
      ("POST", "/containers/bbbb/restart")
    );
    assert!(requests.try_recv().is_err());

    assert_eq!(
      output.text().unwrap(),
      [
        "container before started at 2027-01-15T08:00:05.000Z, before the mounts were cleared: nothing to restart",
        "container during started at 2027-01-15T08:00:15.000Z, while the mounts had no contents",
        "container after started at 2027-01-15T08:00:25.000Z, after the mounts were filled: nothing to restart",
        "container created is created, nothing to restart",
        "container stopped is exited, nothing to restart",
        "no such container: gone",
        "cannot tell when container denied started (403 Forbidden), not acted on",
        "restart container during: done",
      ]
      .join("\n")
    );
    let warned = logged.lines(tracing::Level::WARN);
    assert_eq!(warned.len(), 1, "{warned:#?}");
    assert!(
      warned[0].starts_with(
        "WARN [HOOK] container: cannot tell when denied started (403 Forbidden)"
      ) && warned[0].contains("CONTAINERS=1"),
      "{warned:#?}"
    );
  }

  /// A refill has work only if a container started while the mounts
  /// had no contents. It also has work if the engine gave a start time
  /// that is not a time: the run then tells it. Periphery gets the
  /// inspect of a container that the spec names by its name. If the
  /// engine sends no response, the result is an error, and the run
  /// tries again. If the engine rejects the inspect or the list of a
  /// label, a run cannot find more. Periphery then gives a warning,
  /// and the refill has no work.
  #[tokio::test]
  async fn a_refill_has_work_only_for_a_container_started_while_empty()
   {
    let HookTrigger::Refill(refill) = refill_change().trigger else {
      unreachable!("the change of these tests is a refill");
    };
    let (base, mut requests) = serve(vec![
      (200, inspect_at(5)),
      (200, inspect_at(15)),
      (403, ""),
      (
        200,
        r#"{"State":{"Status":"running","Running":true,"StartedAt":"yesterday"}}"#,
      ),
      (404, ""),
      (500, "boom"),
      (403, ""),
    ])
    .await;
    let logged = crate::tests::util::Logged::start();
    let named = action("app", "", &base);
    assert!(!named.refill_needed(&refill).await.unwrap());
    assert_eq!(
      received(&mut requests).await.path,
      "/containers/app/json"
    );
    assert!(named.refill_needed(&refill).await.unwrap());
    assert!(!named.refill_needed(&refill).await.unwrap());
    assert!(named.refill_needed(&refill).await.unwrap());
    assert!(!named.refill_needed(&refill).await.unwrap());
    let err = named.refill_needed(&refill).await.unwrap_err();
    assert!(format!("{err:#}").contains("500"), "{err:#}");
    let labeled = action("label:cicada.reload", "", &base);
    assert!(!labeled.refill_needed(&refill).await.unwrap());
    for _ in 0..5 {
      received(&mut requests).await;
    }
    assert!(
      received(&mut requests)
        .await
        .path
        .starts_with("/containers/json?")
    );
    assert!(requests.try_recv().is_err());

    let warned = logged.lines(tracing::Level::WARN);
    assert_eq!(warned.len(), 2, "{warned:#?}");
    assert!(
      warned[0].starts_with(
        "WARN [HOOK] container: cannot tell when app started (403 Forbidden), nothing to restart for the refill"
      ) && warned[0].contains("CONTAINERS=1"),
      "{warned:#?}"
    );
    assert!(
      warned[1].starts_with(
        "WARN [HOOK] container: listing containers by label denied"
      ),
      "{warned:#?}"
    );
  }

  fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
      if bytes[i] == b'%' && i + 2 < bytes.len() + 1 {
        let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap();
        out.push(u8::from_str_radix(hex, 16).unwrap());
        i += 3;
      } else if bytes[i] == b'+' {
        out.push(b' ');
        i += 1;
      } else {
        out.push(bytes[i]);
        i += 1;
      }
    }
    String::from_utf8(out).unwrap()
  }
}
