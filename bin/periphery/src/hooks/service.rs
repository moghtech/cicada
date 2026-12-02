//! The `service=` action: restart a Docker Swarm service, or send
//! its tasks a signal, through the engine's API (the one of
//! [super::container], reached the same way).
//!
//! A restart is what `docker service update --force` does: the
//! service's spec is read (`GET /services/{name}`) and sent back as
//! it is but for the `ForceUpdate` counter of its task template, one
//! higher (`POST /services/{name}/update?version=`). Swarm then
//! replaces every task the way the service's own `update_config`
//! says: how many at once, the delay between them, what a failed
//! one leads to. A manager answers both requests, a worker neither.
//!
//! Every node's Periphery delivers the files of its own node and
//! runs the hook once they changed, so several of them ask for the
//! same restart. The counter tells one restart from several: the
//! hook reads it as a change of its mounts is on disk
//! ([ServiceAction::changed]), and a run which finds it higher than
//! that leaves the service alone. A restart was asked for after this
//! node's files changed, and it replaces every task after that,
//! whoever asked. Nodes whose files change together then make one
//! restart, and a node whose files change later makes its own: one
//! restart too many rather than a task left on old files. Nothing is
//! told by a clock, which two nodes never quite share: the manager's
//! own order of things is all that is compared.
//!
//! With `signal=` the tasks are signaled in place of the restart:
//! the ones on the engine's own node, which are all a node's engine
//! knows of (see [ContainerAction::signal_tasks]). The other nodes'
//! tasks read the other nodes' files, and those nodes' Periphery
//! signals them. No manager is asked.

use std::{
  sync::{Arc, Mutex, MutexGuard},
  time::Duration,
};

use anyhow::{Context as _, anyhow};
use cicada_client::reqwest::{Client, StatusCode};
use serde::Deserialize;
use serde_json::{Map, Value};

use super::{
  HookChange, ParseContext, RunOutput,
  container::{ContainerAction, ContainerHost, error_message_of},
  signal::{Signal, parse_signal},
  spec::HookParams,
};

/// `timeout=` of each request when the spec gives none.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
/// How often one run reads the service and sends the update: again
/// each time something else updated the service in between (the
/// manager then refuses the version the update was read at).
const UPDATE_ATTEMPTS: u32 = 3;
/// How much of a service is read: its spec comes back whole or not
/// at all (see [ServiceAction::fetch]).
const READ_LIMIT: usize = 4 << 20;
/// How much of any other answer is read: a refusal's message, the
/// warnings of an update.
const ANSWER_LIMIT: usize = 64 << 10;
/// How an engine which serves no swarm's API starts its answer to a
/// service request (`503`). What follows tells why, see
/// [no_manager].
const NOT_A_MANAGER: &str = "This node is not a swarm manager";
/// A worker's answer goes on with this.
const A_WORKER: &str = "Worker nodes can't be used";
/// The answer of an engine in no swarm goes on with this.
const NO_SWARM: &str = "docker swarm init";
/// How a manager refuses an update read at an older version of the
/// service than its current one (`500`).
const OUT_OF_SEQUENCE: &str = "update out of sequence";

#[derive(Debug, Clone)]
pub struct ServiceAction {
  /// The service's name, a stack's being `<stack>_<service>`.
  pub name: String,
  /// `signal=`: send it to the tasks on the engine's node instead
  /// of restarting the service.
  pub signal: Option<Signal>,
  /// `timeout=` for each request.
  pub timeout: Duration,
  pub host: ContainerHost,
  client: Client,
  /// What a restart compares with, see [Seen]. One for the hook:
  /// the clones of the action share it.
  seen: Arc<Mutex<Seen>>,
}

/// The service's restart counter as it was when the hook's mounts
/// last changed.
#[derive(Debug, Default)]
struct Seen {
  /// How many changes there were: a look is of the change it was
  /// taken for, and of no later one.
  changes: u64,
  /// The counter the look of the last change found. None while
  /// that look has not answered, and when it could not tell.
  counter: Option<u64>,
}

/// A service as a manager answers it, as far as a restart reads it.
#[derive(Deserialize)]
struct Service {
  #[serde(rename = "Version")]
  version: Version,
  /// Sent back whole: every field of it, the ones this build does
  /// not know included.
  #[serde(rename = "Spec")]
  spec: Map<String, Value>,
  /// Absent on a service no update replaced a task of yet, and
  /// from an update being asked for until Swarm begins it.
  #[serde(rename = "UpdateStatus", default)]
  update_status: Option<UpdateStatus>,
}

#[derive(Deserialize)]
struct Version {
  #[serde(rename = "Index")]
  index: u64,
}

#[derive(Deserialize)]
struct UpdateStatus {
  #[serde(rename = "State", default)]
  state: String,
}

#[derive(Deserialize)]
struct UpdateAnswer {
  #[serde(rename = "Warnings", default)]
  warnings: Option<Vec<String>>,
}

impl Service {
  /// The name the manager has the service under.
  fn name(&self) -> Option<&str> {
    self.spec.get("Name").and_then(Value::as_str)
  }

  /// How often the service was restarted by force: the counter of
  /// its task template, which every task carries the value of it
  /// was started under. None for a spec without a task template,
  /// which is no service's.
  fn counter(&self) -> Option<u64> {
    let template =
      self.spec.get("TaskTemplate").and_then(Value::as_object)?;
    Some(
      template
        .get("ForceUpdate")
        .and_then(Value::as_u64)
        .unwrap_or_default(),
    )
  }

  /// Whether the update the service is in replaces every task it
  /// has to: asked for and not begun yet, going on, or gone
  /// through. Not one which paused or was rolled back, having left
  /// tasks as they were.
  fn update_goes_through(&self) -> bool {
    match self.update_status.as_ref().map(|s| s.state.as_str()) {
      None | Some("" | "updating" | "completed") => true,
      Some(_) => false,
    }
  }

  /// The spec to send back for a restart: as read, the counter one
  /// higher.
  fn forced(mut self) -> anyhow::Result<Map<String, Value>> {
    let counter = self
      .counter()
      .context("the service's spec has no TaskTemplate")?;
    self
      .spec
      .get_mut("TaskTemplate")
      .and_then(Value::as_object_mut)
      .context("the service's spec has no TaskTemplate")?
      .insert(
        String::from("ForceUpdate"),
        Value::from(counter.wrapping_add(1)),
      );
    Ok(self.spec)
  }
}

/// What asking for the service came to.
enum Fetched {
  Service(Service),
  /// Another answer than a success: its status and the start of
  /// its body.
  Refused(StatusCode, String),
}

/// What sending the update came to.
enum Updated {
  /// Taken, or refused in a way a retry would not change.
  Done,
  /// Something else updated the service since it was read.
  Raced,
}

/// Swarm's rule for a service name: letters and digits, `-` and `_`
/// between them, 63 characters at most. It goes into a request path
/// and a label filter.
fn valid_service_name(name: &str) -> bool {
  let bytes = name.as_bytes();
  bytes.len() <= 63
    && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
    && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
    && bytes
      .iter()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Whether a `503` tells an engine which is no manager for good: a
/// worker, or an engine in no swarm. A manager which is not ready
/// (just promoted, or cut off from the others) starts its answer
/// the same way, and is one again a moment later: asked again.
fn no_manager(message: &str) -> bool {
  message.starts_with(NOT_A_MANAGER)
    && (message.contains(A_WORKER) || message.contains(NO_SWARM))
}

impl ServiceAction {
  pub(super) fn parse(
    target: &str,
    params: &mut HookParams<'_>,
    ctx: &ParseContext<'_>,
  ) -> anyhow::Result<ServiceAction> {
    let name = target.trim();
    if !valid_service_name(name) {
      return Err(anyhow!(
        "Invalid service={} | a service name is letters, digits, '-' and '_', at most 63 characters, starting and ending with a letter or digit; a stack's service is named <stack>_<service>",
        crate::options::shown(name)
      ));
    }
    let host = ContainerHost::of(params, ctx)?;
    let signal =
      params.one("signal").map(parse_signal).transpose()?;
    let timeout = params.duration("timeout", DEFAULT_TIMEOUT)?;
    let client = host.client(timeout)?;
    Ok(ServiceAction {
      name: name.to_string(),
      signal,
      timeout,
      host,
      client,
      seen: Arc::default(),
    })
  }

  /// Makes the [ServiceAction] that restarts the service `name`
  /// through the container engine of the configuration
  /// (`container_host`). `timeout` is the time limit of each
  /// request. A declared mount uses it (refer to
  /// [crate::declared::restart]): no hook spec gives the service.
  pub(crate) fn restart_of(
    name: &str,
    timeout: Duration,
  ) -> anyhow::Result<ServiceAction> {
    if !valid_service_name(name) {
      return Err(anyhow!("{name:?} is not the name of a service"));
    }
    let host = ContainerHost::configured(
      &crate::config::periphery_config().container_host,
    )?;
    let client = host.client(timeout)?;
    Ok(ServiceAction {
      name: name.to_string(),
      signal: None,
      timeout,
      host,
      client,
      seen: Arc::default(),
    })
  }

  pub fn describe(&self) -> String {
    match &self.signal {
      Some(signal) => {
        format!("service kill -s {signal} {}", self.name)
      }
      None => format!("service restart {}", self.name),
    }
  }

  /// How long one attempt may take: every request of a restart at
  /// its timeout. None for a signal, as for `container=`: one
  /// request per task, each with its own timeout.
  pub fn timeout_bound(&self, slack: Duration) -> Option<Duration> {
    match self.signal {
      Some(_) => None,
      None => Some(
        self
          .timeout
          .saturating_mul(2 * UPDATE_ATTEMPTS)
          .saturating_add(slack),
      ),
    }
  }

  fn seen(&self) -> MutexGuard<'_, Seen> {
    self.seen.lock().unwrap_or_else(|e| e.into_inner())
  }

  /// A change of the hook's mounts is on disk. For a restart, the
  /// service's counter is read now, off the caller's task, for the
  /// run to compare with (see the module docs). Called on the
  /// runtime. A signal looks at nothing.
  pub fn changed(&self) {
    if self.signal.is_some() {
      return;
    }
    let change = self.note_change();
    let action = self.clone();
    tokio::spawn(async move { action.look(change).await });
  }

  /// Counts a change, whose look is the only one a run goes by:
  /// what a look before it found may hold a restart which came
  /// before this change.
  fn note_change(&self) -> u64 {
    let mut seen = self.seen();
    seen.changes += 1;
    seen.counter = None;
    seen.changes
  }

  /// Reads the service's counter for the change `change`, kept
  /// unless a newer change came meanwhile. A look which cannot tell
  /// (no manager, no such service, no answer in time) keeps
  /// nothing, and the run restarts the service: what stands in the
  /// way is the run's to report.
  async fn look(&self, change: u64) {
    let counter = match self.fetch().await {
      Ok(Fetched::Service(service))
        if service.name() == Some(self.name.as_str()) =>
      {
        service.counter()
      }
      Ok(_) => None,
      Err(e) => {
        debug!(
          "[HOOK] service: no look at {} as its files changed | {e:#}",
          self.name
        );
        None
      }
    };
    let mut seen = self.seen();
    if seen.changes == change {
      seen.counter = counter;
    }
  }

  pub async fn run(
    &self,
    change: &HookChange,
    output: &RunOutput,
  ) -> anyhow::Result<()> {
    match &self.signal {
      Some(signal) => {
        ContainerAction::signal_tasks(
          &self.name,
          signal.clone(),
          self.host.clone(),
          self.client.clone(),
        )
        .run(change, output)
        .await
      }
      None => self.restart(output).await,
    }
  }

  async fn restart(&self, output: &RunOutput) -> anyhow::Result<()> {
    // The counter as it was once the wave's last change was on
    // disk. A retry of the wave goes by the same look.
    let before = self.seen().counter;
    for _ in 0..UPDATE_ATTEMPTS {
      let Some(service) = self.read(output).await? else {
        return Ok(());
      };
      let restarted = before.is_some_and(|before| {
        service.counter().is_some_and(|now| now > before)
      });
      if restarted && service.update_goes_through() {
        info!(
          "[HOOK] service: {} was restarted since the change, nothing to do",
          self.name
        );
        output.push(format!(
          "service {} was restarted since the change: nothing to do",
          self.name
        ));
        return Ok(());
      }
      match self.update(service, output).await? {
        Updated::Done => return Ok(()),
        Updated::Raced => {
          debug!(
            "[HOOK] service: {} was updated by something else since it was read, reading it again",
            self.name
          );
        }
      }
    }
    Err(anyhow!(
      "service: restart {}: the service was updated by something else each of the {UPDATE_ATTEMPTS} times it was read",
      self.name
    ))
  }

  /// Asks the engine for the service. A spec read in part is never
  /// taken for one: an answer cut at [READ_LIMIT] does not parse.
  async fn fetch(&self) -> anyhow::Result<Fetched> {
    let response = self
      .client
      .get(self.host.url(&format!("/services/{}", self.name)))
      .send()
      .await
      .map_err(|e| {
        anyhow!(
          "service: failed to read service {} | {}",
          self.name,
          e.without_url()
        )
      })?;
    let status = response.status();
    if !status.is_success() {
      let body =
        crate::bounded::body_start(response, ANSWER_LIMIT).await;
      return Ok(Fetched::Refused(status, body));
    }
    let body = crate::bounded::body_start(response, READ_LIMIT).await;
    serde_json::from_str::<Service>(&body)
      .map(Fetched::Service)
      .map_err(|e| {
        anyhow!(
          "service: failed to read service {}: unexpected answer ({} bytes) | {e}",
          self.name,
          body.len()
        )
      })
  }

  /// The service as the manager has it. None once the run is over:
  /// the engine refused in a way a retry would not change, warned
  /// about.
  async fn read(
    &self,
    output: &RunOutput,
  ) -> anyhow::Result<Option<Service>> {
    let service = match self.fetch().await? {
      Fetched::Service(service) => service,
      Fetched::Refused(status, body) => {
        let doing = format!("read service {}", self.name);
        return self
          .refused(&doing, status, &body, output)
          .map(|()| None);
      }
    };
    // An engine answers a name no service has with the service
    // whose id begins with it, if one does.
    match service.name() {
      Some(name) if name == self.name => Ok(Some(service)),
      other => {
        let other = other.unwrap_or("another service");
        warn!(
          "[HOOK] service: no such service: {} | the engine answered with {other}, whose id begins with that: check the name of the hook, a stack's service is named <stack>_<service>",
          self.name
        );
        output.push(format!("no such service: {}", self.name));
        Ok(None)
      }
    }
  }

  /// Sends the service's spec back with the counter raised, at the
  /// version it was read at.
  async fn update(
    &self,
    service: Service,
    output: &RunOutput,
  ) -> anyhow::Result<Updated> {
    let doing = format!("restart service {}", self.name);
    let version = service.version.index.to_string();
    let spec = service
      .forced()
      .with_context(|| format!("service: failed to {doing}"))?;
    let response = self
      .client
      .post(self.host.url(&format!("/services/{}/update", self.name)))
      .query(&[("version", version.as_str())])
      .json(&spec)
      .send()
      .await
      .map_err(|e| {
        anyhow!("service: failed to {doing} | {}", e.without_url())
      })?;
    let status = response.status();
    let body =
      crate::bounded::body_start(response, ANSWER_LIMIT).await;
    if status.is_success() {
      debug!("[HOOK] service: {doing}: {status}");
      output
        .push(format!("restart of service {} requested", self.name));
      let warnings = serde_json::from_str::<UpdateAnswer>(&body)
        .ok()
        .and_then(|answer| answer.warnings)
        .unwrap_or_default();
      for warning in warnings {
        warn!("[HOOK] service: {doing}: {warning}");
        output.push(format!("warning: {warning}"));
      }
      return Ok(Updated::Done);
    }
    let message = error_message_of(status, &body);
    if status == StatusCode::INTERNAL_SERVER_ERROR
      && message.contains(OUT_OF_SEQUENCE)
    {
      return Ok(Updated::Raced);
    }
    // A manager answered the read a moment ago: whatever is not
    // one now (another engine behind the same address, a manager
    // which lost the others) may be one at the next attempt.
    if status == StatusCode::SERVICE_UNAVAILABLE {
      return Err(anyhow!("service: {doing}: {status} | {message}"));
    }
    self
      .refused(&doing, status, &body, output)
      .map(|()| Updated::Done)
  }

  /// What an answer other than a success means: `Ok` when a retry
  /// would not change it (warned about, and the run is over), `Err`
  /// when the next attempt may pass. The answer goes to `output`; a
  /// retried failure carries it in its error instead.
  fn refused(
    &self,
    doing: &str,
    status: StatusCode,
    body: &str,
    output: &RunOutput,
  ) -> anyhow::Result<()> {
    let message = error_message_of(status, body);
    match status.as_u16() {
      503 if no_manager(&message) => {
        warn!(
          "[HOOK] service: {doing}: the engine asked is no Swarm manager | a service is restarted through a manager: point host= (or container_host) at a manager's API, or signal the service's tasks on this node with signal="
        );
        output.push(format!(
          "{doing}: the engine asked is no Swarm manager"
        ));
        Ok(())
      }
      404 => {
        warn!(
          "[HOOK] service: no such service: {} | check the name of the hook, a stack's service is named <stack>_<service>",
          self.name
        );
        output.push(format!("no such service: {}", self.name));
        Ok(())
      }
      403 => {
        warn!(
          "[HOOK] service: {doing}: denied ({message}) | a socket proxy must allow it (tecnativa/docker-socket-proxy: SERVICES=1 POST=1)"
        );
        output.push(format!("{doing}: denied ({message})"));
        Ok(())
      }
      408 | 429 => {
        Err(anyhow!("service: {doing}: {status} | {message}"))
      }
      300..=499 => {
        warn!(
          "[HOOK] service: {doing}: {status}, not retrying | {message}"
        );
        output.push(format!(
          "{doing}: {status}, not retrying | {message}"
        ));
        Ok(())
      }
      _ => Err(anyhow!("service: {doing}: {status} | {message}")),
    }
  }
}

#[cfg(test)]
mod tests {
  use serde_json::json;
  use tracing::Level;

  use super::{
    super::{
      HookTrigger,
      http::testing::{received, serve, serve_after},
    },
    *,
  };
  use crate::tests::util::Logged;

  fn action(rest: &str, host: &str) -> ServiceAction {
    let ctx = ParseContext {
      default_mount_root: std::path::Path::new("/run/cicada"),
      container_host: host,
      mountpoints: &[],
    };
    let mut params = HookParams::new(rest).unwrap();
    ServiceAction::parse("stack_app", &mut params, &ctx).unwrap()
  }

  fn change() -> HookChange {
    HookChange {
      mounts: Vec::new(),
      trigger: HookTrigger::Sync,
    }
  }

  /// What the dispatcher does as it takes a change's report, with
  /// the look awaited: the service's counter as the change is on
  /// disk.
  async fn look(action: &ServiceAction) {
    let change = action.note_change();
    action.look(change).await;
  }

  /// The spec of a service as a manager answers it: fields this
  /// build names nowhere, numbers of every width, a float.
  fn spec(counter: Option<u64>) -> Value {
    let mut spec = json!({
      "Name": "stack_app",
      "Labels": { "com.docker.stack.namespace": "stack" },
      "TaskTemplate": {
        "ContainerSpec": {
          "Image": "alpine:3@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf",
          "Args": ["sleep", "1d"],
          "Init": false,
          "StopGracePeriod": 3000000000u64,
          "Secrets": [{ "File": { "Name": "app_env", "UID": "0", "GID": "0", "Mode": 292 }, "SecretID": "x", "SecretName": "app_env" }],
          "DNSConfig": {},
          "Isolation": "default"
        },
        "Resources": { "Limits": { "MemoryBytes": 67108864, "NanoCPUs": 18446744073709551615u64 }, "Reservations": {} },
        "Placement": { "Platforms": [{ "Architecture": "amd64", "OS": "linux" }, { "OS": "linux" }] },
        "Runtime": "container",
        "ALaterField": [1, -2, null, { "x": "y" }]
      },
      "Mode": { "Replicated": { "Replicas": 2 } },
      "UpdateConfig": { "Parallelism": 1, "Delay": 4000000000u64, "FailureAction": "rollback", "MaxFailureRatio": 0.3, "Order": "stop-first" },
      "EndpointSpec": { "Mode": "vip" }
    });
    if let Some(counter) = counter {
      spec["TaskTemplate"]["ForceUpdate"] = json!(counter);
    }
    spec
  }

  /// A service at version 78, its counter at `counter`, the update
  /// it is in (if one replaced a task of it yet) in `state`.
  fn service_json(
    counter: Option<u64>,
    state: Option<&str>,
  ) -> Value {
    let mut service = json!({
      "ID": "ij1nc12z1epy7l4o6lrnycviz",
      "Version": { "Index": 78 },
      "CreatedAt": "2026-11-25T01:34:35.894991596Z",
      "UpdatedAt": "2026-11-25T01:37:50.267088395Z",
      "Spec": spec(counter),
      "PreviousSpec": spec(None),
      "Endpoint": { "Spec": {} }
    });
    if let Some(state) = state {
      service["UpdateStatus"] = json!({
        "State": state,
        "StartedAt": "2026-11-25T01:37:44.339207132Z",
        "Message": "update in progress"
      });
    }
    service
  }

  fn leaked(value: Value) -> &'static str {
    Box::leak(value.to_string().into_boxed_str())
  }

  fn service(
    counter: Option<u64>,
    state: Option<&str>,
  ) -> &'static str {
    leaked(service_json(counter, state))
  }

  const TAKEN: &str = r#"{"Warnings":null}"#;
  const RACED: &str = r#"{"message":"rpc error: code = Unknown desc = update out of sequence"}"#;
  const WORKER: &str = r#"{"message":"This node is not a swarm manager. Worker nodes can't be used to view or modify cluster state. Please run this command on a manager node or promote the current node to a manager."}"#;
  const IN_NO_SWARM: &str = r#"{"message":"This node is not a swarm manager. Use \"docker swarm init\" or \"docker swarm join\" to connect this node to swarm and try again."}"#;
  const NOT_READY: &str = r#"{"message":"This node is not a swarm manager. Manager is being prepared or has trouble connecting to the cluster."}"#;
  const NO_LEADER: &str = r#"{"message":"rpc error: code = Unavailable desc = The swarm does not have a leader. It's possible that too few managers are online. Make sure more than half of the managers are online."}"#;

  /// Swarm's own rule (checked against an engine: `a.b`, `-ab`,
  /// `ab-` and 64 characters are refused there too).
  #[test]
  fn service_names_follow_swarms_rule() {
    let long = "a".repeat(63);
    for name in
      ["a", "ab", "a_b", "a-b", "a__b", "A9", "stack_app", &long]
    {
      assert!(valid_service_name(name), "{name}");
    }
    let longer = "a".repeat(64);
    for name in
      ["", "a.b", "-ab", "ab-", "_ab", "a b", "app/x", "é", &longer]
    {
      assert!(!valid_service_name(name), "{name}");
    }
  }

  /// A restart reads the service and sends its spec back whole, the
  /// task template's counter one higher, at the version read:
  /// `docker service update --force`. That it was taken is the
  /// run's to log.
  #[tokio::test]
  async fn a_restart_sends_the_spec_back_with_the_counter_raised() {
    let (base, mut requests) = serve(vec![
      (200, service(Some(3), None)),
      (200, TAKEN),
      (200, service(None, None)),
      (200, r#"{"Warnings":["no suitable node"]}"#),
    ])
    .await;
    let restart = action("", &base);
    assert_eq!(restart.describe(), "service restart stack_app");

    let logged = Logged::start();
    let output = RunOutput::new();
    restart.run(&change(), &output).await.unwrap();
    let read = received(&mut requests).await;
    assert_eq!(
      (read.method.as_str(), read.path.as_str()),
      ("GET", "/services/stack_app")
    );
    let update = received(&mut requests).await;
    assert_eq!(
      (update.method.as_str(), update.path.as_str()),
      ("POST", "/services/stack_app/update?version=78")
    );
    assert_eq!(
      update.header("content-type"),
      Some("application/json")
    );
    // No registry credentials are sent: the manager keeps the ones
    // the spec was deployed with.
    assert_eq!(update.header("x-registry-auth"), None);
    assert_eq!(
      serde_json::from_str::<Value>(&update.body).unwrap(),
      spec(Some(4))
    );
    assert_eq!(
      output.text().as_deref(),
      Some("restart of service stack_app requested")
    );
    assert!(
      logged.lines(Level::INFO).is_empty(),
      "{:#?}",
      logged.lines(Level::INFO)
    );

    // A spec without the counter gets its first, and the manager's
    // warnings are passed on.
    let output = RunOutput::new();
    restart.run(&change(), &output).await.unwrap();
    received(&mut requests).await;
    assert_eq!(
      serde_json::from_str::<Value>(
        &received(&mut requests).await.body
      )
      .unwrap(),
      spec(Some(1))
    );
    assert_eq!(
      logged.lines(Level::INFO),
      [
        "WARN [HOOK] service: restart service stack_app: no suitable node"
      ]
    );
    assert_eq!(
      output.text().as_deref(),
      Some(
        "restart of service stack_app requested\nwarning: no suitable node"
      )
    );
    assert!(requests.try_recv().is_err());
  }

  /// A counter higher at the run than it was as this node's files
  /// changed: a restart was asked for since, which replaces every
  /// task after the change, whoever asked. The run leaves the
  /// service alone, be the restart going on, gone through, or not
  /// begun yet.
  #[tokio::test]
  async fn a_restart_asked_for_since_the_change_is_left_alone() {
    let (base, mut requests) = serve(vec![
      (200, service(Some(3), None)),
      (200, service(Some(4), Some("updating"))),
      (200, service(Some(3), Some("completed"))),
      (200, service(Some(5), Some("completed"))),
      (200, service(Some(3), Some("completed"))),
      (200, service(Some(4), None)),
    ])
    .await;
    let restart = action("", &base);

    let logged = Logged::start();
    for _ in 0..3 {
      look(&restart).await;
      assert_eq!(received(&mut requests).await.method, "GET");
      let output = RunOutput::new();
      restart.run(&change(), &output).await.unwrap();
      assert_eq!(received(&mut requests).await.method, "GET");
      assert_eq!(
        output.text().as_deref(),
        Some(
          "service stack_app was restarted since the change: nothing to do"
        )
      );
    }
    assert_eq!(
      logged.lines(Level::INFO),
      ["INFO [HOOK] service: stack_app was restarted since the change, nothing to do";
        3]
    );
    assert!(requests.try_recv().is_err());
  }

  /// What is no restart since the change restarts the service: an
  /// update which raised no counter (a scale, a label: it replaces
  /// no task which is as the spec says), a restart which paused or
  /// was rolled back (it left tasks as they were), a counter taken
  /// back, a state this build does not know.
  #[tokio::test]
  async fn what_is_no_restart_since_the_change_restarts_the_service()
  {
    let cases = [
      (3, Some("updating")),
      (3, Some("completed")),
      (4, Some("paused")),
      (4, Some("rollback_started")),
      (4, Some("rollback_paused")),
      (4, Some("rollback_completed")),
      (4, Some("a state of a later engine")),
      (2, Some("completed")),
    ];
    let (base, mut requests) = serve(
      cases
        .iter()
        .flat_map(|(counter, state)| {
          [
            (200, service(Some(3), None)),
            (200, service(Some(*counter), *state)),
            (200, TAKEN),
          ]
        })
        .collect(),
    )
    .await;
    let restart = action("", &base);
    for (counter, state) in cases {
      look(&restart).await;
      assert_eq!(received(&mut requests).await.method, "GET");
      let output = RunOutput::new();
      restart.run(&change(), &output).await.unwrap();
      assert_eq!(received(&mut requests).await.method, "GET");
      let update = received(&mut requests).await;
      assert_eq!(update.method, "POST", "{counter} {state:?}");
      assert_eq!(
        serde_json::from_str::<Value>(&update.body).unwrap(),
        spec(Some(counter + 1))
      );
      assert_eq!(
        output.text().as_deref(),
        Some("restart of service stack_app requested")
      );
    }
    assert!(requests.try_recv().is_err());
  }

  /// A run goes by the look of the wave's last change alone. With
  /// none, it restarts the service: no look was taken, the look of
  /// an earlier change answered (it may hold a restart from before
  /// the last change), or the look could not tell. A look reports
  /// nothing: what stands in its way is the run's to say.
  #[tokio::test]
  async fn a_run_goes_by_the_look_of_its_last_change() {
    let other = {
      let mut service = service_json(Some(3), None);
      service["Spec"]["Name"] = json!("stack_app_two");
      leaked(service)
    };
    let (base, mut requests) = serve(vec![
      // No look: restarted, though the counter is higher than ever.
      (200, service(Some(9), Some("updating"))),
      (200, TAKEN),
      // The look of the first of two changes.
      (200, service(Some(3), None)),
      (200, service(Some(4), Some("updating"))),
      (200, TAKEN),
      // The look of the second.
      (200, service(Some(4), None)),
      // Looks which cannot tell.
      (503, WORKER),
      (404, r#"{"message":"service stack_app not found"}"#),
      (500, "boom"),
      (200, "<html>not an engine</html>"),
      (200, other),
      (200, r#"{"ID":"x","Version":{"Index":1},"Spec":{"Name":"stack_app"}}"#),
    ])
    .await;
    let restart = action("", &base);
    let logged = Logged::start();

    restart.run(&change(), &RunOutput::new()).await.unwrap();
    for method in ["GET", "POST"] {
      assert_eq!(received(&mut requests).await.method, method);
    }

    let first = restart.note_change();
    let second = restart.note_change();
    restart.look(first).await;
    received(&mut requests).await;
    assert_eq!(restart.seen().counter, None);
    restart.run(&change(), &RunOutput::new()).await.unwrap();
    for method in ["GET", "POST"] {
      assert_eq!(received(&mut requests).await.method, method);
    }
    restart.look(second).await;
    received(&mut requests).await;
    assert_eq!(restart.seen().counter, Some(4));
    // The next change forgets it at once.
    let third = restart.note_change();
    assert_eq!(restart.seen().counter, None);

    assert!(logged.lines(Level::INFO).is_empty());
    for _ in 0..6 {
      restart.seen().counter = Some(1);
      restart.look(third).await;
      received(&mut requests).await;
      assert_eq!(restart.seen().counter, None);
    }
    assert!(
      logged.lines(Level::INFO).is_empty(),
      "{:#?}",
      logged.lines(Level::INFO)
    );
    assert!(requests.try_recv().is_err());
  }

  /// The dispatcher tells a change from its own loop: the look runs
  /// on a task of its own, and the run finds what it kept. A signal
  /// looks at nothing.
  #[tokio::test]
  async fn a_change_takes_its_look_off_the_callers_task() {
    let (base, mut requests) = serve(vec![
      (200, service(Some(7), None)),
      (200, service(Some(8), Some("updating"))),
    ])
    .await;
    let restart = action("", &base);
    restart.changed();
    assert_eq!(restart.seen().changes, 1);
    let read = received(&mut requests).await;
    assert_eq!(
      (read.method.as_str(), read.path.as_str()),
      ("GET", "/services/stack_app")
    );
    tokio::time::timeout(Duration::from_secs(10), async {
      while restart.seen().counter.is_none() {
        tokio::time::sleep(Duration::from_millis(5)).await;
      }
    })
    .await
    .expect("the look kept nothing");
    assert_eq!(restart.seen().counter, Some(7));
    let output = RunOutput::new();
    restart.run(&change(), &output).await.unwrap();
    received(&mut requests).await;
    assert!(output.text().unwrap().ends_with("nothing to do"));

    let signal = action("signal=HUP", &base);
    signal.changed();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(signal.seen().changes, 0);
    assert!(requests.try_recv().is_err());
  }

  /// The manager refuses an update read at an older version: the
  /// service is read again, and a restart asked for meanwhile (what
  /// updated it, likely another node's hook) ends the run. A
  /// service which keeps changing fails the attempt.
  #[tokio::test]
  async fn a_raced_update_reads_the_service_again() {
    let (base, mut requests) = serve(vec![
      (200, service(Some(1), None)),
      (200, service(Some(1), None)),
      (500, RACED),
      (200, service(Some(2), Some("updating"))),
      (200, service(Some(1), None)),
      (500, RACED),
      (200, service(Some(1), None)),
      (500, RACED),
      (200, service(Some(1), None)),
      (500, RACED),
    ])
    .await;
    let restart = action("", &base);
    look(&restart).await;
    received(&mut requests).await;

    let output = RunOutput::new();
    restart.run(&change(), &output).await.unwrap();
    for method in ["GET", "POST", "GET"] {
      assert_eq!(received(&mut requests).await.method, method);
    }
    assert!(output.text().unwrap().ends_with("nothing to do"));
    assert!(requests.try_recv().is_err());

    let err = restart
      .run(&change(), &RunOutput::new())
      .await
      .unwrap_err()
      .to_string();
    assert!(err.contains("updated by something else"), "{err}");
    for _ in 0..6 {
      received(&mut requests).await;
    }
    assert!(requests.try_recv().is_err());
  }

  /// Done, with a warning, on what a retry would not change: an
  /// engine which is no manager, a service which is not there (or
  /// another one answered for it), a proxy which denies the
  /// request, a spec the manager refuses. Retried on what may pass
  /// next time: a manager which is not ready or has no leader, an
  /// engine which is no manager right after one answered, a server
  /// error, a rate limit, an answer which is no service.
  #[tokio::test]
  async fn answers_are_retried_only_where_that_may_help() {
    let other = {
      let mut service = service_json(Some(3), None);
      service["Spec"]["Name"] = json!("stack_app_two");
      leaked(service)
    };
    let (base, mut requests) = serve(vec![
      (503, WORKER),
      (503, IN_NO_SWARM),
      (404, r#"{"message":"service stack_app not found"}"#),
      (200, other),
      (403, ""),
      (200, service(Some(1), None)),
      (403, ""),
      (200, service(Some(1), None)),
      (400, r#"{"message":"rpc error: code = InvalidArgument desc = ContainerSpec: image reference must be provided"}"#),
    ])
    .await;
    let restart = action("", &base);
    let logged = Logged::start();
    let mut reported = Vec::new();
    for requests_made in [1, 1, 1, 1, 1, 2, 2] {
      let output = RunOutput::new();
      restart.run(&change(), &output).await.unwrap();
      for _ in 0..requests_made {
        received(&mut requests).await;
      }
      reported.push(output.text().unwrap());
    }
    assert!(requests.try_recv().is_err());
    let warned = logged.lines(Level::WARN);
    assert_eq!(warned.len(), 7, "{warned:#?}");
    for (line, (says, names)) in warned.iter().zip([
      ("read service stack_app: the engine asked is no Swarm manager", "host="),
      ("read service stack_app: the engine asked is no Swarm manager", "signal="),
      ("no such service: stack_app", "<stack>_<service>"),
      ("no such service: stack_app", "the engine answered with stack_app_two, whose id begins with that"),
      ("read service stack_app: denied", "SERVICES=1 POST=1"),
      ("restart service stack_app: denied", "SERVICES=1 POST=1"),
      ("restart service stack_app: 400 Bad Request, not retrying", "image reference must be provided"),
    ]) {
      assert!(
        line.starts_with(&format!("WARN [HOOK] service: {says}"))
          && line.contains(names),
        "{line}"
      );
    }
    assert_eq!(
      reported[2..5],
      [
        "no such service: stack_app",
        "no such service: stack_app",
        "read service stack_app: denied (403 Forbidden)"
      ]
    );
    drop(logged);

    let (base, mut requests) = serve(vec![
      (503, NOT_READY),
      (503, NO_LEADER),
      (500, "boom"),
      (408, ""),
      (429, ""),
      (200, "<html>not an engine</html>"),
      (200, r#"{"ID":"x","Version":{"Index":1},"Spec":{"Name":"stack_app"}}"#),
      (200, service(Some(1), None)),
      (503, WORKER),
      (200, service(Some(1), None)),
      (503, NO_LEADER),
      (200, service(Some(1), None)),
      (429, ""),
    ])
    .await;
    let restart = action("", &base);
    let logged = Logged::start();
    for (requests_made, says) in [
      (1, "Manager is being prepared"),
      (1, "does not have a leader"),
      (1, "500 Internal Server Error | \"boom\""),
      (1, "408 Request Timeout"),
      (1, "429 Too Many Requests"),
      (1, "unexpected answer"),
      (1, "no TaskTemplate"),
      (2, "Worker nodes can't be used"),
      (2, "does not have a leader"),
      (2, "429 Too Many Requests"),
    ] {
      let output = RunOutput::new();
      let err = format!(
        "{:#}",
        restart.run(&change(), &output).await.unwrap_err()
      );
      assert!(err.contains(says), "{err}");
      assert!(err.starts_with("service: "), "{err}");
      assert_eq!(output.text(), None);
      for _ in 0..requests_made {
        received(&mut requests).await;
      }
    }
    // What is retried is the dispatcher's to log, with the retry.
    assert!(logged.lines(Level::INFO).is_empty());
    // The spec without a task template was never sent back.
    assert!(requests.try_recv().is_err());
  }

  /// A service is read whole whatever its size, where a refusal is
  /// read for its message alone: a spec of some hundred kilobytes
  /// (labels, a long environment) comes back as it was.
  #[tokio::test]
  async fn a_large_service_is_read_whole() {
    let mut large = service_json(Some(1), None);
    large["Spec"]["Labels"]["long"] = json!("x".repeat(300 << 10));
    let mut sent = large["Spec"].clone();
    sent["TaskTemplate"]["ForceUpdate"] = json!(2);
    let (base, mut requests) =
      serve(vec![(200, leaked(large)), (200, TAKEN)]).await;
    action("", &base)
      .run(&change(), &RunOutput::new())
      .await
      .unwrap();
    received(&mut requests).await;
    assert_eq!(
      serde_json::from_str::<Value>(
        &received(&mut requests).await.body
      )
      .unwrap(),
      sent
    );
  }

  /// `timeout=` bounds each request: an engine which does not
  /// answer in time fails the attempt, for the dispatcher to retry.
  #[tokio::test]
  async fn the_timeout_bounds_each_request() {
    let (base, _requests) = serve_after(
      Duration::from_secs(3),
      vec![(200, service(Some(1), None))],
    )
    .await;
    let restart = action("timeout=300ms", &base);
    let started = std::time::Instant::now();
    let err = format!(
      "{:#}",
      restart.run(&change(), &RunOutput::new()).await.unwrap_err()
    );
    assert!(
      err.starts_with("service: failed to read service stack_app"),
      "{err}"
    );
    assert!(started.elapsed() < Duration::from_secs(2));
  }

  /// With `signal=`, the tasks on the engine's node are signaled,
  /// found by the label Swarm puts on their containers, and no
  /// service request is made. A node none of them runs on has
  /// nothing to do, which is no warning: every node runs the hook.
  /// Neither is a task Swarm replaced between the list and its
  /// signal.
  #[tokio::test]
  async fn a_signal_reaches_the_tasks_on_the_node() {
    let (base, mut requests) = serve(vec![
      (
        200,
        r#"[{"Id":"aaaa","Names":["/stack_app.1.x1"],"Labels":{"com.docker.swarm.service.name":"stack_app"}},{"Id":"bbbb","Names":["/stack_app.2.x2"],"Labels":{"com.docker.swarm.service.name":"stack_app"}}]"#,
      ),
      (204, ""),
      (204, ""),
      (200, "[]"),
      (
        200,
        r#"[{"Id":"aaaa","Names":["/stack_app.1.x1"],"Labels":{"com.docker.swarm.service.name":"stack_app"}}]"#,
      ),
      (404, r#"{"message":"No such container: aaaa"}"#),
      (403, ""),
      (400, r#"{"message":"bad filter"}"#),
    ])
    .await;
    let signal = action("signal=hup", &base);
    assert_eq!(signal.describe(), "service kill -s SIGHUP stack_app");
    assert_eq!(signal.timeout_bound(Duration::ZERO), None);

    let logged = Logged::start();
    let output = RunOutput::new();
    signal.run(&change(), &output).await.unwrap();
    let list = received(&mut requests).await;
    assert_eq!(list.method, "GET");
    assert!(
      list.path.starts_with("/containers/json?all=false&filters=")
        && list
          .path
          .contains("com.docker.swarm.service.name%3Dstack_app"),
      "{}",
      list.path
    );
    for id in ["aaaa", "bbbb"] {
      assert_eq!(
        received(&mut requests).await.path,
        format!("/containers/{id}/kill?signal=SIGHUP")
      );
    }
    assert_eq!(
      output.text().as_deref(),
      Some(
        "send SIGHUP to container stack_app.1.x1: done\nsend SIGHUP to container stack_app.2.x2: done"
      )
    );
    assert!(logged.lines(Level::INFO).is_empty());

    let output = RunOutput::new();
    signal.run(&change(), &output).await.unwrap();
    received(&mut requests).await;
    assert_eq!(
      output.text().as_deref(),
      Some(
        "no task of service stack_app runs on this node, nothing to send SIGHUP"
      )
    );
    let output = RunOutput::new();
    signal.run(&change(), &output).await.unwrap();
    for _ in 0..2 {
      received(&mut requests).await;
    }
    assert_eq!(
      output.text().as_deref(),
      Some("the task stack_app.1.x1 is gone, nothing to send SIGHUP")
    );
    assert_eq!(
      logged.lines(Level::INFO),
      [
        "INFO [HOOK] service: no task of stack_app runs on this node, nothing to send SIGHUP",
        "INFO [HOOK] service: the task stack_app.1.x1 is gone, nothing to send SIGHUP"
      ]
    );

    // The engine asked does not list its containers: a proxy on
    // the managers, as likely as not, which a restart asks. The
    // warning says which engine a signal has to ask.
    let output = RunOutput::new();
    signal.run(&change(), &output).await.unwrap();
    received(&mut requests).await;
    assert_eq!(
      output.text().as_deref(),
      Some(
        "the engine refused to list the tasks of service stack_app on its node (403 Forbidden)"
      )
    );
    signal.run(&change(), &RunOutput::new()).await.unwrap();
    received(&mut requests).await;
    let warned = logged.lines(Level::WARN);
    assert_eq!(warned.len(), 2, "{warned:#?}");
    assert!(
      warned[0].starts_with(
        "WARN [HOOK] service: listing the tasks of stack_app denied"
      ) && warned[0].contains("host=unix:///var/run/docker.sock"),
      "{warned:#?}"
    );
    assert!(
      warned[1].starts_with(
        "WARN [HOOK] service: listing the tasks of stack_app failed (400 Bad Request: bad filter), not retrying"
      ),
      "{warned:#?}"
    );
    assert_eq!(logged.lines(Level::INFO).len(), 4);
    assert!(requests.try_recv().is_err());
  }
}
