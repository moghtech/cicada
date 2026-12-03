//! The restarts that follow a change of a declared mount.
//!
//! A Swarm secret with the label `cicada.restart: "true"` tells
//! Periphery to restart the workloads that use it each time its
//! contents change. A Kubernetes object does this with the annotation
//! `cicada.moghtech.com/restart: "true"`. The module that finds these
//! workloads sends each of them to [request].
//!
//! The requests go into one queue. A workload waits there for the
//! time `hook_debounce_ms`, and each new request for the same
//! workload starts this time again. As a result, a workload that uses
//! many secrets that change together restarts one time. If requests
//! continue to come, the restart runs [`MAX_WAIT_FACTOR`] waits after
//! the first request at the latest. A restart that stops with an
//! error runs again, [DEFAULT_RETRIES] times at most, after the waits
//! of the change hooks ([backoff]). A newer request for the workload
//! stops these new runs. Each run is an [Attempt] of the change
//! hooks: run, judged and reported to Core as a hook run the same
//! way. When the shutdown starts, the restarts in the queue run
//! immediately.
//!
//! The label or the annotation can give three options after `true`
//! ([Tuning]). They have the names that the change hooks use:
//!
//! * `debounce=`: the wait in the queue
//! * `retries=`: the number of new runs after an error
//! * `timeout=`: the time limit of each request
//!
//! If the requests for one workload give different values, the
//! restart uses the largest value of each option
//! ([Limits::longest]).

use std::{
  collections::HashMap,
  sync::{LazyLock, Mutex},
  time::Duration,
};

use tokio::{sync::Notify, task::JoinSet, time::Instant};

use crate::{
  hooks::{
    Attempt, DEFAULT_RETRIES, HookChange, HookTrigger, MAX_DEBOUNCE,
    MAX_WAIT_FACTOR, MountRef, ReportFn, RolloutAction, RunOutput,
    ServiceAction, backoff, parse_hook_duration,
  },
  kubernetes::WorkloadKind,
  spec::reads_as_key,
};

/// The options that the value of a restart label or annotation can
/// give after `true`.
const OPTIONS: &[&str] = &["debounce", "retries", "timeout"];

/// The options of a restart that a label or an annotation gives. An
/// option that is `None` has its default value ([Tuning::limits]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tuning {
  /// `debounce=`: the wait in the queue before the restart runs.
  pub debounce: Option<Duration>,
  /// `retries=`: how many times a restart that stopped with an error
  /// runs again.
  pub retries: Option<u32>,
  /// `timeout=`: the time limit of each request of the restart.
  pub timeout: Option<Duration>,
}

/// The cause for which Periphery does not use the value of a restart
/// label or annotation. `what` is the part that is not correct, and
/// `hint` tells how to correct it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
  pub what: String,
  pub hint: String,
}

impl Tuning {
  /// Reads the value of a restart label or annotation. The value
  /// starts with `true` or `false`. The options come after it, each
  /// after a `|`: `true|debounce=30s|retries=5|timeout=1m`. The
  /// syntax of a time is the same as for the change hooks (`500ms`,
  /// `30s`, `5m`). The result is `None` for `false`.
  pub fn parse(value: &str) -> Result<Option<Tuning>, Problem> {
    let mut parts = value.split('|').map(str::trim);
    let first = parts.next().unwrap_or_default();
    let restart = if first.eq_ignore_ascii_case("true") {
      true
    } else if first.eq_ignore_ascii_case("false") {
      false
    } else {
      // A text with a space is not shown: it is possibly `true`
      // and more text with no `|` before it. An option in the
      // position of `true` is shown (`debounce=5s`).
      let one_word = first.len() <= 64
        && !first
          .contains(|c: char| c.is_whitespace() || c.is_control());
      return Err(Problem {
        what: if one_word {
          format!("the value {first:?}")
        } else {
          format!(
            "the value \"<not shown: {} characters>\"",
            first.chars().count()
          )
        },
        hint: "use \"true\" or \"false\"".to_string(),
      });
    };
    let mut tuning = Tuning::default();
    let mut given = Vec::new();
    for part in parts.filter(|part| !part.is_empty()) {
      let (name, value) = match part.split_once('=') {
        Some((name, value)) => (name.trim(), value.trim()),
        None => (part, ""),
      };
      if !OPTIONS.contains(&name) {
        return Err(Problem {
          what: format!(
            "an option that is not known{}",
            if reads_as_key(name) {
              format!(" ('{name}')")
            } else {
              String::new()
            }
          ),
          hint: format!("the options are: {}", OPTIONS.join(", ")),
        });
      }
      if given.contains(&name) {
        return Err(Problem {
          what: format!("the option '{name}' two times"),
          hint: "give each option one time".to_string(),
        });
      }
      given.push(name);
      // The value is in the problem only when it reads as one
      // value: a different text possibly has the next option in it.
      let incorrect = |hint: String| Problem {
        what: format!(
          "the option '{name}' with the value \"{}\"",
          crate::spec::shown(value)
        ),
        hint,
      };
      if name == "retries" {
        tuning.retries =
          Some(value.parse::<u32>().map_err(|_| {
            incorrect(
              "give a number, for example retries=5".to_string(),
            )
          })?);
        continue;
      }
      let time = parse_hook_duration(value)
        .ok()
        // A request with no time cannot complete.
        .filter(|time| name == "debounce" || !time.is_zero())
        .ok_or_else(|| {
          incorrect(format!("give a time, for example {name}=30s"))
        })?;
      if name == "debounce" {
        tuning.debounce = Some(time);
      } else {
        tuning.timeout = Some(time);
      }
    }
    Ok(restart.then_some(tuning))
  }

  /// Gives each option its value. An option that the label or the
  /// annotation does not give gets its default: `hook_debounce_ms`,
  /// [DEFAULT_RETRIES], and `default_timeout`, which is the default
  /// of the type of workload.
  pub fn limits(self, default_timeout: Duration) -> Limits {
    self.limits_with(crate::config::hook_debounce(), default_timeout)
  }

  fn limits_with(
    self,
    default_debounce: Duration,
    default_timeout: Duration,
  ) -> Limits {
    Limits {
      debounce: self
        .debounce
        .unwrap_or(default_debounce)
        .min(MAX_DEBOUNCE),
      retries: self.retries.unwrap_or(DEFAULT_RETRIES),
      timeout: self.timeout.unwrap_or(default_timeout),
    }
  }
}

/// The options of one restart, with a value for each option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
  /// The wait in the queue before the restart runs.
  pub debounce: Duration,
  /// How many times a restart that stopped with an error runs again.
  pub retries: u32,
  /// The time limit of each request of the restart.
  pub timeout: Duration,
}

impl Limits {
  /// Gets the limits of one restart from the limits of two
  /// requests: the larger value of each option. As a result, the
  /// restart does not run before the longest wait is complete.
  pub fn longest(self, other: Limits) -> Limits {
    Limits {
      debounce: self.debounce.max(other.debounce),
      retries: self.retries.max(other.retries),
      timeout: self.timeout.max(other.timeout),
    }
  }
}

/// A workload that Periphery restarts.
#[derive(Debug, Clone)]
pub enum Workload {
  /// A Docker Swarm service, restarted through a manager (refer to
  /// [ServiceAction]).
  Service(ServiceAction),
  /// A Kubernetes Deployment, StatefulSet or DaemonSet (refer to
  /// [RolloutAction]).
  Rollout(RolloutAction),
  /// A workload of the tests, whose restart a test gives.
  #[cfg(test)]
  Test(TestWorkload),
}

/// A workload of the tests: its key in the queue, and what each run
/// of its restart does. The two real ones need a container engine or
/// a cluster.
#[cfg(test)]
#[derive(Clone)]
pub struct TestWorkload {
  key: String,
  restart: std::sync::Arc<
    dyn Fn() -> futures_util::future::BoxFuture<
        'static,
        anyhow::Result<()>,
      > + Send
      + Sync,
  >,
}

#[cfg(test)]
impl std::fmt::Debug for TestWorkload {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str(&self.key)
  }
}

impl Workload {
  /// The Swarm service with this name, on the container engine of
  /// the configuration (`container_host`). `timeout` is the time
  /// limit of each request ([Limits::timeout]).
  pub fn service(
    name: &str,
    timeout: Duration,
  ) -> anyhow::Result<Workload> {
    ServiceAction::restart_of(name, timeout).map(Workload::Service)
  }

  /// The Kubernetes workload `kind` `namespace`/`name`. `timeout` is
  /// the time limit of the request ([Limits::timeout]).
  pub fn rollout(
    kind: WorkloadKind,
    namespace: &str,
    name: &str,
    timeout: Duration,
  ) -> Workload {
    Workload::Rollout(RolloutAction {
      kind,
      name: name.to_string(),
      namespace: Some(namespace.to_string()),
      timeout,
    })
  }

  /// The time limit of each request of the restart.
  fn timeout(&self) -> Duration {
    match self {
      Workload::Service(action) => action.timeout,
      Workload::Rollout(action) => action.timeout,
      #[cfg(test)]
      Workload::Test(_) => Duration::from_secs(10),
    }
  }

  /// The name of the workload in the queue: two requests with the
  /// same key are one restart.
  fn key(&self) -> String {
    match self {
      Workload::Service(action) => format!("service {}", action.name),
      Workload::Rollout(action) => format!(
        "{} {}/{}",
        action.kind,
        action.namespace.as_deref().unwrap_or_default(),
        action.name
      ),
      #[cfg(test)]
      Workload::Test(test) => test.key.clone(),
    }
  }

  fn describe(&self) -> String {
    match self {
      Workload::Service(action) => action.describe(),
      Workload::Rollout(action) => action.describe(),
      #[cfg(test)]
      Workload::Test(test) => format!("test restart {}", test.key),
    }
  }

  /// The contents changed at this time. A service reads its restart
  /// counter at this time. If a different manager restarts the
  /// service first, the run of this Periphery does not restart it
  /// again (refer to [ServiceAction::changed]).
  fn changed(&self) {
    if let Workload::Service(action) = self {
      action.changed();
    }
  }

  /// The time limit of one run.
  fn timeout_bound(&self) -> Duration {
    const SLACK: Duration = Duration::from_secs(5);
    match self {
      Workload::Service(action) => action
        .timeout_bound(SLACK)
        .unwrap_or(action.timeout.saturating_add(SLACK)),
      Workload::Rollout(action) => {
        action.timeout.saturating_add(SLACK)
      }
      #[cfg(test)]
      Workload::Test(_) => Duration::from_secs(30),
    }
  }

  async fn run(
    &self,
    change: &HookChange,
    output: &RunOutput,
  ) -> anyhow::Result<()> {
    match self {
      Workload::Service(action) => action.run(change, output).await,
      Workload::Rollout(action) => action.run(change, output).await,
      #[cfg(test)]
      Workload::Test(test) => (test.restart)().await,
    }
  }
}

/// A restart that waits in the queue.
struct Pending {
  workload: Workload,
  /// The time of the first request.
  first: Instant,
  /// The time of the last request.
  last: Instant,
  /// The wait after the last request. This is the largest wait of
  /// the requests.
  debounce: Duration,
  /// How many times the restart runs again after an error.
  retries: u32,
  /// The secrets or the objects that changed.
  causes: Vec<String>,
  /// The mounts that changed.
  mounts: Vec<MountRef>,
}

impl Pending {
  /// Gets the time when the restart runs, if no new request comes:
  /// the wait after the last request. Requests that continue to
  /// come do not move this time without end. The restart runs
  /// [`MAX_WAIT_FACTOR`] waits after the first request at the latest,
  /// the same as a change hook.
  fn due(&self) -> Instant {
    (self.last + self.debounce)
      .min(self.first + self.debounce.saturating_mul(MAX_WAIT_FACTOR))
  }
}

/// The restarts that wait, by the key of their workload.
#[derive(Default)]
struct Queue {
  pending: HashMap<String, Pending>,
  /// The number of the run that started last for each workload, by
  /// the key of the workload. A run with a different number does not
  /// run again after an error ([Queue::superseded]).
  latest: HashMap<String, u64>,
  /// The number of the run that started last.
  runs: u64,
}

impl Queue {
  /// Adds a request to the queue at the time `now`, with the limits
  /// of the request. The result is `true` if the workload was not in
  /// the queue. If the workload was in the queue, the wait starts
  /// again, and the restart keeps the largest value of each option
  /// ([Limits::longest]).
  fn add(
    &mut self,
    workload: Workload,
    limits: Limits,
    cause: &str,
    mount: &MountRef,
    now: Instant,
  ) -> bool {
    let key = workload.key();
    match self.pending.get_mut(&key) {
      Some(pending) => {
        pending.last = now;
        pending.debounce = pending.debounce.max(limits.debounce);
        pending.retries = pending.retries.max(limits.retries);
        if workload.timeout() > pending.workload.timeout() {
          pending.workload = workload;
        }
        if !pending.causes.iter().any(|known| known == cause) {
          pending.causes.push(cause.to_string());
        }
        if !pending.mounts.contains(mount) {
          pending.mounts.push(mount.clone());
        }
        // The look of the counter is for the last change.
        pending.workload.changed();
        false
      }
      None => {
        workload.changed();
        self.pending.insert(
          key,
          Pending {
            workload,
            first: now,
            last: now,
            debounce: limits.debounce,
            retries: limits.retries,
            causes: vec![cause.to_string()],
            mounts: vec![mount.clone()],
          },
        );
        true
      }
    }
  }

  /// Removes the restarts that are due at `now` from the queue, and
  /// gives each of them with the number of its run. The second value
  /// is the time when the next restart is due.
  fn take_due(
    &mut self,
    now: Instant,
  ) -> (Vec<(Pending, u64)>, Option<Instant>) {
    let due = self
      .pending
      .iter()
      .filter(|(_, pending)| pending.due() <= now)
      .map(|(key, _)| key.clone())
      .collect::<Vec<_>>();
    let due =
      due.into_iter().filter_map(|key| self.start(&key)).collect();
    let next = self.pending.values().map(Pending::due).min();
    (due, next)
  }

  /// Removes all the restarts from the queue, and gives each of them
  /// with the number of its run.
  fn take_all(&mut self) -> Vec<(Pending, u64)> {
    let keys = self.pending.keys().cloned().collect::<Vec<_>>();
    keys
      .into_iter()
      .filter_map(|key| self.start(&key))
      .collect()
  }

  /// Removes the restart of the workload `key` from the queue, and
  /// gives it the number of a new run.
  fn start(&mut self, key: &str) -> Option<(Pending, u64)> {
    let pending = self.pending.remove(key)?;
    self.runs += 1;
    self.latest.insert(key.to_string(), self.runs);
    Some((pending, self.runs))
  }

  /// Tells if the run `number` of the workload `key` must not run
  /// again after an error. A newer request for the workload in the
  /// queue stops the run. A newer run of the workload that started
  /// also stops it.
  fn superseded(&self, key: &str, number: u64) -> bool {
    self.pending.contains_key(key)
      || self.latest.get(key) != Some(&number)
  }

  /// Records that the run `number` of the workload `key` ended.
  fn ended(&mut self, key: &str, number: u64) {
    if self.latest.get(key) == Some(&number) {
      self.latest.remove(key);
    }
  }
}

static QUEUE: LazyLock<Mutex<Queue>> = LazyLock::new(Mutex::default);
static WAKE: Notify = Notify::const_new();

fn queue() -> std::sync::MutexGuard<'static, Queue> {
  QUEUE.lock().unwrap_or_else(|e| e.into_inner())
}

/// Puts a restart of `workload` in the queue, because the contents of
/// `cause` (a secret, or an object) changed in `mount`. The restart
/// runs after the wait of `limits` with no new request for the
/// workload. The caller made `workload` with the time limit of
/// `limits`, and it is in the context of the runtime.
pub fn request(
  workload: Workload,
  limits: Limits,
  cause: &str,
  mount: &MountRef,
) {
  let what = workload.describe();
  if queue().add(workload, limits, cause, mount, Instant::now()) {
    info!("[DECLARED] {cause} changed | '{what}' follows");
  }
  WAKE.notify_one();
}

/// Runs the restarts of the queue until the shutdown starts. Each
/// restart runs in a task of its own, and reports its runs as the
/// change hooks report theirs ([crate::hooks::reporter]).
pub async fn worker() {
  let report = crate::hooks::reporter();
  let mut runs = JoinSet::new();
  loop {
    let (due, next) = queue().take_due(Instant::now());
    for (pending, number) in due {
      runs.spawn(run(pending, number, report.clone()));
    }
    tokio::select! {
      _ = WAKE.notified() => {}
      _ = tokio::time::sleep_until(next.unwrap_or_else(Instant::now)), if next.is_some() => {}
      Some(_) = runs.join_next(), if !runs.is_empty() => {}
      _ = crate::device::SHUTDOWN.triggered() => break,
    }
  }
  // The shutdown started. The workloads of the restarts in the queue
  // did not get the change, and Periphery finds no change when it
  // starts again. These restarts run immediately, each one
  // time. The caller gives them a time limit.
  let waiting = queue().take_all();
  for (pending, number) in waiting {
    runs.spawn(run(pending, number, report.clone()));
  }
  while runs.join_next().await.is_some() {}
}

/// Records the end of a run when the run stops ([Queue::ended]).
struct Ended {
  key: String,
  number: u64,
}

impl Drop for Ended {
  fn drop(&mut self) {
    queue().ended(&self.key, self.number);
  }
}

/// Runs one restart, and runs it again after an error, after the
/// waits of the change hooks ([backoff]). `number` is the number of
/// the run ([`Queue::take_due`]). A newer request for the same
/// workload stops the new runs ([`Queue::superseded`]). Each run is
/// an [Attempt], reported through `report`.
async fn run(pending: Pending, number: u64, report: ReportFn) {
  let Pending {
    workload,
    retries,
    causes,
    mounts,
    ..
  } = pending;
  let key = workload.key();
  let _ended = Ended {
    key: key.clone(),
    number,
  };
  let action = workload.describe();
  let hook = format!("restart for {}", causes.join(", "));
  let change = HookChange {
    mounts,
    trigger: HookTrigger::Sync,
  };
  let max_attempts = retries.saturating_add(1);
  for attempt in 1..=max_attempts {
    info!(
      "[DECLARED] Running '{action}' for {hook} (attempt {attempt})"
    );
    let current = Attempt::start(attempt, max_attempts);
    let failed = current
      .finish(
        workload.run(&change, &current.output),
        Some(workload.timeout_bound()),
      )
      .await;
    report(current.report(
      hook.clone(),
      action.clone(),
      &change,
      failed.clone(),
    ));
    let Some(e) = failed else {
      info!(
        "[DECLARED] '{action}' done in {:.1?}",
        current.elapsed()
      );
      return;
    };
    if attempt == max_attempts {
      error!(
        "[DECLARED] '{action}' failed {attempt} time(s), giving up until the next change | {e}"
      );
      return;
    }
    if queue().superseded(&key, number) {
      warn!(
        "[DECLARED] '{action}' failed, a newer change is pending, not retrying | {e}"
      );
      return;
    }
    let delay = backoff(attempt);
    warn!(
      "[DECLARED] '{action}' failed, retrying in {}s (attempt {} of {max_attempts}) | {e}",
      delay.as_secs(),
      attempt + 1
    );
    tokio::select! {
      _ = tokio::time::sleep(delay) => {}
      _ = crate::device::SHUTDOWN.triggered() => return,
    }
    // A request that came in the time of the wait is in the queue,
    // or its run started.
    if queue().superseded(&key, number) {
      return;
    }
  }
}

#[cfg(test)]
mod tests {
  use std::path::PathBuf;

  /// The value of an option is in a problem only when it reads as
  /// one value. A different text possibly has the next option in it.
  #[test]
  fn a_problem_shows_a_value_only_when_it_reads_as_one_value() {
    for (value, shown) in [
      (
        "true|timeout=soon",
        "the option 'timeout' with the value \"soon\"",
      ),
      (
        "true|timeout=5s bearer=tok3n",
        "the option 'timeout' with the value \"<not shown: 15 characters>\"",
      ),
      (
        "true|retries=2 x=tok3n",
        "the option 'retries' with the value \"<not shown: 9 characters>\"",
      ),
      (
        "true|debounce=1s,token=tok3n",
        "the option 'debounce' with the value \"<not shown: 14 characters>\"",
      ),
      ("yes", "the value \"yes\""),
      (
        "true timeout=30s",
        "the value \"<not shown: 16 characters>\"",
      ),
    ] {
      let problem = super::Tuning::parse(value).unwrap_err();
      assert_eq!(problem.what, shown, "{value}");
    }
  }

  use cicada_client::api::ws::MountKind;

  use super::*;

  fn mount(name: &str) -> MountRef {
    MountRef {
      kind: MountKind::KubernetesSecret,
      name: name.to_string(),
      mountpoint: PathBuf::from(format!("apps/{name}")),
      filesystem: None,
      environments: vec![name.to_string()],
      rw: false,
      uid: None,
    }
  }

  fn deployment(name: &str) -> Workload {
    Workload::rollout(
      WorkloadKind::Deployment,
      "apps",
      name,
      Duration::from_secs(10),
    )
  }

  fn limits(
    debounce: Duration,
    retries: u32,
    timeout: u64,
  ) -> Limits {
    Limits {
      debounce,
      retries,
      timeout: Duration::from_secs(timeout),
    }
  }

  /// Two requests for one workload are one restart, which waits for
  /// the time of the last request. A different workload has a
  /// restart of its own.
  #[tokio::test(start_paused = true)]
  async fn requests_for_one_workload_are_one_restart() {
    let mut queue = Queue::default();
    let start = Instant::now();
    let debounce = Duration::from_millis(500);
    let plain = limits(debounce, 3, 10);
    assert!(queue.add(
      deployment("web"),
      plain,
      "Secret apps/web",
      &mount("web"),
      start
    ));
    assert!(!queue.add(
      deployment("web"),
      plain,
      "ConfigMap apps/web-config",
      &mount("web-config"),
      start + Duration::from_millis(200)
    ));
    assert!(!queue.add(
      deployment("web"),
      plain,
      "Secret apps/web",
      &mount("web"),
      start + Duration::from_millis(300)
    ));
    assert!(queue.add(
      Workload::rollout(
        WorkloadKind::StatefulSet,
        "apps",
        "web",
        Duration::from_secs(10)
      ),
      plain,
      "Secret apps/web",
      &mount("web"),
      start
    ));

    // The first request is due, and the workload is not: a new
    // request moved its time.
    let (due, next) = queue.take_due(start + debounce);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].0.workload.key(), "statefulset apps/web");
    assert_eq!(next, Some(start + Duration::from_millis(800)));

    let (due, next) =
      queue.take_due(start + Duration::from_millis(800));
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].0.workload.key(), "deployment apps/web");
    assert_eq!(
      due[0].0.causes,
      ["Secret apps/web", "ConfigMap apps/web-config"]
    );
    assert_eq!(due[0].0.mounts, [mount("web"), mount("web-config")]);
    assert_eq!(next, None);
    assert!(queue.pending.is_empty());
  }

  /// The requests for one workload can give different options. The
  /// restart then has the longest wait, the largest number of new
  /// runs and the longest time limit. The sequence of the requests
  /// makes no difference. Each new request starts the longest wait
  /// again.
  #[tokio::test(start_paused = true)]
  async fn one_restart_keeps_the_largest_value_of_each_option() {
    let start = Instant::now();
    let seconds = Duration::from_secs;
    let of = |timeout: u64| {
      Workload::rollout(
        WorkloadKind::Deployment,
        "apps",
        "web",
        seconds(timeout),
      )
    };
    let patient = (of(60), limits(seconds(30), 5, 60));
    let quick = (of(10), limits(seconds(2), 1, 10));
    for requests in [
      [patient.clone(), quick.clone()],
      [quick.clone(), patient.clone()],
    ] {
      let mut queue = Queue::default();
      for (workload, limits) in requests {
        queue.add(
          workload,
          limits,
          "Secret apps/web",
          &mount("web"),
          start,
        );
      }
      let (due, next) = queue.take_due(start + seconds(2));
      assert!(due.is_empty());
      assert_eq!(next, Some(start + seconds(30)));
      let (due, _) = queue.take_due(start + seconds(30));
      assert_eq!(due.len(), 1);
      assert_eq!(due[0].0.retries, 5);
      assert_eq!(due[0].0.workload.timeout(), seconds(60));
    }

    // A request with a short wait comes 10 seconds after a request
    // with a long wait: the long wait starts again.
    let mut queue = Queue::default();
    let (workload, long) = patient;
    queue.add(
      workload,
      long,
      "Secret apps/web",
      &mount("web"),
      start,
    );
    let (workload, short) = quick;
    queue.add(
      workload,
      short,
      "Secret apps/web",
      &mount("web"),
      start + seconds(10),
    );
    let (due, next) = queue.take_due(start + seconds(30));
    assert!(due.is_empty());
    assert_eq!(next, Some(start + seconds(40)));
  }

  /// Requests that continue to come do not move the restart without
  /// end. The restart runs five waits after the first request at the
  /// latest. The request that comes after it starts a new wait.
  #[tokio::test(start_paused = true)]
  async fn the_wait_has_an_end_when_requests_continue() {
    let mut queue = Queue::default();
    let start = Instant::now();
    let seconds = Duration::from_secs;
    let each = limits(seconds(30), 3, 10);
    // One request each 20 seconds, with a wait of 30 seconds.
    for step in 0..8 {
      let now = start + seconds(20 * step);
      assert!(queue.take_due(now).0.is_empty(), "{step}");
      assert_eq!(
        queue.add(
          deployment("web"),
          each,
          "Secret apps/web",
          &mount("web"),
          now
        ),
        step == 0
      );
    }
    // The last request came at 140 seconds. Its wait ends at 170
    // seconds, and five waits after the first request end at 150.
    let (due, next) = queue.take_due(start + seconds(149));
    assert!(due.is_empty());
    assert_eq!(next, Some(start + seconds(150)));
    let (due, next) = queue.take_due(start + seconds(150));
    assert_eq!(due.len(), 1);
    assert_eq!(next, None);
    // The next request is the first request of a new restart.
    assert!(queue.add(
      deployment("web"),
      each,
      "Secret apps/web",
      &mount("web"),
      start + seconds(160)
    ));
    let (_, next) = queue.take_due(start + seconds(160));
    assert_eq!(next, Some(start + seconds(190)));
  }

  /// A run of a workload does not run again after an error when the
  /// queue has a newer request for the workload. A newer run of the
  /// workload that started also stops it. The numbers of the runs
  /// are not used again.
  #[tokio::test(start_paused = true)]
  async fn a_newer_request_stops_the_new_runs_of_a_restart() {
    let mut queue = Queue::default();
    let start = Instant::now();
    let seconds = Duration::from_secs;
    let each = limits(seconds(1), 3, 10);
    let key = "deployment apps/web";
    let request = |queue: &mut Queue, at: u64| {
      queue.add(
        deployment("web"),
        each,
        "Secret apps/web",
        &mount("web"),
        start + seconds(at),
      );
    };
    let started = |queue: &mut Queue, at: u64| {
      let (due, _) = queue.take_due(start + seconds(at));
      assert_eq!(due.len(), 1, "{at}");
      due[0].1
    };

    request(&mut queue, 0);
    let first = started(&mut queue, 1);
    assert!(!queue.superseded(key, first));
    // A newer request is in the queue.
    request(&mut queue, 2);
    assert!(queue.superseded(key, first));
    // The run of the newer request started: the queue does not have
    // the workload, and the first run must not run again.
    let second = started(&mut queue, 3);
    assert!(second > first);
    assert!(queue.superseded(key, first));
    assert!(!queue.superseded(key, second));
    // The end of the first run does not change the second run.
    queue.ended(key, first);
    assert!(!queue.superseded(key, second));
    queue.ended(key, second);
    assert!(queue.latest.is_empty());
    assert!(queue.superseded(key, first));
    assert!(queue.superseded(key, second));
    // A run after that has a new number.
    request(&mut queue, 10);
    let third = started(&mut queue, 11);
    assert!(third > second);
    assert!(queue.superseded(key, first));
    assert!(!queue.superseded(key, third));
    // A different workload does not stop it.
    queue.add(
      deployment("api"),
      each,
      "Secret apps/api",
      &mount("api"),
      start + seconds(12),
    );
    assert!(!queue.superseded(key, third));
    // The shutdown takes each restart of the queue as a run.
    let all = queue.take_all();
    assert_eq!(all.len(), 1);
    assert!(all[0].1 > third);
    assert!(queue.pending.is_empty());
  }

  /// The value of a restart label or annotation is `true` or
  /// `false`, and then the options of the restart.
  #[test]
  fn the_value_gives_the_options_of_the_restart() {
    let seconds = Duration::from_secs;
    assert_eq!(Tuning::parse("true"), Ok(Some(Tuning::default())));
    assert_eq!(Tuning::parse(" True "), Ok(Some(Tuning::default())));
    assert_eq!(Tuning::parse("false"), Ok(None));
    assert_eq!(Tuning::parse("FALSE|debounce=5s"), Ok(None));
    assert_eq!(
      Tuning::parse("true | debounce = 30s |retries=5| timeout=1m |"),
      Ok(Some(Tuning {
        debounce: Some(seconds(30)),
        retries: Some(5),
        timeout: Some(seconds(60)),
      }))
    );
    assert_eq!(
      Tuning::parse("true|debounce=0|retries=0|timeout=500ms"),
      Ok(Some(Tuning {
        debounce: Some(Duration::ZERO),
        retries: Some(0),
        timeout: Some(Duration::from_millis(500)),
      }))
    );

    for (value, what, hint) in [
      ("yes", "the value \"yes\"", "use \"true\" or \"false\""),
      ("", "the value \"\"", "use \"true\" or \"false\""),
      (
        "debounce=5s",
        "the value \"debounce=5s\"",
        "use \"true\" or \"false\"",
      ),
      (
        "true|signal=HUP",
        "an option that is not known ('signal')",
        "the options are: debounce, retries, timeout",
      ),
      (
        "true|Bearer s3cr3t",
        "an option that is not known",
        "the options are: debounce, retries, timeout",
      ),
      (
        "true|debounce=soon",
        "the option 'debounce' with the value \"soon\"",
        "give a time, for example debounce=30s",
      ),
      (
        "true|debounce",
        "the option 'debounce' with the value \"\"",
        "give a time, for example debounce=30s",
      ),
      (
        "true|timeout=0",
        "the option 'timeout' with the value \"0\"",
        "give a time, for example timeout=30s",
      ),
      (
        "true|retries=-1",
        "the option 'retries' with the value \"-1\"",
        "give a number, for example retries=5",
      ),
      (
        "true|retries=2|retries=3",
        "the option 'retries' two times",
        "give each option one time",
      ),
    ] {
      assert_eq!(
        Tuning::parse(value),
        Err(Problem {
          what: what.to_string(),
          hint: hint.to_string(),
        }),
        "{value}"
      );
    }
  }

  /// An option that the value does not give has its default, and
  /// the wait has a maximum.
  #[test]
  fn an_option_that_is_not_given_has_its_default() {
    let seconds = Duration::from_secs;
    assert_eq!(
      Tuning::default().limits_with(seconds(1), seconds(10)),
      Limits {
        debounce: seconds(1),
        retries: DEFAULT_RETRIES,
        timeout: seconds(10),
      }
    );
    let given =
      Tuning::parse("true|debounce=2d|retries=7|timeout=45s")
        .unwrap()
        .unwrap()
        .limits_with(seconds(1), seconds(10));
    assert_eq!(
      given,
      Limits {
        debounce: MAX_DEBOUNCE,
        retries: 7,
        timeout: seconds(45),
      }
    );
    assert_eq!(
      given.longest(Limits {
        debounce: seconds(5),
        retries: 9,
        timeout: seconds(10),
      }),
      Limits {
        debounce: MAX_DEBOUNCE,
        retries: 9,
        timeout: seconds(45),
      }
    );
  }

  /// The restart of a test workload under `key` with `retries`,
  /// whose runs are `restart`, as a run that the queue of the
  /// process started: [run] asks that queue between its attempts
  /// whether a newer request came. Each test gives its own key.
  fn started(
    key: &str,
    retries: u32,
    restart: impl Fn() -> futures_util::future::BoxFuture<
      'static,
      anyhow::Result<()>,
    > + Send
    + Sync
    + 'static,
  ) -> (Pending, u64) {
    let workload = Workload::Test(TestWorkload {
      key: key.to_string(),
      restart: std::sync::Arc::new(restart),
    });
    let mut queue = queue();
    queue.add(
      workload,
      limits(Duration::ZERO, retries, 10),
      "Secret apps/web",
      &mount("web"),
      Instant::now(),
    );
    queue.start(key).expect("the restart was just requested")
  }

  /// A reporter keeping every report, in order.
  fn recorded() -> (
    ReportFn,
    std::sync::Arc<
      Mutex<Vec<cicada_client::api::write::ReportHookRun>>,
    >,
  ) {
    let reports = std::sync::Arc::new(Mutex::new(Vec::new()));
    let sink = reports.clone();
    (
      std::sync::Arc::new(move |report| {
        sink.lock().unwrap().push(report)
      }),
      reports,
    )
  }

  /// A restart that fails runs again after the waits of the change
  /// hooks, to their maximum of 60 seconds, and reports each attempt
  /// as a hook run reports it. The restarts used to wait 30 seconds
  /// at most, while the docs give `retries=` of a label or an
  /// annotation the meaning of the change hooks' `retries=`.
  #[tokio::test(start_paused = true)]
  async fn a_failed_restart_waits_as_a_change_hook_does() {
    use futures_util::FutureExt as _;
    let (pending, number) = started("test restart-waits", 7, || {
      async { Err(anyhow::anyhow!("boom")) }.boxed()
    });
    let (report, reports) = recorded();
    let logged = crate::tests::util::Logged::start();
    run(pending, number, report).await;
    let waits = logged
      .lines(tracing::Level::WARN)
      .iter()
      .filter_map(|line| {
        let (_, after) = line.split_once("retrying in ")?;
        Some(after.split_once('s')?.0.to_string())
      })
      .collect::<Vec<_>>();
    drop(logged);
    assert_eq!(waits, ["1", "2", "4", "8", "16", "32", "60"]);
    assert_eq!(
      (1..8).map(crate::hooks::backoff).collect::<Vec<_>>(),
      waits
        .iter()
        .map(|secs| Duration::from_secs(secs.parse().unwrap()))
        .collect::<Vec<_>>()
    );

    let reports = reports.lock().unwrap();
    assert_eq!(reports.len(), 8);
    for (index, report) in reports.iter().enumerate() {
      assert_eq!(report.hook, "restart for Secret apps/web");
      assert_eq!(report.action, "test restart test restart-waits");
      assert_eq!(
        report.trigger,
        cicada_client::entities::hook_run::HookTrigger::Sync
      );
      assert_eq!(report.mounts, ["web"]);
      assert_eq!(report.mountpoints, ["apps/web"]);
      assert_eq!(report.environments, ["web"]);
      assert_eq!(
        (report.attempt, report.max_attempts),
        (index as u32 + 1, 8)
      );
      assert_eq!(report.error.as_deref(), Some("boom"));
    }
  }

  /// A restart whose action panics is a failed attempt, reported and
  /// run again, as the attempt of a change hook is. The panic used
  /// to end the run with no report and no retry.
  #[tokio::test(start_paused = true)]
  async fn a_restart_that_panics_is_a_failed_attempt() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use futures_util::FutureExt as _;
    let calls = std::sync::Arc::new(AtomicUsize::new(0));
    let counted = calls.clone();
    let (pending, number) =
      started("test restart-panics", 3, move || {
        let first = counted.fetch_add(1, Ordering::SeqCst) == 0;
        async move {
          if first {
            panic!("the test restart panics");
          }
          Ok(())
        }
        .boxed()
      });
    let (report, reports) = recorded();
    run(pending, number, report).await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let reports = reports.lock().unwrap();
    assert_eq!(reports.len(), 2);
    assert_eq!(
      reports[0].error.as_deref(),
      Some("the action panicked")
    );
    assert_eq!(
      (reports[1].attempt, reports[1].error.clone()),
      (2, None)
    );
  }
}
