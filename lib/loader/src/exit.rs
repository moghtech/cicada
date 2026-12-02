//! Acting on a configuration change for `CICADA_EXIT_ON_CHANGE`: a
//! signal the application handles, so its own shutdown or reload
//! runs, or else an exit with a code, so a restart policy brings it
//! back with the new configuration.
//!
//! A signal is sent only when the application installed a handler
//! for it. Without one it would do nothing useful: the default
//! disposition kills the process with no cleanup, and PID 1 of a
//! container ignores it altogether. The exit is then immediate, as
//! for an application that handles nothing.
//!
//! A shutdown signal goes out once per process: the background goes
//! on refreshing while the application shuts down, and a second
//! `SIGTERM` for a change found meanwhile is what many applications
//! (and "press again to force" handlers) take for "abort now",
//! skipping the graceful shutdown. Later changes only log. A reload
//! signal is sent for every change.
//!
//! The loader says what it does to the process before it does it
//! ([Process::say]): an application may be gone the moment its
//! shutdown signal arrives (one which returns from main on
//! `SIGTERM`), and a line written after the signal with it. The
//! line is a `tracing` warning when the application's subscriber
//! takes it, and goes to stderr when none does (no logger installed
//! yet, one which leaves this crate's target out, an application
//! without `tracing`): a process the loader exits always says why.
//!
//! Because of this, the loader also sends a report to Cicada before
//! it sends a signal or exits the process ([Process::report]).
//! Periphery sends the same report for each run of its change hooks.
//! The device page shows the reports in the Hook Runs section. The
//! loader sends one report for each change. It sends one more report
//! if the application continues to operate at the end of the grace
//! period. `CICADA_DISABLE_HOOK_REPORTS` stops the reports.

use std::{
  io::Write as _,
  sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
  },
  time::Duration,
};

use cicada_client::{
  api::write::ReportHookRun, device::Device,
  entities::hook_run::HookTrigger,
};
use tracing::warn;

use crate::{
  Change, Loaded,
  config::{ExitOnChange, Signal},
};

/// Whether this process was sent its shutdown signal already, see
/// the module docs.
static SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);

/// What a change of the loaded configuration makes the loader do
/// ([decide]).
#[derive(Debug, PartialEq, Eq)]
enum Act {
  /// `CICADA_EXIT_ON_CHANGE` is off.
  Nothing,
  /// Exit with the code at once: the application handles no signal
  /// to shut down by.
  Unhandled(i32),
  /// Exit with the code at once: the grace is zero.
  NoGrace(i32),
  /// Send the signal, which the application reloads on.
  Reload(Signal),
  /// Send the shutdown signal, and exit with the code should the
  /// application still run after the grace.
  ShutDown(Signal, i32),
  /// The shutdown signal went out for an earlier change: nothing
  /// more is sent.
  ShuttingDown(Signal),
}

/// What a change does per `exit` and `grace`, `handled` saying which
/// signals the application handles. Taking the shutdown marks
/// `shutting_down`, so it is taken once.
fn decide(
  exit: ExitOnChange,
  grace: Duration,
  handled: impl Fn(Signal) -> bool,
  shutting_down: &AtomicBool,
) -> Act {
  let (signal, code) = match exit {
    ExitOnChange::Off => return Act::Nothing,
    // The shutdown signal the application handles, `SIGTERM` before
    // `SIGINT` (an application listening for ctrl-c only).
    ExitOnChange::Code(code) => (
      [Signal::Term, Signal::Int]
        .into_iter()
        .find(|signal| handled(*signal)),
      code,
    ),
    ExitOnChange::Signal(signal) => (
      handled(signal).then_some(signal),
      ExitOnChange::DEFAULT_CODE,
    ),
  };
  let Some(signal) = signal else {
    return Act::Unhandled(code);
  };
  if !signal.shuts_down() {
    return Act::Reload(signal);
  }
  if shutting_down.swap(true, Ordering::SeqCst) {
    return Act::ShuttingDown(signal);
  }
  if grace.is_zero() {
    return Act::NoGrace(code);
  }
  Act::ShutDown(signal, code)
}

/// The change, with the names that the reports to Cicada use. The
/// loader makes it before the callbacks get the change.
#[derive(Debug, Clone)]
pub(crate) struct Changed {
  /// The change on one line, the same as in the log: the trigger
  /// and the changed entries.
  summary: String,
  /// The name of the hook in the reports: the setting and its
  /// value.
  hook: String,
  /// The changed entries, with the text of their `cicada://` paths
  /// (no scheme).
  mounts: Vec<String>,
  /// The mountpoints of the changed entries in the declaration to
  /// Cicada, in the same sequence as `mounts`. The device page shows
  /// the entries with these mountpoints.
  mountpoints: Vec<String>,
  /// The environments of the changed entries, in sequence, each one
  /// time.
  environments: Vec<String>,
}

impl Changed {
  pub(crate) fn new(exit: ExitOnChange, change: &Change) -> Changed {
    let mut environments = Vec::<String>::new();
    for environment in
      change.loaded.iter().flat_map(Loaded::environments)
    {
      if !environments.contains(environment) {
        environments.push(environment.clone());
      }
    }
    Changed {
      summary: change.to_string(),
      hook: format!("CICADA_EXIT_ON_CHANGE={exit}"),
      mounts: change.loaded.iter().map(ToString::to_string).collect(),
      mountpoints: change
        .loaded
        .iter()
        .map(Loaded::mountpoint)
        .collect(),
      environments,
    }
  }

  /// Makes the report for the change, with `action` as the step that
  /// the loader does. The output of the report is the text that the
  /// loader wrote to the log. Set `error` if an error caused the
  /// step.
  fn report(
    &self,
    action: String,
    said: String,
    error: Option<String>,
    duration: Duration,
  ) -> ReportHookRun {
    ReportHookRun {
      hook: self.hook.clone(),
      action,
      // The loader found the change as a Periphery sync pass does:
      // a fetch whose contents differ from the ones it holds.
      trigger: HookTrigger::Sync,
      mounts: self.mounts.clone(),
      mountpoints: self.mountpoints.clone(),
      environments: self.environments.clone(),
      // Nothing is tried again: a signal or an exit has nothing to
      // retry.
      attempt: 1,
      max_attempts: 1,
      duration_ms: duration.as_millis().min(u64::MAX as u128) as u64,
      error,
      output: Some(said),
    }
  }
}

/// What the loader does to the process it runs in, apart from
/// deciding it ([decide]): this process ([ThisProcess]), or a test
/// which records the steps and their order.
trait Process {
  /// Says what the loader does next, where the operator reads it.
  fn say(&self, message: &str);
  /// Sends a report to Cicada about the next step of the loader, for
  /// the Hook Runs section of the device page. Waits until Cicada
  /// sends a response, or until the request gives an error. The
  /// loader writes the error to the log, and does nothing more.
  fn report(&self, report: ReportHookRun);
  /// Sends the signal to the process.
  fn send(&self, signal: Signal) -> std::io::Result<()>;
  /// Exits the process with the code. Returns only in a test.
  fn exit(&self, code: i32);
  /// Arms the exit with the code after `grace`, for a process still
  /// running then (`signal` is the one it was sent), see
  /// [backstop].
  fn exit_after(
    &self,
    grace: Duration,
    signal: Signal,
    code: i32,
    changed: &Changed,
  ) -> std::io::Result<()>;
}

/// Acts on a change of the loaded configuration (`changed`) per
/// `exit`. Returns only when a signal was sent (or was before): the
/// application then shuts down or reloads. For a shutdown signal a
/// thread exits the process with the code should it still run after
/// `grace`, and a zero grace skips the signal and exits at once.
/// The shutdown signal is sent once, and each step is said and
/// reported (as the device, through `reports`, unless it is `None`)
/// before it is taken, see the module docs.
pub(crate) fn on_change(
  exit: ExitOnChange,
  grace: Duration,
  changed: &Changed,
  reports: Option<Arc<Device>>,
) {
  let act = decide(exit, grace, handled, &SHUTTING_DOWN);
  carry_out(act, grace, changed, &ThisProcess { reports });
}

/// Carries `act` out on `process`, for a change of the loaded
/// configuration (`changed`). What is done is said and reported
/// first: nothing the loader does after a shutdown signal (or an
/// exit) is sure to happen.
fn carry_out(
  act: Act,
  grace: Duration,
  changed: &Changed,
  process: &impl Process,
) {
  let summary = &changed.summary;
  // A step taken as the change asks for it, not for a failure.
  let step = |action: String, said: String| {
    announce(process, changed, action, said, None, Duration::ZERO)
  };
  match act {
    Act::Nothing => {}
    Act::Unhandled(code) => {
      step(
        format!("exit {code}"),
        format!(
          "Loaded Cicada configuration changed ({summary}) | exiting with code {code} for a restart, the application handles no signal to shut down by (CICADA_EXIT_ON_CHANGE)"
        ),
      );
      process.exit(code);
    }
    Act::NoGrace(code) => {
      step(
        format!("exit {code}"),
        format!(
          "Loaded Cicada configuration changed ({summary}) | exiting with code {code} for a restart (CICADA_EXIT_ON_CHANGE, CICADA_EXIT_GRACE_SECS=0)"
        ),
      );
      process.exit(code);
    }
    Act::ShuttingDown(signal) => step(
      format!("nothing, {signal} was sent for an earlier change"),
      format!(
        "Loaded Cicada configuration changed ({summary}) | {signal} went out for an earlier change, the application is shutting down: not sent again (CICADA_EXIT_ON_CHANGE)"
      ),
    ),
    Act::Reload(signal) => {
      step(
        format!("send {signal}"),
        format!(
          "Loaded Cicada configuration changed ({summary}) | sending {signal} for the application to reload (CICADA_EXIT_ON_CHANGE)"
        ),
      );
      if let Err(e) = process.send(signal) {
        let code = ExitOnChange::DEFAULT_CODE;
        exit_unsignalled(process, changed, signal, code, &e);
      }
    }
    Act::ShutDown(signal, code) => {
      step(
        format!(
          "send {signal}, exit {code} if still running in {}s",
          grace.as_secs()
        ),
        format!(
          "Loaded Cicada configuration changed ({summary}) | sending {signal} for a graceful shutdown (CICADA_EXIT_ON_CHANGE), exiting with code {code} if still running in {}s",
          grace.as_secs()
        ),
      );
      if let Err(e) = process.send(signal) {
        exit_unsignalled(process, changed, signal, code, &e);
        return;
      }
      if let Err(e) = process.exit_after(grace, signal, code, changed)
      {
        let error =
          format!("failed to arm the exit after {signal}: {e}");
        announce(
          process,
          changed,
          format!("exit {code}"),
          format!(
            "Failed to arm the exit after {signal} ({e}), exiting with code {code} now"
          ),
          Some(error),
          Duration::ZERO,
        );
        process.exit(code);
      }
    }
  }
}

/// Writes `said` to the log, then sends the report of `action` for
/// the change. The log line comes first, because the operator must
/// see it while the report waits for Cicada.
fn announce(
  process: &impl Process,
  changed: &Changed,
  action: String,
  said: String,
  error: Option<String>,
  duration: Duration,
) {
  process.say(&said);
  process.report(changed.report(action, said, error, duration));
}

/// The signal could not be sent: the exit with the code is what is
/// left to bring the application back with the new configuration.
fn exit_unsignalled(
  process: &impl Process,
  changed: &Changed,
  signal: Signal,
  code: i32,
  e: &std::io::Error,
) {
  announce(
    process,
    changed,
    format!("exit {code}"),
    format!(
      "Failed to send {signal} to this process ({e}), exiting with code {code} for a restart (CICADA_EXIT_ON_CHANGE)"
    ),
    Some(format!("failed to send {signal}: {e}")),
    Duration::ZERO,
  );
  process.exit(code);
}

/// Exits the process with the code, because the application
/// continues to operate at the end of `grace` after its shutdown
/// signal. The report shows an error, because the graceful shutdown
/// did not stop the process.
fn backstop(
  process: &impl Process,
  grace: Duration,
  signal: Signal,
  code: i32,
  changed: &Changed,
) {
  let secs = grace.as_secs();
  announce(
    process,
    changed,
    format!("exit {code}"),
    format!(
      "Still running {secs}s after {signal}, exiting with code {code} (CICADA_EXIT_GRACE_SECS)"
    ),
    Some(format!("still running {secs}s after {signal}")),
    grace,
  );
  process.exit(code);
}

/// The process the loader runs in.
#[derive(Clone)]
struct ThisProcess {
  /// The device that sends the reports to Cicada. `None` if
  /// `CICADA_DISABLE_HOOK_REPORTS` is set.
  reports: Option<Arc<Device>>,
}

impl Process for ThisProcess {
  fn say(&self, message: &str) {
    if taken_by_tracing() {
      warn!("{message}");
    } else {
      // Not `eprintln!`, which panics on a closed stderr: what was
      // announced follows whether or not it could be written. The
      // line goes out in one write. Stderr has no buffer, so the
      // parts of a formatted write are separate writes, and a line
      // that the application prints at that moment lands between
      // them.
      let line = format!("WARN: cicada_loader: {message}\n");
      let _ = std::io::stderr().write_all(line.as_bytes());
    }
  }

  fn report(&self, report: ReportHookRun) {
    // The request timeout bounds the wait.
    if let Some(device) = &self.reports {
      device.report_hook_run(report);
    }
  }

  fn send(&self, signal: Signal) -> std::io::Result<()> {
    send(signal)
  }

  fn exit(&self, code: i32) {
    std::process::exit(code);
  }

  fn exit_after(
    &self,
    grace: Duration,
    signal: Signal,
    code: i32,
    changed: &Changed,
  ) -> std::io::Result<()> {
    let process = self.clone();
    let changed = changed.clone();
    // A thread of its own: the application's shutdown may take the
    // runtime the loader runs on down with it.
    std::thread::Builder::new()
      .name("cicada-loader-exit".into())
      .spawn(move || {
        std::thread::sleep(grace);
        backstop(&process, grace, signal, code, &changed);
      })
      .map(drop)
  }
}

/// Whether the application's `tracing` subscriber takes a warning
/// of this module. Not when none is installed (yet), nor when it
/// leaves this crate's target out or logs errors only: what
/// [ThisProcess::say] has to say goes to stderr then.
fn taken_by_tracing() -> bool {
  tracing::event_enabled!(tracing::Level::WARN)
}

/// Whether the application installed a handler for the signal: not
/// the default disposition, not ignored.
#[cfg(unix)]
fn handled(signal: Signal) -> bool {
  // SAFETY: a zeroed `sigaction` is a valid out parameter, and a
  // null new action only queries the current one.
  let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
  let queried = unsafe {
    libc::sigaction(signal.number(), std::ptr::null(), &mut action)
  };
  queried == 0
    && action.sa_sigaction != libc::SIG_DFL
    && action.sa_sigaction != libc::SIG_IGN
}

#[cfg(not(unix))]
fn handled(_: Signal) -> bool {
  false
}

/// Sends the signal to this process.
#[cfg(unix)]
fn send(signal: Signal) -> std::io::Result<()> {
  // SAFETY: a plain signal to our own pid.
  if unsafe { libc::kill(libc::getpid(), signal.number()) } == 0 {
    Ok(())
  } else {
    Err(std::io::Error::last_os_error())
  }
}

#[cfg(not(unix))]
fn send(_: Signal) -> std::io::Result<()> {
  Err(std::io::Error::other("signals are not supported here"))
}

#[cfg(test)]
mod tests {
  use super::*;

  /// A shutdown signal goes out once: a change found while the
  /// application shuts down (the background refreshes on) only
  /// logs, rather than sending what many applications take for
  /// "abort now". A reload signal goes out for every change. With
  /// no handled signal, or no grace, the process exits.
  #[test]
  fn a_shutdown_signal_is_sent_once() {
    let grace = Duration::from_secs(30);
    let term = |signal| signal == Signal::Term;
    let int = |signal| signal == Signal::Int;
    let none = |_| false;
    let all = |_| true;

    let shutting_down = AtomicBool::new(false);
    let code = ExitOnChange::Code(3);
    assert_eq!(
      decide(code, grace, term, &shutting_down),
      Act::ShutDown(Signal::Term, 3)
    );
    for _ in 0..2 {
      assert_eq!(
        decide(code, grace, term, &shutting_down),
        Act::ShuttingDown(Signal::Term)
      );
    }

    // An explicit shutdown signal: the same.
    let shutting_down = AtomicBool::new(false);
    let quit = ExitOnChange::Signal(Signal::Quit);
    assert_eq!(
      decide(quit, grace, all, &shutting_down),
      Act::ShutDown(Signal::Quit, ExitOnChange::DEFAULT_CODE)
    );
    assert_eq!(
      decide(quit, grace, all, &shutting_down),
      Act::ShuttingDown(Signal::Quit)
    );

    // A reload signal: every change, and it marks no shutdown.
    let shutting_down = AtomicBool::new(false);
    let hup = ExitOnChange::Signal(Signal::Hup);
    for _ in 0..3 {
      assert_eq!(
        decide(hup, grace, all, &shutting_down),
        Act::Reload(Signal::Hup)
      );
    }
    assert!(!shutting_down.load(Ordering::SeqCst));

    // SIGINT for an application listening for ctrl-c only.
    assert_eq!(
      decide(code, grace, int, &AtomicBool::new(false)),
      Act::ShutDown(Signal::Int, 3)
    );
    // Nothing handled, or no grace: an exit at once.
    assert_eq!(
      decide(code, grace, none, &AtomicBool::new(false)),
      Act::Unhandled(3)
    );
    assert_eq!(
      decide(hup, grace, none, &AtomicBool::new(false)),
      Act::Unhandled(ExitOnChange::DEFAULT_CODE)
    );
    assert_eq!(
      decide(code, Duration::ZERO, term, &AtomicBool::new(false)),
      Act::NoGrace(3)
    );
    assert_eq!(
      decide(ExitOnChange::Off, grace, all, &AtomicBool::new(false)),
      Act::Nothing
    );
  }

  /// A process which records the steps taken on it, in order.
  #[derive(Default)]
  struct Steps {
    taken: std::cell::RefCell<Vec<String>>,
    /// The full reports.
    reports: std::cell::RefCell<Vec<ReportHookRun>>,
    /// The signal can't be sent.
    send_fails: bool,
    /// The exit after the grace can't be armed.
    arming_fails: bool,
  }

  impl Steps {
    fn took(&self, step: String) {
      self.taken.borrow_mut().push(step);
    }
  }

  impl Process for Steps {
    fn say(&self, message: &str) {
      self.took(format!("say: {message}"));
    }

    fn report(&self, report: ReportHookRun) {
      let failed = report
        .error
        .as_ref()
        .map(|e| format!(" (failed: {e})"))
        .unwrap_or_default();
      self.took(format!("report: {}{failed}", report.action));
      self.reports.borrow_mut().push(report);
    }

    fn send(&self, signal: Signal) -> std::io::Result<()> {
      self.took(format!("send {signal}"));
      if self.send_fails {
        return Err(std::io::Error::other("no such process"));
      }
      Ok(())
    }

    fn exit(&self, code: i32) {
      self.took(format!("exit {code}"));
    }

    fn exit_after(
      &self,
      grace: Duration,
      signal: Signal,
      code: i32,
      _: &Changed,
    ) -> std::io::Result<()> {
      self.took(format!(
        "exit {code} in {}s after {signal}",
        grace.as_secs()
      ));
      if self.arming_fails {
        return Err(std::io::Error::other("no thread to spare"));
      }
      Ok(())
    }
  }

  /// A change of a file with two environments and of an environment
  /// stack. The two entries use the same environment `app/prod`.
  fn change(exit: ExitOnChange) -> Changed {
    Changed::new(
      exit,
      &Change {
        loaded: vec![
          Loaded::Environments {
            environments: vec!["app/prod".into()],
            keys: Vec::new(),
          },
          Loaded::File {
            filesystem: "app".into(),
            path: "config.yaml".into(),
            environments: vec!["app/base".into(), "app/prod".into()],
          },
        ],
        trigger: crate::Trigger::Event,
      },
    )
  }

  /// What the loader does to the process is said, then reported,
  /// before it is done. An application which is gone the moment
  /// `SIGTERM` arrives (one which returns from main on it) takes a
  /// line or a report made after the signal with it, and the
  /// operator finds a restart nothing explains.
  #[test]
  fn each_step_is_said_and_reported_before_it_is_taken() {
    let grace = Duration::from_secs(30);
    let changed = change(ExitOnChange::Code(3));
    let steps = |act, process: Steps| {
      carry_out(act, grace, &changed, &process);
      process.taken.into_inner()
    };
    let said = "say: Loaded Cicada configuration changed (Event: .env?env=app/prod app/config.yaml?env=app/base+app/prod) | ";

    // A graceful shutdown: the line, the report, the signal, the
    // backstop.
    assert_eq!(
      steps(Act::ShutDown(Signal::Term, 3), Steps::default()),
      [
        format!(
          "{said}sending SIGTERM for a graceful shutdown (CICADA_EXIT_ON_CHANGE), exiting with code 3 if still running in 30s"
        ),
        String::from(
          "report: send SIGTERM, exit 3 if still running in 30s"
        ),
        String::from("send SIGTERM"),
        String::from("exit 3 in 30s after SIGTERM"),
      ]
    );
    // A reload: the line, the report, the signal, and the
    // application carries on (no exit armed).
    assert_eq!(
      steps(Act::Reload(Signal::Hup), Steps::default()),
      [
        format!(
          "{said}sending SIGHUP for the application to reload (CICADA_EXIT_ON_CHANGE)"
        ),
        String::from("report: send SIGHUP"),
        String::from("send SIGHUP"),
      ]
    );
    // The exits: the line, the report, the exit.
    assert_eq!(
      steps(Act::Unhandled(75), Steps::default()),
      [
        format!(
          "{said}exiting with code 75 for a restart, the application handles no signal to shut down by (CICADA_EXIT_ON_CHANGE)"
        ),
        String::from("report: exit 75"),
        String::from("exit 75"),
      ]
    );
    assert_eq!(
      steps(Act::NoGrace(3), Steps::default()),
      [
        format!(
          "{said}exiting with code 3 for a restart (CICADA_EXIT_ON_CHANGE, CICADA_EXIT_GRACE_SECS=0)"
        ),
        String::from("report: exit 3"),
        String::from("exit 3"),
      ]
    );
    // A change found while the application shuts down: the line
    // and the report only.
    assert_eq!(
      steps(Act::ShuttingDown(Signal::Term), Steps::default()),
      [
        format!(
          "{said}SIGTERM went out for an earlier change, the application is shutting down: not sent again (CICADA_EXIT_ON_CHANGE)"
        ),
        String::from(
          "report: nothing, SIGTERM was sent for an earlier change"
        ),
      ]
    );
    assert!(steps(Act::Nothing, Steps::default()).is_empty());

    // A signal which can't be sent: the exit takes its place, with
    // the code of the shutdown, or the default one for a reload
    // signal, reported as a failure. No exit is armed after it.
    let unsent = || Steps {
      send_fails: true,
      ..Default::default()
    };
    let taken = steps(Act::ShutDown(Signal::Term, 3), unsent());
    assert_eq!(
      taken[2..],
      [
        "send SIGTERM",
        "say: Failed to send SIGTERM to this process (no such process), exiting with code 3 for a restart (CICADA_EXIT_ON_CHANGE)",
        "report: exit 3 (failed: failed to send SIGTERM: no such process)",
        "exit 3",
      ]
    );
    let taken = steps(Act::Reload(Signal::Usr1), unsent());
    assert_eq!(
      taken[2..],
      [
        "send SIGUSR1",
        "say: Failed to send SIGUSR1 to this process (no such process), exiting with code 75 for a restart (CICADA_EXIT_ON_CHANGE)",
        "report: exit 75 (failed: failed to send SIGUSR1: no such process)",
        "exit 75",
      ]
    );
    // An exit which can't be armed: taken at once.
    let taken = steps(
      Act::ShutDown(Signal::Int, 3),
      Steps {
        arming_fails: true,
        ..Default::default()
      },
    );
    assert_eq!(
      taken[2..],
      [
        "send SIGINT",
        "exit 3 in 30s after SIGINT",
        "say: Failed to arm the exit after SIGINT (no thread to spare), exiting with code 3 now",
        "report: exit 3 (failed: failed to arm the exit after SIGINT: no thread to spare)",
        "exit 3",
      ]
    );
  }

  /// The loader exits an application that continues to operate at
  /// the end of its grace period. The report shows an error. As a
  /// result, the device page shows an application that does not stop
  /// when it gets its shutdown signal.
  #[test]
  fn the_backstop_exit_is_reported_as_a_failure() {
    let process = Steps::default();
    let changed = change(ExitOnChange::Code(3));
    backstop(
      &process,
      Duration::from_secs(30),
      Signal::Term,
      3,
      &changed,
    );
    assert_eq!(
      process.taken.into_inner(),
      [
        "say: Still running 30s after SIGTERM, exiting with code 3 (CICADA_EXIT_GRACE_SECS)",
        "report: exit 3 (failed: still running 30s after SIGTERM)",
        "exit 3",
      ]
    );
    let reports = process.reports.into_inner();
    assert_eq!(reports[0].duration_ms, 30_000);
  }

  /// A report identifies the change with the same names as the
  /// device page: the `cicada://` paths of the entries, their
  /// mountpoints, and each environment one time. The output of the
  /// report is the line that the loader wrote to the log.
  #[test]
  fn a_report_names_the_change() {
    let process = Steps::default();
    let changed = change(ExitOnChange::Signal(Signal::Hup));
    carry_out(
      Act::Reload(Signal::Hup),
      Duration::from_secs(30),
      &changed,
      &process,
    );
    let reports = process.reports.into_inner();
    let [report] = reports.as_slice() else {
      panic!("one report: {reports:?}");
    };
    assert_eq!(report.hook, "CICADA_EXIT_ON_CHANGE=SIGHUP");
    assert_eq!(report.action, "send SIGHUP");
    assert_eq!(report.trigger, HookTrigger::Sync);
    assert_eq!(
      report.mounts,
      [".env?env=app/prod", "app/config.yaml?env=app/base+app/prod"]
    );
    assert_eq!(report.mountpoints, [".env", "app/config.yaml"]);
    assert_eq!(report.environments, ["app/prod", "app/base"]);
    assert_eq!((report.attempt, report.max_attempts), (1, 1));
    assert_eq!(report.duration_ms, 0);
    assert_eq!(report.error, None);
    let said = process.taken.into_inner()[0].clone();
    assert_eq!(report.output.as_deref(), said.strip_prefix("say: "));
    // The value as the variable spells it: `true` is the default
    // code.
    assert_eq!(
      change(ExitOnChange::Code(ExitOnChange::DEFAULT_CODE)).hook,
      "CICADA_EXIT_ON_CHANGE=75"
    );
  }

  /// A subscriber which takes every event, or none.
  struct Takes(bool);

  impl tracing::Subscriber for Takes {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
      self.0
    }
    fn new_span(
      &self,
      _: &tracing::span::Attributes<'_>,
    ) -> tracing::span::Id {
      tracing::span::Id::from_u64(1)
    }
    fn record(
      &self,
      _: &tracing::span::Id,
      _: &tracing::span::Record<'_>,
    ) {
    }
    fn record_follows_from(
      &self,
      _: &tracing::span::Id,
      _: &tracing::span::Id,
    ) {
    }
    fn event(&self, _: &tracing::Event<'_>) {}
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
  }

  /// What the loader says goes to stderr unless a subscriber takes
  /// it: an application which loads its configuration before it
  /// installs its logger (the configuration sets the logger up), or
  /// whose logger leaves this crate's target out, would otherwise be
  /// exited without a word. The one test of this crate which
  /// installs a subscriber (for its thread only): no other test may
  /// depend on one.
  #[test]
  fn what_no_subscriber_takes_goes_to_stderr() {
    // No logger installed (yet).
    assert!(!taken_by_tracing());
    tracing::subscriber::with_default(Takes(true), || {
      assert!(taken_by_tracing())
    });
    // A logger which leaves the line out: another target, errors
    // only.
    tracing::subscriber::with_default(Takes(false), || {
      assert!(!taken_by_tracing())
    });
    assert!(!taken_by_tracing());
  }

  #[cfg(unix)]
  extern "C" fn noop(_: libc::c_int) {}

  /// `SIGUSR2`: nothing else in the test process uses it.
  #[cfg(unix)]
  #[test]
  fn handled_means_a_handler_is_installed() {
    let signal = Signal::Usr2;
    assert!(!handled(signal));
    // SAFETY: a handler that does nothing, for a signal nothing
    // sends; the default disposition is restored below.
    unsafe {
      libc::signal(
        libc::SIGUSR2,
        noop as extern "C" fn(libc::c_int) as libc::sighandler_t,
      );
    }
    assert!(handled(signal));
    unsafe {
      libc::signal(libc::SIGUSR2, libc::SIG_IGN);
    }
    assert!(!handled(signal));
    unsafe {
      libc::signal(libc::SIGUSR2, libc::SIG_DFL);
    }
    assert!(!handled(signal));
    assert_eq!(Signal::parse("sigusr2"), Some(signal));
  }
}
