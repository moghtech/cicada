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

use std::{
  fmt,
  io::Write as _,
  sync::atomic::{AtomicBool, Ordering},
  time::Duration,
};

use tracing::warn;

use crate::config::{ExitOnChange, Signal};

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

/// What the loader does to the process it runs in, apart from
/// deciding it ([decide]): this process ([ThisProcess]), or a test
/// which records the steps and their order.
trait Process {
  /// Says what the loader does next, where the operator reads it.
  fn say(&self, message: fmt::Arguments<'_>);
  /// Sends the signal to the process.
  fn send(&self, signal: Signal) -> std::io::Result<()>;
  /// Exits the process with the code. Returns only in a test.
  fn exit(&self, code: i32);
  /// Arms the exit with the code after `grace`, for a process still
  /// running then (`signal` is the one it was sent).
  fn exit_after(
    &self,
    grace: Duration,
    signal: Signal,
    code: i32,
  ) -> std::io::Result<()>;
}

/// Acts on a change of the loaded configuration (`summary`) per
/// `exit`. Returns only when a signal was sent (or was before): the
/// application then shuts down or reloads. For a shutdown signal a
/// thread exits the process with the code should it still run after
/// `grace`, and a zero grace skips the signal and exits at once.
/// The shutdown signal is sent once, and each step is said before
/// it is taken, see the module docs.
pub(crate) fn on_change(
  exit: ExitOnChange,
  grace: Duration,
  summary: &str,
) {
  let act = decide(exit, grace, handled, &SHUTTING_DOWN);
  carry_out(act, grace, summary, &ThisProcess);
}

/// Carries `act` out on `process`, for a change of the loaded
/// configuration (`summary`). What is done is said first: nothing
/// the loader writes after a shutdown signal (or an exit) is sure to
/// be read.
fn carry_out(
  act: Act,
  grace: Duration,
  summary: &str,
  process: &impl Process,
) {
  match act {
    Act::Nothing => {}
    Act::Unhandled(code) => {
      process.say(format_args!(
        "Loaded Cicada configuration changed ({summary}) | exiting with code {code} for a restart, the application handles no signal to shut down by (CICADA_EXIT_ON_CHANGE)"
      ));
      process.exit(code);
    }
    Act::NoGrace(code) => {
      process.say(format_args!(
        "Loaded Cicada configuration changed ({summary}) | exiting with code {code} for a restart (CICADA_EXIT_ON_CHANGE, CICADA_EXIT_GRACE_SECS=0)"
      ));
      process.exit(code);
    }
    Act::ShuttingDown(signal) => process.say(format_args!(
      "Loaded Cicada configuration changed ({summary}) | {signal} went out for an earlier change, the application is shutting down: not sent again (CICADA_EXIT_ON_CHANGE)"
    )),
    Act::Reload(signal) => {
      process.say(format_args!(
        "Loaded Cicada configuration changed ({summary}) | sending {signal} for the application to reload (CICADA_EXIT_ON_CHANGE)"
      ));
      if let Err(e) = process.send(signal) {
        let code = ExitOnChange::DEFAULT_CODE;
        exit_unsignalled(process, signal, code, &e);
      }
    }
    Act::ShutDown(signal, code) => {
      process.say(format_args!(
        "Loaded Cicada configuration changed ({summary}) | sending {signal} for a graceful shutdown (CICADA_EXIT_ON_CHANGE), exiting with code {code} if still running in {}s",
        grace.as_secs()
      ));
      if let Err(e) = process.send(signal) {
        exit_unsignalled(process, signal, code, &e);
        return;
      }
      if let Err(e) = process.exit_after(grace, signal, code) {
        process.say(format_args!(
          "Failed to arm the exit after {signal} ({e}), exiting with code {code} now"
        ));
        process.exit(code);
      }
    }
  }
}

/// The signal could not be sent: the exit with the code is what is
/// left to bring the application back with the new configuration.
fn exit_unsignalled(
  process: &impl Process,
  signal: Signal,
  code: i32,
  e: &std::io::Error,
) {
  process.say(format_args!(
    "Failed to send {signal} to this process ({e}), exiting with code {code} for a restart (CICADA_EXIT_ON_CHANGE)"
  ));
  process.exit(code);
}

/// The process the loader runs in.
struct ThisProcess;

impl Process for ThisProcess {
  fn say(&self, message: fmt::Arguments<'_>) {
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
  ) -> std::io::Result<()> {
    // A thread of its own: the application's shutdown may take the
    // runtime the loader runs on down with it.
    std::thread::Builder::new()
      .name("cicada-loader-exit".into())
      .spawn(move || {
        std::thread::sleep(grace);
        ThisProcess.say(format_args!(
          "Still running {}s after {signal}, exiting with code {code} (CICADA_EXIT_GRACE_SECS)",
          grace.as_secs()
        ));
        std::process::exit(code);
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
    fn say(&self, message: fmt::Arguments<'_>) {
      self.took(format!("say: {message}"));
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

  /// What the loader does to the process is said before it is done.
  /// An application which is gone the moment `SIGTERM` arrives (one
  /// which returns from main on it) takes a line written after the
  /// signal with it, and the operator finds a restart nothing
  /// explains.
  #[test]
  fn each_step_is_said_before_it_is_taken() {
    let grace = Duration::from_secs(30);
    let steps = |act, process: Steps| {
      carry_out(act, grace, "Event: app/config.yaml", &process);
      process.taken.into_inner()
    };
    let changed = "say: Loaded Cicada configuration changed (Event: app/config.yaml) | ";

    // A graceful shutdown: the line, the signal, the backstop.
    assert_eq!(
      steps(Act::ShutDown(Signal::Term, 3), Steps::default()),
      [
        format!(
          "{changed}sending SIGTERM for a graceful shutdown (CICADA_EXIT_ON_CHANGE), exiting with code 3 if still running in 30s"
        ),
        String::from("send SIGTERM"),
        String::from("exit 3 in 30s after SIGTERM"),
      ]
    );
    // A reload: the line, the signal, and the application carries
    // on (no exit armed).
    assert_eq!(
      steps(Act::Reload(Signal::Hup), Steps::default()),
      [
        format!(
          "{changed}sending SIGHUP for the application to reload (CICADA_EXIT_ON_CHANGE)"
        ),
        String::from("send SIGHUP"),
      ]
    );
    // The exits: the line, the exit.
    assert_eq!(
      steps(Act::Unhandled(75), Steps::default()),
      [
        format!(
          "{changed}exiting with code 75 for a restart, the application handles no signal to shut down by (CICADA_EXIT_ON_CHANGE)"
        ),
        String::from("exit 75"),
      ]
    );
    assert_eq!(
      steps(Act::NoGrace(3), Steps::default()),
      [
        format!(
          "{changed}exiting with code 3 for a restart (CICADA_EXIT_ON_CHANGE, CICADA_EXIT_GRACE_SECS=0)"
        ),
        String::from("exit 3"),
      ]
    );
    // A change found while the application shuts down: the line
    // only.
    assert_eq!(
      steps(Act::ShuttingDown(Signal::Term), Steps::default()),
      [format!(
        "{changed}SIGTERM went out for an earlier change, the application is shutting down: not sent again (CICADA_EXIT_ON_CHANGE)"
      )]
    );
    assert!(steps(Act::Nothing, Steps::default()).is_empty());

    // A signal which can't be sent: the exit takes its place, with
    // the code of the shutdown, or the default one for a reload
    // signal. No exit is armed after it.
    let unsent = || Steps {
      send_fails: true,
      ..Default::default()
    };
    let taken = steps(Act::ShutDown(Signal::Term, 3), unsent());
    assert_eq!(
      taken[1..],
      [
        "send SIGTERM",
        "say: Failed to send SIGTERM to this process (no such process), exiting with code 3 for a restart (CICADA_EXIT_ON_CHANGE)",
        "exit 3",
      ]
    );
    let taken = steps(Act::Reload(Signal::Usr1), unsent());
    assert_eq!(
      taken[1..],
      [
        "send SIGUSR1",
        "say: Failed to send SIGUSR1 to this process (no such process), exiting with code 75 for a restart (CICADA_EXIT_ON_CHANGE)",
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
      taken[1..],
      [
        "send SIGINT",
        "exit 3 in 30s after SIGINT",
        "say: Failed to arm the exit after SIGINT (no thread to spare), exiting with code 3 now",
        "exit 3",
      ]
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
