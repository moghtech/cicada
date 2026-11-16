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

use std::{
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

/// Acts on a change of the loaded configuration (`summary`) per
/// `exit`. Returns only when a signal was sent (or was before): the
/// application then shuts down or reloads. For a shutdown signal a
/// thread exits the process with the code should it still run after
/// `grace`, and a zero grace skips the signal and exits at once.
/// The shutdown signal is sent once, see the module docs.
pub(crate) fn on_change(
  exit: ExitOnChange,
  grace: Duration,
  summary: &str,
) {
  let (signal, code) = match decide(
    exit,
    grace,
    handled,
    &SHUTTING_DOWN,
  ) {
    Act::Nothing => return,
    Act::Unhandled(code) => {
      warn!(
        "Loaded Cicada configuration changed ({summary}) | exiting with code {code} for a restart, the application handles no signal to shut down by (CICADA_EXIT_ON_CHANGE)"
      );
      std::process::exit(code);
    }
    Act::NoGrace(code) => {
      warn!(
        "Loaded Cicada configuration changed ({summary}) | exiting with code {code} for a restart (CICADA_EXIT_ON_CHANGE, CICADA_EXIT_GRACE_SECS=0)"
      );
      std::process::exit(code);
    }
    Act::ShuttingDown(signal) => {
      warn!(
        "Loaded Cicada configuration changed ({summary}) | {signal} went out for an earlier change, the application is shutting down: not sent again (CICADA_EXIT_ON_CHANGE)"
      );
      return;
    }
    Act::Reload(signal) => (signal, ExitOnChange::DEFAULT_CODE),
    Act::ShutDown(signal, code) => (signal, code),
  };
  if let Err(e) = send(signal) {
    warn!(
      "Loaded Cicada configuration changed ({summary}) | failed to send {signal} to this process ({e}), exiting with code {code} for a restart (CICADA_EXIT_ON_CHANGE)"
    );
    std::process::exit(code);
  }
  if !signal.shuts_down() {
    warn!(
      "Loaded Cicada configuration changed ({summary}) | sent {signal} (CICADA_EXIT_ON_CHANGE), the application reloads"
    );
    return;
  }
  warn!(
    "Loaded Cicada configuration changed ({summary}) | sent {signal} for a graceful shutdown (CICADA_EXIT_ON_CHANGE), exiting with code {code} if still running in {}s",
    grace.as_secs()
  );
  // A thread of its own: the application's shutdown may take the
  // runtime the loader runs on down with it.
  let armed = std::thread::Builder::new()
    .name("cicada-loader-exit".into())
    .spawn(move || {
      std::thread::sleep(grace);
      warn!(
        "Still running {}s after {signal}, exiting with code {code} (CICADA_EXIT_GRACE_SECS)",
        grace.as_secs()
      );
      std::process::exit(code);
    });
  if let Err(e) = armed {
    warn!(
      "Failed to arm the exit after {signal} ({e}), exiting with code {code} now"
    );
    std::process::exit(code);
  }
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
