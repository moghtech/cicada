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

use std::time::Duration;

use tracing::warn;

use crate::config::{ExitOnChange, Signal};

/// Acts on a change of the loaded configuration (`summary`) per
/// `exit`. Returns only when a signal was sent: the application
/// then shuts down or reloads. For a shutdown signal a thread exits
/// the process with the code should it still run after `grace`,
/// and a zero grace skips the signal and exits at once.
pub(crate) fn on_change(
  exit: ExitOnChange,
  grace: Duration,
  summary: &str,
) {
  let (signal, code) = match exit {
    ExitOnChange::Off => return,
    ExitOnChange::Code(code) => (shutdown_signal_handled(), code),
    ExitOnChange::Signal(signal) => (
      handled(signal).then_some(signal),
      ExitOnChange::DEFAULT_CODE,
    ),
  };
  let Some(signal) = signal else {
    warn!(
      "Loaded Cicada configuration changed ({summary}) | exiting with code {code} for a restart, the application handles no signal to shut down by (CICADA_EXIT_ON_CHANGE)"
    );
    std::process::exit(code);
  };
  if signal.shuts_down() && grace.is_zero() {
    warn!(
      "Loaded Cicada configuration changed ({summary}) | exiting with code {code} for a restart (CICADA_EXIT_ON_CHANGE, CICADA_EXIT_GRACE_SECS=0)"
    );
    std::process::exit(code);
  }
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

/// The shutdown signal the application handles, `SIGTERM` before
/// `SIGINT` (an application listening for ctrl-c only).
fn shutdown_signal_handled() -> Option<Signal> {
  [Signal::Term, Signal::Int]
    .into_iter()
    .find(|signal| handled(*signal))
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

#[cfg(all(test, unix))]
mod tests {
  use super::*;

  extern "C" fn noop(_: libc::c_int) {}

  /// `SIGUSR2`: nothing else in the test process uses it.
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
