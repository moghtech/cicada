//! Loads cicada paths and watches them for changes, the way an
//! embedding application would:
//!
//! ```sh
//! CICADA_ADDRESS=http://localhost:9120 \
//! CICADA_PRIVATE_KEY=file:.dev/keys/loader.key \
//! CICADA_ONBOARDING_KEY=O_..._O CICADA_DEVICE_NAME=loader-dev \
//! cargo run -p cicada_loader --example watch -- \
//!   app/config.yaml .env --env app/prod
//! ```
//!
//! Every path (a file, or the reserved `.env` for the environments)
//! is loaded with the `--env` environments and its size and hash
//! printed; a `cicada://` path (`cicada://app/config.yaml?env=app/prod`)
//! carries its own environments and is loaded as such. Then the
//! change hooks start the background and each change is printed as
//! it arrives, with the reloaded hashes.
//!
//! The handlers an embedding application has, to see what
//! `CICADA_EXIT_ON_CHANGE` does with them: with
//! `WATCH_TERM_EXIT_CODE=<code>` the example handles `SIGTERM` and
//! exits with that code, with `WATCH_RELOAD_ON_HUP=true` it handles
//! `SIGHUP` by loading every path again (printed as `reload:<path>`).
//! With `WATCH_TERM_EXIT_AT_ONCE=true` too, the `SIGTERM` handler
//! exits the process itself: an application which is gone the moment
//! the signal arrives, as one which returns from main on it nearly
//! is. With `WATCH_NO_LOGGER=true` the example installs no logger,
//! as an application without `tracing` (the loader then says on
//! stderr why it exits the process).
//!
//! With `WATCH_TERM_IGNORE=true`, the example has a `SIGTERM` handler
//! but does not stop when it gets the signal. The loader then exits
//! the process at the end of `CICADA_EXIT_GRACE_SECS`.

// An example links every dependency of the crate; the lint is per
// target.
#![allow(unused_crate_dependencies)]

use std::{
  hash::{Hash as _, Hasher as _},
  path::Path,
  sync::atomic::{AtomicBool, AtomicI32, Ordering},
  time::Duration,
};

/// Set by the signal handlers, polled by the loop.
static TERM: AtomicBool = AtomicBool::new(false);
static HUP: AtomicBool = AtomicBool::new(false);
/// The code the `SIGTERM` handler exits the process with itself
/// (`WATCH_TERM_EXIT_AT_ONCE`), [LEFT_TO_THE_LOOP] otherwise.
static TERM_EXIT_AT_ONCE: AtomicI32 =
  AtomicI32::new(LEFT_TO_THE_LOOP);
const LEFT_TO_THE_LOOP: i32 = i32::MIN;

#[cfg(unix)]
extern "C" fn on_term(_: libc::c_int) {
  let code = TERM_EXIT_AT_ONCE.load(Ordering::SeqCst);
  if code != LEFT_TO_THE_LOOP {
    // SAFETY: `_exit` is async-signal-safe.
    unsafe { libc::_exit(code) };
  }
  TERM.store(true, Ordering::SeqCst);
}

#[cfg(unix)]
extern "C" fn on_hup(_: libc::c_int) {
  HUP.store(true, Ordering::SeqCst);
}

fn main() -> anyhow::Result<()> {
  if !std::env::var("WATCH_NO_LOGGER").is_ok_and(|v| v == "true") {
    mogh_logger::init(
      cicada_client::entities::config::logger::LogConfig::default()
        .with_app(cicada_client::entities::config::logger::LOG_APP),
    )?;
  }

  let mut paths = Vec::new();
  let mut environments = Vec::new();
  let mut args = std::env::args().skip(1);
  while let Some(arg) = args.next() {
    if arg == "--env" {
      let envs = args.next().unwrap_or_default();
      environments.extend(
        envs
          .split(['+', ','])
          .map(str::trim)
          .filter(|env| !env.is_empty())
          .map(String::from),
      );
    } else {
      paths.push(arg);
    }
  }
  if paths.is_empty() {
    anyhow::bail!(
      "usage: watch <path>... [--env app/prod+app2/prod]  (eg. app/config.yaml .env --env app/prod, or cicada://app/config.yaml?env=app/prod)"
    );
  }
  let term_exit_code = std::env::var("WATCH_TERM_EXIT_CODE")
    .ok()
    .map(|code| code.parse::<i32>())
    .transpose()?;
  let reload_on_hup =
    std::env::var("WATCH_RELOAD_ON_HUP").is_ok_and(|v| v == "true");
  let term_ignored =
    std::env::var("WATCH_TERM_IGNORE").is_ok_and(|v| v == "true");
  if let Some(code) = term_exit_code
    && std::env::var("WATCH_TERM_EXIT_AT_ONCE")
      .is_ok_and(|v| v == "true")
  {
    TERM_EXIT_AT_ONCE.store(code, Ordering::SeqCst);
  }
  #[cfg(unix)]
  {
    // SAFETY: handlers that only set a flag.
    if term_exit_code.is_some() || term_ignored {
      unsafe {
        libc::signal(
          libc::SIGTERM,
          on_term as extern "C" fn(libc::c_int) as libc::sighandler_t,
        );
      }
    }
    if reload_on_hup {
      unsafe {
        libc::signal(
          libc::SIGHUP,
          on_hup as extern "C" fn(libc::c_int) as libc::sighandler_t,
        );
      }
    }
  }

  for path in &paths {
    report(path, &environments, "")?;
  }

  cicada_loader::on_change(|change| {
    println!("[callback] {change}");
  });
  let mut changes = cicada_loader::subscribe();
  println!("watching for changes...");
  loop {
    if TERM.swap(false, Ordering::SeqCst) {
      if term_ignored {
        println!("[signal] SIGTERM, ignored");
        continue;
      }
      let code = term_exit_code.unwrap_or(0);
      println!("[signal] SIGTERM, exiting with code {code}");
      std::process::exit(code);
    }
    if HUP.swap(false, Ordering::SeqCst) {
      println!("[signal] SIGHUP, loading every path again");
      for path in &paths {
        report(path, &environments, "reload:")?;
      }
    }
    if let Some(change) = changes.wait(Duration::from_millis(250)) {
      println!("[change] {change}");
      // Each entry is reloaded with the environments it was loaded
      // with (a `cicada://` argument's own, not the `--env` ones).
      for loaded in &change.loaded {
        // The variants are `#[non_exhaustive]`: matched with `..`, so
        // a field a later release adds is no break.
        let (path, environments) = match loaded {
          cicada_loader::Loaded::File {
            filesystem,
            path,
            environments,
            ..
          } => {
            (format!("{filesystem}/{}", path.display()), environments)
          }
          // A stack with keys= is loaded as its `cicada://` path, in
          // the canonical spelling the change gives (`+` between the
          // names): an argument written so reloads under its name.
          cicada_loader::Loaded::Environments {
            environments,
            keys,
            ..
          } if !keys.is_empty() => (
            format!("{}//{loaded}", cicada_loader::SCHEME),
            environments,
          ),
          cicada_loader::Loaded::Environments {
            environments,
            ..
          } => (String::from(".env"), environments),
          _ => continue,
        };
        report(&path, environments, "")?;
      }
    }
  }
}

/// Loads one path and prints its size and hash (never the
/// contents: they hold secrets), the line starting with `label`. A
/// `cicada://` path names its own environments; any other is a path
/// inside Cicada, loaded with the `--env` ones.
fn report(
  path: &str,
  environments: &[String],
  label: &str,
) -> anyhow::Result<()> {
  let contents = if cicada_loader::is_cicada_path(path) {
    cicada_loader::load_path(path)?
  } else {
    cicada_loader::load(Path::new(path), environments.to_vec())?
  };
  let mut hasher = std::hash::DefaultHasher::new();
  contents.hash(&mut hasher);
  println!(
    "{label}{path}: {} bytes, hash {:016x}",
    contents.len(),
    hasher.finish()
  );
  Ok(())
}
