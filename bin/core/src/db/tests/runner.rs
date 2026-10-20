//! The runner of [full_db_suite](super::full_db_suite): the suites
//! run in their order, each one's panic is caught so the rest still
//! run, and the test fails at the end listing every suite that
//! failed, with its panic message.
//!
//! [SELECTION_VAR] runs some of them only, for local iteration.

use std::{
  any::Any,
  panic::AssertUnwindSafe,
  sync::{Mutex, Once},
  time::Instant,
};

use futures_util::FutureExt as _;

/// Where the last panic was raised (`file:line`), recorded by the
/// hook [record_panic_locations] installs: the suites' failure
/// report names it, since the panic message alone rarely says which
/// of a suite's assertions tripped. Process-wide and best effort: a
/// panic on another thread in between names the wrong place.
static LAST_PANIC_LOCATION: Mutex<Option<String>> = Mutex::new(None);

/// Installs the panic hook recording [LAST_PANIC_LOCATION], once
/// per process, in front of the hook in place (which keeps
/// printing the panic).
fn record_panic_locations() {
  static INSTALL: Once = Once::new();
  INSTALL.call_once(|| {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
      if let Some(location) = info.location() {
        *LAST_PANIC_LOCATION
          .lock()
          .unwrap_or_else(|poisoned| poisoned.into_inner()) =
          Some(format!("{}:{}", location.file(), location.line()));
      }
      previous(info);
    }));
  });
}

fn take_panic_location() -> Option<String> {
  LAST_PANIC_LOCATION
    .lock()
    .unwrap_or_else(|poisoned| poisoned.into_inner())
    .take()
}

/// The suites to run, by function name, comma separated:
/// `CICADA_DB_SUITE=logs_suite cargo test -p cicada_core
/// full_db_suite`. Unset or empty, every suite runs.
///
/// The input suites (see [Suites::input]) run with every selection,
/// so a selected suite always gets its input. A suite relying on the
/// rows an earlier one leaves (see the order notes on
/// [full_db_suite](super::full_db_suite)) needs that one selected
/// too: `CICADA_DB_SUITE=users_suite,groups_suite`.
pub(super) const SELECTION_VAR: &str = "CICADA_DB_SUITE";

/// What an input suite returned, for the suites taking it.
pub(super) struct Input<T> {
  /// The input suite.
  pub(super) suite: &'static str,
  /// None when it failed.
  pub(super) value: Option<T>,
}

/// A run of the suites: which are selected, and how they went.
pub(super) struct Suites {
  /// The selected suites ([SELECTION_VAR]), None for all.
  selection: Option<Vec<String>>,
  /// Every suite in the order so far, run or not.
  seen: Vec<&'static str>,
  /// How many were due to run: they ran, or were skipped for a
  /// failed input.
  due: usize,
  /// The suites that failed, or could not run, with why.
  failed: Vec<(&'static str, String)>,
  /// Whether a failure names where it panicked (the full run; the
  /// runner's own tests compare the plain messages).
  locations: bool,
}

impl Suites {
  pub(super) fn from_env() -> Suites {
    let selection = std::env::var(SELECTION_VAR)
      .ok()
      .map(|names| {
        names
          .split(',')
          .map(str::trim)
          .filter(|name| !name.is_empty())
          .map(String::from)
          .collect::<Vec<_>>()
      })
      .filter(|names| !names.is_empty());
    record_panic_locations();
    Suites {
      locations: true,
      ..Suites::new(selection)
    }
  }

  fn new(selection: Option<Vec<String>>) -> Suites {
    Suites {
      selection,
      seen: Vec::new(),
      due: 0,
      failed: Vec::new(),
      locations: false,
    }
  }

  fn selected(&self, suite: &str) -> bool {
    self
      .selection
      .as_ref()
      .is_none_or(|names| names.iter().any(|name| name == suite))
  }

  /// Runs the suite when it is selected.
  pub(super) async fn run(
    &mut self,
    suite: &'static str,
    future: impl Future<Output = ()>,
  ) {
    self.seen.push(suite);
    if self.selected(suite) {
      self.execute(suite, future).await;
    }
  }

  /// Runs a suite whose result later suites take, whatever the
  /// selection.
  pub(super) async fn input<T>(
    &mut self,
    suite: &'static str,
    future: impl Future<Output = T>,
  ) -> Input<T> {
    self.seen.push(suite);
    Input {
      suite,
      value: self.execute(suite, future).await,
    }
  }

  /// A suite whose input suite failed: not run, and reported when
  /// selected.
  pub(super) fn skip(&mut self, suite: &'static str, input: &str) {
    self.seen.push(suite);
    if self.selected(suite) {
      self.due += 1;
      self.failed.push((
        suite,
        format!("not run: its input suite {input} failed"),
      ));
    }
  }

  /// The suite, its panic caught (and reported), on the heap: the
  /// suites are deep futures (see the stack note in
  /// [full_db_suite](super::full_db_suite)).
  async fn execute<T>(
    &mut self,
    suite: &'static str,
    future: impl Future<Output = T>,
  ) -> Option<T> {
    let start = Instant::now();
    take_panic_location();
    let result =
      AssertUnwindSafe(Box::pin(future)).catch_unwind().await;
    let elapsed = start.elapsed();
    self.due += 1;
    match result {
      Ok(value) => {
        println!("db suite {suite}: ok ({elapsed:.1?})");
        Some(value)
      }
      Err(panic) => {
        let mut message = panic_message(&*panic);
        if self.locations
          && let Some(location) = take_panic_location()
        {
          message = format!("{message}\n(at {location})");
        }
        println!("db suite {suite}: FAILED ({elapsed:.1?})");
        self.failed.push((suite, message));
        None
      }
    }
  }

  /// Fails listing every failed suite with why, and the selected
  /// names no suite has.
  pub(super) fn finish(self) {
    let mut report = Vec::new();
    if !self.failed.is_empty() {
      report.push(format!(
        "{} of {} db suites failed:",
        self.failed.len(),
        self.due
      ));
      for (suite, why) in &self.failed {
        report.push(format!(
          "- {suite}: {}",
          why.replace('\n', "\n    ")
        ));
      }
    }
    let unknown = self
      .selection
      .iter()
      .flatten()
      .filter(|name| !self.seen.contains(&name.as_str()))
      .map(String::as_str)
      .collect::<Vec<_>>();
    if !unknown.is_empty() {
      report.push(format!(
        "{SELECTION_VAR} names no db suite: {}",
        unknown.join(", ")
      ));
    }
    if !report.is_empty() {
      panic!("{}", report.join("\n"));
    }
  }
}

/// The message a panic was raised with.
fn panic_message(panic: &(dyn Any + Send)) -> String {
  if let Some(message) = panic.downcast_ref::<&str>() {
    message.to_string()
  } else if let Some(message) = panic.downcast_ref::<String>() {
    message.clone()
  } else {
    String::from("(no message)")
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  async fn passes(ran: &mut Vec<&'static str>, suite: &'static str) {
    ran.push(suite);
  }

  /// Every suite runs whatever fails before it, and the failure
  /// lists them all, with their messages.
  #[tokio::test]
  async fn every_failure_is_reported_after_every_suite_ran() {
    let mut ran = Vec::new();
    let mut suites = Suites::new(None);
    suites.run("first", passes(&mut ran, "first")).await;
    suites.run("second", async { panic!("second broke") }).await;
    suites.run("third", passes(&mut ran, "third")).await;
    let key = suites
      .input("key_suite", async {
        assert_eq!(1, 2, "key_suite broke");
      })
      .await;
    assert!(key.value.is_none());
    suites.skip("takes_key", key.suite);
    suites.run("last", passes(&mut ran, "last")).await;
    assert_eq!(ran, ["first", "third", "last"]);

    let failure =
      std::panic::catch_unwind(AssertUnwindSafe(|| suites.finish()))
        .expect_err("the failures fail the run");
    let message = panic_message(&*failure);
    assert!(
      message.starts_with("3 of 6 db suites failed:\n"),
      "{message}"
    );
    assert!(
      message.contains("- second: second broke\n"),
      "{message}"
    );
    assert!(
      message.contains("- key_suite: assertion `left == right` failed: key_suite broke\n      left: 1\n     right: 2\n"),
      "{message}"
    );
    assert!(
      message.ends_with(
        "- takes_key: not run: its input suite key_suite failed"
      ),
      "{message}"
    );
  }

  /// A selection runs the named suites and the input suites only,
  /// and a name no suite has fails the run.
  #[tokio::test]
  async fn a_selection_runs_the_named_suites_and_the_inputs() {
    let mut ran = Vec::new();
    let mut suites = Suites::new(Some(vec![
      String::from("third"),
      String::from("missing"),
    ]));
    suites.run("first", passes(&mut ran, "first")).await;
    let input =
      suites.input("input", passes(&mut ran, "input")).await;
    assert!(input.value.is_some());
    suites.run("third", passes(&mut ran, "third")).await;
    // Skipped but not selected: not reported.
    suites.skip("fourth", "input");
    assert_eq!(ran, ["input", "third"]);

    let failure =
      std::panic::catch_unwind(AssertUnwindSafe(|| suites.finish()))
        .expect_err("an unknown name fails the run");
    assert_eq!(
      panic_message(&*failure),
      "CICADA_DB_SUITE names no db suite: missing"
    );

    // All passing: no failure.
    let mut suites = Suites::new(None);
    suites.run("only", async {}).await;
    suites.finish();
  }
}
