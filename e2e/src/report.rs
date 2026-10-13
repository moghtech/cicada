//! The checks of a test, reported as they are made (`PASS` / `FAIL`
//! lines, the detail on a failure) and failed together at the end,
//! so one failed check never hides the ones after it.

/// The checks made so far.
#[derive(Default)]
pub struct Checks {
  failed: Vec<String>,
  made: usize,
}

impl Checks {
  /// Records one check: `label` passed when `ok`, else failed with
  /// `detail` (what was seen) in the report.
  pub fn check(
    &mut self,
    label: &str,
    ok: bool,
    detail: impl FnOnce() -> String,
  ) {
    self.made += 1;
    if ok {
      eprintln!("PASS {label}");
    } else {
      let detail = detail();
      eprintln!("FAIL {label} | {detail}");
      self.failed.push(format!("{label} | {detail}"));
    }
  }

  /// A note between the checks (a timing, say).
  pub fn note(&self, text: impl std::fmt::Display) {
    eprintln!("  {text}");
  }

  /// Fails the test naming every failed check, once the module has
  /// torn its dependencies down.
  pub fn finish(self) {
    eprintln!(
      "{} of {} checks passed",
      self.made - self.failed.len(),
      self.made
    );
    assert!(
      self.failed.is_empty(),
      "{} of {} checks failed:\n{}",
      self.failed.len(),
      self.made,
      self
        .failed
        .iter()
        .map(|f| format!("- {f}"))
        .collect::<Vec<_>>()
        .join("\n")
    );
  }
}
