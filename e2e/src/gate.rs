//! Whether the suite was asked for: `CICADA_E2E` set (to anything
//! but blank). Belt and braces with `#[ignore]`: a stray
//! `cargo test -- --ignored` on a machine without docker returns
//! instead of failing on the first container.

/// The variable which lets the suite run.
pub const VAR: &str = "CICADA_E2E";

/// Whether the suite may run. A test returns at once when not.
pub fn enabled() -> bool {
  std::env::var(VAR).is_ok_and(|value| !value.trim().is_empty())
}

/// Returns from the test unless the suite was asked for.
#[macro_export]
macro_rules! skip_unless_enabled {
  () => {
    if !$crate::gate::enabled() {
      eprintln!(
        "skipped: set {}=1 to run the e2e suite",
        $crate::gate::VAR
      );
      return;
    }
  };
}
