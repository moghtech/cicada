//! The end to end suite: Cicada against live dependencies, one test
//! binary per module under `tests/` (`kubernetes`, `swarm`,
//! `vault_api`, `terraform`, `periphery`, `loader`, `split_keys`:
//! what each covers is in the table of `e2e/README.md`), sharing
//! this harness. Every test is
//! `#[ignore]` and runs only when asked for (`--ignored`) with the
//! [gate] set, so `cargo test --workspace` never touches a container
//! or a database:
//!
//! ```sh
//! CICADA_E2E=1 cargo test -p cicada_e2e --test kubernetes -- --ignored --test-threads=1 native::
//! ```
//!
//! Conventions, see `e2e/README.md`: a module brings its own
//! dependencies up and tears them down whatever happens; names
//! (databases, containers, devices) carry the module's name; a long
//! wait (the ten minute window of an ephemeral device, say) starts
//! its clock at the beginning of the module and is asserted at the
//! end, so a module's wall time is its longest wait, not the sum.

use std::sync::OnceLock;

pub mod core;
pub mod docker;
pub mod gate;
pub mod lock;
pub mod periphery;
pub mod process;
pub mod report;
pub mod wait;

/// The root of the repository: the harness runs the binaries built
/// under its `target/` and reads its shipped configs.
pub fn repo_root() -> std::path::PathBuf {
  std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    .join("..")
    .canonicalize()
    .expect("the repository root")
}

/// The scratch directory of a module's run, under `target/e2e`:
/// configs, keys, logs and mounts, kept after the run for a look.
pub fn scratch(module: &str) -> std::path::PathBuf {
  let dir = repo_root().join("target").join("e2e").join(module);
  std::fs::create_dir_all(&dir).expect("the scratch directory");
  dir
}

/// A freshly built debug binary of the workspace (`ccore`,
/// `cperiphery`), see [ensure_built].
pub fn binary(name: &str) -> std::path::PathBuf {
  let target = std::env::var_os("CARGO_TARGET_DIR")
    .map(std::path::PathBuf::from)
    .unwrap_or_else(|| repo_root().join("target"));
  target.join("debug").join(name)
}

/// Builds Core and Periphery once per process, so the suite always
/// runs the tree as it is.
pub fn ensure_built() {
  static BUILT: OnceLock<()> = OnceLock::new();
  BUILT.get_or_init(|| {
    eprintln!("building ccore and cperiphery...");
    let output = std::process::Command::new("cargo")
      .args(["build", "-p", "cicada_core", "-p", "cicada_periphery"])
      .current_dir(repo_root())
      .output()
      .expect("cargo build");
    assert!(
      output.status.success(),
      "cargo build failed:\n{}",
      String::from_utf8_lossy(&output.stderr)
    );
  });
}

/// Builds the loader's `watch` example once per process (see
/// `lib/loader/examples/watch.rs`), at `target/debug/examples/watch`.
pub fn ensure_loader_example_built() {
  static BUILT: OnceLock<()> = OnceLock::new();
  BUILT.get_or_init(|| {
    eprintln!("building the loader's watch example...");
    let output = std::process::Command::new("cargo")
      .args(["build", "-p", "cicada_loader", "--example", "watch"])
      .current_dir(repo_root())
      .output()
      .expect("cargo build");
    assert!(
      output.status.success(),
      "cargo build failed:\n{}",
      String::from_utf8_lossy(&output.stderr)
    );
  });
}
