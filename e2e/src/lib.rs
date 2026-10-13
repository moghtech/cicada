//! The end to end suite: Cicada against live dependencies, one test
//! binary per module under `tests/` (`kubernetes`, `vault_api`,
//! `terraform`, `periphery`), sharing this harness. Every test is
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

pub mod core;
pub mod docker;
pub mod gate;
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
