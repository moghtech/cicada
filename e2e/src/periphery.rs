//! A Periphery process: the freshly built `target/debug/cperiphery`
//! on a config the module writes, its key and mounts under the
//! module's scratch directory, its log captured, stopped with
//! SIGTERM when dropped (a clean stop: the mounts' shutdown path).
//!
//! TODO(e2e): port from the scratchpad recipes: `core_address`,
//! `device_name`, `private_key = "file:..."`, one of `onboarding_key`
//! (from `CreateOnboardingKey`'s answer, `CICADA_ONBOARDING_KEY_FILE`
//! works too) or `onboarding_token = "file:..."` (a cluster-minted
//! service account token), `default_mount_root`, `ready_marker`,
//! `environments` / `filesystems` / `hooks` specs, the `kubernetes_*`
//! settings for a cluster, `logging.ansi = false`. Readiness is the
//! ready marker; the log is grepped for the lines the docs promise.

use std::path::PathBuf;

use mogh_error::anyhow;

/// How a module wants its Periphery.
pub struct PeripheryOptions {
  /// Names the device, its scratch subdirectory and its log.
  pub name: String,
  /// The config file's contents, as written (the harness adds the
  /// paths it owns: key, mount root, ready marker, logging).
  pub config: String,
}

/// A running Periphery, stopped when dropped.
pub struct Periphery {
  pub name: String,
  /// Where the config, key, mounts, ready marker and log are.
  pub scratch: PathBuf,
}

impl Periphery {
  pub fn start(
    _options: PeripheryOptions,
  ) -> anyhow::Result<Periphery> {
    todo!("start cperiphery on the config: see the module docs")
  }

  /// Whether every mount completed its first sync.
  pub fn ready(&self) -> bool {
    self.scratch.join("ready").exists()
  }

  /// The log so far.
  pub fn log(&self) -> String {
    std::fs::read_to_string(self.scratch.join("periphery.log"))
      .unwrap_or_default()
  }

  /// Stops the process (SIGTERM) and waits for it: what drop does,
  /// for a module which stops a Periphery mid-way (a pod going away).
  pub fn stop(self) {
    drop(self);
  }
}
