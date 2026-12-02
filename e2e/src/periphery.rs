//! A Periphery process: the freshly built `target/debug/cperiphery`
//! on a config the module writes, its key under the module's
//! scratch directory, its log captured, stopped with SIGTERM when
//! dropped (a clean stop: the mounts' shutdown path).
//!
//! The mount root is not in the scratch directory: Periphery keeps
//! each mount on a tmpfs, and a Periphery that is not root cannot
//! mount one. The mount roots of a module are in a directory of
//! their own on the tmpfs `/dev/shm` ([mount_roots]).

use std::{
  path::{Path, PathBuf},
  process::{Child, Command, Stdio},
  time::Duration,
};

use mogh_error::anyhow::{self, Context as _};

use crate::process;

/// How a module wants its Periphery.
pub struct PeripheryOptions {
  /// Names the device by default, and its scratch subdirectory.
  pub name: String,
  /// The module's scratch directory, see [crate::scratch].
  pub scratch: PathBuf,
  /// Cicada's address, as this Periphery reaches it.
  pub address: String,
  /// The onboarding credential's config lines (`onboarding_key =
  /// ...` or `onboarding_token = "file:..."`), and the mounts and
  /// hooks: appended to the config the harness writes (the key file,
  /// mount root, ready and refused markers and logging are the
  /// harness's).
  pub config: String,
  /// Extra environment variables (`CICADA_ONBOARDING_KEY_FILE`, say).
  pub env: Vec<(String, String)>,
}

/// Where the Periphery of `name` keeps its device key under the
/// module's `scratch`. A Periphery generates the key on its first
/// start: a module which registers the device itself (a Terraform
/// device, created with the public key) puts the key pair there
/// first.
pub fn key_file(scratch: &Path, name: &str) -> PathBuf {
  scratch.join(name).join("keys").join("cperiphery.key")
}

/// The directory with the mount roots of the Peripheries of a
/// module, from the scratch directory of the module (`scratch`). The
/// directory is on the tmpfs `/dev/shm`. Its name has the name of
/// the module, so a start of the module's Core can empty it.
pub fn mount_roots(scratch: &Path) -> PathBuf {
  let module = scratch
    .file_name()
    .and_then(|name| name.to_str())
    .unwrap_or("module");
  PathBuf::from("/dev/shm/cicada-e2e-roots").join(module)
}

/// A running Periphery, stopped when dropped.
pub struct Periphery {
  pub name: String,
  /// Where the config, key, markers and log are.
  pub scratch: PathBuf,
  /// The mount root, on a tmpfs ([mount_roots]).
  pub root: PathBuf,
  child: Child,
}

impl Periphery {
  /// Starts the process. The device key file is kept across starts
  /// of the same `name` in one run (a pod coming back with its
  /// volume); the markers are removed first, so readiness (or a
  /// refusal) is this start's.
  pub fn start(
    options: PeripheryOptions,
  ) -> anyhow::Result<Periphery> {
    let scratch = options.scratch.join(&options.name);
    std::fs::create_dir_all(scratch.join("keys"))?;
    let root = mount_roots(&options.scratch).join(&options.name);
    std::fs::create_dir_all(&root)?;
    let ready = scratch.join("ready");
    let refused = scratch.join("refused");
    let _ = std::fs::remove_file(&ready);
    let _ = std::fs::remove_file(&refused);
    let config = format!(
      "address = {:?}\ndevice_name = {:?}\nprivate_key = {:?}\ndefault_mount_root = {:?}\nready_marker = {:?}\nrefused_marker = {:?}\nlogging.ansi = false\n{}",
      options.address,
      options.name,
      format!(
        "file:{}",
        key_file(&options.scratch, &options.name).display()
      ),
      root.display().to_string(),
      ready.display().to_string(),
      refused.display().to_string(),
      options.config,
    );
    let config_path = scratch.join("periphery.config.toml");
    std::fs::write(&config_path, config)?;
    let log = std::fs::OpenOptions::new()
      .create(true)
      .append(true)
      .open(scratch.join("periphery.log"))?;
    let mut command = Command::new(crate::binary("cperiphery"));
    // Nothing of this shell's Cicada configuration reaches it.
    command.env_clear();
    command.envs(
      std::env::vars().filter(|(k, _)| !k.starts_with("CICADA_")),
    );
    command
      .env("CICADA_CONFIG_PATH", &config_path)
      .env("CICADA_LOGGING_ANSI", "false")
      .envs(options.env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
      .stdout(Stdio::from(log.try_clone()?))
      .stderr(Stdio::from(log))
      .stdin(Stdio::null());
    process::die_with_parent(&mut command);
    let child = command.spawn().with_context(|| {
      format!("Failed to start cperiphery {}", options.name)
    })?;
    Ok(Periphery {
      name: options.name,
      scratch,
      root,
      child,
    })
  }

  /// Whether every mount completed its first sync.
  pub fn ready(&self) -> bool {
    self.scratch.join("ready").exists()
  }

  /// Why waiting does not get the mounts ready, while that is so:
  /// what the refused marker holds.
  pub fn refused(&self) -> Option<String> {
    std::fs::read_to_string(self.scratch.join("refused")).ok()
  }

  /// Waits for the ready marker, for `timeout` at most.
  pub fn wait_ready(&self, timeout: Duration) -> bool {
    crate::wait::until(timeout, Duration::from_millis(200), || {
      self.ready().then_some(())
    })
    .is_some()
  }

  /// Waits for the process to exit by itself (an auto shutdown),
  /// for `timeout` at most: its status, or None while it runs.
  pub fn wait_exit(
    &mut self,
    timeout: Duration,
  ) -> Option<std::process::ExitStatus> {
    let started = std::time::Instant::now();
    loop {
      if let Ok(Some(status)) = self.child.try_wait() {
        return Some(status);
      }
      if started.elapsed() > timeout {
        return None;
      }
      std::thread::sleep(Duration::from_millis(200));
    }
  }

  /// The log so far.
  pub fn log(&self) -> String {
    std::fs::read_to_string(self.scratch.join("periphery.log"))
      .unwrap_or_default()
  }

  /// The log lines at ERROR level, but those matching `except`.
  pub fn error_lines(&self, except: &[&str]) -> Vec<String> {
    self
      .log()
      .lines()
      .filter(|line| line.contains(" ERROR "))
      .filter(|line| !except.iter().any(|text| line.contains(text)))
      .map(String::from)
      .collect()
  }

  /// The files under the mount root, relative to it.
  pub fn mounted_files(&self) -> Vec<String> {
    fn walk(
      dir: &std::path::Path,
      root: &std::path::Path,
      out: &mut Vec<String>,
    ) {
      let Ok(entries) = std::fs::read_dir(dir) else {
        return;
      };
      for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
          walk(&path, root, out);
        } else if let Ok(rel) = path.strip_prefix(root) {
          out.push(rel.display().to_string());
        }
      }
    }
    let mut files = Vec::new();
    walk(&self.root, &self.root, &mut files);
    files.sort();
    files
  }

  /// Stops the process (SIGTERM, then a kill after 30 s) and waits
  /// for it: what drop does, for a module which stops a Periphery
  /// mid-way (a pod going away).
  pub fn stop(mut self) {
    process::stop(&mut self.child, Duration::from_secs(30));
  }
}

impl Drop for Periphery {
  fn drop(&mut self) {
    if self.child.try_wait().ok().flatten().is_none() {
      process::stop(&mut self.child, Duration::from_secs(30));
    }
  }
}
