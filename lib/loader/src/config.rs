//! The loader's configuration: the `CICADA_...` environment.

use std::{
  ffi::OsString,
  path::{Path, PathBuf},
  time::Duration,
};

use anyhow::{Context as _, anyhow};
use cicada_client::{
  device::DeviceConfig,
  entities::config::{
    empty_or_redacted, redact_unless_file, sanitize_address,
  },
};
use serde::{Deserialize, Deserializer};
use tracing::warn;

/// The loader's configuration, read from the environment (the
/// `CICADA_...` variables) on the first [crate::load] /
/// [crate::cicada]. A variable set but empty (or blank) counts as
/// unset, whatever its type: a compose `VAR: ${VAR}` with the host
/// variable unset never fails the parse or overrides a default.
/// The switch `CICADA_CORE_TLS_INSECURE_SKIP_VERIFY` takes `true` /
/// `false`, `1` / `0`, `yes` / `no` or `on` / `off`, in any case.
/// `CICADA_EXIT_ON_CHANGE` takes `true` / `false` (or `yes` / `no`,
/// `on` / `off`) or an exit code, so `0` and `1` there are exit
/// codes, not off and on.
///
/// Non-exhaustive: it is only ever built by deserializing the
/// environment, so new variables can be added without breaking
/// dependents.
#[derive(Deserialize)]
#[non_exhaustive]
pub struct Env {
  /// Address of Cicada Core. Required, either under this name or
  /// its alias `CICADA_ADDRESS` (see [Env::core_address]). Requests
  /// are signed for its host, so it has to be an address Core is
  /// configured with: Core's `host`, or one of its `extra_hosts`.
  #[serde(default)]
  pub cicada_core_address: String,
  /// Alias of `CICADA_CORE_ADDRESS`, the same one periphery
  /// accepts. Merged by [Env::core_address], not by a serde alias:
  /// with an alias, envy fails to parse the environment when both
  /// variables are set.
  #[serde(default)]
  pub cicada_address: String,
  /// Allow the loader to connect to Core without validating the
  /// Core certs. Testing only: Core is then not authenticated at
  /// all (the device's signature only authenticates the device to
  /// Core). Default: `false`.
  #[serde(default, deserialize_with = "deserialize_flag")]
  pub cicada_core_tls_insecure_skip_verify: bool,
  /// Seconds to wait for a connection to Core, at least 1 (0 would
  /// time every connection out at once: the first load refuses it).
  /// Default: `5`.
  #[serde(default = "default_connect_timeout_secs")]
  pub cicada_core_connect_timeout_secs: u64,
  /// Seconds to wait for a Core response, at least 1 (as the connect
  /// timeout). Default: `10`.
  #[serde(default = "default_request_timeout_secs")]
  pub cicada_core_request_timeout_secs: u64,
  /// The device's private key (Ed25519), which signs its requests to Cicada Core.
  ///
  /// Supports openssl generated pem file, `openssl genpkey -algorithm ed25519 -out private.key`.
  /// To load from file, use `private_key = "file:/path/to/private.key"`.
  ///
  /// If a file is specified and does not exist, will try to generate one at the path
  /// and use it going forward. Only a `file:` key can rotate. An
  /// existing key file is never replaced: one which holds no
  /// Ed25519 key is an error. An inline key (no `file:`) is PKCS#8
  /// (PEM or base64 DER) or exactly 32 raw bytes: a shorter raw
  /// value, which anyone could find from the public key, or one
  /// reading as a path is an error.
  ///
  /// Default: file:/config/keys/cicada.key (not Periphery's
  /// `cperiphery.key`: an application sharing a keys volume with a
  /// Periphery is a device of its own). For one release, with
  /// neither this nor `CICADA_PRIVATE_KEY_FILE` set, a missing
  /// `cicada.key` with a `cperiphery.key` beside it (the default of
  /// cicada_loader before 0.23) uses that one, with a warning.
  #[serde(default = "default_private_key")]
  pub cicada_private_key: String,
  /// The path of the private key file, the same as
  /// `CICADA_PRIVATE_KEY=file:<path>` (generated when missing,
  /// rewritten by key rotation). Takes precedence over
  /// `CICADA_PRIVATE_KEY`, as every `_FILE` variable does over its
  /// plain one.
  #[serde(default, deserialize_with = "empty_is_none")]
  pub cicada_private_key_file: Option<PathBuf>,
  /// Provide an onboarding key to use with the new Device
  /// creation flow.
  #[serde(default, deserialize_with = "empty_is_none")]
  pub cicada_onboarding_key: Option<String>,
  /// A file holding `CICADA_ONBOARDING_KEY` (trimmed). When both
  /// are set, the file wins.
  #[serde(default, deserialize_with = "empty_is_none")]
  pub cicada_onboarding_key_file: Option<PathBuf>,
  /// A platform token to onboard with instead of an onboarding key:
  /// the pod's service account token (Kubernetes), a CI job's,
  /// accepted by a trusted issuer rule an onboarding key is bound
  /// to on Core. The token itself, or `file:<path>`, read at every
  /// onboarding (the platform rotates it). One of the two.
  #[serde(default, deserialize_with = "empty_is_none")]
  pub cicada_onboarding_token: Option<String>,
  /// The file holding the token, read at every onboarding: the same
  /// as `CICADA_ONBOARDING_TOKEN=file:<path>`, and it wins when both
  /// are set.
  #[serde(default, deserialize_with = "empty_is_none")]
  pub cicada_onboarding_token_file: Option<PathBuf>,
  /// A single-use recovery key an admin created on the device page,
  /// for when Core refuses the device key (expired under a max age,
  /// or replaced): the loader generates a new key and recovers with
  /// it on its first load. Remove it once used. Needs a `file:`
  /// private key.
  #[serde(default, deserialize_with = "empty_is_none")]
  pub cicada_recovery_key: Option<String>,
  /// A file holding `CICADA_RECOVERY_KEY` (trimmed). When both are
  /// set, the file wins.
  #[serde(default, deserialize_with = "empty_is_none")]
  pub cicada_recovery_key_file: Option<PathBuf>,
  /// The device name to onboard as.
  /// Note. This name is only used during onboarding.
  /// Every device needs a unique name paired with public key.
  #[serde(default, deserialize_with = "empty_is_none")]
  pub cicada_device_name: Option<String>,
  /// The source ip whitelist to onboard the device with (CIDR
  /// ranges / bare ips, comma separated). Only used during
  /// onboarding; empty inherits the onboarding key's whitelist.
  #[serde(default, deserialize_with = "deserialize_list")]
  pub cicada_device_cidr_whitelist: Vec<String>,
  /// Rotate the device key once it is this old (`30d`, `12h`; at
  /// least `60s`). Empty disables scheduled rotation; the key still
  /// rotates before it expires under a max age, on Core's request
  /// (the device page, with the background running), and a rotation
  /// left half done by a crash finishes on the next load. The
  /// background checks the key on a schedule (hourly, at least six
  /// times across a max age); without it a load checks when such a
  /// check is due, so the key rotates as long as the application
  /// loads. Starts the background thread (see [crate::spawn]).
  #[serde(default)]
  pub cicada_key_rotation_interval: String,
  /// Treat the websocket as dead after this long without any
  /// inbound frame (Core pings every
  /// [PING_INTERVAL](cicada_client::api::ws::PING_INTERVAL); below
  /// 45 is raised to it). Default: `50`.
  #[serde(default = "default_ws_silence_timeout_secs")]
  pub cicada_ws_silence_timeout_secs: u64,
  /// The longest wait between websocket reconnection attempts.
  /// Default: `300`.
  #[serde(default = "default_ws_reconnect_max_backoff_secs")]
  pub cicada_ws_reconnect_max_backoff_secs: u64,
  /// What to do when loaded configuration changes on Core, so a
  /// restart-managed container comes back with the new
  /// configuration. `true`: a graceful shutdown, `SIGTERM` (or
  /// `SIGINT`) sent to this process when the application handles
  /// it, so its own shutdown runs and the exit code is its own; an
  /// exit with code 75 (`EX_TEMPFAIL`, non-zero so `restart:
  /// on-failure` restarts too) at once when it handles neither, or
  /// after [Self::cicada_exit_grace_secs] should it still run. A
  /// number: the same with that code (`0` too: not a switch). A
  /// signal name (`SIGHUP`, `SIGUSR1`, `SIGUSR2`, or `SIGTERM`,
  /// `SIGINT`, `SIGQUIT`, with or without `SIG`): that signal when
  /// the application handles it, else the exit with 75; a reload
  /// signal has no backstop exit, the application carries on.
  /// `false` (default): nothing. Starts the background thread. The
  /// `on_change` callbacks run first, whatever follows. An exit
  /// flushes nothing: an app exporting traces loses the spans still
  /// queued unless its shutdown (or an `on_change` callback)
  /// flushes them.
  #[serde(default, deserialize_with = "deserialize_exit_on_change")]
  pub cicada_exit_on_change: ExitOnChange,
  /// `CICADA_SIGNAL_ON_CHANGE`: the other name of
  /// [Self::cicada_exit_on_change], the natural one when the value
  /// is a signal. Folded into it once parsed: when both are set
  /// and differ, `CICADA_EXIT_ON_CHANGE` wins and the other is
  /// reported.
  #[serde(default, deserialize_with = "deserialize_exit_on_change")]
  pub cicada_signal_on_change: ExitOnChange,
  /// How long a graceful shutdown (`CICADA_EXIT_ON_CHANGE`) may take
  /// before the loader exits the process with the code itself. `0`
  /// skips the signal and exits at once. Default: `30`.
  #[serde(default = "default_exit_grace_secs")]
  pub cicada_exit_grace_secs: u64,
  /// Whether `CICADA_PRIVATE_KEY` or `CICADA_PRIVATE_KEY_FILE` was
  /// set: without either, the default key file applies (see
  /// [Self::cicada_private_key] for its fallback).
  #[serde(skip)]
  private_key_set: bool,
  /// How long a burst of change notifications settles before the
  /// loaded entries are re-fetched. Default: `500`.
  #[serde(default = "default_sync_debounce_ms")]
  pub cicada_sync_debounce_ms: u64,
  /// Re-check every loaded entry on this interval (`5m`, `1h`) as a
  /// backstop against a missed notification. A pass reads contents
  /// (an audited read) only for entries whose metadata or
  /// fingerprint moved, as Periphery's mounts do. Off by default
  /// (empty). At least `1s`: a shorter one (`0`) is raised to it,
  /// as Periphery does, so it never re-checks in a loop.
  #[serde(default)]
  pub cicada_sync_interval: String,
}

/// What the loader does when loaded configuration changes on Core
/// (`CICADA_EXIT_ON_CHANGE`): nothing, a shutdown ending in an exit
/// with a code, or a signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExitOnChange {
  #[default]
  Off,
  /// Shut down and exit with the code: `SIGTERM` (or `SIGINT`) when
  /// the application handles it, so its own shutdown runs, with an
  /// exit after the grace as the backstop; an exit at once when it
  /// handles neither.
  Code(i32),
  /// Send the signal when the application handles it, and exit with
  /// [Self::DEFAULT_CODE] at once when it does not. A shutdown
  /// signal keeps the backstop exit, a reload signal does not.
  Signal(Signal),
}

impl ExitOnChange {
  /// `EX_TEMPFAIL`: "temporary failure, try again", and non-zero so
  /// every restart policy restarts.
  pub const DEFAULT_CODE: i32 = 75;

  pub fn is_on(self) -> bool {
    !matches!(self, ExitOnChange::Off)
  }
}

/// A signal `CICADA_EXIT_ON_CHANGE` can name: the shutdown signals,
/// and the ones applications conventionally reload on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
  Hup,
  Int,
  Quit,
  Term,
  Usr1,
  Usr2,
}

impl Signal {
  /// The names accepted, as [Self::name] spells them.
  pub const NAMES: [&'static str; 6] = [
    "SIGTERM", "SIGINT", "SIGQUIT", "SIGHUP", "SIGUSR1", "SIGUSR2",
  ];

  /// By name, with or without the `SIG` prefix, in any case.
  pub fn parse(name: &str) -> Option<Signal> {
    let lower = name.trim().to_ascii_lowercase();
    Some(match lower.strip_prefix("sig").unwrap_or(&lower) {
      "hup" => Signal::Hup,
      "int" => Signal::Int,
      "quit" => Signal::Quit,
      "term" => Signal::Term,
      "usr1" => Signal::Usr1,
      "usr2" => Signal::Usr2,
      _ => return None,
    })
  }

  pub fn name(self) -> &'static str {
    match self {
      Signal::Hup => "SIGHUP",
      Signal::Int => "SIGINT",
      Signal::Quit => "SIGQUIT",
      Signal::Term => "SIGTERM",
      Signal::Usr1 => "SIGUSR1",
      Signal::Usr2 => "SIGUSR2",
    }
  }

  /// Whether the signal asks the application to shut down, so the
  /// backstop exit applies. The others ask for a reload.
  pub fn shuts_down(self) -> bool {
    matches!(self, Signal::Term | Signal::Int | Signal::Quit)
  }

  #[cfg(unix)]
  pub(crate) fn number(self) -> libc::c_int {
    match self {
      Signal::Hup => libc::SIGHUP,
      Signal::Int => libc::SIGINT,
      Signal::Quit => libc::SIGQUIT,
      Signal::Term => libc::SIGTERM,
      Signal::Usr1 => libc::SIGUSR1,
      Signal::Usr2 => libc::SIGUSR2,
    }
  }
}

impl std::fmt::Display for Signal {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str(self.name())
  }
}

/// As the variable spells it: `false`, the code, or the signal.
impl std::fmt::Display for ExitOnChange {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      ExitOnChange::Off => f.write_str("false"),
      ExitOnChange::Code(code) => write!(f, "{code}"),
      ExitOnChange::Signal(signal) => write!(f, "{signal}"),
    }
  }
}

fn deserialize_exit_on_change<'de, D>(
  deserializer: D,
) -> Result<ExitOnChange, D::Error>
where
  D: Deserializer<'de>,
{
  let raw = String::deserialize(deserializer)?;
  parse_exit_on_change(&raw).map_err(serde::de::Error::custom)
}

fn parse_exit_on_change(raw: &str) -> Result<ExitOnChange, String> {
  match raw.trim().to_ascii_lowercase().as_str() {
    "" | "false" | "off" | "no" => Ok(ExitOnChange::Off),
    "true" | "on" | "yes" => {
      Ok(ExitOnChange::Code(ExitOnChange::DEFAULT_CODE))
    }
    value => {
      if let Some(signal) = Signal::parse(value) {
        return Ok(ExitOnChange::Signal(signal));
      }
      value.parse::<i32>().map(ExitOnChange::Code).map_err(|_| {
        format!(
          "expected true, false, an exit code or a signal name ({}) for CICADA_EXIT_ON_CHANGE (or CICADA_SIGNAL_ON_CHANGE), found {raw:?}",
          Signal::NAMES.join(", ")
        )
      })
    }
  }
}

impl Env {
  /// Parses the `CICADA_...` environment, reading the `_FILE`
  /// variables. Errors instead of panicking: a library surfaces a
  /// bad environment through the caller's `Result`.
  pub fn from_env() -> anyhow::Result<Env> {
    let mut env = Env::from_vars(std::env::vars_os())?;
    env.resolve_files()?;
    env.fall_back_to_the_old_default_key(Path::new(DEFAULT_KEY_FILE));
    Ok(env)
  }

  /// One release of fallback for an application which ran
  /// cicada_loader before 0.23 on the default key file: that was
  /// `cperiphery.key` (Periphery's default, now its alone), the key
  /// it is registered under on Core. Without a key configured, the
  /// default file (`default`) missing and that one beside it, it is
  /// used, with a warning: a new key would be one Core doesn't know,
  /// and the device name is taken under the old one. Ambiguous where
  /// a Periphery shares the keys volume (then it is the Periphery's
  /// key), which the warning says how to settle.
  fn fall_back_to_the_old_default_key(&mut self, default: &Path) {
    if self.private_key_set || default.exists() {
      return;
    }
    let old = default.with_file_name(OLD_DEFAULT_KEY_FILE);
    if !old.is_file() {
      return;
    }
    warn!(
      "No CICADA_PRIVATE_KEY is set and {} does not exist, but {} does: using it, the default key file of cicada_loader before 0.23, under which this application may be registered on Core | to keep it, set CICADA_PRIVATE_KEY=file:{} (this fallback goes in the next release); if a Periphery shares this keys volume, that is its key: set CICADA_PRIVATE_KEY=file:{} to give this application its own",
      default.display(),
      old.display(),
      old.display(),
      default.display()
    );
    self.cicada_private_key = format!("file:{}", old.display());
  }

  /// Parses the `CICADA_...` variables among `vars` (named in any
  /// case, like envy reads them), dropping those set but empty
  /// first. Other variables are never read, so one that is not
  /// valid unicode cannot fail the parse.
  fn from_vars(
    vars: impl IntoIterator<Item = (OsString, OsString)>,
  ) -> anyhow::Result<Env> {
    let mut cicada = Vec::new();
    for (name, value) in vars {
      let Some(name) = name.to_str() else {
        continue;
      };
      if !name
        .get(..PREFIX.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(PREFIX))
      {
        continue;
      }
      let value = value
        .into_string()
        .map_err(|_| anyhow!("{name} is not valid unicode"))?;
      if value.trim().is_empty() {
        continue;
      }
      cicada.push((name.to_string(), value));
    }
    let private_key_set = cicada.iter().any(|(name, _)| {
      name.eq_ignore_ascii_case("CICADA_PRIVATE_KEY")
        || name.eq_ignore_ascii_case("CICADA_PRIVATE_KEY_FILE")
    });
    let mut env: Env = envy::from_iter(cicada)
      .context("Failed to parse the CICADA_... environment")?;
    env.private_key_set = private_key_set;
    env.fold_signal_on_change();
    Ok(env)
  }

  /// Folds `CICADA_SIGNAL_ON_CHANGE` into `CICADA_EXIT_ON_CHANGE`,
  /// the one the loader reads. When both are set and differ, the
  /// canonical one wins and the other is reported, rather than
  /// failing the load over a duplicate (as for `CICADA_ADDRESS`).
  fn fold_signal_on_change(&mut self) {
    match (self.cicada_exit_on_change, self.cicada_signal_on_change) {
      (_, ExitOnChange::Off) => {}
      (ExitOnChange::Off, alias) => {
        self.cicada_exit_on_change = alias
      }
      (canonical, alias) if canonical == alias => {}
      (canonical, alias) => warn!(
        "Both CICADA_EXIT_ON_CHANGE ({canonical}) and CICADA_SIGNAL_ON_CHANGE ({alias}) are set | using CICADA_EXIT_ON_CHANGE, ignoring the other"
      ),
    }
  }

  /// Applies the `_FILE` variables, each winning over its plain
  /// variable.
  fn resolve_files(&mut self) -> anyhow::Result<()> {
    if let Some(path) = &self.cicada_onboarding_key_file {
      self.cicada_onboarding_key =
        Some(read_file_var("CICADA_ONBOARDING_KEY_FILE", path)?);
    }
    if let Some(path) = &self.cicada_recovery_key_file {
      self.cicada_recovery_key =
        Some(read_file_var("CICADA_RECOVERY_KEY_FILE", path)?);
    }
    // Named, never read in: the token is read at every onboarding.
    if let Some(path) = &self.cicada_onboarding_token_file {
      self.cicada_onboarding_token =
        Some(format!("file:{}", path.display()));
    }
    if let Some(path) = &self.cicada_private_key_file {
      self.cicada_private_key = format!("file:{}", path.display());
    }
    Ok(())
  }

  /// The configured Core address: `CICADA_CORE_ADDRESS`, or its
  /// alias `CICADA_ADDRESS`. When both are set the canonical one
  /// wins and the other is reported, rather than failing the load
  /// over a duplicate.
  pub fn core_address(&self) -> anyhow::Result<&str> {
    match (
      self.cicada_core_address.trim(),
      self.cicada_address.trim(),
    ) {
      ("", "") => Err(anyhow::anyhow!(
        "CICADA_CORE_ADDRESS is not set (alias: CICADA_ADDRESS)"
      )),
      (canonical, "") => Ok(canonical),
      ("", alias) => Ok(alias),
      (canonical, alias) => {
        warn!(
          "Both CICADA_CORE_ADDRESS and CICADA_ADDRESS are set | using CICADA_CORE_ADDRESS ({}), ignoring {}",
          sanitize_address(canonical),
          sanitize_address(alias)
        );
        Ok(canonical)
      }
    }
  }

  /// Whether the environment needs the background thread from the
  /// first load: an exit or signal on change, or a rotation
  /// interval. (A key max age and a change hook start it too, see
  /// [crate::spawn].)
  pub fn background_implied(&self) -> bool {
    self.cicada_exit_on_change.is_on()
      || !self.cicada_key_rotation_interval.trim().is_empty()
  }

  /// The parsed `CICADA_SYNC_INTERVAL`, `None` when empty, at least
  /// [MIN_SYNC_INTERVAL].
  pub(crate) fn sync_interval(
    &self,
  ) -> anyhow::Result<Option<Duration>> {
    let raw = self.cicada_sync_interval.trim();
    if raw.is_empty() {
      return Ok(None);
    }
    let interval =
      cicada_client::entities::config::parse_duration(raw)
        .with_context(|| {
          format!("Invalid CICADA_SYNC_INTERVAL: '{raw}'")
        })?;
    if interval < MIN_SYNC_INTERVAL {
      warn!(
        "CICADA_SYNC_INTERVAL = '{raw}' is below the {}s minimum, using the minimum",
        MIN_SYNC_INTERVAL.as_secs()
      );
      return Ok(Some(MIN_SYNC_INTERVAL));
    }
    Ok(Some(interval))
  }

  pub(crate) fn device_config(&self) -> anyhow::Result<DeviceConfig> {
    Ok(DeviceConfig {
      core_address: self.core_address()?.to_string(),
      core_tls_insecure_skip_verify: self
        .cicada_core_tls_insecure_skip_verify,
      core_connect_timeout_secs: self
        .cicada_core_connect_timeout_secs,
      core_request_timeout_secs: self
        .cicada_core_request_timeout_secs,
      private_key: self.cicada_private_key.clone(),
      onboarding_key: self.cicada_onboarding_key.clone(),
      onboarding_token: self.cicada_onboarding_token.clone(),
      recovery_key: self.cicada_recovery_key.clone(),
      device_name: self
        .cicada_device_name
        .clone()
        .unwrap_or_default(),
      device_cidr_whitelist: self
        .cicada_device_cidr_whitelist
        .clone(),
      key_rotation_interval: self
        .cicada_key_rotation_interval
        .clone(),
      ws_silence_timeout_secs: self.cicada_ws_silence_timeout_secs,
      ws_reconnect_max_backoff_secs: self
        .cicada_ws_reconnect_max_backoff_secs,
      agent: Some(String::from("cicada_loader")),
      version: env!("CARGO_PKG_VERSION").to_string(),
    })
  }
}

/// Secrets never reach a log: the keys are redacted, a `file:` key
/// spec is shown.
impl std::fmt::Debug for Env {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("Env")
      .field(
        "cicada_core_address",
        &sanitize_address(&self.cicada_core_address),
      )
      .field(
        "cicada_address",
        &sanitize_address(&self.cicada_address),
      )
      .field(
        "cicada_core_tls_insecure_skip_verify",
        &self.cicada_core_tls_insecure_skip_verify,
      )
      .field(
        "cicada_core_connect_timeout_secs",
        &self.cicada_core_connect_timeout_secs,
      )
      .field(
        "cicada_core_request_timeout_secs",
        &self.cicada_core_request_timeout_secs,
      )
      .field(
        "cicada_private_key",
        &redact_unless_file(&self.cicada_private_key),
      )
      .field("cicada_private_key_file", &self.cicada_private_key_file)
      .field(
        "cicada_onboarding_key",
        &self.cicada_onboarding_key.as_deref().map(empty_or_redacted),
      )
      .field(
        "cicada_onboarding_key_file",
        &self.cicada_onboarding_key_file,
      )
      .field(
        "cicada_onboarding_token",
        &self
          .cicada_onboarding_token
          .as_deref()
          .map(redact_unless_file),
      )
      .field(
        "cicada_onboarding_token_file",
        &self.cicada_onboarding_token_file,
      )
      .field(
        "cicada_recovery_key",
        &self.cicada_recovery_key.as_deref().map(empty_or_redacted),
      )
      .field(
        "cicada_recovery_key_file",
        &self.cicada_recovery_key_file,
      )
      .field("cicada_device_name", &self.cicada_device_name)
      .field(
        "cicada_device_cidr_whitelist",
        &self.cicada_device_cidr_whitelist,
      )
      .field(
        "cicada_key_rotation_interval",
        &self.cicada_key_rotation_interval,
      )
      .field(
        "cicada_ws_silence_timeout_secs",
        &self.cicada_ws_silence_timeout_secs,
      )
      .field(
        "cicada_ws_reconnect_max_backoff_secs",
        &self.cicada_ws_reconnect_max_backoff_secs,
      )
      .field("cicada_exit_on_change", &self.cicada_exit_on_change)
      .field("cicada_signal_on_change", &self.cicada_signal_on_change)
      .field("cicada_exit_grace_secs", &self.cicada_exit_grace_secs)
      .field("cicada_sync_debounce_ms", &self.cicada_sync_debounce_ms)
      .field("cicada_sync_interval", &self.cicada_sync_interval)
      .finish()
  }
}

/// Reads a `_FILE` variable's file, trimmed. The error names the
/// variable; nothing here panics (a library must not take the host
/// down over its environment).
fn read_file_var(
  name: &str,
  path: &std::path::Path,
) -> anyhow::Result<String> {
  Ok(
    std::fs::read_to_string(path)
      .with_context(|| {
        format!("Failed to read {name} at {}", path.display())
      })?
      .trim()
      .to_string(),
  )
}

/// The prefix of the variables [Env] reads.
const PREFIX: &str = "CICADA_";

/// The shortest `CICADA_SYNC_INTERVAL`: a zero one would re-fetch
/// every loaded entry in a loop (Periphery floors its `sync=` the
/// same way).
const MIN_SYNC_INTERVAL: Duration = Duration::from_secs(1);

/// A switch: `true` / `false`, and the usual spellings of each
/// (`1` / `0`, `yes` / `no`, `on` / `off`), in any case.
fn parse_flag(raw: &str) -> Result<bool, String> {
  match raw.trim().to_ascii_lowercase().as_str() {
    "true" | "1" | "yes" | "on" => Ok(true),
    "false" | "0" | "no" | "off" => Ok(false),
    _ => Err(format!(
      "expected true / false (or 1 / 0, yes / no, on / off), found {raw:?}"
    )),
  }
}

fn deserialize_flag<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
  D: Deserializer<'de>,
{
  let raw = String::deserialize(deserializer)?;
  parse_flag(&raw).map_err(serde::de::Error::custom)
}

/// Where the device key is by default ([default_private_key]).
const DEFAULT_KEY_FILE: &str = "/config/keys/cicada.key";

/// The default key file of cicada_loader before 0.23, beside
/// [DEFAULT_KEY_FILE]: Periphery's default, see
/// [Env::cicada_private_key].
const OLD_DEFAULT_KEY_FILE: &str = "cperiphery.key";

fn default_private_key() -> String {
  format!("file:{DEFAULT_KEY_FILE}")
}

fn default_connect_timeout_secs() -> u64 {
  5
}

fn default_request_timeout_secs() -> u64 {
  10
}

fn default_ws_silence_timeout_secs() -> u64 {
  50
}

fn default_ws_reconnect_max_backoff_secs() -> u64 {
  300
}

fn default_sync_debounce_ms() -> u64 {
  500
}

fn default_exit_grace_secs() -> u64 {
  30
}

/// An optional variable: set but empty (`CICADA_DEVICE_NAME=`, as a
/// compose `VAR=${VAR}` with the host variable unset produces) is
/// unset, not a value that fails to parse.
fn empty_is_none<'de, D, T>(
  deserializer: D,
) -> Result<Option<T>, D::Error>
where
  D: Deserializer<'de>,
  T: std::str::FromStr,
  T::Err: std::fmt::Display,
{
  let raw = String::deserialize(deserializer)?;
  let raw = raw.trim();
  if raw.is_empty() {
    return Ok(None);
  }
  raw.parse::<T>().map(Some).map_err(serde::de::Error::custom)
}

/// A comma separated list, entries trimmed and empties dropped
/// (`"base, prod"` and `"base,prod,"` both give `["base", "prod"]`).
fn deserialize_list<'de, D>(
  deserializer: D,
) -> Result<Vec<String>, D::Error>
where
  D: Deserializer<'de>,
{
  let raw = String::deserialize(deserializer)?;
  Ok(split_list(&raw, &[',']))
}

/// `raw` split on any of `separators`, entries trimmed and empties
/// dropped.
fn split_list(raw: &str, separators: &[char]) -> Vec<String> {
  raw
    .split(separators)
    .map(str::trim)
    .filter(|entry| !entry.is_empty())
    .map(String::from)
    .collect()
}

#[cfg(test)]
mod tests {
  use super::*;

  fn parse(vars: &[(&str, &str)]) -> anyhow::Result<Env> {
    Env::from_vars(
      vars
        .iter()
        .map(|(k, v)| (OsString::from(k), OsString::from(v)))
        .collect::<Vec<_>>(),
    )
  }

  fn env(vars: &[(&str, &str)]) -> Env {
    parse(vars).unwrap()
  }

  #[test]
  fn lists_are_comma_split_and_trimmed() {
    assert_eq!(split_list("base, prod,", &[',']), ["base", "prod"]);
    // Environment paths pass through untouched.
    assert_eq!(
      split_list("app/prod, app2/prod", &[',']),
      ["app/prod", "app2/prod"]
    );
    assert!(split_list("", &[',']).is_empty());
    assert!(split_list(" , ", &[',']).is_empty());
  }

  #[test]
  fn cidr_whitelist_splits_on_comma() {
    assert_eq!(
      env(&[("CICADA_DEVICE_CIDR_WHITELIST", "10.0.0.0/8, ::1")])
        .cicada_device_cidr_whitelist,
      ["10.0.0.0/8", "::1"]
    );
  }

  #[test]
  fn core_address_accepts_the_alias() {
    // Canonical alone.
    assert_eq!(
      env(&[(
        "CICADA_CORE_ADDRESS",
        "https://canonical.example.com"
      )])
      .core_address()
      .unwrap(),
      "https://canonical.example.com"
    );
    // Alias alone.
    assert_eq!(
      env(&[("CICADA_ADDRESS", "https://alias.example.com")])
        .core_address()
        .unwrap(),
      "https://alias.example.com"
    );
    // Both: the canonical one wins, and nothing panics (envy used
    // to fail parsing the whole environment over the duplicate).
    assert_eq!(
      env(&[
        ("CICADA_CORE_ADDRESS", "https://canonical.example.com"),
        ("CICADA_ADDRESS", "https://alias.example.com"),
      ])
      .core_address()
      .unwrap(),
      "https://canonical.example.com"
    );
    // Neither: a clear error, naming both variables.
    let err = env(&[]).core_address().unwrap_err().to_string();
    assert!(err.contains("CICADA_CORE_ADDRESS"), "{err}");
    assert!(err.contains("CICADA_ADDRESS"), "{err}");
  }

  #[test]
  fn env_defaults_apply() {
    let env =
      env(&[("CICADA_CORE_ADDRESS", "https://cicada.example.com")]);
    assert_eq!(env.cicada_core_connect_timeout_secs, 5);
    assert_eq!(env.cicada_core_request_timeout_secs, 10);
    // Its own file, not Periphery's `cperiphery.key`: an app and a
    // Periphery sharing a keys volume are two devices.
    assert_eq!(
      env.cicada_private_key,
      "file:/config/keys/cicada.key"
    );
    assert_eq!(env.cicada_ws_silence_timeout_secs, 50);
    assert_eq!(env.cicada_ws_reconnect_max_backoff_secs, 300);
    assert_eq!(env.cicada_sync_debounce_ms, 500);
    assert_eq!(env.cicada_exit_on_change, ExitOnChange::Off);
    assert_eq!(env.cicada_exit_grace_secs, 30);
    assert!(!env.background_implied());
    assert_eq!(env.sync_interval().unwrap(), None);
    let config = env.device_config().unwrap();
    assert_eq!(config.agent.as_deref(), Some("cicada_loader"));
    assert_eq!(config.version, env!("CARGO_PKG_VERSION"));
  }

  #[test]
  fn exit_on_change_parses() {
    assert_eq!(parse_exit_on_change("").unwrap(), ExitOnChange::Off);
    assert_eq!(
      parse_exit_on_change("false").unwrap(),
      ExitOnChange::Off
    );
    assert_eq!(
      parse_exit_on_change("true").unwrap(),
      ExitOnChange::Code(75)
    );
    assert_eq!(
      parse_exit_on_change(" 3 ").unwrap(),
      ExitOnChange::Code(3)
    );
    assert_eq!(
      parse_exit_on_change("0").unwrap(),
      ExitOnChange::Code(0)
    );
    // A signal by name, with or without the prefix, in any case.
    for (name, signal) in [
      ("SIGHUP", Signal::Hup),
      ("hup", Signal::Hup),
      (" SigTerm ", Signal::Term),
      ("INT", Signal::Int),
      ("quit", Signal::Quit),
      ("USR1", Signal::Usr1),
      ("sigusr2", Signal::Usr2),
    ] {
      assert_eq!(
        parse_exit_on_change(name).unwrap(),
        ExitOnChange::Signal(signal),
        "{name}"
      );
    }
    assert!(Signal::Term.shuts_down());
    assert!(Signal::Int.shuts_down());
    assert!(Signal::Quit.shuts_down());
    assert!(!Signal::Hup.shuts_down());
    assert!(!Signal::Usr1.shuts_down());
    let err = parse_exit_on_change("SIGKILL").unwrap_err();
    assert!(
      err.contains("SIGHUP") && err.contains("SIGKILL"),
      "{err}"
    );
    assert!(parse_exit_on_change("soon").is_err());
    assert_eq!(
      ExitOnChange::Signal(Signal::Hup).to_string(),
      "SIGHUP"
    );
    assert_eq!(ExitOnChange::Code(3).to_string(), "3");
    assert_eq!(ExitOnChange::Off.to_string(), "false");

    let core = ("CICADA_CORE_ADDRESS", "https://cicada.example.com");
    let on = env(&[core, ("CICADA_EXIT_ON_CHANGE", "true")]);
    assert_eq!(on.cicada_exit_on_change, ExitOnChange::Code(75));
    assert!(on.background_implied());
    // The other name of the variable, folded into the one read.
    let aliased = env(&[core, ("CICADA_SIGNAL_ON_CHANGE", "SIGHUP")]);
    assert_eq!(
      aliased.cicada_exit_on_change,
      ExitOnChange::Signal(Signal::Hup)
    );
    assert!(aliased.background_implied());
    // Both set: the canonical one wins.
    let both = env(&[
      core,
      ("CICADA_EXIT_ON_CHANGE", "3"),
      ("CICADA_SIGNAL_ON_CHANGE", "SIGHUP"),
    ]);
    assert_eq!(both.cicada_exit_on_change, ExitOnChange::Code(3));
    let no_grace = env(&[core, ("CICADA_EXIT_GRACE_SECS", "0")]);
    assert_eq!(no_grace.cicada_exit_grace_secs, 0);
  }

  #[test]
  fn background_is_implied_by_what_needs_it() {
    let core = ("CICADA_CORE_ADDRESS", "https://cicada.example.com");
    assert!(
      env(&[core, ("CICADA_EXIT_ON_CHANGE", "true")])
        .background_implied()
    );
    assert!(
      env(&[core, ("CICADA_SIGNAL_ON_CHANGE", "SIGHUP")])
        .background_implied()
    );
    assert!(
      env(&[core, ("CICADA_KEY_ROTATION_INTERVAL", "30d")])
        .background_implied()
    );
    // A recovery key alone is a one-shot repair: nothing to run.
    assert!(
      !env(&[core, ("CICADA_RECOVERY_KEY", "R_x_R")])
        .background_implied()
    );
  }

  #[test]
  fn empty_variables_are_unset() {
    let core = ("CICADA_CORE_ADDRESS", "https://cicada.example.com");
    let parsed = env(&[
      core,
      ("CICADA_PRIVATE_KEY_FILE", ""),
      ("CICADA_ONBOARDING_KEY", " "),
      ("CICADA_RECOVERY_KEY_FILE", ""),
      ("CICADA_DEVICE_NAME", ""),
    ]);
    assert_eq!(parsed.cicada_private_key_file, None);
    assert_eq!(parsed.cicada_onboarding_key, None);
    assert_eq!(parsed.cicada_recovery_key_file, None);
    assert_eq!(parsed.cicada_device_name, None);
    assert!(
      parse(&[
        core,
        ("CICADA_CORE_TLS_INSECURE_SKIP_VERIFY", "maybe")
      ])
      .is_err()
    );
  }

  /// Set but empty is unset for every variable, numbers and
  /// switches included: the defaults apply.
  #[test]
  fn empty_variables_of_any_type_are_unset() {
    let parsed = env(&[
      ("CICADA_CORE_ADDRESS", "https://cicada.example.com"),
      ("CICADA_CORE_CONNECT_TIMEOUT_SECS", ""),
      ("CICADA_CORE_REQUEST_TIMEOUT_SECS", " "),
      ("CICADA_WS_SILENCE_TIMEOUT_SECS", ""),
      ("CICADA_WS_RECONNECT_MAX_BACKOFF_SECS", ""),
      ("CICADA_SYNC_DEBOUNCE_MS", ""),
      ("CICADA_CORE_TLS_INSECURE_SKIP_VERIFY", ""),
      ("CICADA_PRIVATE_KEY", ""),
      ("CICADA_EXIT_ON_CHANGE", ""),
    ]);
    assert_eq!(parsed.cicada_core_connect_timeout_secs, 5);
    assert_eq!(parsed.cicada_core_request_timeout_secs, 10);
    assert_eq!(parsed.cicada_ws_silence_timeout_secs, 50);
    assert_eq!(parsed.cicada_ws_reconnect_max_backoff_secs, 300);
    assert_eq!(parsed.cicada_sync_debounce_ms, 500);
    assert!(!parsed.cicada_core_tls_insecure_skip_verify);
    assert_eq!(parsed.cicada_private_key, default_private_key());
    assert_eq!(parsed.cicada_exit_on_change, ExitOnChange::Off);
    // Lowercase names are read too (envy's rule), others ignored.
    let parsed = env(&[
      ("cicada_core_address", "https://cicada.example.com"),
      ("CICADA_SYNC_DEBOUNCE_MS", "250"),
      ("NOT_CICADA", "x"),
    ]);
    assert_eq!(
      parsed.core_address().unwrap(),
      "https://cicada.example.com"
    );
    assert_eq!(parsed.cicada_sync_debounce_ms, 250);
  }

  #[test]
  fn switches_take_the_usual_spellings() {
    let core = ("CICADA_CORE_ADDRESS", "https://cicada.example.com");
    for (raw, expected) in [
      ("true", true),
      ("TRUE", true),
      ("1", true),
      ("yes", true),
      ("On", true),
      ("false", false),
      ("0", false),
      ("no", false),
      ("off", false),
    ] {
      let parsed =
        env(&[core, ("CICADA_CORE_TLS_INSECURE_SKIP_VERIFY", raw)]);
      assert_eq!(
        parsed.cicada_core_tls_insecure_skip_verify, expected,
        "{raw}"
      );
    }
    assert!(
      parse(&[core, ("CICADA_CORE_TLS_INSECURE_SKIP_VERIFY", "2")])
        .is_err()
    );
  }

  #[test]
  fn sync_interval_parses_or_errors() {
    let core = ("CICADA_CORE_ADDRESS", "https://cicada.example.com");
    assert_eq!(
      env(&[core, ("CICADA_SYNC_INTERVAL", "5m")])
        .sync_interval()
        .unwrap(),
      Some(Duration::from_secs(300))
    );
    assert!(
      env(&[core, ("CICADA_SYNC_INTERVAL", "soon")])
        .sync_interval()
        .is_err()
    );
  }

  /// A zero interval would re-fetch every entry in a loop: it is
  /// raised to the floor, as Periphery does.
  #[test]
  fn sync_interval_is_floored() {
    let core = ("CICADA_CORE_ADDRESS", "https://cicada.example.com");
    for raw in ["0", "0s", "0m"] {
      assert_eq!(
        env(&[core, ("CICADA_SYNC_INTERVAL", raw)])
          .sync_interval()
          .unwrap(),
        Some(Duration::from_secs(1)),
        "{raw}"
      );
    }
    assert_eq!(
      env(&[core, ("CICADA_SYNC_INTERVAL", "1s")])
        .sync_interval()
        .unwrap(),
      Some(Duration::from_secs(1))
    );
  }

  /// Every `_FILE` variable wins over its plain variable, as on
  /// Periphery. The private key file is the key's own path (a
  /// `file:` key, which rotation rewrites), never read here.
  #[test]
  fn the_file_wins_over_its_plain_variable() {
    let dir = std::env::temp_dir().join(format!(
      "cicada-loader-file-vars-{}",
      std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let onboarding = dir.join("onboarding");
    std::fs::write(&onboarding, " O_from_file_O\n").unwrap();
    let recovery = dir.join("recovery");
    std::fs::write(&recovery, "R_from_file_R\n").unwrap();
    // Need not exist: generated on the first load.
    let key = dir.join("device.key");
    let core = ("CICADA_CORE_ADDRESS", "https://cicada.example.com");
    let (onboarding, recovery, key) = (
      onboarding.display().to_string(),
      recovery.display().to_string(),
      key.display().to_string(),
    );

    // Alone, a file is read.
    let mut parsed =
      env(&[core, ("CICADA_ONBOARDING_KEY_FILE", &onboarding)]);
    parsed.resolve_files().unwrap();
    assert_eq!(
      parsed.cicada_onboarding_key.as_deref(),
      Some("O_from_file_O")
    );

    // With both set, the files win.
    let mut parsed = env(&[
      core,
      ("CICADA_ONBOARDING_KEY", "O_plain_O"),
      ("CICADA_ONBOARDING_KEY_FILE", &onboarding),
      ("CICADA_RECOVERY_KEY", "R_plain_R"),
      ("CICADA_RECOVERY_KEY_FILE", &recovery),
      ("CICADA_PRIVATE_KEY", "inline-private-key"),
      ("CICADA_PRIVATE_KEY_FILE", &key),
    ]);
    parsed.resolve_files().unwrap();
    assert_eq!(
      parsed.cicada_onboarding_key.as_deref(),
      Some("O_from_file_O")
    );
    assert_eq!(
      parsed.cicada_recovery_key.as_deref(),
      Some("R_from_file_R")
    );
    assert_eq!(parsed.cicada_private_key, format!("file:{key}"));

    // Without the files, the plain variables apply.
    let mut parsed = env(&[
      core,
      ("CICADA_ONBOARDING_KEY", "O_plain_O"),
      ("CICADA_RECOVERY_KEY", "R_plain_R"),
    ]);
    parsed.resolve_files().unwrap();
    assert_eq!(
      parsed.cicada_onboarding_key.as_deref(),
      Some("O_plain_O")
    );
    assert_eq!(
      parsed.cicada_recovery_key.as_deref(),
      Some("R_plain_R")
    );
    let _ = std::fs::remove_dir_all(dir);
  }

  /// For one release, an application which ran an older loader on
  /// the default key file goes on with it (`cperiphery.key`), when
  /// no key is configured and the new default file is missing.
  #[test]
  fn the_old_default_key_file_is_taken_for_one_release() {
    let dir = std::env::temp_dir()
      .join(format!("cicada-loader-old-key-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let default = dir.join("cicada.key");
    let old = dir.join("cperiphery.key");
    let core = ("CICADA_CORE_ADDRESS", "https://cicada.example.com");
    let key = |vars: &[(&str, &str)]| {
      let mut env = env(vars);
      env.fall_back_to_the_old_default_key(&default);
      env.cicada_private_key
    };
    // Neither file: the default, generated there on the first load.
    assert_eq!(key(&[core]), default_private_key());
    // The old file alone: taken.
    std::fs::write(&old, "old key").unwrap();
    assert_eq!(key(&[core]), format!("file:{}", old.display()));
    // A key configured, even the default one by name: as configured.
    let named = format!("file:{}", default.display());
    for vars in [
      &[core, ("CICADA_PRIVATE_KEY", named.as_str())][..],
      &[core, ("CICADA_PRIVATE_KEY_FILE", "/keys/app.key")],
      &[core, ("cicada_private_key", "inline-key")],
    ] {
      assert!(!key(vars).contains("cperiphery"), "{vars:?}");
    }
    // Both files: the new default.
    std::fs::write(&default, "new key").unwrap();
    assert_eq!(key(&[core]), default_private_key());
    let _ = std::fs::remove_dir_all(dir);
  }

  #[test]
  fn file_variables_resolve_without_panicking() {
    let core = ("CICADA_CORE_ADDRESS", "https://cicada.example.com");
    // A missing file is an error naming the variable.
    let mut parsed = env(&[
      core,
      ("CICADA_RECOVERY_KEY_FILE", "/nonexistent/recovery.key"),
    ]);
    let err = parsed.resolve_files().unwrap_err().to_string();
    assert!(err.contains("CICADA_RECOVERY_KEY_FILE"), "{err}");
    // The private key file is the `file:` spec.
    let mut parsed =
      env(&[core, ("CICADA_PRIVATE_KEY_FILE", "/keys/app.key")]);
    parsed.resolve_files().unwrap();
    assert_eq!(parsed.cicada_private_key, "file:/keys/app.key");
    // Redacted debug output.
    let parsed = env(&[
      core,
      ("CICADA_ONBOARDING_KEY", "O_secret_O"),
      ("CICADA_PRIVATE_KEY", "inline-private-key"),
    ]);
    let debug = format!("{parsed:?}");
    assert!(!debug.contains("O_secret_O"));
    assert!(!debug.contains("inline-private-key"));
  }
}
