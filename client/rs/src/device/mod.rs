//! The device runtime shared by Periphery and the application
//! loader (`cicada_loader`): a device identity (its key pair and the
//! signed client), onboarding and recovery, key rotation, and the
//! supervised websocket link to Core with its pushed change events.
//! Feature `device`, which implies `sync` (the device signs with
//! the blocking [CicadaClient]) and `ws`.
//!
//! Everything hangs off a [Device] the caller owns: no process
//! globals, no config file, no signal handling. The caller builds
//! it from a [DeviceConfig] and a [Shutdown], and runs the two
//! supervisors ([rotation::supervisor] and [link::supervisor]) on
//! its own tokio runtime. The other async entry points,
//! [Device::rotation_startup], [Device::wait_for_access] and
//! [Device::wait_connected], are for tasks on that runtime too.
//! Everything else is blocking and belongs off the runtime threads
//! (a blocking pool thread, the caller's own): the blocking
//! [Link::read] / [Link::write] panic on a runtime thread.
//!
//! The key pair is the device's only credential today. Everything
//! specific to it stays in the private `access`, `onboard` and
//! `recover` modules and in [rotation]; the link and the callers
//! only ever ask for the [client](Device::client) and for
//! [access](Device::ensure_access), so another credential (a
//! platform issued workload token) can be added behind those
//! without touching them.

mod access;
#[cfg(test)]
mod core_tests;
pub mod link;
mod onboard;
mod recover;
mod report;
pub mod rotation;
mod shutdown;

use std::{
  sync::{Arc, Once, RwLock},
  time::Duration,
};

use mogh_error::anyhow::{self, Context as _};
use mogh_pki::{PkiKind, RotatableKeyPair, WrongKeyAlgorithm};

pub use access::{core_unreachable, device_refused};
pub use link::{Link, LinkHooks};
pub use rotation::MaxAge;
pub use shutdown::Shutdown;

use crate::{
  entities::ClientType,
  entities::config::{
    MAX_DURATION_SECS, empty_or_redacted, periphery::PeripheryConfig,
    redact_unless_file, sanitize_address,
  },
  sync::CicadaClient,
};

/// What a device needs to reach Core and identify itself. Raw
/// strings, like the periphery config it mirrors: [Device::new]
/// parses them, so a bad value is an error the caller reports
/// rather than a panic.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceConfig {
  /// Address of Core, `http(s)://` or `ws(s)://` (see
  /// [crate::http_address]). Required. Requests are signed for its
  /// host, so it has to be an address Core is configured with: its
  /// `host`, or one of its `extra_hosts`.
  pub address: String,
  /// Skip TLS certificate verification of Core (self-signed
  /// certificates). Testing only: Core is then not authenticated
  /// at all. The request signature only authenticates this device
  /// to Core, so a man-in-the-middle can read and forge responses,
  /// pushes and request bodies. For a self-signed or private CA
  /// Core, trust its CA instead. Default: `false`.
  pub tls_insecure_skip_verify: bool,
  /// Seconds to wait for a connection to Core: at least 1 (0 is
  /// refused, it would time every connection out at once), at most
  /// [MAX_DURATION_SECS]. Default: `5`.
  pub connect_timeout_secs: u64,
  /// Seconds to wait for a Core response, within the same bounds.
  /// Default: `10`.
  pub request_timeout_secs: u64,
  /// The private key (Ed25519): raw / der / pem, or
  /// `file:/path/to/key`, generated when the file does not exist.
  /// Only a `file:` key can rotate. Default:
  /// `file:/etc/cicada/keys/cperiphery.key`.
  pub private_key: String,
  /// The onboarding key to register the device with when Core does
  /// not know it. Default: none.
  pub onboarding_key: Option<String>,
  /// A platform token to register with instead: the pod's service
  /// account token (Kubernetes), a CI job's, accepted by a trusted
  /// issuer rule an onboarding key is bound to on Core. The token
  /// itself, or `file:<path>`, read at every onboarding (a
  /// projected token is rotated by its platform). One of
  /// `onboarding_key` and `onboarding_token`. Default: none.
  pub onboarding_token: Option<String>,
  /// A single-use recovery key, for when Core refuses the device
  /// key (expired, or replaced). Default: none.
  pub recovery_key: Option<String>,
  /// The device name to onboard as. Only used during onboarding.
  pub device_name: String,
  /// The source ip whitelist to onboard with (CIDR ranges / bare
  /// ips). Empty inherits the onboarding key's. Default: none.
  pub device_cidr_whitelist: Vec<String>,
  /// Rotate the device key once it is this old (`30d`, `12h`, see
  /// [crate::entities::config::parse_duration]); at least `60s`.
  /// Empty disables scheduled rotation (the key still rotates on
  /// Core's request, and before it expires under a max age).
  pub key_rotation_interval: String,
  /// Treat the websocket as dead after this long without any
  /// inbound frame. Core pings every
  /// [PING_INTERVAL](crate::api::ws::PING_INTERVAL); anything below
  /// two of those plus 5s (45s) reads as a typo and is raised to
  /// it. Default: `50`.
  pub ws_silence_timeout_secs: u64,
  /// The longest wait between websocket reconnection attempts.
  /// Default: `300`.
  pub ws_reconnect_max_backoff_secs: u64,
  /// The agent reported in the websocket Hello: `None` is
  /// Periphery, `cicada_loader` the application loader.
  pub agent: Option<String>,
  /// The agent's version reported in the Hello. Default: this
  /// crate's version; Periphery sets its own.
  pub version: String,
}

impl Default for DeviceConfig {
  fn default() -> Self {
    DeviceConfig {
      address: String::new(),
      tls_insecure_skip_verify: false,
      connect_timeout_secs: 5,
      request_timeout_secs: 10,
      private_key: String::from(
        "file:/etc/cicada/keys/cperiphery.key",
      ),
      onboarding_key: None,
      onboarding_token: None,
      recovery_key: None,
      device_name: String::new(),
      device_cidr_whitelist: Vec::new(),
      key_rotation_interval: String::new(),
      ws_silence_timeout_secs: 50,
      ws_reconnect_max_backoff_secs: 300,
      agent: None,
      version: env!("CARGO_PKG_VERSION").to_string(),
    }
  }
}

/// Every field is mapped by name, with no `..` fallback: a new
/// [DeviceConfig] field fails to compile here until Periphery's
/// config carries it.
impl From<&PeripheryConfig> for DeviceConfig {
  fn from(config: &PeripheryConfig) -> Self {
    DeviceConfig {
      address: config.address.clone(),
      tls_insecure_skip_verify: config.tls_insecure_skip_verify,
      connect_timeout_secs: config.connect_timeout_secs,
      request_timeout_secs: config.request_timeout_secs,
      private_key: config.private_key.clone(),
      onboarding_key: config.onboarding_key.clone(),
      onboarding_token: config.onboarding_token.clone(),
      recovery_key: config.recovery_key.clone(),
      device_name: config.device_name.clone(),
      device_cidr_whitelist: config.device_cidr_whitelist.clone(),
      key_rotation_interval: config.key_rotation_interval.clone(),
      ws_silence_timeout_secs: config.ws_silence_timeout_secs,
      ws_reconnect_max_backoff_secs: config
        .ws_reconnect_max_backoff_secs,
      // Periphery is the agent without a name.
      agent: None,
      // This crate's version; Periphery sets its own.
      version: env!("CARGO_PKG_VERSION").to_string(),
    }
  }
}

/// Secrets never reach a log: only a `file:` key spec is shown, and
/// an address without the credentials it should not have.
impl std::fmt::Debug for DeviceConfig {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("DeviceConfig")
      .field("address", &sanitize_address(&self.address))
      .field(
        "tls_insecure_skip_verify",
        &self.tls_insecure_skip_verify,
      )
      .field("connect_timeout_secs", &self.connect_timeout_secs)
      .field("request_timeout_secs", &self.request_timeout_secs)
      .field("private_key", &redact_unless_file(&self.private_key))
      .field(
        "onboarding_key",
        &self.onboarding_key.as_deref().map(empty_or_redacted),
      )
      .field(
        "recovery_key",
        &self.recovery_key.as_deref().map(empty_or_redacted),
      )
      .field("device_name", &self.device_name)
      .field("device_cidr_whitelist", &self.device_cidr_whitelist)
      .field("key_rotation_interval", &self.key_rotation_interval)
      .field("ws_silence_timeout_secs", &self.ws_silence_timeout_secs)
      .field(
        "ws_reconnect_max_backoff_secs",
        &self.ws_reconnect_max_backoff_secs,
      )
      .field("agent", &self.agent)
      .field("version", &self.version)
      .finish()
  }
}

/// A device: its key pair, the signed client, and the state of its
/// rotation and websocket link. Built once per process (or per
/// test) and shared as an `Arc`.
pub struct Device {
  config: DeviceConfig,
  keys: RotatableKeyPair,
  rotation_interval: Option<Duration>,
  /// The process shutdown: rotation stops at its checkpoints,
  /// [Device::wait_connected] and access waits end.
  shutdown: Shutdown,
  /// The signed client, built on first use and swapped for one
  /// signing with the new key by a rotation or a recovery. Callers
  /// take the current one per request.
  client: RwLock<Option<Arc<CicadaClient>>>,
  rotation: rotation::RotationState,
  access: access::AccessState,
  recovery_warned: Once,
  link: Link,
}

impl Device {
  /// Parses the config: the key spec (a `file:` key is generated
  /// when missing), the rotation interval and the address. No
  /// network. Errors instead of panicking, so a library can surface
  /// a bad environment through its `Result`.
  ///
  /// A key which is no Ed25519 key is an error, also in a key file:
  /// an existing key file is never replaced, whatever it holds may
  /// be the identity something is registered under.
  pub fn new(
    config: DeviceConfig,
    shutdown: Shutdown,
  ) -> anyhow::Result<Device> {
    validate_address(&config.address)?;
    validate_timeout(
      "connect_timeout_secs (CICADA_CONNECT_TIMEOUT_SECS)",
      config.connect_timeout_secs,
    )?;
    validate_timeout(
      "request_timeout_secs (CICADA_REQUEST_TIMEOUT_SECS)",
      config.request_timeout_secs,
    )?;
    refuse_path_like_key(
      config.onboarding_key.as_deref(),
      "onboarding_key (CICADA_ONBOARDING_KEY)",
      "CICADA_ONBOARDING_KEY_FILE",
    )?;
    refuse_path_like_key(
      config.recovery_key.as_deref(),
      "recovery_key (CICADA_RECOVERY_KEY)",
      "CICADA_RECOVERY_KEY_FILE",
    )?;
    // A `file:` token is read at each onboarding; a bare path would
    // be sent as the token.
    refuse_path_like_key(
      config
        .onboarding_token
        .as_deref()
        .filter(|token| !token.trim_start().starts_with("file:")),
      "onboarding_token (CICADA_ONBOARDING_TOKEN)",
      "CICADA_ONBOARDING_TOKEN_FILE (or as file:<path>)",
    )?;
    let set = |value: &Option<String>| {
      value
        .as_deref()
        .is_some_and(|value| !value.trim().is_empty())
    };
    if set(&config.onboarding_key) && set(&config.onboarding_token) {
      anyhow::bail!(
        "Both onboarding_key (CICADA_ONBOARDING_KEY) and onboarding_token (CICADA_ONBOARDING_TOKEN) are set: a device onboards with one of them, remove the other"
      );
    }
    let keys = load_keys(&config.private_key)
      .context("Invalid private_key (CICADA_PRIVATE_KEY)")?;
    // A key file which was not there is generated by this load: a
    // key Core can't know.
    let new_key = keys.generated();
    let rotation_interval =
      rotation::interval(&config.key_rotation_interval)?;
    let link =
      Link::new(Duration::from_secs(config.request_timeout_secs));
    let device = Device {
      keys,
      rotation_interval,
      shutdown,
      client: RwLock::new(None),
      rotation: rotation::RotationState::default(),
      access: access::AccessState::default(),
      recovery_warned: Once::new(),
      link,
      config,
    };
    if new_key {
      device.key_is_new();
    }
    Ok(device)
  }

  /// The device's key pair. For reporting (the public key at
  /// startup); the rotation owns its changes.
  pub fn keys(&self) -> &RotatableKeyPair {
    &self.keys
  }

  /// Whether the key file still holds the key this device signs
  /// with (always, for a key which is no file). Not anymore once
  /// the file was replaced or removed behind the device: who keeps
  /// a device across attempts (the loader, while its first load
  /// fails) makes a new one then, as a start would.
  pub fn key_file_is_current(&self) -> bool {
    let Some(path) = self.keys.path() else {
      return true;
    };
    mogh_pki::EncodedKeyPair::from_file(PkiKind::Signature, path)
      .is_ok_and(|on_disk| on_disk.public == self.keys.load().public)
  }

  /// The websocket link to Core, live once [link::supervisor] runs.
  pub fn link(&self) -> &Link {
    &self.link
  }

  /// The signed http client, built on the first call. Nothing is
  /// requested from Core for it.
  pub fn client(&self) -> anyhow::Result<Arc<CicadaClient>> {
    if let Some(client) = self.current_client() {
      return Ok(client);
    }
    let cicada = CicadaClient::builder(
      &self.config.address,
      ClientType::Device,
      &self.keys.load().private,
    )
    .reqwest(self.reqwest_client()?)
    .build()
    .context("Failed to build Cicada client")?;
    // A concurrent initializer may have won, in which case this
    // client is simply dropped in favor of the stored one.
    let mut slot =
      self.client.write().unwrap_or_else(|e| e.into_inner());
    Ok(match &*slot {
      Some(stored) => stored.clone(),
      None => {
        let cicada = Arc::new(cicada);
        *slot = Some(cicada.clone());
        cicada
      }
    })
  }

  fn current_client(&self) -> Option<Arc<CicadaClient>> {
    self
      .client
      .read()
      .unwrap_or_else(|e| e.into_inner())
      .clone()
  }

  /// Replaces the client: from here every http request (and the
  /// next websocket upgrade) signs with the new client's key.
  pub(crate) fn swap_client(
    &self,
    client: CicadaClient,
  ) -> Arc<CicadaClient> {
    let client = Arc::new(client);
    *self.client.write().unwrap_or_else(|e| e.into_inner()) =
      Some(client.clone());
    // Whoever was told by Core that the key before is refused is
    // not told so about this one.
    self.access_changed();
    client
  }

  /// The http client every request that is not tunneled over the
  /// websocket uses: onboarding, recovery, rotation, and plain http
  /// reads. Bounded by the
  /// configured timeouts (nothing may hang a supervisor or a
  /// caller's thread) and honoring `tls_insecure_skip_verify`,
  /// so that a self-signed Core can be onboarded against.
  ///
  /// Idle connections are dropped after 20s, before Core closes
  /// them: Core closes an idle kept-alive http/1 connection after
  /// 30s (its header read timeout, mogh_server 2.1), and a request
  /// sent on one just as it closes fails.
  pub(crate) fn reqwest_client(
    &self,
  ) -> anyhow::Result<crate::reqwest::blocking::Client> {
    crate::reqwest::blocking::Client::builder()
      // A signed request is made for one host and path: whatever
      // redirects it gets the request (its body with it), and
      // Core's answer is not the one to a redirected request.
      .redirect(crate::reqwest::redirect::Policy::none())
      .pool_idle_timeout(Duration::from_secs(20))
      .connect_timeout(Duration::from_secs(
        self.config.connect_timeout_secs,
      ))
      .timeout(Duration::from_secs(self.config.request_timeout_secs))
      .danger_accept_invalid_certs(
        self.config.tls_insecure_skip_verify,
      )
      .build()
      .context("Failed to build reqwest client")
  }

  /// Resolves once the link is connected. Errors on shutdown.
  pub async fn wait_connected(&self) -> anyhow::Result<()> {
    let mut connected = self.link.subscribe();
    loop {
      if *connected.borrow() {
        return Ok(());
      }
      if self.shutdown.is_triggered() {
        return Err(anyhow::anyhow!(
          "Shutdown requested during startup"
        ));
      }
      tokio::select! {
        _ = connected.changed() => {}
        _ = tokio::time::sleep(Duration::from_millis(250)) => {}
      }
    }
  }
}

/// Installs aws-lc-rs as the process-wide rustls crypto provider,
/// for a binary which owns its process (Periphery, for its other
/// TLS clients). Nothing here needs one: the websocket connector and
/// reqwest take theirs per connection (the installed one, else
/// aws-lc-rs). A library embedding the device runtime (the loader)
/// never calls it, leaving that choice to its host: rustls takes one
/// provider per process, once. A no-op when one is installed.
pub fn install_crypto_provider() {
  let _ =
    rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// The device key pair of a `private_key` spec, an Ed25519 pair.
///
/// An X25519 key (what device keys were while requests were signed
/// with a Noise message) is refused saying what to do. mogh_pki
/// names the file holding it, the key file or a file of a rotation
/// beside it (`<key>.next`, `<key>.old`, which would fail every
/// later rotation), and leaves every file as it is: nothing is
/// generated in place of a key file which holds the wrong key.
fn load_keys(private_key: &str) -> anyhow::Result<RotatableKeyPair> {
  RotatableKeyPair::from_private_key_spec(
    PkiKind::Signature,
    private_key,
  )
  .map_err(|e| {
    if !e.is::<WrongKeyAlgorithm>() {
      return e;
    }
    e.context(
      "Device keys are Ed25519 keys, not X25519 keys: configure a new key, or (a `file:` key) move the key file away to have one generated. The device then needs a recovery key, or to onboard anew",
    )
  })
}

/// Rejects an onboarding or recovery key (`setting`) which reads as
/// the path of a key file ([mogh_pki::looks_like_a_path]): taken as
/// the key it would be raw key bytes, which Core refuses, with no
/// word of the path. Its file is given as `file_variable` (read as a
/// file, unlike the plain one). The error never repeats the value.
fn refuse_path_like_key(
  key: Option<&str>,
  setting: &str,
  file_variable: &str,
) -> anyhow::Result<()> {
  if key.is_some_and(mogh_pki::looks_like_a_path) {
    anyhow::bail!(
      "Invalid {setting}: it looks like a file path, which would be taken for the key itself. To read the key from a file, give its path as {file_variable}"
    );
  }
  Ok(())
}

/// Rejects a timeout of the config (`setting`, in seconds) which
/// would fail every connection or request: 0 (which many tools read
/// as "no timeout") times each one out at once, with errors that
/// read like Core being down and name no setting. One past
/// [MAX_DURATION_SECS] is refused too: callers multiply it (a
/// shutdown budget of twice the request timeout).
fn validate_timeout(setting: &str, secs: u64) -> anyhow::Result<()> {
  if secs == 0 {
    anyhow::bail!(
      "Invalid {setting}: 0 would time out every connection or request to Core at once. It is a timeout in seconds, at least 1"
    );
  }
  if secs > MAX_DURATION_SECS {
    anyhow::bail!(
      "Invalid {setting}: {secs} is longer than the {MAX_DURATION_SECS} seconds a duration may be"
    );
  }
  Ok(())
}

/// Rejects an `address` that can never connect (empty,
/// unsupported scheme, no host), so startup fails with a clear
/// error instead of the websocket supervisor retrying it forever.
/// Applies the client's normalization first (the one every request
/// and the websocket url go through): `ws(s)://` is accepted, a
/// scheme in any case, and a bare `host[:port]` defaults to
/// `https://`.
pub(crate) fn validate_address(address: &str) -> anyhow::Result<()> {
  let address = address.trim();
  if address.is_empty() {
    anyhow::bail!(
      "address is not configured (set `address` in the config, or CICADA_ADDRESS)"
    );
  }
  let normalized = crate::http_address(address);
  // An address may carry credentials, which no error repeats.
  let shown = if address.contains('@') {
    String::from("address")
  } else {
    format!("address '{address}'")
  };
  let url = crate::reqwest::Url::parse(&normalized)
    .with_context(|| format!("Invalid {shown}"))?;
  if !matches!(url.scheme(), "http" | "https") {
    anyhow::bail!(
      "Invalid {shown}: must start with http://, https://, ws:// or wss://"
    );
  }
  if url.host_str().is_none_or(str::is_empty) {
    anyhow::bail!("Invalid {shown}: missing host");
  }
  // They would go out as basic auth on the http requests only (see
  // request.rs `signed_host`): not supported for a device.
  if !url.username().is_empty() || url.password().is_some() {
    anyhow::bail!(
      "Invalid {shown}: it carries credentials (user:password@), which a signed request can't be sent with"
    );
  }
  // Every request path is appended to the address.
  if url.query().is_some() || url.fragment().is_some() {
    anyhow::bail!(
      "Invalid {shown}: an address has no query (?) or fragment (#)"
    );
  }
  // Requests are signed for the host: one Core could never be
  // configured with is refused here, not by every request.
  crate::url_host(&normalized)
    .with_context(|| format!("Invalid {shown}"))?;
  Ok(())
}

/// Devices for the tests of this module: no network is needed to
/// build one, and a Core that is not listening makes every request
/// fail at once.
#[cfg(test)]
pub(crate) mod testing {
  use std::{
    cell::RefCell,
    path::{Path, PathBuf},
  };

  use mogh_pki::{EncodedKeyPair, PkiKind};

  use super::{Device, DeviceConfig, Shutdown};

  /// A fresh key pair.
  pub(crate) fn generate() -> EncodedKeyPair {
    EncodedKeyPair::generate(PkiKind::Signature).unwrap()
  }

  /// An address nothing listens on: requests are refused at once.
  /// A port no test can be handed for its own server (one just
  /// released could be, while a test still takes it for closed).
  pub(crate) fn unreachable_core() -> String {
    String::from("http://127.0.0.1:1")
  }

  /// `<dir>/device.key` in a fresh, empty directory unique to
  /// `name` (and this process). [TestDirs] removes the directory when
  /// the thread that uses this function stops. Use this function on
  /// the thread of the test.
  pub(crate) fn temp_key_path(name: &str) -> PathBuf {
    let dir = temp_root().join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    TEST_DIRS.with(|dirs| dirs.0.borrow_mut().push(dir.clone()));
    dir.join("device.key")
  }

  /// The directories that [temp_key_path] made on one thread. Each
  /// test starts on a new thread, and this value drops when that
  /// thread stops, also when the test stops with a panic. Then it
  /// removes these directories. It also removes the directory of this
  /// process and `cicada-device-tests` if they are empty.
  struct TestDirs(RefCell<Vec<PathBuf>>);

  impl Drop for TestDirs {
    fn drop(&mut self) {
      for dir in self.0.get_mut().drain(..) {
        let _ = std::fs::remove_dir_all(dir);
      }
      // Only an empty directory goes: the tests on the other threads,
      // and the other test processes, keep theirs.
      let root = temp_root();
      let _ = std::fs::remove_dir(root);
      if let Some(all) = root.parent() {
        let _ = std::fs::remove_dir(all);
      }
    }
  }

  thread_local! {
    static TEST_DIRS: TestDirs =
      const { TestDirs(RefCell::new(Vec::new())) };
  }

  /// Where this test process keeps its key files:
  /// `cicada-device-tests/<pid>` in the temp directory. A test
  /// process has nothing to tidy up in when it ends, so the first
  /// call removes what processes which are gone left there.
  fn temp_root() -> &'static Path {
    static ROOT: std::sync::LazyLock<PathBuf> =
      std::sync::LazyLock::new(|| {
        let all = std::env::temp_dir().join("cicada-device-tests");
        for left in
          std::fs::read_dir(&all).into_iter().flatten().flatten()
        {
          let gone = cfg!(target_os = "linux")
            && left
              .file_name()
              .to_str()
              .and_then(|pid| pid.parse::<u32>().ok())
              .is_some_and(|pid| {
                !Path::new(&format!("/proc/{pid}")).exists()
              });
          if gone {
            let _ = std::fs::remove_dir_all(left.path());
          }
        }
        all.join(std::process::id().to_string())
      });
    &ROOT
  }

  /// `<key>.next` / `<key>.old`, the rotation's checkpoints.
  pub(crate) fn sibling(key: &Path, suffix: &str) -> PathBuf {
    PathBuf::from(format!("{}{suffix}", key.display()))
  }

  /// A device on `private_key` (a spec: inline, or `file:`)
  /// reaching `address`.
  pub(crate) fn device(
    address: &str,
    private_key: String,
    recovery_key: Option<&str>,
  ) -> Device {
    device_with(address, private_key, recovery_key, None)
  }

  /// [device], named `test-device`, with an onboarding key.
  ///
  /// A key file is written before the device starts: the device has
  /// a key of its own, where one generated at its start is a key
  /// Core can't know (which a device asks nothing about).
  pub(crate) fn device_with(
    address: &str,
    private_key: String,
    recovery_key: Option<&str>,
    onboarding_key: Option<&str>,
  ) -> Device {
    if let Some(path) = mogh_pki::key_spec_path(&private_key).unwrap()
      && !path.exists()
    {
      generate().private.write_pem_sync(path).unwrap();
    }
    Device::new(
      DeviceConfig {
        address: address.to_string(),
        private_key,
        recovery_key: recovery_key.map(String::from),
        onboarding_key: onboarding_key.map(String::from),
        device_name: String::from("test-device"),
        // Short: the tests wait these out against a Core which is
        // not listening.
        connect_timeout_secs: 2,
        request_timeout_secs: 2,
        ..DeviceConfig::default()
      },
      Shutdown::new(),
    )
    .unwrap()
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn address_validates() {
    for ok in [
      "http://localhost:9120",
      "https://cicada.example.com",
      "https://cicada.example.com/",
      "http://[::1]:9120",
      " https://cicada.example.com ",
      "ws://localhost:9120",
      "wss://cicada.example.com",
      "cicada.example.com",
      "localhost:9120",
      "[::1]:9120",
      // Any case: the stored address is lowercased, so these
      // connect too.
      "HTTPS://cicada.example.com",
      "WSS://cicada.example.com",
    ] {
      assert!(validate_address(ok).is_ok(), "{ok}");
    }
    for bad in [
      "",
      "   ",
      "ftp://cicada.example.com",
      "http://",
      "http://exa mple.com",
      // Nothing a request could be signed for.
      "https://*.example.com",
      "https://cicada.example.com?x=1",
      "https://cicada.example.com/#top",
    ] {
      assert!(validate_address(bad).is_err(), "{bad}");
    }
    // Credentials would go out as basic auth on the http requests
    // only: refused, and never repeated.
    for bad in [
      "https://user:hunter2@cicada.example.com",
      "user:hunter2@cicada.example.com",
      "https://user:hunter2@",
    ] {
      let e = validate_address(bad).unwrap_err();
      let e = format!("{e:#}");
      assert!(!e.contains("hunter2"), "{e}");
    }
  }

  /// The two default sets must not drift: a periphery with an
  /// empty config and a device built from the defaults are the
  /// same device.
  #[test]
  fn defaults_match_the_periphery_config() {
    let from_periphery =
      DeviceConfig::from(&PeripheryConfig::default());
    let defaults = DeviceConfig::default();
    assert_eq!(from_periphery.private_key, defaults.private_key);
    assert_eq!(
      from_periphery.connect_timeout_secs,
      defaults.connect_timeout_secs
    );
    assert_eq!(
      from_periphery.request_timeout_secs,
      defaults.request_timeout_secs
    );
    assert_eq!(
      from_periphery.ws_silence_timeout_secs,
      defaults.ws_silence_timeout_secs
    );
    assert_eq!(
      from_periphery.ws_reconnect_max_backoff_secs,
      defaults.ws_reconnect_max_backoff_secs
    );
    assert_eq!(
      from_periphery.tls_insecure_skip_verify,
      defaults.tls_insecure_skip_verify
    );
    assert_eq!(
      from_periphery.key_rotation_interval,
      defaults.key_rotation_interval
    );
  }

  /// Every periphery setting reaches the device, not just the
  /// defaults: a field the mapping forgot would silently fall back.
  #[test]
  fn every_periphery_setting_reaches_the_device() {
    let periphery = PeripheryConfig {
      address: "https://core.example.com".into(),
      tls_insecure_skip_verify: true,
      connect_timeout_secs: 7,
      request_timeout_secs: 13,
      private_key: "file:/keys/test.key".into(),
      onboarding_key: Some("O_onboard_O".into()),
      onboarding_token: Some(
        "file:/var/run/secrets/cicada/token".into(),
      ),
      recovery_key: Some("R_recover_R".into()),
      device_name: "device-1".into(),
      device_cidr_whitelist: vec!["10.0.0.0/8".into()],
      key_rotation_interval: "30d".into(),
      ws_silence_timeout_secs: 90,
      ws_reconnect_max_backoff_secs: 60,
      ..PeripheryConfig::default()
    };
    let DeviceConfig {
      address,
      tls_insecure_skip_verify,
      connect_timeout_secs,
      request_timeout_secs,
      private_key,
      onboarding_key,
      onboarding_token,
      recovery_key,
      device_name,
      device_cidr_whitelist,
      key_rotation_interval,
      ws_silence_timeout_secs,
      ws_reconnect_max_backoff_secs,
      agent,
      version,
    } = DeviceConfig::from(&periphery);
    assert_eq!(address, "https://core.example.com");
    assert!(tls_insecure_skip_verify);
    assert_eq!(connect_timeout_secs, 7);
    assert_eq!(request_timeout_secs, 13);
    assert_eq!(private_key, "file:/keys/test.key");
    assert_eq!(onboarding_key.as_deref(), Some("O_onboard_O"));
    assert_eq!(
      onboarding_token.as_deref(),
      Some("file:/var/run/secrets/cicada/token")
    );
    assert_eq!(recovery_key.as_deref(), Some("R_recover_R"));
    assert_eq!(device_name, "device-1");
    assert_eq!(device_cidr_whitelist, ["10.0.0.0/8"]);
    assert_eq!(key_rotation_interval, "30d");
    assert_eq!(ws_silence_timeout_secs, 90);
    assert_eq!(ws_reconnect_max_backoff_secs, 60);
    assert_eq!(agent, None);
    assert_eq!(version, env!("CARGO_PKG_VERSION"));
  }

  fn generated_key() -> String {
    mogh_pki::EncodedKeyPair::generate(PkiKind::Signature)
      .unwrap()
      .private
      .into_inner()
  }

  /// A device onboards with an onboarding key or a platform token,
  /// not both; a bare path given as the token would be sent as it
  /// is (`file:<path>` reads the file).
  #[test]
  fn one_onboarding_credential_at_a_time() {
    let ok = DeviceConfig {
      address: "http://localhost:9120".into(),
      private_key: generated_key(),
      onboarding_token: Some(
        "file:/var/run/secrets/cicada/token".into(),
      ),
      ..DeviceConfig::default()
    };
    assert!(Device::new(ok.clone(), Shutdown::new()).is_ok());
    let refused = |config: DeviceConfig| match Device::new(
      config,
      Shutdown::new(),
    ) {
      Ok(_) => panic!("the configuration was accepted"),
      Err(e) => e,
    };
    let e = refused(DeviceConfig {
      onboarding_key: Some("O_key_O".into()),
      ..ok.clone()
    });
    assert!(e.to_string().contains("one of them"), "{e:#}");
    let e = refused(DeviceConfig {
      onboarding_token: Some("/var/run/secrets/cicada/token".into()),
      ..ok
    });
    assert!(
      e.to_string()
        .contains("onboarding_token (CICADA_ONBOARDING_TOKEN)"),
      "{e:#}"
    );
  }

  #[test]
  fn new_errors_on_a_bad_environment() {
    let ok = DeviceConfig {
      address: "http://localhost:9120".into(),
      private_key: generated_key(),
      ..DeviceConfig::default()
    };
    assert!(Device::new(ok.clone(), Shutdown::new()).is_ok());
    // Missing address.
    let err = Device::new(
      DeviceConfig {
        address: String::new(),
        ..ok.clone()
      },
      Shutdown::new(),
    )
    .err()
    .unwrap()
    .to_string();
    assert!(err.contains("address"), "{err}");
    // Malformed key spec: neither pkcs8 nor exactly 32 raw bytes
    // (mogh_pki 4 refuses a shorter raw value as well).
    let err = Device::new(
      DeviceConfig {
        private_key: "not a key, and far too long to be raw bytes"
          .into(),
        ..ok.clone()
      },
      Shutdown::new(),
    )
    .err()
    .unwrap()
    .to_string();
    assert!(err.contains("private_key"), "{err}");
    // A path without `file:` (or with it misspelled) is short enough
    // for a raw key: it would be the key itself, one anybody can
    // derive from where key files usually are.
    // (` file:/config/...` with a space before is a `file:` spec:
    // mogh_pki trims the spec before it looks for `file:`.)
    for private_key in [
      "/config/keys/cperiphery.key",
      "/etc/cicada/keys/cperiphery.key",
      "File:/config/keys/cperiphery.key",
    ] {
      let err = Device::new(
        DeviceConfig {
          private_key: private_key.into(),
          ..ok.clone()
        },
        Shutdown::new(),
      )
      .err()
      .unwrap_or_else(|| {
        panic!("{private_key:?} was taken as a key")
      });
      let err = format!("{err:#}");
      assert!(err.contains("private_key"), "{err}");
      assert!(err.contains("looks like a file path"), "{err}");
    }
    // Malformed rotation interval.
    let err = Device::new(
      DeviceConfig {
        key_rotation_interval: "soon".into(),
        ..ok.clone()
      },
      Shutdown::new(),
    )
    .err()
    .unwrap()
    .to_string();
    assert!(err.contains("key_rotation_interval"), "{err}");
    // An onboarding or recovery key which reads as a path (it would
    // be taken for the key): naming the _FILE variable to use,
    // never the value. Their usual forms are taken.
    for (onboarding, recovery, setting) in [
      (
        Some("/run/secrets/onboarding"),
        None,
        "CICADA_ONBOARDING_KEY_FILE",
      ),
      (
        None,
        Some("file:/run/secrets/recovery"),
        "CICADA_RECOVERY_KEY_FILE",
      ),
      (None, Some("./recovery.key"), "CICADA_RECOVERY_KEY_FILE"),
    ] {
      let err = Device::new(
        DeviceConfig {
          onboarding_key: onboarding.map(String::from),
          recovery_key: recovery.map(String::from),
          ..ok.clone()
        },
        Shutdown::new(),
      )
      .err()
      .unwrap_or_else(|| panic!("{setting} took a path"));
      let err = format!("{err:#}");
      assert!(err.contains(setting), "{err}");
      assert!(!err.contains("/run/secrets"), "{err}");
    }
    assert!(
      Device::new(
        DeviceConfig {
          onboarding_key: Some(
            "O_0123456789012345678901234567_O".into()
          ),
          recovery_key: Some(
            "R_0123456789012345678901234567_R".into()
          ),
          ..ok.clone()
        },
        Shutdown::new(),
      )
      .is_ok()
    );
    // A timeout of 0 (every connection or request would time out at
    // once) or past the longest duration, naming the setting.
    for (connect, request, setting) in [
      (0, 10, "CICADA_CONNECT_TIMEOUT_SECS"),
      (5, 0, "CICADA_REQUEST_TIMEOUT_SECS"),
      (u64::MAX, 10, "CICADA_CONNECT_TIMEOUT_SECS"),
      (5, MAX_DURATION_SECS + 1, "CICADA_REQUEST_TIMEOUT_SECS"),
    ] {
      let err = Device::new(
        DeviceConfig {
          connect_timeout_secs: connect,
          request_timeout_secs: request,
          ..ok.clone()
        },
        Shutdown::new(),
      )
      .err()
      .unwrap_or_else(|| panic!("{connect} / {request} were taken"))
      .to_string();
      assert!(err.contains(setting), "{err}");
    }
    assert!(
      Device::new(
        DeviceConfig {
          connect_timeout_secs: 1,
          request_timeout_secs: MAX_DURATION_SECS,
          ..ok
        },
        Shutdown::new(),
      )
      .is_ok()
    );
  }

  /// An X25519 key is no device key. It is refused saying what to
  /// do, and nothing is moved or replaced: not the key file, nor
  /// what a rotation left beside it.
  #[test]
  fn an_x25519_key_is_refused_and_left_alone() {
    use mogh_pki::{EncodedKeyPair, Pkcs8PrivateKey};

    use super::testing::{sibling, temp_key_path};

    let key = temp_key_path("x25519-key-file");
    let x25519 = |path: &std::path::Path| {
      let keys = EncodedKeyPair::generate(PkiKind::Mutual).unwrap();
      keys.private.write_pem_sync(path).unwrap();
      keys
    };
    let config = DeviceConfig {
      address: "http://localhost:9120".into(),
      private_key: format!("file:{}", key.display()),
      ..DeviceConfig::default()
    };
    let refused = |config: &DeviceConfig| {
      let e = Device::new(config.clone(), Shutdown::new())
        .err()
        .expect("refused");
      format!("{e:#}")
    };

    // The key file: an error naming it, and the file as it was.
    let old = x25519(&key);
    let err = refused(&config);
    assert!(err.contains("private_key"), "{err}");
    assert!(err.contains("X25519"), "{err}");
    assert!(err.contains(&key.display().to_string()), "{err}");
    assert!(err.contains("move the key file away"), "{err}");
    assert!(
      Pkcs8PrivateKey::from_file(PkiKind::Mutual, &key).unwrap()
        == old.private
    );
    assert!(!sibling(&key, ".x25519").exists());

    // Moved away, a new Ed25519 key is generated in its place.
    std::fs::rename(&key, sibling(&key, ".moved")).unwrap();
    let live = Device::new(config.clone(), Shutdown::new())
      .unwrap()
      .keys()
      .load()
      .clone();
    assert!(live.public.as_str().starts_with("MCowBQYDK2VwAyEA"));

    // What a rotation of the old key left beside it would fail
    // every rotation of the new one: refused too, and left alone.
    for suffix in [".next", ".old"] {
      let left = x25519(&sibling(&key, suffix));
      let err = refused(&config);
      assert!(err.contains("left by a rotation"), "{suffix}: {err}");
      assert!(
        Pkcs8PrivateKey::from_file(
          PkiKind::Mutual,
          sibling(&key, suffix)
        )
        .unwrap()
          == left.private
      );
      std::fs::remove_file(sibling(&key, suffix)).unwrap();
    }
    assert_eq!(
      Device::new(config.clone(), Shutdown::new())
        .unwrap()
        .keys()
        .load()
        .public,
      live.public
    );

    // An inline X25519 key says what to configure instead.
    let err = refused(&DeviceConfig {
      private_key: old.private.as_str().to_string(),
      ..config
    });
    assert!(err.contains("private_key"), "{err}");
    assert!(err.contains("X25519"), "{err}");
    assert!(err.contains("Ed25519"), "{err}");
    assert!(!err.contains(old.private.as_str()), "{err}");
  }

  #[test]
  fn debug_redacts_secrets() {
    let config = DeviceConfig {
      private_key: "inline-private-key".into(),
      onboarding_key: Some("O_secret_O".into()),
      recovery_key: Some("R_secret_R".into()),
      ..DeviceConfig::default()
    };
    let debug = format!("{config:?}");
    assert!(!debug.contains("inline-private-key"));
    assert!(!debug.contains("O_secret_O"));
    assert!(!debug.contains("R_secret_R"));
    let file = DeviceConfig::default();
    assert!(format!("{file:?}").contains("file:/etc/cicada/keys"));
  }
}
