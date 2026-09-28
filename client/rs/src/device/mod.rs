//! The device runtime shared by Periphery and the application
//! loader (`cicada_loader`): a device identity (its key pair and the
//! signed client), onboarding and recovery, key rotation, and the
//! supervised websocket link to Core with its pushed change events.
//! Feature `device`, which implies `blocking` and `ws`.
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
pub mod link;
mod onboard;
mod recover;
pub mod rotation;
mod shutdown;

use std::{
  sync::{Arc, Once, RwLock},
  time::Duration,
};

use mogh_error::anyhow::{self, Context as _};
use mogh_pki::{PkiKind, RotatableKeyPair, SpkiPublicKey};

pub use access::core_unreachable;
pub(crate) use access::key_expired;
pub use link::{Link, LinkHooks};
pub use rotation::MaxAge;
pub use shutdown::Shutdown;

use crate::{
  CicadaClient,
  entities::ClientType,
  entities::config::{
    empty_or_redacted, periphery::PeripheryConfig, redact_unless_file,
  },
};

/// What a device needs to reach Core and identify itself. Raw
/// strings, like the periphery config it mirrors: [Device::new]
/// parses them, so a bad value is an error the caller reports
/// rather than a panic.
#[derive(Clone)]
pub struct DeviceConfig {
  /// Address of Core, `http(s)://` or `ws(s)://` (see
  /// [crate::http_address]). Required.
  pub core_address: String,
  /// Skip TLS certificate verification of Core (self-signed
  /// certificates). Testing only: Core is then not authenticated
  /// at all. The Noise signature only authenticates this device to
  /// Core, so a man-in-the-middle can read and forge responses,
  /// pushes and request bodies, and supply its own `/public_key`
  /// when `core_public_key` is unset. For a self-signed or private
  /// CA Core, trust its CA instead. Default: `false`.
  pub core_tls_insecure_skip_verify: bool,
  /// Seconds to wait for a connection to Core. Default: `5`.
  pub core_connect_timeout_secs: u64,
  /// Seconds to wait for a Core response. Default: `10`.
  pub core_request_timeout_secs: u64,
  /// The private key: raw / der / pem, or `file:/path/to/key`,
  /// generated when the file does not exist. Only a `file:` key can
  /// rotate. Default: `file:/etc/cicada/keys/cperiphery.key`.
  pub private_key: String,
  /// The onboarding key to register the device with when Core does
  /// not know it. Default: none.
  pub onboarding_key: Option<String>,
  /// A single-use recovery key, for when Core refuses the device
  /// key (expired, or replaced). Default: none.
  pub recovery_key: Option<String>,
  /// The device name to onboard as. Only used during onboarding.
  pub device_name: String,
  /// The source ip whitelist to onboard with (CIDR ranges / bare
  /// ips). Empty inherits the onboarding key's. Default: none.
  pub device_cidr_whitelist: Vec<String>,
  /// Core's public key (spec or `file:`), to skip fetching it from
  /// Core's `/public_key`. Default: fetched, and fetched again
  /// whenever Core refuses the device's signature, so a new Core
  /// key pair is picked up on its own. A pinned key never is:
  /// update it when Core's key pair changes.
  pub core_public_key: String,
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
      core_address: String::new(),
      core_tls_insecure_skip_verify: false,
      core_connect_timeout_secs: 5,
      core_request_timeout_secs: 10,
      private_key: String::from(
        "file:/etc/cicada/keys/cperiphery.key",
      ),
      onboarding_key: None,
      recovery_key: None,
      device_name: String::new(),
      device_cidr_whitelist: Vec::new(),
      core_public_key: String::new(),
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
      core_address: config.core_address.clone(),
      core_tls_insecure_skip_verify: config
        .core_tls_insecure_skip_verify,
      core_connect_timeout_secs: config.core_connect_timeout_secs,
      core_request_timeout_secs: config.core_request_timeout_secs,
      private_key: config.private_key.clone(),
      onboarding_key: config.onboarding_key.clone(),
      recovery_key: config.recovery_key.clone(),
      device_name: config.device_name.clone(),
      device_cidr_whitelist: config.device_cidr_whitelist.clone(),
      core_public_key: config.core_public_key.clone(),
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

/// Secrets never reach a log: only a `file:` key spec is shown.
impl std::fmt::Debug for DeviceConfig {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("DeviceConfig")
      .field("core_address", &self.core_address)
      .field(
        "core_tls_insecure_skip_verify",
        &self.core_tls_insecure_skip_verify,
      )
      .field(
        "core_connect_timeout_secs",
        &self.core_connect_timeout_secs,
      )
      .field(
        "core_request_timeout_secs",
        &self.core_request_timeout_secs,
      )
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
      .field("core_public_key", &self.core_public_key)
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
  core_public_key: Option<SpkiPublicKey>,
  rotation_interval: Option<Duration>,
  /// The process shutdown: rotation stops at its checkpoints,
  /// [Device::wait_connected] and access waits end.
  shutdown: Shutdown,
  /// The signed client, built on first use (that fetches Core's
  /// public key when none is configured, so it fails while Core is
  /// unreachable) and swapped for one signing with the new key by a
  /// rotation or a recovery. Callers take the current one per
  /// request.
  client: RwLock<Option<Arc<CicadaClient>>>,
  rotation: rotation::RotationState,
  recovery_warned: Once,
  link: Link,
}

impl Device {
  /// Parses the config: the key spec (a `file:` key is generated
  /// when missing), Core's public key, the rotation interval and
  /// the address. No network. Errors instead of panicking, so a
  /// library can surface a bad environment through its `Result`.
  pub fn new(
    config: DeviceConfig,
    shutdown: Shutdown,
  ) -> anyhow::Result<Device> {
    validate_core_address(&config.core_address)?;
    let keys = RotatableKeyPair::from_private_key_spec(
      PkiKind::OneWay,
      &config.private_key,
    )
    .context("Invalid private_key (CICADA_PRIVATE_KEY)")?;
    let core_public_key = if config.core_public_key.trim().is_empty()
    {
      None
    } else {
      Some(
        SpkiPublicKey::from_spec(config.core_public_key.trim())
          .context(
            "Invalid core_public_key (CICADA_CORE_PUBLIC_KEY)",
          )?,
      )
    };
    let rotation_interval =
      rotation::interval(&config.key_rotation_interval)?;
    let link = Link::new(Duration::from_secs(
      config.core_request_timeout_secs,
    ));
    Ok(Device {
      keys,
      core_public_key,
      rotation_interval,
      shutdown,
      client: RwLock::new(None),
      rotation: rotation::RotationState::default(),
      recovery_warned: Once::new(),
      link,
      config,
    })
  }

  /// The device's key pair. For reporting (the public key at
  /// startup); the rotation owns its changes.
  pub fn keys(&self) -> &RotatableKeyPair {
    &self.keys
  }

  /// The websocket link to Core, live once [link::supervisor] runs.
  pub fn link(&self) -> &Link {
    &self.link
  }

  /// The signed http client, built on the first call. Building it
  /// fetches Core's public key when `core_public_key` is not
  /// configured, so this fails while Core is unreachable and the
  /// caller should retry. Blocking.
  pub fn client(&self) -> anyhow::Result<Arc<CicadaClient>> {
    if let Some(client) = self.current_client() {
      return Ok(client);
    }
    let cicada = CicadaClient::builder(
      &self.config.core_address,
      ClientType::Device,
      &self.keys.load().private,
    )
    .core_public_key(self.core_public_key.as_ref())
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
    client
  }

  /// Signs for another Core public key from here on (Core runs with
  /// another key pair now). The current client is rebuilt for it
  /// under the lock, so a new device key a concurrent rotation
  /// swapped in is kept.
  pub(crate) fn adopt_core_public_key(
    &self,
    core_public_key: [u8; 32],
  ) {
    let mut slot =
      self.client.write().unwrap_or_else(|e| e.into_inner());
    if let Some(current) = &*slot
      && current.core_public_key() != core_public_key
    {
      *slot =
        Some(Arc::new(current.with_core_public_key(core_public_key)));
    }
  }

  /// Core's public key as configured, `None` when it is fetched.
  pub(crate) fn core_public_key(&self) -> Option<&SpkiPublicKey> {
    self.core_public_key.as_ref()
  }

  /// The http client every request that is not tunneled over the
  /// websocket uses: the bootstrap public key fetch, onboarding,
  /// recovery, rotation, and plain http reads. Bounded by the
  /// configured timeouts (nothing may hang a supervisor or a
  /// caller's thread) and honoring `core_tls_insecure_skip_verify`,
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
      .pool_idle_timeout(Duration::from_secs(20))
      .connect_timeout(Duration::from_secs(
        self.config.core_connect_timeout_secs,
      ))
      .timeout(Duration::from_secs(
        self.config.core_request_timeout_secs,
      ))
      .danger_accept_invalid_certs(
        self.config.core_tls_insecure_skip_verify,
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

/// Installs the rustls crypto provider the websocket connector
/// needs, once per process. A no-op when the host installed one
/// already.
pub fn install_crypto_provider() {
  let _ =
    rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Rejects a `core_address` that can never connect (empty,
/// unsupported scheme, no host), so startup fails with a clear
/// error instead of the websocket supervisor retrying it forever.
/// Applies the client's normalization first (the one every request
/// and the websocket url go through): `ws(s)://` is accepted, a
/// scheme in any case, and a bare `host[:port]` defaults to
/// `https://`.
pub(crate) fn validate_core_address(
  address: &str,
) -> anyhow::Result<()> {
  let address = address.trim();
  if address.is_empty() {
    anyhow::bail!(
      "core_address is not configured (set `core_address` in the config, or CICADA_CORE_ADDRESS / its alias CICADA_ADDRESS)"
    );
  }
  let normalized = crate::http_address(address);
  let url = crate::reqwest::Url::parse(&normalized)
    .with_context(|| format!("Invalid core_address '{address}'"))?;
  if !matches!(url.scheme(), "http" | "https") {
    anyhow::bail!(
      "Invalid core_address '{address}': must start with http://, https://, ws:// or wss://"
    );
  }
  if url.host_str().is_none_or(str::is_empty) {
    anyhow::bail!("Invalid core_address '{address}': missing host");
  }
  Ok(())
}

/// Devices for the tests of this module: no network is needed to
/// build one (Core's public key is configured), and a Core that is
/// not listening makes every request fail at once.
#[cfg(test)]
pub(crate) mod testing {
  use std::path::{Path, PathBuf};

  use mogh_pki::{EncodedKeyPair, PkiKind};

  use super::{Device, DeviceConfig, Shutdown};

  /// A fresh key pair.
  pub(crate) fn generate() -> EncodedKeyPair {
    EncodedKeyPair::generate(PkiKind::OneWay).unwrap()
  }

  /// An address nothing listens on: requests are refused at once.
  pub(crate) fn unreachable_core() -> String {
    let listener =
      std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    format!("http://{address}")
  }

  /// `<dir>/device.key` in a fresh, empty directory unique to
  /// `name` (and this process).
  pub(crate) fn temp_key_path(name: &str) -> PathBuf {
    let dir = std::env::temp_dir()
      .join(format!("cicada-device-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("device.key")
  }

  /// `<key>.next` / `<key>.old`, the rotation's checkpoints.
  pub(crate) fn sibling(key: &Path, suffix: &str) -> PathBuf {
    PathBuf::from(format!("{}{suffix}", key.display()))
  }

  /// A device on `private_key` (a spec: inline, or `file:`)
  /// reaching `core_address`.
  pub(crate) fn device(
    core_address: &str,
    private_key: String,
    recovery_key: Option<&str>,
  ) -> Device {
    Device::new(
      DeviceConfig {
        core_address: core_address.to_string(),
        private_key,
        recovery_key: recovery_key.map(String::from),
        core_public_key: generate().public.into_inner(),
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
  fn core_address_validates() {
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
      assert!(validate_core_address(ok).is_ok(), "{ok}");
    }
    for bad in [
      "",
      "   ",
      "ftp://cicada.example.com",
      "http://",
      "http://exa mple.com",
    ] {
      assert!(validate_core_address(bad).is_err(), "{bad}");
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
      from_periphery.core_connect_timeout_secs,
      defaults.core_connect_timeout_secs
    );
    assert_eq!(
      from_periphery.core_request_timeout_secs,
      defaults.core_request_timeout_secs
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
      from_periphery.core_tls_insecure_skip_verify,
      defaults.core_tls_insecure_skip_verify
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
      core_address: "https://core.example.com".into(),
      core_tls_insecure_skip_verify: true,
      core_connect_timeout_secs: 7,
      core_request_timeout_secs: 13,
      private_key: "file:/keys/test.key".into(),
      onboarding_key: Some("O_onboard_O".into()),
      recovery_key: Some("R_recover_R".into()),
      device_name: "device-1".into(),
      device_cidr_whitelist: vec!["10.0.0.0/8".into()],
      core_public_key: "core-public-key".into(),
      key_rotation_interval: "30d".into(),
      ws_silence_timeout_secs: 90,
      ws_reconnect_max_backoff_secs: 60,
      ..PeripheryConfig::default()
    };
    let DeviceConfig {
      core_address,
      core_tls_insecure_skip_verify,
      core_connect_timeout_secs,
      core_request_timeout_secs,
      private_key,
      onboarding_key,
      recovery_key,
      device_name,
      device_cidr_whitelist,
      core_public_key,
      key_rotation_interval,
      ws_silence_timeout_secs,
      ws_reconnect_max_backoff_secs,
      agent,
      version,
    } = DeviceConfig::from(&periphery);
    assert_eq!(core_address, "https://core.example.com");
    assert!(core_tls_insecure_skip_verify);
    assert_eq!(core_connect_timeout_secs, 7);
    assert_eq!(core_request_timeout_secs, 13);
    assert_eq!(private_key, "file:/keys/test.key");
    assert_eq!(onboarding_key.as_deref(), Some("O_onboard_O"));
    assert_eq!(recovery_key.as_deref(), Some("R_recover_R"));
    assert_eq!(device_name, "device-1");
    assert_eq!(device_cidr_whitelist, ["10.0.0.0/8"]);
    assert_eq!(core_public_key, "core-public-key");
    assert_eq!(key_rotation_interval, "30d");
    assert_eq!(ws_silence_timeout_secs, 90);
    assert_eq!(ws_reconnect_max_backoff_secs, 60);
    assert_eq!(agent, None);
    assert_eq!(version, env!("CARGO_PKG_VERSION"));
  }

  fn generated_key() -> String {
    mogh_pki::EncodedKeyPair::generate(PkiKind::OneWay)
      .unwrap()
      .private
      .into_inner()
  }

  #[test]
  fn new_errors_on_a_bad_environment() {
    let ok = DeviceConfig {
      core_address: "http://localhost:9120".into(),
      private_key: generated_key(),
      ..DeviceConfig::default()
    };
    assert!(Device::new(ok.clone(), Shutdown::new()).is_ok());
    // Missing address.
    let err = Device::new(
      DeviceConfig {
        core_address: String::new(),
        ..ok.clone()
      },
      Shutdown::new(),
    )
    .err()
    .unwrap()
    .to_string();
    assert!(err.contains("core_address"), "{err}");
    // Malformed key spec (a short string is valid raw key
    // material, so this one is too long to be one and not pkcs8).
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
    // Malformed core public key.
    let err = Device::new(
      DeviceConfig {
        core_public_key: "not a key".into(),
        ..ok.clone()
      },
      Shutdown::new(),
    )
    .err()
    .unwrap()
    .to_string();
    assert!(err.contains("core_public_key"), "{err}");
    // Malformed rotation interval.
    let err = Device::new(
      DeviceConfig {
        key_rotation_interval: "soon".into(),
        ..ok
      },
      Shutdown::new(),
    )
    .err()
    .unwrap()
    .to_string();
    assert!(err.contains("key_rotation_interval"), "{err}");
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
