//! This periphery's device: the shared runtime
//! ([cicada_client::device]) built once from the periphery config,
//! plus the two shutdown signals it observes.

use std::sync::{Arc, LazyLock, OnceLock};

use cicada_client::device::{Device, DeviceConfig, Shutdown};

use crate::config::periphery_config;

/// The process shutdown (a signal, or `auto_shutdown`): the mounts
/// stop, no rotation starts, waits end.
pub static SHUTDOWN: LazyLock<Shutdown> =
  LazyLock::new(Shutdown::new);

/// Set once the mounts have finished (flush included): the link
/// supervisor then closes the socket and exits. Distinct from
/// [SHUTDOWN]: the link must outlive the mounts so the final rw
/// write-back has a socket to use.
pub static LINK_SHUTDOWN: LazyLock<Shutdown> =
  LazyLock::new(Shutdown::new);

static DEVICE: OnceLock<Arc<Device>> = OnceLock::new();

/// Builds the device from the periphery config, once, at startup
/// (see main.rs): an invalid key, core public key, address or
/// rotation interval is a startup error, not a panic later on a
/// request thread mid-retry.
pub fn init() -> anyhow::Result<&'static Arc<Device>> {
  if let Some(device) = DEVICE.get() {
    return Ok(device);
  }
  let device = Device::new(
    DeviceConfig {
      version: env!("CARGO_PKG_VERSION").to_string(),
      ..DeviceConfig::from(periphery_config())
    },
    SHUTDOWN.clone(),
  )?;
  Ok(DEVICE.get_or_init(|| Arc::new(device)))
}

/// The device, if [init] succeeded (a startup that failed on its
/// config has none).
pub fn try_device() -> Option<&'static Arc<Device>> {
  DEVICE.get()
}

/// The device, after [init].
pub fn device() -> &'static Arc<Device> {
  DEVICE
    .get()
    .expect("the periphery device is initialized at startup")
}
