#[macro_use]
extern crate tracing;

use std::{
  sync::{OnceLock, atomic::AtomicBool},
  time::Duration,
};

use cicada_client::CicadaClient;
use tracing::Instrument;

use crate::config::{periphery_config, periphery_keys};

mod config;
mod environment;
mod filesystem;
mod mount;
mod onboard;
mod options;
mod ready;
mod secrets;

static CICADA: OnceLock<CicadaClient> = OnceLock::new();

/// The Cicada client. Only valid once [onboard::try_cicada] has succeeded,
/// which [onboard::ensure_onboarded] guarantees before any mounting.
fn cicada() -> &'static CicadaClient {
  CICADA
    .get()
    .expect("Cicada client used before it was initialized")
}

static SHOULD_SHUTDOWN: AtomicBool = AtomicBool::new(false);

fn should_shutdown() -> bool {
  SHOULD_SHUTDOWN.load(std::sync::atomic::Ordering::SeqCst)
}

/// Blocking sleep in short increments, returning early (with `true`)
/// if shutdown is requested, so long waits never delay shutdown.
fn sleep_unless_shutdown(duration: Duration) -> bool {
  let deadline = std::time::Instant::now() + duration;
  while std::time::Instant::now() < deadline {
    if should_shutdown() {
      return true;
    }
    std::thread::sleep(Duration::from_millis(250));
  }
  should_shutdown()
}

async fn app() -> anyhow::Result<()> {
  let startup_span = info_span!("PeripheryStartup");

  async {
    info!("Cicada Periphery version: v{}", env!("CARGO_PKG_VERSION"));

    let config = periphery_config();

    match (
      config.pretty_startup_config,
      config.unsafe_unsanitized_startup_config,
    ) {
      (true, true) => info!("{:#?}", config),
      (true, false) => info!("{:#?}", config.sanitized()),
      (false, true) => info!("{:?}", config),
      (false, false) => info!("{:?}", config.sanitized()),
    }

    // Init + log public key. Will crash if invalid private key here.
    info!("Public Key: {}", periphery_keys().load().public);

    // A marker left by a previous run must not report ready while
    // this run is still onboarding / mounting.
    ready::clear_marker();

    // Make sure auth is valid, if not then try onboarding device.
    onboard::ensure_onboarded().await?;

    anyhow::Ok(())
  }
  .instrument(startup_span)
  .await?;

  // Mount the configured filesystems and environment files
  mount::mounts().await
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
  dotenvy::dotenv().ok();
  let config = periphery_config();

  mogh_logger::init(&config.logging)?;

  let mut sigterm = tokio::signal::unix::signal(
    tokio::signal::unix::SignalKind::terminate(),
  )?;
  let mut sigint = tokio::signal::unix::signal(
    tokio::signal::unix::SignalKind::interrupt(),
  )?;

  let shutdown = async {
    tokio::select! {
      _ = sigterm.recv() => warn!("Received SIGTERM, unmounting filesystems..."),
      _ = sigint.recv() => warn!("Received SIGINT, unmounting filesystems..."),
    }
  };

  let mut app = tokio::spawn(app());

  tokio::select! {
    res = &mut app => res?,
    _ = shutdown => {
      SHOULD_SHUTDOWN.store(true, std::sync::atomic::Ordering::SeqCst);
      // Mounts are about to be cleared, so stop reporting ready.
      ready::clear_marker();
      // Unmounting blocks (and may talk to Core), so keep it
      // off the async runtime threads.
      tokio::task::spawn_blocking(filesystem::unmount_all).await?;
      // Tmpfs mounts push pending rw changes to Core and clear
      // themselves during this wait, so allow for a few requests.
      match tokio::time::timeout(Duration::from_secs(15), &mut app).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(e))) => {
          warn!("App exited with error during shutdown | {e:#}")
        }
        Ok(Err(e)) => warn!("App task failed during shutdown | {e:?}"),
        Err(_) => {
          // Blocking threads (a FUSE session, a sync mid request) can
          // outlive the timeout, and dropping the runtime would wait
          // on them indefinitely. Unmounting is done, so just exit.
          warn!(
            "Timed out waiting for filesystems to stop, exiting | tmpfs contents may not have been cleared"
          );
          std::process::exit(1);
        }
      }
      Ok(())
    },
  }
}
