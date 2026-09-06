#[macro_use]
extern crate tracing;

use std::{
  sync::{OnceLock, atomic::AtomicBool},
  time::Duration,
};

use anyhow::Context as _;
use cicada_client::CicadaClient;
use tracing::Instrument;

use crate::config::{
  core_public_key, periphery_config, periphery_keys,
};

mod api;
mod config;
mod environment;
mod filesystem;
mod mount;
mod onboard;
mod options;
mod ready;
mod secrets;
mod ws;

/// The underlying signed HTTP client: connection bootstrap
/// (public key fetch, the websocket upgrade), onboarding, and the
/// request path of `transport=http` mounts.
static CICADA: OnceLock<CicadaClient> = OnceLock::new();

/// Core requests for the given transport: the supervised
/// websocket (fails fast while the socket is down) or plain
/// signed HTTP. See [api::Api].
fn api(transport: options::Transport) -> api::Api {
  api::Api::new(transport)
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

  let startup = async {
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

    // A marker left by a previous run (an unclean exit included)
    // must not report ready while this run is still starting up,
    // so clear it before anything below can fail.
    ready::clear_marker();

    // Init + log public key. Will crash if invalid private key here.
    info!("Public Key: {}", periphery_keys().load().public);

    // Force the core_public_key parse: a malformed value must
    // crash here at startup, not panic later on a blocking thread
    // (where it becomes an eternal JoinError retry loop).
    let _ = core_public_key();

    rustls::crypto::aws_lc_rs::default_provider()
      .install_default()
      .map_err(|_| {
        anyhow::Error::msg(
          "Failed to install tls crypto provider",
        )
      })?;

    // The websocket link to Core: api traffic rides it by
    // default (transport=http mounts aside), and it carries
    // liveness + pushed change wakes either way. The supervisor
    // onboards the device on 401 and reconnects with backoff for
    // the process lifetime.
    ws::init();
    ws::seed_mounts(options::preliminary_mount_infos());
    tokio::spawn(
      ws::supervisor().instrument(info_span!("CoreConnection")),
    );

    if options::any_ws_transport() {
      // Mounting needs the link (mount resolution lists
      // filesystems): block until the first connection.
      ws::wait_connected().await?;
    } else {
      // All-http configuration: the websocket may never connect
      // (that is what the http transport is for), so don't gate
      // on it — the supervisor keeps trying in the background for
      // liveness and push wakes — but onboarding, normally driven
      // by the socket's 401, must then happen over http.
      info!(
        "No mount uses the websocket transport, not waiting for the Core connection"
      );
      onboard::ensure_onboarded_http().await?;
    }

    anyhow::Ok(())
  }
  .instrument(startup_span)
  .await;

  // Mount the configured filesystems and environment files
  let res = match startup {
    Ok(()) => mount::mounts().await,
    Err(e) => Err(e),
  };

  // On every exit path, strictly after the mounts are done (final
  // rw write-back included): close the websocket and stop the
  // supervisor.
  ws::shutdown_link();

  res
}

/// The parsed `auto_shutdown` config: `None` when empty (disabled).
fn auto_shutdown_duration(
  config: &str,
) -> anyhow::Result<Option<Duration>> {
  if config.trim().is_empty() {
    return Ok(None);
  }
  let duration =
    options::parse_duration(config).with_context(|| {
      format!("Invalid auto_shutdown in periphery config: '{config}'")
    })?;
  Ok(Some(duration))
}

/// Resolves `duration` after every configured mount first reported
/// ready (see [ready::wait_ready]); never, when disabled. The delay
/// is counted from readiness rather than process start, so a slow
/// first sync (Core unreachable, onboarding pending) can never eat
/// into the window the consuming app gets to read its config.
async fn auto_shutdown_after(duration: Option<Duration>) {
  let Some(duration) = duration else {
    return std::future::pending().await;
  };
  ready::wait_ready().await;
  info!(
    "All mounts are ready | auto shutdown in {}s",
    duration.as_secs()
  );
  tokio::time::sleep(duration).await;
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

  // A malformed value must fail here, at startup, rather than
  // silently never shutting down.
  let auto_shutdown = auto_shutdown_duration(&config.auto_shutdown)?;

  let shutdown = async {
    tokio::select! {
      _ = sigterm.recv() => warn!("Received SIGTERM, unmounting filesystems..."),
      _ = sigint.recv() => warn!("Received SIGINT, unmounting filesystems..."),
      _ = auto_shutdown_after(auto_shutdown) => warn!(
        "Auto shutdown: {} elapsed since all mounts became ready, unmounting filesystems...",
        config.auto_shutdown.trim()
      ),
    }
  };

  let mut app = tokio::spawn(app());

  tokio::select! {
    res = &mut app => res?,
    _ = shutdown => {
      SHOULD_SHUTDOWN.store(true, std::sync::atomic::Ordering::SeqCst);
      // Wake mount threads waiting on their triggers.
      ws::notify_shutdown();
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

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn auto_shutdown_config_parses() {
    assert_eq!(auto_shutdown_duration("").unwrap(), None);
    assert_eq!(auto_shutdown_duration("  ").unwrap(), None);
    assert_eq!(
      auto_shutdown_duration("30s").unwrap(),
      Some(Duration::from_secs(30))
    );
    assert_eq!(
      auto_shutdown_duration("1m").unwrap(),
      Some(Duration::from_secs(60))
    );
    assert_eq!(
      auto_shutdown_duration("90").unwrap(),
      Some(Duration::from_secs(90))
    );
    assert!(auto_shutdown_duration("1x").is_err());
    assert!(auto_shutdown_duration("soon").is_err());
  }
}
