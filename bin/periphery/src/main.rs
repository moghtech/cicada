#[macro_use]
extern crate tracing;

use std::{sync::atomic::AtomicBool, time::Duration};

use anyhow::Context as _;
use cicada_client::entities::config::periphery::PeripheryConfig;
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
mod recover;
mod rotate;
mod secrets;
mod ws;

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

    // Same for the core address: an empty or malformed value can
    // never connect, so it must fail here rather than feed the
    // supervisor's reconnect loop forever.
    validate_core_address(&config.core_address)?;

    // A malformed rotation interval must fail here as well, not
    // silently never rotate.
    let key_rotation =
      rotate::interval(&config.key_rotation_interval)?;

    rustls::crypto::aws_lc_rs::default_provider()
      .install_default()
      .map_err(|_| {
        anyhow::Error::msg(
          "Failed to install tls crypto provider",
        )
      })?;

    // A key rotation a previous run left half done is finished
    // first, and a key already past the interval rotated, over
    // plain http: before the link exists, so no session is kicked
    // while the mounts come up. A short lived periphery
    // (auto_shutdown) never reaches the supervisor's first check,
    // so this is where it rotates.
    let key_max_age = rotate::startup(key_rotation).await;

    // The websocket link to Core: api traffic rides it by
    // default (transport=http mounts aside), and it carries
    // liveness + pushed change wakes either way. The supervisor
    // onboards the device on 401 and reconnects with backoff for
    // the process lifetime, and spans its own attempts and
    // connections: a span over the whole of it would never close,
    // and so never export.
    ws::init();
    ws::seed_mounts(options::preliminary_mount_infos());
    tokio::spawn(ws::supervisor());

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

    // The device is registered and reachable: from here it may
    // rotate its key (on the interval, on Core's request, or to
    // retry a resume that found Core unreachable above).
    tokio::spawn(rotate::supervisor(key_rotation, key_max_age));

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

/// Rejects a `core_address` that can never connect (empty,
/// unsupported scheme, no host), so startup fails with a clear
/// error instead of the websocket supervisor retrying it forever.
/// Applies the client's normalization first: `ws(s)://` is
/// accepted, and a bare `host[:port]` defaults to `https://`.
fn validate_core_address(address: &str) -> anyhow::Result<()> {
  let address = address.trim();
  if address.is_empty() {
    anyhow::bail!(
      "core_address is not configured (set `core_address` in the periphery config, or CICADA_CORE_ADDRESS / its alias CICADA_ADDRESS)"
    );
  }
  let normalized = cicada_client::http_address(address);
  let url = cicada_client::reqwest::Url::parse(&normalized)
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
      match tokio::time::timeout(shutdown_budget(config), &mut app).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(e))) => {
          warn!("App exited with error during shutdown | {e:#}")
        }
        Ok(Err(e)) => warn!("App task failed during shutdown | {e:?}"),
        Err(_) => {
          // Blocking threads (a FUSE session, a sync mid request) can
          // outlive the timeout, and dropping the runtime would wait
          // on them indefinitely. Unmounting is done, so exit
          // after taking the secrets out of the tmpfs, which
          // outlives this process.
          warn!(
            "Timed out waiting for filesystems to stop | clearing mount contents and exiting"
          );
          tokio::task::block_in_place(mount::clear_all);
          std::process::exit(1);
        }
      }
      Ok(())
    },
  }
}

/// How long shutdown waits for the mounts to push their final
/// changes and clear themselves. Each mount may need a couple of
/// Core requests, so the budget follows the configured request
/// timeout rather than sitting at a fixed 15s that a long timeout
/// (or an unresponsive Core) blows through with the tmpfs still
/// full.
fn shutdown_budget(config: &PeripheryConfig) -> Duration {
  Duration::from_secs(15)
    .max(Duration::from_secs(config.core_request_timeout_secs) * 2)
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

  #[test]
  fn shutdown_budget_follows_the_request_timeout() {
    let budget = |secs| {
      shutdown_budget(&PeripheryConfig {
        core_request_timeout_secs: secs,
        ..Default::default()
      })
    };
    // Floor: enough for a couple of quick requests either way.
    assert_eq!(budget(5), Duration::from_secs(15));
    assert_eq!(budget(10), Duration::from_secs(20));
    // A long request timeout must not blow the budget.
    assert_eq!(budget(60), Duration::from_secs(120));
  }

  /// The auto shutdown timer only starts once every mount reported
  /// ready, so a slow first sync never eats the window the
  /// consuming app gets. READY is process global (one marker per
  /// periphery), so this is one test.
  #[tokio::test]
  async fn auto_shutdown_waits_for_readiness() {
    let pending = |duration| async move {
      tokio::time::timeout(
        Duration::from_millis(100),
        auto_shutdown_after(duration),
      )
      .await
      .is_err()
    };
    // Disabled: never fires, whatever readiness does.
    assert!(pending(None).await);
    // Enabled, but no mount has reported ready yet.
    assert!(pending(Some(Duration::ZERO)).await);

    // One mount, reporting ready: wait_ready resolves (whether or
    // not the marker file itself could be written).
    ready::init(1);
    let token = ready::Token::new("test mount".to_string());
    assert!(pending(Some(Duration::ZERO)).await);
    token.ready();
    tokio::time::timeout(
      Duration::from_millis(100),
      ready::wait_ready(),
    )
    .await
    .expect("wait_ready should resolve once every mount is ready");

    // And the delay is counted from there.
    let start = std::time::Instant::now();
    tokio::time::timeout(
      Duration::from_secs(5),
      auto_shutdown_after(Some(Duration::from_millis(50))),
    )
    .await
    .expect("auto shutdown should fire after the delay");
    assert!(start.elapsed() >= Duration::from_millis(50));
  }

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
}
