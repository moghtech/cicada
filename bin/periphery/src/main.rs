#[macro_use]
extern crate tracing;

use std::time::Duration;

use anyhow::Context as _;
use cicada_client::entities::config::{
  logger::{LOG_APP, LogApp},
  periphery::PeripheryConfig,
};
use tracing::Instrument;

use crate::config::periphery_config;
pub use crate::device::device;

mod api;
mod config;
mod device;
mod environment;
mod filesystem;
mod hooks;
mod kubernetes;
mod mount;
mod options;
mod ready;
mod secrets;
#[cfg(test)]
mod shipped_files;
#[cfg(test)]
mod test_util;
mod ws;

/// Core requests for the given transport: the supervised
/// websocket (fails fast while the socket is down) or plain
/// signed HTTP. See [api::Api].
fn api(transport: options::Transport) -> api::Api {
  api::Api::new(transport)
}

/// Whether the process shutdown began (see [device::SHUTDOWN]).
fn should_shutdown() -> bool {
  device::SHUTDOWN.is_triggered()
}

/// Blocking sleep in short increments, returning early (with `true`)
/// if shutdown is requested, so long waits never delay shutdown.
fn sleep_unless_shutdown(duration: Duration) -> bool {
  device::SHUTDOWN.sleep_unless_triggered(duration)
}

async fn app() -> anyhow::Result<()> {
  let startup_span = info_span!("PeripheryStartup");

  let startup = async {
    info!("Cicada Periphery version: v{}", env!("CARGO_PKG_VERSION"));

    let config = periphery_config();

    // The hooks as their labels show them (see hooks::hook_label):
    // a mistyped segment may be a credential that lost its key.
    let sanitized = || PeripheryConfig {
      hooks: config.hooks.iter().map(|spec| hooks::hook_label(spec)).collect(),
      ..config.sanitized()
    };
    match (
      config.pretty_startup_config,
      config.unsafe_unsanitized_startup_config,
    ) {
      (true, true) => info!("{:#?}", config),
      (true, false) => info!("{:#?}", sanitized()),
      (false, true) => info!("{:?}", config),
      (false, false) => info!("{:?}", sanitized()),
    }

    // A marker left by a previous run (an unclean exit included)
    // must not report ready while this run is still starting up,
    // so clear it before anything below can fail.
    ready::clear_marker();

    // Init the device + log its public key. Crashes here on an
    // invalid private key, core_address or
    // key_rotation_interval: a config typo must fail at startup,
    // not panic later on a blocking thread (where it becomes an
    // eternal JoinError retry loop) or feed the supervisor's
    // reconnect loop forever.
    let device = device::init()?;
    info!("Public Key: {}", device.keys().load().public);

    cicada_client::device::install_crypto_provider();

    // A key rotation a previous run left half done is finished
    // first, and a key already past the interval rotated, over
    // plain http: before the link exists, so no session is kicked
    // while the mounts come up. A short lived periphery
    // (auto_shutdown) never reaches the supervisor's first check,
    // so this is where it rotates.
    let key_max_age = device.rotation_startup().await;

    // The websocket link to Core: api traffic rides it by
    // default (transport=http mounts aside), and it carries
    // liveness + pushed change wakes either way. The supervisor
    // regains access when Core refuses the device (it onboards, or
    // recovers) and reconnects with backoff for
    // the process lifetime, and spans its own attempts and
    // connections: a span over the whole of it would never close,
    // and so never export.
    ws::set_mounts(options::preliminary_mount_infos());
    tokio::spawn(ws::supervisor());

    if options::any_ws_transport() {
      // Mounting needs the link (mount resolution lists
      // filesystems): block until the first connection.
      ws::wait_connected().await?;
    } else {
      // All-http configuration: the websocket may never connect
      // (that is what the http transport is for), so don't gate
      // on it — the supervisor keeps trying in the background for
      // liveness and push wakes — but the device must have access
      // (onboarded, or recovered) before the mounts ask over http.
      info!(
        "No mount uses the websocket transport, not waiting for the Core connection"
      );
      device.wait_for_access().await?;
    }

    // The device is registered and reachable: from here it may
    // rotate its key (on the interval, on Core's request, or to
    // retry a resume that found Core unreachable above).
    tokio::spawn(cicada_client::device::rotation::supervisor(
      device.clone(),
      key_max_age,
    ));

    anyhow::Ok(())
  }
  .instrument(startup_span)
  .await;

  // Mount the configured filesystems and environment files
  let res = match startup {
    Ok(()) => mount::mounts().await,
    Err(e) => Err(e),
  };

  // The change hooks: waves still settling are dropped (the mounts
  // just cleared themselves), runs in flight finish, within the
  // shutdown budget.
  hooks::shutdown().await;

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

/// Marks the process non-dumpable (`PR_SET_DUMPABLE = 0`). The
/// device's private key lives in this process's memory for its
/// lifetime, and a non-dumpable process writes no core dump and
/// cannot be ptraced, nor have its `/proc/<pid>/mem` (or environ,
/// or fds) read, by another process of the same uid, such as a
/// neighbour in a shared PID namespace. Root and `CAP_SYS_PTRACE`
/// still can. `execve` of a non-setuid program resets the flag, so
/// the children of `exec=` hooks and `fusermount3` are unaffected.
fn set_non_dumpable() -> std::io::Result<()> {
  if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
    return Err(std::io::Error::last_os_error());
  }
  Ok(())
}

/// The config loads before the async runtime starts, with the
/// blocking file I/O of its sources (a `cicada:` source is refused,
/// see [config::periphery_config]).
fn main() -> anyhow::Result<()> {
  // First thing, before the key is read from its file or `.env`.
  // The logger is not up yet: the outcome is logged below.
  let non_dumpable = set_non_dumpable();

  dotenvy::dotenv().ok();
  let config = periphery_config();

  tokio::runtime::Builder::new_multi_thread()
    .enable_all()
    .build()?
    .block_on(run(config, non_dumpable))
}

/// Periphery, until it is told to stop (a signal, or
/// `auto_shutdown`).
async fn run(
  config: &'static PeripheryConfig,
  non_dumpable: std::io::Result<()>,
) -> anyhow::Result<()> {
  mogh_logger::init(config.logging.with_app(LogApp {
    version: Some(env!("CARGO_PKG_VERSION")),
    ..LOG_APP
  }))?;

  match non_dumpable {
    Ok(()) => debug!(
      "Marked the process non-dumpable: no core dumps, no ptrace by other unprivileged processes"
    ),
    Err(e) => warn!(
      "Failed to mark the process non-dumpable (PR_SET_DUMPABLE) | {e}"
    ),
  }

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

  let res = tokio::select! {
    res = &mut app => match res {
      Ok(res) => res,
      Err(e) => Err(e.into()),
    },
    _ = shutdown => {
      device::SHUTDOWN.trigger();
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
          ready::clear_marker();
          tokio::task::block_in_place(flush_traces_blocking);
          std::process::exit(1);
        }
      }
      // Once more: a mount's first sync could have ended (and
      // written the marker) between the clear above and its check
      // of the shutdown.
      ready::clear_marker();
      Ok(())
    },
  };
  tokio::task::block_in_place(flush_traces_blocking);
  res
}

/// Exports the spans still queued for the OTLP endpoint before the
/// process exits ([mogh_logger::shutdown], a no-op without one):
/// the exporter sends in batches, and whatever is queued at exit is
/// lost otherwise. Blocking.
fn flush_traces_blocking() {
  if let Err(e) = mogh_logger::shutdown() {
    warn!("Failed to flush traces | {e:#}");
  }
}

/// How long shutdown waits for the mounts to push their final
/// changes and clear themselves. Each mount may need a couple of
/// Core requests, so the budget follows the configured request
/// timeout rather than sitting at a fixed 15s that a long timeout
/// (or an unresponsive Core) blows through with the tmpfs still
/// full. Saturating: a signal can arrive before `device::init`
/// refused a timeout this large (its cap keeps it far from
/// overflowing afterwards).
fn shutdown_budget(config: &PeripheryConfig) -> Duration {
  Duration::from_secs(15).max(
    Duration::from_secs(config.core_request_timeout_secs)
      .saturating_mul(2),
  )
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn the_process_is_marked_non_dumpable() {
    set_non_dumpable().unwrap();
    assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE) }, 0);
  }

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
    // One a signal meets before device::init refused it saturates.
    assert_eq!(budget(u64::MAX), Duration::MAX);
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
}
