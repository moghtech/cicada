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
mod bounded;
mod config;
mod declared;
mod device;
mod environment;
mod filesystem;
mod hooks;
mod kubernetes;
mod mount;
mod options;
mod ready;
mod secrets;
mod spec;
mod swarm;
mod ws;

#[cfg(test)]
mod tests;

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

  // The Swarm secret driver, when one is configured. It holds the
  // name of the driver until the clears at the end are complete: a
  // different Periphery of the node does not start with that name
  // while this one changes the mounts of the node.
  let mut driver = None;

  let startup = async {
    info!("Cicada Periphery version: v{}", env!("CARGO_PKG_VERSION"));
    config::warn_unknown_config_keys();

    let config = periphery_config();

    // The hooks as their labels show them (see hooks::hook_label):
    // a mistyped segment may be a credential that lost its key. The
    // same for the mount specs (see options::spec_label).
    let sanitized = || PeripheryConfig {
      hooks: config.hooks.iter().map(|spec| hooks::hook_label(spec)).collect(),
      filesystems: config
        .filesystems
        .iter()
        .map(|spec| options::spec_label(spec))
        .collect(),
      environments: config
        .environments
        .iter()
        .map(|spec| options::spec_label(spec))
        .collect(),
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

    // An incorrect namespace in `kubernetes_discover` stops the
    // start, as each other setting that is not correct.
    declared::kubernetes::check_config()?;
    // The same for the two defaults of the mount specs: with a
    // fallback, each mount gets a transport or an interval that the
    // configuration does not give.
    options::check_config()?;
    // The same for the settings of the mount root: Periphery does not
    // connect to Cicada with a mount root that it cannot set up.
    mount::check_config()?;

    // A marker left by a previous run (an unclean exit included)
    // must not report ready, or refused, while this run is still
    // starting up, so clear both before anything below can fail.
    ready::clear_markers();

    // The Swarm secret driver, when one is configured, opens its
    // socket before anything slow: a plugin directory which is not
    // there, or a name another periphery of the node serves, fails
    // the start at once. A request that comes before the mounts
    // start waits for them, within the time of a request (see
    // declared::swarm::file): the engine takes a refusal as final
    // for the task, and an update with such a task stops.
    driver = swarm::start()?;

    // Init the device + log its public key. Crashes here on an
    // invalid private key, address or
    // key_rotation_interval: a config typo must fail at startup,
    // not panic later on a blocking thread (where it becomes an
    // eternal JoinError retry loop) or feed the supervisor's
    // reconnect loop forever.
    let device = device::init()?;
    // With the fingerprint of its ML-DSA-65 key
    // (`<public key>.<fingerprint>`), the form a device key is
    // registered with on Core.
    info!(
      "Public Key: {}",
      cicada_client::hybrid_public_key(&device.keys().load())?
    );

    // Whether Core refuses the device goes into the refused marker
    // from here: who waits for the mounts stops waiting on it.
    tokio::spawn(ready::follow_device(device.refusal()));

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

  // A mount of the configuration that did not start in this run (no
  // connection to Core, a filesystem that Core does not list) can
  // have the files that a previous start left in its target. They
  // are cleared before the process stops.
  if let Err(e) =
    tokio::task::spawn_blocking(mount::clear_not_started).await
  {
    error!(
      "Task failure in the clear of the mounts that did not start: {e:?}"
    );
  }

  // The driver stopped answering when the shutdown began, before the
  // mounts cleared their files, and its socket went then. The lock of
  // its name goes here, after the clears. With no shutdown (a start
  // that failed), the socket goes here too.
  drop(driver);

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
/// ready; never, when disabled. The delay is counted from readiness
/// rather than process start, so the consuming app gets all of it to
/// read its config.
///
/// If a mount does not get ready, whatever the cause, the others keep
/// their secrets on this host. So the delay already counts from the
/// first mount that is ready, and starts again when every mount is
/// (Max, 2026-12-03).
///
/// A pass of a mount with `clear=true` can also stop with an error
/// and let files with contents stay on this host. The pass wrote
/// these files, or found them from a previous start that did not
/// clear them. Periphery then tries the mount again, and the files
/// stay. Because of this, the time also counts from such a pass (Max,
/// 2026-12-04, [ready::Token::left_files]). The time does not count
/// from such a pass of a mount with `clear=false`. The shutdown keeps
/// the files of that mount, and Periphery tries the mount again until
/// it is ready (Max, 2026-12-05).
///
/// If no mount is ready and no such pass occurs, Periphery waits. For
/// example, it cannot connect to Core, or it waits for the
/// onboarding. The files of a previous start that no pass found then
/// stay until Periphery stops.
///
/// When Periphery gives up on a mount, it clears that mount and does
/// not wait for the delay ([mount::mounts]). The result tells from
/// when the delay counted, for the line of the shutdown.
async fn auto_shutdown_after(
  duration: Option<Duration>,
) -> &'static str {
  auto_shutdown_timer(
    duration,
    ready::wait_first_ready(),
    ready::wait_all_ready(),
  )
  .await
}

/// [auto_shutdown_after], with the waits for the first mount and for
/// every mount (`first_ready`, `all_ready`). A test gives its own.
async fn auto_shutdown_timer(
  duration: Option<Duration>,
  first_ready: impl std::future::Future<Output = ()>,
  all_ready: impl std::future::Future<Output = ()>,
) -> &'static str {
  let Some(duration) = duration else {
    return std::future::pending().await;
  };
  tokio::select! {
    // First: the last mount can get ready at the end of the delay.
    biased;
    _ = all_ready => {}
    _ = async {
      first_ready.await;
      tokio::time::sleep(duration).await;
    } => {
      return "since the first mount became ready or left files after an error, and Periphery did not become healthy";
    }
  }
  info!(
    "All mounts are ready | auto shutdown in {}s",
    duration.as_secs()
  );
  tokio::time::sleep(duration).await;
  "since all mounts became ready"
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
    // Each mount has one blocking thread while it operates. The
    // default limit of the runtime is for the mounts of the
    // configuration and the short tasks. The declared mounts add
    // their maximum number to it.
    .max_blocking_threads(512 + declared::MAX_MOUNTS)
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
      since = auto_shutdown_after(auto_shutdown) => warn!(
        "Auto shutdown: {} elapsed {since}, unmounting filesystems...",
        config.auto_shutdown.trim()
      ),
    }
  };

  let mut app = tokio::spawn(app());

  let res = tokio::select! {
    res = &mut app => {
      // It ended on its own (every mount stopped, or was given up
      // on): the markers report a periphery which runs, and
      // nothing writes one on the way out.
      device::SHUTDOWN.trigger();
      ready::clear_markers();
      match res {
        Ok(res) => res,
        Err(e) => Err(e.into()),
      }
    },
    _ = shutdown => {
      device::SHUTDOWN.trigger();
      // Wake mount threads waiting on their triggers.
      ws::notify_shutdown();
      // Mounts are about to be cleared, so stop reporting ready
      // (or refused).
      ready::clear_markers();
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
          ready::clear_markers();
          tokio::task::block_in_place(flush_traces_blocking);
          std::process::exit(1);
        }
      }
      // Once more: a mount's first sync could have ended (and
      // written the marker) between the clear above and its check
      // of the shutdown.
      ready::clear_markers();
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
    Duration::from_secs(config.request_timeout_secs)
      .saturating_mul(2),
  )
}
