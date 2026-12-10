#[macro_use]
extern crate tracing;

use std::{net::SocketAddr, time::Duration};

use futures_util::FutureExt as _;
use mogh_server::axum_server::Handle;
use tokio::{
  signal::unix::{Signal, SignalKind, signal},
  task::JoinHandle,
};
use tracing::Instrument as _;

use cicada_client::entities::config::logger::{LOG_APP, LogApp};

use crate::config::core_config;

mod api;
mod audit;
mod auth;
mod base_policy;
mod clients;
mod config;
mod db;
mod encryption;
mod env_file;
mod ephemeral_devices;
mod filesystem_providers;
mod health;
mod interpolate;
mod names;
mod permission;
mod providers;
mod secret_providers;
mod supporter;
mod tasks;
mod ws;

/// How long the requests in flight get to finish once Core is told
/// to stop.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(30);

async fn app(handle: Handle<SocketAddr>) -> mogh_error::Result<()> {
  let startup_span = info_span!("CoreStartup");
  let config = core_config();

  async {
    info!("Cicada Core version: v{}", env!("CARGO_PKG_VERSION"));
    crate::config::warn_unknown_config_keys();

    // Login provider urls carrying credentials are refused over the
    // api, and here for the Core config: before the config is logged
    // below, which would print them.
    crate::auth::login_provider::ensure_static_provider_urls()?;

    match (
      config.pretty_startup_config,
      config.unsafe_unsanitized_startup_config,
    ) {
      (true, true) => info!("{:#?}", config),
      (true, false) => info!("{:#?}", config.sanitized()),
      (false, true) => info!("{:?}", config),
      (false, false) => info!("{:?}", config.sanitized()),
    }

    // A limiter locking the instance out, or one silently off.
    crate::config::check_auth_rate_limit(config)
      .map_err(|e| mogh_error::Error::msg(format!("[FATAL] {e:#}")))?;
    // A database pool which can't run a query.
    crate::config::check_database_pool(config)
      .map_err(|e| mogh_error::Error::msg(format!("[FATAL] {e:#}")))?;
    // A session secret which can be guessed offline from any token.
    crate::auth::check_session_jwts().map_err(|e| {
      mogh_error::Error::msg(format!(
        "[FATAL] Invalid 'jwt_secret' (CICADA_JWT_SECRET) | {e:#}"
      ))
    })?;

    // The tolerance is the clock skew (plus latency) allowed, and
    // how long the replay store keeps each signature: a minute is
    // plenty for any clock NTP keeps.
    mogh_auth_server::replay::check_timestamp_tolerance(
      &crate::auth::CicadaAuthImpl,
    )
    .map_err(|e| {
      mogh_error::Error::msg(format!(
        "[FATAL] Invalid 'signed_request_timestamp_tolerance_ms' \
        config: {e:#}"
      ))
    })?;
    // Before Core serves: a request signed before this process
    // started, which the previous one may have accepted (the store
    // starts empty), is refused for its time, so no request is
    // accepted again after a restart.
    crate::auth::SEEN_SIGNATURES.start();

    // Signed requests (devices, signing keys) are made for the
    // host of the address the client reaches Core at, and accepted
    // for these: an address without a host is a startup error,
    // rather than requests which never verify.
    let signed_request_hosts =
      crate::config::signed_request_hosts(config).map_err(|e| {
        mogh_error::Error::msg(format!("[FATAL] {e:#}"))
      })?;
    info!("Signed Request Hosts: {signed_request_hosts:?}");
    if crate::config::is_example_host(&config.host) {
      warn!(
        "'host' (CICADA_HOST) is the example value. Devices and \
        signing keys sign their requests for the address they reach \
        Core at, and Core refuses the ones not made for 'host' or one \
        of 'extra_hosts': set 'host' to the address of this Core"
      );
    }

    // The client ip drives the auth rate limiter and the cidr
    // whitelists, so an invalid trusted proxy list is a startup
    // error rather than a silent fallback: checked here, before
    // anything is stored, through the same `ServerConfig` method
    // `serve_app` takes the list from (which logs it).
    mogh_server::ServerConfig::trusted_proxies(&config).map_err(
      |e| {
        mogh_error::Error::msg(format!(
          "[FATAL] Invalid 'trusted_proxies' config | {e:#}"
        ))
      },
    )?;

    rustls::crypto::aws_lc_rs::default_provider()
      .install_default()
      .map_err(|_| {
        mogh_error::Error::msg(
          "Failed to install tls crypto provider",
        )
      })?;

    db::init().await?;

    // Core's id (`/id`, `GetCoreInfo`) is derived from the database
    // it runs on (one Core per database).
    info!("Core Id: {}", crate::config::init_core_id().await);

    // Init supporter key
    mogh_supporter::server::init::<crate::auth::CicadaAuthImpl>()
      .await
      .map_err(|e| {
        mogh_error::Error::msg(format!(
          "[FATAL] Failed to load the supporter key | {e:#}"
        ))
      })?;

    // A stored public key which is no Ed25519 key can never sign a
    // request Core accepts. Its holder only sees a 401: say what
    // has to be replaced.
    match db::query::signing_key::count_unusable_public_keys().await
    {
      Ok(unusable) => {
        for (kind, count) in unusable {
          warn!(
            "{count} stored {kind} public key(s) are not Ed25519 \
            keys, and can not authenticate: requests are verified as \
            Ed25519 signatures. Replace them (a new signing key or \
            onboarding key, a recovery key or a new public key for a \
            device)"
          );
        }
      }
      Err(e) => warn!(
        "Failed to check the stored public keys | {:#}",
        e.error
      ),
    }
    // The same for the keys which are refused, or would be, for
    // their missing post-quantum key.
    crate::auth::post_quantum::log_keys_without_post_quantum().await;

    // A new install gets its first encryption key (a Disk key with
    // the default and app flags), unless the config opts out. Done
    // before the keys load below, so the key is there to load, and
    // before Core takes requests, so nothing is refused for lack of
    // a key. A failure is logged, never fatal.
    crate::encryption::create_first_key_on_startup()
      .instrument(info_span!("CreateFirstEncryptionKey"))
      .await;

    // Every built-in role's row, at its built-in definition unless
    // it was edited: before Core takes requests, and before the base
    // policy grants the `base` role. A failure is logged: policies
    // keep the role rows they had.
    if let Err(e) = crate::db::query::role::sync_builtin_roles()
      .instrument(info_span!("SyncBuiltinRoles"))
      .await
    {
      error!("Failed to write the built-in roles | {:#}", e.error);
    }

    // A new install gets its base policy (every user lists the
    // providers, keys and users, and searches), unless the config
    // opts out.
    crate::base_policy::create_base_policy_on_startup()
      .instrument(info_span!("CreateBasePolicy"))
      .await;

    // New installs gets their first user when
    // `init_admin_username` is set.
    crate::auth::init_admin::create_init_admin_on_startup()
      .instrument(info_span!("CreateInitAdmin"))
      .await;

    // Load the self-loading encryption keys in the background, so
    // they are ready up front and failures (unreachable KMS, bad
    // key file) surface in logs at startup rather than on first
    // use. This never blocks startup; failed keys retry on use.
    tokio::spawn(
      crate::encryption::initialize_encryption_keys()
        .instrument(info_span!("InitializeEncryptionKeys")),
    );

    // Bring the users of the workload identity rules in line with
    // them (the config's rules removed, changed or disabled since
    // the last start). Never blocks startup.
    tokio::spawn(
      crate::auth::trusted_issuer::sync_workload_users_on_startup()
        .instrument(info_span!("SyncWorkloadUsers")),
    );

    // Remove the repository caches no filesystem source references
    // (left behind by provider purges while Core was down, say).
    // Each provider's caches go under its sync lock. Never blocks
    // startup.
    tokio::spawn(
      crate::filesystem_providers::git::sweep_caches()
        .instrument(info_span!("SweepRepositoryCaches")),
    );

    // The loops below run for the process lifetime, and their
    // spans with them: log context only, never exported (a span
    // exports once it closes). They are roots rather than children
    // of the startup span, since a span also closes only once
    // every child of it has — as children they would keep
    // CoreStartup open, and unexported, forever.

    // Sync the providers whose poll interval elapses.
    tokio::spawn(
      crate::filesystem_providers::poll_loop().instrument(
        info_span!(parent: None, "ProviderSync"),
      ),
    );

    // Flush connected devices' in-memory last_seen to the
    // database periodically.
    tokio::spawn(
      crate::ws::registry::flush_last_seen_loop().instrument(
        info_span!(parent: None, "DeviceLastSeenFlush"),
      ),
    );

    // Delete the ephemeral devices gone past their window, every
    // minute (see ephemeral_devices).
    tokio::spawn(
      crate::ephemeral_devices::sweep_loop().instrument(
        info_span!(parent: None, "EphemeralDeviceSweep"),
      ),
    );

    // Prune audit log records and the devices' hook run logs past
    // their retention settings, once now and then hourly. Zero
    // keeps forever (or, for the cap, uncapped).
    if config.audit_log_retention_days > 0
      || config.device_log_retention_days > 0
      || config.device_log_retention_cap > 0
    {
      tokio::spawn(
        crate::audit::prune_loop(
          config.audit_log_retention_days,
          config.device_log_retention_days,
          config.device_log_retention_cap,
        )
        .instrument(info_span!(parent: None, "RetentionPrune")),
      );
    }

    mogh_error::Ok(())
  }
  .instrument(startup_span)
  .await?;

  mogh_server::serve_app(api::app(), config, handle)
    .await
    .map_err(Into::into)
}

/// The config loads before the async runtime starts: a `cicada:`
/// source of it (mogh_config's `cicada` feature) is fetched with
/// blocking I/O, which must not run on a runtime thread (debug
/// builds panic there, release builds block a worker).
fn main() -> mogh_error::Result<()> {
  dotenvy::dotenv().ok();

  // `ccore --health`: the container healthcheck probes the running
  // Core and exits, without logging or a second server, and without
  // the config's `cicada:` sources (see [config::probe_config]).
  if std::env::args().skip(1).any(|arg| arg == "--health") {
    let healthy = match config::probe_config() {
      Ok(config) => tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(health::probe(&config)),
      Err(e) => {
        eprintln!("Failed to load the config to probe with | {e:#}");
        false
      }
    };
    std::process::exit(if healthy { 0 } else { 1 });
  }

  let config = core_config();
  tokio::runtime::Builder::new_multi_thread()
    .enable_all()
    .build()?
    .block_on(run(config))
}

/// Core, until it is told to stop (see [shut_down]).
async fn run(
  config: &'static cicada_client::entities::config::core::CoreConfig,
) -> mogh_error::Result<()> {
  mogh_logger::init(config.logging.with_app(LogApp {
    version: Some(env!("CARGO_PKG_VERSION")),
    ..LOG_APP
  }))?;

  let mut signals = ShutdownSignals::listen([
    (SignalKind::terminate(), "SIGTERM"),
    (SignalKind::interrupt(), "SIGINT"),
  ])?;
  let handle = Handle::new();
  let mut server = tokio::spawn(app(handle.clone()));

  let res = tokio::select! {
    res = &mut server => joined(res),
    signal = signals.recv() => {
      shut_down(signal, &handle, server, &mut signals).await
    }
  };
  flush_traces().await;
  res
}

/// The signals Core stops on.
struct ShutdownSignals([(Signal, &'static str); 2]);

impl ShutdownSignals {
  /// Listens for the `signals` (kind, name) from now on.
  fn listen(
    signals: [(SignalKind, &'static str); 2],
  ) -> std::io::Result<Self> {
    let [(first, first_name), (second, second_name)] = signals;
    Ok(Self([
      (signal(first)?, first_name),
      (signal(second)?, second_name),
    ]))
  }

  /// The name of the next of the signals received.
  async fn recv(&mut self) -> &'static str {
    let [(first, first_name), (second, second_name)] = &mut self.0;
    tokio::select! {
      _ = first.recv() => first_name,
      _ = second.recv() => second_name,
    }
  }
}

/// Stops Core gracefully once `signal` arrived: the server stops
/// accepting connections, the device websockets close with a normal
/// close ([shutdown_all](crate::ws::registry::shutdown_all)), the
/// requests in flight get to finish ([drain], [SHUTDOWN_GRACE] at
/// most, a second signal cuts it short), then the work which
/// outlives its request ([tasks]: the requests tunneled over the
/// websockets, the audit records) for [tasks::TASK_GRACE] at most,
/// and Core exits. A Core still starting up, which serves nothing
/// yet, stops at once.
async fn shut_down(
  signal: &str,
  handle: &Handle<SocketAddr>,
  server: JoinHandle<mogh_error::Result<()>>,
  signals: &mut ShutdownSignals,
) -> mogh_error::Result<()> {
  if handle.listening().now_or_never().flatten().is_none() {
    info!("{signal} received during startup, stopping");
    server.abort();
    return Ok(());
  }
  info!(
    "{signal} received, shutting down: waiting up to {}s for the \
    requests in flight (send it again to stop at once)",
    SHUTDOWN_GRACE.as_secs()
  );
  // The listener closes first. Then the devices are told Core is
  // going away (they reconnect with backoff), their liveness
  // flushed: an upgraded connection is no longer one the drain
  // waits for, and a device would keep tunneling new requests
  // through it the whole drain. Nothing new is dispatched over a
  // websocket from here; the requests in flight finish below.
  handle.graceful_shutdown(Some(SHUTDOWN_GRACE));
  tasks::close();
  crate::ws::registry::shutdown_all().await;
  // A second signal stops at once, whichever wait it arrives in.
  let mut cut_short = false;
  let res = drain(handle, server, SHUTDOWN_GRACE, async {
    signals.recv().await;
    cut_short = true;
  })
  .await;
  if !cut_short {
    tokio::select! {
      _ = tasks::wait() => {}
      _ = signals.recv() => {
        warn!("Stopping without waiting for the tasks in flight");
      }
    }
  }
  info!("Shut down");
  res
}

/// Stops the server gracefully: it accepts no more connections, and
/// the requests in flight get to finish, for `grace` at most or
/// until `cut_short` resolves (then they are dropped). Returns once
/// the server stopped.
async fn drain(
  handle: &Handle<SocketAddr>,
  mut server: JoinHandle<mogh_error::Result<()>>,
  grace: Duration,
  cut_short: impl Future,
) -> mogh_error::Result<()> {
  handle.graceful_shutdown(Some(grace));
  tokio::select! {
    res = &mut server => joined(res),
    _ = cut_short => {
      warn!("Stopping without waiting for the requests in flight");
      handle.shutdown();
      joined(server.await)
    }
  }
}

/// The result of the server task.
fn joined(
  res: Result<mogh_error::Result<()>, tokio::task::JoinError>,
) -> mogh_error::Result<()> {
  match res {
    Ok(res) => res,
    Err(e) => Err(e.into()),
  }
}

/// Exports the spans still queued for the OTLP endpoint before the
/// process exits ([mogh_logger::shutdown], a no-op without one):
/// the exporter sends in batches, and whatever is queued at exit is
/// lost otherwise. It blocks, so off the async runtime threads.
async fn flush_traces() {
  match tokio::task::spawn_blocking(mogh_logger::shutdown).await {
    Ok(Ok(())) => {}
    Ok(Err(e)) => warn!("Failed to flush traces | {e:#}"),
    Err(e) => warn!("Failed to flush traces | {e:?}"),
  }
}

#[cfg(test)]
mod tests {
  use std::time::Instant;

  use super::*;

  /// Each of the signals is received, by its name. (User signals
  /// here: the test process keeps its own SIGINT / SIGTERM.)
  #[tokio::test]
  async fn shutdown_signals_are_received() {
    let mut signals = ShutdownSignals::listen([
      (SignalKind::user_defined1(), "SIGUSR1"),
      (SignalKind::user_defined2(), "SIGUSR2"),
    ])
    .unwrap();
    assert!(signals.recv().now_or_never().is_none());
    for (signal, name) in
      [(libc::SIGUSR2, "SIGUSR2"), (libc::SIGUSR1, "SIGUSR1")]
    {
      // SAFETY: raises a signal the listener above handles.
      assert_eq!(unsafe { libc::raise(signal) }, 0);
      let received =
        tokio::time::timeout(Duration::from_secs(5), signals.recv())
          .await
          .unwrap();
      assert_eq!(received, name);
    }
  }

  struct Local;

  impl mogh_server::ServerConfig for Local {
    fn bind_ip(&self) -> &str {
      "127.0.0.1"
    }
    fn port(&self) -> u16 {
      0
    }
  }

  /// Serves `/slow` (half a second, announcing itself on `started`)
  /// and `/stuck` (never answers) as Core serves its app.
  async fn serve(
    started: tokio::sync::mpsc::UnboundedSender<()>,
  ) -> (
    Handle<SocketAddr>,
    JoinHandle<mogh_error::Result<()>>,
    String,
  ) {
    let app = axum::Router::new()
      .route(
        "/slow",
        axum::routing::get(move || async move {
          let _ = started.send(());
          tokio::time::sleep(Duration::from_millis(500)).await;
          "done"
        }),
      )
      .route(
        "/stuck",
        axum::routing::get(|| async {
          std::future::pending::<()>().await;
          "never"
        }),
      );
    let handle = Handle::new();
    let server = tokio::spawn({
      let handle = handle.clone();
      async move {
        mogh_server::serve_app(app, Local, handle)
          .await
          .map_err(Into::into)
      }
    });
    let addr = handle.listening().await.unwrap();
    (handle, server, format!("http://{addr}"))
  }

  /// Stopping lets the requests in flight finish while new
  /// connections are refused, and returns once they did. A request
  /// outlasting the grace is dropped at its end, or once the stop is
  /// cut short.
  #[tokio::test]
  async fn draining_finishes_the_requests_in_flight() {
    let (started_tx, mut started) =
      tokio::sync::mpsc::unbounded_channel();
    let (handle, server, url) = serve(started_tx).await;
    let slow = tokio::spawn(
      reqwest::Client::new().get(format!("{url}/slow")).send(),
    );
    started.recv().await.unwrap();
    let begun = Instant::now();
    let drained = tokio::spawn(async move {
      drain(
        &handle,
        server,
        Duration::from_secs(20),
        std::future::pending::<()>(),
      )
      .await
    });
    // The listener closes at once, the request is still running.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
      reqwest::Client::new()
        .get(format!("{url}/slow"))
        .send()
        .await
        .is_err(),
      "a new connection was accepted while stopping"
    );
    let response = slow.await.unwrap().unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "done");
    drained.await.unwrap().unwrap();
    assert!(begun.elapsed() < Duration::from_secs(10));

    // A request which never finishes: dropped once the grace ends...
    let (started_tx, _started) =
      tokio::sync::mpsc::unbounded_channel();
    let (handle, server, url) = serve(started_tx).await;
    let stuck = tokio::spawn(
      reqwest::Client::new().get(format!("{url}/stuck")).send(),
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    let begun = Instant::now();
    drain(
      &handle,
      server,
      Duration::from_millis(300),
      std::future::pending::<()>(),
    )
    .await
    .unwrap();
    let took = begun.elapsed();
    assert!(
      took >= Duration::from_millis(300)
        && took < Duration::from_secs(10),
      "{took:?}"
    );
    assert!(stuck.await.unwrap().is_err());

    // ...or once the stop is cut short (a second signal).
    let (started_tx, _started) =
      tokio::sync::mpsc::unbounded_channel();
    let (handle, server, url) = serve(started_tx).await;
    let stuck = tokio::spawn(
      reqwest::Client::new().get(format!("{url}/stuck")).send(),
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    let begun = Instant::now();
    drain(
      &handle,
      server,
      Duration::from_secs(60),
      tokio::time::sleep(Duration::from_millis(200)),
    )
    .await
    .unwrap();
    assert!(begun.elapsed() < Duration::from_secs(10));
    assert!(stuck.await.unwrap().is_err());
  }
}
