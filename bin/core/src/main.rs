#[macro_use]
extern crate tracing;

use tracing::Instrument as _;

use cicada_client::entities::config::core::CoreConfig;

use crate::config::{core_config, init_core_keys};

mod api;
mod auth;
mod clients;
mod config;
mod db;
mod encryption;
mod env_file;
mod filesystem_providers;
mod health;
mod interpolate;
mod permission;
mod secret_providers;
mod supporter;
mod ws;

async fn app() -> mogh_error::Result<()> {
  let startup_span = info_span!("CoreStartup");
  let config = core_config();

  async {
    info!("Cicada Core version: v{}", env!("CARGO_PKG_VERSION"));

    // Issuer / login provider urls carrying credentials are refused
    // over the api, and here for the Core config: before the config
    // is logged below, which would print them.
    crate::auth::trusted_issuer::ensure_static_issuer_urls()?;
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

    // Setting zero for max attempts would refuse every
    // authentication attempt, locking the instance out.
    if config.auth_rate_limit_max_attempts < 1 {
      return Err(mogh_error::Error::msg(
        "[FATAL] Invalid 'auth_rate_limit_max_attempts' config: must be at \
         least 1 (use 'auth_rate_limit_disabled' to turn the \
         limiter off)",
      ));
    }

    // The tolerance is also the replay window of a captured signed
    // request: a minute is plenty for any clock NTP keeps.
    if config.signed_request_timestamp_tolerance_ms
      > crate::auth::replay::MAX_TIMESTAMP_TOLERANCE_MS
    {
      return Err(mogh_error::Error::msg(format!(
        "[FATAL] Invalid 'signed_request_timestamp_tolerance_ms' \
        config: at most {} (a minute)",
        crate::auth::replay::MAX_TIMESTAMP_TOLERANCE_MS
      )));
    }

    // Init + log public key. A private key Core can't use stops
    // the startup here.
    let core_keys = init_core_keys()
      .map_err(|e| mogh_error::Error::msg(format!("[FATAL] {e:#}")))?;
    info!("Public Key: {}", core_keys.load().public);

    // Signed requests (devices, signing keys) are made for the
    // host of the address the client reaches Core at, and accepted
    // for these: an address without a host is a startup error,
    // rather than requests which never verify.
    let signed_request_hosts =
      crate::config::signed_request_hosts(config).map_err(|e| {
        mogh_error::Error::msg(format!("[FATAL] {e:#}"))
      })?;
    info!("Signed Request Hosts: {signed_request_hosts:?}");
    if config.host == CoreConfig::default().host {
      warn!(
        "'host' (CICADA_HOST) is the example value. Devices and \
        signing keys sign their requests for the address they reach \
        Core at, and Core refuses the ones not made for 'host' or one \
        of 'extra_hosts': set 'host' to the address of this Core"
      );
    }

    // The client ip drives the auth rate limiter and the cidr
    // whitelists, so an invalid trusted proxy list is a startup
    // error rather than a silent fallback.
    let trusted_proxies = mogh_server::TrustedProxies::from_config(
      &config.trusted_proxies,
    )
    .map_err(|e| e.context("Invalid 'trusted_proxies' config"))?;
    info!("Trusted Proxies: {trusted_proxies:?}");

    rustls::crypto::aws_lc_rs::default_provider()
      .install_default()
      .map_err(|_| {
        mogh_error::Error::msg(
          "Failed to install tls crypto provider",
        )
      })?;

    db::init().await?;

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

    // A new install gets its first encryption key (a Disk key with
    // the default and app flags), unless the config opts out. Done
    // before the keys load below, so the key is there to load, and
    // before Core takes requests, so nothing is refused for lack of
    // a key. A failure is logged, never fatal.
    crate::encryption::create_first_key_on_startup()
      .instrument(info_span!("CreateFirstEncryptionKey"))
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

    // The loops below run for the process lifetime, and their
    // spans with them: log context only, never exported (a span
    // exports once it closes). They are roots rather than children
    // of the startup span, since a span also closes only once
    // every child of it has — as children they would keep
    // CoreStartup open, and unexported, forever.

    // Sync filesystem providers whose poll interval elapses.
    tokio::spawn(
      crate::filesystem_providers::poll_loop().instrument(
        info_span!(parent: None, "FilesystemProviderSync"),
      ),
    );

    // Flush connected devices' in-memory last_seen to the
    // database periodically.
    tokio::spawn(
      crate::ws::registry::flush_last_seen_loop().instrument(
        info_span!(parent: None, "DeviceLastSeenFlush"),
      ),
    );

    // Prune audit log records past the retention window, once now
    // and then hourly. Zero days keeps the trail forever.
    if config.audit_log_retention_days > 0 {
      tokio::spawn(
        crate::api::audit::prune_loop(
          config.audit_log_retention_days,
        )
        .instrument(info_span!(parent: None, "AuditLogPrune")),
      );
    }

    mogh_error::Ok(())
  }
  .instrument(startup_span)
  .await?;

  mogh_server::serve_app(api::app(), config, None)
    .await
    .map_err(Into::into)
}

#[tokio::main]
async fn main() -> mogh_error::Result<()> {
  dotenvy::dotenv().ok();

  // `ccore --health`: the container healthcheck probes the running
  // Core and exits, without logging or a second server.
  if std::env::args().skip(1).any(|arg| arg == "--health") {
    std::process::exit(if health::probe().await { 0 } else { 1 });
  }

  let config = core_config();
  mogh_logger::init(&config.logging)?;

  let mut term_signal = tokio::signal::unix::signal(
    tokio::signal::unix::SignalKind::terminate(),
  )?;

  let res = tokio::select! {
    res = tokio::spawn(app()) => match res {
      Ok(res) => res,
      Err(e) => Err(e.into()),
    },
    _ = term_signal.recv() => {
      // Tell connected devices Core is going away (they reconnect
      // with backoff) and flush their liveness before exiting.
      crate::ws::registry::shutdown_all().await;
      Ok(())
    }
  };
  flush_traces().await;
  res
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
