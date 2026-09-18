//! The link to Core: one supervised websocket carrying the read /
//! write requests of ws-transport mounts (see [cicada_client::ws]
//! and [crate::api]), plus the pushed change events and commands
//! that drive every mount's sync loop.
//!
//! - [CoreConnection] is the blocking request facade the (synchronous)
//!   sync loops and FUSE handlers call — the same generic
//!   `read` / `write` shape the old HTTP client had. While the
//!   socket is down requests fail fast with
//!   [WsDisconnected], so filesystem users degrade into quick
//!   errors instead of hanging.
//! - [supervisor] owns the connection: connect (onboarding on
//!   401), reconnect with backoff, and routing pushes into the
//!   [MountTrigger]s the mount loops wait on in place of a fixed
//!   sleep.

use std::{
  sync::{
    Arc, Condvar, Mutex, OnceLock, RwLock, Weak,
    atomic::{AtomicBool, Ordering},
  },
  time::{Duration, Instant},
};

use anyhow::anyhow;
use cicada_client::{
  api::ws::{
    ChangeEvent, DeviceCommand, MountInfo, WS_PROTOCOL, WsHello,
  },
  ws::{WsConnectOptions, WsConnection, WsDisconnected, WsPush},
};
use serde::{Serialize, de::DeserializeOwned};
use tracing::Instrument as _;

use crate::config::periphery_config;

const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
/// A connection that stayed up at least this long was healthy, so
/// the reconnect after it starts back at [INITIAL_BACKOFF]. One
/// that died sooner — or that Core kicked — keeps escalating
/// instead (compare `mount::BACKOFF_RESET_AFTER`).
const HEALTHY_AFTER: Duration = Duration::from_secs(15);

// ===================
// = CORE CONNECTION =
// ===================

pub struct CoreConnection {
  handle: tokio::runtime::Handle,
  connection: RwLock<Option<WsConnection>>,
  connected: tokio::sync::watch::Sender<bool>,
  request_timeout: Duration,
}

static LINK: OnceLock<CoreConnection> = OnceLock::new();

/// Initializes the link. Called from async context (captures the
/// runtime handle) before anything can request.
pub fn init() -> &'static CoreConnection {
  LINK.get_or_init(|| CoreConnection {
    handle: tokio::runtime::Handle::current(),
    connection: RwLock::new(None),
    connected: tokio::sync::watch::channel(false).0,
    request_timeout: Duration::from_secs(
      periphery_config().core_request_timeout_secs,
    ),
  })
}

pub fn link() -> &'static CoreConnection {
  LINK
    .get()
    .expect("Core link used before it was initialized")
}

impl CoreConnection {
  fn connection(&self) -> Option<WsConnection> {
    self
      .connection
      .read()
      .expect("connection lock poisoned")
      .clone()
      .filter(|conn| !conn.is_closed())
  }

  /// A typed read over the socket, blocking the calling thread.
  /// Fails fast with [WsDisconnected] while the socket is down.
  pub fn read<T>(&self, request: T) -> anyhow::Result<T::Response>
  where
    T: Serialize + cicada_client::api::read::CicadaReadRequest,
    T::Response: DeserializeOwned,
  {
    let Some(conn) = self.connection() else {
      return Err(WsDisconnected.into());
    };
    self.block_on_request(conn.read(request))
  }

  /// A typed write over the socket, blocking the calling thread.
  pub fn write<T>(&self, request: T) -> anyhow::Result<T::Response>
  where
    T: Serialize + cicada_client::api::write::CicadaWriteRequest,
    T::Response: DeserializeOwned,
  {
    let Some(conn) = self.connection() else {
      return Err(WsDisconnected.into());
    };
    self.block_on_request(conn.write(request))
  }

  /// Runs the request future on the runtime from this (non-async)
  /// thread, bounded by `core_request_timeout`. Mount sync loops
  /// run on `spawn_blocking` threads and FUSE handlers on fuser's
  /// own threads, so blocking here never stalls the runtime.
  fn block_on_request<R>(
    &self,
    request: impl Future<Output = anyhow::Result<R>>,
  ) -> anyhow::Result<R> {
    self.handle.block_on(async {
      match tokio::time::timeout(self.request_timeout, request).await
      {
        Ok(res) => res,
        Err(_) => Err(anyhow!(
          "Request timed out after {}s",
          self.request_timeout.as_secs()
        )),
      }
    })
  }
}

/// Whether the link is connected right now. For blocking threads
/// (the mount loops) polling for a reconnect without the runtime;
/// false before [init].
pub fn is_connected() -> bool {
  LINK.get().is_some_and(|link| *link.connected.borrow())
}

/// Resolves once the link is connected (used at startup: mounts
/// wait for the first connection). Errors on shutdown.
pub async fn wait_connected() -> anyhow::Result<()> {
  let mut connected = link().connected.subscribe();
  loop {
    if *connected.borrow() {
      return Ok(());
    }
    if crate::should_shutdown() {
      return Err(anyhow!("Shutdown requested during startup"));
    }
    tokio::select! {
      _ = connected.changed() => {}
      _ = tokio::time::sleep(Duration::from_millis(250)) => {}
    }
  }
}

// ==============
// = SUPERVISOR =
// ==============

/// Set once the mounts have finished (flush included): the
/// supervisor then closes the socket and exits. Distinct from
/// SHOULD_SHUTDOWN — the link must outlive the mounts so the
/// final rw write-back has a socket to use.
static LINK_SHUTDOWN: AtomicBool = AtomicBool::new(false);

fn link_shutdown() -> bool {
  LINK_SHUTDOWN.load(Ordering::SeqCst)
}

/// Called after the mounts are done: closes the link.
pub fn shutdown_link() {
  LINK_SHUTDOWN.store(true, Ordering::SeqCst);
  if let Some(link) = LINK.get()
    && let Some(conn) = link.connection()
  {
    conn.close();
  }
}

/// The declared mounts, sent in Hello. Seeded with a best-effort
/// parse of the raw specs before the first connect (mount option
/// resolution itself needs the connection), then replaced with
/// the resolved set by [set_mounts], which re-Hellos.
static MOUNTS: Mutex<Vec<MountInfo>> = Mutex::new(Vec::new());

pub fn seed_mounts(mounts: Vec<MountInfo>) {
  *MOUNTS.lock().expect("mounts lock poisoned") =
    normalize_mounts(mounts);
}

/// Every Hello carries the declaration, and Core stores it per
/// connection and re-resolves its event subscriptions from it, so
/// it stays small. Identical declarations (the same filesystem
/// mounted twice, the preliminary parse resolving two specs to the
/// same reference) collapse into one, and a runaway config is
/// truncated rather than sent.
const MAX_DECLARED_MOUNTS: usize = 256;

fn normalize_mounts(mounts: Vec<MountInfo>) -> Vec<MountInfo> {
  let declared = mounts.len();
  let mut unique = Vec::<MountInfo>::with_capacity(declared);
  for mount in mounts {
    if !unique.contains(&mount) {
      unique.push(mount);
    }
  }
  if unique.len() > MAX_DECLARED_MOUNTS {
    warn!(
      "Declaring only the first {MAX_DECLARED_MOUNTS} of {} mounts to Core | the rest still mount, they are just not listed on the device",
      unique.len()
    );
    unique.truncate(MAX_DECLARED_MOUNTS);
  }
  unique
}

/// Replaces the declared mounts and refreshes Core's view over
/// the live connection. Called once per process (from
/// `mount::mounts()` after option resolution): concurrent callers
/// with different sets would race the supervisor's own
/// post-connect re-Hello with no ordering guarantee.
pub fn set_mounts(mounts: Vec<MountInfo>) {
  *MOUNTS.lock().expect("mounts lock poisoned") =
    normalize_mounts(mounts);
  if let Some(link) = LINK.get()
    && let Some(conn) = link.connection()
  {
    let hello = hello_frame();
    link.handle.spawn(async move {
      let _ = conn.send_hello(hello).await;
    });
  }
}

fn hello_frame() -> WsHello {
  WsHello {
    protocol: WS_PROTOCOL,
    version: env!("CARGO_PKG_VERSION").to_string(),
    mounts: MOUNTS.lock().expect("mounts lock poisoned").clone(),
  }
}

/// Owns the websocket for the process lifetime: connect
/// (onboarding on 401), serve until the connection dies, back
/// off, reconnect. Spawned once at startup; exits only on
/// [shutdown_link].
///
/// Spans: one `CoreConnect` per attempt (see [connect]), closed
/// once its outcome is known, and one `CoreConnection` over each
/// live connection, closed when it dies. Never one over the loop
/// itself: a span that never closes never exports, and everything
/// nested in it would point at a parent that never arrives.
pub async fn supervisor() {
  let link = init();
  let config = periphery_config();
  // Floor: anywhere near Core's 20s ping period, a healthy but
  // briefly delayed ping would tear the connection down and force
  // a full resync — the exact storm a low value would cause. Two
  // ping periods plus slack; anything below is a config typo.
  let silence_timeout_secs = config.ws_silence_timeout_secs.max(45);
  if silence_timeout_secs != config.ws_silence_timeout_secs {
    warn!(
      "ws_silence_timeout_secs = {} is too close to Core's 20s ping period, using {silence_timeout_secs}s",
      config.ws_silence_timeout_secs
    );
  }
  let options = WsConnectOptions {
    insecure_skip_verify: config.core_tls_insecure_skip_verify,
    connect_timeout: Duration::from_secs(
      config.core_connect_timeout_secs,
    ),
    silence_timeout: Duration::from_secs(silence_timeout_secs),
  };
  let max_backoff =
    Duration::from_secs(config.ws_reconnect_max_backoff_secs.max(1));
  let mut backoff = INITIAL_BACKOFF;
  let mut was_connected = false;
  let mut attempt: u64 = 0;

  while !link_shutdown() {
    attempt += 1;
    let connect_span =
      info_span!("CoreConnect", attempt, reconnect = was_connected);
    match connect(&options, was_connected)
      .instrument(connect_span)
      .await
    {
      Connect::Connected(conn, push_rx, declared_mounts) => {
        was_connected = true;
        let connected_at = Instant::now();
        let connection_span = info_span!(
          "CoreConnection",
          attempt,
          device = %conn.welcome.device_id.0
        );
        let kicked = async {
          info!(
            "Connected to Core websocket as device {}",
            conn.welcome.device_id.0
          );
          crate::recover::warn_if_unused();
          // A reconnect may follow a device update (a max age set
          // or shortened), or the onboarding / recovery the startup
          // check could not ask past.
          crate::rotate::check_soon();
          *link
            .connection
            .write()
            .expect("connection lock poisoned") = Some(conn.clone());
          // A shutdown_link racing the connect saw no stored
          // connection to close: re-check now that it is stored.
          if link_shutdown() {
            conn.close();
          }
          // Same race for set_mounts: re-declare if the mounts
          // moved between the Hello snapshot and now.
          let current = hello_frame();
          if current.mounts != declared_mounts {
            let _ = conn.send_hello(current).await;
          }
          let _ = link.connected.send(true);
          // Every mount syncs on (re)connect: anything may have
          // changed while disconnected.
          wake_all();

          run_connection(&conn, push_rx).await
        }
        .instrument(connection_span)
        .await;

        *link.connection.write().expect("connection lock poisoned") =
          None;
        let _ = link.connected.send(false);
        if link_shutdown() {
          continue;
        }
        // A connection Core kicked, or one that died within
        // seconds, was not healthy: keep escalating the backoff
        // instead of reconnecting at once. Two peripheries sharing
        // a device key otherwise supersede each other in a tight
        // loop, every reconnect a full resync of every mount.
        // A rotation retired the key this session was admitted
        // under: nothing is wrong, reconnect at once under the new
        // key (the client already signs with it).
        if kicked
          .as_deref()
          .is_some_and(|reason| reason.contains("public key removed"))
        {
          info!("Reconnecting under the rotated device key");
          backoff = INITIAL_BACKOFF;
          continue;
        }
        if kicked.is_some() || connected_at.elapsed() < HEALTHY_AFTER
        {
          warn!(
            "Lost Core websocket connection, reconnecting in {}s...",
            backoff.as_secs()
          );
          backoff = sleep_backoff(backoff, max_backoff).await;
        } else {
          backoff = INITIAL_BACKOFF;
          warn!("Lost Core websocket connection, reconnecting...");
        }
      }
      // Just onboarded: the next connect should authenticate, so
      // no backoff before it.
      Connect::Onboarded => {}
      Connect::Failed => {
        backoff = sleep_backoff(backoff, max_backoff).await;
      }
    }
  }
}

/// The outcome of one connection attempt, see [connect].
enum Connect {
  /// Connected and welcomed: serve it. Carries the mounts the
  /// Hello declared, for the re-declare race check.
  Connected(
    WsConnection,
    tokio::sync::mpsc::Receiver<WsPush>,
    Vec<MountInfo>,
  ),
  /// The upgrade came back UNAUTHORIZED and onboarding went
  /// through (or found the device already there): connect again
  /// right away.
  Onboarded,
  /// Anything else, already logged: back off first.
  Failed,
}

/// One connection attempt: client init (which may fetch Core's
/// public key over HTTP, so it fails while Core is unreachable),
/// the signed upgrade with the Hello / Welcome handshake, and
/// onboarding when the upgrade says the device is unknown. The
/// blocking steps run on their own threads, inside this attempt's
/// span.
async fn connect(
  options: &WsConnectOptions,
  was_connected: bool,
) -> Connect {
  let span = tracing::Span::current();
  let client = match tokio::task::spawn_blocking(move || {
    span.in_scope(crate::onboard::try_cicada)
  })
  .await
  {
    Ok(Ok(client)) => client,
    Ok(Err(e)) => {
      warn!("Failed to initialize Cicada client | {e:#}");
      return Connect::Failed;
    }
    Err(e) => {
      error!("Client init task failed | {e:?}");
      return Connect::Failed;
    }
  };

  let hello = hello_frame();
  let declared_mounts = hello.mounts.clone();
  let e = match client.connect_ws(hello, options).await {
    Ok((conn, push_rx)) => {
      return Connect::Connected(conn, push_rx, declared_mounts);
    }
    Err(e) => e,
  };

  let status = e.downcast_ref::<http::StatusCode>().copied();
  let expired = crate::onboard::key_expired(&e);
  if status == Some(http::StatusCode::UNAUTHORIZED) || expired {
    // Not a known device, or its key expired: recover or onboard,
    // then retry the connect immediately.
    let span = tracing::Span::current();
    match tokio::task::spawn_blocking(move || {
      span.in_scope(|| crate::onboard::regain_access(expired))
    })
    .await
    {
      Ok(Ok(())) => return Connect::Onboarded,
      Ok(Err(e)) => error!("{e:#}"),
      Err(e) => error!("Onboarding task failed | {e:?}"),
    }
  } else if status == Some(http::StatusCode::FORBIDDEN) {
    // Known but disabled: onboarding cannot help — wait for an
    // operator to re-enable the device.
    info!("This device is disabled on Core, waiting to retry...");
  } else if was_connected {
    warn!("Failed to reconnect to Core websocket | {e:#}");
  } else {
    warn!("Failed to connect to Core websocket | {e:#}");
  }
  Connect::Failed
}

/// Sleeps `backoff` (±25% jitter, so peripheries that lost Core
/// together do not all reconnect in the same instant) and returns
/// the next, doubled backoff.
async fn sleep_backoff(
  backoff: Duration,
  max_backoff: Duration,
) -> Duration {
  let jittered = backoff.mul_f64(rand::random_range(0.75..=1.25));
  // In 250ms increments so link shutdown stays responsive.
  let deadline = Instant::now() + jittered;
  while Instant::now() < deadline && !link_shutdown() {
    tokio::time::sleep(Duration::from_millis(250)).await;
  }
  (backoff * 2).min(max_backoff)
}

/// Serves one live connection: routes pushes into the mount
/// triggers until the connection dies or the link shuts down.
/// Returns the reason when Core kicked the connection.
async fn run_connection(
  conn: &WsConnection,
  mut push_rx: tokio::sync::mpsc::Receiver<WsPush>,
) -> Option<String> {
  let mut kicked = None;
  loop {
    tokio::select! {
      _ = conn.closed() => {
        // Core queues its courtesy Kick right before closing, so
        // both are often ready together and the close may win the
        // select: take a Kick still sitting in the channel, so the
        // reason (and the reconnect policy it decides) is known.
        while let Ok(WsPush::Kick(reason)) = push_rx.try_recv() {
          note_kick(&reason);
          kicked = Some(reason);
        }
        return kicked;
      }
      push = push_rx.recv() => {
        match push {
          None => return kicked,
          Some(WsPush::Events(events)) => {
            for event in events {
              route_event(&event);
            }
          }
          Some(WsPush::Command(DeviceCommand::ForceSync {})) => {
            info!("Core requested a sync of every mount");
            wake_all();
          }
          Some(WsPush::Command(DeviceCommand::RotateKey {})) => {
            info!("Core requested a device key rotation");
            crate::rotate::request();
          }
          Some(WsPush::Kick(reason)) => {
            note_kick(&reason);
            kicked = Some(reason);
          }
        }
      }
    }
    if link_shutdown() {
      conn.close();
      return kicked;
    }
  }
}

/// Logs Core's reason for closing the connection.
fn note_kick(reason: &str) {
  if reason.contains("superseded") {
    warn!(
      "Core is closing the connection: {reason} | another periphery connected with this device's key — two instances sharing one private key kick each other off in turns, give each its own device"
    );
  } else {
    info!("Core is closing the connection: {reason}");
  }
}

// ==================
// = MOUNT TRIGGERS =
// ==================

/// Why a [MountTrigger::wait] returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WakeReason {
  /// A change event (or reconnect / ForceSync) marked the mount
  /// dirty: sync now (after the debounce).
  Triggered,
  /// The reconcile interval elapsed with no event: run the
  /// periodic full sync anyway (bounds staleness against dropped
  /// events and undetectable remote changes).
  Timeout,
  /// Shutdown was requested.
  Shutdown,
}

struct TriggerInner {
  /// The filesystem id this mount serves, for
  /// [ChangeEvent::FilesystemChanged] routing.
  filesystem: Option<String>,
  /// Whether the mount's contents depend on secret environments
  /// (interpolated filesystem mounts, env file mounts):
  /// [ChangeEvent::EnvironmentsChanged] routes to these. Coarse
  /// on purpose — a spurious wake costs one change-gated sync.
  env_dependent: bool,
  dirty: Mutex<bool>,
  cond: Condvar,
}

/// The event-driven replacement for the mount loops' interval
/// sleep. Registered per mount attempt; drops deregister (the
/// registry holds weak references). Clones share the dirty flag
/// (and keep the registration alive): the local change watcher
/// holds one to wake the mount thread from its callback.
#[derive(Clone)]
pub struct MountTrigger(Arc<TriggerInner>);

static TRIGGERS: Mutex<Vec<Weak<TriggerInner>>> =
  Mutex::new(Vec::new());

pub fn register_trigger(
  filesystem: Option<String>,
  env_dependent: bool,
) -> MountTrigger {
  let inner = Arc::new(TriggerInner {
    filesystem,
    env_dependent,
    dirty: Mutex::new(false),
    cond: Condvar::new(),
  });
  let mut triggers = TRIGGERS.lock().expect("triggers lock poisoned");
  triggers.retain(|trigger| trigger.strong_count() > 0);
  triggers.push(Arc::downgrade(&inner));
  MountTrigger(inner)
}

impl MountTrigger {
  /// Blocks until an event marks this mount dirty, `max` elapses,
  /// or shutdown. Waits in short increments so a shutdown racing
  /// registration can never hang the thread.
  pub fn wait(&self, max: Duration) -> WakeReason {
    let deadline = Instant::now() + max;
    let mut dirty =
      self.0.dirty.lock().expect("trigger lock poisoned");
    loop {
      if crate::should_shutdown() {
        return WakeReason::Shutdown;
      }
      if *dirty {
        *dirty = false;
        return WakeReason::Triggered;
      }
      let now = Instant::now();
      if now >= deadline {
        return WakeReason::Timeout;
      }
      let (guard, _) = self
        .0
        .cond
        .wait_timeout(
          dirty,
          (deadline - now).min(Duration::from_millis(250)),
        )
        .expect("trigger lock poisoned");
      dirty = guard;
    }
  }

  /// Clears the dirty flag: called after the debounce sleep so a
  /// burst of events collapses into one sync.
  pub fn clear(&self) {
    *self.0.dirty.lock().expect("trigger lock poisoned") = false;
  }

  /// Marks this mount dirty directly, waking a concurrent
  /// [MountTrigger::wait]. Used by the local change watcher —
  /// pushed change events route through their interest instead.
  pub fn wake(&self) {
    wake(&self.0);
  }
}

/// A trigger outside the global registry, so tests exercising it
/// cannot be cross-woken by concurrent tests routing events.
#[cfg(test)]
pub fn unregistered_trigger() -> MountTrigger {
  MountTrigger(Arc::new(TriggerInner {
    filesystem: None,
    env_dependent: false,
    dirty: Mutex::new(false),
    cond: Condvar::new(),
  }))
}

fn wake(inner: &TriggerInner) {
  *inner.dirty.lock().expect("trigger lock poisoned") = true;
  inner.cond.notify_all();
}

fn for_each_trigger(f: impl Fn(&TriggerInner)) {
  let mut triggers = TRIGGERS.lock().expect("triggers lock poisoned");
  triggers.retain(|trigger| match trigger.upgrade() {
    Some(inner) => {
      f(&inner);
      true
    }
    None => false,
  });
}

pub fn wake_all() {
  for_each_trigger(wake);
}

fn route_event(event: &ChangeEvent) {
  match event {
    ChangeEvent::FilesystemChanged { id } => {
      for_each_trigger(|inner| {
        if inner.filesystem.as_deref() == Some(id.0.as_str()) {
          wake(inner);
        }
      });
    }
    ChangeEvent::EnvironmentsChanged { .. } => {
      for_each_trigger(|inner| {
        if inner.env_dependent {
          wake(inner);
        }
      });
    }
    ChangeEvent::AllChanged => wake_all(),
  }
}

/// Wakes every waiting mount thread so they observe the shutdown
/// flag immediately (they re-check it on every wakeup anyway,
/// bounded by the 250ms wait increments).
pub fn notify_shutdown() {
  for_each_trigger(|inner| inner.cond.notify_all());
}

/// The debounce applied after a Triggered wake.
pub fn sync_debounce() -> Duration {
  Duration::from_millis(periphery_config().sync_debounce_ms)
}

/// How soon a mount retries after a sync failed while connected
/// (a Core error, a request timeout). Deliberately much shorter
/// than the reconcile interval: an error must not leave a mount
/// stale for the full `sync_interval`, and a disconnection is
/// handled separately (the reconnect wakes every trigger).
pub const SYNC_ERROR_RETRY: Duration = Duration::from_secs(15);

#[cfg(test)]
mod tests {
  use cicada_client::entities::{
    environment::EnvironmentId, filesystem::FilesystemId,
  };

  use super::*;

  #[test]
  fn declared_mounts_are_deduplicated_and_capped() {
    let mount = |mountpoint: &str| MountInfo {
      filesystem: Some("app".to_string()),
      environments: Vec::new(),
      kind: cicada_client::api::ws::MountKind::Tmpfs,
      mountpoint: mountpoint.to_string(),
      rw: false,
    };
    // The same declaration twice collapses; a differing one stays.
    assert_eq!(
      normalize_mounts(vec![
        mount("/run/cicada/app"),
        mount("/run/cicada/app"),
        mount("/run/cicada/other"),
      ]),
      vec![mount("/run/cicada/app"), mount("/run/cicada/other")]
    );
    let many = (0..MAX_DECLARED_MOUNTS + 10)
      .map(|i| mount(&format!("/run/cicada/{i}")))
      .collect::<Vec<_>>();
    assert_eq!(normalize_mounts(many).len(), MAX_DECLARED_MOUNTS);
  }

  /// One test exercises the whole registry (it is a global; two
  /// tests routing concurrently would wake each other's triggers).
  #[test]
  fn triggers_route_wakes_and_collapse_bursts() {
    let short = Duration::from_millis(30);
    let fs_trigger =
      register_trigger(Some("fs_1".to_string()), false);
    let env_trigger = register_trigger(None, true);

    // Nothing pending: both time out.
    assert_eq!(fs_trigger.wait(short), WakeReason::Timeout);
    assert_eq!(env_trigger.wait(short), WakeReason::Timeout);

    // Filesystem events reach only the matching filesystem.
    route_event(&ChangeEvent::FilesystemChanged {
      id: FilesystemId("fs_1".into()),
    });
    route_event(&ChangeEvent::FilesystemChanged {
      id: FilesystemId("fs_other".into()),
    });
    assert_eq!(fs_trigger.wait(short), WakeReason::Triggered);
    // The dirty flag was consumed: a second wait times out.
    assert_eq!(fs_trigger.wait(short), WakeReason::Timeout);
    assert_eq!(env_trigger.wait(short), WakeReason::Timeout);

    // Environment events (ids are informational) reach only
    // env-dependent mounts.
    route_event(&ChangeEvent::EnvironmentsChanged {
      ids: vec![EnvironmentId("env_1".into())],
    });
    assert_eq!(env_trigger.wait(short), WakeReason::Triggered);
    assert_eq!(fs_trigger.wait(short), WakeReason::Timeout);

    // AllChanged / ForceSync / reconnect reach everything.
    wake_all();
    assert_eq!(fs_trigger.wait(short), WakeReason::Triggered);
    assert_eq!(env_trigger.wait(short), WakeReason::Triggered);

    // A wake landing during the debounce is collapsed by clear().
    wake_all();
    fs_trigger.clear();
    assert_eq!(fs_trigger.wait(short), WakeReason::Timeout);

    // A wake from another thread interrupts a blocking wait.
    let waiter = std::thread::spawn(move || {
      fs_trigger.wait(Duration::from_secs(5))
    });
    std::thread::sleep(Duration::from_millis(50));
    route_event(&ChangeEvent::AllChanged);
    assert_eq!(waiter.join().unwrap(), WakeReason::Triggered);

    // Dropped triggers are pruned from the registry.
    drop(env_trigger);
    wake_all();
    let live = TRIGGERS
      .lock()
      .unwrap()
      .iter()
      .filter(|t| t.strong_count() > 0)
      .count();
    assert_eq!(live, 0);
  }
}
