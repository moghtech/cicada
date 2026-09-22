//! The link to Core: one supervised websocket carrying typed read /
//! write requests (see [crate::ws]) plus the pushed change events
//! and commands, delivered to the owner through [LinkHooks].
//!
//! - [Link] is the request facade: blocking `read` / `write` for
//!   synchronous callers (periphery's sync loops and FUSE handlers,
//!   the loader's threads), async twins for tasks on the runtime.
//!   While the socket is down requests fail fast with
//!   [WsDisconnected], so callers degrade into quick errors instead
//!   of hanging.
//! - [supervisor] owns the connection: connect (onboarding on 401,
//!   recovery on an expired key), serve until it dies, back off,
//!   reconnect.

use std::{
  sync::{Arc, Mutex, OnceLock, RwLock},
  time::{Duration, Instant},
};

use mogh_error::anyhow::{self, anyhow};
use serde::{Serialize, de::DeserializeOwned};
use tokio::sync::{Notify, mpsc, watch};
use tracing::{Instrument as _, debug, error, info, info_span, warn};

use super::{Device, Shutdown};
use crate::{
  api::{
    read::CicadaReadRequest,
    write::CicadaWriteRequest,
    ws::{
      ChangeEvent, DeviceCommand, HELLO_THROTTLE, MountInfo,
      WS_PROTOCOL, WsHello,
    },
  },
  ws::{WsConnectOptions, WsConnection, WsDisconnected, WsPush},
};

const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
/// A connection that stayed up at least this long was healthy, so
/// the reconnect after it starts back at [INITIAL_BACKOFF]. One
/// that died sooner, or that Core kicked, keeps escalating instead.
const HEALTHY_AFTER: Duration = Duration::from_secs(15);
/// Every Hello carries the mount declaration, and Core stores it
/// per connection and re-resolves its event subscriptions from it,
/// so it stays small. Identical declarations collapse into one, and
/// a runaway config is truncated rather than sent.
pub const MAX_DECLARED_MOUNTS: usize = 256;
/// A repeat Hello waits this long past the throttle (and past the
/// last change to the declaration) so a burst of changes collapses
/// into one, and so the throttle is measured with a margin: Core
/// times it between receipts and drops a fast one silently.
const REHELLO_SETTLE: Duration = Duration::from_secs(1);

/// What the link tells its owner. Every method has a no-op default;
/// `()` implements it for owners that only request.
pub trait LinkHooks: Send + Sync + 'static {
  /// A connection is up and stored: requests go through, and
  /// anything may have changed while disconnected.
  fn on_connect(&self, _conn: &WsConnection) {}
  /// Change notifications Core pushed: something the device reads
  /// may have changed.
  fn on_events(&self, _events: Vec<ChangeEvent>) {}
  /// An operator command. `RotateKey` is handled by the link
  /// itself (the rotation is requested) before this is called;
  /// `ForceSync` is the owner's to act on.
  fn on_command(&self, _command: &DeviceCommand) {}
  /// A repeat Hello went out with these mounts: Core subscribes the
  /// connection to their change events once it processes it.
  fn on_hello(&self, _mounts: &[MountInfo]) {}
  /// Core is closing the connection, after the reason was logged.
  fn on_kick(&self, _reason: &str) {}
  /// The connection is gone; requests fail fast until the next one.
  fn on_disconnect(&self) {}
}

impl LinkHooks for () {}

/// The request facade over the supervised connection. Owned by the
/// [Device]; live once [supervisor] runs.
pub struct Link {
  /// Bound by the supervisor on start. Before that, blocking
  /// requests fail with [WsDisconnected] (a device may be built
  /// outside any runtime).
  handle: OnceLock<tokio::runtime::Handle>,
  connection: RwLock<Option<WsConnection>>,
  connected: watch::Sender<bool>,
  request_timeout: Duration,
  /// The declared mounts, sent in every Hello.
  mounts: Mutex<Vec<MountInfo>>,
  /// The declaration changed while connected: re-Hello, coalesced
  /// and throttled by [run_connection].
  rehello: Notify,
}

impl Link {
  pub(crate) fn new(request_timeout: Duration) -> Link {
    Link {
      handle: OnceLock::new(),
      connection: RwLock::new(None),
      connected: watch::channel(false).0,
      request_timeout,
      mounts: Mutex::new(Vec::new()),
      rehello: Notify::new(),
    }
  }

  /// The live connection, if any.
  pub fn connection(&self) -> Option<WsConnection> {
    self
      .connection
      .read()
      .unwrap_or_else(|e| e.into_inner())
      .clone()
      .filter(|conn| !conn.is_closed())
  }

  fn store(&self, connection: Option<WsConnection>) {
    *self.connection.write().unwrap_or_else(|e| e.into_inner()) =
      connection;
  }

  /// Whether the link is connected right now. For blocking threads
  /// polling for a reconnect without the runtime.
  pub fn is_connected(&self) -> bool {
    *self.connected.borrow()
  }

  /// Follows [Self::is_connected] changes.
  pub fn subscribe(&self) -> watch::Receiver<bool> {
    self.connected.subscribe()
  }

  /// A typed read over the socket, blocking the calling thread.
  /// Fails fast with [WsDisconnected] while the socket is down (or
  /// before the supervisor started). Must run off the runtime
  /// threads (a blocking pool thread, a caller's own thread).
  pub fn read<T>(&self, request: T) -> anyhow::Result<T::Response>
  where
    T: Serialize + CicadaReadRequest,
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
    T: Serialize + CicadaWriteRequest,
    T::Response: DeserializeOwned,
  {
    let Some(conn) = self.connection() else {
      return Err(WsDisconnected.into());
    };
    self.block_on_request(conn.write(request))
  }

  /// A typed read over the socket, for tasks on the runtime.
  pub async fn read_async<T>(
    &self,
    request: T,
  ) -> anyhow::Result<T::Response>
  where
    T: Serialize + CicadaReadRequest,
    T::Response: DeserializeOwned,
  {
    let Some(conn) = self.connection() else {
      return Err(WsDisconnected.into());
    };
    self.bounded(conn.read(request)).await
  }

  /// A typed write over the socket, for tasks on the runtime.
  pub async fn write_async<T>(
    &self,
    request: T,
  ) -> anyhow::Result<T::Response>
  where
    T: Serialize + CicadaWriteRequest,
    T::Response: DeserializeOwned,
  {
    let Some(conn) = self.connection() else {
      return Err(WsDisconnected.into());
    };
    self.bounded(conn.write(request)).await
  }

  /// Runs the request future on the runtime from this (non-async)
  /// thread, bounded by the request timeout.
  fn block_on_request<R>(
    &self,
    request: impl Future<Output = anyhow::Result<R>>,
  ) -> anyhow::Result<R> {
    let Some(handle) = self.handle.get() else {
      return Err(WsDisconnected.into());
    };
    handle.block_on(self.bounded(request))
  }

  async fn bounded<R>(
    &self,
    request: impl Future<Output = anyhow::Result<R>>,
  ) -> anyhow::Result<R> {
    match tokio::time::timeout(self.request_timeout, request).await {
      Ok(res) => res,
      Err(_) => Err(anyhow!(
        "Request timed out after {}s",
        self.request_timeout.as_secs()
      )),
    }
  }

  /// Replaces the declared mounts. Before the first connection it
  /// only stores them (they go out in the connect Hello); over a
  /// live connection Core's view is refreshed with a repeat Hello,
  /// coalesced with other changes and spaced by [HELLO_THROTTLE]
  /// (Core drops repeat Hellos that come faster).
  pub fn set_mounts(&self, mounts: Vec<MountInfo>) {
    *self.mounts.lock().unwrap_or_else(|e| e.into_inner()) =
      normalize_mounts(mounts);
    self.rehello.notify_one();
  }

  /// The declared mounts.
  pub fn mounts(&self) -> Vec<MountInfo> {
    self
      .mounts
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .clone()
  }

  /// Closes the live connection, if any. The supervisor reconnects
  /// unless its shutdown was triggered.
  pub fn close(&self) {
    if let Some(conn) = self.connection() {
      conn.close();
    }
  }

  fn hello_frame(&self, device: &Device) -> WsHello {
    WsHello {
      protocol: WS_PROTOCOL,
      version: device.config.version.clone(),
      agent: device.config.agent.clone(),
      mounts: self.mounts(),
    }
  }
}

/// Deduplicates and caps a mount declaration, see
/// [MAX_DECLARED_MOUNTS].
pub fn normalize_mounts(mounts: Vec<MountInfo>) -> Vec<MountInfo> {
  let mut unique = Vec::<MountInfo>::with_capacity(mounts.len());
  for mount in mounts {
    if !unique.contains(&mount) {
      unique.push(mount);
    }
  }
  if unique.len() > MAX_DECLARED_MOUNTS {
    warn!(
      "Declaring only the first {MAX_DECLARED_MOUNTS} of {} mounts to Core | the rest still work, they are just not listed on the device",
      unique.len()
    );
    unique.truncate(MAX_DECLARED_MOUNTS);
  }
  unique
}

/// Owns the websocket until `link_shutdown` triggers: connect
/// (onboarding on 401), serve until the connection dies, back off,
/// reconnect. Spawn once on the runtime the blocking requests
/// should run on.
///
/// `link_shutdown` is not the device's shutdown on purpose: a
/// periphery keeps the link up past its own shutdown, until the
/// mounts pushed their final changes.
///
/// Spans: one `CoreConnect` per attempt (see [connect]), closed
/// once its outcome is known, and one `CoreConnection` over each
/// live connection, closed when it dies. Never one over the loop
/// itself: a span that never closes never exports, and everything
/// nested in it would point at a parent that never arrives.
pub async fn supervisor(
  device: Arc<Device>,
  link_shutdown: Shutdown,
  hooks: Arc<dyn LinkHooks>,
) {
  let link = &device.link;
  let _ = link.handle.set(tokio::runtime::Handle::current());
  let config = &device.config;
  // Floor: anywhere near Core's 20s ping period, a healthy but
  // briefly delayed ping would tear the connection down and force
  // a full resync, the exact storm a low value would cause. Two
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

  while !link_shutdown.is_triggered() {
    attempt += 1;
    let connect_span =
      info_span!("CoreConnect", attempt, reconnect = was_connected);
    match connect(&device, &options, was_connected)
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
          device.warn_if_recovery_key_unused();
          // A reconnect may follow a device update (a max age set
          // or shortened), or the onboarding / recovery the startup
          // check could not ask past.
          device.check_key_soon();
          link.store(Some(conn.clone()));
          // A close racing the connect saw no stored connection to
          // close: re-check now that it is stored.
          if link_shutdown.is_triggered() {
            conn.close();
          }
          let _ = link.connected.send(true);
          hooks.on_connect(&conn);
          run_connection(
            &device,
            &hooks,
            &conn,
            push_rx,
            &link_shutdown,
            declared_mounts,
          )
          .await
        }
        .instrument(connection_span)
        .await;

        link.store(None);
        let _ = link.connected.send(false);
        hooks.on_disconnect();
        if link_shutdown.is_triggered() {
          continue;
        }
        // A connection Core kicked, or one that died within
        // seconds, was not healthy: keep escalating the backoff
        // instead of reconnecting at once. Two devices sharing a
        // key otherwise supersede each other in a tight loop.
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
          backoff =
            sleep_backoff(backoff, max_backoff, &link_shutdown).await;
        } else {
          backoff = INITIAL_BACKOFF;
          warn!("Lost Core websocket connection, reconnecting...");
        }
      }
      // Just onboarded: the next connect should authenticate, so
      // no backoff before it.
      Connect::Onboarded => {}
      Connect::Failed => {
        backoff =
          sleep_backoff(backoff, max_backoff, &link_shutdown).await;
      }
    }
  }
}

/// The outcome of one connection attempt, see [connect].
enum Connect {
  /// Connected and welcomed: serve it. Carries the mounts the
  /// Hello declared, for the re-declare race check.
  Connected(WsConnection, mpsc::Receiver<WsPush>, Vec<MountInfo>),
  /// The upgrade came back UNAUTHORIZED (or the key expired) and
  /// onboarding / recovery went through: connect again right away.
  Onboarded,
  /// Anything else, already logged: back off first.
  Failed,
}

/// One connection attempt: client init (which may fetch Core's
/// public key over http, so it fails while Core is unreachable),
/// the signed upgrade with the Hello / Welcome handshake, and
/// onboarding when the upgrade says the device is unknown. The
/// blocking steps run on their own threads, inside this attempt's
/// span.
async fn connect(
  device: &Arc<Device>,
  options: &WsConnectOptions,
  was_connected: bool,
) -> Connect {
  let span = tracing::Span::current();
  let building = device.clone();
  let client = match tokio::task::spawn_blocking(move || {
    span.in_scope(|| building.client())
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

  let hello = device.link.hello_frame(device);
  let declared_mounts = hello.mounts.clone();
  let e = match client.connect_ws(hello, options).await {
    Ok((conn, push_rx)) => {
      return Connect::Connected(conn, push_rx, declared_mounts);
    }
    Err(e) => e,
  };

  let status = e.downcast_ref::<http::StatusCode>().copied();
  let expired = super::key_expired(&e);
  if status == Some(http::StatusCode::UNAUTHORIZED) || expired {
    // Not a known device, or its key expired: recover or onboard,
    // then retry the connect immediately.
    let span = tracing::Span::current();
    let regaining = device.clone();
    match tokio::task::spawn_blocking(move || {
      span.in_scope(|| regaining.regain_access(expired))
    })
    .await
    {
      Ok(Ok(())) => return Connect::Onboarded,
      Ok(Err(e)) => error!("{e:#}"),
      Err(e) => error!("Onboarding task failed | {e:?}"),
    }
  } else if status == Some(http::StatusCode::FORBIDDEN) {
    // Known but disabled: onboarding cannot help. Wait for an
    // operator to re-enable the device.
    info!("This device is disabled on Core, waiting to retry...");
  } else if was_connected {
    warn!("Failed to reconnect to Core websocket | {e:#}");
  } else {
    warn!("Failed to connect to Core websocket | {e:#}");
  }
  Connect::Failed
}

/// Sleeps `backoff` (±25% jitter, so devices that lost Core
/// together do not all reconnect in the same instant) and returns
/// the next, doubled backoff. In 250ms increments so the link
/// shutdown stays responsive.
async fn sleep_backoff(
  backoff: Duration,
  max_backoff: Duration,
  link_shutdown: &Shutdown,
) -> Duration {
  let jittered = backoff.mul_f64(rand::random_range(0.75..=1.25));
  let deadline = Instant::now() + jittered;
  while Instant::now() < deadline && !link_shutdown.is_triggered() {
    tokio::time::sleep(Duration::from_millis(250)).await;
  }
  (backoff * 2).min(max_backoff)
}

/// When a repeat Hello may go out: right away (settled) the first
/// time, then [HELLO_THROTTLE] past the last one, the way Core
/// throttles them.
fn next_rehello(last: Option<Instant>, now: Instant) -> Instant {
  let earliest = match last {
    Some(last) => last + HELLO_THROTTLE,
    None => now,
  };
  earliest.max(now) + REHELLO_SETTLE
}

/// Serves one live connection: routes pushes to the hooks and
/// refreshes the mount declaration on change, until the connection
/// dies or the link shuts down. Returns the reason when Core kicked
/// the connection.
async fn run_connection(
  device: &Arc<Device>,
  hooks: &Arc<dyn LinkHooks>,
  conn: &WsConnection,
  mut push_rx: mpsc::Receiver<WsPush>,
  link_shutdown: &Shutdown,
  mut declared_mounts: Vec<MountInfo>,
) -> Option<String> {
  let link = &device.link;
  let mut kicked = None;
  // When the last repeat Hello went out on this connection (the
  // connect Hello does not count, Core accepts the first repeat at
  // once), and when the next may.
  let mut last_rehello: Option<Instant> = None;
  // The declaration may have moved between the connect Hello's
  // snapshot and now: re-declare.
  let mut rehello_at = (link.mounts() != declared_mounts)
    .then(|| next_rehello(None, Instant::now()));
  loop {
    tokio::select! {
      _ = conn.closed() => {
        // Core queues its courtesy Kick right before closing, so
        // both are often ready together and the close may win the
        // select: take a Kick still sitting in the channel, so the
        // reason (and the reconnect policy it decides) is known.
        while let Ok(WsPush::Kick(reason)) = push_rx.try_recv() {
          note_kick(&reason);
          hooks.on_kick(&reason);
          kicked = Some(reason);
        }
        return kicked;
      }
      push = push_rx.recv() => {
        match push {
          None => return kicked,
          Some(WsPush::Events(events)) => hooks.on_events(events),
          Some(WsPush::Command(command)) => {
            if let DeviceCommand::RotateKey {} = &command {
              info!("Core requested a device key rotation");
              device.request_rotation();
            }
            hooks.on_command(&command);
          }
          Some(WsPush::Kick(reason)) => {
            note_kick(&reason);
            hooks.on_kick(&reason);
            kicked = Some(reason);
          }
        }
      }
      _ = link.rehello.notified() => {
        // Coalesce: a change while one is scheduled keeps its slot.
        if rehello_at.is_none() {
          rehello_at = Some(next_rehello(last_rehello, Instant::now()));
        }
      }
      _ = tokio::time::sleep_until(
        rehello_at.unwrap_or_else(Instant::now).into()
      ), if rehello_at.is_some() => {
        rehello_at = None;
        let hello = link.hello_frame(device);
        if hello.mounts != declared_mounts {
          debug!("Refreshing the mount declaration on Core");
          let mounts = hello.mounts.clone();
          // A failed send means the connection died: the closed
          // arm takes it from here, draining a queued Kick.
          if conn.send_hello(hello).await.is_err() {
            continue;
          }
          // Stamped after the send, which may have waited on the
          // outbound queue: the throttle counts from receipt.
          last_rehello = Some(Instant::now());
          declared_mounts = mounts;
          hooks.on_hello(&declared_mounts);
        }
      }
    }
    if link_shutdown.is_triggered() {
      conn.close();
      return kicked;
    }
  }
}

/// Logs Core's reason for closing the connection.
fn note_kick(reason: &str) {
  if reason.contains("superseded") {
    warn!(
      "Core is closing the connection: {reason} | another device connected with this device's key: two instances sharing one private key kick each other off in turns, give each its own device"
    );
  } else {
    info!("Core is closing the connection: {reason}");
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::api::ws::MountKind;

  #[test]
  fn declared_mounts_are_deduplicated_and_capped() {
    let mount = |mountpoint: &str| MountInfo {
      filesystem: Some("app".to_string()),
      environments: Vec::new(),
      kind: MountKind::Tmpfs,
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

  #[test]
  fn repeat_hellos_settle_then_respect_the_throttle() {
    let now = Instant::now();
    // First repeat: only the settle delay.
    assert_eq!(next_rehello(None, now), now + REHELLO_SETTLE);
    // A recent one: wait out the throttle (plus settle).
    let recent = now - Duration::from_secs(1);
    assert_eq!(
      next_rehello(Some(recent), now),
      recent + HELLO_THROTTLE + REHELLO_SETTLE
    );
    // An old one: right away again.
    let old = now - HELLO_THROTTLE * 2;
    assert_eq!(next_rehello(Some(old), now), now + REHELLO_SETTLE);
  }

  #[test]
  fn requests_fail_fast_before_the_supervisor() {
    let link = Link::new(Duration::from_secs(1));
    assert!(!link.is_connected());
    let err = link.read(crate::api::read::GetVersion {}).unwrap_err();
    assert!(err.downcast_ref::<WsDisconnected>().is_some());
    // set_mounts only stores before a connection exists.
    let mount = MountInfo {
      filesystem: None,
      environments: vec!["app".into()],
      kind: MountKind::Loader,
      mountpoint: ".env".into(),
      rw: false,
    };
    link.set_mounts(vec![mount.clone(), mount.clone()]);
    assert_eq!(link.mounts(), vec![mount]);
  }
}
