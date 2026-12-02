//! The link to Core: one supervised websocket carrying typed read /
//! write requests (see [crate::ws]) plus the pushed change events
//! and commands, delivered to the owner through [LinkHooks].
//!
//! - [Link] is the request facade: blocking `read` / `write` for
//!   synchronous callers (periphery's sync loops and FUSE handlers,
//!   the loader's threads). While the socket is down requests fail
//!   fast with [WsDisconnected], so callers degrade into quick
//!   errors instead of hanging.
//! - [supervisor] owns the connection: connect (regaining access
//!   when Core refuses the device key: onboarding, or a recovery),
//!   serve until it dies, back off, reconnect.

use std::{
  collections::HashSet,
  sync::{Arc, Mutex, OnceLock, RwLock},
  time::{Duration, Instant},
};

use mogh_error::anyhow::{self, anyhow};
use serde::{Serialize, de::DeserializeOwned};
use tokio::sync::{Notify, mpsc, watch};
use tracing::{Instrument as _, debug, error, info, info_span, warn};

use super::{
  Device, Shutdown,
  access::{
    Denied, REFUSED_BACKOFF, Stands, refused_wait,
    signed_at_another_time, unanswered,
  },
};
use crate::{
  api::{
    read::CicadaReadRequest,
    write::CicadaWriteRequest,
    ws::{
      ChangeEvent, DeviceCommand, HELLO_THROTTLE, KICK_KEY_REMOVED,
      KICK_SUPERSEDED, MAX_DECLARED_MOUNTS, MAX_MOUNT_ENVIRONMENTS,
      MountInfo, PING_INTERVAL, WS_PROTOCOL, WsHello, mount_fits,
      normalize_mount_environments,
    },
  },
  ws::{
    RefusedUpgrade, WsConnectOptions, WsConnection, WsDisconnected,
    WsPush,
  },
};

const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
/// A connection that stayed up at least this long was healthy, so
/// the escalation starts over: the reconnect after it waits
/// [INITIAL_BACKOFF] at most, whatever an earlier outage pushed the
/// backoff to. A healthy connection Core kicked (a Core restart, a
/// device update) waits that first step before reconnecting; one
/// that dropped otherwise reconnects at once. A connection that
/// died sooner keeps escalating instead: two instances sharing a
/// key supersede each other in turns, and a flapping Core should
/// not be hammered.
const HEALTHY_AFTER: Duration = Duration::from_secs(15);
/// A repeat Hello waits this long past the throttle (and past the
/// last change to the declaration) so a burst of changes collapses
/// into one. (Core makes one which arrives too soon wait for its
/// turn rather than drop it, so this is no margin it depends on.)
const REHELLO_SETTLE: Duration = Duration::from_secs(1);
/// How long a repeat Hello waits for Core's acknowledgment (a Core
/// which acknowledges them, see
/// [WsWelcome::hello_seq](crate::api::ws::WsWelcome::hello_seq))
/// before the declaration goes out again: twice the
/// [HELLO_THROTTLE] a Hello may wait for its turn on Core. Sent
/// again, it is coalesced there with whatever waits.
const HELLO_ACK_TIMEOUT: Duration = Duration::from_secs(10);

/// What the link tells its owner. Every method has a no-op default;
/// `()` implements it for owners that only request.
///
/// Every hook is called inline on the task [supervisor] runs as,
/// inside its tokio runtime. While a hook runs, the connection's
/// push loop (events, commands, kicks, repeat Hellos) waits for it,
/// and on a current-thread runtime (the loader's) so does all
/// request traffic. Hooks must return quickly and never block:
/// record what happened (set a flag, notify a condvar, send on a
/// channel) and do the work elsewhere, on the owner's own threads
/// or in a `tokio::task::spawn_blocking` task (the runtime context
/// is available). Never call the blocking [Link::read] /
/// [Link::write] from a hook itself: they panic inside the runtime.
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
  /// A request of Core's own
  /// ([CoreRequest](crate::api::ws::CoreRequest)), answered with a
  /// status and JSON body like an api request. Called inline like
  /// every hook: return the future, do the work inside it (the
  /// link runs it in a task of its own and sends the response over
  /// the connection). The default answers 404; owners which serve
  /// requests (the periphery) override it.
  fn on_request(
    &self,
    request: crate::api::ws::CoreRequest,
  ) -> std::pin::Pin<
    Box<
      dyn std::future::Future<Output = (u16, serde_json::Value)>
        + Send,
    >,
  > {
    let _ = request;
    Box::pin(async {
      (
        404,
        serde_json::json!({
          "error": "This device does not serve the request"
        }),
      )
    })
  }
  /// Core applied a repeat Hello declaring these mounts: the
  /// connection gets their change events from here. Core says so
  /// (it acknowledges each Hello it applies); a Core which doesn't
  /// (an older one) is taken to apply it as it went out.
  fn on_hello(&self, _mounts: &[MountInfo]) {}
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
  declaration: Mutex<Declaration>,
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
      declaration: Mutex::new(Declaration::default()),
      rehello: Notify::new(),
    }
  }

  /// The live connection, if any.
  pub(crate) fn connection(&self) -> Option<WsConnection> {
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
  /// polling for a reconnect without the runtime. Tracks every
  /// (dis)connect, whether or not anything waits on the change.
  pub fn is_connected(&self) -> bool {
    *self.connected.borrow()
  }

  /// Follows [Self::is_connected] changes.
  pub(crate) fn subscribe(&self) -> watch::Receiver<bool> {
    self.connected.subscribe()
  }

  /// A typed read over the socket, blocking the calling thread.
  /// Fails fast with [WsDisconnected] while the socket is down (or
  /// before the supervisor started). Must run off the runtime
  /// threads (a blocking pool thread, a caller's own thread): it
  /// panics on one, [LinkHooks] included.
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

  /// A typed write over the socket, blocking the calling thread,
  /// like [Self::read].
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

  /// Does [Self::write] if a connection is stored. If no connection
  /// is stored, gives back the request. The link did not send it,
  /// and the caller can send it through HTTP.
  pub(crate) fn write_connected<T>(
    &self,
    request: T,
  ) -> Result<anyhow::Result<T::Response>, T>
  where
    T: Serialize + CicadaWriteRequest,
    T::Response: DeserializeOwned,
  {
    match self.connection() {
      Some(conn) => Ok(self.block_on_request(conn.write(request))),
      None => Err(request),
    }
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
  ///
  /// Returns whether Core still subscribes the connection to the
  /// change events of every mount given. Past 256 distinct mounts
  /// the declaration is truncated, keeping one mount for each
  /// filesystem and environment first, and a mount keeps at most 64
  /// environments, so this only turns `false` when those alone do
  /// not fit or a cut environment is named by no declared mount:
  /// then some mounts get no change events, and an owner serving
  /// content from a cache that events keep current must stop
  /// trusting it.
  pub fn set_mounts(&self, mounts: Vec<MountInfo>) -> bool {
    let next = normalize_mounts(mounts);
    let complete = next.complete;
    let mut declaration =
      self.declaration.lock().unwrap_or_else(|e| e.into_inner());
    // Logged when the truncation changes, not on every declaration
    // (the loader re-declares on every new load).
    if (next.omitted, next.complete)
      != (declaration.omitted, declaration.complete)
    {
      next.warn_truncated();
    }
    *declaration = next;
    drop(declaration);
    self.rehello.notify_one();
    complete
  }

  /// The declared mounts.
  pub(crate) fn mounts(&self) -> Vec<MountInfo> {
    self
      .declaration
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .mounts
      .clone()
  }

  /// Closes the live connection, if any. The supervisor reconnects
  /// unless its shutdown was triggered. The link removes the
  /// connection immediately. Until a new connection comes, a request
  /// after the close gives an error immediately. A request does not
  /// wait on a closed connection. The runtime of that connection can
  /// stop before the supervisor removes it.
  pub fn close(&self) {
    let conn = self
      .connection
      .write()
      .unwrap_or_else(|e| e.into_inner())
      .take();
    self.connected.send_replace(false);
    if let Some(conn) = conn {
      conn.close();
    }
  }

  /// The Hello declaring the mounts now, the `seq`th of its
  /// connection (the connect Hello's is 0).
  fn hello_frame(&self, device: &Device, seq: u64) -> WsHello {
    WsHello {
      protocol: WS_PROTOCOL,
      version: device.config.version.clone(),
      agent: device.config.agent.clone(),
      mounts: self.mounts(),
      seq: Some(seq),
    }
  }
}

/// A mount declaration after [normalize_mounts].
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Declaration {
  /// What goes out in the Hello, in the given order.
  pub(crate) mounts: Vec<MountInfo>,
  /// The distinct mounts left out past [MAX_DECLARED_MOUNTS].
  pub(crate) omitted: usize,
  /// Whether the declared mounts still name every filesystem and
  /// environment the full set does (an environment cut off a mount
  /// past [MAX_MOUNT_ENVIRONMENTS] included). Core subscribes the
  /// connection to exactly those, so then every mount, listed or
  /// not, gets its change events.
  pub(crate) complete: bool,
}

impl Default for Declaration {
  fn default() -> Self {
    Declaration {
      mounts: Vec::new(),
      omitted: 0,
      complete: true,
    }
  }
}

impl Declaration {
  fn warn_truncated(&self) {
    let declared = self.mounts.len();
    let total = declared + self.omitted;
    if !self.complete {
      warn!(
        "Declaring {declared} of {total} mounts to Core, at most {MAX_MOUNT_ENVIRONMENTS} environments each | Core pushes no change events for the filesystems and environments the declared mounts don't name"
      );
    } else if self.omitted > 0 {
      warn!(
        "Declaring {declared} of {total} mounts to Core | the rest are not listed on the device, but every filesystem and environment they use is, so they still get change events"
      );
    }
  }
}

/// Normalizes a mount declaration within the caps Core applies to
/// every one it receives ([crate::api::ws::normalize_mounts]), so
/// Core keeps it whole: each mount's environments are deduplicated
/// and cut to [MAX_MOUNT_ENVIRONMENTS]
/// ([normalize_mount_environments]), a mount Core would drop
/// ([mount_fits]: a string over its cap) is left out and counts as
/// omitted, and identical mounts collapse into one. Past
/// [MAX_DECLARED_MOUNTS], the mounts naming a filesystem or
/// environment no earlier pick names come first (Core resolves its
/// event subscriptions from those two alone, so they keep every
/// mount subscribed), then the rest in order. The result keeps the
/// given order, so equal sets declare equal.
///
/// Complete while the declared mounts name every filesystem and
/// environment the given ones do: the change events of a mount
/// left out (or of an environment cut off one) still come then.
pub(crate) fn normalize_mounts(
  mounts: Vec<MountInfo>,
) -> Declaration {
  let named_filesystems = mounts
    .iter()
    .filter_map(|mount| mount.filesystem.clone())
    .collect::<HashSet<_>>();
  let named_environments = mounts
    .iter()
    .flat_map(|mount| mount.environments.iter().cloned())
    .collect::<HashSet<_>>();
  // Linear in the declaration, which the loader makes anew on
  // every entry it adds or drops: a set of what was seen, as in
  // Core's twin (crate::api::ws::normalize_mounts).
  let mut oversized = HashSet::<MountInfo>::new();
  let mut seen = HashSet::<MountInfo>::with_capacity(mounts.len());
  let mut unique = Vec::<MountInfo>::with_capacity(mounts.len());
  for mut mount in mounts {
    normalize_mount_environments(&mut mount);
    if !mount_fits(&mount) {
      oversized.insert(mount);
    } else if seen.insert(mount.clone()) {
      unique.push(mount);
    }
  }
  let (mounts, omitted) = cap_mounts(unique);
  let filesystems = mounts
    .iter()
    .filter_map(|mount| mount.filesystem.as_deref())
    .collect::<HashSet<_>>();
  let environments = mounts
    .iter()
    .flat_map(|mount| mount.environments.iter().map(String::as_str))
    .collect::<HashSet<_>>();
  let complete = named_filesystems
    .iter()
    .all(|filesystem| filesystems.contains(filesystem.as_str()))
    && named_environments
      .iter()
      .all(|environment| environments.contains(environment.as_str()));
  Declaration {
    mounts,
    omitted: omitted + oversized.len(),
    complete,
  }
}

/// [normalize_mounts] past the oversized mounts: `unique` holds
/// distinct mounts. Returns the mounts kept and how many were left
/// out.
fn cap_mounts(unique: Vec<MountInfo>) -> (Vec<MountInfo>, usize) {
  if unique.len() <= MAX_DECLARED_MOUNTS {
    return (unique, 0);
  }
  let mut picked = vec![false; unique.len()];
  let mut count = 0;
  let mut filesystems = HashSet::<&str>::new();
  let mut environments = HashSet::<&str>::new();
  for (i, mount) in unique.iter().enumerate() {
    let new_filesystem = mount
      .filesystem
      .as_deref()
      .is_some_and(|filesystem| !filesystems.contains(filesystem));
    let new_environment =
      mount.environments.iter().any(|environment| {
        !environments.contains(environment.as_str())
      });
    if !new_filesystem && !new_environment {
      continue;
    }
    // Full: what the rest names alone is left out
    // ([normalize_mounts] finds it incomplete).
    if count == MAX_DECLARED_MOUNTS {
      break;
    }
    picked[i] = true;
    count += 1;
    filesystems.extend(mount.filesystem.as_deref());
    environments
      .extend(mount.environments.iter().map(String::as_str));
  }
  for pick in &mut picked {
    if count == MAX_DECLARED_MOUNTS {
      break;
    }
    if !*pick {
      *pick = true;
      count += 1;
    }
  }
  let omitted = unique.len() - count;
  let mounts = unique
    .into_iter()
    .zip(picked)
    .filter_map(|(mount, picked)| picked.then_some(mount))
    .collect();
  (mounts, omitted)
}

/// Owns the websocket until `link_shutdown` triggers: connect
/// (regaining access when Core refuses the device: it onboards, or
/// recovers), serve until the connection dies, back off, reconnect.
/// Spawn once on the runtime the blocking requests
/// should run on. The `hooks` run inline on this task (see
/// [LinkHooks]).
///
/// `link_shutdown` is not the device's shutdown on purpose: a
/// periphery keeps the link up past its own shutdown, until the
/// mounts pushed their final changes.
///
/// Spans: one `CoreConnect` per attempt (see `connect`), closed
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
  // Floor: anywhere near Core's ping period, a healthy but briefly
  // delayed ping would tear the connection down and force a full
  // resync, the exact storm a low value would cause. Two ping
  // periods plus slack; anything below is a config typo.
  let silence_timeout_secs = config
    .ws_silence_timeout_secs
    .max(silence_timeout_floor_secs());
  if silence_timeout_secs != config.ws_silence_timeout_secs {
    warn!(
      "ws_silence_timeout_secs = {} is too close to Core's {}s ping period, using {silence_timeout_secs}s",
      config.ws_silence_timeout_secs,
      PING_INTERVAL.as_secs()
    );
  }
  let options = WsConnectOptions {
    insecure_skip_verify: config.tls_insecure_skip_verify,
    connect_timeout: Duration::from_secs(config.connect_timeout_secs),
    silence_timeout: Duration::from_secs(silence_timeout_secs),
  };
  let max_backoff =
    Duration::from_secs(config.ws_reconnect_max_backoff_secs.max(1));
  let mut backoff = INITIAL_BACKOFF;
  let mut was_connected = false;
  let mut attempt: u64 = 0;
  // The attempt before regained access, and went on to this one.
  let mut regained = false;

  while !link_shutdown.is_triggered() {
    attempt += 1;
    let connect_span =
      info_span!("CoreConnect", attempt, reconnect = was_connected);
    let connected = connect(&device, &options, was_connected)
      .instrument(connect_span)
      .await;
    let regained_before = std::mem::replace(
      &mut regained,
      matches!(connected, Connect::Onboarded),
    );
    match connected {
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
          // Whatever Core refused before, it takes the device now.
          device.access_granted();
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
          // send_replace: a plain send stores nothing while no one
          // subscribes, which would leave is_connected stale.
          link.connected.send_replace(true);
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
        link.connected.send_replace(false);
        if link_shutdown.is_triggered() {
          continue;
        }
        let (reconnect, from) = after_connection(
          backoff,
          connected_at.elapsed(),
          kicked.as_deref(),
        );
        backoff = from;
        match reconnect {
          Reconnect::Rotated => {
            info!("Reconnecting under the rotated device key")
          }
          Reconnect::Now => {
            warn!("Lost Core websocket connection, reconnecting...")
          }
          Reconnect::Backoff => {
            warn!(
              "Lost Core websocket connection, reconnecting in {}s...",
              backoff.as_secs()
            );
            backoff =
              sleep_backoff(backoff, max_backoff, &link_shutdown)
                .await;
          }
        }
      }
      // Just onboarded or recovered: the next connect should
      // authenticate, so no backoff before it. Unless the one before
      // said the same and this one was refused all the same: what
      // answers is of two minds, and is not asked without a wait.
      Connect::Onboarded => {
        if regained_before {
          // Each round of it is a refused upgrade: waited out like
          // any attempt Core refuses.
          let wait = backoff.max(REFUSED_BACKOFF);
          link_shutdown.sleep(refused_wait(wait)).await;
          backoff = escalate(wait, max_backoff);
        }
      }
      Connect::Failed => {
        backoff =
          sleep_backoff(backoff, max_backoff, &link_shutdown).await;
      }
      // Each attempt costs refusals Core counts against this
      // device's ip: never sooner than its rate limit window.
      Connect::Refused => {
        let wait = backoff.max(REFUSED_BACKOFF);
        link_shutdown.sleep(refused_wait(wait)).await;
        backoff = escalate(wait, max_backoff);
      }
    }
  }
}

/// The outcome of one connection attempt, see [connect].
enum Connect {
  /// Connected and welcomed: serve it. Carries the mounts the
  /// Hello declared, for the re-declare race check.
  Connected(WsConnection, mpsc::Receiver<WsPush>, Vec<MountInfo>),
  /// Core refused the device's key, and onboarding / recovery went
  /// through: connect again right away.
  Onboarded,
  /// Core refuses the device, and it could not regain access
  /// (already logged): back off for longer first.
  Refused,
  /// Anything else, already logged: back off first.
  Failed,
}

/// One connection attempt: client init, the signed upgrade with
/// the Hello / Welcome handshake, and regaining access when Core
/// refuses the device. The blocking steps run on their own threads,
/// inside this attempt's span.
///
/// Why Core refuses, and whether a key can change it, is taken
/// from the answer to the refused upgrade where all of it arrived
/// (only what came with its head is read, so it may be cut short of
/// the reason), and asked over http otherwise ([regain]): also for
/// a refused timestamp, and before a recovery key is presented. A
/// device which could not regain access asks there first the next
/// time, rather than have the upgrade refused again.
async fn connect(
  device: &Arc<Device>,
  options: &WsConnectOptions,
  was_connected: bool,
) -> Connect {
  if device.access_refused() {
    match regain(device).await {
      Regain::Failed => return Connect::Refused,
      // The upgrade would get no answer either.
      Regain::Unanswered => return Connect::Failed,
      Regain::Authenticated | Regain::Regained => {}
    }
  }

  // Which key the upgrade is signed with: read before the client
  // is taken, so a key switched to in between is not held to what
  // Core says of the one before.
  let epoch = device.access_epoch();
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

  let hello = device.link.hello_frame(device, 0);
  let declared_mounts = hello.mounts.clone();
  let e = match client.connect_ws(hello, options).await {
    Ok((conn, push_rx)) => {
      return Connect::Connected(conn, push_rx, declared_mounts);
    }
    Err(e) => e,
  };

  let refused = matches!(
    e.downcast_ref::<http::StatusCode>(),
    Some(
      &http::StatusCode::UNAUTHORIZED | &http::StatusCode::FORBIDDEN
    )
  );
  if refused {
    // Where all of Core's answer came with the refusal, it is the
    // one the question over http would get: not asked again. Two
    // answers are asked for over http all the same. The time: that
    // request is signed anew, and may well get through. And any,
    // where a recovery key would be presented on it: that key works
    // once, and is not spent on what only the upgrade was told.
    // (Nor are the device's http requests held back on it.)
    if e.is::<RefusedUpgrade>()
      && !signed_at_another_time(&e)
      && !device.recovery_key_configured()
    {
      device.note_refused_upgrade(epoch, &e);
    }
    return match regain(device).await {
      // Recovered or onboarded: retry the connect immediately.
      Regain::Regained => Connect::Onboarded,
      // Nothing to regain, so nothing the next attempt would do
      // another way: it waits its turn.
      Regain::Authenticated => {
        warn!(
          "Core refused the websocket upgrade, though the device key authenticates over http | {e:#}"
        );
        Connect::Failed
      }
      Regain::Failed => Connect::Refused,
      Regain::Unanswered => Connect::Failed,
    };
  }
  if was_connected {
    warn!("Failed to reconnect to Core websocket | {e:#}");
  } else {
    warn!("Failed to connect to Core websocket | {e:#}");
  }
  Connect::Failed
}

/// What [regain] found.
enum Regain {
  /// The device key authenticates over http.
  Authenticated,
  /// Core refused the key, and a recovery or onboarding went
  /// through (here, or for another caller in the meantime).
  Regained,
  /// Core refuses the device and nothing here changes that
  /// (logged).
  Failed,
  /// Core gave no answer (it can't be reached, or failed): nothing
  /// was refused (logged).
  Unanswered,
}

/// Asks Core over http whether the device key authenticates, and
/// regains access when it is the key Core refuses
/// ([Device::regain_access]).
async fn regain(device: &Arc<Device>) -> Regain {
  let span = tracing::Span::current();
  let regaining = device.clone();
  let regained = tokio::task::spawn_blocking(move || {
    span.in_scope(|| {
      let (epoch, probed) = regaining.probe();
      match probed {
        Ok(()) => Ok(Regain::Authenticated),
        Err(denied) => regaining
          .regain_access(denied, epoch)
          .map(|()| Regain::Regained),
      }
    })
  })
  .await;
  match regained {
    Ok(Ok(regain)) => regain,
    Ok(Err(e)) if unanswered(&e) => {
      warn!("Cicada Core did not answer over http | {e:#}");
      Regain::Unanswered
    }
    Ok(Err(e)) => {
      match e.downcast_ref::<Denied>() {
        // Known but disabled: nothing here can help. Wait for an
        // operator to re-enable the device.
        Some(Denied::Disabled) => {
          info!(
            "This device is disabled on Core, waiting to retry..."
          )
        }
        // The same for a device outside its whitelist on Core.
        Some(denied @ Denied::AddressNotAllowed(_)) => {
          info!("{denied}, waiting to retry...")
        }
        // Logged by whoever made the attempt.
        _ if e.is::<Stands>() => debug!("{e:#}"),
        _ => error!("{e:#}"),
      }
      Regain::Failed
    }
    Err(e) => {
      error!("Regaining access task failed | {e:?}");
      Regain::Failed
    }
  }
}

/// The `ws_silence_timeout_secs` floor: two of Core's
/// [PING_INTERVAL]s plus slack.
fn silence_timeout_floor_secs() -> u64 {
  (PING_INTERVAL * 2).as_secs() + 5
}

/// How the supervisor reconnects after a connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reconnect {
  /// A rotation retired the key the session was admitted under:
  /// nothing is wrong, reconnect at once under the new key (the
  /// client already signs with it).
  Rotated,
  /// A healthy connection that dropped: reconnect at once.
  Now,
  /// Sleep the backoff first: Core kicked the connection, or it
  /// died within seconds.
  Backoff,
}

/// What follows a connection that lived `lived` and ended, `kicked`
/// with Core's reason or not, and the backoff from here. The choice
/// rests on this connection alone: a healthy one (see
/// [HEALTHY_AFTER]) resets the escalation, kicked or not, so an
/// earlier outage never taxes a routine Core restart.
fn after_connection(
  backoff: Duration,
  lived: Duration,
  kicked: Option<&str>,
) -> (Reconnect, Duration) {
  if kicked == Some(KICK_KEY_REMOVED) {
    return (Reconnect::Rotated, INITIAL_BACKOFF);
  }
  let healthy = lived >= HEALTHY_AFTER;
  let backoff = if healthy { INITIAL_BACKOFF } else { backoff };
  if kicked.is_some() || !healthy {
    (Reconnect::Backoff, backoff)
  } else {
    (Reconnect::Now, backoff)
  }
}

/// The backoff after one more failed or unhealthy attempt: doubled,
/// up to `max_backoff`.
fn escalate(backoff: Duration, max_backoff: Duration) -> Duration {
  (backoff * 2).min(max_backoff)
}

/// Sleeps `backoff` (±25% jitter, so devices that lost Core
/// together do not all reconnect in the same instant), ending early
/// on the link shutdown, and returns the next backoff.
async fn sleep_backoff(
  backoff: Duration,
  max_backoff: Duration,
  link_shutdown: &Shutdown,
) -> Duration {
  let jittered = backoff.mul_f64(rand::random_range(0.75..=1.25));
  link_shutdown.sleep(jittered).await;
  escalate(backoff, max_backoff)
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
/// dies or the link shuts down (the connection is closed then, even
/// a quiet one). Returns the reason when Core kicked the
/// connection.
///
/// A Core which acknowledges repeat Hellos (its Welcome said so)
/// answers each one it applied: the hooks hear of a declaration
/// then, and one Core did not acknowledge within
/// [HELLO_ACK_TIMEOUT] goes out again, so no declaration is lost
/// (and with it the change events of what it declared).
async fn run_connection(
  device: &Arc<Device>,
  hooks: &Arc<dyn LinkHooks>,
  conn: &WsConnection,
  mut push_rx: mpsc::Receiver<WsPush>,
  link_shutdown: &Shutdown,
  declared_mounts: Vec<MountInfo>,
) -> Option<String> {
  let link = &device.link;
  let mut kicked = None;
  // Core said in its Welcome whether it acknowledges repeat Hellos.
  let acknowledges = conn.welcome.hello_seq.is_some();
  // The last declaration sent, the connect Hello's first (its
  // Welcome acknowledged it).
  let mut sent = (0, declared_mounts);
  // When the last repeat Hello went out, while Core has not
  // acknowledged it.
  let mut unacknowledged: Option<Instant> = None;
  // Core did not acknowledge it in time: the next repeat Hello goes
  // out whatever it declares.
  let mut send_again = false;
  // When the last repeat Hello went out on this connection (the
  // connect Hello does not count, Core accepts the first repeat at
  // once), and when the next may.
  let mut last_rehello: Option<Instant> = None;
  // The declaration may have moved between the connect Hello's
  // snapshot and now: re-declare.
  let mut rehello_at = (link.mounts() != sent.1)
    .then(|| next_rehello(None, Instant::now()));
  loop {
    tokio::select! {
      _ = conn.closed() => {
        // The reader marks the connection closed only after queuing
        // its last push, so both are often ready together and the
        // close may win the select. Everything still queued counts:
        // an event, a command, and Core's courtesy Kick right
        // before its close, whose reason decides the reconnect
        // policy.
        return drain_pushes(device, hooks.as_ref(), &mut push_rx)
          .or(kicked);
      }
      _ = link_shutdown.triggered() => {
        // A quiet connection wakes no other arm (pings never
        // surface): close it here, not on the next push.
        conn.close();
        return kicked;
      }
      push = push_rx.recv() => {
        match push {
          None => return kicked,
          // Core holds the last declaration sent (an older one's
          // acknowledgment is not this one's).
          Some(WsPush::HelloApplied(seq)) => {
            if unacknowledged.is_some() && seq == sent.0 {
              unacknowledged = None;
              hooks.on_hello(&sent.1);
            }
          }
          // Core's own requests answer over this connection.
          Some(WsPush::Request(request)) => {
            handle_core_request(hooks, conn, request);
          }
          Some(push) => {
            if let Some(reason) =
              handle_push(device, hooks.as_ref(), push)
            {
              kicked = Some(reason);
            }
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
        unacknowledged
          .map_or_else(Instant::now, |sent| sent + HELLO_ACK_TIMEOUT)
          .into()
      ), if unacknowledged.is_some() && !send_again => {
        debug!(
          "Core did not acknowledge the mount declaration, sending it again"
        );
        send_again = true;
        if rehello_at.is_none() {
          rehello_at = Some(next_rehello(last_rehello, Instant::now()));
        }
      }
      _ = tokio::time::sleep_until(
        rehello_at.unwrap_or_else(Instant::now).into()
      ), if rehello_at.is_some() => {
        rehello_at = None;
        let seq = sent.0 + 1;
        let hello = link.hello_frame(device, seq);
        if hello.mounts != sent.1 || send_again {
          debug!("Refreshing the mount declaration on Core");
          let mounts = hello.mounts.clone();
          // A failed send means the connection died: the closed
          // arm takes it from here, draining what is queued. Or the
          // declaration is over what one message carries, and Core
          // keeps the one before.
          if let Err(e) = conn.send_hello(hello).await {
            if e.is::<crate::RequestTooLarge>() {
              warn!("Not declaring the mounts to Core | {e:#}");
            }
            continue;
          }
          // Stamped after the send, which may have waited on the
          // outbound queue: the throttle counts from receipt.
          let now = Instant::now();
          last_rehello = Some(now);
          send_again = false;
          sent = (seq, mounts);
          if acknowledges {
            unacknowledged = Some(now);
          } else {
            hooks.on_hello(&sent.1);
          }
        }
      }
    }
    if link_shutdown.is_triggered() {
      conn.close();
      return kicked;
    }
  }
}

/// Routes one push to the hooks: events and commands (a
/// `RotateKey` requests the rotation first), and Core's kick,
/// logged, whose reason is returned.
fn handle_push(
  device: &Device,
  hooks: &dyn LinkHooks,
  push: WsPush,
) -> Option<String> {
  match push {
    WsPush::Events(events) => {
      hooks.on_events(events);
      None
    }
    WsPush::Command(command) => {
      if let DeviceCommand::RotateKey {} = &command {
        info!("Core requested a device key rotation");
        device.request_rotation();
      }
      hooks.on_command(&command);
      None
    }
    WsPush::Kick(reason) => {
      note_kick(&reason);
      Some(reason)
    }
    // Only the live connection's acknowledgments mean anything (see
    // run_connection).
    WsPush::HelloApplied(_) => None,
    // A request queued on a connection that closed: nothing can
    // answer over it any more, Core's wait times out.
    WsPush::Request(_) => None,
  }
}

/// Routes one of Core's own requests ([CoreWsFrame::Request]): the
/// hook's future answers it in a task of its own, so the push loop
/// never waits on it, and the response goes back over this
/// connection. A request kind this device doesn't know is answered
/// 404 (whoever pointed Core at this device learns so from the
/// error, not a timeout).
///
/// [CoreWsFrame::Request]: crate::api::ws::CoreWsFrame::Request
fn handle_core_request(
  hooks: &Arc<dyn LinkHooks>,
  conn: &WsConnection,
  request: crate::api::ws::WsRequest,
) {
  use crate::api::ws::CoreRequest;
  let id = request.id;
  let answer = match serde_json::from_str::<CoreRequest>(
    request.request.get(),
  ) {
    Ok(request) => Ok(hooks.on_request(request)),
    Err(_) => {
      warn!("Core sent a request this device does not know");
      Err((
        404,
        serde_json::json!({
          "error": "This device does not know the request type"
        }),
      ))
    }
  };
  let responder = conn.responder();
  tokio::spawn(async move {
    let (status, body) = match answer {
      Ok(future) => future.await,
      Err(answer) => answer,
    };
    responder.respond(id, status, body).await;
  });
}

/// Handles every push still queued on a connection that closed,
/// returning the last kick reason among them.
fn drain_pushes(
  device: &Device,
  hooks: &dyn LinkHooks,
  push_rx: &mut mpsc::Receiver<WsPush>,
) -> Option<String> {
  let mut kicked = None;
  while let Ok(push) = push_rx.try_recv() {
    if let Some(reason) = handle_push(device, hooks, push) {
      kicked = Some(reason);
    }
  }
  kicked
}

/// Logs Core's reason for closing the connection.
fn note_kick(reason: &str) {
  if reason == KICK_SUPERSEDED {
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
  use crate::{
    api::ws::{MAX_MOUNT_FIELD_BYTES, MountKind},
    device::DeviceConfig,
  };

  fn mount(filesystem: &str, mountpoint: &str) -> MountInfo {
    MountInfo {
      filesystem: Some(filesystem.to_string()),
      environments: Vec::new(),
      kind: MountKind::Tmpfs,
      mountpoint: mountpoint.to_string(),
      rw: false,
    }
  }

  #[test]
  fn declared_mounts_are_deduplicated_and_capped() {
    // The same declaration twice collapses; a differing one stays.
    let declaration = normalize_mounts(vec![
      mount("app", "/run/cicada/app"),
      mount("app", "/run/cicada/app"),
      mount("app", "/run/cicada/other"),
    ]);
    assert_eq!(
      declaration,
      Declaration {
        mounts: vec![
          mount("app", "/run/cicada/app"),
          mount("app", "/run/cicada/other")
        ],
        omitted: 0,
        complete: true,
      }
    );
    let many = (0..MAX_DECLARED_MOUNTS + 10)
      .map(|i| mount("app", &format!("/run/cicada/{i}")))
      .collect::<Vec<_>>();
    let declaration = normalize_mounts(many);
    assert_eq!(declaration.mounts.len(), MAX_DECLARED_MOUNTS);
    assert_eq!(declaration.omitted, 10);
    assert!(declaration.complete);
  }

  /// Truncation keeps a mount for every filesystem and environment
  /// first, so Core still subscribes the connection to all of them,
  /// wherever they sort.
  #[test]
  fn truncation_keeps_every_subscription() {
    let mut mounts = (0..MAX_DECLARED_MOUNTS)
      .map(|i| mount("a", &format!("a/{i}")))
      .collect::<Vec<_>>();
    mounts.push(MountInfo {
      environments: vec!["zz-env".into()],
      ..mount("a", "a/zz-env")
    });
    mounts.push(mount("zz", "zz/config.yaml"));
    let declaration = normalize_mounts(mounts.clone());
    assert!(declaration.complete);
    assert_eq!(declaration.omitted, 2);
    assert_eq!(declaration.mounts.len(), MAX_DECLARED_MOUNTS);
    assert!(
      declaration.mounts.contains(&mount("zz", "zz/config.yaml"))
    );
    assert!(
      declaration
        .mounts
        .iter()
        .any(|mount| mount.environments == ["zz-env"])
    );
    // The given order is kept: equal sets declare equal.
    let positions = declaration
      .mounts
      .iter()
      .map(|declared| {
        mounts.iter().position(|mount| mount == declared).unwrap()
      })
      .collect::<Vec<_>>();
    assert!(positions.is_sorted());
    assert_eq!(normalize_mounts(mounts), declaration);

    // More filesystems than fit: incomplete, some mounts get no
    // change events.
    let declaration = normalize_mounts(
      (0..MAX_DECLARED_MOUNTS + 1)
        .map(|i| mount(&format!("fs-{i}"), &format!("/m/{i}")))
        .collect(),
    );
    assert!(!declaration.complete);
    assert_eq!(declaration.omitted, 1);
  }

  /// A mount Core would drop (a string over its cap) is left out
  /// of the declaration: complete while another declared mount
  /// names its filesystem and environments, so its change events
  /// still come.
  #[test]
  fn oversized_mounts_are_not_declared() {
    let oversized =
      mount("app", &"/".repeat(MAX_MOUNT_FIELD_BYTES + 1));
    let declaration = normalize_mounts(vec![
      oversized.clone(),
      mount("app", "/run/cicada/app"),
    ]);
    assert_eq!(declaration.mounts, [mount("app", "/run/cicada/app")]);
    assert_eq!(declaration.omitted, 1);
    assert!(declaration.complete);
    let declaration =
      normalize_mounts(vec![oversized, mount("other", "/run/other")]);
    assert_eq!(declaration.mounts, [mount("other", "/run/other")]);
    assert_eq!(declaration.omitted, 1);
    assert!(!declaration.complete);
  }

  /// Core keeps at most [MAX_MOUNT_ENVIRONMENTS] environments of a
  /// mount: a mount listing more is declared cut, and the
  /// declaration is incomplete unless another declared mount names
  /// the environments cut off.
  #[test]
  fn environments_past_the_cap_are_cut() {
    let stack = MountInfo {
      environments: (0..=MAX_MOUNT_ENVIRONMENTS)
        .map(|i| format!("e{i}"))
        .collect(),
      ..mount("app", "/run/cicada/app")
    };
    let declaration = normalize_mounts(vec![stack.clone()]);
    assert!(!declaration.complete);
    assert_eq!(declaration.omitted, 0);
    assert_eq!(declaration.mounts.len(), 1);
    assert_eq!(
      declaration.mounts[0].environments,
      stack.environments[..MAX_MOUNT_ENVIRONMENTS]
    );
    let other = MountInfo {
      environments: vec![format!("e{MAX_MOUNT_ENVIRONMENTS}")],
      ..mount("app", "/run/cicada/other")
    };
    assert!(normalize_mounts(vec![stack, other]).complete);
  }

  /// Core keeps what a device declares whole: the declaration is
  /// already normalized the way Core normalizes every one it
  /// receives.
  #[test]
  fn core_keeps_the_declaration_whole() {
    let declarations = [
      vec![MountInfo {
        environments: vec!["a".into(), "b".into(), "a".into()],
        ..mount("app", "/run/cicada/app")
      }],
      vec![MountInfo {
        environments: (0..MAX_MOUNT_ENVIRONMENTS * 2)
          .map(|i| format!("e{i}"))
          .collect(),
        ..mount("app", "/run/cicada/app")
      }],
      (0..MAX_DECLARED_MOUNTS * 2)
        .map(|i| {
          mount(&format!("fs-{}", i % 300), &format!("/m/{i}"))
        })
        .chain([mount("app", &"/".repeat(MAX_MOUNT_FIELD_BYTES + 1))])
        .collect(),
    ];
    for mounts in declarations {
      let declaration = normalize_mounts(mounts);
      assert_eq!(
        crate::api::ws::normalize_mounts(declaration.mounts.clone()),
        (declaration.mounts, false)
      );
    }
  }

  #[test]
  fn a_healthy_connection_resets_the_backoff() {
    let escalated = Duration::from_secs(300);
    let long = HEALTHY_AFTER + Duration::from_secs(3600);
    let short = Duration::from_secs(2);
    // Kicked after a long, healthy connection (a Core restart):
    // the escalation of an earlier outage is forgotten, and only
    // the first step is waited.
    assert_eq!(
      after_connection(
        escalated,
        long,
        Some("core is shutting down")
      ),
      (Reconnect::Backoff, INITIAL_BACKOFF)
    );
    // Dropped after a long connection: at once.
    assert_eq!(
      after_connection(escalated, long, None),
      (Reconnect::Now, INITIAL_BACKOFF)
    );
    // Short lived, kicked or not (two instances superseding each
    // other, a flapping Core): keeps escalating.
    assert_eq!(
      after_connection(
        Duration::from_secs(8),
        short,
        Some(KICK_SUPERSEDED)
      ),
      (Reconnect::Backoff, Duration::from_secs(8))
    );
    assert_eq!(
      after_connection(Duration::from_secs(8), short, None),
      (Reconnect::Backoff, Duration::from_secs(8))
    );
    // A rotation retired the session's key: at once, reset.
    assert_eq!(
      after_connection(escalated, short, Some(KICK_KEY_REMOVED)),
      (Reconnect::Rotated, INITIAL_BACKOFF)
    );
    // Each escalation doubles, up to the configured cap.
    let max = Duration::from_secs(300);
    assert_eq!(
      escalate(INITIAL_BACKOFF, max),
      Duration::from_secs(2)
    );
    assert_eq!(escalate(Duration::from_secs(200), max), max);
    assert_eq!(escalate(max, max), max);
  }

  #[test]
  fn the_silence_floor_follows_the_ping_interval() {
    assert_eq!(silence_timeout_floor_secs(), 45);
    assert!(
      DeviceConfig::default().ws_silence_timeout_secs
        >= silence_timeout_floor_secs()
    );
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
    assert!(link.set_mounts(vec![mount.clone(), mount.clone()]));
    assert_eq!(link.mounts(), vec![mount]);
    // A declaration that cannot subscribe everything says so.
    assert!(
      !link.set_mounts(
        (0..MAX_DECLARED_MOUNTS + 1)
          .map(|i| MountInfo {
            filesystem: Some(format!("fs-{i}")),
            ..MountInfo {
              filesystem: None,
              environments: Vec::new(),
              kind: MountKind::Loader,
              mountpoint: format!("fs-{i}/config.yaml"),
              rw: false,
            }
          })
          .collect()
      )
    );
  }

  /// What the hooks saw, in order.
  #[derive(Default)]
  struct Recorder(Mutex<Vec<String>>);

  impl Recorder {
    fn seen(&self) -> Vec<String> {
      self.0.lock().unwrap().clone()
    }

    fn push(&self, what: impl Into<String>) {
      self.0.lock().unwrap().push(what.into());
    }
  }

  impl LinkHooks for Recorder {
    fn on_connect(&self, _conn: &WsConnection) {
      self.push("connect");
    }
    fn on_events(&self, events: Vec<ChangeEvent>) {
      self.push(format!("events {}", events.len()));
    }
    fn on_command(&self, command: &DeviceCommand) {
      self.push(format!("command {command:?}"));
    }
    fn on_hello(&self, mounts: &[MountInfo]) {
      self.push(format!("hello {}", mounts.len()));
    }
  }

  /// A device with an inline key, built without network.
  fn test_device(address: &str) -> Device {
    crate::device::testing::device(
      address,
      crate::device::testing::generate().private.into_inner(),
      None,
    )
  }

  /// Everything queued when the connection closed is handled, not
  /// just a leading Kick: an event or command before the Kick is
  /// delivered, and the Kick behind it still decides the reconnect.
  #[test]
  fn a_closed_connection_drains_every_queued_push() {
    let device = test_device("http://localhost:9120");
    let hooks = Recorder::default();
    let (tx, mut rx) = mpsc::channel(8);
    tx.try_send(WsPush::Events(vec![ChangeEvent::AllChanged]))
      .unwrap();
    tx.try_send(WsPush::Command(DeviceCommand::ForceSync {}))
      .unwrap();
    tx.try_send(WsPush::Kick("device updated".into())).unwrap();
    tx.try_send(WsPush::Events(vec![ChangeEvent::AllChanged]))
      .unwrap();
    assert_eq!(
      drain_pushes(&device, &hooks, &mut rx).as_deref(),
      Some("device updated")
    );
    assert_eq!(
      hooks.seen(),
      ["events 1", "command ForceSync", "events 1"]
    );
    assert_eq!(drain_pushes(&device, &hooks, &mut rx), None);
  }

  mod connection {
    //! [supervisor] against a fake in-process Core: the blocking
    //! client under the `device` feature, the same socket code the
    //! periphery and the loader run.

    use futures_util::{SinkExt as _, StreamExt as _};
    use tokio_tungstenite::tungstenite::Message;

    use super::*;
    use crate::{
      api::{
        read::GetVersion,
        ws::{
          CoreWsFrame, DeviceWsFrame, WsEvents, WsKick, WsResponse,
          WsWelcome,
        },
      },
      entities::device::DeviceId,
    };

    type ServerSocket =
      tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>;

    /// Accepts connections forever, answering each Hello with a
    /// Welcome and handing the socket over.
    async fn fake_core()
    -> (String, mpsc::UnboundedReceiver<(ServerSocket, Instant)>)
    {
      let listener =
        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
      let address =
        format!("http://{}", listener.local_addr().unwrap());
      let (tx, rx) = mpsc::unbounded_channel();
      tokio::spawn(async move {
        loop {
          let (stream, _) = listener.accept().await.unwrap();
          let accepted = Instant::now();
          let mut socket =
            tokio_tungstenite::accept_async(stream).await.unwrap();
          let hello = socket.next().await.unwrap().unwrap();
          let frame: DeviceWsFrame =
            serde_json::from_str(hello.to_text().unwrap()).unwrap();
          assert!(matches!(frame, DeviceWsFrame::Hello(_)));
          send(
            &mut socket,
            CoreWsFrame::Welcome(WsWelcome {
              protocol: WS_PROTOCOL,
              version: "test".into(),
              device_id: DeviceId("dev_test".into()),
              hello_seq: None,
            }),
          )
          .await;
          if tx.send((socket, accepted)).is_err() {
            return;
          }
        }
      });
      (address, rx)
    }

    async fn send(socket: &mut ServerSocket, frame: CoreWsFrame) {
      socket
        .send(Message::text(serde_json::to_string(&frame).unwrap()))
        .await
        .unwrap();
    }

    /// Core's courtesy Kick, then its close, back to back.
    async fn kick(mut socket: ServerSocket, reason: &str) -> Instant {
      send(
        &mut socket,
        CoreWsFrame::Kick(WsKick {
          reason: reason.into(),
        }),
      )
      .await;
      let _ = socket.close(None).await;
      Instant::now()
    }

    async fn next_connection(
      connections: &mut mpsc::UnboundedReceiver<(
        ServerSocket,
        Instant,
      )>,
    ) -> (ServerSocket, Instant) {
      tokio::time::timeout(
        Duration::from_secs(10),
        connections.recv(),
      )
      .await
      .expect("the supervisor reconnects")
      .unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn supervisor_serves_reconnects_and_shuts_down() {
      let (address, mut connections) = fake_core().await;
      let device = Arc::new(test_device(&address));
      let hooks = Arc::new(Recorder::default());
      let link_shutdown = Shutdown::new();
      let supervisor = tokio::spawn(supervisor(
        device.clone(),
        link_shutdown.clone(),
        hooks.clone(),
      ));

      // An event, then a rotation's kick and the close right
      // behind it: the event is delivered and the kick decides an
      // immediate reconnect, whichever the select sees first.
      let (mut socket, _) = next_connection(&mut connections).await;
      send(
        &mut socket,
        CoreWsFrame::Event(WsEvents {
          events: vec![ChangeEvent::AllChanged],
        }),
      )
      .await;
      let closed = kick(socket, KICK_KEY_REMOVED).await;
      let (socket, accepted) =
        next_connection(&mut connections).await;
      assert!(
        accepted - closed < Duration::from_millis(700),
        "reconnected after {:?}",
        accepted - closed
      );
      // The hook runs once the client read the Welcome.
      tokio::time::timeout(Duration::from_secs(3), async {
        while hooks.seen().len() < 3 {
          tokio::time::sleep(Duration::from_millis(10)).await;
        }
      })
      .await
      .unwrap();
      assert_eq!(hooks.seen(), ["connect", "events 1", "connect"]);

      // A short connection Core kicked: back off first.
      let closed = kick(socket, "device updated").await;
      let (mut socket, accepted) =
        next_connection(&mut connections).await;
      assert!(
        accepted - closed >= Duration::from_millis(700),
        "reconnected after {:?}",
        accepted - closed
      );

      // Requests ride the live connection, from a blocking thread
      // (once the client stored it).
      tokio::time::timeout(Duration::from_secs(3), async {
        while !device.link().is_connected() {
          tokio::time::sleep(Duration::from_millis(10)).await;
        }
      })
      .await
      .unwrap();
      let requesting = device.clone();
      let request = tokio::task::spawn_blocking(move || {
        requesting.link().read(GetVersion {})
      });
      let id = loop {
        let message = socket.next().await.unwrap().unwrap();
        if let Message::Text(text) = message
          && let DeviceWsFrame::Read(request) =
            serde_json::from_str(&text).unwrap()
        {
          break request.id;
        }
      };
      send(
        &mut socket,
        CoreWsFrame::Response(WsResponse {
          id,
          status: 200,
          body: serde_json::value::to_raw_value(
            &serde_json::json!({ "version": "9.9.9" }),
          )
          .unwrap(),
        }),
      )
      .await;
      assert_eq!(request.await.unwrap().unwrap().version, "9.9.9");
      assert!(device.link().is_connected());

      // The link shutdown closes even a quiet connection and ends
      // the supervisor, without waiting for a push.
      link_shutdown.trigger();
      tokio::time::timeout(Duration::from_secs(3), supervisor)
        .await
        .expect("the supervisor stops on the link shutdown")
        .unwrap();
      assert!(!device.link().is_connected());
      let closed =
        tokio::time::timeout(Duration::from_secs(3), async {
          loop {
            match socket.next().await {
              Some(Ok(Message::Close(_))) | None | Some(Err(_)) => {
                return;
              }
              Some(Ok(_)) => {}
            }
          }
        })
        .await;
      assert!(closed.is_ok(), "the device closed the socket");

      // The device holds a blocking http client, which must not be
      // dropped on a runtime thread.
      tokio::task::spawn_blocking(move || drop(device))
        .await
        .unwrap();
    }
  }
}
