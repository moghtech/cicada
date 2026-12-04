//! The device connection registry: one live entry per connected
//! device, holding the outbound frame channel, the resolved event
//! interest, and in-memory liveness.

use std::{
  collections::{BTreeSet, HashMap, HashSet},
  net::{IpAddr, SocketAddr},
  sync::{
    Arc, LazyLock, Mutex, MutexGuard,
    atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering},
  },
};

use chrono::{DateTime, Utc};
use cicada_client::{
  api::ws::{
    ChangeEvent, CoreRequest, CoreWsFrame, KICK_SUPERSEDED,
    MountInfo, WsKick, WsRequest, WsResponse,
  },
  entities::{
    capability::Capability,
    device::{DeviceId, DeviceRecord},
  },
};
use dashmap::DashMap;
use mogh_error::{
  AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use tokio::sync::{Notify, mpsc, oneshot};

use crate::auth::middleware::DeviceSession;

/// Connected devices by device id.
static REGISTRY: LazyLock<DashMap<String, Arc<DeviceConnection>>> =
  LazyLock::new(DashMap::new);

/// Locks one of a connection's mutexes, recovering from
/// poisoning: the guarded state (mounts, interest, pending
/// events) is replaced or appended wholesale, so a panic while
/// holding the lock cannot leave it torn, and a poisoned lock
/// must not take the connection (or the event fan-out) down.
pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
  mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// How often connected devices' in-memory `last_seen` flushes to
/// `devices.last_seen_at` (also written at connect / disconnect).
const LAST_SEEN_FLUSH_INTERVAL: std::time::Duration =
  std::time::Duration::from_secs(60);

/// How many devices one statement of a last_seen flush writes.
const LAST_SEEN_FLUSH_CHUNK: usize = 1000;

/// The filesystems / environments a connection's [ChangeEvent]s
/// are filtered by, resolved from the declared mounts intersected
/// with the device's grants (its policies and implied access).
/// Refreshed by every access change for the devices it concerns
/// ([super::events::AccessChange]), and alongside the periodic
/// device recheck.
///
/// The derived `Default` is the blank value resolution starts
/// from: with `permitted_environments: None` (every environment)
/// it is NOT "no access". Failure paths use [Interest::none].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Interest {
  /// Declared + permitted filesystem ids.
  pub filesystems: HashSet<String>,
  /// Declared + permitted filesystem ids that are archived. They
  /// serve nothing, and no write to one emits an event but its
  /// restore ([crate::api::write::WriteRequest::change_events]),
  /// which must reach the devices mounting it.
  pub archived_filesystems: HashSet<String>,
  /// Declared + permitted environment ids.
  pub environments: HashSet<String>,
  /// Some declared environment reference did not resolve (eg. an
  /// environment that does not exist yet): match any permitted
  /// environment rather than silently missing its creation.
  pub env_wildcard: bool,
  /// Every environment id the device reads secrets in (by policy,
  /// or implied by its groups), for [Self::env_wildcard] matching.
  /// `None` when a policy grants every environment
  /// (`environments = ["*"]`).
  pub permitted_environments: Option<HashSet<String>>,
  /// How far the capabilities a mount reads files with (`file:list`
  /// for the tree, `file:read` for the contents) reach into each
  /// filesystem of [Self::filesystems], by filesystem id, each entry
  /// behind its capability: the filesystem's id when it is held
  /// whole, else the path entries held in it as the policies state
  /// them ([Access::reach_into]). A filesystem stays subscribed
  /// while one path entry is held in it, so a write granting, moving
  /// or revoking another shows here alone. Kept by filesystem, so
  /// such a write tells the device which filesystems it concerns
  /// ([ServedChange::Reach]).
  ///
  /// [Access::reach_into]: crate::permission::Access::reach_into
  pub file_reach: HashMap<String, BTreeSet<(Capability, String)>>,
}

/// What an access change altered of what a device's mounts are
/// served: the interest resolved after the change compared with the
/// one resolved before it ([Interest::served_change]).
#[derive(Debug, PartialEq, Eq)]
pub enum ServedChange {
  /// The same filesystems, read as far into, and the same
  /// environments: the device is told nothing.
  Same,
  /// The same filesystems and environments, and some of the
  /// filesystems read into differently: the ids of these
  /// filesystems, sorted. A path entry was granted, moved or
  /// revoked inside them. The device gets a
  /// [ChangeEvent::FilesystemChanged] for each, as for a write to
  /// the filesystem, so only the mounts of these filesystems look
  /// again. The catch-all event would make the device run the change
  /// hooks of every FUSE mount it has, also of the mounts that serve
  /// the same contents as before.
  Reach(Vec<String>),
  /// A filesystem or an environment granted or revoked: the device
  /// gets [ChangeEvent::AllChanged].
  Subscription,
}

impl Interest {
  /// No subscription at all (only [ChangeEvent::AllChanged]
  /// matches): the fallback when the device's policies could not
  /// be resolved.
  pub fn none() -> Interest {
    Interest {
      permitted_environments: Some(HashSet::new()),
      ..Default::default()
    }
  }

  /// What the device's mounts are served differently under `after`
  /// than under this interest ([ServedChange]): other filesystems or
  /// environments, or the same filesystems read into differently
  /// ([Self::file_reach]). The rest only steers which future events
  /// match (the wildcard, the permitted set, archived filesystems
  /// serving nothing), so an access change altering only that
  /// changes nothing the device's mounts serve
  /// ([super::events::AccessChange]).
  pub fn served_change(&self, after: &Interest) -> ServedChange {
    if self.filesystems != after.filesystems
      || self.environments != after.environments
    {
      return ServedChange::Subscription;
    }
    let moved = self
      .file_reach
      .keys()
      .chain(after.file_reach.keys())
      .filter(|filesystem| {
        self.file_reach.get(*filesystem)
          != after.file_reach.get(*filesystem)
      })
      .cloned()
      .collect::<BTreeSet<_>>();
    if moved.is_empty() {
      ServedChange::Same
    } else {
      ServedChange::Reach(moved.into_iter().collect())
    }
  }

  /// Whether an event should be delivered to a connection holding
  /// this interest.
  pub fn matches(&self, event: &ChangeEvent) -> bool {
    match event {
      ChangeEvent::FilesystemChanged { id } => {
        self.filesystems.contains(&id.0)
          || self.archived_filesystems.contains(&id.0)
      }
      ChangeEvent::EnvironmentsChanged { ids } => {
        if ids.is_empty() {
          // Coarse event: affected environments unknown.
          self.env_wildcard || !self.environments.is_empty()
        } else {
          ids.iter().any(|id| {
            self.environments.contains(&id.0)
              || (self.env_wildcard
                && self
                  .permitted_environments
                  .as_ref()
                  .is_none_or(|permitted| permitted.contains(&id.0)))
          })
        }
      }
      ChangeEvent::AllChanged => true,
    }
  }
}

/// Queues an event for the connection's writer, which sends it
/// after the debounce ([super::EVENT_DEBOUNCE]).
pub fn queue_event(conn: &DeviceConnection, event: &ChangeEvent) {
  lock(&conn.pending_events).push(event);
  conn.event_notify.notify_one();
}

/// Deduplicated events awaiting delivery, drained by the writer
/// task after a debounce ([super::EVENT_DEBOUNCE]).
#[derive(Default)]
pub struct PendingEvents {
  pub all: bool,
  pub filesystems: HashSet<String>,
  pub environments: HashSet<String>,
  /// A coarse environments event ([ChangeEvent::EnvironmentsChanged]
  /// with empty ids) is pending.
  pub coarse_environments: bool,
}

impl PendingEvents {
  pub fn is_empty(&self) -> bool {
    !self.all
      && !self.coarse_environments
      && self.filesystems.is_empty()
      && self.environments.is_empty()
  }

  pub fn push(&mut self, event: &ChangeEvent) {
    match event {
      ChangeEvent::FilesystemChanged { id } => {
        self.filesystems.insert(id.0.clone());
      }
      ChangeEvent::EnvironmentsChanged { ids } => {
        if ids.is_empty() {
          self.coarse_environments = true;
        } else {
          self.environments.extend(ids.iter().map(|id| id.0.clone()));
        }
      }
      ChangeEvent::AllChanged => self.all = true,
    }
  }

  /// Drains into the frame payload, most specific form that still
  /// covers everything pending.
  pub fn drain(&mut self) -> Vec<ChangeEvent> {
    use cicada_client::entities::{
      environment::EnvironmentId, filesystem::FilesystemId,
    };
    let mut events = Vec::new();
    if std::mem::take(&mut self.all) {
      self.filesystems.clear();
      self.environments.clear();
      self.coarse_environments = false;
      events.push(ChangeEvent::AllChanged);
      return events;
    }
    for id in self.filesystems.drain() {
      events.push(ChangeEvent::FilesystemChanged {
        id: FilesystemId(id),
      });
    }
    if std::mem::take(&mut self.coarse_environments) {
      self.environments.clear();
      events
        .push(ChangeEvent::EnvironmentsChanged { ids: Vec::new() });
    } else if !self.environments.is_empty() {
      events.push(ChangeEvent::EnvironmentsChanged {
        ids: self.environments.drain().map(EnvironmentId).collect(),
      });
    }
    events
  }
}

/// One live device connection.
pub struct DeviceConnection {
  /// The device row as of connect (refreshed checks re-query).
  pub device: DeviceRecord,
  /// The device public key the upgrade was signed with. The
  /// session stands only while the device still has it: a key
  /// rotation retiring it closes the session, and the periphery
  /// reconnects under its new key.
  pub public_key: String,
  /// The fingerprint of the ML-DSA-65 key the upgrade was signed
  /// with too (`None` for the Ed25519 key alone): the session stands
  /// only while the key's own fingerprint takes it
  /// ([session_still_valid](super::session_still_valid)).
  pub post_quantum: Option<String>,
  pub remote_addr: Option<SocketAddr>,
  /// The client request ip at upgrade (forwarding headers from
  /// trusted proxies honored), re-checked against the device's
  /// `cidr_whitelist` on every periodic recheck.
  pub ip: IpAddr,
  pub connected_at: DateTime<Utc>,
  /// Reported by the device's Hello frame: the agent's version.
  pub periphery_version: String,
  /// Reported by the device's Hello frame: `None` is Periphery,
  /// `cicada_loader` an application loading its configuration
  /// in-process.
  pub agent: Option<String>,
  /// Declared by Hello; a repeat Hello (a device refreshing its
  /// resolved mounts) replaces it.
  pub mounts: Mutex<Vec<MountInfo>>,
  pub interest: Mutex<Interest>,
  /// Unix millis of the last inbound frame.
  last_seen: AtomicI64,
  /// Frames to the writer task, which owns the socket sink.
  pub outbound: mpsc::Sender<CoreWsFrame>,
  pub pending_events: Mutex<PendingEvents>,
  /// Wakes the writer to drain [Self::pending_events].
  pub event_notify: Notify,
  /// Core's own requests in flight on this connection
  /// ([CoreWsFrame::Request]) by correlation id, answered by the
  /// device's Response frame, failed wholesale when the connection
  /// goes ([Self::drain_requests]). Capped ([MAX_CORE_REQUESTS]).
  requests: Mutex<HashMap<u64, oneshot::Sender<WsResponse>>>,
  next_request_id: AtomicU64,
  cancelled: AtomicBool,
  cancel_notify: Notify,
}

/// How long Core waits for a device to answer one of its own
/// requests. Longer than the periphery's own Kubernetes timeout
/// (10s), so the cluster's answer, not this wait, decides.
pub const CORE_REQUEST_TIMEOUT: std::time::Duration =
  std::time::Duration::from_secs(15);

/// Core requests in flight per connection: a backstop like the
/// other direction's MAX_CONCURRENT_REQUESTS.
const MAX_CORE_REQUESTS: usize = 32;

impl DeviceConnection {
  /// [Self::admitted] under the Ed25519 key alone.
  #[cfg(test)]
  #[allow(clippy::too_many_arguments)]
  pub fn new(
    device: DeviceRecord,
    public_key: String,
    remote_addr: Option<SocketAddr>,
    ip: IpAddr,
    periphery_version: String,
    agent: Option<String>,
    mounts: Vec<MountInfo>,
    interest: Interest,
    outbound: mpsc::Sender<CoreWsFrame>,
  ) -> Arc<Self> {
    Self::admitted(
      device,
      DeviceSession {
        public_key,
        post_quantum: None,
      },
      remote_addr,
      ip,
      periphery_version,
      agent,
      mounts,
      interest,
      outbound,
    )
  }

  /// The connection of a session admitted under the keys its
  /// upgrade request was signed with (`session`).
  #[allow(clippy::too_many_arguments)]
  pub fn admitted(
    device: DeviceRecord,
    DeviceSession {
      public_key,
      post_quantum,
    }: DeviceSession,
    remote_addr: Option<SocketAddr>,
    ip: IpAddr,
    periphery_version: String,
    agent: Option<String>,
    mounts: Vec<MountInfo>,
    interest: Interest,
    outbound: mpsc::Sender<CoreWsFrame>,
  ) -> Arc<Self> {
    Arc::new(Self {
      device,
      public_key,
      post_quantum,
      remote_addr,
      ip,
      connected_at: Utc::now(),
      periphery_version,
      agent,
      mounts: Mutex::new(mounts),
      interest: Mutex::new(interest),
      last_seen: AtomicI64::new(Utc::now().timestamp_millis()),
      outbound,
      pending_events: Default::default(),
      event_notify: Notify::new(),
      requests: Default::default(),
      next_request_id: AtomicU64::new(1),
      cancelled: AtomicBool::new(false),
      cancel_notify: Notify::new(),
    })
  }

  /// Sends one of Core's own requests over the connection and waits
  /// for the device's answer ([CORE_REQUEST_TIMEOUT]): the status
  /// and JSON body, like an api response. Fails (503-shaped) when
  /// the connection is gone or saturated, or nothing answers in
  /// time (a periphery older than the request kind answers
  /// nothing).
  pub async fn request(
    &self,
    request: &CoreRequest,
  ) -> mogh_error::Result<(u16, Box<serde_json::value::RawValue>)> {
    let id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
    let request = WsRequest {
      id,
      request: serde_json::value::to_raw_value(request)
        .context("Failed to serialize the request")?,
      traceparent: None,
    };
    let (tx, rx) = oneshot::channel();
    {
      let mut requests = lock(&self.requests);
      if requests.len() >= MAX_CORE_REQUESTS {
        return Err(
          anyhow!("Too many requests in flight to the device")
            .status_code(StatusCode::SERVICE_UNAVAILABLE),
        );
      }
      requests.insert(id, tx);
    }
    let closed = self
      .outbound
      .try_send(CoreWsFrame::Request(request))
      .is_err()
      || self.is_cancelled();
    if closed {
      lock(&self.requests).remove(&id);
      return Err(
        anyhow!("The device connection is closed or busy")
          .status_code(StatusCode::SERVICE_UNAVAILABLE),
      );
    }
    match tokio::time::timeout(CORE_REQUEST_TIMEOUT, rx).await {
      Ok(Ok(response)) => Ok((response.status, response.body)),
      Ok(Err(_)) => Err(
        anyhow!("The device disconnected before answering")
          .status_code(StatusCode::SERVICE_UNAVAILABLE),
      ),
      Err(_) => {
        lock(&self.requests).remove(&id);
        Err(
          anyhow!(
            "The device did not answer within {}s (a periphery \
            older than the request answers nothing)",
            CORE_REQUEST_TIMEOUT.as_secs()
          )
          .status_code(StatusCode::SERVICE_UNAVAILABLE),
        )
      }
    }
  }

  /// The device answered Core's request with this id.
  pub(crate) fn answer_request(&self, response: WsResponse) {
    let tx = lock(&self.requests).remove(&response.id);
    if let Some(tx) = tx {
      // The waiter may have timed out meanwhile.
      let _ = tx.send(response);
    }
  }

  /// Fails every request of Core's still in flight: the connection
  /// is going away, nothing will answer them.
  pub(crate) fn drain_requests(&self) {
    lock(&self.requests).clear();
  }

  pub fn bump_last_seen(&self) {
    self
      .last_seen
      .store(Utc::now().timestamp_millis(), Ordering::Relaxed);
  }

  pub fn last_seen(&self) -> DateTime<Utc> {
    DateTime::from_timestamp_millis(
      self.last_seen.load(Ordering::Relaxed),
    )
    .unwrap_or_else(Utc::now)
  }

  /// Tears the connection down: queues a courtesy [WsKick] when a
  /// reason is given, then wakes the reader / writer tasks to
  /// close. Idempotent.
  pub fn cancel(&self, kick_reason: Option<&str>) {
    if self.cancelled.swap(true, Ordering::SeqCst) {
      return;
    }
    if let Some(reason) = kick_reason {
      // Best effort: a full outbound queue just skips the notice.
      let _ = self.outbound.try_send(CoreWsFrame::Kick(WsKick {
        reason: reason.to_string(),
      }));
    }
    self.cancel_notify.notify_waiters();
  }

  pub fn is_cancelled(&self) -> bool {
    self.cancelled.load(Ordering::SeqCst)
  }

  /// Resolves when [Self::cancel] is called (immediately if it
  /// already was).
  pub async fn cancelled(&self) {
    // Register interest in notify before checking the flag, so a
    // cancel between the check and the await is not missed.
    let notified = self.cancel_notify.notified();
    if self.is_cancelled() {
      return;
    }
    notified.await;
  }
}

/// Registers the connection, kicking any previous connection for
/// the same device (newest wins: a restarted periphery must get in
/// past its own half-dead old session). A periphery's connection
/// then starts the trusted issuers reviewing tokens through it
/// afresh, so a review which failed while it was away does not keep
/// them unavailable (see
/// [reviewer_connected](crate::auth::trusted_issuer::reviewer_connected)).
/// After the insert: a review asking right away finds the
/// connection. An application loader reviews nothing.
pub fn insert(conn: Arc<DeviceConnection>) {
  let reviewer = conn.agent.is_none().then(|| conn.device.id.clone());
  if let Some(old) = REGISTRY.insert(conn.device.id.0.clone(), conn) {
    old.cancel(Some(KICK_SUPERSEDED));
  }
  if let Some(device) = reviewer {
    crate::auth::trusted_issuer::reviewer_connected(&device);
  }
}

/// Removes the connection — only if it is still the registered one
/// (a superseded connection must not remove its superseder).
pub fn remove(conn: &Arc<DeviceConnection>) {
  REGISTRY.remove_if(&conn.device.id.0, |_, registered| {
    Arc::ptr_eq(registered, conn)
  });
}

pub fn get(device_id: &str) -> Option<Arc<DeviceConnection>> {
  REGISTRY.get(device_id).map(|conn| conn.clone())
}

/// Every live connection, for event fan-out.
pub fn connections() -> Vec<Arc<DeviceConnection>> {
  REGISTRY.iter().map(|entry| entry.value().clone()).collect()
}

/// The ids of every connected device, for the read api's
/// server side connected sort (`ListDevices`).
pub fn connected_ids() -> Vec<DeviceId> {
  REGISTRY
    .iter()
    .map(|entry| entry.value().device.id.clone())
    .collect()
}

/// Whether no device is connected — lets the write dispatch skip
/// change-event resolution (which may query) entirely.
pub fn is_empty() -> bool {
  REGISTRY.is_empty()
}

/// The reason every connection is kicked with when Core stops.
pub const KICK_SHUTDOWN: &str = "core is shutting down";

/// How long [shutdown_all] waits for the connections to close.
const SHUTDOWN_CLOSE_WAIT: std::time::Duration =
  std::time::Duration::from_secs(5);

/// Closes every connection and flushes their last_seen — the
/// shutdown path, so devices learn Core is going away instead of
/// waiting out the silence timeout, and `last_seen_at` is not up
/// to a flush interval stale across the restart. Each connection
/// gets a [KICK_SHUTDOWN] kick, then a normal close, on its own
/// tasks. Returns once every connection has closed (they leave the
/// registry then), or after [SHUTDOWN_CLOSE_WAIT].
pub async fn shutdown_all() {
  shutdown(connections(), SHUTDOWN_CLOSE_WAIT).await
}

/// [shutdown_all] for `conns`, waiting `close_wait` at most.
pub async fn shutdown(
  conns: Vec<Arc<DeviceConnection>>,
  close_wait: std::time::Duration,
) {
  if conns.is_empty() {
    return;
  }
  for conn in &conns {
    conn.cancel(Some(KICK_SHUTDOWN));
  }
  // Bounded: last_seen is telemetry, and a SIGTERM with the
  // database down (a plausible reason to be restarting) must not
  // stall exit on per-device query timeouts.
  let _ = tokio::time::timeout(
    std::time::Duration::from_secs(3),
    persist_last_seen_all(&conns),
  )
  .await;
  // Bounded too: a device which never answers the close is
  // dropped with the process.
  let _ = tokio::time::timeout(close_wait, async {
    while conns.iter().any(is_registered) {
      tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
  })
  .await;
}

/// Whether `conn` is still the registered connection of its device:
/// a connection leaves the registry once it has closed.
fn is_registered(conn: &Arc<DeviceConnection>) -> bool {
  REGISTRY
    .get(&conn.device.id.0)
    .is_some_and(|registered| Arc::ptr_eq(&registered, conn))
}

/// Kicks the device's connection if one is live. Called by the
/// device write resolvers after updating / deleting a device: the
/// reconnect re-authenticates against the fresh row.
pub fn kick(device_id: &str, reason: &str) {
  if let Some(conn) = get(device_id) {
    conn.cancel(Some(reason));
  }
}

/// Kicks the device's connection only if it was admitted under
/// `public_key`: a rotation retiring the old key closes the
/// session signed with it, and leaves one already on the new key
/// alone.
pub fn kick_key(device_id: &str, public_key: &str, reason: &str) {
  if let Some(conn) = get(device_id)
    && conn.public_key == public_key
  {
    conn.cancel(Some(reason));
  }
}

/// Persists a device's last_seen once, swallowing (but logging)
/// failures — liveness telemetry never fails a connection.
pub async fn persist_last_seen(conn: &DeviceConnection) {
  if let Err(e) = crate::db::query::device::set_device_last_seen(
    &conn.device.id,
    conn.last_seen(),
  )
  .await
  {
    warn!(
      "Failed to persist last_seen for device {}: {:#}",
      conn.device.id.0, e.error
    );
  }
}

/// Persists the connections' last_seen, [LAST_SEEN_FLUSH_CHUNK]
/// devices per statement, swallowing (but logging) failures like
/// [persist_last_seen].
pub async fn persist_last_seen_all(conns: &[Arc<DeviceConnection>]) {
  for chunk in conns.chunks(LAST_SEEN_FLUSH_CHUNK) {
    let seen = chunk
      .iter()
      .map(|conn| (conn.device.id.clone(), conn.last_seen()))
      .collect::<Vec<_>>();
    if let Err(e) =
      crate::db::query::device::set_devices_last_seen(&seen).await
    {
      warn!(
        "Failed to persist last_seen for {} devices: {:#}",
        seen.len(),
        e.error
      );
    }
  }
}

/// Last persisted-at (unix seconds) per device for requests
/// arriving OUTSIDE a websocket session — see [note_device_seen].
/// An entry only matters within its throttle window: the flush loop
/// drops the older ones ([forget_stale_http_last_seen]).
static HTTP_LAST_SEEN: LazyLock<DashMap<String, i64>> =
  LazyLock::new(DashMap::new);

/// Drops the [HTTP_LAST_SEEN] entries whose throttle window passed
/// by `now` (unix seconds). They hold nothing: the device's next
/// request persists its last_seen either way, as for a device never
/// seen. Kept, every device that ever made a request stayed in the
/// map until Core restarted, deleted ones included (an ephemeral
/// device for each short lived job).
fn forget_stale_http_last_seen(now: i64) {
  let window = LAST_SEEN_FLUSH_INTERVAL.as_secs() as i64;
  HTTP_LAST_SEEN.retain(|_, last| now - *last < window);
}

/// Records device liveness from an authenticated plain-HTTP
/// request, so devices syncing over the http transport still
/// surface `last_seen_at`. Throttled to one write per device per
/// [LAST_SEEN_FLUSH_INTERVAL]; devices with a live websocket are
/// skipped (their inbound frames already feed the in-memory
/// last_seen, flushed on the same cadence). Returns whether a
/// persist was scheduled (for tests); the write itself is spawned
/// so the request path never waits on it.
pub fn note_device_seen(device: &DeviceRecord) -> bool {
  if REGISTRY.contains_key(&device.id.0) {
    return false;
  }
  let now = Utc::now();
  let due = {
    let mut last =
      HTTP_LAST_SEEN.entry(device.id.0.clone()).or_insert(0);
    if now.timestamp() - *last
      >= LAST_SEEN_FLUSH_INTERVAL.as_secs() as i64
    {
      *last = now.timestamp();
      true
    } else {
      false
    }
  };
  if due {
    let id = device.id.clone();
    tokio::spawn(async move {
      if let Err(e) =
        crate::db::query::device::set_device_last_seen(&id, now).await
      {
        warn!(
          "Failed to persist last_seen for device {}: {:#}",
          id.0, e.error
        );
      }
    });
  }
  due
}

/// Periodically flushes connected devices' in-memory last_seen to
/// the database, and forgets the plain-http sightings past their
/// throttle window ([forget_stale_http_last_seen]). Spawned once at
/// startup.
pub async fn flush_last_seen_loop() {
  loop {
    tokio::time::sleep(LAST_SEEN_FLUSH_INTERVAL).await;
    persist_last_seen_all(&connections()).await;
    forget_stale_http_last_seen(Utc::now().timestamp());
  }
}

/// Overlays live-connection state onto a device record for the
/// read api (ListDevices / GetDevice).
pub fn overlay_connection(record: &mut DeviceRecord) {
  if let Some(conn) = get(&record.id.0) {
    record.connected = true;
    record.periphery_version = Some(conn.periphery_version.clone());
    record.agent = conn.agent.clone();
    record.mounts = lock(&conn.mounts).clone();
    record.last_seen_at = Some(conn.last_seen());
  }
}

#[cfg(test)]
mod tests {
  use cicada_client::entities::{
    environment::EnvironmentId, filesystem::FilesystemId,
  };

  use super::*;

  fn test_connection(
    outbound: mpsc::Sender<CoreWsFrame>,
  ) -> Arc<DeviceConnection> {
    use cicada_client::entities::typeid::ResourceId as _;
    let device: DeviceRecord =
      serde_json::from_value(serde_json::json!({
        "id": DeviceId::from_u128(1),
        "name": "test-device",
        "enabled": true,
        "groups": [],
        "public_keys": [],
        "cidr_whitelist": [],
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z",
      }))
      .unwrap();
    DeviceConnection::new(
      device,
      String::from("test-key"),
      None,
      "127.0.0.1".parse().unwrap(),
      String::from("0.26.0"),
      None,
      Vec::new(),
      Interest::default(),
      outbound,
    )
  }

  /// Core's own requests: answered by id, failed by the drain, and
  /// refused once the connection is cancelled.
  #[tokio::test]
  async fn core_requests_round_trip() {
    use cicada_client::api::ws::ReviewKubernetesToken;
    let (outbound, mut rx) = mpsc::channel(8);
    let conn = test_connection(outbound);
    let request =
      CoreRequest::ReviewKubernetesToken(ReviewKubernetesToken {
        token: String::from("the-token"),
        audiences: vec![String::from("aud")],
      });

    // The answering device: reads the frame, answers by id.
    let answering = conn.clone();
    let wait = tokio::spawn(async move {
      let Some(CoreWsFrame::Request(sent)) = rx.recv().await else {
        panic!("no request frame");
      };
      answering.answer_request(WsResponse {
        id: sent.id,
        status: 200,
        body: serde_json::value::to_raw_value(
          &serde_json::json!({ "authenticated": true }),
        )
        .unwrap(),
      });
    });
    let (status, body) = conn.request(&request).await.unwrap();
    wait.await.unwrap();
    assert_eq!(status, 200);
    assert!(body.get().contains("authenticated"));

    // A drained request fails as unavailable rather than hanging.
    let draining = conn.clone();
    let drain = tokio::spawn(async move {
      tokio::time::sleep(std::time::Duration::from_millis(50)).await;
      draining.drain_requests();
    });
    let failed = conn.request(&request).await.unwrap_err();
    drain.await.unwrap();
    assert_eq!(failed.status, StatusCode::SERVICE_UNAVAILABLE);

    // A cancelled connection refuses new requests outright.
    conn.cancel(None);
    let refused = conn.request(&request).await.unwrap_err();
    assert_eq!(refused.status, StatusCode::SERVICE_UNAVAILABLE);
  }

  /// A device that never answers (a periphery older than the request
  /// kind answers nothing): the request fails as unavailable once
  /// [CORE_REQUEST_TIMEOUT] elapses, instead of hanging. Paused time
  /// elapses the timeout without the wait.
  #[tokio::test(start_paused = true)]
  async fn core_requests_time_out() {
    use cicada_client::api::ws::ReviewKubernetesToken;
    let (outbound, _rx) = mpsc::channel(8);
    let conn = test_connection(outbound);
    let timed_out = conn
      .request(&CoreRequest::ReviewKubernetesToken(
        ReviewKubernetesToken {
          token: String::from("the-token"),
          audiences: vec![String::from("aud")],
        },
      ))
      .await
      .unwrap_err();
    assert_eq!(timed_out.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
      format!("{:#}", timed_out.error).contains("did not answer"),
      "{:#}",
      timed_out.error
    );
  }

  fn interest(
    filesystems: &[&str],
    environments: &[&str],
    env_wildcard: bool,
    permitted_environments: Option<&[&str]>,
  ) -> Interest {
    Interest {
      filesystems: filesystems
        .iter()
        .map(|s| s.to_string())
        .collect(),
      environments: environments
        .iter()
        .map(|s| s.to_string())
        .collect(),
      env_wildcard,
      permitted_environments: permitted_environments.map(
        |permitted| permitted.iter().map(|s| s.to_string()).collect(),
      ),
      ..Default::default()
    }
  }

  fn fs_event(id: &str) -> ChangeEvent {
    ChangeEvent::FilesystemChanged {
      id: FilesystemId(id.into()),
    }
  }

  fn env_event(ids: &[&str]) -> ChangeEvent {
    ChangeEvent::EnvironmentsChanged {
      ids: ids
        .iter()
        .map(|id| EnvironmentId(id.to_string()))
        .collect(),
    }
  }

  /// The flush loop forgets the plain-http sightings past their
  /// throttle window (a deleted device's among them) and keeps the
  /// ones still throttling. The real clock: other tests' fresh
  /// sightings stay as they are.
  #[test]
  fn http_last_seen_forgets_entries_past_their_window() {
    let now = Utc::now().timestamp();
    let window = LAST_SEEN_FLUSH_INTERVAL.as_secs() as i64;
    let stale = String::from("dev_http_last_seen_test_stale");
    let fresh = String::from("dev_http_last_seen_test_fresh");
    HTTP_LAST_SEEN.insert(stale.clone(), now - window);
    HTTP_LAST_SEEN.insert(fresh.clone(), now - window + 5);
    forget_stale_http_last_seen(now);
    assert!(!HTTP_LAST_SEEN.contains_key(&stale));
    assert_eq!(
      HTTP_LAST_SEEN.get(&fresh).map(|last| *last),
      Some(now - window + 5)
    );
    HTTP_LAST_SEEN.remove(&fresh);
  }

  #[test]
  fn interest_routes_events() {
    let subscribed =
      interest(&["fs1"], &["env1"], false, Some(&["env1"]));
    assert!(subscribed.matches(&fs_event("fs1")));
    assert!(!subscribed.matches(&fs_event("fs2")));
    assert!(subscribed.matches(&env_event(&["env1", "env2"])));
    assert!(!subscribed.matches(&env_event(&["env2"])));
    // Coarse event: reaches any env-dependent subscription.
    assert!(subscribed.matches(&env_event(&[])));
    assert!(subscribed.matches(&ChangeEvent::AllChanged));

    // No env interest at all: coarse env events don't match.
    let fs_only = interest(&["fs1"], &[], false, Some(&[]));
    assert!(!fs_only.matches(&env_event(&[])));
    assert!(!fs_only.matches(&env_event(&["env1"])));
    assert!(fs_only.matches(&ChangeEvent::AllChanged));

    // Wildcard: any permitted environment matches, unpermitted
    // ones don't.
    let wildcard = interest(&[], &[], true, Some(&["env1"]));
    assert!(wildcard.matches(&env_event(&["env1"])));
    assert!(!wildcard.matches(&env_event(&["env2"])));
    assert!(wildcard.matches(&env_event(&[])));

    // Wildcard over every environment (`["*"]`): any
    // environment event matches.
    let unscoped = interest(&[], &[], true, None);
    assert!(unscoped.matches(&env_event(&["env2"])));
    assert!(unscoped.matches(&env_event(&[])));
    // ...but without the wildcard, only the declared ones do.
    let declared = interest(&[], &["env1"], false, None);
    assert!(declared.matches(&env_event(&["env1"])));
    assert!(!declared.matches(&env_event(&["env2"])));

    // The failure fallback matches nothing but AllChanged.
    let none = Interest::none();
    assert!(!none.matches(&fs_event("fs1")));
    assert!(!none.matches(&env_event(&["env1"])));
    assert!(!none.matches(&env_event(&[])));
    assert!(none.matches(&ChangeEvent::AllChanged));

    // An archived mounted filesystem: its events (its restore is
    // the only write to one that emits) match too.
    let archived = Interest {
      archived_filesystems: ["fs2".to_string()].into(),
      ..interest(&["fs1"], &[], false, Some(&[]))
    };
    assert!(archived.matches(&fs_event("fs1")));
    assert!(archived.matches(&fs_event("fs2")));
    assert!(!archived.matches(&fs_event("fs3")));
  }

  /// What a policy write tells a device follows what its mounts are
  /// served: the catch-all event for a filesystem or environment
  /// granted or revoked, a filesystem's own event for a filesystem
  /// read into differently, nothing for the matching-only fields.
  #[test]
  fn interest_served_change() {
    let base = interest(&["fs1"], &["env1"], false, Some(&["env1"]));
    assert_eq!(base.served_change(&base), ServedChange::Same);
    // The permitted set, the wildcard and archived filesystems
    // only steer matching: the same contents are served.
    let matching_only = Interest {
      archived_filesystems: ["fs2".to_string()].into(),
      ..interest(&["fs1"], &["env1"], true, Some(&["env1", "env2"]))
    };
    assert_eq!(
      base.served_change(&matching_only),
      ServedChange::Same
    );
    assert_eq!(
      base.served_change(&interest(&["fs1"], &["env1"], false, None)),
      ServedChange::Same
    );
    // A filesystem or environment granted or revoked is a change of
    // the subscription.
    for changed in [
      interest(&[], &["env1"], false, Some(&["env1"])),
      interest(&["fs1", "fs2"], &["env1"], false, Some(&["env1"])),
      interest(&["fs1"], &[], false, Some(&[])),
      interest(&["fs1"], &["env1", "env0"], false, Some(&["env1"])),
    ] {
      assert_eq!(
        base.served_change(&changed),
        ServedChange::Subscription
      );
      assert_eq!(
        changed.served_change(&base),
        ServedChange::Subscription
      );
    }
    // A path entry granted, moved or revoked inside a filesystem
    // which stays subscribed changes what that filesystem's mounts
    // read (other folders now, or the folder of a `remote=` mount
    // no more), and nothing of the other filesystems.
    let reach = |entries: &[(&str, Capability, &str)]| {
      let mut interest =
        interest(&["fs1", "fs2"], &["env1"], false, Some(&["env1"]));
      for (filesystem, capability, entry) in entries {
        interest
          .file_reach
          .entry(filesystem.to_string())
          .or_default()
          .insert((*capability, entry.to_string()));
      }
      interest
    };
    let certs = reach(&[
      ("fs1", Capability::FileRead, "fs1/certs/*"),
      ("fs1", Capability::FileList, "fs1/certs/*"),
      ("fs2", Capability::FileRead, "fs2"),
      ("fs2", Capability::FileList, "fs2"),
    ]);
    assert_eq!(
      certs.served_change(&reach(&[
        ("fs2", Capability::FileList, "fs2"),
        ("fs1", Capability::FileList, "fs1/certs/*"),
        ("fs2", Capability::FileRead, "fs2"),
        ("fs1", Capability::FileRead, "fs1/certs/*"),
      ])),
      ServedChange::Same
    );
    let fs1 = ServedChange::Reach(vec![String::from("fs1")]);
    for changed in [
      // Moved to another folder.
      reach(&[
        ("fs1", Capability::FileRead, "fs1/creds/*"),
        ("fs1", Capability::FileList, "fs1/creds/*"),
        ("fs2", Capability::FileRead, "fs2"),
        ("fs2", Capability::FileList, "fs2"),
      ]),
      // One more folder.
      reach(&[
        ("fs1", Capability::FileRead, "fs1/certs/*"),
        ("fs1", Capability::FileRead, "fs1/creds/*"),
        ("fs1", Capability::FileList, "fs1/certs/*"),
        ("fs2", Capability::FileRead, "fs2"),
        ("fs2", Capability::FileList, "fs2"),
      ]),
      // The whole filesystem.
      reach(&[
        ("fs1", Capability::FileRead, "fs1"),
        ("fs1", Capability::FileList, "fs1"),
        ("fs2", Capability::FileRead, "fs2"),
        ("fs2", Capability::FileList, "fs2"),
      ]),
      // The listing gone, the contents still held.
      reach(&[
        ("fs1", Capability::FileRead, "fs1/certs/*"),
        ("fs2", Capability::FileRead, "fs2"),
        ("fs2", Capability::FileList, "fs2"),
      ]),
    ] {
      assert_eq!(certs.served_change(&changed), fs1);
      assert_eq!(changed.served_change(&certs), fs1);
    }
    // Both filesystems read into differently: both, sorted.
    let both = reach(&[
      ("fs1", Capability::FileRead, "fs1"),
      ("fs1", Capability::FileList, "fs1"),
      ("fs2", Capability::FileRead, "fs2/conf/*"),
      ("fs2", Capability::FileList, "fs2/conf/*"),
    ]);
    assert_eq!(
      certs.served_change(&both),
      ServedChange::Reach(vec![
        String::from("fs1"),
        String::from("fs2")
      ])
    );
    // A filesystem granted or revoked with it: the subscription
    // decides, whatever else moved.
    let mut fewer = both;
    fewer.filesystems.remove("fs2");
    fewer.file_reach.remove("fs2");
    assert_eq!(
      certs.served_change(&fewer),
      ServedChange::Subscription
    );
  }

  #[test]
  fn pending_events_dedupe_and_drain() {
    let mut pending = PendingEvents::default();
    assert!(pending.is_empty());
    assert!(pending.drain().is_empty());

    // Filesystem + narrow env events dedupe by id.
    pending.push(&fs_event("fs1"));
    pending.push(&fs_event("fs1"));
    pending.push(&fs_event("fs2"));
    pending.push(&env_event(&["env1"]));
    pending.push(&env_event(&["env1", "env2"]));
    assert!(!pending.is_empty());
    let events = pending.drain();
    assert!(pending.is_empty());
    let filesystems = events
      .iter()
      .filter(|e| matches!(e, ChangeEvent::FilesystemChanged { .. }))
      .count();
    assert_eq!(filesystems, 2);
    let envs = events
      .iter()
      .find_map(|e| match e {
        ChangeEvent::EnvironmentsChanged { ids } => Some(ids),
        _ => None,
      })
      .expect("one merged environments event");
    assert_eq!(envs.len(), 2);

    // A coarse env event swallows the narrow ids.
    pending.push(&env_event(&["env1"]));
    pending.push(&env_event(&[]));
    assert_eq!(pending.drain(), vec![env_event(&[])]);

    // AllChanged swallows everything.
    pending.push(&fs_event("fs1"));
    pending.push(&env_event(&["env1"]));
    pending.push(&ChangeEvent::AllChanged);
    assert_eq!(pending.drain(), vec![ChangeEvent::AllChanged]);
    assert!(pending.is_empty());
  }
}
