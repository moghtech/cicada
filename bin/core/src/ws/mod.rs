//! The device websocket api (`GET /ws`): devices tunnel their
//! read / write requests over one socket as correlated frames
//! (reusing the HTTP dispatch, so permissions and the audit trail
//! are identical), and Core pushes change events and commands
//! back. See [cicada_client::api::ws] for the wire protocol.

use std::{
  net::{IpAddr, SocketAddr},
  sync::Arc,
  time::Duration,
};

use axum::{
  Extension, Router,
  extract::{
    ConnectInfo, WebSocketUpgrade,
    ws::{CloseFrame, Message, WebSocket},
  },
  http::StatusCode,
};
use cicada_client::{
  api::ws::{
    CoreWsFrame, DeviceWsFrame, KICK_KEY_REMOVED,
    MAX_DECLARED_MOUNTS, MAX_MESSAGE_BYTES, MAX_MOUNT_ENVIRONMENTS,
    MAX_MOUNT_FIELD_BYTES, MountInfo, WS_CLOSE_PROTOCOL_MISMATCH,
    WS_PROTOCOL, WsHello, WsRequest, WsResponse, WsWelcome,
    clamp_hello_label, normalize_mounts,
  },
  entities::device::DeviceRecord,
};
use futures_util::{SinkExt as _, StreamExt as _, stream::SplitSink};
use mogh_error::{AddStatusCodeError as _, anyhow::anyhow};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::value::RawValue;
use tokio::sync::{Semaphore, mpsc};
use tracing::Instrument as _;

use crate::{
  auth::middleware::{Client, DeviceSession},
  db::query::{
    self,
    environment::{
      expand_ids_with_ancestors, resolve_environment_refs,
    },
  },
  permission::Access,
  ws::registry::{DeviceConnection, Interest},
};

pub mod events;
pub mod registry;

/// The device must send [WsHello] within this after the upgrade.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// Core pings on this interval; the peer's pong (auto-replied)
/// keeps the connection observably alive both ways.
const PING_INTERVAL: Duration = cicada_client::api::ws::PING_INTERVAL;
/// No inbound frame for this long closes the connection.
const LIVENESS_TIMEOUT: Duration = Duration::from_secs(50);
/// Pending events settle this long before a frame is sent, so a
/// burst of writes coalesces into one notification.
const EVENT_DEBOUNCE: Duration = Duration::from_millis(300);
/// A single frame failing to hand off to the socket within this
/// marks the connection dead (a peer that stops reading never
/// surfaces as a TCP error on its own).
const SEND_TIMEOUT: Duration = Duration::from_secs(40);
/// Applied repeat Hellos are spaced at least this far apart, a
/// sooner one waiting for its turn ([HelloThrottle]; shared with the
/// clients, which pace their re-declarations by it).
const HELLO_THROTTLE: Duration =
  cicada_client::api::ws::HELLO_THROTTLE;
/// The device row is re-checked (still present + enabled) and the
/// event interest re-resolved on this interval, covering changes
/// that bypass the device write resolvers' kick.
const RECHECK_INTERVAL: Duration = Duration::from_secs(60);
/// In-flight request bound per connection: the reader stops
/// pulling frames past this many unanswered requests.
const MAX_CONCURRENT_REQUESTS: usize = 32;
/// Outbound frame buffer; request tasks await capacity, which is
/// the connection's natural backpressure.
const OUTBOUND_BUFFER: usize = 256;
/// How long Core waits for the device to answer its close.
const CLOSE_REPLY_TIMEOUT: Duration = Duration::from_secs(2);

/// A device as the log lines name it, `name (id)`, the name escaped
/// (`escape_debug`): one stored before names refused control
/// characters ([validate_label](crate::names::validate_label)) may
/// hold a line break, which would forge log lines.
pub(crate) struct DeviceLabel<'a>(pub &'a DeviceRecord);

impl std::fmt::Display for DeviceLabel<'_> {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(f, "{} ({})", self.0.name.escape_debug(), self.0.id.0)
  }
}

pub fn router() -> Router {
  Router::new()
    .route("/", axum::routing::any(handler))
    .layer(axum::middleware::from_fn(
      crate::auth::middleware::authenticate_request_with_tokens::<
        true,
      >,
    ))
}

async fn handler(
  Extension(client): Extension<Client>,
  device_key: Option<Extension<DeviceSession>>,
  connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
  mogh_auth_server::request_ip::RequestIp(ip): mogh_auth_server::request_ip::RequestIp,
  ws: WebSocketUpgrade,
) -> mogh_error::Result<axum::response::Response> {
  let Client::Device(device) = client else {
    return Err(
      anyhow!("The websocket api is only for device clients")
        .status_code(StatusCode::FORBIDDEN),
    );
  };
  // Every device authentication records the key it was signed
  // with (auth::middleware); the session is admitted under it.
  let Some(Extension(session)) = device_key else {
    return Err(
      anyhow!("Device authentication did not record its key").into(),
    );
  };
  let remote_addr =
    connect_info.map(|Extension(ConnectInfo(addr))| addr);
  // The span carries the device onto everything the connection
  // logs, including its spawned writer / request tasks.
  let span = info_span!("DeviceWs", device = %device.id.0);
  // Devices tunnel their api requests through this socket, so its
  // frames must be bounded like an HTTP body is, with one shared cap.
  // Devices refuse to send anything larger, see
  // cicada_client::ws::MAX_MESSAGE_BYTES.
  let ws = ws
    .max_message_size(cicada_client::api::ws::MAX_MESSAGE_BYTES)
    .max_frame_size(cicada_client::api::ws::MAX_MESSAGE_BYTES);
  Ok(ws.on_upgrade(move |socket| {
    async move {
      let device_repr = DeviceLabel(&device).to_string();
      if let Err(e) =
        connection(socket, device, session, remote_addr, ip).await
      {
        debug!("DEVICE WS | {device_repr} | closed: {:#}", e.error);
      }
    }
    .instrument(span)
  }))
}

/// Gets the release line of a version: the text of its first two
/// numbers (`1.0` for `1.0.3`). For a version with one number or
/// two numbers, the release line is the full version.
fn release_line(version: &str) -> &str {
  version
    .match_indices('.')
    .nth(1)
    .map_or(version, |(end, _)| &version[..end])
}

async fn connection(
  socket: WebSocket,
  device: cicada_client::entities::device::DeviceRecord,
  session: DeviceSession,
  remote_addr: Option<SocketAddr>,
  ip: IpAddr,
) -> mogh_error::Result<()> {
  let (mut sink, mut stream) = socket.split();

  // The handshake: Hello (with protocol check) then Welcome.
  let hello = match tokio::time::timeout(
    HELLO_TIMEOUT,
    read_hello(&mut stream),
  )
  .await
  {
    Ok(Ok(hello)) => hello,
    Ok(Err(e)) => return Err(e),
    Err(_) => {
      // Bounded like every other sink await: a peer that stops
      // reading right after the upgrade must not pin this task
      // (nothing is registered yet, so nothing could kick it).
      let _ = tokio::time::timeout(SEND_TIMEOUT, sink.close()).await;
      return Err(anyhow!("No Hello within timeout").into());
    }
  };
  if hello.protocol != WS_PROTOCOL {
    let _ = send_message(
      &mut sink,
      Message::Close(Some(CloseFrame {
        code: WS_CLOSE_PROTOCOL_MISMATCH,
        reason: format!(
          "Core speaks device ws protocol {WS_PROTOCOL}, device sent {}",
          hello.protocol
        )
        .into(),
      })),
    )
    .await;
    return Err(
      anyhow!("Protocol mismatch: {}", hello.protocol).into(),
    );
  }
  match &hello.agent {
    // Cicada and its devices upgrade at their own pace: a Periphery
    // on another patch release is expected. One on another release
    // line (`major.minor`) is worth a warning.
    None => {
      if release_line(&hello.version)
        != release_line(env!("CARGO_PKG_VERSION"))
      {
        warn!(
          "DEVICE WS | {} | periphery v{} does not match core v{}",
          DeviceLabel(&device),
          hello.version.escape_debug(),
          env!("CARGO_PKG_VERSION")
        );
      }
    }
    // A named agent (an application embedding cicada_loader)
    // reports its crate version, which does not track Core's
    // release: report it, do not compare.
    Some(agent) => {
      info!(
        "DEVICE WS | {} | agent {} v{}",
        DeviceLabel(&device),
        agent.escape_debug(),
        hello.version.escape_debug()
      );
    }
  }

  let client = Client::Device(device.clone());
  let mounts = declared_mounts(&device, hello.mounts);
  let interest = resolve_interest(&client, &mounts).await;
  let (outbound, outbound_rx) = mpsc::channel(OUTBOUND_BUFFER);
  let conn = DeviceConnection::admitted(
    device.clone(),
    session,
    remote_addr,
    ip,
    hello.version,
    hello.agent,
    mounts,
    interest,
    outbound,
  );

  info!(
    "DEVICE WS | {} | connected{}",
    DeviceLabel(&device),
    remote_addr
      .map(|addr| format!(" from {addr}"))
      .unwrap_or_default()
  );

  registry::insert(conn.clone());

  // Queued before the writer starts: the first frame out. It
  // carries the connect Hello's seq, which tells the device its
  // repeat Hellos are acknowledged.
  let _ = conn.outbound.send(welcome(&device, hello.seq)).await;

  let writer = tokio::spawn(
    writer_task(sink, outbound_rx, conn.clone())
      .instrument(tracing::Span::current()),
  );
  // After the writer starts, so the Welcome does not wait on this
  // database write.
  registry::persist_last_seen(&conn).await;
  reader(&mut stream, &conn, &device).await;

  conn.cancel(None);
  // Nothing answers Core's in-flight requests any more.
  conn.drain_requests();
  close(writer, &mut stream).await;
  registry::remove(&conn);
  registry::persist_last_seen(&conn).await;

  info!(
    "DEVICE WS | {} | disconnected{} after {}s",
    DeviceLabel(&device),
    conn
      .remote_addr
      .map(|addr| format!(" ({addr})"))
      .unwrap_or_default(),
    (chrono::Utc::now() - conn.connected_at).num_seconds()
  );
  Ok(())
}

/// A Hello's mount declaration, capped ([normalize_mounts]) before
/// anything resolves or stores it: the declaration is re-resolved
/// on every repeat Hello and periodically, and one from a runaway
/// (or hostile) client must not cost Core a query per entry each
/// time.
fn declared_mounts(
  device: &DeviceRecord,
  mounts: Vec<MountInfo>,
) -> Vec<MountInfo> {
  let declared = mounts.len();
  let (mounts, truncated) = normalize_mounts(mounts);
  if truncated {
    warn!(
      "DEVICE WS | {} | declared {declared} mounts, keeping the first {} | at most {MAX_DECLARED_MOUNTS} mounts of at most {MAX_MOUNT_ENVIRONMENTS} environments each, none longer than {MAX_MOUNT_FIELD_BYTES} bytes, are subscribed to change events",
      DeviceLabel(device),
      mounts.len()
    );
  }
  mounts
}

/// The Welcome answering a Hello: the first, and each repeat Hello
/// applied whose `seq` it carries ([WsWelcome::hello_seq]).
fn welcome(
  device: &DeviceRecord,
  hello_seq: Option<u64>,
) -> CoreWsFrame {
  CoreWsFrame::Welcome(WsWelcome {
    protocol: WS_PROTOCOL,
    version: env!("CARGO_PKG_VERSION").to_string(),
    device_id: device.id.clone(),
    hello_seq,
  })
}

/// Spaces the repeat Hellos a connection applies by
/// [HELLO_THROTTLE] (each costs policy and reference resolution):
/// one which arrives sooner waits until its turn ([Self::due]), and
/// a newer one replaces it, so the latest declaration is applied,
/// late by the throttle at most, never dropped. Measured between
/// the times the reader applies them, which a backlog of requests
/// may bunch up whatever the device's spacing.
#[derive(Default)]
struct HelloThrottle {
  /// When the last repeat Hello was applied.
  last: Option<tokio::time::Instant>,
  /// The newest Hello which arrived too soon after it.
  waiting: Option<WsHello>,
}

impl HelloThrottle {
  /// A repeat Hello arriving at `now`: given back to be applied now,
  /// or kept (over any waiting one) until [Self::due].
  fn arrived(
    &mut self,
    hello: WsHello,
    now: tokio::time::Instant,
  ) -> Option<WsHello> {
    if self.last.is_some_and(|last| now < last + HELLO_THROTTLE) {
      self.waiting = Some(hello);
      return None;
    }
    // Newer than any waiting one, which it replaces.
    self.waiting = None;
    self.last = Some(now);
    Some(hello)
  }

  /// When the waiting Hello is applied, if one waits.
  fn due(&self) -> Option<tokio::time::Instant> {
    self.waiting.as_ref()?;
    Some(self.last? + HELLO_THROTTLE)
  }

  /// The waiting Hello, applied at `now`.
  fn take(&mut self, now: tokio::time::Instant) -> Option<WsHello> {
    let hello = self.waiting.take()?;
    self.last = Some(now);
    Some(hello)
  }
}

/// Applies a repeat Hello: its declaration replaces the
/// connection's, and the event interest is resolved from it. A
/// Welcome carrying its `seq` tells the device (one which sends none
/// gets none).
async fn apply_hello(
  conn: &Arc<DeviceConnection>,
  device: &DeviceRecord,
  hello: WsHello,
) {
  let client = Client::Device(device.clone());
  let mounts = declared_mounts(device, hello.mounts);
  let interest = resolve_interest(&client, &mounts).await;
  *registry::lock(&conn.mounts) = mounts;
  *registry::lock(&conn.interest) = interest;
  if hello.seq.is_some() {
    let _ = conn.outbound.send(welcome(device, hello.seq)).await;
  }
}

/// The first application frame must be Hello, its `version` and
/// `agent` cut to
/// [MAX_HELLO_LABEL_BYTES](cicada_client::api::ws::MAX_HELLO_LABEL_BYTES)
/// (they are logged and shown on the device). Control frames
/// (ping / pong) may interleave.
async fn read_hello(
  stream: &mut (
         impl futures_util::Stream<Item = Result<Message, axum::Error>>
         + Unpin
       ),
) -> mogh_error::Result<WsHello> {
  loop {
    match stream.next().await {
      Some(Ok(Message::Text(text))) => {
        return match DeviceWsFrame::from_text(&text) {
          Ok(DeviceWsFrame::Hello(mut hello)) => {
            clamp_hello_label(&mut hello.version);
            if let Some(agent) = &mut hello.agent {
              clamp_hello_label(agent);
            }
            Ok(hello)
          }
          Ok(_) => Err(anyhow!("First frame must be Hello").into()),
          Err(e) => Err(
            anyhow!(
              "Unparseable first frame: {}",
              mogh_error::without_values(&e.to_string())
            )
            .into(),
          ),
        };
      }
      Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
      Some(Ok(_)) => {
        return Err(anyhow!("First frame must be Hello").into());
      }
      Some(Err(e)) => return Err(anyhow!(e).into()),
      None => {
        return Err(anyhow!("Connection closed before Hello").into());
      }
    }
  }
}

async fn reader(
  stream: &mut futures_util::stream::SplitStream<WebSocket>,
  conn: &Arc<DeviceConnection>,
  device: &cicada_client::entities::device::DeviceRecord,
) {
  let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS));
  let mut recheck = tokio::time::interval(RECHECK_INTERVAL);
  recheck
    .set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
  recheck.tick().await; // the immediate first tick
  let mut deadline = tokio::time::Instant::now() + LIVENESS_TIMEOUT;
  let mut hellos = HelloThrottle::default();
  loop {
    tokio::select! {
      _ = conn.cancelled() => return,
      _ = tokio::time::sleep_until(deadline) => {
        debug!(
          "DEVICE WS | {} | no inbound frame for {}s, closing",
          DeviceLabel(device), LIVENESS_TIMEOUT.as_secs()
        );
        return;
      }
      _ = recheck.tick() => {
        recheck_device(conn, device).await;
      }
      // A repeat Hello which came too soon: its turn.
      _ = tokio::time::sleep_until(
        hellos.due().unwrap_or_else(tokio::time::Instant::now)
      ), if hellos.due().is_some() => {
        if let Some(hello) = hellos.take(tokio::time::Instant::now()) {
          apply_hello(conn, device, hello).await;
        }
      }
      frame = stream.next() => {
        let msg = match frame {
          Some(Ok(msg)) => msg,
          Some(Err(_)) | None => return,
        };
        conn.bump_last_seen();
        match msg {
          Message::Text(text) => {
            match DeviceWsFrame::from_text(&text) {
              Ok(DeviceWsFrame::Read(request)) => {
                handle_request(
                  conn, &semaphore, device, Channel::Read, request,
                )
                .await;
              }
              Ok(DeviceWsFrame::Write(request)) => {
                handle_request(
                  conn, &semaphore, device, Channel::Write, request,
                )
                .await;
              }
              // The device answered one of Core's own requests
              // ([CoreWsFrame::Request]).
              Ok(DeviceWsFrame::Response(response)) => {
                conn.answer_request(response);
              }
              // A repeat Hello refreshes the mount declaration:
              // devices connect before their mount options are
              // fully resolved, then send the resolved set.
              // Throttled (each one costs policy + reference
              // resolution queries): one too soon waits its turn.
              Ok(DeviceWsFrame::Hello(hello)) => {
                match hellos.arrived(hello, tokio::time::Instant::now()) {
                  Some(hello) => apply_hello(conn, device, hello).await,
                  None => debug!(
                    "DEVICE WS | {} | repeat Hello waits for the throttle",
                    DeviceLabel(device)
                  ),
                }
              }
              Err(e) => {
                debug!(
                  "DEVICE WS | {} | unparseable frame: {}",
                  DeviceLabel(device),
                  mogh_error::without_values(&e.to_string())
                );
              }
            }
          }
          Message::Close(_) => return,
          // Pings are answered automatically; pongs only feed
          // the last_seen bump above.
          Message::Ping(_) | Message::Pong(_) => {}
          Message::Binary(_) => {
            debug!(
              "DEVICE WS | {} | ignoring binary frame",
              DeviceLabel(device)
            );
          }
        }
        // Reset AFTER processing: a wait for a dispatch permit
        // (backpressure) means the connection is busy, not dead,
        // so it must not eat into the liveness window.
        deadline = tokio::time::Instant::now() + LIVENESS_TIMEOUT;
      }
    }
  }
}

/// Whether a live session is still valid, given the device row as
/// it is now (`fresh`), as the session was admitted with
/// (`session`), and the keys the session was admitted under
/// (`public_key`, and `post_quantum` the fingerprint of the
/// ML-DSA-65 key it was signed with too). The `Err` is the reason
/// the device is kicked with.
pub(crate) fn session_still_valid(
  fresh: &cicada_client::entities::device::DeviceRecord,
  session: &cicada_client::entities::device::DeviceRecord,
  public_key: &str,
  post_quantum: Option<&str>,
  ip: IpAddr,
) -> Result<(), &'static str> {
  if !fresh.enabled {
    return Err("device disabled");
  }
  // The key this session was signed with must still be one of the
  // device's: a rotation that retired it (or an admin replacing
  // it) ends the session, and the reconnect signs with a current
  // key. Keys added meanwhile change nothing here.
  let Some(key) = fresh
    .public_keys
    .iter()
    .find(|key| key.public_key == public_key)
  else {
    return Err(KICK_KEY_REMOVED);
  };
  // Nor one its key no longer takes: enrolled since by a request
  // signed with another post-quantum key, or an Ed25519 signature
  // alone no longer taken for it.
  crate::auth::post_quantum::session_still_valid(
    key.post_quantum.as_deref(),
    post_quantum,
  )?;
  // Nor may a session outlive its key: the reconnect is refused
  // (403) until the device recovers.
  if key
    .expires_at
    .is_some_and(|expires| expires <= chrono::Utc::now())
  {
    return Err("device public key expired");
  }
  // The dispatch resolves permissions from the connect-time
  // groups, so a group change has to re-authenticate rather than
  // only refresh the event interest below.
  if fresh.groups != session.groups {
    return Err("device groups changed");
  }
  if mogh_auth_server::middleware::check_cidr_whitelist(
    ip,
    &fresh.cidr_whitelist,
  )
  .is_err()
  {
    return Err("device outside its ip whitelist");
  }
  Ok(())
}

/// Re-verifies the device row ([session_still_valid])
/// and refreshes the event interest so policy changes take effect mid-session.
/// Awaited inline in the reader select, stalling frame processing for its duration.
async fn recheck_device(
  conn: &Arc<DeviceConnection>,
  device: &cicada_client::entities::device::DeviceRecord,
) {
  // By id, not public key: the session's identity is this row.
  // A key that was moved to a different device row must not have
  // this session adopt the other row's policies.
  match crate::db::query::device::find_device(&device.id).await {
    Ok(Some(fresh)) => {
      match session_still_valid(
        &fresh,
        device,
        &conn.public_key,
        conn.post_quantum.as_deref(),
        conn.ip,
      ) {
        Ok(()) => {
          let client = Client::Device(fresh);
          let mounts = registry::lock(&conn.mounts).clone();
          let interest = resolve_interest(&client, &mounts).await;
          *registry::lock(&conn.interest) = interest;
        }
        // This session's credentials or permissions no longer
        // stand: the reconnect re-authenticates against the row.
        Err(reason) => conn.cancel(Some(reason)),
      }
    }
    Ok(None) => conn.cancel(Some("device removed")),
    // Transient failure: keep the session, next tick retries.
    Err(e) => {
      debug!(
        "DEVICE WS | {} | device recheck failed: {:#}",
        DeviceLabel(device),
        e.error
      );
    }
  }
}

enum Channel {
  Read,
  Write,
}

/// Bounds concurrency (awaiting the permit pauses the reader past
/// [MAX_CONCURRENT_REQUESTS] unanswered requests) and spawns the
/// dispatch so a dropped connection never cancels a write
/// mid-flight — matching the HTTP handlers. Spawned tracked: Core
/// waits for it before it exits ([crate::tasks]), and dispatches
/// nothing new once it is shutting down.
async fn handle_request(
  conn: &Arc<DeviceConnection>,
  semaphore: &Arc<Semaphore>,
  device: &cicada_client::entities::device::DeviceRecord,
  channel: Channel,
  WsRequest {
    id,
    request,
    traceparent,
  }: WsRequest,
) {
  // Core is shutting down: the connection goes as the others did
  // (registry::shutdown_all), one which registered after them
  // included.
  if crate::tasks::closing() {
    conn.cancel(Some(registry::KICK_SHUTDOWN));
    return;
  }
  // Race the permit against cancellation: while the reader is
  // paused here on backpressure it polls nothing else, so a kick
  // (device disabled, superseded connection) must still get
  // through.
  let permit = tokio::select! {
    permit = semaphore.clone().acquire_owned() => {
      let Ok(permit) = permit else { return };
      permit
    }
    _ = conn.cancelled() => return,
  };
  let client = Client::Device(device.clone());
  let outbound = conn.outbound.clone();
  let ip = conn.ip;
  let session_key = conn.public_key.clone();
  let session_post_quantum = conn.post_quantum.clone();
  // Tunneled requests run outside the connection span: that one
  // lives as long as the socket (hours, days), and an exporter
  // ships a span only once it closes, so anything nested in it
  // would point at a parent that never arrives. A request carrying
  // the device's trace context (the sync pass it belongs to) runs
  // under a span joined to that trace; the rest dispatch with no
  // span of their own, exactly like the HTTP handlers — the write
  // resolvers' spans are then roots, and the FUSE-driven reads
  // stay bare.
  let span = crate::api::request_span(traceparent.as_deref(), || {
    info_span!(
      parent: None,
      "DeviceWsRequest",
      device = %device.id.0,
      channel = match &channel {
        Channel::Read => "read",
        Channel::Write => "write",
      },
      request = id,
    )
  });
  let task = async move {
    // The tunneled request authenticates as the session's key.
    let session = Some(DeviceSession {
      public_key: session_key,
      post_quantum: session_post_quantum,
    });
    let res = match channel {
      Channel::Read => {
        let parsed = tunneled_request(&request);
        // The text is done with once parsed: freed before the
        // request runs.
        drop(request);
        match parsed {
          Ok(request) => {
            crate::api::read::dispatch(
              request, client, ip, None, session,
            )
            .await
          }
          Err(e) => Err(e),
        }
      }
      Channel::Write => {
        let parsed = tunneled_request(&request);
        drop(request);
        match parsed {
          Ok(request) => {
            // A device has no login (see WriteArgs::authenticated_at).
            crate::api::write::dispatch(
              request, client, ip, None, None, session, None,
            )
            .await
          }
          Err(e) => Err(e),
        }
      }
    };
    let frame = response_frame(id, res).await;
    let _ = outbound.send(CoreWsFrame::Response(frame)).await;
    drop(permit);
  };
  crate::tasks::spawn(task.instrument(span));
}

/// A tunneled request (`{ "type": .., "params": .. }`, as the HTTP
/// body) parsed from its text straight into `R` (the read / write
/// request enum), whatever its key order: the tag is read first and
/// the params handed over raw ([mogh_error::variant_request_raw]),
/// so serde's derive never buffers them whole (a tree many times the
/// text's size) waiting for the variant. Refused as the HTTP
/// `/{variant}` routes refuse: `422`, naming the field and what was
/// expected, never a value.
fn tunneled_request<R: DeserializeOwned>(
  request: &RawValue,
) -> mogh_error::Result<R> {
  #[derive(Deserialize)]
  #[serde(expecting = "a { type, params } request")]
  struct Tagged<'a> {
    #[serde(rename = "type", borrow)]
    variant: std::borrow::Cow<'a, str>,
    #[serde(default, borrow)]
    params: Option<&'a RawValue>,
  }
  let invalid = |message: String| {
    anyhow!(message)
      .context("Invalid request")
      .status_code(StatusCode::UNPROCESSABLE_ENTITY)
  };
  let Tagged { variant, params } =
    serde_json::from_str(request.get()).map_err(|e| {
      invalid(mogh_error::without_values(&e.to_string()))
    })?;
  let Some(params) = params else {
    return Err(invalid(String::from("missing field `params`")));
  };
  mogh_error::variant_request_raw(&variant, params)
}

/// A JSON string holding `text`, as a [WsResponse] body.
fn json_string(text: &str) -> Box<RawValue> {
  // A string always serializes; `null` is unreachable.
  serde_json::value::to_raw_value(text)
    .unwrap_or_else(|_| RawValue::NULL.to_owned())
}

/// The standard `{ "error": .., "trace": [] }` body, for the
/// responses the ws transport answers itself.
fn error_body(error: &str) -> Box<RawValue> {
  #[derive(serde::Serialize)]
  struct ErrorBody<'a> {
    error: &'a str,
    trace: [&'a str; 0],
  }
  // Strings always serialize; `null` is unreachable.
  serde_json::value::to_raw_value(&ErrorBody { error, trace: [] })
    .unwrap_or_else(|_| RawValue::NULL.to_owned())
}

/// Buffers the (in-memory JSON) response into a [WsResponse]
/// frame, mirroring the HTTP status + body exactly.
async fn response_frame(
  id: u64,
  res: mogh_error::Result<axum::response::Response>,
) -> WsResponse {
  use axum::response::IntoResponse as _;
  let response = match res {
    Ok(response) => response,
    Err(e) => e.into_response(),
  };
  let (parts, bytes) =
    match crate::api::buffer_response(response).await {
      Ok(buffered) => buffered,
      // Unreachable for in-memory bodies.
      Err(e) => {
        error!("Failed to buffer ws response body: {e:?}");
        return WsResponse {
          id,
          status: StatusCode::INTERNAL_SERVER_ERROR.as_u16(),
          body: error_body("Failed to buffer response body"),
        };
      }
    };
  response_from_bytes(id, parts.status, bytes, MAX_MESSAGE_BYTES)
}

/// The [WsResponse] for a buffered response body, carried as the
/// text it is (checked to be JSON, never parsed into a tree; a body
/// that isn't JSON goes as a JSON string). A body over `limit` makes
/// a frame over it whatever its shape (see [encode_frame]): answered
/// [too_large_response] right away, rather than parsed only to be
/// discarded.
fn response_from_bytes(
  id: u64,
  status: StatusCode,
  bytes: axum::body::Bytes,
  limit: usize,
) -> WsResponse {
  if bytes.len() > limit {
    warn!(
      "DEVICE WS | the response to request {id} is {} bytes, over the {limit} byte websocket message limit | answered 413 instead",
      bytes.len()
    );
    return too_large_response(id, bytes.len(), limit);
  }
  // Takes the buffer over when nothing else holds it.
  let body = match String::from_utf8(Vec::from(bytes)) {
    // Checked first (no tree, nothing kept): the text of a body that
    // isn't JSON is needed for the string.
    Ok(text)
      if serde_json::from_str::<serde::de::IgnoredAny>(&text)
        .is_ok() =>
    {
      // Just checked: the fallback is unreachable.
      RawValue::from_string(text)
        .unwrap_or_else(|_| RawValue::NULL.to_owned())
    }
    Ok(text) => json_string(&text),
    Err(e) => json_string(&String::from_utf8_lossy(e.as_bytes())),
  };
  WsResponse {
    id,
    status: status.as_u16(),
    body,
  }
}

/// Stands in for a response too large for the device's inbound
/// websocket limit: the device would drop the whole connection on
/// it (failing everything else in flight), and ask for the same
/// content again once reconnected. The request fails alone instead,
/// and the error says how to get the content.
fn too_large_response(
  id: u64,
  size: usize,
  limit: usize,
) -> WsResponse {
  WsResponse {
    id,
    status: StatusCode::PAYLOAD_TOO_LARGE.as_u16(),
    body: error_body(&format!(
      "The response is {size} bytes, over the {limit} byte websocket message limit | read it over the http transport instead"
    )),
  }
}

/// Ends a connection once its reader stopped and it was cancelled:
/// waits for the `writer` ([writer_task]) to send what is queued and
/// a normal close, then for the device's answering close (the
/// closing handshake, bounded by [CLOSE_REPLY_TIMEOUT]), before the
/// socket is dropped.
async fn close(
  writer: tokio::task::JoinHandle<bool>,
  stream: &mut futures_util::stream::SplitStream<WebSocket>,
) {
  if !writer.await.unwrap_or(false) {
    return;
  }
  let _ = tokio::time::timeout(CLOSE_REPLY_TIMEOUT, async {
    while let Some(Ok(message)) = stream.next().await {
      if matches!(message, Message::Close(_)) {
        break;
      }
    }
  })
  .await;
}

/// Owns the socket sink: drains outbound frames, coalesces and
/// sends pending change events after a debounce, and pings. Once
/// the connection is cancelled, sends what is already queued and a
/// normal close, returning whether it could (false once the sink
/// failed: the peer is gone).
async fn writer_task(
  mut sink: SplitSink<WebSocket, Message>,
  mut outbound: mpsc::Receiver<CoreWsFrame>,
  conn: Arc<DeviceConnection>,
) -> bool {
  let mut ping = tokio::time::interval(PING_INTERVAL);
  ping
    .set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
  // When the pending change events flush: armed when the first
  // event lands and held stable until it fires, so steady
  // response / ping traffic cannot keep restarting the debounce
  // and starve event delivery.
  let mut event_flush: Option<tokio::time::Instant> = None;
  // Whether the sink is still usable when the loop exits: after a
  // send error / timeout, retrying the tail drain would just block
  // up to SEND_TIMEOUT again per frame, delaying registry removal
  // long past dead-peer detection.
  let mut sink_ok = true;
  loop {
    // Covers the notified-but-branch-dropped race: whenever
    // events are pending, a flush is armed.
    if event_flush.is_none()
      && !registry::lock(&conn.pending_events).is_empty()
    {
      event_flush =
        Some(tokio::time::Instant::now() + EVENT_DEBOUNCE);
    }
    tokio::select! {
      _ = conn.cancelled() => break,
      frame = outbound.recv() => {
        let Some(frame) = frame else { break };
        if send_frame(&mut sink, &frame).await.is_err() {
          sink_ok = false;
          conn.cancel(None);
          break;
        }
      }
      _ = ping.tick() => {
        if send_message(&mut sink, Message::Ping(Default::default()))
          .await
          .is_err()
        {
          sink_ok = false;
          conn.cancel(None);
          break;
        }
      }
      flush = async {
        match event_flush {
          Some(deadline) => {
            tokio::time::sleep_until(deadline).await;
            true
          }
          None => {
            conn.event_notify.notified().await;
            false
          }
        }
      } => {
        if flush {
          event_flush = None;
          let events = registry::lock(&conn.pending_events).drain();
          if !events.is_empty() {
            let frame = CoreWsFrame::Event(
              cicada_client::api::ws::WsEvents { events },
            );
            if send_frame(&mut sink, &frame).await.is_err() {
              sink_ok = false;
              conn.cancel(None);
              break;
            }
          }
        } else {
          event_flush =
            Some(tokio::time::Instant::now() + EVENT_DEBOUNCE);
        }
      }
    }
  }
  // On a cancellation / channel-closed exit, flush anything
  // already queued (the courtesy Kick, tail responses) and close
  // with a normal close. A failed sink skips this: the peer is gone.
  if !sink_ok {
    return false;
  }
  while let Ok(frame) = outbound.try_recv() {
    if send_frame(&mut sink, &frame).await.is_err() {
      return false;
    }
  }
  matches!(
    tokio::time::timeout(
      SEND_TIMEOUT,
      sink.send(Message::Close(Some(CloseFrame {
        code: axum::extract::ws::close_code::NORMAL,
        reason: Default::default(),
      }))),
    )
    .await,
    Ok(Ok(()))
  )
}

async fn send_frame(
  sink: &mut SplitSink<WebSocket, Message>,
  frame: &CoreWsFrame,
) -> Result<(), ()> {
  match encode_frame(frame, MAX_MESSAGE_BYTES) {
    Some(text) => {
      send_message(sink, Message::Text(text.into())).await
    }
    None => Ok(()),
  }
}

/// The frame as the text message to send, never over `limit` (the
/// device's inbound [MAX_MESSAGE_BYTES]): a message over it makes
/// the device drop the connection, and everything in flight on it.
/// A response over it is replaced by a [too_large_response]; any
/// other frame (never that large in practice) is dropped with a
/// warning, like one that fails to serialize.
fn encode_frame(frame: &CoreWsFrame, limit: usize) -> Option<String> {
  let text = match serde_json::to_string(frame) {
    Ok(text) => text,
    // Unreachable: protocol frames always serialize.
    Err(e) => {
      error!("Failed to serialize ws frame: {e:?}");
      return None;
    }
  };
  if text.len() <= limit {
    return Some(text);
  }
  match frame {
    CoreWsFrame::Response(response) => {
      warn!(
        "DEVICE WS | the response to request {} is {} bytes, over the {limit} byte websocket message limit | answered 413 instead",
        response.id,
        text.len()
      );
      let replacement = CoreWsFrame::Response(too_large_response(
        response.id,
        text.len(),
        limit,
      ));
      serde_json::to_string(&replacement).ok()
    }
    _ => {
      warn!(
        "DEVICE WS | dropping a {} byte frame, over the {limit} byte websocket message limit",
        text.len()
      );
      None
    }
  }
}

/// Sends with a timeout: a peer that stops reading (its receive
/// window stays closed, so TCP never errors) must count as dead —
/// otherwise the writer blocks forever, the outbound channel
/// fills, dispatch tasks pile up behind it, and even a kick can
/// no longer reap the connection.
async fn send_message(
  sink: &mut SplitSink<WebSocket, Message>,
  message: Message,
) -> Result<(), ()> {
  match tokio::time::timeout(SEND_TIMEOUT, sink.send(message)).await {
    Ok(Ok(())) => Ok(()),
    Ok(Err(_)) => Err(()),
    Err(_) => {
      debug!("Websocket send timed out, closing the connection");
      Err(())
    }
  }
}

/// The filesystems / environments this connection's events filter
/// by: the declared mounts resolved and intersected with the
/// device's grants (its policies and implied access). Never fails — resolution errors just narrow
/// the subscription (the periodic reconcile sync stays the
/// correctness backstop).
pub(crate) async fn resolve_interest(
  client: &Client,
  mounts: &[MountInfo],
) -> Interest {
  resolve_interest_checked(client, mounts).await.0
}

/// [resolve_interest], and whether every lookup behind it
/// succeeded. A failure narrows the interest, which then cannot
/// tell whether an access change altered anything
/// ([events::AccessChange]).
pub(crate) async fn resolve_interest_checked(
  client: &Client,
  mounts: &[MountInfo],
) -> (Interest, bool) {
  // A mount serves contents (`file:read`) interpolated with the
  // secrets it reads (`secret:read`).
  let access = match Access::of(client).await {
    Ok(access) => access,
    Err(e) => {
      warn!(
        "Failed to resolve device policies for ws interest: {:#}",
        e.error
      );
      return (Interest::none(), false);
    }
  };
  let mut exact = true;

  let mut interest = Interest {
    permitted_environments: access.ids(
      cicada_client::entities::capability::Capability::SecretRead,
    ),
    ..Default::default()
  };
  // Every distinct reference resolves once, however many mounts
  // share it.
  let mut filesystems = Vec::new();
  let mut environments = Vec::new();
  {
    let mut seen_filesystems = std::collections::HashSet::new();
    let mut seen_environments = std::collections::HashSet::new();
    for mount in mounts {
      if let Some(filesystem) = &mount.filesystem
        && seen_filesystems.insert(filesystem.as_str())
      {
        filesystems.push(filesystem.as_str());
      }
      for environment in &mount.environments {
        if seen_environments.insert(environment.as_str()) {
          environments.push(environment.clone());
        }
      }
    }
  }
  // Every declared filesystem in one query. Not permitted: no
  // subscription, the read path denies the content anyway. Not an
  // active filesystem: an archived one the reference names still
  // subscribes (when permitted), so its restore reaches the device.
  // Unknown: no subscription. Deliberately no filesystem analog of
  // env_wildcard: a filesystem created later starts empty, its first
  // node writes emit events, and the periodic interest refresh picks
  // the id up — whereas environments matter by name immediately
  // (their secrets interpolate into other mounts).
  match query::filesystem::referenced_filesystems(&filesystems).await
  {
    Ok(referenced) => {
      // Whole, or through a path entry: a device holding a folder
      // refetches what it may see on the filesystem's event.
      let permitted =
        |id: &cicada_client::entities::filesystem::FilesystemId| {
          access.touches(
            cicada_client::entities::capability::Capability::FileRead,
            id,
          )
        };
      for id in referenced.active.into_iter().filter(permitted) {
        // How far its mounts read into it: a path entry granted,
        // moved or revoked changes what they are served, while the
        // filesystem stays subscribed.
        let reach =
          interest.file_reach.entry(id.0.clone()).or_default();
        for capability in [
          cicada_client::entities::capability::Capability::FileRead,
          cicada_client::entities::capability::Capability::FileList,
        ] {
          reach.extend(
            access
              .reach_into(capability, &id)
              .into_iter()
              .map(|entry| (capability, entry)),
          );
        }
        interest.filesystems.insert(id.0);
      }
      interest.archived_filesystems.extend(
        referenced
          .archived
          .into_iter()
          .filter(permitted)
          .map(|id| id.0),
      );
    }
    Err(e) => {
      exact = false;
      debug!(
        "Failed to resolve the mounted filesystems for ws interest: {:#}",
        e.error
      );
    }
  }
  // The permitted environments the mounts declare, expanded to
  // their ancestor chains below.
  let mut mounted = Vec::new();
  match resolve_environment_refs(&environments).await {
    Ok(resolved) => {
      // One does not exist (yet): match any permitted environment
      // rather than missing its later creation.
      interest.env_wildcard = resolved.iter().any(Option::is_none);
      for environment in resolved.into_iter().flatten() {
        if interest.permitted_environments.as_ref().is_none_or(
          |permitted| permitted.contains(&environment.id.0),
        ) {
          mounted.push(environment.id);
        }
      }
    }
    // A transient failure must not widen the subscription; the
    // periodic refresh retries.
    Err(e) => {
      exact = false;
      debug!(
        "Failed to resolve the mounted environments for ws interest: {:#}",
        e.error
      );
    }
  }
  // The mounts read what their environments inherit too, so a
  // change to any ancestor changes their contents: subscribe to
  // the ancestor chains (one query for every mounted environment).
  // The grant on a mounted environment covers its chain (grants
  // flow up), like the read itself.
  match expand_ids_with_ancestors(&mounted).await {
    Ok(chain) => interest
      .environments
      .extend(chain.into_iter().map(|id| id.0)),
    Err(e) => {
      exact = false;
      debug!(
        "Failed to expand mounted environments to their ancestors for ws interest: {:#}",
        e.error
      );
      interest
        .environments
        .extend(mounted.into_iter().map(|id| id.0));
    }
  }
  (interest, exact)
}

#[cfg(test)]
mod tests {
  use cicada_client::{
    api::ws::MAX_HELLO_LABEL_BYTES, entities::typeid::ResourceId as _,
  };
  use futures_util::stream;

  use super::*;

  fn text(frame: &DeviceWsFrame) -> Result<Message, axum::Error> {
    Ok(Message::Text(serde_json::to_string(frame).unwrap().into()))
  }

  fn hello_frame() -> DeviceWsFrame {
    DeviceWsFrame::Hello(WsHello {
      protocol: WS_PROTOCOL,
      version: "test".into(),
      agent: None,
      mounts: Vec::new(),
      seq: None,
    })
  }

  /// Cicada gives a warning for a Periphery on a different release
  /// line. A different patch release has the same release line, and
  /// gives no warning.
  #[test]
  fn release_lines_are_major_minor() {
    assert_eq!(release_line("1.0.3"), "1.0");
    assert_eq!(release_line("1.0.0-dev"), "1.0");
    assert_eq!(release_line("1.0"), "1.0");
    assert_eq!(release_line("1"), "1");
    assert_eq!(release_line(""), "");
    assert_eq!(release_line("1.0.3"), release_line("1.0.0"));
    assert_ne!(release_line("1.1.0"), release_line("1.0.9"));
    assert_ne!(release_line("2.0.0"), release_line("1.0.0"));
    // The version of a Hello is text from the device.
    assert_eq!(release_line("1.é.3"), "1.é");
    assert_eq!(release_line("..."), ".");
  }

  /// A repeat Hello which comes too soon after the last one applied
  /// waits for its turn, replaced by a newer one meanwhile: the
  /// latest declaration is applied, late by the throttle at most,
  /// and none is dropped (they used to be, silently, which the
  /// device could not tell).
  #[test]
  fn repeat_hellos_wait_their_turn() {
    let hello = |seq| WsHello {
      protocol: WS_PROTOCOL,
      version: "test".into(),
      agent: None,
      mounts: Vec::new(),
      seq: Some(seq),
    };
    let seq =
      |hello: Option<WsHello>| hello.and_then(|hello| hello.seq);
    let start = tokio::time::Instant::now();
    let second = Duration::from_secs(1);
    let mut hellos = HelloThrottle::default();
    // The first repeat Hello is applied at once.
    assert_eq!(seq(hellos.arrived(hello(1), start)), Some(1));
    assert_eq!(hellos.due(), None);
    // Two more within the throttle: the newer one waits, replacing
    // the other.
    assert!(hellos.arrived(hello(2), start + second).is_none());
    assert!(hellos.arrived(hello(3), start + second * 2).is_none());
    let due = start + HELLO_THROTTLE;
    assert_eq!(hellos.due(), Some(due));
    assert_eq!(seq(hellos.take(due)), Some(3));
    assert_eq!(hellos.due(), None);
    assert!(hellos.take(due).is_none());
    // The throttle counts from that one.
    assert!(hellos.arrived(hello(4), due + second).is_none());
    assert_eq!(hellos.due(), Some(due + HELLO_THROTTLE));
    // One arriving past the turn of the one waiting (the reader was
    // busy) is newer: applied at once, in its place.
    let late = due + HELLO_THROTTLE * 2;
    assert_eq!(seq(hellos.arrived(hello(5), late)), Some(5));
    assert_eq!(hellos.due(), None);
  }

  #[tokio::test]
  async fn read_hello_accepts_hello_first() {
    let mut frames = stream::iter(vec![text(&hello_frame())]);
    assert!(read_hello(&mut frames).await.is_ok());

    // Control frames may interleave before the Hello.
    let mut frames = stream::iter(vec![
      Ok(Message::Ping(Default::default())),
      Ok(Message::Pong(Default::default())),
      text(&hello_frame()),
    ]);
    assert!(read_hello(&mut frames).await.is_ok());
  }

  /// Frames the device would drop the connection on never leave:
  /// an oversized response becomes a 413 for the same request, an
  /// oversized body is answered 413 before it is even parsed, and
  /// everything within the limit goes out unchanged.
  #[test]
  fn oversized_frames_never_reach_the_device() {
    let limit = 1024;
    let response = |body: serde_json::Value| {
      CoreWsFrame::Response(WsResponse {
        id: 7,
        status: 200,
        body: serde_json::value::to_raw_value(&body).unwrap(),
      })
    };
    let json = |body: &RawValue| {
      serde_json::from_str::<serde_json::Value>(body.get()).unwrap()
    };
    let small = response(serde_json::json!({ "data": "x" }));
    assert_eq!(
      encode_frame(&small, limit).unwrap(),
      serde_json::to_string(&small).unwrap()
    );
    // Control bytes escape to six characters each: a body within
    // the limit as bytes can still make an oversized frame.
    let large =
      response(serde_json::json!({ "data": "\0".repeat(400) }));
    let text = encode_frame(&large, limit).unwrap();
    assert!(text.len() <= limit);
    let CoreWsFrame::Response(replaced) =
      serde_json::from_str::<CoreWsFrame>(&text).unwrap()
    else {
      panic!("not a response: {text}");
    };
    assert_eq!(replaced.id, 7);
    assert_eq!(replaced.status, 413);
    assert!(
      json(&replaced.body)["error"]
        .as_str()
        .unwrap()
        .contains("websocket message limit")
    );
    // Other frames are dropped rather than replaced.
    let events =
      CoreWsFrame::Event(cicada_client::api::ws::WsEvents {
        events: vec![
          cicada_client::api::ws::ChangeEvent::AllChanged;
          limit
        ],
      });
    assert!(encode_frame(&events, limit).is_none());

    // The body pre-check.
    let replaced = response_from_bytes(
      9,
      StatusCode::OK,
      vec![b'a'; limit + 1].into(),
      limit,
    );
    assert_eq!((replaced.id, replaced.status), (9, 413));
  }

  /// A response body goes out as the text it is: JSON unchanged
  /// (never reformatted through a tree), anything else as a JSON
  /// string.
  #[test]
  fn response_bodies_are_carried_as_text() {
    let limit = 1024;
    let body = |bytes: &'static [u8]| {
      response_from_bytes(
        9,
        StatusCode::CREATED,
        axum::body::Bytes::from_static(bytes),
        limit,
      )
    };
    let kept = body(br#"{"id":"x","data":[0, 1]}"#);
    assert_eq!(kept.status, 201);
    assert_eq!(kept.body.get(), r#"{"id":"x","data":[0, 1]}"#);
    // Surrounding whitespace is not part of the value.
    assert_eq!(body(b" [1] \n").body.get(), "[1]");
    // Not JSON: carried as a string, as before.
    assert_eq!(body(b"plain").body.get(), r#""plain""#);
    assert_eq!(body(br#"{"id":"#).body.get(), r#""{\"id\":""#);
    assert_eq!(body(b"\xff").body.get(), "\"\u{fffd}\"");
    // The frame carries the body verbatim.
    let frame =
      serde_json::to_string(&CoreWsFrame::Response(kept)).unwrap();
    assert_eq!(
      frame,
      r#"{"msg":"Response","body":{"id":9,"status":201,"body":{"id":"x","data":[0, 1]}}}"#
    );
  }

  /// A tunneled request parses from its text whatever its key order,
  /// with its params never buffered: serde's derive given the params
  /// first buffers them as a tree (which a raw field can't be read
  /// from, so the probe's parse fails that way), the tag first reads
  /// them straight from the text.
  #[test]
  fn tunneled_requests_parse_without_buffering() {
    #[derive(Debug, Deserialize)]
    #[serde(tag = "type", content = "params")]
    enum Probe {
      Raw { data: Box<RawValue> },
      Typed { count: u64 },
    }
    let raw =
      |text: &str| RawValue::from_string(text.into()).unwrap();
    let params_first =
      raw(r#"{"params":{"data":[1, 2]},"type":"Raw"}"#);
    assert!(
      serde_json::from_str::<Probe>(params_first.get()).is_err()
    );
    for request in [
      params_first,
      raw(r#"{"type":"Raw","params":{"data":[1, 2]}}"#),
    ] {
      let Probe::Raw { data } = tunneled_request(&request).unwrap()
      else {
        panic!("not Raw: {request}");
      };
      assert_eq!(data.get(), "[1, 2]");
    }
    let Probe::Typed { count } = tunneled_request(&raw(
      r#"{"params":{"count":3},"type":"Typed"}"#,
    ))
    .unwrap() else {
      panic!("not Typed");
    };
    assert_eq!(count, 3);
    // The real enums, both orders.
    for text in [
      r#"{"params":{},"type":"GetVersion"}"#,
      r#"{"type":"GetVersion","params":{}}"#,
    ] {
      assert!(matches!(
        tunneled_request(&raw(text)).unwrap(),
        crate::api::read::ReadRequest::GetVersion(_)
      ));
    }

    // Refused as the HTTP variant routes refuse: 422, the field
    // named, never a value.
    let refused = |text: &str| {
      let e = tunneled_request::<Probe>(&raw(text)).unwrap_err();
      assert_eq!(
        e.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{text}"
      );
      format!("{:#}", e.error)
    };
    let message =
      refused(r#"{"params":{"count":"hunter2"},"type":"Typed"}"#);
    assert_eq!(
      message,
      "Invalid Typed params: count: invalid type, expected u64"
    );
    let message = refused(r#"{"type":"hunter2","params":{}}"#);
    assert!(
      message.starts_with(r#"Unknown request type "hunter2": unknown variant, expected `Raw` or `Typed`"#),
      "{message}"
    );
    let message = refused(r#"{"type":"Typed"}"#);
    assert_eq!(message, "Invalid request: missing field `params`");
    let message = refused(r#"{"params":{}}"#);
    assert!(message.contains("missing field `type`"), "{message}");
    let message = refused(r#""hunter2""#);
    assert!(message.starts_with("Invalid request: invalid type, expected a { type, params } request"), "{message}");
    for text in [
      r#"{"params":{"count":"hunter2"},"type":"Typed"}"#,
      r#"{"type":"Typed","params":{"count":["hunter2"]}}"#,
      r#"{"type":"Raw","params":"hunter2"}"#,
      r#""hunter2""#,
      r#"{"type":"Typed","params":{"count":3},"type":"hunter2"}"#,
    ] {
      assert!(!refused(text).contains("hunter2"), "{text}");
    }
  }

  fn device_named(name: &str) -> DeviceRecord {
    let now = chrono::Utc::now();
    DeviceRecord {
      id: cicada_client::entities::device::DeviceId::from_u128(1),
      name: String::from(name),
      public_keys: Vec::new(),
      enabled: true,
      groups: Vec::new(),
      connected: false,
      periphery_version: None,
      agent: None,
      mounts: Vec::new(),
      last_seen_at: None,
      cidr_whitelist: Vec::new(),
      created_at: now,
      updated_at: now,
      key_max_age_secs: 0,
      delete_after_disconnect_secs: 0,
    }
  }

  /// A device's name is escaped in the log lines naming it, as is
  /// the client of the request log lines: a stored name may predate
  /// the refusal of control characters.
  #[test]
  fn log_lines_escape_device_names() {
    let device =
      device_named("web-1 | connected\r\n2026 INFO forged\u{1b}[0m");
    let id = &device.id.0;
    assert_eq!(
      DeviceLabel(&device).to_string(),
      format!(
        r"web-1 | connected\r\n2026 INFO forged\u{{1b}}[0m ({id})"
      )
    );
    let client = Client::Device(device).to_string();
    assert!(!client.contains(['\r', '\n', '\u{1b}']), "{client}");
    assert!(client.starts_with(r"DEVICE: web-1 | connected\r\n"));
  }

  /// A Hello's declaration is capped before it is resolved or
  /// stored, whatever the device sent.
  #[test]
  fn declared_mounts_are_capped() {
    let device = device_named("capped");
    let mounts = (0..MAX_DECLARED_MOUNTS * 4)
      .map(|i| MountInfo {
        filesystem: Some(format!("fs-{i}")),
        environments: (0..MAX_MOUNT_ENVIRONMENTS * 2)
          .map(|e| format!("env-{e}"))
          .collect(),
        kind: cicada_client::api::ws::MountKind::Tmpfs,
        mountpoint: format!("/run/cicada/{i}"),
        rw: false,
      })
      .collect();
    let mounts = declared_mounts(&device, mounts);
    assert_eq!(mounts.len(), MAX_DECLARED_MOUNTS);
    assert!(mounts.iter().all(
      |mount| mount.environments.len() == MAX_MOUNT_ENVIRONMENTS
    ));
    // A mount carrying an oversized string is neither resolved nor
    // stored (nor copied into every device listing).
    let oversized = MountInfo {
      filesystem: Some(String::from("app")),
      environments: Vec::new(),
      kind: cicada_client::api::ws::MountKind::Tmpfs,
      mountpoint: "/".repeat(60 << 20),
      rw: false,
    };
    let kept = MountInfo {
      mountpoint: String::from("/run/cicada/app"),
      ..oversized.clone()
    };
    assert_eq!(
      declared_mounts(&device, vec![oversized, kept.clone()]),
      [kept]
    );
  }

  /// The Hello's `version` and `agent` are shown on the device and
  /// logged: cut to the cap whatever the device sent.
  #[tokio::test]
  async fn read_hello_clamps_labels() {
    let mut frames =
      stream::iter(vec![text(&DeviceWsFrame::Hello(WsHello {
        protocol: WS_PROTOCOL,
        version: "9".repeat(1 << 20),
        agent: Some("x".repeat(1 << 20)),
        mounts: Vec::new(),
        seq: None,
      }))]);
    let hello = read_hello(&mut frames).await.unwrap();
    assert_eq!(hello.version.len(), MAX_HELLO_LABEL_BYTES);
    assert_eq!(hello.agent.unwrap().len(), MAX_HELLO_LABEL_BYTES);
  }

  /// A cancelled connection closes normally: the device gets what
  /// was queued (the kick saying why), then a close with the normal
  /// code, and the connection ends once the device answered it, not
  /// at the bound.
  #[tokio::test]
  async fn cancelled_connections_close_normally() {
    use tokio_tungstenite::tungstenite::{
      self, protocol::frame::coding::CloseCode,
    };

    let (conn_tx, mut conns) = mpsc::unbounded_channel();
    let (closed_tx, mut closed) = mpsc::unbounded_channel();
    let app = Router::new().route(
      "/",
      axum::routing::any(move |upgrade: WebSocketUpgrade| {
        let conn_tx = conn_tx.clone();
        let closed_tx = closed_tx.clone();
        async move {
          upgrade.on_upgrade(move |socket| async move {
            let (sink, mut stream) = socket.split();
            let (outbound, outbound_rx) =
              mpsc::channel(OUTBOUND_BUFFER);
            let now = chrono::Utc::now();
            let device = DeviceRecord {
              id:
                cicada_client::entities::device::DeviceId::from_u128(
                  2,
                ),
              name: String::from("closing"),
              public_keys: Vec::new(),
              enabled: true,
              groups: Vec::new(),
              connected: true,
              periphery_version: None,
              agent: None,
              mounts: Vec::new(),
              last_seen_at: None,
              cidr_whitelist: Vec::new(),
              created_at: now,
              updated_at: now,
              key_max_age_secs: 0,
              delete_after_disconnect_secs: 0,
            };
            let conn = DeviceConnection::new(
              device,
              String::from("closing-public-key"),
              None,
              IpAddr::from([127, 0, 0, 1]),
              String::from("test"),
              None,
              Vec::new(),
              Interest::none(),
              outbound,
            );
            let writer = tokio::spawn(writer_task(
              sink,
              outbound_rx,
              conn.clone(),
            ));
            let _ = conn_tx.send(conn.clone());
            // As the reader stops on it.
            conn.cancelled().await;
            let begun = std::time::Instant::now();
            close(writer, &mut stream).await;
            let _ = closed_tx.send(begun.elapsed());
          })
        }
      }),
    );
    let listener =
      tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });

    let (mut socket, _) =
      tokio_tungstenite::connect_async(format!("ws://{addr}/"))
        .await
        .unwrap();
    let conn = conns.recv().await.unwrap();
    conn.cancel(Some(registry::KICK_SHUTDOWN));

    // The writer pings as it starts (the first tick of its interval
    // is at once), so a Ping can come before the kick: the frames
    // read here skip it.
    async fn next_frame(
      socket: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
      >,
    ) -> Option<Result<tungstenite::Message, tungstenite::Error>>
    {
      loop {
        match socket.next().await {
          Some(Ok(tungstenite::Message::Ping(_))) => continue,
          frame => return frame,
        }
      }
    }
    match next_frame(&mut socket).await {
      Some(Ok(tungstenite::Message::Text(text))) => {
        match serde_json::from_str::<CoreWsFrame>(text.as_str()) {
          Ok(CoreWsFrame::Kick(kick)) => {
            assert_eq!(kick.reason, registry::KICK_SHUTDOWN)
          }
          frame => panic!("expected the kick, got {frame:?}"),
        }
      }
      message => panic!("expected the kick, got {message:?}"),
    }
    match next_frame(&mut socket).await {
      Some(Ok(tungstenite::Message::Close(Some(frame)))) => {
        assert_eq!(frame.code, CloseCode::Normal)
      }
      message => panic!("expected a normal close, got {message:?}"),
    }
    // Reading on sends the device's answering close, and the
    // connection ends.
    while let Some(Ok(_)) = socket.next().await {}
    let waited =
      tokio::time::timeout(Duration::from_secs(5), closed.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(waited < CLOSE_REPLY_TIMEOUT, "{waited:?}");
  }

  #[tokio::test]
  async fn read_hello_rejects_everything_else() {
    // A request before Hello.
    let mut frames =
      stream::iter(vec![text(&DeviceWsFrame::Read(WsRequest {
        id: 0,
        request: RawValue::from_string(String::from("{}")).unwrap(),
        traceparent: None,
      }))]);
    assert!(read_hello(&mut frames).await.is_err());

    // Garbage.
    let mut frames =
      stream::iter(vec![Ok(Message::Text("not json".into()))]);
    assert!(read_hello(&mut frames).await.is_err());

    // Closed before Hello.
    let mut frames = stream::iter(Vec::new());
    assert!(read_hello(&mut frames).await.is_err());
  }
}
