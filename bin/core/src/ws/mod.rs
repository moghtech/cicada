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
use cicada_client::api::ws::{
  CoreWsFrame, DeviceWsFrame, MountInfo, WS_CLOSE_PROTOCOL_MISMATCH,
  WS_PROTOCOL, WsHello, WsRequest, WsResponse, WsWelcome,
};
use futures_util::{SinkExt as _, StreamExt as _, stream::SplitSink};
use mogh_error::{AddStatusCodeError as _, anyhow::anyhow};
use serde_json::Value;
use tokio::sync::{Semaphore, mpsc};
use tracing::Instrument as _;

use crate::{
  auth::middleware::{Client, DeviceSession},
  db::query::{
    environment::{expand_ids_with_ancestors, get_environment},
    filesystem::get_filesystem,
  },
  permission::client_access,
  ws::registry::{DeviceConnection, Interest},
};

pub mod events;
pub mod registry;

/// The device must send [WsHello] within this after the upgrade.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// Core pings on this interval; the peer's pong (auto-replied)
/// keeps the connection observably alive both ways.
const PING_INTERVAL: Duration = Duration::from_secs(20);
/// No inbound frame for this long closes the connection.
const LIVENESS_TIMEOUT: Duration = Duration::from_secs(50);
/// Pending events settle this long before a frame is sent, so a
/// burst of writes coalesces into one notification.
const EVENT_DEBOUNCE: Duration = Duration::from_millis(300);
/// A single frame failing to hand off to the socket within this
/// marks the connection dead (a peer that stops reading never
/// surfaces as a TCP error on its own).
const SEND_TIMEOUT: Duration = Duration::from_secs(40);
/// Accepted repeat Hellos are spaced at least this far apart
/// (shared with the clients, which pace their re-declarations by
/// it).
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
  let Some(Extension(DeviceSession { public_key })) = device_key
  else {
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
      let device_repr = format!("{} ({})", device.name, device.id.0);
      if let Err(e) =
        connection(socket, device, public_key, remote_addr, ip).await
      {
        debug!("DEVICE WS | {device_repr} | closed: {:#}", e.error);
      }
    }
    .instrument(span)
  }))
}

async fn connection(
  socket: WebSocket,
  device: cicada_client::entities::device::DeviceRecord,
  public_key: String,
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
    // Periphery releases in lockstep with Core: skew is worth a
    // warning.
    None => {
      if hello.version != env!("CARGO_PKG_VERSION") {
        warn!(
          "DEVICE WS | {} ({}) | periphery v{} does not match core v{}",
          device.name,
          device.id.0,
          hello.version,
          env!("CARGO_PKG_VERSION")
        );
      }
    }
    // A named agent (an application embedding cicada_loader)
    // reports its crate version, which does not track Core's
    // release: report it, do not compare.
    Some(agent) => {
      info!(
        "DEVICE WS | {} ({}) | agent {agent} v{}",
        device.name, device.id.0, hello.version
      );
    }
  }

  let client = Client::Device(device.clone());
  let interest = resolve_interest(&client, &hello.mounts).await;
  let (outbound, outbound_rx) = mpsc::channel(OUTBOUND_BUFFER);
  let conn = DeviceConnection::new(
    device.clone(),
    public_key,
    remote_addr,
    ip,
    hello.version,
    hello.agent,
    hello.mounts,
    interest,
    outbound,
  );

  info!(
    "DEVICE WS | {} ({}) | connected{}",
    device.name,
    device.id.0,
    remote_addr
      .map(|addr| format!(" from {addr}"))
      .unwrap_or_default()
  );

  registry::insert(conn.clone());

  // Queued before the writer starts: the first frame out.
  let _ = conn
    .outbound
    .send(CoreWsFrame::Welcome(WsWelcome {
      protocol: WS_PROTOCOL,
      version: env!("CARGO_PKG_VERSION").to_string(),
      device_id: device.id.clone(),
    }))
    .await;

  let writer = tokio::spawn(
    writer_task(sink, outbound_rx, conn.clone())
      .instrument(tracing::Span::current()),
  );
  // After the writer starts, so the Welcome does not wait on this
  // database write.
  registry::persist_last_seen(&conn).await;
  reader(&mut stream, &conn, &device).await;

  conn.cancel(None);
  let _ = writer.await;
  registry::remove(&conn);
  registry::persist_last_seen(&conn).await;

  info!(
    "DEVICE WS | {} ({}) | disconnected{} after {}s",
    device.name,
    device.id.0,
    conn
      .remote_addr
      .map(|addr| format!(" ({addr})"))
      .unwrap_or_default(),
    (chrono::Utc::now() - conn.connected_at).num_seconds()
  );
  Ok(())
}

/// The first application frame must be Hello. Control frames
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
        return match serde_json::from_str::<DeviceWsFrame>(&text) {
          Ok(DeviceWsFrame::Hello(hello)) => Ok(hello),
          Ok(_) => Err(anyhow!("First frame must be Hello").into()),
          Err(e) => {
            Err(anyhow!("Unparseable first frame: {e}").into())
          }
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
  // When the last (repeat) Hello was accepted, for throttling.
  let mut last_hello: Option<tokio::time::Instant> = None;
  loop {
    tokio::select! {
      _ = conn.cancelled() => return,
      _ = tokio::time::sleep_until(deadline) => {
        debug!(
          "DEVICE WS | {} ({}) | no inbound frame for {}s, closing",
          device.name, device.id.0, LIVENESS_TIMEOUT.as_secs()
        );
        return;
      }
      _ = recheck.tick() => {
        recheck_device(conn, device).await;
      }
      frame = stream.next() => {
        let msg = match frame {
          Some(Ok(msg)) => msg,
          Some(Err(_)) | None => return,
        };
        conn.bump_last_seen();
        match msg {
          Message::Text(text) => {
            match serde_json::from_str::<DeviceWsFrame>(&text) {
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
              // A repeat Hello refreshes the mount declaration:
              // devices connect before their mount options are
              // fully resolved, then send the resolved set.
              // Throttled — each one costs policy + reference
              // resolution queries, and only its own reader
              // stalls otherwise.
              Ok(DeviceWsFrame::Hello(hello)) => {
                let now = tokio::time::Instant::now();
                if last_hello
                  .is_some_and(|at| now - at < HELLO_THROTTLE)
                {
                  debug!(
                    "DEVICE WS | {} ({}) | ignoring repeat Hello (throttled)",
                    device.name, device.id.0
                  );
                  continue;
                }
                last_hello = Some(now);
                let client = Client::Device(device.clone());
                let interest =
                  resolve_interest(&client, &hello.mounts).await;
                *registry::lock(&conn.mounts) = hello.mounts;
                *registry::lock(&conn.interest) = interest;
              }
              Err(e) => {
                debug!(
                  "DEVICE WS | {} ({}) | unparseable frame: {e}",
                  device.name, device.id.0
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
              "DEVICE WS | {} ({}) | ignoring binary frame",
              device.name, device.id.0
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
/// (`session`), and the key the session was admitted under
/// (`public_key`). The `Err` is the reason the device is kicked
/// with.
pub(crate) fn session_still_valid(
  fresh: &cicada_client::entities::device::DeviceRecord,
  session: &cicada_client::entities::device::DeviceRecord,
  public_key: &str,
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
    return Err("device public key removed");
  };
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
        "DEVICE WS | {} ({}) | device recheck failed: {:#}",
        device.name, device.id.0, e.error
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
/// mid-flight — matching the HTTP handlers.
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
    let res = match channel {
      Channel::Read => match serde_json::from_value(request) {
        Ok(request) => {
          // The tunneled request authenticates as the session's key.
          crate::api::read::dispatch(
            request,
            client,
            ip,
            None,
            Some(DeviceSession {
              public_key: session_key,
            }),
          )
          .await
        }
        Err(e) => Err(
          anyhow!("Unparseable read request: {e}")
            .status_code(StatusCode::BAD_REQUEST),
        ),
      },
      Channel::Write => match serde_json::from_value(request) {
        Ok(request) => {
          // The tunneled request authenticates as the session's key.
          crate::api::write::dispatch(
            request,
            client,
            ip,
            None,
            None,
            Some(DeviceSession {
              public_key: session_key,
            }),
          )
          .await
        }
        Err(e) => Err(
          anyhow!("Unparseable write request: {e}")
            .status_code(StatusCode::BAD_REQUEST),
        ),
      },
    };
    let frame = response_frame(id, res).await;
    let _ = outbound.send(CoreWsFrame::Response(frame)).await;
    drop(permit);
  };
  tokio::spawn(task.instrument(span));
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
          body: serde_json::json!({
            "error": "Failed to buffer response body",
            "trace": [],
          }),
        };
      }
    };
  let body =
    serde_json::from_slice::<Value>(&bytes).unwrap_or_else(|_| {
      Value::String(String::from_utf8_lossy(&bytes).into_owned())
    });
  WsResponse {
    id,
    status: parts.status.as_u16(),
    body,
  }
}

/// Owns the socket sink: drains outbound frames, coalesces and
/// sends pending change events after a debounce, and pings.
async fn writer_task(
  mut sink: SplitSink<WebSocket, Message>,
  mut outbound: mpsc::Receiver<CoreWsFrame>,
  conn: Arc<DeviceConnection>,
) {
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
  // gracefully. A failed sink skips this: the peer is gone.
  if sink_ok {
    while let Ok(frame) = outbound.try_recv() {
      if send_frame(&mut sink, &frame).await.is_err() {
        return;
      }
    }
    let _ = tokio::time::timeout(
      SEND_TIMEOUT,
      sink.send(Message::Close(None)),
    )
    .await;
  }
}

async fn send_frame(
  sink: &mut SplitSink<WebSocket, Message>,
  frame: &CoreWsFrame,
) -> Result<(), ()> {
  let text = match serde_json::to_string(frame) {
    Ok(text) => text,
    // Unreachable: protocol frames always serialize.
    Err(e) => {
      error!("Failed to serialize ws frame: {e:?}");
      return Ok(());
    }
  };
  send_message(sink, Message::Text(text.into())).await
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
/// device's policies. Never fails — resolution errors just narrow
/// the subscription (the periodic reconcile sync stays the
/// correctness backstop).
pub(crate) async fn resolve_interest(
  client: &Client,
  mounts: &[MountInfo],
) -> Interest {
  let (filesystem_access, secret_access) =
    match client_access(client).await {
      Ok(access) => access,
      Err(e) => {
        warn!(
          "Failed to resolve device policies for ws interest: {:#}",
          e.error
        );
        return Interest::none();
      }
    };

  let mut interest = Interest {
    permitted_environments: secret_access.read,
    ..Default::default()
  };
  // The permitted environments the mounts declare, expanded to
  // their ancestor chains below.
  let mut mounted = Vec::new();
  for mount in mounts {
    if let Some(filesystem) = &mount.filesystem {
      match get_filesystem(filesystem.clone()).await {
        Ok(filesystem)
          if filesystem_access.can_read(&filesystem.id) =>
        {
          interest.filesystems.insert(filesystem.id.0);
        }
        // Unknown or not permitted: no subscription. The read
        // path denies the content anyway. Deliberately no
        // filesystem analog of env_wildcard: a filesystem created
        // later starts empty, its first node writes emit events,
        // and the periodic interest refresh picks the id up —
        // whereas environments matter by name immediately (their
        // secrets interpolate into other mounts).
        _ => {}
      }
    }
    for environment in &mount.environments {
      match get_environment(environment).await {
        Ok(environment) => {
          if interest.permitted_environments.as_ref().is_none_or(
            |permitted| permitted.contains(&environment.id.0),
          ) {
            mounted.push(environment.id);
          }
        }
        // Does not exist (yet): match any permitted environment
        // rather than missing its later creation. A transient
        // failure must not widen the subscription; the periodic
        // refresh retries.
        Err(e) if e.status == StatusCode::NOT_FOUND => {
          interest.env_wildcard = true
        }
        Err(e) => debug!(
          "Failed to resolve environment '{environment}' for ws interest: {:#}",
          e.error
        ),
      }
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
      debug!(
        "Failed to expand mounted environments to their ancestors for ws interest: {:#}",
        e.error
      );
      interest
        .environments
        .extend(mounted.into_iter().map(|id| id.0));
    }
  }
  interest
}

#[cfg(test)]
mod tests {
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
    })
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

  #[tokio::test]
  async fn read_hello_rejects_everything_else() {
    // A request before Hello.
    let mut frames =
      stream::iter(vec![text(&DeviceWsFrame::Read(WsRequest {
        id: 0,
        request: serde_json::json!({}),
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
