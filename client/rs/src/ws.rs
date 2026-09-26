//! The device websocket transport: one authenticated connection
//! to Core's `GET /ws` carrying typed read / write requests as
//! correlated frames, plus the server-pushed change events and
//! commands. See [crate::api::ws] for the wire protocol.
//!
//! [WsConnection] is a single connection: reconnect policy
//! (backoff, re-onboarding) belongs to the caller. Internally two
//! tasks drive the socket — a reader (correlating responses,
//! forwarding pushes, watching liveness) and a writer (owning the
//! sink) — both ending, and failing every in-flight request, when
//! the connection dies.

use std::{
  collections::HashMap,
  sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
  },
  time::Duration,
};

use futures_util::{SinkExt as _, StreamExt as _};
use http::{Method, StatusCode};
use mogh_error::anyhow::{self, Context as _, anyhow};
use mogh_error::deserialize_error;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot, watch};
use tokio_tungstenite::tungstenite::{
  Message, client::IntoClientRequest as _,
};

use crate::{
  CicadaClient,
  api::{
    read::CicadaReadRequest,
    write::CicadaWriteRequest,
    ws::{
      ChangeEvent, CoreWsFrame, DeviceCommand, DeviceWsFrame,
      WS_CLOSE_PROTOCOL_MISMATCH, WS_PROTOCOL, WsHello, WsRequest,
      WsWelcome,
    },
  },
  request::{
    API_SIGNATURE_HEADER, API_TIMESTAMP_HEADER, API_TYPE_HEADER,
  },
};

/// The message / frame size limit of the device websocket, applied
/// by both ends. Lives in [crate::api::ws] with the rest of the
/// wire protocol (Core needs it without this module's `ws`
/// feature) and is re-exported here, where connections are made.
pub use crate::api::ws::MAX_MESSAGE_BYTES;

/// Marker error for requests that failed because the websocket is
/// (or went) down, distinguishable via
/// `err.downcast_ref::<WsDisconnected>()` from request-level
/// failures. Callers typically wait for reconnection rather than
/// retrying immediately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WsDisconnected;

impl std::fmt::Display for WsDisconnected {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str("The Core websocket connection is down")
  }
}

impl std::error::Error for WsDisconnected {}

/// A frame Core pushed outside the request / response flow.
#[derive(Debug, Clone)]
pub enum WsPush {
  /// Change notifications: something the device mounts may serve
  /// changed. React by syncing.
  Events(Vec<ChangeEvent>),
  /// An operator-initiated command.
  Command(DeviceCommand),
  /// Core is about to close the connection (device disabled,
  /// superseded connection, shutdown).
  Kick(String),
}

#[derive(Debug, Clone)]
pub struct WsConnectOptions {
  /// Skip TLS certificate verification (`wss` only). Testing
  /// only: nothing else authenticates Core (the Noise signature
  /// authenticates the device to Core, not Core to the device).
  pub insecure_skip_verify: bool,
  /// Abort the connection attempt after this long.
  pub connect_timeout: Duration,
  /// Treat the connection as dead after this long without any
  /// inbound frame. Core pings every
  /// [PING_INTERVAL](crate::api::ws::PING_INTERVAL); missing two
  /// pings means the link is gone.
  pub silence_timeout: Duration,
}

impl Default for WsConnectOptions {
  fn default() -> Self {
    Self {
      insecure_skip_verify: false,
      connect_timeout: Duration::from_secs(5),
      silence_timeout: Duration::from_secs(50),
    }
  }
}

type Pending =
  Mutex<HashMap<u64, oneshot::Sender<(StatusCode, Value)>>>;

/// One live websocket session with Core. Cheap to clone; all
/// clones share the connection.
#[derive(Clone)]
pub struct WsConnection {
  /// Core's answer to the Hello frame.
  pub welcome: WsWelcome,
  outbound: mpsc::Sender<DeviceWsFrame>,
  pending: Arc<Pending>,
  next_id: Arc<AtomicU64>,
  closed: watch::Receiver<bool>,
  close: Arc<watch::Sender<bool>>,
}

impl CicadaClient {
  /// Opens the device websocket: signs the upgrade (the same
  /// Noise scheme as HTTP requests, prologue over `GET /ws`),
  /// performs the Hello / Welcome handshake, and spawns the
  /// driver tasks. Also returns the stream of server pushes.
  ///
  /// An UNAUTHORIZED upgrade surfaces with
  /// [StatusCode::UNAUTHORIZED] in the error chain — the signal
  /// to attempt onboarding, exactly like the HTTP api.
  pub async fn connect_ws(
    &self,
    hello: WsHello,
    options: &WsConnectOptions,
  ) -> anyhow::Result<(WsConnection, mpsc::Receiver<WsPush>)> {
    let request = self.ws_request()?;
    let connector = if options.insecure_skip_verify {
      Some(insecure_connector())
    } else {
      None
    };
    // Bounded on this end too (Core applies the same cap at the
    // upgrade). An oversized frame would otherwise be rejected
    // mid-stream and could take the connection down with it.
    let config =
      tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(Some(MAX_MESSAGE_BYTES))
        .max_frame_size(Some(MAX_MESSAGE_BYTES));
    let (mut socket, _) = tokio::time::timeout(
      options.connect_timeout,
      tokio_tungstenite::connect_async_tls_with_config(
        request,
        Some(config),
        false,
        connector,
      ),
    )
    .await
    .context("Timed out connecting to the Core websocket")?
    .map_err(ws_connect_error)?;

    // Handshake: Hello out, Welcome back.
    let hello = serde_json::to_string(&DeviceWsFrame::Hello(hello))?;
    socket
      .send(Message::text(hello))
      .await
      .context("Failed to send Hello")?;
    let welcome = tokio::time::timeout(
      options.connect_timeout,
      welcome(&mut socket),
    )
    .await
    .context("Timed out waiting for Welcome")??;
    // Core enforces the protocol at the Hello (close code 4001);
    // checking the Welcome too catches an older Core from before
    // that enforcement.
    if welcome.protocol != WS_PROTOCOL {
      return Err(anyhow!(
        "Core speaks device ws protocol {}, this client speaks {WS_PROTOCOL}",
        welcome.protocol
      ));
    }

    let (sink, stream) = socket.split();
    let (outbound, outbound_rx) = mpsc::channel(64);
    let (push_tx, push_rx) = mpsc::channel(64);
    let (closed_tx, closed) = watch::channel(false);
    let closed_tx = Arc::new(closed_tx);
    let pending: Arc<Pending> = Default::default();

    tokio::spawn(read_loop(
      stream,
      pending.clone(),
      push_tx,
      closed_tx.clone(),
      options.silence_timeout,
    ));
    tokio::spawn(write_loop(sink, outbound_rx, closed_tx.clone()));

    Ok((
      WsConnection {
        welcome,
        outbound,
        pending,
        next_id: Default::default(),
        closed,
        close: closed_tx,
      },
      push_rx,
    ))
  }

  /// The signed upgrade request for `GET /ws`, which has no body:
  /// the signature covers the empty one.
  fn ws_request(&self) -> anyhow::Result<http::Request<()>> {
    let url = ws_url(&self.address)?;
    let (timestamp, signature) =
      self.sign(&Method::GET, "/ws", &[])?;
    let mut request = url
      .into_client_request()
      .context("Invalid Core websocket url")?;
    let headers = request.headers_mut();
    headers
      .insert(API_TYPE_HEADER, self.client_type.as_ref().parse()?);
    headers.insert(API_SIGNATURE_HEADER, signature.parse()?);
    headers
      .insert(API_TIMESTAMP_HEADER, timestamp.to_string().parse()?);
    Ok(request)
  }
}

/// `http(s)://host` core address → `ws(s)://host/ws`.
fn ws_url(address: &str) -> anyhow::Result<String> {
  let (scheme, rest) =
    if let Some(rest) = address.strip_prefix("https://") {
      ("wss", rest)
    } else if let Some(rest) = address.strip_prefix("http://") {
      ("ws", rest)
    } else if let Some(rest) = address.strip_prefix("wss://") {
      ("wss", rest)
    } else if let Some(rest) = address.strip_prefix("ws://") {
      ("ws", rest)
    } else {
      return Err(anyhow!(
        "Core address '{address}' must start with http:// or https://"
      ));
    };
  Ok(format!("{scheme}://{}/ws", rest.trim_end_matches('/')))
}

/// Surfaces the HTTP status of a rejected upgrade (401 in
/// particular — the onboarding signal) in the error chain.
fn ws_connect_error(
  e: tokio_tungstenite::tungstenite::Error,
) -> anyhow::Error {
  use tokio_tungstenite::tungstenite::Error;
  match e {
    Error::Http(response) => {
      let status = response.status();
      let body = response
        .into_body()
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();
      if body.is_empty() {
        anyhow!("Core rejected the websocket upgrade").context(status)
      } else {
        deserialize_error(body).context(status)
      }
    }
    e => anyhow::Error::from(e)
      .context("Failed to connect to the Core websocket"),
  }
}

/// The first application frame must be Welcome.
async fn welcome<S>(socket: &mut S) -> anyhow::Result<WsWelcome>
where
  S: futures_util::Stream<
      Item = Result<Message, tokio_tungstenite::tungstenite::Error>,
    > + Unpin,
{
  loop {
    match socket.next().await {
      Some(Ok(Message::Text(text))) => {
        return match serde_json::from_str::<CoreWsFrame>(&text) {
          Ok(CoreWsFrame::Welcome(welcome)) => Ok(welcome),
          Ok(CoreWsFrame::Kick(kick)) => {
            Err(anyhow!("Kicked by Core: {}", kick.reason))
          }
          Ok(_) => Err(anyhow!("First frame was not Welcome")),
          Err(e) => Err(anyhow!("Unparseable first frame: {e}")),
        };
      }
      Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
      Some(Ok(Message::Close(frame))) => {
        return Err(match frame {
          Some(frame)
            if u16::from(frame.code)
              == WS_CLOSE_PROTOCOL_MISMATCH =>
          {
            anyhow!(
              "Websocket protocol mismatch (this device speaks \
               {WS_PROTOCOL}): {}",
              frame.reason
            )
          }
          Some(frame) => {
            anyhow!("Core closed the connection: {}", frame.reason)
          }
          None => anyhow!("Core closed the connection"),
        });
      }
      Some(Ok(_)) => {
        return Err(anyhow!("First frame was not Welcome"));
      }
      Some(Err(e)) => {
        return Err(
          anyhow::Error::from(e).context("Websocket failed"),
        );
      }
      None => {
        return Err(anyhow!("Connection closed before Welcome"));
      }
    }
  }
}

impl WsConnection {
  /// Whether the connection has died. In-flight and future
  /// requests fail with [WsDisconnected].
  pub fn is_closed(&self) -> bool {
    *self.closed.borrow()
  }

  /// Gracefully closes the connection: the writer sends a Close
  /// frame and both driver tasks end.
  pub fn close(&self) {
    let _ = self.close.send(true);
  }

  /// Sends an updated Hello (mount declaration): Core replaces
  /// the connection's mounts and re-resolves its event
  /// subscriptions.
  pub async fn send_hello(
    &self,
    hello: WsHello,
  ) -> anyhow::Result<()> {
    self
      .outbound
      .send(DeviceWsFrame::Hello(hello))
      .await
      .map_err(|_| WsDisconnected.into())
  }

  /// Resolves when the connection dies.
  pub async fn closed(&self) {
    let mut closed = self.closed.clone();
    loop {
      if *closed.borrow() {
        return;
      }
      if closed.changed().await.is_err() {
        return;
      }
    }
  }

  /// A typed read over the socket, mirroring
  /// [CicadaClient::read].
  pub async fn read<T>(
    &self,
    request: T,
  ) -> anyhow::Result<T::Response>
  where
    T: Serialize + CicadaReadRequest,
    T::Response: DeserializeOwned,
  {
    self.request(false, T::req_type(), request).await
  }

  /// A typed write over the socket, mirroring
  /// [CicadaClient::write].
  pub async fn write<T>(
    &self,
    request: T,
  ) -> anyhow::Result<T::Response>
  where
    T: Serialize + CicadaWriteRequest,
    T::Response: DeserializeOwned,
  {
    self.request(true, T::req_type(), request).await
  }

  async fn request<R: DeserializeOwned>(
    &self,
    write: bool,
    req_type: &str,
    request: impl Serialize,
  ) -> anyhow::Result<R> {
    if self.is_closed() {
      return Err(WsDisconnected.into());
    }
    let id = self.next_id.fetch_add(1, Ordering::Relaxed);
    let (tx, rx) = oneshot::channel();
    self
      .pending
      .lock()
      .expect("ws pending lock poisoned")
      .insert(id, tx);
    let frame = WsRequest {
      id,
      request: json!({
        "type": req_type,
        "params": request,
      }),
      traceparent: crate::current_traceparent(),
    };
    let frame = if write {
      DeviceWsFrame::Write(frame)
    } else {
      DeviceWsFrame::Read(frame)
    };
    if self.outbound.send(frame).await.is_err() {
      self
        .pending
        .lock()
        .expect("ws pending lock poisoned")
        .remove(&id);
      return Err(WsDisconnected.into());
    }
    // Sender dropped without an answer = the connection died and
    // the pending map was drained.
    let (status, body) = match rx.await {
      Ok(response) => response,
      Err(_) => return Err(WsDisconnected.into()),
    };
    if status.is_success() {
      serde_json::from_value(body)
        .map_err(|e| anyhow!("{e:#?}").context(status))
    } else {
      Err(
        deserialize_error(
          serde_json::to_string(&body).unwrap_or_default(),
        )
        .context(status),
      )
    }
  }
}

type WsStream = futures_util::stream::SplitStream<
  tokio_tungstenite::WebSocketStream<
    tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
  >,
>;
type WsSink = futures_util::stream::SplitSink<
  tokio_tungstenite::WebSocketStream<
    tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
  >,
  Message,
>;

async fn read_loop(
  mut stream: WsStream,
  pending: Arc<Pending>,
  push: mpsc::Sender<WsPush>,
  closed: Arc<watch::Sender<bool>>,
  silence_timeout: Duration,
) {
  loop {
    let frame =
      tokio::time::timeout(silence_timeout, stream.next()).await;
    let message = match frame {
      // Silence: the link is dead (Core pings every
      // PING_INTERVAL).
      Err(_) => {
        tracing::debug!(
          "No inbound ws frame within the silence timeout"
        );
        break;
      }
      Ok(None) => break,
      Ok(Some(Err(e))) => {
        tracing::debug!("Core websocket stream failed: {e}");
        break;
      }
      Ok(Some(Ok(message))) => message,
    };
    match message {
      Message::Text(text) => {
        match serde_json::from_str::<CoreWsFrame>(&text) {
          Ok(CoreWsFrame::Response(response)) => {
            let tx = {
              let mut pending =
                pending.lock().expect("ws pending lock poisoned");
              // Entries whose caller gave up (request timeout)
              // would otherwise linger until the connection dies.
              pending.retain(|_, tx| !tx.is_closed());
              pending.remove(&response.id)
            };
            if let Some(tx) = tx {
              let status = StatusCode::from_u16(response.status)
                .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
              // Receiver may have been dropped (caller timeout).
              let _ = tx.send((status, response.body));
            }
          }
          Ok(CoreWsFrame::Event(events)) => {
            let _ = push.send(WsPush::Events(events.events)).await;
          }
          Ok(CoreWsFrame::Command(command)) => {
            let _ = push.send(WsPush::Command(command.command)).await;
          }
          Ok(CoreWsFrame::Kick(kick)) => {
            let _ = push.send(WsPush::Kick(kick.reason)).await;
          }
          // A repeat Welcome (or unknown frame) is ignored.
          Ok(CoreWsFrame::Welcome(_)) => {}
          Err(e) => {
            tracing::debug!("Unparseable core ws frame: {e}");
          }
        }
      }
      Message::Close(_) => break,
      // Pings are pong-replied by tungstenite automatically.
      Message::Ping(_) | Message::Pong(_) => {}
      Message::Binary(_) | Message::Frame(_) => {}
    }
  }
  // Mark closed, then fail everything in flight by dropping the
  // senders.
  let _ = closed.send(true);
  pending.lock().expect("ws pending lock poisoned").clear();
}

async fn write_loop(
  mut sink: WsSink,
  mut outbound: mpsc::Receiver<DeviceWsFrame>,
  closed: Arc<watch::Sender<bool>>,
) {
  let mut closed_rx = closed.subscribe();
  loop {
    tokio::select! {
      res = closed_rx.changed() => {
        if res.is_err() || *closed_rx.borrow() {
          break;
        }
      }
      frame = outbound.recv() => {
        let Some(frame) = frame else { break };
        let text = match serde_json::to_string(&frame) {
          Ok(text) => text,
          // Unreachable: protocol frames always serialize.
          Err(e) => {
            tracing::error!("Failed to serialize ws frame: {e:?}");
            continue;
          }
        };
        if sink.send(Message::text(text)).await.is_err() {
          break;
        }
      }
    }
  }
  let _ = closed.send(true);
  let _ = sink.send(Message::Close(None)).await;
}

/// A rustls connector that skips certificate verification, for
/// `core_tls_insecure_skip_verify` deployments (self-signed Core
/// certificates). Testing only: with verification off Core is
/// unauthenticated, as the Noise signature only proves the
/// device's identity to Core.
fn insecure_connector() -> tokio_tungstenite::Connector {
  #[derive(Debug)]
  struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

  impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
      &self,
      _: &rustls::pki_types::CertificateDer<'_>,
      _: &[rustls::pki_types::CertificateDer<'_>],
      _: &rustls::pki_types::ServerName<'_>,
      _: &[u8],
      _: rustls::pki_types::UnixTime,
    ) -> Result<
      rustls::client::danger::ServerCertVerified,
      rustls::Error,
    > {
      Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
      &self,
      message: &[u8],
      cert: &rustls::pki_types::CertificateDer<'_>,
      dss: &rustls::DigitallySignedStruct,
    ) -> Result<
      rustls::client::danger::HandshakeSignatureValid,
      rustls::Error,
    > {
      rustls::crypto::verify_tls12_signature(
        message,
        cert,
        dss,
        &self.0.signature_verification_algorithms,
      )
    }

    fn verify_tls13_signature(
      &self,
      message: &[u8],
      cert: &rustls::pki_types::CertificateDer<'_>,
      dss: &rustls::DigitallySignedStruct,
    ) -> Result<
      rustls::client::danger::HandshakeSignatureValid,
      rustls::Error,
    > {
      rustls::crypto::verify_tls13_signature(
        message,
        cert,
        dss,
        &self.0.signature_verification_algorithms,
      )
    }

    fn supported_verify_schemes(
      &self,
    ) -> Vec<rustls::SignatureScheme> {
      self.0.signature_verification_algorithms.supported_schemes()
    }
  }

  let provider = rustls::crypto::CryptoProvider::get_default()
    .cloned()
    .unwrap_or_else(|| {
      Arc::new(rustls::crypto::aws_lc_rs::default_provider())
    });
  let config = rustls::ClientConfig::builder()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
    .with_no_client_auth();
  tokio_tungstenite::Connector::Rustls(Arc::new(config))
}

#[cfg(test)]
mod tests {
  use super::*;

  use mogh_pki::{
    EncodedKeyPair, Pkcs8PrivateKey, PkiKind,
    one_way::OneWayNoiseHandshake,
  };

  fn device_client_builder<'a>(
    device: &'a EncodedKeyPair,
    core: &'a EncodedKeyPair,
  ) -> crate::CicadaClientBuilder<'a> {
    CicadaClient::builder(
      "http://localhost:9120",
      crate::entities::ClientType::Device,
      &device.private,
    )
    .core_public_key(&core.public)
  }

  /// The upgrade request carries the signature headers over
  /// `GET /ws` with the empty body (the upgrade has none), as
  /// mogh_auth_server verifies it.
  #[cfg(feature = "blocking")]
  #[test]
  fn ws_request_signs_the_empty_body() {
    let device = EncodedKeyPair::generate(PkiKind::OneWay).unwrap();
    let core = EncodedKeyPair::generate(PkiKind::OneWay).unwrap();
    let client =
      device_client_builder(&device, &core).build().unwrap();
    assert_ws_request_signs_the_empty_body(&client, &device, &core);
  }

  /// The same check against the async client (`build` is async
  /// without the `blocking` feature).
  #[cfg(not(feature = "blocking"))]
  #[tokio::test]
  async fn ws_request_signs_the_empty_body() {
    let device = EncodedKeyPair::generate(PkiKind::OneWay).unwrap();
    let core = EncodedKeyPair::generate(PkiKind::OneWay).unwrap();
    let client =
      device_client_builder(&device, &core).build().await.unwrap();
    assert_ws_request_signs_the_empty_body(&client, &device, &core);
  }

  fn assert_ws_request_signs_the_empty_body(
    client: &CicadaClient,
    device: &EncodedKeyPair,
    core: &EncodedKeyPair,
  ) {
    let request = client.ws_request().unwrap();
    assert_eq!(request.uri().path(), "/ws");
    let header = |name: &str| {
      request.headers().get(name).unwrap().to_str().unwrap()
    };
    assert_eq!(header(API_TYPE_HEADER), "Device");
    let timestamp: i64 =
      header(API_TIMESTAMP_HEADER).parse().unwrap();
    let prologue = mogh_auth_client::signature::pki_auth_prologue(
      "GET", "/ws", timestamp, b"",
    );
    let signer = OneWayNoiseHandshake::new_responder(
      &Pkcs8PrivateKey::maybe_raw_bytes(core.private.as_str())
        .unwrap(),
      prologue.as_bytes(),
    )
    .unwrap()
    .validate_signature(header(API_SIGNATURE_HEADER))
    .unwrap();
    assert_eq!(signer.as_str(), device.public.as_str());
  }

  #[test]
  fn ws_url_derives_scheme_and_path() {
    assert_eq!(
      ws_url("http://localhost:7770").unwrap(),
      "ws://localhost:7770/ws"
    );
    assert_eq!(
      ws_url("https://cicada.example.com/").unwrap(),
      "wss://cicada.example.com/ws"
    );
    assert!(ws_url("localhost:7770").is_err());
    // The client stores the address normalized, scheme lowercased:
    // an uppercase scheme validates, so it must connect too.
    assert_eq!(
      ws_url(&crate::http_address("HTTPS://cicada.example.com"))
        .unwrap(),
      "wss://cicada.example.com/ws"
    );
    assert_eq!(
      ws_url(&crate::http_address("WS://localhost:7770")).unwrap(),
      "ws://localhost:7770/ws"
    );
  }
}

/// Connection tests against a fake in-process server. They build
/// the async [CicadaClient], so they compile only without the
/// `blocking` feature: run with
/// `cargo test -p cicada_client --features ws`.
#[cfg(all(test, not(feature = "blocking")))]
mod connection_tests {
  use serde_json::json;

  use super::*;
  use crate::api::{
    read::GetVersion,
    ws::{WsEvents, WsResponse},
  };
  use crate::entities::{ClientType, device::DeviceId};

  type ServerSocket =
    tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>;

  /// Accepts one connection, answers the Hello with a Welcome,
  /// and hands the socket to the scenario.
  async fn serve<F, Fut>(
    scenario: F,
  ) -> (WsConnection, mpsc::Receiver<WsPush>)
  where
    F: FnOnce(ServerSocket) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
  {
    let listener =
      tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
      let (stream, _) = listener.accept().await.unwrap();
      let mut socket =
        tokio_tungstenite::accept_async(stream).await.unwrap();
      // Handshake: expect Hello, answer Welcome.
      let hello = socket.next().await.unwrap().unwrap();
      let frame: DeviceWsFrame =
        serde_json::from_str(hello.to_text().unwrap()).unwrap();
      assert!(matches!(frame, DeviceWsFrame::Hello(_)));
      let welcome = CoreWsFrame::Welcome(WsWelcome {
        protocol: WS_PROTOCOL,
        version: "test".into(),
        device_id: DeviceId("dev_test".into()),
      });
      socket
        .send(Message::text(serde_json::to_string(&welcome).unwrap()))
        .await
        .unwrap();
      scenario(socket).await;
    });

    let keys =
      mogh_pki::EncodedKeyPair::generate(mogh_pki::PkiKind::OneWay)
        .unwrap();
    let client = CicadaClient::builder(
      format!("http://{addr}"),
      ClientType::Device,
      &keys.private,
    )
    // Any valid key: the fake server never verifies.
    .core_public_key(Some(&keys.public))
    .build()
    .await
    .unwrap();
    client
      .connect_ws(
        WsHello {
          protocol: WS_PROTOCOL,
          version: "test".into(),
          agent: None,
          mounts: Vec::new(),
        },
        &WsConnectOptions::default(),
      )
      .await
      .unwrap()
  }

  /// The next Read frame on the socket.
  async fn next_read(socket: &mut ServerSocket) -> WsRequest {
    loop {
      let message = socket.next().await.unwrap().unwrap();
      if let Message::Text(text) = message {
        match serde_json::from_str(&text).unwrap() {
          DeviceWsFrame::Read(request) => return request,
          frame => panic!("Expected a read frame, got {frame:?}"),
        }
      }
    }
  }

  async fn respond(
    socket: &mut ServerSocket,
    id: u64,
    status: u16,
    body: Value,
  ) {
    let frame =
      CoreWsFrame::Response(WsResponse { id, status, body });
    socket
      .send(Message::text(serde_json::to_string(&frame).unwrap()))
      .await
      .unwrap();
  }

  #[tokio::test]
  async fn round_trips_a_typed_read() {
    let (conn, _push) = serve(|mut socket| async move {
      let request = next_read(&mut socket).await;
      assert_eq!(request.request["type"], "GetVersion");
      respond(
        &mut socket,
        request.id,
        200,
        json!({ "version": "9.9.9" }),
      )
      .await;
    })
    .await;
    let response = conn.read(GetVersion {}).await.unwrap();
    assert_eq!(response.version, "9.9.9");
  }

  #[tokio::test]
  async fn correlates_out_of_order_responses() {
    let (conn, _push) = serve(|mut socket| async move {
      let first = next_read(&mut socket).await;
      let second = next_read(&mut socket).await;
      // Answer in reverse order.
      respond(
        &mut socket,
        second.id,
        200,
        json!({ "version": "second" }),
      )
      .await;
      respond(
        &mut socket,
        first.id,
        200,
        json!({ "version": "first" }),
      )
      .await;
    })
    .await;
    let (first, second) = tokio::join!(
      conn.read(GetVersion {}),
      conn.read(GetVersion {}),
    );
    assert_eq!(first.unwrap().version, "first");
    assert_eq!(second.unwrap().version, "second");
  }

  #[tokio::test]
  async fn error_frames_carry_status_and_message() {
    let (conn, _push) = serve(|mut socket| async move {
      let request = next_read(&mut socket).await;
      respond(
        &mut socket,
        request.id,
        403,
        json!({ "error": "Permission denied", "trace": [] }),
      )
      .await;
    })
    .await;
    let err = conn.read(GetVersion {}).await.unwrap_err();
    assert_eq!(
      err.downcast_ref::<StatusCode>(),
      Some(&StatusCode::FORBIDDEN)
    );
    assert!(format!("{err:#}").contains("Permission denied"));
  }

  #[tokio::test]
  async fn pushes_reach_the_push_stream() {
    let (_conn, mut push) = serve(|mut socket| async move {
      let frame = CoreWsFrame::Event(WsEvents {
        events: vec![ChangeEvent::AllChanged],
      });
      socket
        .send(Message::text(serde_json::to_string(&frame).unwrap()))
        .await
        .unwrap();
      // Keep the connection open until the client is done.
      let _ = socket.next().await;
    })
    .await;
    match push.recv().await {
      Some(WsPush::Events(events)) => {
        assert_eq!(events, vec![ChangeEvent::AllChanged]);
      }
      other => panic!("Expected an events push, got {other:?}"),
    }
  }

  #[tokio::test]
  async fn disconnect_fails_pending_and_future_requests() {
    let (conn, _push) = serve(|mut socket| async move {
      // Read the request but drop the socket without answering.
      let _ = next_read(&mut socket).await;
    })
    .await;
    let err = conn.read(GetVersion {}).await.unwrap_err();
    assert!(err.downcast_ref::<WsDisconnected>().is_some());
    conn.closed().await;
    assert!(conn.is_closed());
    let err = conn.read(GetVersion {}).await.unwrap_err();
    assert!(err.downcast_ref::<WsDisconnected>().is_some());
  }
}
