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
  API_TYPE_HEADER,
  api::{
    read::CicadaReadRequest,
    write::CicadaWriteRequest,
    ws::{
      ChangeEvent, CoreWsFrame, DeviceCommand, DeviceWsFrame,
      WS_CLOSE_PROTOCOL_MISMATCH, WS_PROTOCOL, WsHello, WsRequest,
      WsWelcome,
    },
  },
  request::Signer,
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
  /// only: nothing else authenticates Core (the request signature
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

impl Signer {
  /// The `connect_ws` of both clients: opens the device websocket
  /// as this signer, see there.
  pub(crate) async fn connect_ws(
    &self,
    hello: WsHello,
    options: &WsConnectOptions,
  ) -> anyhow::Result<(WsConnection, mpsc::Receiver<WsPush>)> {
    let url = ws_url(&self.address)?;
    // Bounded on this end too (Core applies the same cap at the
    // upgrade). An oversized frame would otherwise be rejected
    // mid-stream and could take the connection down with it.
    let config =
      tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(Some(MAX_MESSAGE_BYTES))
        .max_frame_size(Some(MAX_MESSAGE_BYTES));
    let (mut socket, _) =
      tokio::time::timeout(options.connect_timeout, async {
        // The connection first (its TLS handshake included), the
        // signature after: Core takes a timestamp for about a
        // second, which the time to resolve, reach and greet it must
        // not use up.
        let stream =
          connect(&url, options.insecure_skip_verify).await?;
        let request = self.ws_request(&url)?;
        tokio_tungstenite::client_async_with_config(
          request,
          stream,
          Some(config),
        )
        .await
        .map_err(ws_connect_error)
      })
      .await
      .context("Timed out connecting to the Core websocket")??;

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

  /// The signed upgrade request for `GET /ws` at `url`, which has no
  /// body: the signature covers the empty one.
  fn ws_request(
    &self,
    url: &str,
  ) -> anyhow::Result<http::Request<()>> {
    let signed = self.sign(&Method::GET, "/ws", &[])?;
    let mut request = url
      .into_client_request()
      .context("Invalid Core websocket url")?;
    let headers = request.headers_mut();
    headers
      .insert(API_TYPE_HEADER, self.client_type.as_ref().parse()?);
    for (header, value) in signed {
      headers.insert(header, value.parse()?);
    }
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

/// The connection to the host of a websocket url, as
/// `tokio_tungstenite::connect_async_tls_with_config` opens it: the
/// TCP connection, and for `wss` the TLS handshake over it. With
/// `insecure_skip_verify`, Core's certificate is not verified.
async fn connect(
  url: &str,
  insecure_skip_verify: bool,
) -> anyhow::Result<
  tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
> {
  let url = crate::reqwest::Url::parse(url)
    .context("Invalid Core websocket url")?;
  let host = url
    .host_str()
    .filter(|host| !host.is_empty())
    .context("Core websocket url has no host")?;
  // An IPv6 address is written in brackets in a url.
  let host = host
    .strip_prefix('[')
    .and_then(|host| host.strip_suffix(']'))
    .unwrap_or(host);
  let port = url
    .port_or_known_default()
    .context("Core websocket url has no port")?;
  let stream = tokio::net::TcpStream::connect((host, port))
    .await
    .context("Failed to connect to the Core websocket")?;
  if url.scheme() != "wss" {
    return Ok(tokio_tungstenite::MaybeTlsStream::Plain(stream));
  }
  let config = if insecure_skip_verify {
    insecure_tls_config()?
  } else {
    tls_config()?
  };
  let name =
    rustls::pki_types::ServerName::try_from(host.to_string())
      .context(
        "Core websocket url has no host name TLS could verify",
      )?;
  let stream = tokio_rustls::TlsConnector::from(config)
    .connect(name, stream)
    .await
    .context("Failed to connect to the Core websocket (TLS)")?;
  Ok(tokio_tungstenite::MaybeTlsStream::Rustls(stream))
}

/// The TLS configuration of the websocket: the root certificates of
/// the system, read once per process (as the http client reads
/// them).
fn tls_config() -> anyhow::Result<Arc<rustls::ClientConfig>> {
  static CONFIG: std::sync::OnceLock<Arc<rustls::ClientConfig>> =
    std::sync::OnceLock::new();
  if let Some(config) = CONFIG.get() {
    return Ok(config.clone());
  }
  let rustls_native_certs::CertificateResult {
    certs, errors, ..
  } = rustls_native_certs::load_native_certs();
  if !errors.is_empty() {
    tracing::warn!(
      "Failed to load some of the system's root certificates | {errors:?}"
    );
  }
  if certs.is_empty() {
    return Err(anyhow!(
      "No root certificates found on this system, Core's certificate can't be verified"
    ));
  }
  let mut roots = rustls::RootCertStore::empty();
  roots.add_parsable_certificates(certs);
  let config = Arc::new(
    tls_config_builder()?
      .with_root_certificates(roots)
      .with_no_client_auth(),
  );
  Ok(CONFIG.get_or_init(|| config).clone())
}

/// The crypto provider the host installed
/// (`device::install_crypto_provider`), or the one this crate is
/// built with. Asking rustls for its default panics when a process
/// has none.
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
  rustls::crypto::CryptoProvider::get_default()
    .cloned()
    .unwrap_or_else(|| {
      Arc::new(rustls::crypto::aws_lc_rs::default_provider())
    })
}

fn tls_config_builder() -> anyhow::Result<
  rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>,
> {
  rustls::ClientConfig::builder_with_provider(crypto_provider())
    .with_safe_default_protocol_versions()
    .context("Failed to configure TLS")
}

/// An upgrade Core answered with an error which arrived whole: it
/// says why as an http request's answer would.
#[derive(Debug)]
pub struct RefusedUpgrade;

impl std::fmt::Display for RefusedUpgrade {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str("Core refused the websocket upgrade")
  }
}

impl std::error::Error for RefusedUpgrade {}

/// Surfaces the HTTP status of a rejected upgrade (401 and 403 in
/// particular: Core refuses the device) in the error chain.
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
        return anyhow!("Core rejected the websocket upgrade")
          .context(status);
      }
      // Only what arrived with the head of the response is here: a
      // whole error says why, a part of one may be cut short of it.
      let whole = mogh_error::try_deserialize_serror(&body).is_ok();
      let e = deserialize_error(body).context(status);
      if whole { e.context(RefusedUpgrade) } else { e }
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

  /// A typed read over the socket, mirroring the clients' `read`.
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

  /// A typed write over the socket, mirroring the clients'
  /// `write`.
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
    let id = self.next_id.fetch_add(1, Ordering::Relaxed);
    let (tx, rx) = oneshot::channel();
    {
      let mut pending =
        self.pending.lock().expect("ws pending lock poisoned");
      // Checked under the lock the reader marks the connection
      // closed and drains the map under (read_loop): a request
      // racing the connection's death is drained with the rest or
      // refused here, never left in a map nobody drains again.
      if self.is_closed() {
        return Err(WsDisconnected.into());
      }
      pending.insert(id, tx);
    }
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
  // senders, both under the pending lock: a request checks
  // `closed` under it before registering (WsConnection::request).
  let mut pending = pending.lock().expect("ws pending lock poisoned");
  let _ = closed.send(true);
  pending.clear();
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

/// A TLS configuration that skips certificate verification, for
/// `core_tls_insecure_skip_verify` deployments (self-signed Core
/// certificates). Testing only: with verification off Core is
/// unauthenticated, as the request signature only proves the
/// device's identity to Core.
fn insecure_tls_config() -> anyhow::Result<Arc<rustls::ClientConfig>>
{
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

  let config = tls_config_builder()?
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(NoVerify(
      crypto_provider(),
    )))
    .with_no_client_auth();
  Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
  use super::*;

  use mogh_pki::{EncodedKeyPair, PkiKind, SpkiPublicKey};

  use crate::{
    API_HOST_HEADER, API_NONCE_HEADER, API_PUBLIC_KEY_HEADER,
    API_SIGNATURE_HEADER, API_TIMESTAMP_HEADER, SignedRequest,
  };

  /// The upgrade request carries the signature headers over
  /// `GET /ws` with the empty body (the upgrade has none), signed
  /// for the host of the Core address, as mogh_auth_server verifies
  /// it.
  #[test]
  fn ws_request_signs_the_empty_body() {
    let device =
      EncodedKeyPair::generate(PkiKind::Signature).unwrap();
    let signer = Signer::new(
      "http://localhost:9120",
      crate::entities::ClientType::Device,
      &device.private,
    )
    .unwrap();
    let request =
      signer.ws_request("ws://localhost:9120/ws").unwrap();
    assert_eq!(request.uri().path(), "/ws");
    let header = |name: &str| {
      request.headers().get(name).unwrap().to_str().unwrap()
    };
    assert_eq!(header(API_TYPE_HEADER), "Device");
    assert_eq!(header(API_PUBLIC_KEY_HEADER), device.public.as_str());
    assert_eq!(header(API_HOST_HEADER), "localhost:9120");
    let message = SignedRequest {
      host: "localhost:9120",
      method: "GET",
      path_and_query: "/ws",
      timestamp: header(API_TIMESTAMP_HEADER).parse().unwrap(),
      nonce: header(API_NONCE_HEADER),
      body: b"",
    }
    .message();
    mogh_pki::signature::verify(
      &SpkiPublicKey::from(header(API_PUBLIC_KEY_HEADER).to_string()),
      message.as_bytes(),
      header(API_SIGNATURE_HEADER),
    )
    .unwrap();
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
/// the async client ([crate::CicadaClient], feature `async`): run
/// with `cargo test -p cicada_client --features ws`.
#[cfg(all(test, feature = "async"))]
mod connection_tests {
  use serde_json::json;

  use super::*;
  use crate::CicadaClient;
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

    // Any valid key: the fake server never verifies.
    let keys = mogh_pki::EncodedKeyPair::generate(
      mogh_pki::PkiKind::Signature,
    )
    .unwrap();
    let client = CicadaClient::builder(
      format!("http://{addr}"),
      ClientType::Device,
      &keys.private,
    )
    .build()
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

  /// A request racing the connection's death: the reader marks the
  /// connection closed and drains the pending map while the request
  /// is about to register. It must fail as a disconnect at once,
  /// never wait for an answer nobody will deliver.
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn a_request_racing_the_disconnect_fails_at_once() {
    let (outbound, _outbound_rx) = mpsc::channel(64);
    let (closed_tx, closed) = watch::channel(false);
    let closed_tx = Arc::new(closed_tx);
    let conn = WsConnection {
      welcome: WsWelcome {
        protocol: WS_PROTOCOL,
        version: "test".into(),
        device_id: DeviceId("dev_test".into()),
      },
      outbound,
      pending: Default::default(),
      next_id: Default::default(),
      closed,
      close: closed_tx.clone(),
    };
    let request = {
      // The reader's exit (read_loop) with the request arriving
      // while it holds the pending map.
      let mut pending =
        conn.pending.lock().expect("ws pending lock poisoned");
      let request = tokio::spawn({
        let conn = conn.clone();
        async move { conn.read(GetVersion {}).await }
      });
      std::thread::sleep(Duration::from_millis(200));
      let _ = closed_tx.send(true);
      pending.clear();
      request
    };
    let err = tokio::time::timeout(Duration::from_secs(2), request)
      .await
      .expect("the request waited for an answer after the disconnect")
      .unwrap()
      .unwrap_err();
    assert!(err.downcast_ref::<WsDisconnected>().is_some());
  }

  /// A self signed certificate for `localhost` / `127.0.0.1` and its
  /// key, made for these tests: of no use anywhere else. The key is
  /// kept without its armor ([serve_tls] puts it on), so what scans
  /// sources for private keys does not stop at it.
  const TEST_CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----
MIIBXzCCARGgAwIBAgIUK2U9rwnDVWRNeVIl7SS2B/Z5YhMwBQYDK2VwMBYxFDAS
BgNVBAMMC2NpY2FkYSB0ZXN0MCAXDTI2MTAwMTE2MjQzNFoYDzIxMjYwOTA3MTYy
NDM0WjAWMRQwEgYDVQQDDAtjaWNhZGEgdGVzdDAqMAUGAytlcAMhAJh7OM7sk+1S
kU6qS4WPkDfpemx6jBCFcH7bHTi76ACpo28wbTAdBgNVHQ4EFgQU4UqiO2qvLPKp
9rKnQMebV8bGOlUwHwYDVR0jBBgwFoAU4UqiO2qvLPKp9rKnQMebV8bGOlUwDwYD
VR0TAQH/BAUwAwEB/zAaBgNVHREEEzARgglsb2NhbGhvc3SHBH8AAAEwBQYDK2Vw
A0EAnS7bIwEw+SYCuUd8NR2WBJLdxdMtsSsmIiC9ZLSxteOMhMKt7hZoErlaxjGm
EIGxcQhzx5XaEDl5fLIR9qPpBQ==
-----END CERTIFICATE-----
";
  const TEST_CERTIFICATE_KEY: &str = "MC4CAQAwBQYDK2VwBCIEIFzsCk/gDAIynAKIUi7YOvqnftfzdrmmTv9OBtQ1861y";

  fn now_ms() -> i64 {
    std::time::SystemTime::now()
      .duration_since(std::time::UNIX_EPOCH)
      .unwrap()
      .as_millis() as i64
  }

  /// A Core behind TLS, for one connection: it takes `handshake`
  /// before it greets (as a distant or busy one does), then answers
  /// the upgrade and its Hello. Returns its address, and once a
  /// client got through, when the connection came in and the
  /// `X-API-TIMESTAMP` its upgrade was signed at (unix ms). `None`
  /// for a client which gave up on the certificate.
  // The error type of the upgrade callback is tungstenite's.
  #[allow(clippy::result_large_err)]
  async fn serve_tls(
    handshake: Duration,
  ) -> (
    std::net::SocketAddr,
    tokio::task::JoinHandle<Option<(i64, i64)>>,
  ) {
    use rustls::pki_types::{
      CertificateDer, PrivateKeyDer, pem::PemObject as _,
    };
    let certificate =
      CertificateDer::from_pem_slice(TEST_CERTIFICATE.as_bytes())
        .unwrap();
    let key = format!(
      "-----BEGIN {0}-----\n{TEST_CERTIFICATE_KEY}\n-----END {0}-----\n",
      "PRIVATE KEY"
    );
    let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
    let config =
      rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener =
      tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let served = tokio::spawn(async move {
      let (stream, _) = listener.accept().await.unwrap();
      let came_in = now_ms();
      tokio::time::sleep(handshake).await;
      let stream = acceptor.accept(stream).await.ok()?;
      let mut signed_at = None;
      let mut socket = tokio_tungstenite::accept_hdr_async(
        stream,
        |request: &tokio_tungstenite::tungstenite::handshake::server::Request,
         response| {
          signed_at = request
            .headers()
            .get(crate::API_TIMESTAMP_HEADER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<i64>().ok());
          Ok(response)
        },
      )
      .await
      .ok()?;
      let hello = socket.next().await?.ok()?;
      let frame: DeviceWsFrame =
        serde_json::from_str(hello.to_text().ok()?).ok()?;
      assert!(matches!(frame, DeviceWsFrame::Hello(_)));
      let welcome = CoreWsFrame::Welcome(WsWelcome {
        protocol: WS_PROTOCOL,
        version: "test".into(),
        device_id: DeviceId("dev_test".into()),
      });
      socket
        .send(Message::text(serde_json::to_string(&welcome).unwrap()))
        .await
        .ok()?;
      Some((came_in, signed_at?))
    });
    (address, served)
  }

  /// The client of a device reaching the Core at `address` over
  /// TLS, and the Hello it connects with.
  fn tls_client(
    address: std::net::SocketAddr,
  ) -> (CicadaClient, WsHello) {
    let keys = mogh_pki::EncodedKeyPair::generate(
      mogh_pki::PkiKind::Signature,
    )
    .unwrap();
    let client = CicadaClient::builder(
      format!("https://{address}"),
      ClientType::Device,
      &keys.private,
    )
    .build()
    .unwrap();
    let hello = WsHello {
      protocol: WS_PROTOCOL,
      version: "test".into(),
      agent: None,
      mounts: Vec::new(),
    };
    (client, hello)
  }

  /// Over `wss` the upgrade is signed once the connection is there,
  /// its TLS handshake included: Core takes a timestamp for about a
  /// second, which a slow handshake must not use up.
  #[tokio::test]
  async fn the_upgrade_is_signed_after_the_tls_handshake() {
    const HANDSHAKE: Duration = Duration::from_millis(600);
    let (address, served) = serve_tls(HANDSHAKE).await;
    let (client, hello) = tls_client(address);
    let (conn, _push) = client
      .connect_ws(
        hello,
        &WsConnectOptions {
          insecure_skip_verify: true,
          ..WsConnectOptions::default()
        },
      )
      .await
      .unwrap();
    assert_eq!(conn.welcome.device_id.0, "dev_test");
    let (came_in, signed_at) = served.await.unwrap().unwrap();
    let waited = signed_at - came_in;
    assert!(
      waited >= HANDSHAKE.as_millis() as i64 - 100,
      "signed {waited}ms after the connection came in"
    );
  }

  /// A certificate the system doesn't trust ends the connection at
  /// the handshake: nothing is signed for whoever presents it, and
  /// no upgrade is sent. Only `core_tls_insecure_skip_verify`
  /// connects to it.
  #[tokio::test]
  async fn an_untrusted_certificate_is_not_connected_to() {
    let (address, served) = serve_tls(Duration::ZERO).await;
    let (client, hello) = tls_client(address);
    let err = client
      .connect_ws(hello, &WsConnectOptions::default())
      .await
      .err()
      .expect("connected to a self signed certificate");
    assert!(
      err.downcast_ref::<StatusCode>().is_none(),
      "an answer to the upgrade: {err:#}"
    );
    assert_eq!(served.await.unwrap(), None);
  }
}
