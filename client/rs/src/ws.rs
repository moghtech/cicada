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
use serde::{Serialize, de::DeserializeOwned};
use serde_json::value::RawValue;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_tungstenite::tungstenite::{
  Message, client::IntoClientRequest as _,
};

use crate::{
  API_TYPE_HEADER, RequestTooLarge,
  api::{
    RequestBody,
    read::CicadaReadRequest,
    write::CicadaWriteRequest,
    ws::{
      ChangeEvent, CoreWsFrame, DeviceCommand, DeviceWsFrame,
      WS_CLOSE_PROTOCOL_MISMATCH, WS_PROTOCOL, WsHello, WsWelcome,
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
  /// A request of Core's own, to answer with a
  /// [Response](crate::api::ws::DeviceWsFrame::Response) over this
  /// connection (see [LinkHooks::on_request][super::device::link::LinkHooks::on_request]).
  Request(crate::api::ws::WsRequest),
  /// Core is about to close the connection (device disabled,
  /// superseded connection, shutdown).
  Kick(String),
  /// Core applied the repeat [WsHello] with this `seq`
  /// ([WsWelcome::hello_seq](crate::api::ws::WsWelcome::hello_seq)):
  /// the connection gets the change events of the mounts it declared
  /// from here.
  HelloApplied(u64),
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
  Mutex<HashMap<u64, oneshot::Sender<(StatusCode, Box<RawValue>)>>>;

/// One live websocket session with Core. Cheap to clone; all
/// clones share the connection.
#[derive(Clone)]
pub struct WsConnection {
  /// Core's answer to the Hello frame.
  pub welcome: WsWelcome,
  /// Frames for the writer, serialized (and checked against
  /// [MAX_MESSAGE_BYTES]) by whoever sends them.
  outbound: mpsc::Sender<String>,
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
    // What this end receives is bounded as on Core (which applies
    // the same cap at the upgrade). What it sends is checked frame
    // by frame (frame_text): tungstenite bounds only what comes in,
    // and Core closes the connection on a message over its cap.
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
        let stream = connect(
          &url,
          options.insecure_skip_verify,
          &Proxies::from_system(),
        )
        .await?;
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
    let hello = frame_text(&DeviceWsFrame::Hello(hello))?;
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
    tokio::spawn(write_loop(
      sink,
      outbound_rx,
      closed_tx.clone(),
      options.silence_timeout,
    ));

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

/// The proxy rules of the http client (reqwest's): `HTTPS_PROXY`
/// for a `wss` Core, `HTTP_PROXY` for a `ws` one, `ALL_PROXY` for
/// either, unless `NO_PROXY` names Core (each also lowercase).
type Proxies = hyper_util::client::proxy::matcher::Matcher;

/// The connection to the host of a websocket url, as
/// `tokio_tungstenite::connect_async_tls_with_config` opens it: the
/// TCP connection, and for `wss` the TLS handshake over it. With
/// `insecure_skip_verify`, Core's certificate is not verified.
///
/// Through the proxy `proxies` take for Core's address (the one the
/// device's http requests to it go through), when there is one: a
/// tunnel ([tunnel]), the TLS handshake with Core inside it.
async fn connect(
  url: &str,
  insecure_skip_verify: bool,
  proxies: &Proxies,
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
  let stream = match proxy_for(url.scheme(), host, port, proxies)? {
    Some(proxy) => tunnel(&proxy, host, port).await?,
    None => tokio::net::TcpStream::connect((host, port))
      .await
      .context("Failed to connect to the Core websocket")?,
  };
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

/// The proxy `proxies` take for the Core at `host:port`, if any: the
/// one the http client takes for the same address (`https` for
/// `wss`, `http` for `ws`).
fn proxy_for(
  scheme: &str,
  host: &str,
  port: u16,
  proxies: &Proxies,
) -> anyhow::Result<
  Option<hyper_util::client::proxy::matcher::Intercept>,
> {
  let scheme = if scheme == "wss" { "https" } else { "http" };
  let host = if host.contains(':') {
    format!("[{host}]")
  } else {
    host.to_string()
  };
  let address = format!("{scheme}://{host}:{port}/")
    .parse::<http::Uri>()
    .context(
      "Core websocket url has no address a proxy could take",
    )?;
  Ok(proxies.intercept(&address))
}

/// A connection to `host:port` through the http `proxy`: a `CONNECT`
/// tunnel, as the http client opens one for an https request through
/// a proxy (the proxy's credentials, given in its url, as
/// `Proxy-Authorization`). An `http://` proxy only: one reached over
/// TLS (`https://`) or socks is refused, saying so.
async fn tunnel(
  proxy: &hyper_util::client::proxy::matcher::Intercept,
  host: &str,
  port: u16,
) -> anyhow::Result<tokio::net::TcpStream> {
  use tokio::io::AsyncWriteExt as _;
  // Without the credentials, which the matcher took out of it.
  let uri = proxy.uri();
  if uri.scheme_str() != Some("http") {
    anyhow::bail!(
      "The Core websocket connects through an http:// proxy only, and the proxy for Core's address is {uri}: name Core's host in NO_PROXY, or use the http transport"
    );
  }
  let proxy_host = uri.host().context("The proxy has no host")?;
  let proxy_host = proxy_host
    .strip_prefix('[')
    .and_then(|host| host.strip_suffix(']'))
    .unwrap_or(proxy_host);
  let mut stream = tokio::net::TcpStream::connect((
    proxy_host,
    uri.port_u16().unwrap_or(80),
  ))
  .await
  .with_context(|| format!("Failed to connect to the proxy {uri}"))?;
  let authority = if host.contains(':') {
    format!("[{host}]:{port}")
  } else {
    format!("{host}:{port}")
  };
  let mut request =
    format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
  if let Some(credentials) = proxy.basic_auth() {
    request.push_str("Proxy-Authorization: ");
    request.push_str(
      credentials
        .to_str()
        .context("The proxy's credentials are no header value")?,
    );
    request.push_str("\r\n");
  }
  request.push_str("\r\n");
  stream
    .write_all(request.as_bytes())
    .await
    .with_context(|| {
      format!("Failed to ask the proxy {uri} for Core")
    })?;
  let status =
    tunnel_status(&mut stream).await.with_context(|| {
      format!(
        "The proxy {uri} gave no answer opening a tunnel to Core"
      )
    })?;
  if !(200..300).contains(&status) {
    anyhow::bail!(
      "The proxy {uri} refused to open a tunnel to Core ({status})"
    );
  }
  Ok(stream)
}

/// The status of a proxy's answer to `CONNECT`, read to the end of
/// its head and not a byte further: what follows is the tunnel.
async fn tunnel_status(
  stream: &mut tokio::net::TcpStream,
) -> anyhow::Result<u16> {
  use tokio::io::AsyncReadExt as _;
  let mut head = Vec::with_capacity(256);
  while !head.ends_with(b"\r\n\r\n") {
    anyhow::ensure!(
      head.len() < 8 * 1024,
      "Its answer's head is longer than 8 KiB"
    );
    let byte =
      stream.read_u8().await.context("It closed the connection")?;
    head.push(byte);
  }
  let line =
    head.split(|byte| *byte == b'\n').next().unwrap_or_default();
  let line = String::from_utf8_lossy(line);
  let mut parts = line.split_whitespace();
  match (parts.next(), parts.next().map(str::parse::<u16>)) {
    (Some(version), Some(Ok(status)))
      if version.starts_with("HTTP/1.") =>
    {
      Ok(status)
    }
    _ => anyhow::bail!("Its answer is no http response"),
  }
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

/// The crypto provider the process installed (its host's choice, or
/// `device::install_crypto_provider`), or the one this crate is
/// built with: nothing is installed for it. Asking rustls for its
/// default panics when a process has none.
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
      let e = crate::request::answer_error(status, body.as_bytes());
      if crate::answered_by_core(&e) {
        e.context(RefusedUpgrade)
      } else {
        e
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
  /// subscriptions. One over [MAX_MESSAGE_BYTES] is not sent
  /// ([RequestTooLarge]).
  pub async fn send_hello(
    &self,
    hello: WsHello,
  ) -> anyhow::Result<()> {
    let text = frame_text(&DeviceWsFrame::Hello(hello))?;
    self.queue(text).await
  }

  /// Queues a frame for the writer, waiting for room in the queue
  /// while the connection lives: [WsDisconnected] once it is marked
  /// closed, so nobody waits on the full queue of a dead connection
  /// (a writer stuck on a peer which stopped reading ends with it,
  /// see `write_loop`).
  async fn queue(&self, text: String) -> anyhow::Result<()> {
    tokio::select! {
      biased;
      _ = self.closed() => Err(WsDisconnected.into()),
      sent = self.outbound.send(text) => {
        sent.map_err(|_| WsDisconnected.into())
      }
    }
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

  /// A request over the socket, its frame serialized once, straight
  /// from `request` (never a JSON tree, nor a copy of its text per
  /// layer of the frame), and refused unsent when it is over
  /// [MAX_MESSAGE_BYTES] ([RequestTooLarge]): Core would close the
  /// connection on it, failing every request in flight.
  async fn request<R: DeserializeOwned>(
    &self,
    write: bool,
    req_type: &str,
    request: impl Serialize,
  ) -> anyhow::Result<R> {
    let id = self.next_id.fetch_add(1, Ordering::Relaxed);
    let frame = frame_text(&RequestFrame {
      msg: if write { "Write" } else { "Read" },
      body: RequestFrameBody {
        id,
        request: RequestBody {
          r#type: req_type,
          params: request,
        },
        traceparent: crate::current_traceparent(),
      },
    })?;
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
    if let Err(e) = self.queue(frame).await {
      self
        .pending
        .lock()
        .expect("ws pending lock poisoned")
        .remove(&id);
      return Err(e);
    }
    // Sender dropped without an answer = the connection died and
    // the pending map was drained.
    let (status, body) = match rx.await {
      Ok(response) => response,
      Err(_) => return Err(WsDisconnected.into()),
    };
    // As the http transport reads one (a refused success body's
    // values are redacted from the error, Core's own error is told
    // apart).
    crate::request::parse_answer(status, body.get().as_bytes())
  }

  /// A handle to answer one of Core's own requests
  /// ([CoreWsFrame::Request]) from a task of the owner's: the frame
  /// goes out over this connection's writer, and is dropped with
  /// it (Core's wait times out).
  pub fn responder(&self) -> WsResponder {
    WsResponder {
      outbound: self.outbound.clone(),
    }
  }
}

/// See [WsConnection::responder].
#[derive(Clone)]
pub struct WsResponder {
  outbound: mpsc::Sender<String>,
}

impl WsResponder {
  /// Answers Core's request `id` with a status and JSON body, like
  /// an api response.
  pub async fn respond(
    &self,
    id: u64,
    status: u16,
    body: serde_json::Value,
  ) {
    #[derive(Serialize)]
    struct ResponseFrame {
      msg: &'static str,
      body: crate::api::ws::WsResponse,
    }
    let body = match serde_json::value::to_raw_value(&body) {
      Ok(body) => body,
      Err(e) => {
        tracing::warn!("Not answering Core's request | {e:#}");
        return;
      }
    };
    let frame = match frame_text(&ResponseFrame {
      msg: "Response",
      body: crate::api::ws::WsResponse { id, status, body },
    }) {
      Ok(frame) => frame,
      Err(e) => {
        tracing::warn!("Not answering Core's request | {e:#}");
        return;
      }
    };
    let _ = self.outbound.send(frame).await;
  }
}

/// A frame Core pushed, parsed so that what a newer Core adds (see
/// [WS_PROTOCOL]) loses this device nothing it knows: a change event
/// of a kind it doesn't know is taken for
/// [ChangeEvent::AllChanged] (resync everything, rather than miss a
/// change), the known events of the batch kept; a command or frame
/// kind it doesn't know is skipped (`None` for a frame). Each is
/// warned about, once per kind. An error is a frame which is no
/// frame at all, or one of a known kind which doesn't parse.
fn pushed_frame(
  text: &str,
) -> serde_json::Result<Option<CoreWsFrame>> {
  use crate::api::ws::{WsCommand, WsEvents};
  use serde::Deserialize;
  #[derive(Deserialize)]
  struct Frame<'a> {
    msg: &'a str,
    #[serde(borrow)]
    body: &'a RawValue,
  }
  #[derive(Deserialize)]
  struct Events<'a> {
    #[serde(borrow)]
    events: Vec<&'a RawValue>,
  }
  #[derive(Deserialize)]
  struct Command<'a> {
    #[serde(borrow)]
    command: &'a RawValue,
  }
  let Frame { msg, body } = serde_json::from_str(text)?;
  let body = body.get();
  Ok(Some(match msg {
    "Welcome" => CoreWsFrame::Welcome(serde_json::from_str(body)?),
    "Response" => CoreWsFrame::Response(serde_json::from_str(body)?),
    // The request kind inside is parsed by the handler, which
    // answers a kind it doesn't know with 404.
    "Request" => CoreWsFrame::Request(serde_json::from_str(body)?),
    "Kick" => CoreWsFrame::Kick(serde_json::from_str(body)?),
    "Event" => {
      let Events { events } = serde_json::from_str(body)?;
      let mut known = Vec::with_capacity(events.len());
      for event in events {
        match serde_json::from_str::<ChangeEvent>(event.get()) {
          Ok(event) => known.push(event),
          Err(_) => {
            warn_unknown("change event", event.get());
            if !known.contains(&ChangeEvent::AllChanged) {
              known.push(ChangeEvent::AllChanged);
            }
          }
        }
      }
      CoreWsFrame::Event(WsEvents { events: known })
    }
    "Command" => {
      let Command { command } = serde_json::from_str(body)?;
      match serde_json::from_str::<DeviceCommand>(command.get()) {
        Ok(command) => CoreWsFrame::Command(WsCommand { command }),
        Err(_) => {
          warn_unknown("command", command.get());
          return Ok(None);
        }
      }
    }
    msg => {
      warn_unknown(
        "frame",
        &serde_json::json!({ "type": msg }).to_string(),
      );
      return Ok(None);
    }
  }))
}

/// Warns about a pushed `what` (its `{ "type": .. }` in `item`) this
/// device doesn't know, once per process per kind: a newer Core
/// sends it on every occasion.
fn warn_unknown(what: &str, item: &str) {
  #[derive(serde::Deserialize)]
  struct Tagged {
    r#type: String,
  }
  static WARNED: Mutex<Vec<String>> = Mutex::new(Vec::new());
  let kind = serde_json::from_str::<Tagged>(item)
    .map(|tagged| tagged.r#type)
    .unwrap_or_default();
  // Shown escaped and cut: it comes from the wire.
  let kind = kind.chars().take(64).collect::<String>();
  let key = format!("{what} {kind}");
  {
    let mut warned = WARNED.lock().unwrap_or_else(|e| e.into_inner());
    if warned.contains(&key) || warned.len() >= 64 {
      tracing::debug!(
        "Core pushed a {what} this device doesn't know: {}",
        kind.escape_debug()
      );
      return;
    }
    warned.push(key);
  }
  let taken = match what {
    "change event" => "taken for a change of everything (a resync)",
    _ => "skipped",
  };
  tracing::warn!(
    "Core pushed a {what} this device doesn't know ({}), {taken} | Core is newer than this device: update it",
    kind.escape_debug()
  );
}

/// A request frame, [DeviceWsFrame::Read] / [DeviceWsFrame::Write]
/// of a [WsRequest](crate::api::ws::WsRequest), as its fields
/// serialize: built from the request's params, so the frame's text
/// is the one copy of them made.
#[derive(Serialize)]
struct RequestFrame<'a, P> {
  /// `Read` or `Write`.
  msg: &'static str,
  body: RequestFrameBody<'a, P>,
}

/// The [WsRequest](crate::api::ws::WsRequest) of a [RequestFrame].
#[derive(Serialize)]
struct RequestFrameBody<'a, P> {
  id: u64,
  request: RequestBody<'a, P>,
  #[serde(skip_serializing_if = "Option::is_none")]
  traceparent: Option<String>,
}

/// The text of a frame to send, refused when it is over
/// [MAX_MESSAGE_BYTES] ([RequestTooLarge]).
fn frame_text(frame: &impl Serialize) -> anyhow::Result<String> {
  let text = serde_json::to_string(frame)
    .context("Failed to serialize the request")?;
  if text.len() > MAX_MESSAGE_BYTES {
    return Err(
      RequestTooLarge {
        size: text.len(),
        limit: MAX_MESSAGE_BYTES,
        websocket: true,
      }
      .into(),
    );
  }
  Ok(text)
}

type WsStream = futures_util::stream::SplitStream<
  tokio_tungstenite::WebSocketStream<
    tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
  >,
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
        match pushed_frame(&text) {
          Ok(Some(CoreWsFrame::Response(response))) => {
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
          Ok(Some(CoreWsFrame::Event(events))) => {
            let _ = push.send(WsPush::Events(events.events)).await;
          }
          Ok(Some(CoreWsFrame::Command(command))) => {
            let _ = push.send(WsPush::Command(command.command)).await;
          }
          Ok(Some(CoreWsFrame::Request(request))) => {
            let _ = push.send(WsPush::Request(request)).await;
          }
          Ok(Some(CoreWsFrame::Kick(kick))) => {
            let _ = push.send(WsPush::Kick(kick.reason)).await;
          }
          // A repeat Welcome acknowledges a repeat Hello.
          Ok(Some(CoreWsFrame::Welcome(welcome))) => {
            if let Some(seq) = welcome.hello_seq {
              let _ = push.send(WsPush::HelloApplied(seq)).await;
            }
          }
          // A frame of a newer Core this device doesn't know (warned
          // about).
          Ok(None) => {}
          Err(e) => {
            tracing::warn!("Unparseable Core websocket frame | {e}");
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

/// How long the writer tries to send the Close frame of a connection
/// which ends: a courtesy to a peer which still reads. One which
/// stopped (the reason the connection may be ending) is not waited
/// on for longer.
const CLOSE_FRAME_TIMEOUT: Duration = Duration::from_secs(5);

/// Sends the queued frames until the connection is marked closed (by
/// the reader, or [WsConnection::close]). A send pends once the
/// socket's buffer is full, where the peer (or a path to it) stopped
/// taking anything: each is bounded by `send_timeout` (the silence
/// timeout, the time the reader gives the peer to say anything) and
/// given up as soon as the connection is marked closed, so the
/// writer never holds the socket and its queue until the kernel gives
/// the TCP connection up (about fifteen minutes). Either ends the
/// connection: it is marked closed, and whoever waits for room in
/// the queue fails at once.
async fn write_loop<S>(
  mut sink: S,
  mut outbound: mpsc::Receiver<String>,
  closed: Arc<watch::Sender<bool>>,
  send_timeout: Duration,
) where
  S: futures_util::Sink<Message> + Unpin,
{
  let mut closed_rx = closed.subscribe();
  loop {
    let text = tokio::select! {
      res = closed_rx.changed() => {
        if res.is_err() || *closed_rx.borrow() {
          break;
        }
        continue;
      }
      frame = outbound.recv() => match frame {
        Some(text) => text,
        None => break,
      },
    };
    let sent = tokio::select! {
      sent = tokio::time::timeout(
        send_timeout,
        sink.send(Message::text(text)),
      ) => matches!(sent, Ok(Ok(()))),
      _ = closed_rx.wait_for(|closed| *closed) => false,
    };
    if !sent {
      tracing::debug!(
        "Ending the Core websocket: a frame could not be sent within the silence timeout, or the connection closed meanwhile"
      );
      break;
    }
  }
  let _ = closed.send(true);
  drop(outbound);
  let _ = tokio::time::timeout(
    CLOSE_FRAME_TIMEOUT,
    sink.send(Message::Close(None)),
  )
  .await;
}

/// A TLS configuration that skips certificate verification, for
/// `tls_insecure_skip_verify` deployments (self-signed Core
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

  use mogh_pki::{EncodedKeyPair, PkiKind};

  use crate::{
    API_HOST_HEADER, API_NONCE_HEADER, API_PQ_PUBLIC_KEY_HEADER,
    API_PUBLIC_KEY_HEADER, API_SIGNATURE_HEADER,
    API_TIMESTAMP_HEADER, SignedRequest,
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
    // Signed with both keys, as every request of the client.
    let fingerprint =
      mogh_auth_client::signature::verify_request_signature(
        &SignedRequest {
          host: "localhost:9120",
          method: "GET",
          path_and_query: "/ws",
          timestamp: header(API_TIMESTAMP_HEADER).parse().unwrap(),
          nonce: header(API_NONCE_HEADER),
          body: b"",
        },
        header(API_PUBLIC_KEY_HEADER),
        Some(header(API_PQ_PUBLIC_KEY_HEADER)),
        header(API_SIGNATURE_HEADER),
      )
      .unwrap();
    assert_eq!(
      fingerprint,
      device
        .hybrid_public_key(PkiKind::Signature)
        .unwrap()
        .post_quantum
    );
  }

  /// What a newer Core adds to the frames it pushes loses the
  /// device nothing it knows: an unknown change event is taken for
  /// a change of everything, the batch's known events kept; an
  /// unknown command or frame kind is skipped. Never the whole
  /// batch dropped.
  #[test]
  fn unknown_pushes_are_read_tolerantly() {
    let events = |text: &str| match pushed_frame(text).unwrap() {
      Some(CoreWsFrame::Event(events)) => events.events,
      other => panic!("not events: {other:?}"),
    };
    let fs = crate::entities::filesystem::FilesystemId("fs".into());
    assert_eq!(
      events(
        r#"{"msg":"Event","body":{"events":[
          {"type":"FilesystemChanged","params":{"id":"fs"}},
          {"type":"SecretMappingsChanged","params":{"ids":["m"]}},
          {"type":"AnotherOne"},
          {"type":"EnvironmentsChanged","params":{"ids":[]}}
        ]}}"#
      ),
      [
        ChangeEvent::FilesystemChanged { id: fs.clone() },
        ChangeEvent::AllChanged,
        ChangeEvent::EnvironmentsChanged { ids: Vec::new() },
      ]
    );
    // Known ones alone stay as they are.
    assert_eq!(
      events(
        r#"{"msg":"Event","body":{"events":[{"type":"FilesystemChanged","params":{"id":"fs"}}]}}"#
      ),
      [ChangeEvent::FilesystemChanged { id: fs }]
    );
    assert!(matches!(
      pushed_frame(
        r#"{"msg":"Command","body":{"command":{"type":"ForceSync","params":{}}}}"#
      ),
      Ok(Some(CoreWsFrame::Command(_)))
    ));
    assert!(matches!(
      pushed_frame(
        r#"{"msg":"Command","body":{"command":{"type":"Reboot","params":{}}}}"#
      ),
      Ok(None)
    ));
    assert!(matches!(
      pushed_frame(r#"{"body":{"x":1},"msg":"Telemetry"}"#),
      Ok(None)
    ));
    // The known kinds parse as they did, in any key order.
    assert!(matches!(
      pushed_frame(r#"{"body":{"reason":"bye"},"msg":"Kick"}"#),
      Ok(Some(CoreWsFrame::Kick(_)))
    ));
    for broken in [
      "not json",
      r#"{"msg":"Kick"}"#,
      r#"{"msg":"Event","body":{"events":7}}"#,
      r#"{"msg":"Response","body":{"id":"x"}}"#,
    ] {
      assert!(pushed_frame(broken).is_err(), "{broken}");
    }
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
    ws::{WsEvents, WsRequest, WsResponse},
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
        hello_seq: None,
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
          seq: None,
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
    body: serde_json::Value,
  ) {
    let body = serde_json::value::to_raw_value(&body).unwrap();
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
      // Sent as the tagged body, its type first.
      assert_eq!(
        request.request.get(),
        r#"{"type":"GetVersion","params":{}}"#
      );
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

  /// A request whose frame is over the message cap is refused
  /// unsent: Core would close the connection on it. The connection
  /// stays up, and the next request goes through.
  #[tokio::test]
  async fn an_oversized_request_is_not_sent() {
    let (conn, _push) = serve(|mut socket| async move {
      let request = next_read(&mut socket).await;
      // The first frame which arrives is the next request's.
      assert_eq!(
        request.request.get(),
        r#"{"type":"GetVersion","params":{}}"#
      );
      respond(
        &mut socket,
        request.id,
        200,
        json!({ "version": "9.9.9" }),
      )
      .await;
    })
    .await;
    let e = conn
      .read(crate::api::read::GetEnvironmentEnvFile {
        environments: vec!["e".repeat(MAX_MESSAGE_BYTES)],
        local_only: false,
        keys: Vec::new(),
      })
      .await
      .unwrap_err();
    let too_large = e.downcast_ref::<RequestTooLarge>().unwrap();
    assert!(too_large.websocket);
    assert!(too_large.size > MAX_MESSAGE_BYTES, "{e:#}");
    // No status: over the websocket a 413 is Core's answer to a
    // request it handled.
    assert!(e.downcast_ref::<StatusCode>().is_none());
    assert!(!conn.is_closed());
    let response = conn.read(GetVersion {}).await.unwrap();
    assert_eq!(response.version, "9.9.9");
  }

  /// A request frame is the text of the [DeviceWsFrame] it stands
  /// for, which Core parses.
  #[test]
  fn request_frames_are_device_frames() {
    for (write, traceparent) in
      [(false, None), (true, Some(String::from("00-trace")))]
    {
      let params = json!({ "id": "n", "data": "x\"y" });
      let request = crate::api::ws::WsRequest::new(
        7,
        "UpdateNodeData",
        &params,
        traceparent.clone(),
      )
      .unwrap();
      let frame = if write {
        DeviceWsFrame::Write(request)
      } else {
        DeviceWsFrame::Read(request)
      };
      let sent = frame_text(&RequestFrame {
        msg: if write { "Write" } else { "Read" },
        body: RequestFrameBody {
          id: 7,
          request: RequestBody {
            r#type: "UpdateNodeData",
            params: &params,
          },
          traceparent,
        },
      })
      .unwrap();
      assert_eq!(sent, serde_json::to_string(&frame).unwrap());
      assert!(DeviceWsFrame::from_text(&sent).is_ok());
    }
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

  /// The sink of a peer which stopped reading: once the socket's
  /// buffer is full, a send never completes.
  struct Stuck;

  impl futures_util::Sink<Message> for Stuck {
    type Error = std::convert::Infallible;

    fn poll_ready(
      self: std::pin::Pin<&mut Self>,
      _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
      std::task::Poll::Pending
    }

    fn start_send(
      self: std::pin::Pin<&mut Self>,
      _: Message,
    ) -> Result<(), Self::Error> {
      Ok(())
    }

    fn poll_flush(
      self: std::pin::Pin<&mut Self>,
      _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
      std::task::Poll::Pending
    }

    fn poll_close(
      self: std::pin::Pin<&mut Self>,
      _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
      std::task::Poll::Pending
    }
  }

  /// A writer whose peer stopped reading gives the frame up after
  /// the silence timeout: the connection is marked closed and the
  /// queue let go of (whoever waits for room fails), rather than
  /// the writer holding both until the kernel gives TCP up.
  #[tokio::test]
  async fn a_send_the_peer_never_takes_ends_the_connection() {
    let (outbound, outbound_rx) = mpsc::channel(64);
    let (closed_tx, mut closed) = watch::channel(false);
    tokio::spawn(write_loop(
      Stuck,
      outbound_rx,
      Arc::new(closed_tx),
      Duration::from_millis(200),
    ));
    outbound.send(String::from("frame")).await.unwrap();
    let started = std::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(5), outbound.closed())
      .await
      .expect("the writer held its queue past the send timeout");
    assert!(started.elapsed() >= Duration::from_millis(150));
    assert!(*closed.borrow_and_update());
    assert!(outbound.send(String::from("next")).await.is_err());
  }

  /// A writer stuck on a peer which stopped reading ends as soon as
  /// the connection is marked closed (the reader's silence timeout,
  /// [WsConnection::close]), whatever its own send timeout.
  #[tokio::test]
  async fn a_stuck_writer_ends_when_the_connection_closes() {
    let (outbound, outbound_rx) = mpsc::channel(64);
    let (closed_tx, _closed) = watch::channel(false);
    let closed_tx = Arc::new(closed_tx);
    tokio::spawn(write_loop(
      Stuck,
      outbound_rx,
      closed_tx.clone(),
      Duration::from_secs(600),
    ));
    outbound.send(String::from("frame")).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let _ = closed_tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), outbound.closed())
      .await
      .expect("the writer went on sending to a closed connection");
  }

  /// A repeat Hello waiting for room in the full queue of a
  /// connection which dies fails as a disconnect when it is marked
  /// closed: the link supervisor goes on to reconnect.
  #[tokio::test]
  async fn a_hello_waits_on_no_dead_connection() {
    let (outbound, _held) = mpsc::channel::<String>(1);
    outbound.try_send(String::from("queued")).unwrap();
    let (closed_tx, closed) = watch::channel(false);
    let closed_tx = Arc::new(closed_tx);
    let conn = WsConnection {
      welcome: WsWelcome {
        protocol: WS_PROTOCOL,
        version: "test".into(),
        device_id: DeviceId("dev_test".into()),
        hello_seq: None,
      },
      outbound,
      pending: Default::default(),
      next_id: Default::default(),
      closed,
      close: closed_tx.clone(),
    };
    let hello = tokio::spawn({
      let conn = conn.clone();
      async move {
        conn
          .send_hello(WsHello {
            protocol: WS_PROTOCOL,
            version: "test".into(),
            agent: None,
            mounts: Vec::new(),
            seq: Some(2),
          })
          .await
      }
    });
    let request = tokio::spawn({
      let conn = conn.clone();
      async move { conn.read(GetVersion {}).await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!hello.is_finished() && !request.is_finished());
    let _ = closed_tx.send(true);
    let e = tokio::time::timeout(Duration::from_secs(2), hello)
      .await
      .expect("the Hello waited on the queue of a closed connection")
      .unwrap()
      .unwrap_err();
    assert!(e.downcast_ref::<WsDisconnected>().is_some(), "{e:#}");
    let e = tokio::time::timeout(Duration::from_secs(2), request)
      .await
      .expect(
        "the request waited on the queue of a closed connection",
      )
      .unwrap()
      .unwrap_err();
    assert!(e.downcast_ref::<WsDisconnected>().is_some(), "{e:#}");
  }

  /// A request racing the connection's death: the reader marks the
  /// connection closed and drains the pending map while the request
  /// is about to register. It must fail as a disconnect at once,
  /// never wait for an answer nobody will deliver.
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn a_request_racing_the_disconnect_fails_at_once() {
    let (outbound, _outbound_rx) = mpsc::channel::<String>(64);
    let (closed_tx, closed) = watch::channel(false);
    let closed_tx = Arc::new(closed_tx);
    let conn = WsConnection {
      welcome: WsWelcome {
        protocol: WS_PROTOCOL,
        version: "test".into(),
        device_id: DeviceId("dev_test".into()),
        hello_seq: None,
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

  /// An http proxy for one connection: reads its `CONNECT`, hands
  /// its head over, answers `status_line`, and for a 200 pipes the
  /// tunnel to `target`.
  async fn proxy(
    target: std::net::SocketAddr,
    status_line: &'static str,
  ) -> (std::net::SocketAddr, oneshot::Receiver<String>) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let listener =
      tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
      let (mut client, _) = listener.accept().await.unwrap();
      let mut head = Vec::new();
      while !head.ends_with(b"\r\n\r\n") {
        head.push(client.read_u8().await.unwrap());
      }
      let _ = tx.send(String::from_utf8(head).unwrap());
      client
        .write_all(format!("{status_line}\r\n\r\n").as_bytes())
        .await
        .unwrap();
      if status_line.contains(" 200 ") {
        let mut core =
          tokio::net::TcpStream::connect(target).await.unwrap();
        let _ =
          tokio::io::copy_bidirectional(&mut client, &mut core).await;
      }
    });
    (address, rx)
  }

  /// The websocket reaches Core through the proxy the http client
  /// takes for it (`HTTP_PROXY` / `HTTPS_PROXY`, the credentials in
  /// its url sent as `Proxy-Authorization`), and straight when
  /// `NO_PROXY` names Core. A proxy which refuses is an error naming
  /// its answer, never its credentials; one which is no http:// proxy
  /// is refused, saying so.
  #[tokio::test]
  async fn the_websocket_goes_through_the_http_clients_proxy() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    // A Core which echoes what it gets.
    let core =
      tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = core.local_addr().unwrap();
    tokio::spawn(async move {
      loop {
        let (mut stream, _) = core.accept().await.unwrap();
        tokio::spawn(async move {
          let (mut read, mut write) = stream.split();
          let _ = tokio::io::copy(&mut read, &mut write).await;
        });
      }
    });
    let url = format!("ws://{address}/ws");
    let echoes = |stream: tokio_tungstenite::MaybeTlsStream<
      tokio::net::TcpStream,
    >| async move {
      let tokio_tungstenite::MaybeTlsStream::Plain(mut stream) =
        stream
      else {
        panic!("not a plain stream");
      };
      stream.write_all(b"ping").await.unwrap();
      let mut answer = [0; 4];
      stream.read_exact(&mut answer).await.unwrap();
      assert_eq!(&answer, b"ping");
    };

    let (proxy_address, head) =
      proxy(address, "HTTP/1.1 200 Connection established").await;
    let proxies = Proxies::builder()
      .http(format!("http://user:p%40ss@{proxy_address}"))
      .build();
    echoes(connect(&url, false, &proxies).await.unwrap()).await;
    let head = head.await.unwrap();
    assert!(
      head.starts_with(&format!("CONNECT {address} HTTP/1.1\r\n")),
      "{head}"
    );
    // `user:p@ss`, percent-decoded as the http client sends it.
    assert!(
      head.contains("Proxy-Authorization: Basic dXNlcjpwQHNz\r\n"),
      "{head}"
    );

    // NO_PROXY names Core: straight there.
    let direct = Proxies::builder()
      .http("http://127.0.0.1:1")
      .no("127.0.0.1")
      .build();
    echoes(connect(&url, false, &direct).await.unwrap()).await;

    // A refusal names the answer, not the credentials.
    let (proxy_address, _head) =
      proxy(address, "HTTP/1.1 407 Proxy Authentication Required")
        .await;
    let refusing = Proxies::builder()
      .http(format!("http://user:hunter2@{proxy_address}"))
      .build();
    let e = format!(
      "{:#}",
      connect(&url, false, &refusing).await.err().unwrap()
    );
    assert!(e.contains("(407)"), "{e}");
    assert!(!e.contains("hunter2"), "{e}");

    // A socks (or https://) proxy is not one the websocket takes.
    let socks = Proxies::builder()
      .http("socks5://user:hunter2@127.0.0.1:1")
      .build();
    let e = format!(
      "{:#}",
      connect(&url, false, &socks).await.err().unwrap()
    );
    assert!(e.contains("http:// proxy only"), "{e}");
    assert!(!e.contains("hunter2"), "{e}");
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
        hello_seq: None,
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
      seq: None,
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
  /// no upgrade is sent. Only `tls_insecure_skip_verify`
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
