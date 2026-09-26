//! End to end coverage of the device request signature (mogh_auth
//! 5): cicada_client signs, mogh_auth_server's
//! [authenticate_request] (the middleware Core's `/read`, `/write`,
//! `/user` and `/ws` routers run, through
//! [authenticate_request_with_tokens](super::middleware::authenticate_request_with_tokens))
//! verifies, over real HTTP/1.1, nested routers included as Core
//! nests them. No database: the auth impl here only knows the
//! server key and hands the signer's public key to the handler.
//!
//! - `/read`: the client's signed POST verifies, and its exact body
//!   reaches the handler.
//! - The signature binds the body: another body, or the 0.19
//!   prologue without one, is refused (401).
//! - `/ws`: the upgrade (a GET, signed over the empty body, which
//!   the middleware now reads before verifying) still switches
//!   protocols and carries the socket.
//! - Replays ([replay](super::replay)): a signature is accepted
//!   once, also when a replay's body is held back until after the
//!   timestamp tolerance, and a body still arriving at the deadline
//!   is refused (408) then.

use std::{
  net::{IpAddr, SocketAddr},
  sync::{LazyLock, Mutex},
};

use axum::{
  Extension, Router,
  body::Bytes,
  extract::{Request, ws::WebSocketUpgrade},
  http::{Method, StatusCode},
  routing::{any, post},
};
use cicada_client::{
  CicadaClient, CicadaClientState, entities::ClientType,
  pki_auth_prologue,
};

use mogh_auth_server::{
  AuthImpl, DynFuture, RequestAuthentication,
  middleware::authenticate_request, provider::jwt::JwtProvider,
  user::BoxAuthUser,
};
use mogh_error::{AddStatusCodeError as _, anyhow::anyhow};
use mogh_pki::{
  EncodedKeyPair, Pkcs8PrivateKey, PkiKind, RotatableKeyPair,
  SpkiPublicKey, one_way::OneWayNoiseHandshake,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// The server key signed requests are made for (Core's key in
/// Core).
static SERVER_KEYS: LazyLock<RotatableKeyPair> =
  LazyLock::new(|| {
    let generated =
      EncodedKeyPair::generate(PkiKind::OneWay).unwrap();
    RotatableKeyPair::from_private_key_spec(
      PkiKind::OneWay,
      generated.private.as_str(),
    )
    .unwrap()
  });

/// The last `/read` the handler saw: (signer, body).
static SEEN: Mutex<Option<(String, Bytes)>> = Mutex::new(None);

/// The signer's public key, as the handlers see it.
#[derive(Clone)]
struct SignedBy(String);

struct SigningAuth;

impl AuthImpl for SigningAuth {
  fn new() -> Self {
    SigningAuth
  }

  fn get_user(
    &self,
    _user_id: String,
  ) -> DynFuture<mogh_error::Result<BoxAuthUser>> {
    Box::pin(async { Err(anyhow!("No users here").into()) })
  }

  fn handle_request_authentication(
    &self,
    auth: RequestAuthentication,
    _ip: IpAddr,
    _require_user_enabled: bool,
    mut req: Request,
  ) -> DynFuture<mogh_error::Result<Request>> {
    Box::pin(async move {
      let RequestAuthentication::PublicKey(public_key) = auth else {
        return Err(
          anyhow!("Only signed requests")
            .status_code(StatusCode::UNAUTHORIZED),
        );
      };
      // As Core's override: after the body arrived.
      super::replay::check_headers_within(req.headers(), WINDOW_MS)?;
      req.extensions_mut().insert(SignedBy(public_key));
      Ok(req)
    })
  }

  fn jwt_provider(&self) -> &JwtProvider {
    static PROVIDER: LazyLock<JwtProvider> = LazyLock::new(|| {
      JwtProvider::new(
        mogh_auth_server::rand::random_string(40).as_bytes(),
        60_000,
      )
    });
    &PROVIDER
  }

  fn server_private_key(&self) -> Option<&RotatableKeyPair> {
    Some(&SERVER_KEYS)
  }
}

/// How long after its timestamp a signed request may complete here:
/// the auth server's default 1 s tolerance plus 1.5 s for the body
/// (Core: the tolerance plus
/// [MAX_SIGNED_BODY_WAIT_MS](super::replay::MAX_SIGNED_BODY_WAIT_MS)).
const WINDOW_MS: i64 = 2_500;

/// Core's shape: each api a nested router with the auth middleware
/// on it, so the handlers see the nested uri and the middleware the
/// original one, and the signed body deadline around them all.
fn app() -> Router {
  let auth = axum::middleware::from_fn(
    authenticate_request::<SigningAuth, true>,
  );
  let read = Router::new()
    .route(
      "/",
      post(
        |Extension(SignedBy(signer)): Extension<SignedBy>,
         body: Bytes| async move {
          *SEEN.lock().unwrap() = Some((signer, body));
          "{}"
        },
      ),
    )
    .layer(auth.clone());
  let ws = Router::new()
    .route(
      "/",
      any(
        |Extension(SignedBy(signer)): Extension<SignedBy>,
         upgrade: WebSocketUpgrade| async move {
          upgrade.on_upgrade(move |mut socket| async move {
            let _ = socket
              .send(axum::extract::ws::Message::Text(signer.into()))
              .await;
          })
        },
      ),
    )
    .layer(auth);
  Router::new().nest("/read", read).nest("/ws", ws).layer(
    axum::middleware::from_fn(|req, next| {
      super::replay::with_body_deadline(req, next, WINDOW_MS)
    }),
  )
}

/// A signature over `prologue` by `private_key`, for the server.
fn sign(private_key: &Pkcs8PrivateKey, prologue: &str) -> String {
  OneWayNoiseHandshake::new_initiator(
    &Pkcs8PrivateKey::maybe_raw_bytes(private_key.as_str()).unwrap(),
    &SpkiPublicKey::maybe_pem_to_raw_bytes(
      SERVER_KEYS.load().public.as_str(),
    )
    .unwrap(),
    prologue.as_bytes(),
  )
  .unwrap()
  .generate_signature()
  .unwrap()
}

fn now_millis() -> i64 {
  std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .unwrap()
    .as_millis() as i64
}

#[tokio::test(flavor = "multi_thread")]
async fn device_signatures_verify_end_to_end() {
  let listener =
    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  tokio::spawn(async move {
    axum::serve(
      listener,
      app().into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .unwrap()
  });

  let device = EncodedKeyPair::generate(PkiKind::OneWay).unwrap();
  let server_public = SERVER_KEYS.load().public.clone();

  // ==== the client's signed POST ====

  // Core's features make the client blocking (its own runtime):
  // built, used and dropped off the async runtime.
  let private_key = device.private.clone();
  let state = tokio::task::spawn_blocking(move || {
    CicadaClient::builder(
      format!("http://{addr}"),
      ClientType::Device,
      &private_key,
    )
    .core_public_key(&server_public)
    .build()
    .unwrap()
    .get_client_state()
  })
  .await
  .unwrap();
  match state {
    CicadaClientState::Ok => {}
    CicadaClientState::OtherError(e) => panic!("{e:#}"),
    _ => panic!("the signed request must authenticate"),
  }
  let (signer, body) = SEEN.lock().unwrap().take().unwrap();
  assert_eq!(signer, device.public.as_str());
  let body: serde_json::Value =
    serde_json::from_slice(&body).unwrap();
  assert_eq!(body["type"], "GetVersion");

  // ==== the signature binds the body ====

  let http = reqwest::Client::new();
  let post =
    |signature: String, timestamp: i64, body: &'static str| {
      http
        .post(format!("http://{addr}/read"))
        .header("x-api-type", "Device")
        .header("x-api-signature", signature)
        .header("x-api-timestamp", timestamp)
        .header("content-type", "application/json")
        .body(body)
        .send()
    };
  let signed = r#"{"type":"GetVersion","params":{}}"#;
  let timestamp = now_millis();
  let prologue = pki_auth_prologue(
    &Method::POST,
    "/read",
    timestamp,
    signed.as_bytes(),
  );
  // As signed: accepted.
  let res = post(sign(&device.private, &prologue), timestamp, signed)
    .await
    .unwrap();
  assert_eq!(res.status(), StatusCode::OK);
  // Another body under the same signature: refused.
  let res = post(
    sign(&device.private, &prologue),
    timestamp,
    r#"{"type":"GetVersion","params":{"x":1}}"#,
  )
  .await
  .unwrap();
  assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
  // The 0.19 prologue, without the body: refused.
  let timestamp = now_millis();
  let res = post(
    sign(&device.private, &format!("POST|/read|{timestamp}")),
    timestamp,
    signed,
  )
  .await
  .unwrap();
  assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

  // ==== the websocket upgrade ====

  let upgrade = |signature: String, timestamp: i64| async move {
    let mut stream =
      tokio::net::TcpStream::connect(addr).await.unwrap();
    let request = format!(
      "GET /ws HTTP/1.1\r\nHost: {addr}\r\nConnection: Upgrade\r\n\
      Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
      Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
      x-api-type: Device\r\nx-api-signature: {signature}\r\n\
      x-api-timestamp: {timestamp}\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut read = Vec::new();
    let mut buf = [0u8; 1024];
    // The response head, then (after a switch) the server's frame.
    let head_end = loop {
      let n = stream.read(&mut buf).await.unwrap();
      assert!(n > 0, "connection closed before the response head");
      read.extend_from_slice(&buf[..n]);
      if let Some(end) =
        read.windows(4).position(|window| window == b"\r\n\r\n")
      {
        break end + 4;
      }
    };
    let head = String::from_utf8_lossy(&read[..head_end]).to_string();
    (stream, head, read[head_end..].to_vec())
  };

  let timestamp = now_millis();
  let prologue =
    pki_auth_prologue(&Method::GET, "/ws", timestamp, b"");
  let (mut stream, head, mut rest) =
    upgrade(sign(&device.private, &prologue), timestamp).await;
  assert!(head.starts_with("HTTP/1.1 101"), "{head}");
  // The server's first frame: an unmasked text frame (0x81) with a
  // short length, carrying the signer's public key.
  let expected = device.public.as_str().as_bytes();
  while rest.len() < 2 + expected.len() {
    let mut buf = [0u8; 1024];
    let n = stream.read(&mut buf).await.unwrap();
    assert!(n > 0, "socket closed before the first frame");
    rest.extend_from_slice(&buf[..n]);
  }
  assert_eq!(rest[0], 0x81);
  assert_eq!(rest[1] as usize, expected.len());
  assert_eq!(&rest[2..2 + expected.len()], expected);

  // The 0.19 upgrade prologue: refused before any switch.
  let timestamp = now_millis();
  let (_, head, _) = upgrade(
    sign(&device.private, &format!("GET|/ws|{timestamp}")),
    timestamp,
  )
  .await;
  assert!(head.starts_with("HTTP/1.1 401"), "{head}");
}

/// Serves [app] on a local port.
async fn serve() -> SocketAddr {
  let listener =
    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  tokio::spawn(async move {
    axum::serve(
      listener,
      app().into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .unwrap()
  });
  addr
}

/// A signed `POST /read` over its own connection, its body sent
/// `body_delay` after the headers. The response's status line, and
/// when it came.
async fn post_with_delayed_body(
  addr: SocketAddr,
  signature: &str,
  timestamp: i64,
  body: &'static str,
  body_delay: std::time::Duration,
) -> (String, std::time::Instant) {
  let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
  let (mut read, mut write) = stream.into_split();
  let head = format!(
    "POST /read HTTP/1.1\r\nHost: {addr}\r\nx-api-type: Device\r\n\
    x-api-signature: {signature}\r\nx-api-timestamp: {timestamp}\r\n\
    content-type: application/json\r\ncontent-length: {}\r\n\
    connection: close\r\n\r\n",
    body.len()
  );
  write.write_all(head.as_bytes()).await.unwrap();
  let writer = tokio::spawn(async move {
    tokio::time::sleep(body_delay).await;
    let _ = write.write_all(body.as_bytes()).await;
    // Held open: the server must not wait for its end.
    std::future::pending::<()>().await;
  });
  let mut response = Vec::new();
  let mut buf = [0u8; 1024];
  let line = loop {
    let n = read.read(&mut buf).await.unwrap();
    assert!(n > 0, "connection closed before the status line");
    response.extend_from_slice(&buf[..n]);
    if let Some(end) =
      response.windows(2).position(|window| window == b"\r\n")
    {
      break String::from_utf8_lossy(&response[..end]).to_string();
    }
  };
  let at = std::time::Instant::now();
  writer.abort();
  (line, at)
}

/// The late body bypass: the auth server checks the timestamp when
/// the headers arrive and reads the body after, the replay check
/// runs once it did. A replay whose headers come right away but
/// whose body is held back past the tolerance plus a second (when
/// the cache used to forget the original) is refused all the same.
/// A fresh request with a slow body still passes within the
/// window, and one whose body is still arriving at its end is
/// refused (408) then, not waited for.
#[tokio::test(flavor = "multi_thread")]
async fn replays_with_late_bodies_are_refused() {
  use std::time::{Duration, Instant};
  let addr = serve().await;
  let device = EncodedKeyPair::generate(PkiKind::OneWay).unwrap();
  let signed = r#"{"type":"GetVersion","params":{}}"#;
  let signed_now = || {
    let timestamp = now_millis();
    let prologue = pki_auth_prologue(
      &Method::POST,
      "/read",
      timestamp,
      signed.as_bytes(),
    );
    (sign(&device.private, &prologue), timestamp)
  };
  let post = |signature: String, timestamp: i64, delay_ms: u64| async move {
    post_with_delayed_body(
      addr,
      &signature,
      timestamp,
      signed,
      Duration::from_millis(delay_ms),
    )
    .await
  };

  let (original, timestamp) = signed_now();
  let (status, _) = post(original.clone(), timestamp, 0).await;
  assert!(status.contains(" 200 "), "{status}");
  let (status, _) = post(original.clone(), timestamp, 0).await;
  assert!(status.contains(" 401 "), "{status}");

  let (slow, slow_timestamp) = signed_now();
  let (late, late_timestamp) = signed_now();
  let started = Instant::now();
  let (replay, slow, late) = tokio::join!(
    // Headers now, within the tolerance; the body 2.1 s after the
    // timestamp, past the tolerance plus a second.
    post(original, timestamp, 2_100),
    // Past the 1 s tolerance, within the 2.5 s window.
    post(slow, slow_timestamp, 1_500),
    // Beyond the window.
    post(late, late_timestamp, 4_000),
  );
  assert!(replay.0.contains(" 401 "), "{}", replay.0);
  assert!(slow.0.contains(" 200 "), "{}", slow.0);
  assert!(late.0.contains(" 408 "), "{}", late.0);
  // Refused at the deadline, not once the body came.
  assert!(
    late.1.duration_since(started) < Duration::from_millis(3_900),
    "{:?}",
    late.1.duration_since(started)
  );
}
