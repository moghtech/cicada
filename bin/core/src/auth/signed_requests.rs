//! End to end coverage of the device request signature (mogh_auth
//! 7): cicada_client signs, mogh_auth_server's
//! [authenticate_request] (the middleware Core's `/read`, `/write`,
//! `/user` and `/ws` routers run, through
//! [authenticate_request_with_tokens](super::middleware::authenticate_request_with_tokens))
//! verifies, over real HTTP/1.1, nested routers included as Core
//! nests them. No database: the auth impl here only knows the hosts
//! it serves and hands the signer's public key to the handler.
//!
//! - `/read`: the client's signed POST verifies, and its exact body
//!   reaches the handler.
//! - The signature binds the body and the host: another body,
//!   another server's host, or the 0.20 headers (a signature and a
//!   timestamp only), is refused (401).
//! - `/ws`: the upgrade (a GET, signed over the empty body, which
//!   the middleware now reads before verifying) still switches
//!   protocols and carries the socket.
//! - The client signs with both keys (hybrid): the handler sees the
//!   fingerprint of its ML-DSA-65 key. A request signed with the
//!   Ed25519 key alone verifies too (whether the key takes it is
//!   Core's check, `auth::post_quantum`), one whose ML-DSA-65 half
//!   doesn't verify is refused.
//! - Replays ([mogh_auth_server::replay], the store Core's
//!   `accept_signed_request` keeps): a request is accepted once,
//!   also signed anew (an ML-DSA-65 signature is new every time) or
//!   with one half of its signature taken from another signature of
//!   it, also when a replay's body is held back until after the
//!   timestamp tolerance, and a body still arriving at the auth
//!   server's `signed_request_body_timeout` is refused (408) then.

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
  CicadaClient, CicadaClientState, SignedRequest,
  entities::ClientType,
};

use mogh_auth_server::{
  AcceptedSignature, AuthImpl, DynFuture, RequestAuthentication,
  SignedBy, middleware::authenticate_request,
  provider::jwt::JwtProvider, replay::SeenSignatures,
  user::BoxAuthUser,
};
use mogh_error::{AddStatusCodeError as _, anyhow::anyhow};
use mogh_pki::{EncodedKeyPair, PkiKind};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// Serves [app] on a local port, which signed requests are then
/// accepted for (Core's `extra_hosts` in Core).
async fn serve() -> SocketAddr {
  let listener =
    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  super::test_hosts::add(format!("http://{addr}"));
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

/// The last `/read` the handler saw: (signer, body).
static SEEN: Mutex<Option<(SignedBy, Bytes)>> = Mutex::new(None);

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
      let RequestAuthentication::PublicKey(signed_by) = auth else {
        return Err(
          anyhow!("Only signed requests")
            .status_code(StatusCode::UNAUTHORIZED),
        );
      };
      req.extensions_mut().insert(signed_by);
      Ok(req)
    })
  }

  /// As Core's: once the body arrived and the signer authenticated,
  /// within this impl's window (the default 1 s tolerance plus
  /// [BODY_WAIT_MS]).
  fn accept_signed_request(
    &self,
    accepted: AcceptedSignature,
  ) -> DynFuture<mogh_error::Result<()>> {
    static SEEN: SeenSignatures = SeenSignatures::new();
    let res = SEEN.accept_once(self, &accepted);
    Box::pin(async move { res })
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

  /// No request is signed for it: the clients sign for the address
  /// they reach the server at, one of the extra hosts.
  fn host(&self) -> &str {
    "https://cicada.example.com"
  }

  fn extra_hosts(&self) -> &[String] {
    super::test_hosts::all()
  }

  fn signing_keys_enabled(&self) -> bool {
    true
  }

  /// As Core's: the one deadline of a signed body, counted from its
  /// headers.
  fn signed_request_body_timeout(&self) -> std::time::Duration {
    std::time::Duration::from_millis(BODY_WAIT_MS)
  }
}

/// How long a signed request's body may take here once its headers
/// arrived (Core: [SIGNED_BODY_TIMEOUT](super::SIGNED_BODY_TIMEOUT)).
/// With the auth server's default 1 s tolerance, a signed request
/// may complete up to 4 s after its timestamp here.
const BODY_WAIT_MS: u64 = 3_000;

/// Core's shape: each api a nested router with the auth middleware
/// on it, so the handlers see the nested uri and the middleware the
/// original one.
fn app() -> Router {
  let auth = axum::middleware::from_fn(
    authenticate_request::<SigningAuth, true>,
  );
  let read = Router::new()
    .route(
      "/",
      post(
        |Extension(signer): Extension<SignedBy>,
         body: Bytes| async move {
          *SEEN.lock().unwrap() = Some((signer, body));
          // What Core answers GetVersion: the client's check of its
          // authentication takes nothing else for a success.
          r#"{"version":"test"}"#
        },
      ),
    )
    .layer(auth.clone());
  let ws = Router::new()
    .route(
      "/",
      any(
        |Extension(signer): Extension<SignedBy>,
         upgrade: WebSocketUpgrade| async move {
          upgrade.on_upgrade(move |mut socket| async move {
            let _ = socket
              .send(axum::extract::ws::Message::Text(
                signer.public_key.into(),
              ))
              .await;
          })
        },
      ),
    )
    .layer(auth);
  Router::new().nest("/read", read).nest("/ws", ws)
}

/// The headers of a signed request.
#[derive(Clone)]
struct Signed {
  public_key: String,
  /// `X-API-PQ-PUBLIC-KEY`: `None` for a request signed with the
  /// Ed25519 key alone.
  post_quantum_public_key: Option<String>,
  host: String,
  timestamp: i64,
  nonce: String,
  signature: String,
}

impl Signed {
  /// The request's signature headers, as http header lines.
  fn header_lines(&self) -> String {
    let post_quantum = self
      .post_quantum_public_key
      .as_ref()
      .map(|key| format!("x-api-pq-public-key: {key}\r\n"))
      .unwrap_or_default();
    format!(
      "x-api-public-key: {}\r\n{post_quantum}x-api-host: {}\r\n\
      x-api-timestamp: {}\r\nx-api-nonce: {}\r\n\
      x-api-signature: {}\r\n",
      self.public_key,
      self.host,
      self.timestamp,
      self.nonce,
      self.signature
    )
  }
}

/// `method path` with `body`, signed now by `keys` for the server at
/// `host`, with both keys, as cicada_client signs.
fn sign(
  keys: &EncodedKeyPair,
  host: &str,
  method: &Method,
  path: &str,
  body: &[u8],
) -> Signed {
  sign_at(
    keys,
    host,
    method,
    path,
    body,
    now_millis(),
    mogh_auth_server::rand::random_string(32),
  )
}

/// [sign] at `timestamp` with `nonce`: the same request signed again.
fn sign_at(
  keys: &EncodedKeyPair,
  host: &str,
  method: &Method,
  path: &str,
  body: &[u8],
  timestamp: i64,
  nonce: String,
) -> Signed {
  let signed = mogh_auth_client::signature::sign_request_hybrid(
    keys,
    &SignedRequest {
      host,
      method: method.as_str(),
      path_and_query: path,
      timestamp,
      nonce: &nonce,
      body,
    },
  )
  .unwrap();
  Signed {
    public_key: signed.public_key,
    post_quantum_public_key: Some(signed.post_quantum_public_key),
    host: host.to_string(),
    timestamp,
    signature: signed.signature,
    nonce,
  }
}

/// [sign] with the Ed25519 key alone, as a client signs which can't
/// make the post-quantum signature.
fn sign_ed25519(
  keys: &EncodedKeyPair,
  host: &str,
  method: &Method,
  path: &str,
  body: &[u8],
) -> Signed {
  let timestamp = now_millis();
  let nonce = mogh_auth_server::rand::random_string(32);
  let message = SignedRequest {
    host,
    method: method.as_str(),
    path_and_query: path,
    timestamp,
    nonce: &nonce,
    body,
  }
  .message();
  Signed {
    public_key: keys.public.as_str().to_string(),
    post_quantum_public_key: None,
    host: host.to_string(),
    timestamp,
    signature: mogh_pki::signature::sign(
      &keys.private,
      message.as_bytes(),
    )
    .unwrap(),
    nonce,
  }
}

/// The fingerprint of the ML-DSA-65 key of `keys`, as a request
/// signed with it proves it.
fn fingerprint(keys: &EncodedKeyPair) -> String {
  keys
    .hybrid_public_key(PkiKind::Signature)
    .unwrap()
    .post_quantum
    .unwrap()
    .into_inner()
}

/// `signature` with its ML-DSA-65 half (past the 64 bytes of the
/// Ed25519 one) taken from `other`.
fn with_post_quantum_half_of(signature: &str, other: &str) -> String {
  use data_encoding::BASE64;
  let mut bytes = BASE64.decode(signature.as_bytes()).unwrap();
  let other = BASE64.decode(other.as_bytes()).unwrap();
  bytes.truncate(64);
  bytes.extend_from_slice(&other[64..]);
  BASE64.encode(&bytes)
}

fn now_millis() -> i64 {
  std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .unwrap()
    .as_millis() as i64
}

#[tokio::test(flavor = "multi_thread")]
async fn device_signatures_verify_end_to_end() {
  let addr = serve().await;
  let host = addr.to_string();
  let device = EncodedKeyPair::generate(PkiKind::Signature).unwrap();

  // ==== the client's signed POST ====

  let state = CicadaClient::builder(
    format!("http://{addr}"),
    ClientType::Device,
    &device.private,
  )
  .build()
  .unwrap()
  .get_client_state()
  .await;
  match state {
    CicadaClientState::Ok => {}
    CicadaClientState::OtherError(e) => panic!("{e:#}"),
    _ => panic!("the signed request must authenticate"),
  }
  let (signer, body) = SEEN.lock().unwrap().take().unwrap();
  // Signed with both keys.
  assert_eq!(
    signer,
    SignedBy::new(device.public.as_str(), Some(fingerprint(&device)))
  );
  let body: serde_json::Value =
    serde_json::from_slice(&body).unwrap();
  assert_eq!(body["type"], "GetVersion");

  // ==== the signature binds the body and the host ====

  let http = reqwest::Client::new();
  let post = |signed: Signed, body: &'static str| {
    let mut request = http
      .post(format!("http://{addr}/read"))
      .header("x-api-type", "Device")
      .header("x-api-public-key", signed.public_key);
    if let Some(key) = signed.post_quantum_public_key {
      request = request.header("x-api-pq-public-key", key);
    }
    request
      .header("x-api-host", signed.host)
      .header("x-api-timestamp", signed.timestamp)
      .header("x-api-nonce", signed.nonce)
      .header("x-api-signature", signed.signature)
      .header("content-type", "application/json")
      .body(body)
      .send()
  };
  let body = r#"{"type":"GetVersion","params":{}}"#;
  let signed_for = |host: &str| {
    sign(&device, host, &Method::POST, "/read", body.as_bytes())
  };
  // As signed: accepted.
  let res = post(signed_for(&host), body).await.unwrap();
  assert_eq!(res.status(), StatusCode::OK);
  // Signed with the Ed25519 key alone: the signature verifies, the
  // handler sees no post-quantum key (Core's auth decides whether
  // the key takes it).
  let res = post(
    sign_ed25519(
      &device,
      &host,
      &Method::POST,
      "/read",
      body.as_bytes(),
    ),
    body,
  )
  .await
  .unwrap();
  assert_eq!(res.status(), StatusCode::OK);
  let (signer, _) = SEEN.lock().unwrap().take().unwrap();
  assert_eq!(signer, SignedBy::ed25519(device.public.as_str()));
  // An ML-DSA-65 half which doesn't verify: refused.
  let tampered = {
    let signed = signed_for(&host);
    let other = signed_for(&host);
    Signed {
      signature: with_post_quantum_half_of(
        &signed.signature,
        &other.signature,
      ),
      ..signed
    }
  };
  let res = post(tampered, body).await.unwrap();
  assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
  // The header with the ML-DSA-65 key lost on its way (a proxy which
  // drops it): refused, in the words devices know it by.
  let res = post(
    Signed {
      post_quantum_public_key: None,
      ..signed_for(&host)
    },
    body,
  )
  .await
  .unwrap();
  assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
  let answer = res.text().await.unwrap();
  assert!(
    answer.contains(cicada_client::HYBRID_SIGNATURE_WITHOUT_KEY),
    "{answer}"
  );
  // The ML-DSA-65 key of another key pair, which signs its half
  // itself: refused too, the post-quantum key is covered by the
  // Ed25519 signature.
  let other = EncodedKeyPair::generate(PkiKind::Signature).unwrap();
  let res = post(
    Signed {
      post_quantum_public_key: signed_for(&host)
        .post_quantum_public_key
        .map(|_| {
          sign(&other, &host, &Method::POST, "/read", body.as_bytes())
            .post_quantum_public_key
            .unwrap()
        }),
      ..signed_for(&host)
    },
    body,
  )
  .await
  .unwrap();
  assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
  // Another body under the same signature: refused.
  let res = post(
    signed_for(&host),
    r#"{"type":"GetVersion","params":{"x":1}}"#,
  )
  .await
  .unwrap();
  assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
  // Signed for another server (a request captured there, where the
  // same key is registered): refused, saying who it is for.
  let res = post(signed_for("cicada.other.example.com"), body)
    .await
    .unwrap();
  assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
  let answer = res.text().await.unwrap();
  assert!(
    answer.contains(cicada_client::SIGNED_FOR_ANOTHER_HOST)
      && answer.contains("cicada.other.example.com"),
    "{answer}"
  );
  // Saying it is for this server doesn't make it so.
  let res = post(
    Signed {
      host: host.clone(),
      ..signed_for("cicada.other.example.com")
    },
    body,
  )
  .await
  .unwrap();
  assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
  assert!(
    res
      .text()
      .await
      .unwrap()
      .contains("Invalid client credentials")
  );
  // A signature and a timestamp without the other headers: refused.
  let signed = signed_for(&host);
  let res = http
    .post(format!("http://{addr}/read"))
    .header("x-api-type", "Device")
    .header("x-api-timestamp", signed.timestamp)
    .header("x-api-signature", signed.signature)
    .header("content-type", "application/json")
    .body(body)
    .send()
    .await
    .unwrap();
  assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
  // An X25519 key is no key a request is signed with: refused as
  // that, not as a signature which doesn't verify.
  let res = post(
    Signed {
      public_key: EncodedKeyPair::generate(PkiKind::Mutual)
        .unwrap()
        .public
        .into_inner(),
      ..signed_for(&host)
    },
    body,
  )
  .await
  .unwrap();
  assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
  let answer = res.text().await.unwrap();
  assert!(
    answer.contains("X-API-PUBLIC-KEY is not an Ed25519 public key"),
    "{answer}"
  );

  // ==== the websocket upgrade ====

  let upgrade = |signed: Signed| async move {
    let mut stream =
      tokio::net::TcpStream::connect(addr).await.unwrap();
    let request = format!(
      "GET /ws HTTP/1.1\r\nHost: {addr}\r\nConnection: Upgrade\r\n\
      Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
      Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
      x-api-type: Device\r\n{}\r\n",
      signed.header_lines()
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

  let (mut stream, head, mut rest) =
    upgrade(sign(&device, &host, &Method::GET, "/ws", b"")).await;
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

  // An upgrade signed as a POST of the same path: refused before any
  // switch.
  let (_, head, _) =
    upgrade(sign(&device, &host, &Method::POST, "/ws", b"")).await;
  assert!(head.starts_with("HTTP/1.1 401"), "{head}");
}

/// Devices tell the refusals of a post-quantum key from a key that
/// Core does not know by their texts. The constants of `cicada_client`
/// are the texts of the auth server.
#[test]
fn devices_know_the_refusals_of_a_post_quantum_key() {
  use mogh_auth_client::config::PostQuantumSignatures::{
    Enrolled, Required,
  };
  use mogh_auth_server::middleware::{self, check_post_quantum_pin};
  assert_eq!(
    cicada_client::POST_QUANTUM_KEY_NOT_REGISTERED,
    middleware::POST_QUANTUM_KEY_NOT_REGISTERED
  );
  for (policy, pinned, proved, text) in [
    (
      Enrolled,
      Some("own"),
      Some("other"),
      cicada_client::SIGNED_WITH_ANOTHER_POST_QUANTUM_KEY,
    ),
    (
      Required,
      None,
      Some("own"),
      cicada_client::POST_QUANTUM_KEY_NOT_REGISTERED,
    ),
    (
      Enrolled,
      Some("own"),
      None,
      cicada_client::POST_QUANTUM_SIGNATURE_REQUIRED,
    ),
    (
      Required,
      None,
      None,
      cicada_client::POST_QUANTUM_SIGNATURE_REQUIRED,
    ),
  ] {
    let refused =
      check_post_quantum_pin(policy, pinned, proved).unwrap_err();
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    let refused = format!("{:#}", refused.error);
    assert!(refused.starts_with(text), "{refused}");
  }
}

/// A signed `POST /read` over its own connection, its body sent
/// `body_delay` after the headers. The response's status line, and
/// when it came.
async fn post_with_delayed_body(
  addr: SocketAddr,
  signed: &Signed,
  body: &'static str,
  body_delay: std::time::Duration,
) -> (String, std::time::Instant) {
  let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
  let (mut read, mut write) = stream.into_split();
  let head = format!(
    "POST /read HTTP/1.1\r\nHost: {addr}\r\nx-api-type: Device\r\n\
    {}content-type: application/json\r\ncontent-length: {}\r\n\
    connection: close\r\n\r\n",
    signed.header_lines(),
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

/// A request is accepted once: the copy and the request signed anew
/// (the same Ed25519 half with another ML-DSA-65 half, a signature
/// which verifies and was never sent) are refused.
///
/// The late body bypass: the auth server checks the timestamp when
/// the headers arrive and reads the body after, the replay check
/// runs once it did. A replay whose headers come right away but
/// whose body is held back past the tolerance plus a second (when
/// the cache used to forget the original) is refused all the same.
/// A fresh request with a slow body still passes within the
/// window, and one whose body is still arriving at the auth server's
/// body timeout is refused (408) then, not waited for.
#[tokio::test(flavor = "multi_thread")]
async fn replays_with_late_bodies_are_refused() {
  use std::time::{Duration, Instant};
  let addr = serve().await;
  let host = addr.to_string();
  let device = EncodedKeyPair::generate(PkiKind::Signature).unwrap();
  let body = r#"{"type":"GetVersion","params":{}}"#;
  let signed_now =
    || sign(&device, &host, &Method::POST, "/read", body.as_bytes());
  let post = |signed: Signed, delay_ms: u64| async move {
    post_with_delayed_body(
      addr,
      &signed,
      body,
      Duration::from_millis(delay_ms),
    )
    .await
  };

  let original = signed_now();
  let (status, _) = post(original.clone(), 0).await;
  assert!(status.contains(" 200 "), "{status}");
  let (status, _) = post(original.clone(), 0).await;
  assert!(status.contains(" 401 "), "{status}");
  // The same request signed anew: an Ed25519 signature is the same
  // every time, an ML-DSA-65 signature is new every time. So this is
  // the original's Ed25519 half with another ML-DSA-65 half: a
  // signature which verifies and was never sent, of the request seen.
  // Refused all the same: the replay check keys on the request
  // (`replay_key`), not on its signature.
  let resigned = sign_at(
    &device,
    &host,
    &Method::POST,
    "/read",
    body.as_bytes(),
    original.timestamp,
    original.nonce.clone(),
  );
  assert_ne!(resigned.signature, original.signature);
  assert_eq!(
    with_post_quantum_half_of(
      &original.signature,
      &resigned.signature
    ),
    resigned.signature,
  );
  mogh_auth_client::signature::verify_request_signature(
    &SignedRequest {
      host: &host,
      method: "POST",
      path_and_query: "/read",
      timestamp: resigned.timestamp,
      nonce: &resigned.nonce,
      body: body.as_bytes(),
    },
    &resigned.public_key,
    resigned.post_quantum_public_key.as_deref(),
    &resigned.signature,
  )
  .unwrap();
  let (status, _) = post(resigned, 0).await;
  assert!(status.contains(" 401 "), "{status}");

  let slow = signed_now();
  let late = signed_now();
  // Every request has its own nonce, so the same request signed
  // again is not a replay of the first.
  assert_ne!(slow.signature, late.signature);
  let started = Instant::now();
  let (replay, slow, late) = tokio::join!(
    // Headers now, within the tolerance; the body 2.1 s after the
    // timestamp, past the tolerance plus a second.
    post(original, 2_100),
    // Past the 1 s tolerance, within the 3 s body wait.
    post(slow, 1_500),
    // Beyond it.
    post(late, 4_500),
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
