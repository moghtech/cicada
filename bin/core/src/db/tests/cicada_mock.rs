//! A scripted stand-in for another Cicada Core: the remote side of
//! the Cicada provider kinds, for the client's unit tests
//! (`clients::cicada`) and the handler suites whose probe must
//! reach a remote that is not this Core (the in-process remote of
//! `cicada_remote_suite` is this Core, which the probe refuses).
//!
//! It speaks the wire contract the client relies on: api key
//! exchange at `POST /write/CreateApiToken` (and `RevokeApiToken`),
//! and `/read/{Variant}` / `GET /user` authenticated by an api token
//! or a request signature, verified like Core does (the Ed25519
//! signature over the signed request message, made for the mock's
//! host, each signature accepted once). Its key pair only
//! identifies it (`GET /public_key`, `GetCoreInfo`), as Core's does:
//! no client fetches it. Failures answer mogh `Serror` bodies, counted auth
//! failures with the rate limiter's "attempts remaining" marker.
//! A `/prefix` path prefix is stripped first, like a reverse proxy
//! in front of the remote. Every request is recorded, and answers
//! can be scripted per path ahead of the default behavior.

use std::{
  collections::HashSet,
  net::SocketAddr,
  sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
  },
  time::Duration,
};

use axum::{
  Json, Router,
  body::{Body, Bytes},
  extract::{Request, State},
  http::{HeaderMap, Method, StatusCode, header},
  response::{IntoResponse as _, Response},
};
use mogh_pki::{EncodedKeyPair, PkiKind, SpkiPublicKey};

/// The api key (and its secret) the mock mints tokens for.
pub(crate) const MOCK_API_KEY: &str = "K_mock_key_K";
pub(crate) const MOCK_API_SECRET: &str = "S_mock_secret_S";

/// The path prefix the mock strips (a reverse proxy's).
pub(crate) const MOCK_PREFIX: &str = "/prefix";

/// The rate limiter's counted failure suffix, as Core answers it.
const COUNTED: &str = " | You have 4 attempts remaining";

/// One request the mock received.
#[derive(Debug, Clone)]
pub(crate) struct Seen {
  pub method: Method,
  /// As served: [MOCK_PREFIX] stripped.
  pub path: String,
  /// Whether it came with [MOCK_PREFIX].
  pub prefixed: bool,
  pub headers: HeaderMap,
  pub body: Bytes,
  /// The public key a valid, unreplayed signature (for the mock's
  /// host, over the served path) authenticates.
  pub signer: Option<String>,
}

impl Seen {
  pub fn header(&self, name: &str) -> Option<&str> {
    self.headers.get(name).and_then(|value| value.to_str().ok())
  }
}

/// A scripted answer.
enum Scripted {
  Answer {
    status: StatusCode,
    headers: Vec<(String, String)>,
    body: String,
  },
  /// A chunked body without a content length.
  Stream {
    status: StatusCode,
    chunk: usize,
    chunks: usize,
  },
}

struct MockState {
  /// The host signed requests are accepted for: the one the mock
  /// listens on, as the client derives it from the endpoint.
  host: String,
  key: Mutex<EncodedKeyPair>,
  seen: Mutex<Vec<Seen>>,
  script: Mutex<Vec<(String, Scripted)>>,
  api_keys: Mutex<Vec<(String, String)>>,
  tokens: Mutex<Vec<String>>,
  signatures: Mutex<HashSet<String>>,
  mints: AtomicUsize,
  mint_delay: Mutex<Duration>,
}

/// The mock, served on a loopback port until the process (or the
/// test runtime) ends.
pub(crate) struct MockCore {
  pub addr: SocketAddr,
  state: Arc<MockState>,
}

impl MockCore {
  pub async fn start() -> MockCore {
    let listener =
      tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(MockState {
      host: addr.to_string(),
      // As Core's: an X25519 pair, which only identifies it.
      key: Mutex::new(
        EncodedKeyPair::generate(PkiKind::Mutual).unwrap(),
      ),
      seen: Default::default(),
      script: Default::default(),
      api_keys: Mutex::new(vec![(
        String::from(MOCK_API_KEY),
        String::from(MOCK_API_SECRET),
      )]),
      tokens: Default::default(),
      signatures: Default::default(),
      mints: Default::default(),
      mint_delay: Default::default(),
    });
    let app =
      Router::new().fallback(handle).with_state(state.clone());
    tokio::spawn(async move {
      axum::serve(listener, app).await.unwrap();
    });
    MockCore { addr, state }
  }

  /// `http://127.0.0.1:{port}`.
  pub fn endpoint(&self) -> String {
    format!("http://{}", self.addr)
  }

  /// Identify as this key pair from now on (what `/public_key` and
  /// `GetCoreInfo` answer): a remote restarted with another key, or
  /// one which is this Core.
  pub fn set_key(&self, key: EncodedKeyPair) {
    *self.state.key.lock().unwrap() = key;
  }

  /// Every request so far, in arrival order.
  pub fn seen(&self) -> Vec<Seen> {
    self.state.seen.lock().unwrap().clone()
  }

  /// The requests so far to the (served) path.
  pub fn seen_at(&self, path: &str) -> Vec<Seen> {
    self
      .seen()
      .into_iter()
      .filter(|seen| seen.path == path)
      .collect()
  }

  /// Successful mints so far.
  pub fn mints(&self) -> usize {
    self.state.mints.load(Ordering::SeqCst)
  }

  /// The tokens minted so far and not revoked.
  pub fn tokens(&self) -> Vec<String> {
    self.state.tokens.lock().unwrap().clone()
  }

  /// Revoke every minted token (they then answer 401).
  pub fn revoke_tokens(&self) {
    self.state.tokens.lock().unwrap().clear();
  }

  /// Hold every mint this long before answering.
  pub fn set_mint_delay(&self, delay: Duration) {
    *self.state.mint_delay.lock().unwrap() = delay;
  }

  /// Accept another api key (and its secret) for minting.
  pub fn add_api_key(&self, key: &str, secret: &str) {
    self
      .state
      .api_keys
      .lock()
      .unwrap()
      .push((String::from(key), String::from(secret)));
  }

  /// Answer the next request to the (served) path with this,
  /// whatever its credential.
  pub fn script(&self, path: &str, status: StatusCode, body: &str) {
    self.script_with_headers(path, status, &[], body);
  }

  pub fn script_with_headers(
    &self,
    path: &str,
    status: StatusCode,
    headers: &[(&str, &str)],
    body: &str,
  ) {
    self.state.script.lock().unwrap().push((
      String::from(path),
      Scripted::Answer {
        status,
        headers: headers
          .iter()
          .map(|(name, value)| {
            (String::from(*name), String::from(*value))
          })
          .collect(),
        body: String::from(body),
      },
    ));
  }

  /// Answer the next request to the path with a mogh `Serror`.
  pub fn script_error(
    &self,
    path: &str,
    status: StatusCode,
    message: &str,
  ) {
    self.script(path, status, &serror(message).to_string());
  }

  /// Answer the next request to the path with a redirect.
  pub fn script_redirect(&self, path: &str, location: &str) {
    self.script_with_headers(
      path,
      StatusCode::FOUND,
      &[("location", location)],
      "",
    );
  }

  /// Answer the next request to the path with `chunks` chunks of
  /// `chunk` bytes, streamed without a content length.
  pub fn script_stream(
    &self,
    path: &str,
    chunk: usize,
    chunks: usize,
  ) {
    self.script_stream_status(path, StatusCode::OK, chunk, chunks);
  }

  /// [MockCore::script_stream], answered with `status`.
  pub fn script_stream_status(
    &self,
    path: &str,
    status: StatusCode,
    chunk: usize,
    chunks: usize,
  ) {
    self.state.script.lock().unwrap().push((
      String::from(path),
      Scripted::Stream {
        status,
        chunk,
        chunks,
      },
    ));
  }
}

/// A mogh `Serror` body.
pub(crate) fn serror(message: &str) -> serde_json::Value {
  serde_json::json!({ "error": message, "trace": [] })
}

fn error_response(status: StatusCode, message: &str) -> Response {
  (status, Json(serror(message))).into_response()
}

fn now_ms() -> i64 {
  chrono::Utc::now().timestamp_millis()
}

/// The signer of a request signed for the mock's host over the
/// served path, once per signature (Core's replay cache).
fn verify(
  state: &MockState,
  method: &Method,
  path: &str,
  headers: &HeaderMap,
  body: &[u8],
) -> Option<String> {
  let header = |name: &str| {
    headers.get(name).and_then(|value| value.to_str().ok())
  };
  let signature = header(cicada_client::API_SIGNATURE_HEADER)?;
  let timestamp = header(cicada_client::API_TIMESTAMP_HEADER)?
    .parse::<i64>()
    .ok()?;
  if (now_ms() - timestamp).abs() > 10_000 {
    return None;
  }
  let signer = SpkiPublicKey::from_maybe_pem(
    PkiKind::Signature,
    header(cicada_client::API_PUBLIC_KEY_HEADER)?,
  )
  .ok()?;
  // As Core: the host the request names, when it is the mock's own.
  if header(cicada_client::API_HOST_HEADER)? != state.host {
    return None;
  }
  let message = cicada_client::SignedRequest {
    host: &state.host,
    method: method.as_str(),
    path_and_query: path,
    timestamp,
    nonce: header(cicada_client::API_NONCE_HEADER)?,
    body,
  }
  .message();
  mogh_pki::signature::verify(&signer, message.as_bytes(), signature)
    .ok()?;
  state
    .signatures
    .lock()
    .unwrap()
    .insert(signature.to_string())
    .then(|| signer.into_inner())
}

async fn handle(
  State(state): State<Arc<MockState>>,
  request: Request,
) -> Response {
  let (parts, body) = request.into_parts();
  let body = axum::body::to_bytes(body, usize::MAX)
    .await
    .unwrap_or_default();
  let raw = parts.uri.path().to_string();
  let (path, prefixed) = match raw.strip_prefix(MOCK_PREFIX) {
    Some(rest) if rest.starts_with('/') => (rest.to_string(), true),
    _ => (raw, false),
  };
  let signer =
    verify(&state, &parts.method, &path, &parts.headers, &body);
  state.seen.lock().unwrap().push(Seen {
    method: parts.method.clone(),
    path: path.clone(),
    prefixed,
    headers: parts.headers.clone(),
    body: body.clone(),
    signer: signer.clone(),
  });

  let scripted = {
    let mut script = state.script.lock().unwrap();
    script
      .iter()
      .position(|(at, _)| *at == path)
      .map(|index| script.remove(index).1)
  };
  match scripted {
    Some(Scripted::Answer {
      status,
      headers,
      body,
    }) => {
      let mut response = Response::builder().status(status);
      if !body.is_empty() {
        response =
          response.header(header::CONTENT_TYPE, "application/json");
      }
      for (name, value) in headers {
        response = response.header(name, value);
      }
      return response.body(Body::from(body)).unwrap();
    }
    Some(Scripted::Stream {
      status,
      chunk,
      chunks,
    }) => {
      let stream = futures_util::stream::iter(
        (0..chunks)
          .map(move |_| Ok::<_, std::io::Error>(vec![b'x'; chunk])),
      );
      return Response::builder()
        .status(status)
        .body(Body::from_stream(stream))
        .unwrap();
    }
    None => {}
  }

  let token = parts
    .headers
    .get("x-api-token")
    .and_then(|value| value.to_str().ok())
    .map(str::to_string);
  match (&parts.method, path.as_str()) {
    (&Method::GET, "/public_key") => state
      .key
      .lock()
      .unwrap()
      .public
      .as_str()
      .to_string()
      .into_response(),
    (&Method::POST, "/write/CreateApiToken") => {
      let header = |name: &str| {
        parts
          .headers
          .get(name)
          .and_then(|value| value.to_str().ok())
          .unwrap_or_default()
          .to_string()
      };
      let pair = (header("x-api-key"), header("x-api-secret"));
      if !state.api_keys.lock().unwrap().contains(&pair) {
        return error_response(
          StatusCode::UNAUTHORIZED,
          &format!("Invalid api key or secret{COUNTED}"),
        );
      }
      let delay = *state.mint_delay.lock().unwrap();
      tokio::time::sleep(delay).await;
      let n = state.mints.fetch_add(1, Ordering::SeqCst) + 1;
      let token = format!("T_mock{n}_T");
      state.tokens.lock().unwrap().push(token.clone());
      Json(serde_json::json!({ "token": token })).into_response()
    }
    (&Method::POST, "/write/RevokeApiToken") => {
      if let Some(token) = &token {
        state.tokens.lock().unwrap().retain(|t| t != token);
      }
      Json(serde_json::json!({})).into_response()
    }
    (method, path) => {
      let authenticated = match &token {
        Some(token) => state.tokens.lock().unwrap().contains(token),
        None => signer.is_some(),
      };
      if !authenticated {
        // Token failures are not counted by Core's limiter, signed
        // (and missing) credentials are.
        return match token {
          Some(_) => error_response(
            StatusCode::UNAUTHORIZED,
            "Invalid api token",
          ),
          None => error_response(
            StatusCode::UNAUTHORIZED,
            &format!("Invalid signature{COUNTED}"),
          ),
        };
      }
      match (method, path) {
        (&Method::POST, "/read/GetCoreInfo") => {
          let public_key =
            state.key.lock().unwrap().public.as_str().to_string();
          Json(serde_json::json!({
            "title": "mock",
            "public_key": public_key,
          }))
          .into_response()
        }
        (&Method::GET, "/user") => Json(serde_json::json!({
          "username": "mock-user",
          "admin": false,
          "super_admin": false,
        }))
        .into_response(),
        (&Method::POST, "/read/GetEnvironmentSecrets") => {
          Json(serde_json::json!([{ "name": "A", "value": "1" }]))
            .into_response()
        }
        (&Method::POST, "/read/GetEnvironmentsFingerprint") => {
          Json(serde_json::json!({
            "fingerprint": "mock-fingerprint",
            "volatile": false,
          }))
          .into_response()
        }
        _ => error_response(StatusCode::NOT_FOUND, "Unknown request"),
      }
    }
  }
}
