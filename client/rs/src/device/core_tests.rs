//! The device runtime against a Core which authenticates the way
//! Core does: the real auth middleware
//! (`mogh_auth_server::middleware::authenticate_request`) in front
//! of a stand-in for Core's handlers, with the auth rate limiter of
//! Core's defaults (five refusals in fifteen seconds per ip).
//!
//! What a device sends, and what it is answered, is logged per
//! request: the tests assert on exactly which requests a device
//! makes to regain access, since each refused one counts against
//! its ip.
//!
//! The auth server is configured per type (`AuthImpl::new`), so each
//! test has a [World] of its own by number.
//!
//! Its credentials are enrolled with their post-quantum key as Core's
//! are (`signed_request_post_quantum_signatures = "enrolled"`):
//! registered with their fingerprint (`<public key>.<fingerprint>`),
//! or by their first request signed with both keys, and refused from
//! then on the requests not signed with that key.
//!
//! Core makes each recovery key with its fingerprint
//! ([made_recovery_key]). Because of this, no request enrolls a
//! recovery key.

use std::{
  collections::{HashMap, VecDeque},
  net::{IpAddr, SocketAddr},
  sync::{Arc, LazyLock, Mutex, OnceLock},
  time::Duration,
};

use axum::{
  Extension, Router,
  body::Bytes,
  extract::{
    Request,
    ws::{Message, WebSocketUpgrade},
  },
  http::{HeaderValue, StatusCode},
  middleware::Next,
  response::{IntoResponse as _, Response},
  routing::{get, post},
};
use mogh_auth_client::config::PostQuantumSignatures;
use mogh_auth_server::{
  AuthImpl, DynFuture, RequestAuthentication,
  middleware::{authenticate_request, check_post_quantum_pin},
  provider::jwt::JwtProvider,
  user::BoxAuthUser,
};
use mogh_error::{AddStatusCodeError as _, anyhow::anyhow};
use mogh_pki::{EncodedKeyPair, PkiKind};
use mogh_rate_limit::RateLimiter;

use super::{
  Device, DeviceConfig, Shutdown,
  access::{
    BeingAsked, Denied, MayHaveGoneThrough, Stands, unanswered,
  },
  testing::{generate, sibling, temp_key_path},
};
use crate::{
  API_PQ_PUBLIC_KEY_HEADER, API_TIMESTAMP_HEADER, API_TYPE_HEADER,
  HYBRID_SIGNATURE_WITHOUT_KEY, POST_QUANTUM_KEY_NOT_REGISTERED,
  SIGNED_WITH_ANOTHER_POST_QUANTUM_KEY,
  api::{
    read::{GetEnvironmentsFingerprint, GetVersion},
    ws::{
      CoreWsFrame, DeviceWsFrame, MountInfo, MountKind, WS_PROTOCOL,
      WsWelcome,
    },
  },
  entities::device::{
    DEVICE_DISABLED, DEVICE_KEY_EXPIRED, DeviceId, DevicePublicKey,
    DeviceRecord,
  },
};

const RECOVERY_KEY: &str = "R_0123456789012345678901234567_R";
const ONBOARDING_KEY: &str = "O_0123456789012345678901234567_O";

/// A public key as a request registers it (`<public key>`, or
/// `<public key>.<fingerprint>`), split as Core stores it.
fn registered(given: &str) -> (String, Option<String>) {
  let key =
    mogh_pki::pq::HybridPublicKey::parse(PkiKind::Signature, given)
      .unwrap();
  (
    key.public_key.into_inner(),
    key
      .post_quantum
      .map(mogh_pki::pq::PqFingerprint::into_inner),
  )
}

/// The fingerprint of the ML-DSA-65 key of the device's live key.
fn live_fingerprint(device: &Device) -> String {
  device
    .keys()
    .load()
    .hybrid_public_key(PkiKind::Signature)
    .unwrap()
    .post_quantum
    .unwrap()
    .into_inner()
}

/// The public key of a raw key (a recovery or onboarding key).
fn public_key(private_key: &str) -> String {
  EncodedKeyPair::from_private_key(PkiKind::Signature, private_key)
    .unwrap()
    .public
    .into_inner()
}

/// The public key of a raw key with its fingerprint.
fn hybrid_public_key(private_key: &str) -> String {
  crate::hybrid_public_key(
    &EncodedKeyPair::from_private_key(
      PkiKind::Signature,
      private_key,
    )
    .unwrap(),
  )
  .unwrap()
}

/// A recovery key as Core keeps it: the public key, and the
/// fingerprint of its ML-DSA-65 key. Core makes each recovery key
/// with the two (`recovery_keys.post_quantum` is `NOT NULL`).
struct RecoveryKey {
  public_key: String,
  post_quantum: String,
}

/// The recovery key of `private_key` as Core makes it
/// (`CreateRecoveryKey`): with its fingerprint.
fn made_recovery_key(private_key: &str) -> RecoveryKey {
  let (public_key, post_quantum) =
    registered(&hybrid_public_key(private_key));
  RecoveryKey {
    public_key,
    post_quantum: post_quantum.unwrap(),
  }
}

/// One Core, for one test.
struct World {
  /// The origins Core is configured with (`extra_hosts`).
  hosts: OnceLock<Vec<String>>,
  /// Core's default: auth_rate_limit_max_attempts = 5,
  /// auth_rate_limit_window_seconds = 15.
  limiter: Arc<RateLimiter>,
  state: Mutex<State>,
}

#[derive(Default)]
struct State {
  /// The public keys of the one device Core knows.
  device_keys: Vec<String>,
  /// The fingerprints the device keys and the onboarding key are
  /// enrolled with, by public key.
  post_quantum: HashMap<String, String>,
  /// Core accepts only keys that it has with their post-quantum key
  /// (`signed_request_post_quantum_signatures = "required"`).
  post_quantum_required: bool,
  /// What is in front of Core removes the header with the
  /// post-quantum key of a request.
  drops_post_quantum_key: bool,
  /// The recovery key of the device, until a recovery uses it.
  recovery_key: Option<RecoveryKey>,
  /// The public key of an onboarding key.
  onboarding_key: Option<String>,
  /// The platform token an onboarding key bound to a trusted
  /// issuer rule accepts, as Core would verify it.
  onboarding_token: Option<String>,
  /// Core's clock is this far from the device's.
  clock_offset_ms: i64,
  /// The websocket upgrade is refused (401) before it is looked at,
  /// saying this (nothing, for an empty one).
  refuse_upgrade: Option<&'static str>,
  /// The next websocket upgrade alone is refused (401), saying this.
  refuse_next_upgrade: Option<&'static str>,
  /// The device's keys are past its max age.
  keys_expired: bool,
  /// This key of the device is past its max age.
  expired_key: Option<String>,
  /// The device is disabled.
  disabled: bool,
  /// The device's keys expire this many seconds after they are
  /// added (its `key_max_age_secs`), and the live one in this many:
  /// what GetDevicePublicKeyInfo answers. Never, when unset.
  key_lifetime: Option<(i64, i64)>,
  /// What is in front of Core answers the next requests itself, one
  /// entry each: with the status, or not (`None`).
  script: VecDeque<Option<StatusCode>>,
  /// The answer to the next request of this type which Core takes
  /// is lost on its way (a `502` in its place): what Core did, it
  /// did.
  lose_answer_to: Option<&'static str>,
  /// `{client type} {request} {status}` of every request.
  log: Vec<String>,
  /// Core is one from before Hellos were acknowledged: its Welcome
  /// says nothing of them.
  old_core: bool,
  /// The next repeat Hellos are lost on their way (no
  /// acknowledgment comes back).
  lose_hellos: usize,
  /// `Hello {seq} {mounts}` of every repeat Hello the websocket got.
  hellos: Vec<String>,
}

const WORLDS: usize = 76;

static WORLD: LazyLock<Vec<World>> = LazyLock::new(|| {
  (0..WORLDS)
    .map(|_| World {
      hosts: OnceLock::new(),
      limiter: RateLimiter::new(false, 5, Duration::from_secs(15)),
      state: Mutex::default(),
    })
    .collect()
});

fn state<const N: usize>() -> std::sync::MutexGuard<'static, State> {
  WORLD[N].state.lock().unwrap()
}

/// The requests Core answered since the last call.
fn requests<const N: usize>() -> Vec<String> {
  std::mem::take(&mut state::<N>().log)
}

/// Who a request is from, once authenticated.
#[derive(Clone)]
enum Who {
  Device(String),
  RecoveryKey,
  OnboardingKey,
}

struct Core<const N: usize>;

impl<const N: usize> AuthImpl for Core<N> {
  fn new() -> Self {
    Core
  }

  fn host(&self) -> &str {
    "https://cicada.example.com"
  }

  fn extra_hosts(&self) -> &[String] {
    WORLD[N].hosts.get().map(Vec::as_slice).unwrap_or(&[])
  }

  fn signing_keys_enabled(&self) -> bool {
    true
  }

  fn general_rate_limiter(&self) -> &RateLimiter {
    &WORLD[N].limiter
  }

  fn get_user(
    &self,
    _user_id: String,
  ) -> DynFuture<mogh_error::Result<BoxAuthUser>> {
    Box::pin(async { Err(anyhow!("No users here").into()) })
  }

  /// As Core does: the signer is looked up as the credential its
  /// `X-API-TYPE` names, and one it doesn't know is a 401.
  fn handle_request_authentication(
    &self,
    auth: RequestAuthentication,
    _ip: IpAddr,
    _require_user_enabled: bool,
    mut req: Request,
  ) -> DynFuture<mogh_error::Result<Request>> {
    Box::pin(async move {
      let invalid = || {
        anyhow!("Invalid client credentials")
          .status_code(StatusCode::UNAUTHORIZED)
      };
      let client_type = req
        .headers()
        .get(API_TYPE_HEADER)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string();
      let signer = match auth {
        RequestAuthentication::PublicKey(signer) => signer,
        // A platform token presented for onboarding, as Core takes
        // one: the onboarding key bound to the rule accepting it.
        RequestAuthentication::Jwt(token)
          if client_type == "OnboardingKey" =>
        {
          if state::<N>().onboarding_token.as_deref()
            != Some(token.as_str())
          {
            return Err(invalid());
          }
          req.extensions_mut().insert(Who::OnboardingKey);
          return Ok(req);
        }
        _ => return Err(invalid()),
      };
      let who = {
        let mut state = state::<N>();
        let known = match client_type.as_str() {
          "Device" => state.device_keys.contains(&signer.public_key),
          "RecoveryKey" => state
            .recovery_key
            .as_ref()
            .is_some_and(|key| key.public_key == signer.public_key),
          "OnboardingKey" => {
            state.onboarding_key.as_ref() == Some(&signer.public_key)
          }
          _ => false,
        };
        if !known {
          return Err(invalid());
        }
        // The post-quantum key first, as Core checks it. A recovery
        // key has the fingerprint Core made it with, so its request
        // enrolls nothing (Core's `post_quantum::check_enrolled`).
        let policy = match state.post_quantum_required {
          true => PostQuantumSignatures::Required,
          false => PostQuantumSignatures::Enrolled,
        };
        let pinned = match (client_type.as_str(), &state.recovery_key)
        {
          ("RecoveryKey", Some(key)) => {
            Some(key.post_quantum.clone())
          }
          _ => state.post_quantum.get(&signer.public_key).cloned(),
        };
        if let Some(fingerprint) = check_post_quantum_pin(
          policy,
          pinned.as_deref(),
          signer.post_quantum.as_deref(),
        )? {
          state
            .post_quantum
            .insert(signer.public_key.clone(), fingerprint);
        }
        let signer = signer.public_key;
        match client_type.as_str() {
          "Device" if state.device_keys.contains(&signer) => {
            if state.disabled {
              return Err(
                anyhow!(DEVICE_DISABLED)
                  .status_code(StatusCode::FORBIDDEN),
              );
            }
            if state.keys_expired
              || state.expired_key.as_ref() == Some(&signer)
            {
              return Err(
                anyhow!("{DEVICE_KEY_EXPIRED}: recover the device")
                  .status_code(StatusCode::FORBIDDEN),
              );
            }
            Who::Device(signer)
          }
          "RecoveryKey"
            if state
              .recovery_key
              .as_ref()
              .is_some_and(|key| key.public_key == signer) =>
          {
            Who::RecoveryKey
          }
          "OnboardingKey"
            if state.onboarding_key.as_ref() == Some(&signer) =>
          {
            Who::OnboardingKey
          }
          _ => return Err(invalid()),
        }
      };
      req.extensions_mut().insert(who);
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
}

fn device_record(keys: &[String]) -> String {
  let now = chrono::Utc::now();
  serde_json::to_string(&DeviceRecord {
    id: DeviceId("dev_test".into()),
    name: "test-device".into(),
    public_keys: keys
      .iter()
      .map(|key| DevicePublicKey {
        public_key: key.clone(),
        post_quantum: None,
        created_at: now,
        expires_at: None,
      })
      .collect(),
    key_max_age_secs: 0,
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
    delete_after_disconnect_secs: 0,
  })
  .unwrap()
}

/// The stand-in for Core's `/read` and `/write`.
async fn handle<const N: usize>(
  Extension(who): Extension<Who>,
  body: Bytes,
) -> Response {
  let request: serde_json::Value =
    serde_json::from_slice(&body).unwrap_or_default();
  let param = |name: &str| {
    request["params"][name]
      .as_str()
      .unwrap_or_default()
      .to_string()
  };
  let mut state = state::<N>();
  let body = match (who, request["type"].as_str().unwrap_or_default())
  {
    (Who::RecoveryKey, "RecoverDevice") => {
      state.recovery_key = None;
      let (public_key, post_quantum) =
        registered(&param("public_key"));
      if let Some(post_quantum) = post_quantum {
        state.post_quantum.insert(public_key.clone(), post_quantum);
      }
      state.device_keys = vec![public_key];
      // The key's lifetime counts from here.
      state.keys_expired = false;
      device_record(&state.device_keys)
    }
    (Who::OnboardingKey, "CreateDevice") => {
      if !state.device_keys.is_empty() {
        return (StatusCode::CONFLICT, r#"{"error":"exists"}"#)
          .into_response();
      }
      let keys = request["params"]["public_keys"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|key| key.as_str().map(registered))
        .collect::<Vec<_>>();
      state.device_keys = Vec::new();
      for (public_key, post_quantum) in keys {
        if let Some(post_quantum) = post_quantum {
          state.post_quantum.insert(public_key.clone(), post_quantum);
        }
        state.device_keys.push(public_key);
      }
      device_record(&state.device_keys)
    }
    (Who::Device(_), "GetVersion") => {
      r#"{"version":"test"}"#.to_string()
    }
    (Who::Device(key), "GetDevicePublicKeyInfo") => {
      let (max_age, expires_in) = match state.key_lifetime {
        Some((max_age, expires_in)) => (max_age, Some(expires_in)),
        None => (0, None),
      };
      serde_json::json!({
        "public_key": key,
        "created_at": chrono::Utc::now(),
        "age_seconds": 1,
        "max_age_seconds": max_age,
        "expires_at": expires_in.map(|secs| {
          chrono::Utc::now() + chrono::Duration::seconds(secs)
        }),
        "expires_in_seconds": expires_in,
      })
      .to_string()
    }
    (Who::Device(key), "RetireOtherDevicePublicKeys") => {
      state.device_keys = vec![key];
      r#"{"retired":[]}"#.to_string()
    }
    (Who::Device(_), "AddDevicePublicKey") => {
      let (public_key, post_quantum) =
        registered(&param("public_key"));
      if let Some(post_quantum) = post_quantum {
        state.post_quantum.insert(public_key.clone(), post_quantum);
      }
      if !state.device_keys.contains(&public_key) {
        state.device_keys.push(public_key);
      }
      device_record(&state.device_keys)
    }
    // The run as Core records it: the report, with an id, the device
    // and a time.
    (Who::Device(_), "ReportHookRun") => {
      let mut record = request["params"].clone();
      record["id"] = "hookrun_test".into();
      record["device"] = "dev_test".into();
      record["created_at"] =
        serde_json::to_value(chrono::Utc::now()).unwrap();
      record.to_string()
    }
    _ => {
      return (StatusCode::FORBIDDEN, r#"{"error":"not allowed"}"#)
        .into_response();
    }
  };
  body.into_response()
}

/// The stand-in for Core's device websocket: answers the Hello with
/// a Welcome and holds the connection, acknowledging the repeat
/// Hellos with a Welcome carrying their `seq` as Core does (unless
/// it is an [State::old_core], or loses them).
async fn websocket<const N: usize>(
  Extension(who): Extension<Who>,
  upgrade: WebSocketUpgrade,
) -> Response {
  if !matches!(who, Who::Device(_)) {
    return StatusCode::FORBIDDEN.into_response();
  }
  upgrade.on_upgrade(|mut socket| async move {
    let Some(Ok(Message::Text(hello))) = socket.recv().await else {
      return;
    };
    let Ok(DeviceWsFrame::Hello(hello)) =
      serde_json::from_str(&hello)
    else {
      return;
    };
    let acknowledges = !state::<N>().old_core;
    let welcome = |hello_seq: Option<u64>| {
      let welcome = CoreWsFrame::Welcome(WsWelcome {
        protocol: WS_PROTOCOL,
        version: "test".into(),
        device_id: DeviceId("dev_test".into()),
        hello_seq: hello_seq.filter(|_| acknowledges),
      });
      Message::Text(serde_json::to_string(&welcome).unwrap().into())
    };
    if socket.send(welcome(hello.seq)).await.is_err() {
      return;
    }
    while let Some(Ok(message)) = socket.recv().await {
      let Message::Text(text) = message else {
        continue;
      };
      let Ok(DeviceWsFrame::Hello(hello)) =
        DeviceWsFrame::from_text(&text)
      else {
        continue;
      };
      let lost = {
        let mut state = state::<N>();
        state.hellos.push(format!(
          "Hello {} {}",
          hello.seq.unwrap_or_default(),
          hello.mounts.len()
        ));
        let lost = state.lose_hellos > 0;
        state.lose_hellos = state.lose_hellos.saturating_sub(1);
        lost
      };
      if !lost && socket.send(welcome(hello.seq)).await.is_err() {
        return;
      }
    }
  })
}

/// What sits in front of Core's auth for the tests: logs each
/// request with its answer, and plays the clock offset and the
/// refused upgrade of the [State].
async fn front<const N: usize>(req: Request, next: Next) -> Response {
  let client_type = req
    .headers()
    .get(API_TYPE_HEADER)
    .and_then(|value| value.to_str().ok())
    .unwrap_or_default()
    .to_string();
  let upgrade = req.uri().path() == "/ws";
  let version = req.uri().path() == "/version";
  // The unsigned HEAD which opens a connection for a request to go
  // out again over (mogh_auth_client's signed_post).
  let head = (req.method() == axum::http::Method::HEAD)
    .then(|| format!("HEAD {}", req.uri().path()));
  let (mut parts, body) = req.into_parts();
  let body = axum::body::to_bytes(body, 1 << 20)
    .await
    .unwrap_or_default();
  let request = if upgrade {
    String::from("GET /ws")
  } else if let Some(head) = head {
    head
  } else if version {
    String::from("GET /version")
  } else {
    serde_json::from_slice::<serde_json::Value>(&body)
      .ok()
      .and_then(|value| value["type"].as_str().map(String::from))
      .unwrap_or_default()
  };
  if state::<N>().drops_post_quantum_key {
    parts.headers.remove(API_PQ_PUBLIC_KEY_HEADER);
  }
  let (clock_offset_ms, refuse_upgrade, scripted) = {
    let mut state = state::<N>();
    let scripted = state.script.pop_front().flatten();
    let refuse_upgrade = match upgrade {
      true => {
        state.refuse_next_upgrade.take().or(state.refuse_upgrade)
      }
      false => None,
    };
    (state.clock_offset_ms, refuse_upgrade, scripted)
  };
  // A clock which is off sees the device's timestamp off by as much.
  if clock_offset_ms != 0
    && let Some(timestamp) = parts
      .headers
      .get(API_TIMESTAMP_HEADER)
      .and_then(|value| value.to_str().ok())
      .and_then(|value| value.parse::<i64>().ok())
  {
    parts.headers.insert(
      API_TIMESTAMP_HEADER,
      HeaderValue::from_str(
        &(timestamp - clock_offset_ms).to_string(),
      )
      .unwrap(),
    );
  }
  let response = if let Some(status) = scripted {
    // More than a client reads of an answer which is no success.
    let page = format!(
      r#"{{"error":"scripted {}"}}"#,
      "x".repeat(SCRIPTED_BODY_BYTES)
    );
    let mut response = (status, page).into_response();
    // A redirect points at what a request which followed it would
    // show up as.
    if status.is_redirection() {
      response.headers_mut().insert(
        axum::http::header::LOCATION,
        HeaderValue::from_static("/version"),
      );
    }
    response
  } else if upgrade && let Some(saying) = refuse_upgrade {
    let body = match saying {
      "" => String::new(),
      saying => format!(r#"{{"error":"{saying}","trace":[]}}"#),
    };
    (StatusCode::UNAUTHORIZED, body).into_response()
  } else {
    let response = next
      .run(Request::from_parts(parts, axum::body::Body::from(body)))
      .await;
    let mut state = state::<N>();
    if response.status().is_success()
      && state.lose_answer_to == Some(request.as_str())
    {
      state.lose_answer_to = None;
      (StatusCode::BAD_GATEWAY, r#"{"error":"lost"}"#).into_response()
    } else {
      response
    }
  };
  state::<N>().log.push(
    format!("{client_type} {request} {}", response.status().as_u16())
      .trim_start()
      .to_string(),
  );
  response
}

/// The size of the error page a scripted answer carries.
const SCRIPTED_BODY_BYTES: usize = 300_000;

/// Serves the Core of world `N`, configured with the address it
/// listens on, or with `hosts` instead. Returns its address.
fn serve<const N: usize>(hosts: Option<&[&str]>) -> String {
  let (address, start) = serve_later::<N>(hosts);
  start();
  address
}

/// The Core of world `N` before it is up: its address is taken, and
/// connections to it are refused until the returned start is called.
fn serve_later<const N: usize>(
  hosts: Option<&[&str]>,
) -> (String, impl FnOnce()) {
  let hosts =
    hosts.map(|hosts| hosts.iter().map(|h| h.to_string()).collect());
  // Bound, and not listening yet.
  let socket = tokio::net::TcpSocket::new_v4().unwrap();
  socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
  let address = format!("http://{}", socket.local_addr().unwrap());
  WORLD[N]
    .hosts
    .set(hosts.unwrap_or_else(|| vec![address.clone()]))
    .unwrap();
  (address, move || start_serving::<N>(socket))
}

/// Core comes up on `socket`.
fn start_serving<const N: usize>(socket: tokio::net::TcpSocket) {
  let (tx, rx) = std::sync::mpsc::channel();
  std::thread::spawn(move || {
    let runtime = tokio::runtime::Builder::new_multi_thread()
      .worker_threads(2)
      .enable_all()
      .build()
      .unwrap();
    runtime.block_on(async move {
      let listener = socket.listen(1024).unwrap();
      let app = Router::new()
        .route("/read", post(handle::<N>))
        .route("/write", post(handle::<N>))
        .route("/ws", get(websocket::<N>))
        .layer(axum::middleware::from_fn(
          authenticate_request::<Core<N>, true>,
        ))
        // As on Core: not authenticated.
        .route("/version", get(|| async { "test" }))
        .layer(axum::middleware::from_fn(front::<N>));
      tx.send(()).unwrap();
      axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
      )
      .await
      .unwrap();
    });
  });
  rx.recv().unwrap()
}

/// A device reaching the Core at `address`, with a key file of its
/// own: the file is there before the device starts.
fn device(
  name: &str,
  address: &str,
  recovery_key: Option<&str>,
  onboarding_key: Option<&str>,
) -> (Arc<Device>, std::path::PathBuf) {
  let key = temp_key_path(name);
  generate().private.write_pem_sync(&key).unwrap();
  start(key, address, recovery_key, onboarding_key)
}

/// A device on its first start: the key file is generated by it.
fn new_device(
  name: &str,
  address: &str,
  recovery_key: Option<&str>,
  onboarding_key: Option<&str>,
) -> (Arc<Device>, std::path::PathBuf) {
  start(temp_key_path(name), address, recovery_key, onboarding_key)
}

/// A device onboarding with a platform token (`token` as
/// configured: the token, or `file:<path>`).
fn device_with_token(
  name: &str,
  address: &str,
  token: &str,
) -> (Arc<Device>, std::path::PathBuf) {
  let key = temp_key_path(name);
  generate().private.write_pem_sync(&key).unwrap();
  let device = Device::new(
    DeviceConfig {
      address: address.to_string(),
      private_key: format!("file:{}", key.display()),
      onboarding_token: Some(token.to_string()),
      device_name: "test-device".into(),
      ..DeviceConfig::default()
    },
    Shutdown::new(),
  )
  .unwrap();
  (Arc::new(device), key)
}

/// A start of the device on the key file at `key`.
fn start(
  key: std::path::PathBuf,
  address: &str,
  recovery_key: Option<&str>,
  onboarding_key: Option<&str>,
) -> (Arc<Device>, std::path::PathBuf) {
  let device = Device::new(
    DeviceConfig {
      address: address.to_string(),
      private_key: format!("file:{}", key.display()),
      recovery_key: recovery_key.map(String::from),
      onboarding_key: onboarding_key.map(String::from),
      device_name: "test-device".into(),
      ..DeviceConfig::default()
    },
    Shutdown::new(),
  )
  .unwrap();
  (Arc::new(device), key)
}

fn live_key(device: &Device) -> String {
  device.keys().load().public.as_str().to_string()
}

/// What who follows the device is told right now
/// ([Device::refusal]).
fn refusal(device: &Device) -> Option<String> {
  device.refusal().borrow().as_deref().map(String::from)
}

/// Leaves a candidate key at `<key>.next`, as a rotation or a
/// recovery which did not finish does. Returns its public key.
fn waiting_candidate(device: &Device) -> String {
  device
    .keys()
    .begin_rotation()
    .unwrap()
    .candidate()
    .public
    .as_str()
    .to_string()
}

/// Runs the websocket supervisor of `device` for `run`, or until it
/// is connected with `None`.
fn supervise(device: &Arc<Device>, run: Option<Duration>) {
  let runtime = tokio::runtime::Builder::new_multi_thread()
    .worker_threads(2)
    .enable_all()
    .build()
    .unwrap();
  super::install_crypto_provider();
  let link_shutdown = Shutdown::new();
  runtime.spawn(super::link::supervisor(
    device.clone(),
    link_shutdown.clone(),
    Arc::new(()),
  ));
  match run {
    Some(run) => std::thread::sleep(run),
    None => runtime
      .block_on(async {
        tokio::time::timeout(
          Duration::from_secs(10),
          device.wait_connected(),
        )
        .await
      })
      .expect("connected")
      .unwrap(),
  }
  link_shutdown.trigger();
  runtime.shutdown_timeout(Duration::from_secs(2));
}

/// [supervise] until the requests Core logged are `enough` (ten
/// seconds at most, however busy the machine), and for `then` after.
fn supervise_until<const N: usize>(
  device: &Arc<Device>,
  enough: impl Fn(&[String]) -> bool,
  then: Duration,
) {
  let runtime = tokio::runtime::Builder::new_multi_thread()
    .worker_threads(2)
    .enable_all()
    .build()
    .unwrap();
  super::install_crypto_provider();
  let link_shutdown = Shutdown::new();
  runtime.spawn(super::link::supervisor(
    device.clone(),
    link_shutdown.clone(),
    Arc::new(()),
  ));
  let started = std::time::Instant::now();
  while !enough(&state::<N>().log) {
    assert!(
      started.elapsed() < Duration::from_secs(10),
      "{:?}",
      state::<N>().log
    );
    std::thread::sleep(Duration::from_millis(20));
  }
  std::thread::sleep(then);
  link_shutdown.trigger();
  runtime.shutdown_timeout(Duration::from_secs(2));
}

/// A device whose key Core doesn't know (lost, replaced, or new
/// since the device was registered) presents its recovery key
/// before Core's rate limit is used up. The start of an application
/// loading its configuration (the rotation check, then the access
/// check) costs one refusal: what Core answers the first is the
/// answer to the second, and the recovery is the next request. It
/// used to be the sixth, which Core answered with 429 every time.
#[test]
fn a_recovery_key_is_presented_within_cores_rate_limit() {
  const N: usize = 0;
  let address = serve::<N>(None);
  {
    let mut state = state::<N>();
    state.device_keys = vec![String::from("the-key-core-knows")];
    state.recovery_key = Some(made_recovery_key(RECOVERY_KEY));
  }
  let (device, key) =
    device("core-recover", &address, Some(RECOVERY_KEY), None);
  let epoch = device.access_epoch();

  let _ = device.rotation_startup_blocking();
  device.ensure_access().unwrap();
  assert_eq!(
    requests::<N>(),
    [
      "Device GetDevicePublicKeyInfo 401",
      "RecoveryKey RecoverDevice 200",
      "Device GetVersion 200",
    ]
  );
  // The device has a new key, Core knows it alone, and the recovery
  // key is used up.
  {
    let state = state::<N>();
    assert_eq!(state.device_keys, [live_key(&device)]);
    assert!(state.recovery_key.is_none());
    // Registered with its fingerprint: enrolled from the start.
    assert_eq!(
      state.post_quantum.get(&live_key(&device)),
      Some(&live_fingerprint(&device))
    );
    // Core made the recovery key with its fingerprint, and took the
    // recovery because it was signed with both keys. The request
    // enrolled nothing.
    assert!(
      !state.post_quantum.contains_key(&public_key(RECOVERY_KEY))
    );
  }
  assert!(!sibling(&key, ".next").exists());
  assert!(!device.access_refused());
  assert_ne!(device.access_epoch(), epoch);

  // What Core answered was about the key before: of this one it is
  // asked.
  device.ensure_access().unwrap();
  assert_eq!(requests::<N>(), ["Device GetVersion 200"]);
}

/// A recovery key Core doesn't take (used, expired, or of a device
/// which was deleted) gives way to onboarding, in the same attempt.
/// It is not presented again right away: each time costs a refusal.
#[test]
fn a_refused_recovery_key_gives_way_to_onboarding() {
  const N: usize = 1;
  let address = serve::<N>(None);
  state::<N>().onboarding_key = Some(public_key(ONBOARDING_KEY));
  let (device, _) = device(
    "core-onboard",
    &address,
    Some("R_9999999999999999999999999999_R"),
    Some(ONBOARDING_KEY),
  );
  let epoch = device.access_epoch();

  device.ensure_access().unwrap();
  assert_eq!(
    requests::<N>(),
    [
      "Device GetVersion 401",
      "RecoveryKey RecoverDevice 401",
      "OnboardingKey CreateDevice 200",
      "Device GetVersion 200",
    ]
  );
  assert_eq!(state::<N>().device_keys, [live_key(&device)]);
  // Onboarded with its fingerprint: enrolled from the start.
  assert_eq!(
    state::<N>().post_quantum.get(&live_key(&device)),
    Some(&live_fingerprint(&device))
  );
  assert_ne!(device.access_epoch(), epoch);

  // Core forgets the device: only the onboarding key is presented.
  // Neither the recovery key, nor the new key the recovery left
  // behind, which Core can't know.
  state::<N>().device_keys.clear();
  device.ensure_access().unwrap();
  assert_eq!(
    requests::<N>(),
    [
      "Device GetVersion 401",
      "OnboardingKey CreateDevice 200",
      "Device GetVersion 200",
    ]
  );
}

/// A Core which is not configured with the address the device
/// reaches it at refuses every request of it, whatever the key. The
/// device says so, and presents neither its recovery key nor its
/// onboarding key: those would be refused the same way. However
/// often it is asked for (an application loading its configuration
/// in a loop), Core is asked once while its answer stands.
#[test]
fn a_core_without_the_devices_address_is_asked_for_nothing_else() {
  const N: usize = 2;
  let address = serve::<N>(Some(&["https://cicada.example.com"]));
  {
    let mut state = state::<N>();
    state.recovery_key = Some(made_recovery_key(RECOVERY_KEY));
    state.onboarding_key = Some(public_key(ONBOARDING_KEY));
  }
  let (device, key) = device(
    "core-unknown-host",
    &address,
    Some(RECOVERY_KEY),
    Some(ONBOARDING_KEY),
  );

  for round in 0..2 {
    for _ in 0..8 {
      let _ = device.rotation_startup_blocking();
      let e = device.ensure_access().unwrap_err();
      assert!(
        matches!(e.downcast_ref(), Some(Denied::UnknownHost(_))),
        "{e:#}"
      );
      let e = format!("{e:#}");
      assert!(e.contains("extra_hosts"), "{e}");
      assert!(
        e.contains(address.trim_start_matches("http://")),
        "{e}"
      );
    }
    // The key check of a start asks, and its answer is the one to
    // the access check, and to every start for a while.
    assert_eq!(
      requests::<N>(),
      ["Device GetDevicePublicKeyInfo 401"],
      "round {round}"
    );
    assert!(state::<N>().recovery_key.is_some());
    assert!(!sibling(&key, ".next").exists());
    assert!(device.access_refused());
    device.time_passes();
  }
}

/// Clocks which differ by more than Core tolerates refuse every
/// request too. The device asks once more (the first request may
/// only have been slow to arrive), then says it is the clocks, and
/// presents no other key.
#[test]
fn clocks_which_differ_are_not_a_refused_key() {
  const N: usize = 3;
  let address = serve::<N>(None);
  {
    let mut state = state::<N>();
    state.recovery_key = Some(made_recovery_key(RECOVERY_KEY));
    state.clock_offset_ms = 60_000;
  }
  let (device, _) =
    device("core-clock", &address, Some(RECOVERY_KEY), None);

  let e = device.ensure_access().unwrap_err();
  assert!(
    matches!(e.downcast_ref(), Some(Denied::ClockSkew(_))),
    "{e:#}"
  );
  assert!(format!("{e:#}").contains("NTP"), "{e:#}");
  assert_eq!(
    requests::<N>(),
    [
      "Device GetVersion 401",
      "HEAD /read 401",
      "Device GetVersion 401"
    ]
  );
  assert!(state::<N>().recovery_key.is_some());
  // A clock may be set while the device waits (at boot): who
  // follows the device is told of no refusal.
  assert_eq!(refusal(&device), None);

  // With the clocks in line the same device recovers.
  state::<N>().clock_offset_ms = 0;
  device.time_passes();
  device.ensure_access().unwrap();
  assert_eq!(
    requests::<N>(),
    [
      "Device GetVersion 401",
      "RecoveryKey RecoverDevice 200",
      "Device GetVersion 200",
    ]
  );
}

/// Clocks that stay different are a refusal for who follows the
/// device. The device waits for them one time: at boot, the clock of
/// a host is possibly not set when the device starts. If the clock
/// is not set a short time after that, it stays as it is, and the
/// cause is told.
#[test]
fn clocks_which_stay_apart_are_told() {
  const N: usize = 65;
  let address = serve::<N>(None);
  {
    let mut state = state::<N>();
    state.recovery_key = Some(made_recovery_key(RECOVERY_KEY));
    state.clock_offset_ms = 60_000;
  }
  let (device, _) =
    device("core-clock-stays", &address, Some(RECOVERY_KEY), None);
  let differ = |device: &Device| {
    let e = device.ensure_access().unwrap_err();
    assert!(
      matches!(e.downcast_ref(), Some(Denied::ClockSkew(_))),
      "{e:#}"
    );
  };

  // The first answer of Core: the device waits.
  differ(&device);
  assert!(!requests::<N>().is_empty());
  assert_eq!(refusal(&device), None);
  // The same answer from memory is no new answer of Core: the device
  // asks nothing, and waits.
  differ(&device);
  assert!(requests::<N>().is_empty());
  assert_eq!(refusal(&device), None);

  // Core gives the answer again after the first one stood its time:
  // the clocks stay apart, and who follows the device is told.
  device.time_passes();
  differ(&device);
  assert!(!requests::<N>().is_empty());
  let told = refusal(&device).expect("the clocks stay apart");
  assert!(
    told.contains(
      "The clocks of this device and of Cicada Core differ"
    ) && told.contains("NTP"),
    "{told}"
  );
  // No key was presented for it.
  assert!(state::<N>().recovery_key.is_some());
  // The next answer keeps it told. The text has the difference that
  // Core measured for that request.
  device.time_passes();
  differ(&device);
  assert!(
    refusal(&device).is_some_and(|told| told.contains("NTP")),
    "{:?}",
    refusal(&device)
  );

  // With the clocks in line Core takes the device: the refusal ends.
  state::<N>().clock_offset_ms = 0;
  device.time_passes();
  device.ensure_access().unwrap();
  assert_eq!(refusal(&device), None);

  // Clocks that differ again start a new row: the device waits.
  state::<N>().clock_offset_ms = 60_000;
  device.time_passes();
  differ(&device);
  assert_eq!(refusal(&device), None);
  device.time_passes();
  differ(&device);
  assert!(refusal(&device).is_some());
}

/// Core can end a try to get access with a different answer. That
/// answer ends the row of the clock answers: the clocks are not the
/// cause then. The next clock answer is the first answer of a new
/// row, and the device waits again.
#[test]
fn a_different_answer_to_a_try_ends_the_row_of_the_clock_answers() {
  const N: usize = 67;
  let address = serve::<N>(None);
  state::<N>().clock_offset_ms = 60_000;
  // Core does not know the key of the device, and it does not know
  // the onboarding key of the device.
  let (device, _) =
    device("core-clock-row", &address, None, Some(ONBOARDING_KEY));
  let differ = |device: &Device| {
    let e = device.ensure_access().unwrap_err();
    assert!(
      matches!(e.downcast_ref(), Some(Denied::ClockSkew(_))),
      "{e:#}"
    );
  };

  // The first answer of the row: the device waits.
  differ(&device);
  assert_eq!(refusal(&device), None);

  // The clocks agree. The try to get access ends with a different
  // answer of Core: it refuses the onboarding key.
  state::<N>().clock_offset_ms = 0;
  device.time_passes();
  let e = device.ensure_access().unwrap_err();
  assert!(
    !matches!(e.downcast_ref(), Some(Denied::ClockSkew(_))),
    "{e:#}"
  );
  let told =
    refusal(&device).expect("Core refuses the onboarding key");
  assert!(!told.contains("NTP"), "{told}");

  // The clocks are different again, a long time after the first
  // clock answer: the first answer of a new row.
  state::<N>().clock_offset_ms = 60_000;
  device.time_passes();
  differ(&device);
  assert_eq!(refusal(&device), Some(told));
  // The next answer of that row is told.
  device.time_passes();
  differ(&device);
  assert!(
    refusal(&device).is_some_and(|told| told.contains("NTP")),
    "{:?}",
    refusal(&device)
  );
}

/// The same for a new device, which sends no request before it
/// onboards: its onboarding request gets the answer that the clocks
/// are different.
#[test]
fn a_new_device_tells_clocks_which_stay_apart() {
  const N: usize = 66;
  let address = serve::<N>(None);
  {
    let mut state = state::<N>();
    state.onboarding_key = Some(public_key(ONBOARDING_KEY));
    state.clock_offset_ms = 60_000;
  }
  let (device, _) = new_device(
    "core-clock-new",
    &address,
    None,
    Some(ONBOARDING_KEY),
  );
  let differ = |device: &Device| {
    let e = device.ensure_access().unwrap_err();
    assert!(
      matches!(e.downcast_ref(), Some(Denied::ClockSkew(_))),
      "{e:#}"
    );
  };

  // The first answer of Core: the device waits.
  differ(&device);
  assert_eq!(refusal(&device), None);
  // The outcome of that attempt stands: nothing is asked, and the
  // device waits.
  requests::<N>();
  let _ = device.ensure_access().unwrap_err();
  assert!(requests::<N>().is_empty());
  assert_eq!(refusal(&device), None);

  // The next attempt gets the answer again: it is told.
  device.time_passes();
  differ(&device);
  let told = refusal(&device).expect("the clocks stay apart");
  assert!(
    told.contains(
      "The clocks of this device and of Cicada Core differ"
    ),
    "{told}"
  );
  assert!(state::<N>().device_keys.is_empty());

  // With the clocks in line the device onboards: the refusal ends.
  state::<N>().clock_offset_ms = 0;
  device.time_passes();
  device.ensure_access().unwrap();
  assert_eq!(refusal(&device), None);
  assert_eq!(state::<N>().device_keys, [live_key(&device)]);
}

/// A device Core is rate limiting waits: nothing it could present
/// would be looked at.
#[test]
fn a_rate_limited_device_presents_nothing() {
  const N: usize = 4;
  let address = serve::<N>(None);
  state::<N>().recovery_key = Some(made_recovery_key(RECOVERY_KEY));
  // Another device behind the same address used up the attempts.
  let (other, _) = device("core-limited-other", &address, None, None);
  for _ in 0..5 {
    assert!(matches!(other.probe().1, Err(Denied::Unknown)));
    // (Its own memory of the answer would keep it from asking.)
    other.time_passes();
  }
  assert_eq!(requests::<N>(), vec!["Device GetVersion 401"; 5]);

  let (device, key) =
    device("core-limited", &address, Some(RECOVERY_KEY), None);
  let e = device.ensure_access().unwrap_err();
  assert!(
    matches!(e.downcast_ref(), Some(Denied::RateLimited)),
    "{e:#}"
  );
  assert_eq!(requests::<N>(), ["Device GetVersion 429"]);
  assert!(state::<N>().recovery_key.is_some());
  assert!(!sibling(&key, ".next").exists());
  // The limit ends with its window: who follows the device is told
  // of no refusal, waiting may still get them the device.
  assert!(device.access_refused());
  assert_eq!(refusal(&device), None);
}

/// The websocket supervisor of a device Core doesn't know: the
/// refused upgrade says so (its answer arrived whole, so nothing is
/// asked over http), and is followed by the onboarding and the
/// upgrade which then goes through.
#[test]
fn the_link_onboards_a_device_core_does_not_know() {
  const N: usize = 5;
  let address = serve::<N>(None);
  state::<N>().onboarding_key = Some(public_key(ONBOARDING_KEY));
  let (device, _) =
    device("core-link", &address, None, Some(ONBOARDING_KEY));

  supervise(&device, None);
  assert_eq!(
    requests::<N>()[..3],
    [
      "Device GET /ws 401",
      "OnboardingKey CreateDevice 200",
      "Device GET /ws 101",
    ]
  );
  // Core welcomed the device: nothing is held against it, and
  // nobody was told of a refusal.
  assert!(!device.access_refused() && !device.refusal_stands());
  assert_eq!(refusal(&device), None);
}

/// An upgrade Core refuses while the device's key authenticates
/// over http has nothing to regain: the supervisor waits its
/// backoff between the attempts, rather than connect again at once
/// for as long as it is refused.
#[test]
fn a_refused_upgrade_of_a_known_device_backs_off() {
  const N: usize = 6;
  let address = serve::<N>(None);
  let (device, _) = device("core-link-refused", &address, None, None);
  {
    let mut state = state::<N>();
    state.device_keys = vec![live_key(&device)];
    state.refuse_upgrade = Some("");
  }

  let upgrades = |requests: &[String]| {
    requests
      .iter()
      .filter(|request| *request == "Device GET /ws 401")
      .count()
  };
  // What was asked well within the first wait.
  let early = std::thread::spawn(|| {
    std::thread::sleep(Duration::from_millis(700));
    state::<N>().log.clone()
  });
  // Until it came back: a second later, then two.
  supervise_until::<N>(
    &device,
    |requests| upgrades(requests) >= 2,
    Duration::ZERO,
  );

  // The first attempt is not followed by another at once.
  let early = early.join().unwrap();
  assert!(upgrades(&early) <= 1, "{early:?}");
  let requests = requests::<N>();
  // An attempt is the refused upgrade and the question over http.
  let upgrades = upgrades(&requests);
  assert!((2..=3).contains(&upgrades), "{requests:?}");
  assert!(
    requests.iter().all(|request| {
      request == "Device GET /ws 401"
        || request == "Device GetVersion 200"
    }),
    "{requests:?}"
  );
}

/// A device on its first start has a key Core can't know: it asks
/// nothing under it, and onboards. Every refusal counts against the
/// address the device shares with the others started beside it.
#[test]
fn a_new_device_asks_nothing_before_it_onboards() {
  const N: usize = 7;
  let address = serve::<N>(None);
  state::<N>().onboarding_key = Some(public_key(ONBOARDING_KEY));
  let (device, _) =
    new_device("core-new", &address, None, Some(ONBOARDING_KEY));

  let _ = device.rotation_startup_blocking();
  supervise(&device, None);
  assert_eq!(
    requests::<N>()[..2],
    ["OnboardingKey CreateDevice 200", "Device GET /ws 101"]
  );
  assert_eq!(state::<N>().device_keys, [live_key(&device)]);
}

/// A device whose key was lost with its volume starts on a new one,
/// and recovers without a refused request.
#[test]
fn a_new_key_recovers_without_a_refusal() {
  const N: usize = 8;
  let address = serve::<N>(None);
  {
    let mut state = state::<N>();
    state.device_keys = vec![String::from("the-key-which-was-lost")];
    state.recovery_key = Some(made_recovery_key(RECOVERY_KEY));
  }
  let (device, key) = new_device(
    "core-new-recover",
    &address,
    Some(RECOVERY_KEY),
    None,
  );

  let _ = device.rotation_startup_blocking();
  device.ensure_access().unwrap();
  assert_eq!(
    requests::<N>(),
    ["RecoveryKey RecoverDevice 200", "Device GetVersion 200"]
  );
  assert_eq!(state::<N>().device_keys, [live_key(&device)]);
  assert!(!sibling(&key, ".next").exists());
}

/// A device restarted with a new recovery key, after one Core
/// refused left its new key behind: the start asks about that key
/// and about the device's own once each, and the recovery key is
/// the third request. It used to be the sixth.
#[test]
fn a_restart_with_a_waiting_candidate_presents_the_recovery_key() {
  const N: usize = 9;
  let address = serve::<N>(None);
  {
    let mut state = state::<N>();
    state.device_keys = vec![String::from("the-key-core-knows")];
    state.recovery_key = Some(made_recovery_key(RECOVERY_KEY));
  }
  let (device, key) =
    device("core-restart", &address, Some(RECOVERY_KEY), None);
  let candidate = waiting_candidate(&device);

  let _ = device.rotation_startup_blocking();
  device.ensure_access().unwrap();
  assert_eq!(
    requests::<N>(),
    [
      // Whether Core knows the candidate (a recovery which went
      // through, its answer lost), then the rotation's next step.
      "Device GetVersion 401",
      "Device AddDevicePublicKey 401",
      "RecoveryKey RecoverDevice 200",
      "Device GetVersion 200",
    ]
  );
  // The candidate which waited is the device's key.
  assert_eq!(live_key(&device), candidate);
  assert_eq!(state::<N>().device_keys, [candidate]);
  assert!(!sibling(&key, ".next").exists());
}

/// With nothing Core takes (a recovery key it refuses, no
/// onboarding key), a start costs three refusals, and every later
/// attempt one: nothing Core answered is asked again. However often
/// the device is asked for (an application loading in a loop), Core
/// is not asked while its answer stands.
#[test]
fn a_device_core_refuses_asks_nothing_twice() {
  const N: usize = 10;
  let address = serve::<N>(None);
  state::<N>().device_keys = vec![String::from("the-key-core-knows")];
  let (device, key) =
    device("core-refused", &address, Some(RECOVERY_KEY), None);
  let candidate = waiting_candidate(&device);

  let _ = device.rotation_startup_blocking();
  let first = device.ensure_access().unwrap_err();
  assert!(!first.is::<Stands>(), "{first:#}");
  assert!(
    format!("{first:#}").contains("refused the recovery key"),
    "{first:#}"
  );
  assert_eq!(
    requests::<N>(),
    [
      "Device GetVersion 401",
      "Device AddDevicePublicKey 401",
      "RecoveryKey RecoverDevice 401",
    ]
  );
  for _ in 0..8 {
    let _ = device.rotation_startup_blocking();
    let again = device.ensure_access().unwrap_err();
    assert!(again.is::<Stands>(), "{again:#}");
    assert!(
      format!("{again:#}").contains("refused the recovery key"),
      "{again:#}"
    );
  }
  assert_eq!(requests::<N>(), Vec::<String>::new());

  // Later: the rotation's next step is what Core is asked, and what
  // it answers is the answer about the device's key. Nothing else.
  device.time_passes();
  let _ = device.rotation_startup_blocking();
  assert!(device.ensure_access().is_err());
  assert_eq!(requests::<N>(), ["Device AddDevicePublicKey 401"]);
  // The candidate still waits, for a recovery key Core takes.
  assert_eq!(waiting_candidate(&device), candidate);
  assert!(sibling(&key, ".next").exists());
}

/// A recovery which went through on Core while its answer was lost
/// leaves the device's only key at `<key>.next`, and the recovery
/// key used up. While Core doesn't say whether it knows that key
/// (it failed, or is rate limiting), the recovery key is not
/// presented on a guess: its refusal would be taken for the end of
/// it, with the key Core takes sitting right there.
#[test]
fn an_undecided_candidate_keeps_the_recovery_key() {
  const N: usize = 11;
  let address = serve::<N>(None);
  let (device, key) =
    device("core-undecided", &address, Some(RECOVERY_KEY), None);
  let candidate = waiting_candidate(&device);
  state::<N>().device_keys = vec![candidate.clone()];

  for undecided in
    [StatusCode::BAD_GATEWAY, StatusCode::TOO_MANY_REQUESTS]
  {
    // The device's own key is asked about, then the candidate.
    state::<N>().script = [None, Some(undecided)].into();
    let e = device.ensure_access().unwrap_err();
    assert!(format!("{e:#}").contains("recovery failed"), "{e:#}");
    // The recovery key was not presented.
    assert_eq!(
      requests::<N>(),
      [
        String::from("Device GetVersion 401"),
        format!("Device GetVersion {}", undecided.as_u16()),
      ]
    );
    assert!(sibling(&key, ".next").exists());
    device.time_passes();
  }

  // Asked again, Core knows the candidate: the device switches to
  // it, without a recovery key.
  device.ensure_access().unwrap();
  assert_eq!(
    requests::<N>(),
    [
      "Device GetVersion 401",
      "Device GetVersion 200",
      "Device RetireOtherDevicePublicKeys 200",
      "Device GetVersion 200",
    ]
  );
  assert_eq!(live_key(&device), candidate);
  assert!(!sibling(&key, ".next").exists());
}

/// A recovery key Core refused is presented again after a while,
/// and so is the key it left behind: what refused them may have
/// been something in front of Core.
#[test]
fn a_refused_recovery_key_is_presented_again_later() {
  const N: usize = 12;
  let address = serve::<N>(None);
  state::<N>().device_keys = vec![String::from("the-key-core-knows")];
  let (device, _) =
    device("core-again", &address, Some(RECOVERY_KEY), None);

  assert!(device.ensure_access().is_err());
  assert_eq!(
    requests::<N>(),
    ["Device GetVersion 401", "RecoveryKey RecoverDevice 401"]
  );
  // Core takes the recovery key now. Not long after, it is not
  // presented (nor is Core asked about the key it left behind).
  state::<N>().recovery_key = Some(made_recovery_key(RECOVERY_KEY));
  device.time_passes();
  assert!(
    device
      .regain_access(Denied::Unknown, device.access_epoch())
      .is_err()
  );
  assert_eq!(requests::<N>(), Vec::<String>::new());

  device.much_time_passes();
  device.ensure_access().unwrap();
  assert_eq!(
    requests::<N>(),
    [
      "Device GetVersion 401",
      // The key the first attempt left behind.
      "Device GetVersion 401",
      "RecoveryKey RecoverDevice 200",
      "Device GetVersion 200",
    ]
  );
}

/// A key past the device's max age only recovers: the device is
/// known to Core, onboarding could not help it.
#[test]
fn an_expired_key_never_onboards() {
  const N: usize = 13;
  let address = serve::<N>(None);
  let (device, _) = device(
    "core-expired",
    &address,
    Some(RECOVERY_KEY),
    Some(ONBOARDING_KEY),
  );
  {
    let mut state = state::<N>();
    state.device_keys = vec![live_key(&device)];
    state.keys_expired = true;
    state.onboarding_key = Some(public_key(ONBOARDING_KEY));
  }

  let e = device.ensure_access().unwrap_err();
  assert!(
    format!("{e:#}").contains("refused the recovery key"),
    "{e:#}"
  );
  assert_eq!(
    requests::<N>(),
    ["Device GetVersion 403", "RecoveryKey RecoverDevice 401"]
  );
  // Nor later, with the recovery key out of the way.
  device.time_passes();
  assert!(device.ensure_access().is_err());
  assert_eq!(requests::<N>(), ["Device GetVersion 403"]);
}

/// A device whose name is taken on Core by a device which does not
/// hold its key (created without one, or its own was lost or
/// replaced) can't onboard, and is told what can be done.
#[test]
fn a_name_taken_under_another_key_is_no_onboarding() {
  const N: usize = 14;
  let address = serve::<N>(None);
  {
    let mut state = state::<N>();
    state.device_keys = vec![String::from("the-key-core-knows")];
    state.onboarding_key = Some(public_key(ONBOARDING_KEY));
  }
  let (device, _) =
    device("core-conflict", &address, None, Some(ONBOARDING_KEY));

  let e = device.ensure_access().unwrap_err();
  let e = format!("{e:#}");
  assert!(
    e.contains("already exists on Core without this device's key"),
    "{e}"
  );
  assert_eq!(
    requests::<N>(),
    [
      "Device GetVersion 401",
      "OnboardingKey CreateDevice 409",
      // Whether it is this device, onboarded at the same time.
      "Device GetVersion 401",
    ]
  );
  // While Core doesn't say whose it is, the device doesn't either.
  device.time_passes();
  state::<N>().script =
    [None, None, Some(StatusCode::BAD_GATEWAY)].into();
  let e = format!("{:#}", device.ensure_access().unwrap_err());
  assert!(e.contains("could not be asked"), "{e}");
  assert!(!e.contains("without this device's key"), "{e}");
}

/// A device Core refuses, with nothing to regain access with, asks
/// once and waits: the upgrade which was refused is not tried again
/// right away, nor is the question.
#[test]
fn a_refused_device_waits_before_it_asks_again() {
  const N: usize = 15;
  let address = serve::<N>(None);
  let (device, _) = device("core-link-waits", &address, None, None);

  supervise(&device, Some(Duration::from_millis(2500)));
  assert_eq!(requests::<N>(), ["Device GET /ws 401"]);
  assert!(device.access_refused());
  // Who follows the device is told why: nothing to onboard with.
  let why = refusal(&device).expect("told of the refusal");
  assert!(why.contains("no onboarding key"), "{why}");
  // One attempt: the supervisor waits, it doesn't come back to be
  // told what stands.
  assert_eq!(device.asked(), 1);
}

/// A request Core refuses for its timestamp goes out once more,
/// signed anew, over a connection which is open by then: one opened
/// first (an unsigned HEAD of the endpoint, which carries no
/// credential), as Core closes the one a request came over whose
/// body it did not read. It is not the recovery key Core refused.
#[test]
fn a_request_signed_at_another_time_goes_out_again() {
  const N: usize = 16;
  let address = serve::<N>(None);
  {
    let mut state = state::<N>();
    state.device_keys = vec![String::from("the-key-which-was-lost")];
    state.recovery_key = Some(made_recovery_key(RECOVERY_KEY));
    state.clock_offset_ms = 60_000;
  }
  let (device, _) = new_device(
    "core-signed-anew",
    &address,
    Some(RECOVERY_KEY),
    None,
  );

  let e = device.ensure_access().unwrap_err();
  assert!(
    matches!(e.downcast_ref(), Some(Denied::ClockSkew(_))),
    "{e:#}"
  );
  assert_eq!(
    requests::<N>(),
    [
      "RecoveryKey RecoverDevice 401",
      "HEAD /write 401",
      "RecoveryKey RecoverDevice 401",
    ]
  );
  assert!(state::<N>().recovery_key.is_some());

  // With the clocks in line the recovery key is presented again.
  // Nothing is asked before: not about the key the first attempt
  // left behind (Core took nothing from a request it refused), and
  // not about the device's own, which is as new to Core as before
  // (an answer about the time says nothing of a key).
  state::<N>().clock_offset_ms = 0;
  device.time_passes();
  device.ensure_access().unwrap();
  assert_eq!(
    requests::<N>(),
    ["RecoveryKey RecoverDevice 200", "Device GetVersion 200"]
  );

  // Of an answer which is no success a client reads a part only:
  // whatever answers in Core's place can't make it read without
  // end.
  state::<N>().script = [Some(StatusCode::BAD_GATEWAY)].into();
  let e = device
    .client()
    .unwrap()
    .read(crate::api::read::GetVersion {})
    .unwrap_err();
  assert_eq!(
    e.downcast_ref::<StatusCode>(),
    Some(&StatusCode::BAD_GATEWAY)
  );
  let shown = format!("{e:#}");
  assert!(shown.contains("scripted"), "{}", &shown[..200]);
  assert!(shown.len() < 70_000, "{}", shown.len());
  state::<N>().script = [Some(StatusCode::BAD_GATEWAY)].into();
  let e = device.client().unwrap().version().unwrap_err();
  assert!(format!("{e:#}").len() < 70_000);
}

/// A signed request is made for one host and path: a redirect is
/// answered to the caller, never followed. Whatever it points at
/// would get the request, and its answer is not Core's to the
/// request which was signed.
#[test]
fn redirects_are_not_followed() {
  const N: usize = 17;
  let address = serve::<N>(None);
  let (device, _) = device("core-redirect", &address, None, None);
  state::<N>().device_keys = vec![live_key(&device)];

  for status in [
    StatusCode::MOVED_PERMANENTLY,
    StatusCode::FOUND,
    StatusCode::TEMPORARY_REDIRECT,
    StatusCode::PERMANENT_REDIRECT,
  ] {
    state::<N>().script = [Some(status)].into();
    let e = device
      .client()
      .unwrap()
      .read(crate::api::read::GetVersion {})
      .unwrap_err();
    assert_eq!(
      e.downcast_ref::<StatusCode>(),
      Some(&status),
      "{e:#}"
    );
    assert_eq!(
      requests::<N>(),
      [format!("Device GetVersion {}", status.as_u16())]
    );
  }
  // Nor by the probe.
  state::<N>().script = [Some(StatusCode::TEMPORARY_REDIRECT)].into();
  assert!(matches!(device.probe().1, Err(Denied::Other(_))));
  assert_eq!(requests::<N>(), ["Device GetVersion 307"]);
}

/// Over plain http, for a device without a websocket to wait for: a
/// device Core doesn't know onboards, and one Core keeps refusing
/// waits before it asks again.
#[test]
fn waiting_for_access_onboards_and_keeps_its_attempts_apart() {
  const N: usize = 18;
  let address = serve::<N>(None);
  let runtime = tokio::runtime::Builder::new_multi_thread()
    .worker_threads(2)
    .enable_all()
    .build()
    .unwrap();

  // Nothing to regain access with: asked once, then waited.
  let (refused, _) =
    device("core-wait-refused", &address, None, None);
  let waiting = {
    let refused = refused.clone();
    runtime.spawn(async move { refused.wait_for_access().await })
  };
  std::thread::sleep(Duration::from_millis(2500));
  assert_eq!(requests::<N>(), ["Device GetVersion 401"]);
  assert!(!waiting.is_finished());
  assert!(refusal(&refused).is_some());
  // It waits, rather than come back to be told what stands.
  assert_eq!(refused.asked(), 1);
  waiting.abort();

  // With an onboarding key Core takes, the wait ends.
  state::<N>().onboarding_key = Some(public_key(ONBOARDING_KEY));
  let (device, _) =
    device("core-wait", &address, None, Some(ONBOARDING_KEY));
  runtime
    .block_on(async {
      tokio::time::timeout(
        Duration::from_secs(10),
        device.wait_for_access(),
      )
      .await
    })
    .expect("authenticated")
    .unwrap();
  assert_eq!(
    requests::<N>(),
    [
      "Device GetVersion 401",
      "OnboardingKey CreateDevice 200",
      "Device GetVersion 200",
    ]
  );
  assert_eq!(refusal(&device), None);
  runtime.shutdown_timeout(Duration::from_secs(2));
}

/// An upgrade answered 403 is a refusal like one answered 401: why
/// is asked over http, and the device, which authenticates there,
/// connects on its next turn.
#[test]
fn a_forbidden_upgrade_is_asked_about_over_http() {
  const N: usize = 19;
  let address = serve::<N>(None);
  let (device, _) = device("core-link-403", &address, None, None);
  {
    let mut state = state::<N>();
    state.device_keys = vec![live_key(&device)];
    state.script = [Some(StatusCode::FORBIDDEN)].into();
  }

  supervise(&device, None);
  assert_eq!(
    requests::<N>()[..3],
    [
      "Device GET /ws 403",
      "Device GetVersion 200",
      "Device GET /ws 101"
    ]
  );
}

/// A device on its first start asks nothing before it onboards, so
/// the onboarding request is where it finds out that Core is not
/// configured with its address. It says the same as a device which
/// asked: what to add to Core's hosts.
#[test]
fn a_new_device_at_an_address_core_does_not_take_says_so() {
  const N: usize = 20;
  let address = serve::<N>(Some(&["https://cicada.example.com"]));
  state::<N>().onboarding_key = Some(public_key(ONBOARDING_KEY));
  let (device, _) =
    new_device("core-new-host", &address, None, Some(ONBOARDING_KEY));

  let e = device.ensure_access().unwrap_err();
  assert!(
    matches!(e.downcast_ref(), Some(Denied::UnknownHost(_))),
    "{e:#}"
  );
  let shown = format!("{e:#}");
  assert!(shown.contains("extra_hosts"), "{shown}");
  assert!(
    shown.contains(address.trim_start_matches("http://")),
    "{shown}"
  );
  assert_eq!(requests::<N>(), ["OnboardingKey CreateDevice 401"]);
  assert!(state::<N>().device_keys.is_empty());
  // Which says nothing of the device's key: still one Core can't
  // know, and nothing is asked under it the next time either.
  device.time_passes();
  assert!(device.ensure_access().is_err());
  assert_eq!(requests::<N>(), ["OnboardingKey CreateDevice 401"]);
}

/// A rotation registered its new key and stopped before the switch,
/// and the device was down past its keys' max age: Core knows both
/// keys as expired. The new one is no key to switch to, and the
/// recovery key is presented: it makes that key the device's only
/// one, with a lifetime from then.
#[test]
fn an_expired_candidate_does_not_keep_the_recovery_key_back() {
  const N: usize = 21;
  let address = serve::<N>(None);
  let (device, key) = device(
    "core-expired-candidate",
    &address,
    Some(RECOVERY_KEY),
    None,
  );
  let candidate = waiting_candidate(&device);
  {
    let mut state = state::<N>();
    state.device_keys = vec![live_key(&device), candidate.clone()];
    state.keys_expired = true;
    state.recovery_key = Some(made_recovery_key(RECOVERY_KEY));
  }

  device.ensure_access().unwrap();
  assert_eq!(
    requests::<N>(),
    [
      "Device GetVersion 403",
      "Device GetVersion 403",
      "RecoveryKey RecoverDevice 200",
      "Device GetVersion 200",
    ]
  );
  assert_eq!(live_key(&device), candidate);
  assert_eq!(state::<N>().device_keys, [candidate]);
  assert!(!sibling(&key, ".next").exists());
}

/// Core has the key of the device without its post-quantum key, or
/// with a different one. The device does not use its recovery key or
/// its onboarding key for this: an operator must save the key on Core
/// again. The error has the answer of Core and the value to save.
#[test]
fn a_refused_post_quantum_key_is_told_and_not_replaced() {
  const N: usize = 70;
  let address = serve::<N>(None);
  let (device, key) = device(
    "core-post-quantum-key",
    &address,
    Some(RECOVERY_KEY),
    Some(ONBOARDING_KEY),
  );
  let live = live_key(&device);
  let fingerprint = live_fingerprint(&device);
  {
    let mut state = state::<N>();
    state.device_keys = vec![live.clone()];
    state.recovery_key = Some(made_recovery_key(RECOVERY_KEY));
    state.onboarding_key = Some(public_key(ONBOARDING_KEY));
  }

  for (required, pinned, said, correct) in [
    (
      true,
      None,
      POST_QUANTUM_KEY_NOT_REGISTERED,
      "Save this device's key on Core again, as",
    ),
    (
      false,
      Some("of another key"),
      SIGNED_WITH_ANOTHER_POST_QUANTUM_KEY,
      "Save another key in place of this device's key on Core, then this device's key again, as",
    ),
  ] {
    {
      let mut state = state::<N>();
      state.post_quantum_required = required;
      state.post_quantum = pinned
        .map(|pinned| (live.clone(), String::from(pinned)))
        .into_iter()
        .collect();
    }
    let e = device.ensure_access().unwrap_err();
    assert!(
      matches!(e.downcast_ref(), Some(Denied::PostQuantumKey(_))),
      "{e:#}"
    );
    let told = format!("{e:#}");
    assert!(told.contains(said), "{told}");
    assert!(
      told.contains(&format!("{correct} {live}.{fingerprint}")),
      "{told}"
    );
    assert_eq!(refusal(&device), Some(told));
    assert_eq!(requests::<N>(), ["Device GetVersion 401"]);
    // Who asks again right away is told the same, as from memory.
    let e = device.ensure_access().unwrap_err();
    assert_eq!(refusal(&device), Some(format!("{e:#}")));
    assert_eq!(requests::<N>(), [] as [&str; 0]);

    // The operator saves it. The device did not replace its key.
    state::<N>()
      .post_quantum
      .insert(live.clone(), fingerprint.clone());
    device.time_passes();
    device.ensure_access().unwrap();
    assert_eq!(requests::<N>(), ["Device GetVersion 200"]);
    assert_eq!(refusal(&device), None);
    assert_eq!(live_key(&device), live);
    assert!(!sibling(&key, ".next").exists());
  }
}

/// The answer to the upgrade of the websocket tells the refused
/// post-quantum key too: the supervisor does not onboard the device.
#[test]
fn a_refused_post_quantum_key_is_told_by_the_link() {
  const N: usize = 74;
  let address = serve::<N>(None);
  let (device, _) = device(
    "core-post-quantum-link",
    &address,
    None,
    Some(ONBOARDING_KEY),
  );
  {
    let mut state = state::<N>();
    state.device_keys = vec![live_key(&device)];
    state.onboarding_key = Some(public_key(ONBOARDING_KEY));
    state.post_quantum_required = true;
  }

  supervise(&device, Some(Duration::from_millis(1500)));
  assert_eq!(requests::<N>(), ["Device GET /ws 401"]);
  let told = refusal(&device).expect("told of the refusal");
  assert!(told.contains(POST_QUANTUM_KEY_NOT_REGISTERED), "{told}");
  assert!(
    told.contains(&format!(
      "{}.{}",
      live_key(&device),
      live_fingerprint(&device)
    )),
    "{told}"
  );
}

/// A proxy removes the header with the post-quantum key of each
/// request. The error names the header. A device with a new key sends
/// no request with that key until it has access.
#[test]
fn a_lost_post_quantum_key_header_is_named() {
  const N: usize = 71;
  let address = serve::<N>(None);
  let (known, _) = device(
    "core-post-quantum-lost",
    &address,
    Some(RECOVERY_KEY),
    Some(ONBOARDING_KEY),
  );
  {
    let mut state = state::<N>();
    state.device_keys = vec![live_key(&known)];
    state.recovery_key = Some(made_recovery_key(RECOVERY_KEY));
    state.onboarding_key = Some(public_key(ONBOARDING_KEY));
    state.drops_post_quantum_key = true;
  }
  let names_the_header = |device: &Device| {
    let e = device.ensure_access().unwrap_err();
    assert!(
      matches!(e.downcast_ref(), Some(Denied::PostQuantumLost(_))),
      "{e:#}"
    );
    let told = format!("{e:#}");
    assert!(told.contains(HYBRID_SIGNATURE_WITHOUT_KEY), "{told}");
    assert!(told.contains("a proxy"), "{told}");
  };
  names_the_header(&known);
  assert_eq!(requests::<N>(), ["Device GetVersion 401"]);
  state::<N>().drops_post_quantum_key = false;
  known.time_passes();
  known.ensure_access().unwrap();
  assert_eq!(requests::<N>(), ["Device GetVersion 200"]);

  // The recovery request and the onboarding request of a new device.
  for (name, recovery, onboarding, request) in [
    (
      "core-post-quantum-lost-recovery",
      Some(RECOVERY_KEY),
      None,
      "RecoveryKey RecoverDevice",
    ),
    (
      "core-post-quantum-lost-onboarding",
      None,
      Some(ONBOARDING_KEY),
      "OnboardingKey CreateDevice",
    ),
  ] {
    {
      let mut state = state::<N>();
      state.device_keys.clear();
      state.drops_post_quantum_key = true;
    }
    let (new, _) = new_device(name, &address, recovery, onboarding);
    for _ in 0..2 {
      names_the_header(&new);
      assert_eq!(requests::<N>(), [format!("{request} 401")]);
      new.time_passes();
    }
    state::<N>().drops_post_quantum_key = false;
    new.ensure_access().unwrap();
    assert_eq!(
      requests::<N>(),
      [format!("{request} 200"), "Device GetVersion 200".into()]
    );
  }
}

/// Core has the onboarding key without its post-quantum key. The error
/// names that key, and has the value to save.
#[test]
fn a_refused_post_quantum_key_of_the_onboarding_key_is_named() {
  const N: usize = 72;
  let address = serve::<N>(None);
  {
    let mut state = state::<N>();
    state.onboarding_key = Some(public_key(ONBOARDING_KEY));
    state.post_quantum_required = true;
  }
  let (device, _) = new_device(
    "core-post-quantum-onboarding",
    &address,
    None,
    Some(ONBOARDING_KEY),
  );
  let e = format!("{:#}", device.ensure_access().unwrap_err());
  assert!(e.contains(POST_QUANTUM_KEY_NOT_REGISTERED), "{e}");
  assert!(
    e.contains(&format!(
      "Save the onboarding key on Core again, as {}",
      hybrid_public_key(ONBOARDING_KEY)
    )),
    "{e}"
  );
  assert_eq!(requests::<N>(), ["OnboardingKey CreateDevice 401"]);
}

/// An operator saved the new key of an earlier try on Core, without
/// its post-quantum key. The device cannot use that key, and it uses
/// the recovery key. Core then has the new key with its post-quantum
/// key.
#[test]
fn a_candidate_without_its_post_quantum_key_is_recovered() {
  const N: usize = 73;
  let address = serve::<N>(None);
  let (device, key) = device(
    "core-post-quantum-candidate",
    &address,
    Some(RECOVERY_KEY),
    None,
  );
  let candidate = waiting_candidate(&device);
  {
    let mut state = state::<N>();
    state.device_keys = vec![candidate.clone()];
    state.recovery_key = Some(made_recovery_key(RECOVERY_KEY));
    state.post_quantum_required = true;
  }

  device.ensure_access().unwrap();
  assert_eq!(
    requests::<N>(),
    [
      "Device GetVersion 401",
      "Device GetVersion 401",
      "RecoveryKey RecoverDevice 200",
      "Device GetVersion 200",
    ]
  );
  assert_eq!(live_key(&device), candidate);
  assert_eq!(
    state::<N>().post_quantum.get(&candidate),
    Some(&live_fingerprint(&device))
  );
  assert!(!sibling(&key, ".next").exists());
}

/// Devices started before Core (the usual order of a compose file)
/// get no answer at first. A device on a new key still asks nothing
/// under it once Core answers: it onboards, however many attempts
/// that took.
#[test]
fn a_new_device_started_before_core_asks_nothing_under_its_key() {
  const N: usize = 22;
  let address = serve::<N>(None);
  {
    let mut state = state::<N>();
    state.onboarding_key = Some(public_key(ONBOARDING_KEY));
    state.script = [
      Some(StatusCode::BAD_GATEWAY),
      Some(StatusCode::SERVICE_UNAVAILABLE),
    ]
    .into();
  }
  let (device, _) = new_device(
    "core-new-early",
    &address,
    None,
    Some(ONBOARDING_KEY),
  );

  for _ in 0..2 {
    let _ = device.rotation_startup_blocking();
    let e = device.ensure_access().unwrap_err();
    // Nothing was refused: the next attempt is not held back.
    assert!(!e.is::<Stands>(), "{e:#}");
  }
  let _ = device.rotation_startup_blocking();
  device.ensure_access().unwrap();
  assert_eq!(
    requests::<N>(),
    [
      "OnboardingKey CreateDevice 502",
      "OnboardingKey CreateDevice 503",
      "OnboardingKey CreateDevice 200",
      "Device GetVersion 200",
    ]
  );
}

/// A rotation which switched keys and stopped before it retired the
/// previous one goes on at the next start, signed with the device
/// key. Under a key Core refuses that is asked once: its answer is
/// the one about the key, and while it stands the rotation waits.
#[test]
fn a_previous_key_is_not_retired_under_a_refused_key() {
  const N: usize = 23;
  let address = serve::<N>(None);
  state::<N>().device_keys = vec![String::from("the-key-core-knows")];
  let (device, key) = device("core-retire", &address, None, None);
  generate()
    .private
    .write_pem_sync(sibling(&key, ".old"))
    .unwrap();

  for _ in 0..8 {
    let _ = device.rotation_startup_blocking();
    assert!(device.ensure_access().is_err());
  }
  assert_eq!(
    requests::<N>(),
    ["Device RetireOtherDevicePublicKeys 401"]
  );
  assert!(sibling(&key, ".old").exists());
}

/// A device which onboards while another start of it does (the name
/// is taken, by its own key): Core takes the key, and what it
/// refused a moment before stands no longer.
#[test]
fn a_device_onboarded_at_the_same_time_is_authenticated() {
  const N: usize = 24;
  let address = serve::<N>(None);
  let (device, _) =
    device("core-concurrent", &address, None, Some(ONBOARDING_KEY));
  {
    let mut state = state::<N>();
    state.onboarding_key = Some(public_key(ONBOARDING_KEY));
    // The key check comes before the other start registered the
    // device.
    state.device_keys = vec![live_key(&device)];
    state.script = [Some(StatusCode::UNAUTHORIZED)].into();
  }

  let _ = device.rotation_startup_blocking();
  device.ensure_access().unwrap();
  assert_eq!(
    requests::<N>(),
    [
      "Device GetDevicePublicKeyInfo 401",
      "OnboardingKey CreateDevice 409",
      "Device GetVersion 200",
      "Device GetVersion 200",
    ]
  );
  assert!(!device.access_refused() && !device.refusal_stands());
}

/// A recovery Core made while its answer was lost on the way: the
/// new key is the device's only one, and the recovery key is used
/// up. The next attempt asks about that key before anything else
/// (though Core did not know it a moment before), and switches to
/// it: the recovery key is not presented to be refused.
#[test]
fn a_recovery_without_an_answer_asks_about_its_key_first() {
  const N: usize = 25;
  let address = serve::<N>(None);
  {
    let mut state = state::<N>();
    state.device_keys = vec![String::from("the-key-core-knows")];
    state.recovery_key = Some(made_recovery_key(RECOVERY_KEY));
  }
  let (device, key) =
    device("core-lost-answer", &address, Some(RECOVERY_KEY), None);
  let candidate = waiting_candidate(&device);

  // The device's key, the candidate (which Core doesn't know yet),
  // then the recovery, whose answer is lost.
  state::<N>().lose_answer_to = Some("RecoverDevice");
  let e = device.ensure_access().unwrap_err();
  assert!(!e.is::<Stands>(), "{e:#}");
  assert_eq!(
    requests::<N>(),
    [
      "Device GetVersion 401",
      "Device GetVersion 401",
      "RecoveryKey RecoverDevice 502",
    ]
  );
  assert_eq!(
    state::<N>().device_keys,
    std::slice::from_ref(&candidate)
  );
  assert!(state::<N>().recovery_key.is_none());
  // Finding out what Core did costs a refusal where it did nothing:
  // the next attempt waits like one after a refusal, though nothing
  // was refused.
  assert!(!unanswered(&e), "{e:#}");
  let again = device.ensure_access().unwrap_err();
  assert!(again.is::<Stands>(), "{again:#}");
  assert_eq!(requests::<N>(), Vec::<String>::new());

  device.time_passes();
  device.ensure_access().unwrap();
  assert_eq!(
    requests::<N>(),
    [
      "Device GetVersion 401",
      "Device GetVersion 200",
      "Device RetireOtherDevicePublicKeys 200",
      "Device GetVersion 200",
    ]
  );
  assert_eq!(live_key(&device), candidate);
  assert!(!sibling(&key, ".next").exists());
}

/// A new key Core knows already is switched to without a recovery
/// key: a rotation registered it and stopped before the switch, and
/// the device's own key is refused since.
#[test]
fn a_registered_candidate_needs_no_recovery_key() {
  const N: usize = 26;
  let address = serve::<N>(None);
  let (device, key) =
    device("core-candidate-only", &address, None, None);
  let candidate = waiting_candidate(&device);
  state::<N>().device_keys = vec![candidate.clone()];

  device.ensure_access().unwrap();
  assert_eq!(
    requests::<N>(),
    [
      "Device GetVersion 401",
      "Device GetVersion 200",
      "Device RetireOtherDevicePublicKeys 200",
      "Device GetVersion 200",
    ]
  );
  assert_eq!(live_key(&device), candidate);
  assert!(!sibling(&key, ".next").exists());
}

/// A healthy device whose key check is answered `429` once (Core
/// counts refusals by address, which the device shares with others)
/// still rotates its key: what Core answered stands for a moment,
/// not for good.
#[test]
fn a_refusal_which_passed_does_not_keep_a_rotation_back() {
  const N: usize = 27;
  let address = serve::<N>(None);
  let (device, key) = device("core-rotates", &address, None, None);
  let before = live_key(&device);
  {
    let mut state = state::<N>();
    state.device_keys = vec![before.clone()];
    state.script = [Some(StatusCode::TOO_MANY_REQUESTS)].into();
  }

  // The key check is rate limited: held against the device for the
  // moment, in which a rotation's next step is not asked for.
  let _ = device.rotation_startup_blocking();
  assert_eq!(requests::<N>(), ["Device GetDevicePublicKeyInfo 429"]);
  assert!(device.refusal_stands());
  let candidate = waiting_candidate(&device);
  let _ = device.rotation_startup_blocking();
  // (Whether Core knows the new key already is another question.)
  assert_eq!(requests::<N>(), ["Device GetVersion 401"]);
  assert_eq!(live_key(&device), before);

  // A moment later the rotation goes through.
  device.time_passes();
  let _ = device.rotation_startup_blocking();
  assert_eq!(
    requests::<N>(),
    [
      "Device AddDevicePublicKey 200",
      "Device GetVersion 200",
      "Device RetireOtherDevicePublicKeys 200",
    ]
  );
  assert_eq!(live_key(&device), candidate);
  assert_eq!(
    state::<N>().device_keys,
    std::slice::from_ref(&candidate)
  );
  // Registered with its fingerprint: enrolled from the start. The key
  // before was enrolled by its first request, signed with both.
  assert_eq!(
    state::<N>().post_quantum.get(&candidate),
    Some(&live_fingerprint(&device))
  );
  assert!(state::<N>().post_quantum.contains_key(&before));
  assert!(!sibling(&key, ".next").exists());
  assert!(!sibling(&key, ".old").exists());
}

/// A Core which fails while the device regains access (a `502` of
/// what is in front of it, as while Core starts) refused nothing:
/// the supervisor comes back as it does to a Core it can't reach,
/// within seconds, not after the wait a refusal is given.
#[test]
fn the_link_comes_back_soon_to_a_core_which_gave_no_answer() {
  const N: usize = 28;
  let address = serve::<N>(None);
  {
    let mut state = state::<N>();
    state.onboarding_key = Some(public_key(ONBOARDING_KEY));
    state.script = [Some(StatusCode::BAD_GATEWAY)].into();
  }
  let (device, _) =
    new_device("core-link-502", &address, None, Some(ONBOARDING_KEY));

  // Connected well within the ten seconds this waits for.
  supervise(&device, None);
  assert_eq!(
    requests::<N>()[..3],
    [
      "OnboardingKey CreateDevice 502",
      "OnboardingKey CreateDevice 200",
      "Device GET /ws 101",
    ]
  );
}

/// What answers in Core's place may say one thing to the upgrade
/// and another over http: refuse the first as an unknown key, take
/// the key in the second. Regaining access "works" every time, and
/// the upgrade is refused every time. The supervisor comes back at
/// once after it regained access, not after it did so twice in a
/// row: it waits its backoff, rather than ask as fast as it is
/// answered.
#[test]
fn regaining_access_again_and_again_backs_off() {
  const N: usize = 29;
  let address = serve::<N>(None);
  let (device, _) =
    device("core-two-minds", &address, None, Some(ONBOARDING_KEY));
  {
    let mut state = state::<N>();
    state.device_keys = vec![live_key(&device)];
    state.onboarding_key = Some(public_key(ONBOARDING_KEY));
    state.refuse_upgrade = Some("Invalid client credentials");
  }

  let upgrades = |requests: &[String]| {
    requests
      .iter()
      .filter(|request| *request == "Device GET /ws 401")
      .count()
  };
  // At once, and at once again. Then it waits as after a refusal:
  // no third one in the second and a half after.
  supervise_until::<N>(
    &device,
    |requests| upgrades(requests) >= 2,
    Duration::from_millis(1500),
  );

  let requests = requests::<N>();
  assert_eq!(upgrades(&requests), 2, "{requests:?}");
  // Each of them said why, so nothing was asked over http before
  // the onboarding which found the device registered.
  assert_eq!(
    requests[..3],
    [
      "Device GET /ws 401",
      "OnboardingKey CreateDevice 409",
      "Device GetVersion 200",
    ],
    "{requests:?}"
  );
}

/// An upgrade Core refuses for its timestamp is asked about over
/// http, where the request is signed anew: the clocks may be fine,
/// and the upgrade only slow to arrive. The device connects on its
/// next turn, rather than wait as for clocks which differ.
#[test]
fn a_stale_upgrade_is_asked_about_over_http() {
  const N: usize = 30;
  let address = serve::<N>(None);
  let (device, _) = device("core-link-stale", &address, None, None);
  {
    let mut state = state::<N>();
    state.device_keys = vec![live_key(&device)];
    state.refuse_next_upgrade = Some(
      "Signed at a time too far from the clock of this server: X-API-TIMESTAMP is 1500ms from it, 1000ms are tolerated",
    );
  }

  // Connected well within the ten seconds this waits for.
  supervise(&device, None);
  assert_eq!(
    requests::<N>()[..3],
    [
      "Device GET /ws 401",
      "Device GetVersion 200",
      "Device GET /ws 101"
    ]
  );
}

/// A recovery key works once. It is not presented on what only the
/// upgrade was told: where the device key authenticates over http,
/// whatever refuses the upgrade is not Core not knowing the key.
#[test]
fn a_refused_upgrade_alone_spends_no_recovery_key() {
  const N: usize = 31;
  let address = serve::<N>(None);
  let (device, key) =
    device("core-link-keeps-key", &address, Some(RECOVERY_KEY), None);
  let live = live_key(&device);
  {
    let mut state = state::<N>();
    state.device_keys = vec![live.clone()];
    state.recovery_key = Some(made_recovery_key(RECOVERY_KEY));
    state.refuse_upgrade = Some("Invalid client credentials");
  }

  supervise(&device, Some(Duration::from_millis(2500)));

  let requests = requests::<N>();
  assert_eq!(
    requests[..2],
    ["Device GET /ws 401", "Device GetVersion 200"],
    "{requests:?}"
  );
  assert!(
    !requests.iter().any(|request| request.contains("Recover")),
    "{requests:?}"
  );
  assert!(state::<N>().recovery_key.is_some());
  assert_eq!(live_key(&device), live);
  assert!(!sibling(&key, ".next").exists());
}

/// New devices started together may be rate limited while they
/// onboard (Core counts by address). That says nothing of their
/// keys: they still ask nothing under them, and onboard when the
/// limit has passed.
#[test]
fn a_rate_limited_new_device_still_asks_nothing_under_its_key() {
  const N: usize = 32;
  let address = serve::<N>(None);
  {
    let mut state = state::<N>();
    state.onboarding_key = Some(public_key(ONBOARDING_KEY));
    state.script = [Some(StatusCode::TOO_MANY_REQUESTS)].into();
  }
  let (device, _) = new_device(
    "core-new-limited",
    &address,
    None,
    Some(ONBOARDING_KEY),
  );

  let e = device.ensure_access().unwrap_err();
  assert!(
    matches!(e.downcast_ref(), Some(Denied::RateLimited)),
    "{e:#}"
  );
  // It waits its turn.
  assert!(device.ensure_access().unwrap_err().is::<Stands>());
  device.time_passes();
  device.ensure_access().unwrap();
  assert_eq!(
    requests::<N>(),
    [
      "OnboardingKey CreateDevice 429",
      "OnboardingKey CreateDevice 200",
      "Device GetVersion 200",
    ]
  );
}

/// While Core gives no answer to the request which would regain
/// access (it fails, as what is in front of it does while it
/// starts), that request is made again soon. What Core said of the
/// device key is not asked for again with each of them: it would be
/// refused every time.
#[test]
fn an_unanswered_attempt_does_not_ask_about_the_key_again() {
  const N: usize = 33;
  let address = serve::<N>(None);
  {
    let mut state = state::<N>();
    state.onboarding_key = Some(public_key(ONBOARDING_KEY));
    state.script = [
      None,
      Some(StatusCode::BAD_GATEWAY),
      Some(StatusCode::BAD_GATEWAY),
      Some(StatusCode::SERVICE_UNAVAILABLE),
    ]
    .into();
  }
  let (device, _) =
    device("core-unanswered", &address, None, Some(ONBOARDING_KEY));

  for _ in 0..3 {
    let e = device.ensure_access().unwrap_err();
    assert!(unanswered(&e), "{e:#}");
    assert!(!e.is::<Stands>(), "{e:#}");
  }
  device.ensure_access().unwrap();
  assert_eq!(
    requests::<N>(),
    [
      "Device GetVersion 401",
      "OnboardingKey CreateDevice 502",
      "OnboardingKey CreateDevice 502",
      "OnboardingKey CreateDevice 503",
      "OnboardingKey CreateDevice 200",
      "Device GetVersion 200",
    ]
  );
}

/// The same after a recovery key Core refused: the onboarding
/// which follows got no answer, so the attempt is made again at
/// once, and spends nothing (the recovery key is not presented
/// again, nor is anything asked under a key Core can't know).
#[test]
fn an_unanswered_onboarding_after_a_refused_recovery_key() {
  const N: usize = 34;
  let address = serve::<N>(None);
  {
    let mut state = state::<N>();
    state.onboarding_key = Some(public_key(ONBOARDING_KEY));
    // The recovery, then the onboarding.
    state.script = [None, Some(StatusCode::BAD_GATEWAY)].into();
  }
  let (device, _) = new_device(
    "core-unanswered-both",
    &address,
    Some(RECOVERY_KEY),
    Some(ONBOARDING_KEY),
  );

  let e = device.ensure_access().unwrap_err();
  assert!(unanswered(&e), "{e:#}");
  assert!(format!("{e:#}").contains("so did onboarding"), "{e:#}");
  device.ensure_access().unwrap();
  assert_eq!(
    requests::<N>(),
    [
      "RecoveryKey RecoverDevice 401",
      "OnboardingKey CreateDevice 502",
      "OnboardingKey CreateDevice 200",
      "Device GetVersion 200",
    ]
  );
}

/// A rotation asked about its new key (Core did not know it), then
/// registered it, and stopped before the switch. What Core said of
/// that key before it was registered doesn't hold anymore: when the
/// device's own key expires, the new one is switched to at once.
#[test]
fn a_candidate_the_rotation_registered_is_asked_about_again() {
  const N: usize = 35;
  let address = serve::<N>(None);
  let (device, key) = device("core-registered", &address, None, None);
  let live = live_key(&device);
  let candidate = waiting_candidate(&device);
  {
    let mut state = state::<N>();
    state.device_keys = vec![live.clone()];
    // Asked about the candidate, registering it, then verifying it:
    // the last is rate limited, and the rotation stops there.
    state.script =
      [None, None, Some(StatusCode::TOO_MANY_REQUESTS)].into();
  }
  let _ = device.rotation_startup_blocking();
  assert_eq!(
    requests::<N>(),
    [
      "Device GetVersion 401",
      "Device AddDevicePublicKey 200",
      "Device GetVersion 429",
    ]
  );
  assert_eq!(live_key(&device), live);

  state::<N>().expired_key = Some(live);
  device.ensure_access().unwrap();
  assert_eq!(
    requests::<N>(),
    [
      "Device GetVersion 403",
      "Device GetVersion 200",
      "Device RetireOtherDevicePublicKeys 200",
      "Device GetVersion 200",
    ]
  );
  assert_eq!(live_key(&device), candidate);
  assert!(!sibling(&key, ".next").exists());
}

/// A recovery Core answers with a refusal of any kind registered
/// nothing: its new key is not asked about before the next attempt.
#[test]
fn a_refused_recovery_does_not_ask_about_its_key() {
  const N: usize = 36;
  let address = serve::<N>(None);
  {
    let mut state = state::<N>();
    state.device_keys = vec![String::from("the-key-core-knows")];
    state.recovery_key = Some(made_recovery_key(RECOVERY_KEY));
    // The device's key, then the recovery: refused, not for its key.
    state.script = [None, Some(StatusCode::FORBIDDEN)].into();
  }
  let (device, _) =
    device("core-recovery-403", &address, Some(RECOVERY_KEY), None);

  assert!(device.ensure_access().is_err());
  assert_eq!(
    requests::<N>(),
    ["Device GetVersion 401", "RecoveryKey RecoverDevice 403"]
  );
  device.time_passes();
  device.ensure_access().unwrap();
  assert_eq!(
    requests::<N>(),
    [
      "Device GetVersion 401",
      "RecoveryKey RecoverDevice 200",
      "Device GetVersion 200",
    ]
  );
}

/// A new key Core knows as expired is no key to switch to. Core is
/// asked about it once, by a recovery without a recovery key ...
#[test]
fn an_expired_candidate_is_asked_about_once_by_a_recovery() {
  const N: usize = 37;
  let address = serve::<N>(None);
  let (device, _) = device("core-expired-once", &address, None, None);
  let candidate = waiting_candidate(&device);
  {
    let mut state = state::<N>();
    state.device_keys = vec![live_key(&device), candidate];
    state.keys_expired = true;
  }

  let e = device.ensure_access().unwrap_err();
  assert!(format!("{e:#}").contains("recovery key"), "{e:#}");
  assert_eq!(
    requests::<N>(),
    ["Device GetVersion 403", "Device GetVersion 403"]
  );
  device.time_passes();
  assert!(device.ensure_access().is_err());
  assert_eq!(requests::<N>(), ["Device GetVersion 403"]);
}

/// ... and by a rotation which resumes, whose answer the recovery
/// which follows goes by.
#[test]
fn an_expired_candidate_is_asked_about_once_by_a_rotation() {
  const N: usize = 38;
  let address = serve::<N>(None);
  let (device, _) =
    device("core-expired-rotation", &address, None, None);
  let candidate = waiting_candidate(&device);
  {
    let mut state = state::<N>();
    state.device_keys = vec![live_key(&device), candidate];
    state.keys_expired = true;
  }

  let _ = device.rotation_startup_blocking();
  assert!(device.ensure_access().is_err());
  assert_eq!(
    requests::<N>(),
    ["Device GetVersion 403", "Device AddDevicePublicKey 403"]
  );
}

/// A new device whose onboarding went through while the answer was
/// lost: the next attempt finds the device registered under its
/// key, and from there the key is one Core knows.
#[test]
fn a_new_device_whose_onboarding_answer_was_lost() {
  const N: usize = 39;
  let address = serve::<N>(None);
  {
    let mut state = state::<N>();
    state.onboarding_key = Some(public_key(ONBOARDING_KEY));
    state.lose_answer_to = Some("CreateDevice");
  }
  let (device, _) =
    new_device("core-new-lost", &address, None, Some(ONBOARDING_KEY));

  let e = device.ensure_access().unwrap_err();
  assert!(unanswered(&e), "{e:#}");
  assert!(device.refusal_stands());
  device.ensure_access().unwrap();
  assert_eq!(
    requests::<N>(),
    [
      "OnboardingKey CreateDevice 502",
      "OnboardingKey CreateDevice 409",
      "Device GetVersion 200",
      "Device GetVersion 200",
    ]
  );
  assert!(!device.refusal_stands() && !device.access_refused());
  device.ensure_access().unwrap();
  assert_eq!(requests::<N>(), ["Device GetVersion 200"]);
}

/// Waiting for access over http comes back within seconds to a Core
/// which gave no answer, not after the wait a refusal is given.
#[test]
fn waiting_for_access_comes_back_soon_to_a_core_without_an_answer() {
  const N: usize = 40;
  let address = serve::<N>(None);
  {
    let mut state = state::<N>();
    state.onboarding_key = Some(public_key(ONBOARDING_KEY));
    state.script = [Some(StatusCode::BAD_GATEWAY)].into();
  }
  let (device, _) =
    new_device("core-wait-502", &address, None, Some(ONBOARDING_KEY));
  let runtime = tokio::runtime::Builder::new_multi_thread()
    .worker_threads(2)
    .enable_all()
    .build()
    .unwrap();
  runtime
    .block_on(async {
      tokio::time::timeout(
        Duration::from_secs(10),
        device.wait_for_access(),
      )
      .await
    })
    .expect("authenticated")
    .unwrap();
  assert_eq!(
    requests::<N>(),
    [
      "OnboardingKey CreateDevice 502",
      "OnboardingKey CreateDevice 200",
      "Device GetVersion 200",
    ]
  );
  runtime.shutdown_timeout(Duration::from_secs(2));
}

/// A device whose key was lost with its volume, started with a
/// recovery key before Core is up: a request which never left can't
/// have gone through, so it is made again soon, and nothing is asked
/// under a key Core can't know once it is there.
#[test]
fn a_new_key_started_before_core_recovers_without_a_refusal() {
  const N: usize = 42;
  let (address, start) = serve_later::<N>(None);
  {
    let mut state = state::<N>();
    state.device_keys = vec![String::from("the-key-which-was-lost")];
    state.recovery_key = Some(made_recovery_key(RECOVERY_KEY));
  }
  let (device, key) = new_device(
    "core-new-recover-early",
    &address,
    Some(RECOVERY_KEY),
    None,
  );

  for _ in 0..2 {
    let _ = device.rotation_startup_blocking();
    let e = device.ensure_access().unwrap_err();
    assert!(unanswered(&e), "{e:#}");
    assert!(!e.is::<Stands>(), "{e:#}");
    assert!(sibling(&key, ".next").exists());
  }

  start();
  let _ = device.rotation_startup_blocking();
  device.ensure_access().unwrap();
  assert_eq!(
    requests::<N>(),
    ["RecoveryKey RecoverDevice 200", "Device GetVersion 200"]
  );
  assert_eq!(state::<N>().device_keys, [live_key(&device)]);
  assert!(!sibling(&key, ".next").exists());
}

/// The same as for a candidate the rotation registered, where the
/// answer to the registration was lost: Core may know the candidate
/// by now, whatever it said of it before.
#[test]
fn a_candidate_whose_registration_was_not_answered_is_asked_about_again()
 {
  const N: usize = 43;
  let address = serve::<N>(None);
  let (device, key) =
    device("core-registered-lost", &address, None, None);
  let live = live_key(&device);
  let candidate = waiting_candidate(&device);
  {
    let mut state = state::<N>();
    state.device_keys = vec![live.clone()];
    state.lose_answer_to = Some("AddDevicePublicKey");
  }
  let _ = device.rotation_startup_blocking();
  assert_eq!(
    requests::<N>(),
    ["Device GetVersion 401", "Device AddDevicePublicKey 502"]
  );
  assert_eq!(live_key(&device), live);

  state::<N>().expired_key = Some(live);
  device.ensure_access().unwrap();
  assert_eq!(
    requests::<N>(),
    [
      "Device GetVersion 403",
      "Device GetVersion 200",
      "Device RetireOtherDevicePublicKeys 200",
      "Device GetVersion 200",
    ]
  );
  assert_eq!(live_key(&device), candidate);
  assert!(!sibling(&key, ".next").exists());
}

/// What answers in Core's place with a success (a maintenance page,
/// a catch-all route) is not Core taking a key: a new key Core
/// never registered is not switched to on its word.
#[test]
fn a_success_page_is_not_core_taking_a_key() {
  const N: usize = 41;
  let address = serve::<N>(None);
  let (device, key) = device("core-200-page", &address, None, None);
  let live = live_key(&device);
  let candidate = waiting_candidate(&device);
  {
    let mut state = state::<N>();
    state.device_keys = vec![live.clone()];
    // The question about the new key, then its registration.
    state.script =
      [Some(StatusCode::OK), Some(StatusCode::OK)].into();
  }
  let _ = device.rotation_startup_blocking();
  assert_eq!(
    requests::<N>(),
    ["Device GetVersion 200", "Device AddDevicePublicKey 200"]
  );
  assert_eq!(live_key(&device), live);
  assert!(sibling(&key, ".next").exists());
  assert_eq!(state::<N>().device_keys, std::slice::from_ref(&live));

  // Nor is it Core taking the device's own key, or refusing it.
  state::<N>().script = [Some(StatusCode::OK)].into();
  let (_, probed) = device.probe();
  assert!(matches!(probed, Err(Denied::Other(_))));
  assert!(!device.access_refused() && !device.refusal_stands());
  assert_eq!(requests::<N>(), ["Device GetVersion 200"]);

  // Core itself is asked the same, and the rotation goes through.
  let _ = device.rotation_startup_blocking();
  assert_eq!(
    requests::<N>(),
    [
      "Device GetVersion 401",
      "Device AddDevicePublicKey 200",
      "Device GetVersion 200",
      "Device RetireOtherDevicePublicKeys 200",
    ]
  );
  assert_eq!(live_key(&device), candidate);
}

/// The mounts of a device sync over http, each on its own: when
/// Core refuses the device, the first to be refused is the one
/// request, and its answer the others'. (Each refused request
/// counts against the address the device shares.)
#[test]
fn the_requests_of_a_refused_device_are_not_each_sent() {
  const N: usize = 44;
  let address = serve::<N>(None);
  let (device, _) = device("core-requests", &address, None, None);
  state::<N>().device_keys = vec![live_key(&device)];
  let version = |device: &Device| {
    device.request(|client| client.read(GetVersion {}))
  };
  version(&device).unwrap();
  assert_eq!(requests::<N>(), ["Device GetVersion 200"]);

  state::<N>().disabled = true;
  let e = version(&device).unwrap_err();
  assert!(!e.is::<Stands>(), "{e:#}");
  assert_eq!(e.downcast_ref(), Some(&StatusCode::FORBIDDEN));
  assert!(device.access_refused() && device.refusal_stands());
  for _ in 0..3 {
    let e = version(&device).unwrap_err();
    assert!(e.is::<Stands>(), "{e:#}");
    assert!(format!("{e:#}").contains("disabled"), "{e:#}");
  }
  {
    // What Core said is what the caller is told, also while an
    // attempt to regain access is under way.
    let _attempt = device.attempt_under_way();
    let e = version(&device).unwrap_err();
    assert!(e.is::<Stands>(), "{e:#}");
  }
  assert_eq!(requests::<N>(), ["Device GetVersion 403"]);

  // Once that lapsed, of those who come back together one asks.
  // The others are not sent, and do not wait for it either.
  device.time_passes();
  std::thread::scope(|scope| {
    for _ in 0..4 {
      scope.spawn(|| {
        let e = version(&device).unwrap_err();
        assert!(
          e.is::<Stands>()
            || e.is::<BeingAsked>()
            || e.downcast_ref() == Some(&StatusCode::FORBIDDEN),
          "{e:#}"
        );
      });
    }
  });
  assert_eq!(requests::<N>(), ["Device GetVersion 403"]);
  // Nor while an attempt to regain access is under way.
  device.time_passes();
  {
    let _attempt = device.attempt_under_way();
    let e = version(&device).unwrap_err();
    assert!(e.is::<BeingAsked>(), "{e:#}");
  }
  assert_eq!(requests::<N>(), Vec::<String>::new());

  // Enabled again: the next request is sent, and goes through.
  // Core takes the device, and nothing holds its requests up
  // anymore.
  state::<N>().disabled = false;
  device.time_passes();
  assert!(device.access_refused());
  version(&device).unwrap();
  assert_eq!(requests::<N>(), ["Device GetVersion 200"]);
  assert!(!device.access_refused() && !device.refusal_stands());
}

/// Core refusing what a request asks for (the device may not read
/// it) says nothing of the device: nothing stands, and the next
/// request is sent.
#[test]
fn a_request_for_what_a_device_may_not_read_refuses_no_device() {
  const N: usize = 45;
  let address = serve::<N>(None);
  let (device, _) = device("core-not-allowed", &address, None, None);
  state::<N>().device_keys = vec![live_key(&device)];

  let e = device
    .request(|client| {
      client.read(GetEnvironmentsFingerprint {
        environments: vec![String::from("production")],
        keys: Vec::new(),
      })
    })
    .unwrap_err();
  assert_eq!(e.downcast_ref(), Some(&StatusCode::FORBIDDEN));
  assert!(!device.access_refused() && !device.refusal_stands());
  device.request(|client| client.read(GetVersion {})).unwrap();
  assert_eq!(
    requests::<N>(),
    [
      "Device GetEnvironmentsFingerprint 403",
      "Device GetVersion 200",
    ]
  );
}

/// A request Core refuses for its timestamp (held up on its way)
/// is not held against the next one: Core counts none of those, and
/// the next may get through.
#[test]
fn a_request_refused_for_its_time_holds_no_other_back() {
  const N: usize = 55;
  let address = serve::<N>(None);
  let (device, _) = device("core-request-time", &address, None, None);
  {
    let mut state = state::<N>();
    state.device_keys = vec![live_key(&device)];
    state.clock_offset_ms = 60_000;
  }
  let version = |device: &Device| {
    device.request(|client| client.read(GetVersion {}))
  };
  let e = version(&device).unwrap_err();
  assert!(
    format!("{e:#}").contains(crate::SIGNED_AT_ANOTHER_TIME),
    "{e:#}"
  );
  assert!(!device.access_refused() && !device.refusal_stands());
  state::<N>().clock_offset_ms = 0;
  version(&device).unwrap();
  let requests = requests::<N>();
  assert_eq!(requests.last().unwrap(), "Device GetVersion 200");
  assert!(
    requests[..requests.len() - 1]
      .iter()
      .all(|request| request == "Device GetVersion 401"
        || request == "HEAD /read 401"),
    "{requests:?}"
  );
}

/// Core refusing the device's key to one of its requests is the
/// answer regaining access goes by: Core is not asked again first.
#[test]
fn a_refused_request_is_what_regaining_access_goes_by() {
  const N: usize = 46;
  let address = serve::<N>(None);
  state::<N>().onboarding_key = Some(public_key(ONBOARDING_KEY));
  let (device, _) =
    device("core-request-401", &address, None, Some(ONBOARDING_KEY));
  let version = |device: &Device| {
    device.request(|client| client.read(GetVersion {}))
  };

  let e = version(&device).unwrap_err();
  assert_eq!(e.downcast_ref(), Some(&StatusCode::UNAUTHORIZED));
  device.ensure_access().unwrap();
  version(&device).unwrap();
  assert_eq!(
    requests::<N>(),
    [
      "Device GetVersion 401",
      "OnboardingKey CreateDevice 200",
      "Device GetVersion 200",
      "Device GetVersion 200",
    ]
  );
}

/// What answers in Core's place while it is not routed to yet (a
/// proxy's 404) is no answer of Core: the attempt is made again
/// soon, and the new device still asks nothing under its key.
#[test]
fn a_status_which_is_not_cores_is_no_answer() {
  const N: usize = 47;
  let address = serve::<N>(None);
  {
    let mut state = state::<N>();
    state.onboarding_key = Some(public_key(ONBOARDING_KEY));
    state.script = [Some(StatusCode::NOT_FOUND)].into();
  }
  let (device, _) =
    new_device("core-404", &address, None, Some(ONBOARDING_KEY));

  let e = device.ensure_access().unwrap_err();
  assert!(unanswered(&e), "{e:#}");
  assert!(!e.is::<Stands>(), "{e:#}");
  device.ensure_access().unwrap();
  assert_eq!(
    requests::<N>(),
    [
      "OnboardingKey CreateDevice 404",
      "OnboardingKey CreateDevice 200",
      "Device GetVersion 200",
    ]
  );
}

/// A 403 to the authentication probe without Core's text for a
/// disabled device is no answer of Core about the device (the probe
/// asks for nothing else: a firewall or gateway answers in Core's
/// place): not "disabled", asked again soon, and holding none of
/// the device's requests back. Core's own text is a disabled device.
#[test]
fn a_forbidden_probe_without_cores_text_is_no_answer() {
  const N: usize = 64;
  let address = serve::<N>(None);
  let (device, _) = device("core-probe-403", &address, None, None);
  {
    let mut state = state::<N>();
    state.device_keys = vec![live_key(&device)];
    state.script = [Some(StatusCode::FORBIDDEN)].into();
  }

  let e = device.ensure_access().unwrap_err();
  assert!(unanswered(&e), "{e:#}");
  assert!(!e.is::<Stands>(), "{e:#}");
  assert!(!format!("{e:#}").contains("disabled"), "{e:#}");
  device.request(|client| client.read(GetVersion {})).unwrap();
  device.ensure_access().unwrap();
  assert_eq!(
    requests::<N>(),
    [
      "Device GetVersion 403",
      "Device GetVersion 200",
      "Device GetVersion 200",
    ]
  );

  state::<N>().disabled = true;
  let e = device.ensure_access().unwrap_err();
  assert!(!unanswered(&e), "{e:#}");
  assert!(format!("{e:#}").contains("disabled"), "{e:#}");
}

/// The same for a connection which is taken and closed without an
/// answer (a forwarder with nothing behind it yet).
#[test]
fn a_connection_closed_without_an_answer_is_no_answer() {
  let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
  let address = format!("http://{}", listener.local_addr().unwrap());
  std::thread::spawn(move || {
    use std::io::Read as _;
    for mut stream in listener.incoming().flatten() {
      let _ = stream.read(&mut [0u8; 64]);
    }
  });
  let (device, _) =
    new_device("core-closed", &address, None, Some(ONBOARDING_KEY));

  for _ in 0..2 {
    let e = device.ensure_access().unwrap_err();
    assert!(unanswered(&e), "{e:#}");
    assert!(!e.is::<Stands>(), "{e:#}");
    // Still a key Core can't know.
    assert!(device.refusal_stands());
  }
}

/// A recovery which may have gone through says nothing of the
/// device's own key, which is as new as before: the next attempt
/// asks about the new key of the recovery (Core may know it), and
/// not under the device's.
#[test]
fn a_recovery_which_may_have_gone_through_leaves_a_new_key_new() {
  const N: usize = 48;
  let address = serve::<N>(None);
  {
    let mut state = state::<N>();
    state.device_keys = vec![String::from("the-key-which-was-lost")];
    state.recovery_key = Some(made_recovery_key(RECOVERY_KEY));
    // What is in front of Core answers the recovery in its place.
    state.script = [Some(StatusCode::BAD_GATEWAY)].into();
  }
  let (device, _) = new_device(
    "core-new-recover-502",
    &address,
    Some(RECOVERY_KEY),
    None,
  );

  let e = device.ensure_access().unwrap_err();
  assert!(e.is::<MayHaveGoneThrough>(), "{e:#}");
  assert!(!unanswered(&e), "{e:#}");
  assert!(device.ensure_access().unwrap_err().is::<Stands>());
  assert_eq!(requests::<N>(), ["RecoveryKey RecoverDevice 502"]);

  device.time_passes();
  device.ensure_access().unwrap();
  assert_eq!(
    requests::<N>(),
    [
      "Device GetVersion 401",
      "RecoveryKey RecoverDevice 200",
      "Device GetVersion 200",
    ]
  );
}

/// A recovery Core made, and a switch to the new key which failed
/// on the device (its key directory could not be written to): the
/// new key is the device's only one, and is come back to. The
/// recovery key, used up, is not presented again.
#[cfg(unix)]
#[test]
fn a_recovery_whose_switch_failed_is_come_back_to() {
  use std::os::unix::fs::PermissionsExt as _;
  const N: usize = 49;
  let address = serve::<N>(None);
  {
    let mut state = state::<N>();
    state.device_keys = vec![String::from("the-key-core-knows")];
    state.recovery_key = Some(made_recovery_key(RECOVERY_KEY));
  }
  let (device, key) =
    device("core-switch-failed", &address, Some(RECOVERY_KEY), None);
  let candidate = waiting_candidate(&device);
  let dir = key.parent().unwrap().to_path_buf();
  let writable = |writable: bool| {
    let mode = if writable { 0o755 } else { 0o555 };
    std::fs::set_permissions(
      &dir,
      std::fs::Permissions::from_mode(mode),
    )
    .unwrap();
  };
  writable(false);
  // Nothing to test where this process writes all the same (root).
  if std::fs::write(dir.join("written"), b"").is_ok() {
    writable(true);
    return;
  }

  let failed = device.ensure_access();
  writable(true);
  assert!(failed.is_err());
  assert_eq!(
    requests::<N>(),
    [
      "Device GetVersion 401",
      "Device GetVersion 401",
      "RecoveryKey RecoverDevice 200",
    ]
  );
  assert_eq!(
    state::<N>().device_keys,
    std::slice::from_ref(&candidate)
  );

  device.time_passes();
  device.ensure_access().unwrap();
  assert_eq!(
    requests::<N>(),
    [
      "Device GetVersion 401",
      "Device GetVersion 200",
      "Device RetireOtherDevicePublicKeys 200",
      "Device GetVersion 200",
    ]
  );
  assert_eq!(live_key(&device), candidate);
}

/// A rotation whose registration Core refused (the rate limit) left
/// a new key Core has not heard of: the resume does not ask about
/// it, which would be refused.
#[test]
fn a_new_key_core_refused_to_register_is_not_asked_about() {
  const N: usize = 50;
  let address = serve::<N>(None);
  let (device, key) =
    device("core-register-429", &address, None, None);
  {
    let mut state = state::<N>();
    state.device_keys = vec![live_key(&device)];
    state.script = [Some(StatusCode::TOO_MANY_REQUESTS)].into();
  }
  assert!(device.rotate_now().is_err());
  assert_eq!(requests::<N>(), ["Device AddDevicePublicKey 429"]);
  assert!(sibling(&key, ".next").exists());

  device.time_passes();
  let _ = device.rotation_startup_blocking();
  assert_eq!(
    requests::<N>(),
    [
      "Device AddDevicePublicKey 200",
      "Device GetVersion 200",
      "Device RetireOtherDevicePublicKeys 200",
    ]
  );
  assert!(!sibling(&key, ".next").exists());
}

/// A recovery which was sent, and nothing answered in time, may
/// have gone through: the next attempt waits like one after a
/// refusal, and the device's new key stays one Core can't know.
#[test]
fn a_recovery_nothing_answered_in_time_may_have_gone_through() {
  // Takes connections, and answers nothing.
  let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
  let device = Device::new(
    DeviceConfig {
      address: format!("http://{}", listener.local_addr().unwrap()),
      private_key: format!(
        "file:{}",
        temp_key_path("core-recover-timeout").display()
      ),
      recovery_key: Some(RECOVERY_KEY.to_string()),
      device_name: "test-device".into(),
      connect_timeout_secs: 1,
      request_timeout_secs: 1,
      ..DeviceConfig::default()
    },
    Shutdown::new(),
  )
  .unwrap();

  let e = device.ensure_access().unwrap_err();
  assert!(e.is::<MayHaveGoneThrough>(), "{e:#}");
  assert!(!unanswered(&e), "{e:#}");
  assert!(device.ensure_access().unwrap_err().is::<Stands>());
  // Still a key Core can't know: asked about it, the device says so
  // at once, where a question to what answers nothing here would
  // take its second and find Core unreachable.
  device.time_passes();
  assert!(matches!(device.probe().1, Err(Denied::Unknown)));
  drop(listener);
}

/// An upgrade Core refused without saying why is asked about over
/// http. Without an answer there either, nothing was learned: the
/// link is tried again soon, not after the wait a refusal is given.
#[test]
fn a_refused_upgrade_without_an_answer_over_http_is_tried_again_soon()
{
  const N: usize = 51;
  let address = serve::<N>(None);
  let (device, _) = device("core-link-502", &address, None, None);
  {
    let mut state = state::<N>();
    state.device_keys = vec![live_key(&device)];
    state.refuse_next_upgrade = Some("");
    // The upgrade, then the question over http.
    state.script = [None, Some(StatusCode::BAD_GATEWAY)].into();
  }

  // Connected well within the ten seconds this waits for.
  supervise(&device, None);
  assert_eq!(
    requests::<N>()[..3],
    [
      "Device GET /ws 401",
      "Device GetVersion 502",
      "Device GET /ws 101"
    ]
  );
}

/// A new key from an earlier attempt which Core does not know is
/// asked about once, also by a device without a recovery key.
#[test]
fn a_new_key_core_does_not_know_is_asked_about_once() {
  const N: usize = 52;
  let address = serve::<N>(None);
  state::<N>().device_keys = vec![String::from("the-key-core-knows")];
  let (device, _) =
    device("core-candidate-once", &address, None, None);
  waiting_candidate(&device);

  assert!(device.ensure_access().is_err());
  assert_eq!(
    requests::<N>(),
    ["Device GetVersion 401", "Device GetVersion 401"]
  );
  device.time_passes();
  assert!(device.ensure_access().is_err());
  assert_eq!(requests::<N>(), ["Device GetVersion 401"]);
}

/// The name is taken, and whether by this device Core does not say
/// (the rate limit): that is no answer about the device, and no
/// reason to ask again at once.
#[test]
fn a_taken_name_and_a_rate_limit_are_asked_about_later() {
  const N: usize = 53;
  let address = serve::<N>(None);
  {
    let mut state = state::<N>();
    state.device_keys = vec![String::from("another-key")];
    state.onboarding_key = Some(public_key(ONBOARDING_KEY));
    // The device's key, the onboarding, then the device's key again.
    state.script =
      [None, None, Some(StatusCode::TOO_MANY_REQUESTS)].into();
  }
  let (device, _) =
    device("core-409-429", &address, None, Some(ONBOARDING_KEY));

  let e = device.ensure_access().unwrap_err();
  assert!(format!("{e:#}").contains("rate limiting"), "{e:#}");
  assert_eq!(e.downcast_ref(), Some(&StatusCode::TOO_MANY_REQUESTS));
  assert!(!unanswered(&e), "{e:#}");
  assert!(device.ensure_access().unwrap_err().is::<Stands>());
  assert_eq!(
    requests::<N>(),
    [
      "Device GetVersion 401",
      "OnboardingKey CreateDevice 409",
      "Device GetVersion 429",
    ]
  );
  // The limit passes, and Core may know the device then: who
  // follows the device is told of no refusal.
  assert_eq!(refusal(&device), None);
}

/// Two callers at once (an application's loads, the http check and
/// the websocket supervisor): Core is asked about the key once, and
/// the device onboards once.
#[test]
fn two_callers_regain_access_once() {
  const N: usize = 54;
  let address = serve::<N>(None);
  state::<N>().onboarding_key = Some(public_key(ONBOARDING_KEY));
  let (device, _) =
    device("core-two-callers", &address, None, Some(ONBOARDING_KEY));

  std::thread::scope(|scope| {
    for _ in 0..2 {
      scope.spawn(|| device.ensure_access().unwrap());
    }
  });

  let requests = requests::<N>();
  let count = |request: &str| {
    requests.iter().filter(|logged| *logged == request).count()
  };
  assert_eq!(count("Device GetVersion 401"), 1, "{requests:?}");
  assert_eq!(
    count("OnboardingKey CreateDevice 200"),
    1,
    "{requests:?}"
  );
  assert_eq!(
    count("Device GetVersion 200") + 2,
    requests.len(),
    "{requests:?}"
  );
}

/// A rotation Core asks for once (the operator's command) while
/// Core's refusal of something stands (the rate limit, here): it
/// waits with its new key, and goes on at the next check, without
/// asking about a key Core has not heard of.
#[test]
fn a_rotation_under_a_refusal_goes_on_at_the_next_check() {
  const N: usize = 56;
  let address = serve::<N>(None);
  let (device, key) =
    device("core-rotation-waits", &address, None, None);
  let live = live_key(&device);
  state::<N>().device_keys = vec![live.clone()];
  device.note_refusal(
    device.access_epoch(),
    &anyhow!("Too many attempts")
      .context(StatusCode::TOO_MANY_REQUESTS),
  );

  let e = device.rotate_now().unwrap_err();
  assert!(format!("{e:#}").contains("goes on once"), "{e:#}");
  assert!(sibling(&key, ".next").exists());
  assert_eq!(requests::<N>(), Vec::<String>::new());

  device.time_passes();
  let _ = device.rotation_startup_blocking();
  assert_eq!(
    requests::<N>(),
    [
      "Device AddDevicePublicKey 200",
      "Device GetVersion 200",
      "Device RetireOtherDevicePublicKeys 200",
    ]
  );
  assert_ne!(live_key(&device), live);
  assert_eq!(state::<N>().device_keys, [live_key(&device)]);
}

/// What only the websocket upgrade is told holds no http request
/// back: where something in front of Core has the upgrade refused
/// and the device's http requests go through, those are what works.
#[test]
fn a_refused_upgrade_alone_holds_no_http_request_back() {
  const N: usize = 57;
  let address = serve::<N>(None);
  let (device, _) = device("core-upgrade-only", &address, None, None);
  {
    let mut state = state::<N>();
    state.device_keys = vec![live_key(&device)];
    state.refuse_upgrade = Some("Invalid client credentials");
  }

  // The upgrade is refused as an unknown key, and there is nothing
  // to regain access with.
  supervise_until::<N>(
    &device,
    |requests| !requests.is_empty(),
    Duration::from_millis(300),
  );
  assert_eq!(requests::<N>(), ["Device GET /ws 401"]);
  assert!(device.access_refused() && device.refusal_stands());

  device.request(|client| client.read(GetVersion {})).unwrap();
  assert_eq!(requests::<N>(), ["Device GetVersion 200"]);
  // Core takes the device: what the upgrade was told is over.
  assert!(!device.access_refused() && !device.refusal_stands());
}

/// A registration which went through without its answer is not
/// forgotten for one Core refused afterwards: the new key may be
/// registered, and is asked about when the device's own expires.
#[test]
fn a_refused_registration_does_not_unregister_the_one_before() {
  const N: usize = 58;
  let address = serve::<N>(None);
  let (device, key) =
    device("core-registered-then-429", &address, None, None);
  let live = live_key(&device);
  let candidate = waiting_candidate(&device);
  {
    let mut state = state::<N>();
    state.device_keys = vec![live.clone()];
    state.lose_answer_to = Some("AddDevicePublicKey");
  }
  let _ = device.rotation_startup_blocking();
  assert_eq!(
    requests::<N>(),
    ["Device GetVersion 401", "Device AddDevicePublicKey 502"]
  );
  assert!(state::<N>().device_keys.contains(&candidate));

  // The next check gets no answer about the new key, and its
  // registration is refused (the rate limit).
  state::<N>().script = [
    Some(StatusCode::BAD_GATEWAY),
    Some(StatusCode::TOO_MANY_REQUESTS),
  ]
  .into();
  let _ = device.rotation_startup_blocking();
  assert_eq!(
    requests::<N>(),
    ["Device GetVersion 502", "Device AddDevicePublicKey 429"]
  );

  state::<N>().expired_key = Some(live);
  device.time_passes();
  device.ensure_access().unwrap();
  assert_eq!(
    requests::<N>(),
    [
      "Device GetVersion 403",
      "Device GetVersion 200",
      "Device RetireOtherDevicePublicKeys 200",
      "Device GetVersion 200",
    ]
  );
  assert_eq!(live_key(&device), candidate);
  assert!(!sibling(&key, ".next").exists());
}

/// What Core answers the question whether the key authenticates
/// stands for who asks next. And Core taking the key ends what it
/// refused before.
#[test]
fn an_answer_to_the_question_stands_for_the_next_who_asks() {
  const N: usize = 59;
  let address = serve::<N>(None);
  let (device, _) = device("core-asked-once", &address, None, None);

  for _ in 0..3 {
    assert!(matches!(device.probe().1, Err(Denied::Unknown)));
  }
  assert_eq!(requests::<N>(), ["Device GetVersion 401"]);
  assert!(device.access_refused() && device.refusal_stands());

  state::<N>().device_keys = vec![live_key(&device)];
  device.time_passes();
  assert!(device.access_refused());
  assert!(device.probe().1.is_ok());
  assert_eq!(requests::<N>(), ["Device GetVersion 200"]);
  assert!(!device.access_refused() && !device.refusal_stands());
}

/// A process which runs no rotation supervisor (the loader without
/// its background) checks its key as it uses the device, when the
/// supervisor's schedule says a check is due, and rotates it when a
/// third of its lifetime is left: a long running application whose
/// key expires under a max age keeps a current one. Between checks
/// nothing is asked.
#[test]
fn a_device_without_the_supervisor_rotates_as_it_is_used() {
  const N: usize = 60;
  let address = serve::<N>(None);
  let (device, key) = device("core-on-demand", &address, None, None);
  let before = live_key(&device);
  {
    let mut state = state::<N>();
    state.device_keys = vec![before.clone()];
    // An hour's lifetime, ten minutes left: due.
    state.key_lifetime = Some((3600, 600));
  }
  let rotation = super::rotation::OnDemand::new(
    &device,
    super::MaxAge::Known(Some(Duration::from_secs(3600))),
  );

  // Not due yet by the schedule (ten minutes for an hour's max
  // age): nothing is asked.
  rotation.check(&device);
  assert!(requests::<N>().is_empty());
  assert_eq!(live_key(&device), before);

  // Due: the key is checked, and rotates.
  rotation.due_now();
  rotation.check(&device);
  assert_eq!(
    requests::<N>(),
    [
      "Device GetDevicePublicKeyInfo 200",
      "Device AddDevicePublicKey 200",
      "Device GetVersion 200",
      "Device RetireOtherDevicePublicKeys 200",
    ]
  );
  let after = live_key(&device);
  assert_ne!(after, before);
  assert_eq!(state::<N>().device_keys, std::slice::from_ref(&after));
  assert!(!sibling(&key, ".next").exists());

  // The next check waits for the schedule again.
  rotation.check(&device);
  assert!(requests::<N>().is_empty());

  // A key with time left is checked and kept.
  state::<N>().key_lifetime = Some((3600, 3000));
  rotation.due_now();
  rotation.check(&device);
  assert_eq!(requests::<N>(), ["Device GetDevicePublicKeyInfo 200"]);
  assert_eq!(live_key(&device), after);
}

/// The mounts a [LinkHooks::on_hello] heard of, in order.
#[derive(Default)]
struct Declared(Mutex<Vec<Vec<MountInfo>>>);

impl super::LinkHooks for Declared {
  fn on_hello(&self, mounts: &[MountInfo]) {
    self.0.lock().unwrap().push(mounts.to_vec());
  }
}

/// Runs the link of `device` (known to Core) with `hooks`, declares
/// `mounts` once it is connected, and waits until the hooks heard
/// Core holds them (`on_hello`), `then` some more.
fn declare<const N: usize>(
  device: &Arc<Device>,
  hooks: &Arc<Declared>,
  mounts: Vec<MountInfo>,
  then: Duration,
) {
  let runtime = tokio::runtime::Builder::new_multi_thread()
    .worker_threads(2)
    .enable_all()
    .build()
    .unwrap();
  super::install_crypto_provider();
  let link_shutdown = Shutdown::new();
  runtime.spawn(super::link::supervisor(
    device.clone(),
    link_shutdown.clone(),
    hooks.clone(),
  ));
  runtime
    .block_on(async {
      tokio::time::timeout(
        Duration::from_secs(10),
        device.wait_connected(),
      )
      .await
    })
    .expect("connected")
    .unwrap();
  device.link().set_mounts(mounts);
  let started = std::time::Instant::now();
  while hooks.0.lock().unwrap().is_empty() {
    assert!(
      started.elapsed() < Duration::from_secs(30),
      "{:?}",
      state::<N>().hellos
    );
    std::thread::sleep(Duration::from_millis(50));
  }
  std::thread::sleep(then);
  link_shutdown.trigger();
  runtime.shutdown_timeout(Duration::from_secs(2));
}

fn loaded_mount(path: &str) -> MountInfo {
  MountInfo {
    filesystem: Some(String::from("app")),
    environments: vec![String::from("app/prod")],
    kind: MountKind::Loader,
    mountpoint: format!("app/{path}"),
    rw: false,
  }
}

/// Core acknowledges the mount declarations it applied: the device
/// tells its owner once Core holds one (`on_hello`), and sends one
/// Core did not acknowledge again, so a declaration lost on its way
/// (or one an older Core dropped) is not lost for good, and with it
/// the change events of what it declared.
#[test]
fn a_declaration_core_did_not_acknowledge_goes_out_again() {
  const N: usize = 61;
  let address = serve::<N>(None);
  let (device, _key) = device("core-declares", &address, None, None);
  {
    let mut state = state::<N>();
    state.device_keys = vec![live_key(&device)];
    state.lose_hellos = 1;
  }
  let hooks = Arc::new(Declared::default());
  let mounts = vec![loaded_mount("late.yaml")];
  declare::<N>(&device, &hooks, mounts.clone(), Duration::ZERO);
  // The first went unanswered: the same declaration again, which
  // Core acknowledged, and the owner heard of it once.
  assert_eq!(state::<N>().hellos, ["Hello 1 1", "Hello 2 1"]);
  assert_eq!(*hooks.0.lock().unwrap(), [mounts]);
}

/// A Core from before Hellos were acknowledged: its Welcome says
/// nothing of them, so the device takes a declaration as Core's
/// once it went out, as it did, and sends it once.
#[test]
fn a_core_which_does_not_acknowledge_is_told_once() {
  const N: usize = 62;
  let address = serve::<N>(None);
  let (device, _key) =
    device("core-declares-old", &address, None, None);
  {
    let mut state = state::<N>();
    state.device_keys = vec![live_key(&device)];
    state.old_core = true;
  }
  let hooks = Arc::new(Declared::default());
  let mounts = vec![loaded_mount("config.yaml")];
  declare::<N>(
    &device,
    &hooks,
    mounts.clone(),
    Duration::from_secs(2),
  );
  assert_eq!(state::<N>().hellos, ["Hello 1 1"]);
  assert_eq!(*hooks.0.lock().unwrap(), [mounts]);
}

/// A device onboarding with a platform token presents it as a
/// bearer typed as the onboarding key it stands for, and Core takes
/// the device as it takes one signed with a key pair. A refused
/// token stands like a refused key (the attempt is made again after
/// the backoff), and the token is read from its file at each
/// attempt: one the platform rotated meanwhile is the one sent,
/// without a restart.
#[test]
fn a_platform_token_onboards_a_device_core_does_not_know() {
  const N: usize = 63;
  let address = serve::<N>(None);
  let token_file = temp_key_path("token-onboarding-token");
  std::fs::write(&token_file, "stale-token\n").unwrap();
  state::<N>().onboarding_token = Some("fresh-token".into());
  let (device, _) = device_with_token(
    "token-onboarding",
    &address,
    &format!("file:{}", token_file.display()),
  );

  // The stale token is refused as a bad credential...
  supervise_until::<N>(
    &device,
    |requests| {
      requests
        .iter()
        .any(|request| request == "OnboardingKey CreateDevice 401")
    },
    Duration::ZERO,
  );
  assert!(device.access_refused() && device.refusal_stands());
  let mut told = device.refusal();
  assert!(told.borrow_and_update().is_some());
  // ...the platform writes the fresh one, which the next attempt
  // (once the refusal stood its time) reads and Core takes.
  std::fs::write(&token_file, "fresh-token\n").unwrap();
  device.forget_standing();
  supervise_until::<N>(
    &device,
    |requests| {
      requests
        .iter()
        .any(|request| request == "Device GET /ws 101")
    },
    Duration::ZERO,
  );
  let requests = requests::<N>();
  assert!(
    requests
      .contains(&String::from("OnboardingKey CreateDevice 200")),
    "{requests:?}"
  );
  assert!(!device.access_refused() && !device.refusal_stands());
  // Who followed the refusal heard it end.
  assert!(told.has_changed().unwrap());
  assert!(told.borrow().is_none());
}

/// The report of a change hook run, as Periphery sends it after a
/// run.
fn hook_run() -> crate::api::write::ReportHookRun {
  crate::api::write::ReportHookRun {
    hook: "app|exec=true".into(),
    action: "exec true".into(),
    trigger: crate::entities::hook_run::HookTrigger::Sync,
    mounts: vec!["app".into()],
    mountpoints: vec!["/run/cicada/app".into()],
    environments: vec!["app/prod".into()],
    attempt: 1,
    max_attempts: 4,
    duration_ms: 5,
    error: None,
    output: Some("exited 0".into()),
  }
}

/// A device with no websocket connection sends a hook run report
/// over HTTP: a Periphery whose mounts all ride http never opens
/// one, and a loader may have none yet.
#[test]
fn a_hook_run_report_goes_over_http_with_no_connection() {
  const N: usize = 68;
  let address = serve::<N>(None);
  let (device, _key) =
    device("core-report-http", &address, None, None);
  state::<N>().device_keys = vec![live_key(&device)];
  assert!(!device.link().is_connected());
  device.report_hook_run(hook_run());
  let requests = requests::<N>();
  assert_eq!(
    requests
      .iter()
      .filter(|request| request.contains("ReportHookRun"))
      .collect::<Vec<_>>(),
    ["Device ReportHookRun 200"],
    "{requests:?}"
  );
}

/// A report that fails on the websocket is not sent again over HTTP:
/// Core may have taken the frame before the error (a timeout, a
/// connection lost after the frame went out), and a second request
/// would record the run twice.
#[test]
fn a_hook_run_report_that_fails_on_the_websocket_is_not_resent() {
  const N: usize = 69;
  let address = serve::<N>(None);
  let key = temp_key_path("core-report-ws");
  generate().private.write_pem_sync(&key).unwrap();
  let device = Arc::new(
    Device::new(
      DeviceConfig {
        address: address.clone(),
        private_key: format!("file:{}", key.display()),
        device_name: "test-device".into(),
        // The stand-in websocket answers no request: each one fails
        // at this timeout.
        request_timeout_secs: 1,
        ..DeviceConfig::default()
      },
      Shutdown::new(),
    )
    .unwrap(),
  );
  state::<N>().device_keys = vec![live_key(&device)];

  let runtime = tokio::runtime::Builder::new_multi_thread()
    .worker_threads(2)
    .enable_all()
    .build()
    .unwrap();
  super::install_crypto_provider();
  let link_shutdown = Shutdown::new();
  runtime.spawn(super::link::supervisor(
    device.clone(),
    link_shutdown.clone(),
    Arc::new(()),
  ));
  runtime
    .block_on(async {
      tokio::time::timeout(
        Duration::from_secs(10),
        device.wait_connected(),
      )
      .await
    })
    .expect("connected")
    .unwrap();
  // From this thread, which is none of the runtime's, as the
  // callers do.
  let started = std::time::Instant::now();
  device.report_hook_run(hook_run());
  // The report went out on the websocket and waited for its answer.
  assert!(started.elapsed() >= Duration::from_secs(1));
  link_shutdown.trigger();
  runtime.shutdown_timeout(Duration::from_secs(2));
  let requests = requests::<N>();
  assert!(
    requests.contains(&String::from("Device GET /ws 101")),
    "{requests:?}"
  );
  assert!(
    requests
      .iter()
      .all(|request| !request.contains("ReportHookRun")),
    "{requests:?}"
  );
}

/// The directory where Docker puts secrets. [tmpfs_over_run] makes
/// this directory in a mount namespace of the test.
#[cfg(target_os = "linux")]
const RUN_SECRETS: &str = "/run/secrets";

/// The environment variable that identifies a process in the user
/// and mount namespace of [run_with_a_tmpfs_over_run].
#[cfg(target_os = "linux")]
const RUN_SECRETS_TEST: &str = "CICADA_CLIENT_RUN_SECRETS_TEST";

/// Starts the ignored test `test` (its full name) as root of a new
/// user and mount namespace. In this namespace, [tmpfs_over_run]
/// mounts a tmpfs on `/run`. The test then has files in the
/// `/run/secrets/` directory, and other processes do not see them.
/// If `unshare` or user namespaces are not available, this function
/// writes the cause and does not start the test. The mogh_pki tests
/// of the same rule use this method.
#[cfg(target_os = "linux")]
fn run_with_a_tmpfs_over_run(test: &str) {
  let output = std::process::Command::new("unshare")
    .args(["--user", "--map-root-user", "--mount", "--"])
    .arg(std::env::current_exe().unwrap())
    .args([
      "--exact",
      test,
      "--ignored",
      "--nocapture",
      "--test-threads=1",
    ])
    .env(RUN_SECRETS_TEST, "1")
    .output();
  let output = match output {
    Ok(output) => output,
    Err(e) => {
      eprintln!("Can't run unshare, skipping: {e}");
      return;
    }
  };
  let stdout = String::from_utf8_lossy(&output.stdout);
  let stderr = String::from_utf8_lossy(&output.stderr);
  if !output.status.success() && stdout.is_empty() {
    eprintln!("No user namespaces, skipping: {stderr}");
    return;
  }
  assert!(
    output.status.success()
      && stdout.contains("1 passed")
      && !stdout.contains("skipping")
      && !stderr.contains("skipping"),
    "{stdout}\n{stderr}"
  );
}

/// Mounts a tmpfs on `/run` in the namespace of
/// [run_with_a_tmpfs_over_run], the same as the `/run` of a
/// container. Then makes the [RUN_SECRETS] directory. Gives `false`
/// if the process is not in this namespace. The test then does
/// nothing.
#[cfg(target_os = "linux")]
fn tmpfs_over_run() -> bool {
  if std::env::var_os(RUN_SECRETS_TEST).is_none() {
    eprintln!("Not in a mount namespace, skipping");
    return false;
  }
  let status = std::process::Command::new("mount")
    .args(["-t", "tmpfs", "tmpfs", "/run"])
    .status()
    .unwrap();
  assert!(status.success());
  std::fs::create_dir(RUN_SECRETS).unwrap();
  true
}

/// A device key file in `/run/secrets/` is a key that the device
/// cannot rotate (the rule of mogh_pki 4.2.1). Docker Compose writes
/// a secret to this directory again each time that it starts the
/// container. After a rotation, this copy has the previous key,
/// which Cicada does not accept. Starts
/// [key_file_in_run_secrets_in_namespace] with files in the
/// `/run/secrets/` directory of a namespace
/// ([run_with_a_tmpfs_over_run]).
#[cfg(target_os = "linux")]
#[test]
fn a_key_file_in_run_secrets_is_not_rotated() {
  run_with_a_tmpfs_over_run(
    "device::core_tests::key_file_in_run_secrets_in_namespace",
  );
}

/// The key is due (a third of its lifetime is left). The startup
/// check, the check of a process without the supervisor, and the
/// supervisor do not start a rotation and do not write a file. The
/// supervisor sends one request for the expiry of the key, for a
/// warning, and does not send it again. The rotation request of Core
/// does not rotate the key. A recovery is unusable: the device does
/// not send a request, and Core keeps the recovery key. The result is
/// the same with a candidate at `<key>.next` from a previous recovery
/// or rotation.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "run in a user and mount namespace by a_key_file_in_run_secrets_is_not_rotated"]
fn key_file_in_run_secrets_in_namespace() {
  use super::{
    access::Present,
    recover::Unusable,
    rotation::{MaxAge, NotRotatable, OnDemand},
  };

  const N: usize = 75;
  const DAY: u64 = 24 * 60 * 60;
  if !tmpfs_over_run() {
    return;
  }
  let key = std::path::Path::new(RUN_SECRETS).join("device.key");
  generate().private.write_pem_sync(&key).unwrap();
  let address = serve::<N>(None);
  let (device, _) =
    start(key.clone(), &address, Some(RECOVERY_KEY), None);
  let live = live_key(&device);
  {
    let mut state = state::<N>();
    state.device_keys = vec![live.clone()];
    state.recovery_key = Some(made_recovery_key(RECOVERY_KEY));
    // A third of the lifetime is left: the key is due.
    state.key_lifetime = Some((30 * DAY as i64, DAY as i64));
  }
  // The names and the bytes of the files in /run/secrets.
  let files = || {
    let mut files = std::fs::read_dir(RUN_SECRETS)
      .unwrap()
      .map(|entry| {
        let entry = entry.unwrap();
        (entry.file_name(), std::fs::read(entry.path()).unwrap())
      })
      .collect::<Vec<_>>();
    files.sort();
    files
  };
  let before = files();
  let no_requests = Vec::<String>::new();
  assert_eq!(
    device.key_not_rotatable(),
    Some(NotRotatable::DockerSecret(key.clone()))
  );

  // The startup check and the check of a process without the
  // supervisor (the loader) send no request.
  assert_eq!(device.rotation_startup_blocking(), MaxAge::Unknown);
  assert_eq!(requests::<N>(), no_requests);
  let max_age = MaxAge::Known(Some(Duration::from_secs(30 * DAY)));
  let on_demand = OnDemand::new(&device, max_age);
  on_demand.due_now();
  on_demand.check(&device);
  assert_eq!(requests::<N>(), no_requests);
  // A rotation gives the reason, and sends no request.
  let e = device.rotate_now().unwrap_err().to_string();
  assert!(
    e.contains("is in /run/secrets/")
      && e.contains("cannot be rotated"),
    "{e}"
  );
  assert_eq!(requests::<N>(), no_requests);
  // The loader asks for the expiry one time, to warn.
  device.warn_if_unrotatable_key_expires();
  assert_eq!(requests::<N>(), ["Device GetDevicePublicKeyInfo 200"]);

  // The supervisor asks for the expiry at the first check, to warn,
  // and not at the next check. Core's request rotates nothing.
  let runtime = tokio::runtime::Builder::new_multi_thread()
    .worker_threads(2)
    .enable_all()
    .build()
    .unwrap();
  runtime.spawn(super::rotation::supervisor(device.clone(), max_age));
  device.check_key_soon();
  let started = std::time::Instant::now();
  while state::<N>().log.is_empty() {
    assert!(started.elapsed() < Duration::from_secs(10));
    std::thread::sleep(Duration::from_millis(20));
  }
  device.check_key_soon();
  device.request_rotation();
  std::thread::sleep(Duration::from_millis(500));
  runtime.shutdown_timeout(Duration::from_secs(2));
  assert_eq!(requests::<N>(), ["Device GetDevicePublicKeyInfo 200"]);

  // A recovery is unusable. The device sends no request, and Core
  // keeps the recovery key.
  let unusable = |present: Present| {
    let e =
      device.recover(device.access_epoch(), present).unwrap_err();
    assert!(e.is::<Unusable>(), "{e:#}");
    assert!(e.to_string().contains("is in /run/secrets/"), "{e:#}");
    assert_eq!(requests::<N>(), no_requests);
  };
  unusable(Present::Yes);
  // Also with a candidate of an earlier attempt, without a recovery
  // key: the switch to the candidate writes the key file too.
  let candidate = sibling(&key, ".next");
  generate().private.write_pem_sync(&candidate).unwrap();
  let with_candidate = files();
  unusable(Present::NotConfigured);
  assert_eq!(files(), with_candidate);
  std::fs::remove_file(&candidate).unwrap();

  assert_eq!(files(), before);
  assert_eq!(live_key(&device), live);
  let state = state::<N>();
  assert_eq!(state.device_keys, [live]);
  assert!(state.recovery_key.is_some());
}
