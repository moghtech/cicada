//! A Vault / OpenBao KV v2 stand-in for the Vault key and mapping
//! suites: `GET` / `POST /v1/{mount}/data/{path}`, the write
//! honouring check-and-set (`options.cas`) as Vault does, every
//! write and every data read recorded, the metadata of a secret (`GET
//! /v1/{mount}/metadata/{path}`, its version) and the listing of a
//! folder (the same with `?list=true`: the names right under it,
//! folders with a trailing `/`), and the auth probe (`GET
//! /v1/auth/token/lookup-self`). The token is not checked; the
//! namespace can be ([MockVault::require_namespace]): a request
//! without it is refused like Vault refuses a token outside its
//! namespace (403).

use std::{
  collections::HashMap,
  net::SocketAddr,
  sync::{Arc, Mutex},
};

use axum::{
  Json, Router,
  extract::{Request, State},
  http::{Method, StatusCode},
  response::{IntoResponse as _, Response},
};
use serde_json::{Map, Value, json};
use tokio::sync::Notify;

/// One KV secret: its current version and that version's data
/// (None while deleted or destroyed).
#[derive(Default)]
struct Secret {
  version: u64,
  data: Option<Map<String, Value>>,
}

#[derive(Default)]
struct MockState {
  /// By `{mount}/{path}`.
  secrets: Mutex<HashMap<String, Secret>>,
  /// Locations whose next read answers 404 and then plants the
  /// data, as a concurrent client's write landing right after the
  /// read.
  races: Mutex<HashMap<String, Map<String, Value>>>,
  /// The requests that the mock holds, by their path and query.
  held: Mutex<HashMap<String, Arc<Held>>>,
  /// Every write: the location and the request body.
  writes: Mutex<Vec<(String, Value)>>,
  /// Every KV data read: the location.
  reads: Mutex<Vec<String>>,
  /// The `X-Vault-Namespace` every request must carry, when set.
  namespace: Mutex<Option<String>>,
}

/// A request that the mock holds ([MockVault::hold]).
#[derive(Default)]
pub(crate) struct Held {
  /// The mock has the response to the request.
  pub arrived: Notify,
  /// The mock can send the response.
  pub release: Notify,
}

/// The mock, served on a loopback port until the test runtime
/// ends.
pub(crate) struct MockVault {
  pub addr: SocketAddr,
  state: Arc<MockState>,
}

impl MockVault {
  pub async fn start() -> MockVault {
    let listener =
      tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(MockState::default());
    let app =
      Router::new().fallback(handle).with_state(state.clone());
    tokio::spawn(async move {
      axum::serve(listener, app).await.unwrap();
    });
    MockVault { addr, state }
  }

  /// `http://127.0.0.1:{port}`.
  pub fn endpoint(&self) -> String {
    format!("http://{}", self.addr)
  }

  /// Writes a new version of the secret at `location`.
  pub fn put(&self, location: &str, data: Value) {
    let mut secrets = self.state.secrets.lock().unwrap();
    let secret = secrets.entry(location.to_string()).or_default();
    secret.version += 1;
    secret.data = data.as_object().cloned();
  }

  /// Soft deletes the current version of the secret at `location`.
  pub fn delete_current(&self, location: &str) {
    if let Some(secret) =
      self.state.secrets.lock().unwrap().get_mut(location)
    {
      secret.data = None;
    }
  }

  /// The next read of `location` answers 404, then `data` lands
  /// there (another client's create winning the race).
  pub fn race(&self, location: &str, data: Value) {
    self.state.races.lock().unwrap().insert(
      location.to_string(),
      data.as_object().cloned().unwrap_or_default(),
    );
  }

  /// Holds the next request of `url`, a path with its query. The mock
  /// makes the response immediately, and sends it after
  /// [Held::release].
  pub fn hold(&self, url: &str) -> Arc<Held> {
    let held = Arc::<Held>::default();
    let mut all = self.state.held.lock().unwrap();
    all.insert(url.to_string(), held.clone());
    held
  }

  /// The current version's data at `location`.
  pub fn get(&self, location: &str) -> Option<Value> {
    self
      .state
      .secrets
      .lock()
      .unwrap()
      .get(location)
      .and_then(|secret| secret.data.clone())
      .map(Value::Object)
  }

  /// The writes received so far: location and request body.
  pub fn writes(&self) -> Vec<(String, Value)> {
    self.state.writes.lock().unwrap().clone()
  }

  /// The KV data reads received so far: their locations.
  pub fn reads(&self) -> Vec<String> {
    self.state.reads.lock().unwrap().clone()
  }

  /// Refuse (403) every request not sent in `namespace`.
  pub fn require_namespace(&self, namespace: &str) {
    *self.state.namespace.lock().unwrap() =
      Some(namespace.to_string());
  }
}

fn not_found() -> Response {
  (StatusCode::NOT_FOUND, Json(json!({ "errors": [] })))
    .into_response()
}

async fn handle(
  State(state): State<Arc<MockState>>,
  request: Request,
) -> Response {
  let url = request.uri().to_string();
  let held = state.held.lock().unwrap().remove(&url);
  let response = respond(State(state), request).await;
  if let Some(held) = held {
    held.arrived.notify_one();
    held.release.notified().await;
  }
  response
}

async fn respond(
  State(state): State<Arc<MockState>>,
  request: Request,
) -> Response {
  let method = request.method().clone();
  let path = request.uri().path().to_string();
  if let Some(namespace) = &*state.namespace.lock().unwrap()
    && request
      .headers()
      .get("x-vault-namespace")
      .and_then(|value| value.to_str().ok())
      != Some(namespace.as_str())
  {
    return (
      StatusCode::FORBIDDEN,
      Json(json!({ "errors": ["permission denied"] })),
    )
      .into_response();
  }
  if method == Method::GET && path == "/v1/auth/token/lookup-self" {
    return Json(json!({ "data": {} })).into_response();
  }
  if method == Method::GET
    && let Some((mount, location)) = path
      .strip_prefix("/v1/")
      .and_then(|rest| rest.split_once("/metadata/"))
  {
    let location = format!("{mount}/{location}");
    let list = request.uri().query().is_some_and(|query| {
      query.split('&').any(|q| q == "list=true")
    });
    let secrets = state.secrets.lock().unwrap();
    if list {
      let prefix = format!("{}/", location.trim_end_matches('/'));
      let mut keys = secrets
        .keys()
        .filter_map(|key| key.strip_prefix(&prefix))
        .map(|rest| match rest.split_once('/') {
          Some((folder, _)) => format!("{folder}/"),
          None => rest.to_string(),
        })
        .collect::<Vec<_>>();
      keys.sort();
      keys.dedup();
      if keys.is_empty() {
        return not_found();
      }
      return Json(json!({ "data": { "keys": keys } }))
        .into_response();
    }
    return match secrets.get(&location) {
      Some(secret) => Json(json!({
        "data": {
          "current_version": secret.version,
          "updated_time": format!("v{}", secret.version),
          "versions": {
            secret.version.to_string(): {
              "deletion_time": if secret.data.is_some() { "" } else { "deleted" },
              "destroyed": false,
            }
          }
        }
      }))
      .into_response(),
      None => not_found(),
    };
  }
  let Some((mount, location)) = path
    .strip_prefix("/v1/")
    .and_then(|rest| rest.split_once("/data/"))
  else {
    return not_found();
  };
  let location = format!("{mount}/{location}");
  match method {
    Method::GET => {
      state.reads.lock().unwrap().push(location.clone());
      if let Some(planted) =
        state.races.lock().unwrap().remove(&location)
      {
        let mut secrets = state.secrets.lock().unwrap();
        let secret = secrets.entry(location).or_default();
        secret.version += 1;
        secret.data = Some(planted);
        return not_found();
      }
      let secrets = state.secrets.lock().unwrap();
      match secrets.get(&location) {
        Some(Secret {
          version,
          data: Some(data),
        }) => Json(json!({
          "data": { "data": data, "metadata": { "version": version } }
        }))
        .into_response(),
        _ => not_found(),
      }
    }
    Method::POST | Method::PUT => {
      let body =
        axum::body::to_bytes(request.into_body(), usize::MAX)
          .await
          .unwrap();
      let body: Value = serde_json::from_slice(&body).unwrap();
      state
        .writes
        .lock()
        .unwrap()
        .push((location.clone(), body.clone()));
      let mut secrets = state.secrets.lock().unwrap();
      let current =
        secrets.get(&location).map_or(0, |secret| secret.version);
      if let Some(cas) =
        body.pointer("/options/cas").and_then(Value::as_u64)
        && cas != current
      {
        return (
          StatusCode::BAD_REQUEST,
          Json(json!({
            "errors": [
              "check-and-set parameter did not match the current version"
            ]
          })),
        )
          .into_response();
      }
      let secret = secrets.entry(location).or_default();
      secret.version += 1;
      secret.data = body["data"].as_object().cloned();
      Json(json!({ "data": { "version": secret.version } }))
        .into_response()
    }
    _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
  }
}
