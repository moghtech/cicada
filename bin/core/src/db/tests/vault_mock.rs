//! A Vault / OpenBao KV v2 stand-in for the Vault key and mapping
//! suites: `GET` / `POST /v1/{mount}/data/{path}`, the write
//! honouring check-and-set (`options.cas`) as Vault does, every
//! write recorded, and the auth probe (`GET
//! /v1/auth/token/lookup-self`). The token is not checked.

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
  /// Every write: the location and the request body.
  writes: Mutex<Vec<(String, Value)>>,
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
}

fn not_found() -> Response {
  (StatusCode::NOT_FOUND, Json(json!({ "errors": [] })))
    .into_response()
}

async fn handle(
  State(state): State<Arc<MockState>>,
  request: Request,
) -> Response {
  let method = request.method().clone();
  let path = request.uri().path().to_string();
  if method == Method::GET && path == "/v1/auth/token/lookup-self" {
    return Json(json!({ "data": {} })).into_response();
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
