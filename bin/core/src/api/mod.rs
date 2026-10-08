use axum::{Extension, Router, routing::get};
use cicada_client::openapi::CicadaApi;
use mogh_error::Json;
use mogh_server::{
  cors::cors_layer, openapi::serve_docs,
  session::memory_session_layer, ui::serve_static_ui,
};
use utoipa::OpenApi as _;

use crate::{
  auth::{
    CicadaAuthImpl,
    middleware::{Client, authenticate_request_with_tokens},
  },
  config::{core_config, core_keys},
};

pub(crate) mod read;
mod vault;
pub(crate) mod write;

// Test-only re-exports for `crate::db::tests`' full_db_suite (the
// api submodules are private to this one).
#[cfg(test)]
pub(crate) use read::ReadArgs;
#[cfg(test)]
pub(crate) use read::secret::environments_fingerprint;
#[cfg(test)]
pub(crate) use vault::{vault_auth_suite, vault_kv_suite};
#[cfg(test)]
pub(crate) use write::WriteArgs;

#[derive(serde::Deserialize)]
struct Variant {
  variant: String,
}

/// The W3C `traceparent` an HTTP request carries, when the caller
/// propagates its trace (a device exporting traces sends the span
/// it issued the request under, see
/// [mogh_logger::current_traceparent]). Honoured from devices only
/// (as over the device websocket): a caller supplied trace context
/// decides which trace Core's spans join, so users and api key
/// callers (the UI, scripts) don't get to pick one.
pub(crate) fn traceparent<'a>(
  client: &Client,
  headers: &'a axum::http::HeaderMap,
) -> Option<&'a str> {
  if !matches!(client, Client::Device(_)) {
    return None;
  }
  headers
    .get(cicada_client::TRACEPARENT_HEADER)
    .and_then(|value| value.to_str().ok())
}

/// The span a request's dispatch runs under. With the caller's
/// `traceparent`, the span `make` builds, parented under the remote
/// context: the resolver span nests below it, and both ends land in
/// one trace. Without one, no span of its own — the write
/// resolvers' spans stay roots and reads stay bare, as before.
pub(crate) fn request_span(
  traceparent: Option<&str>,
  make: impl FnOnce() -> tracing::Span,
) -> tracing::Span {
  match traceparent {
    Some(traceparent) => {
      let span = make();
      mogh_logger::set_remote_parent(&span, traceparent);
      span
    }
    None => tracing::Span::none(),
  }
}

/// Buffers a response into its parts and body bytes, for callers
/// that inspect or re-encode responses (create-id lifting, the
/// device websocket's response frames). Response bodies here are
/// in-memory serialized json, so buffering is a copy, not a read
/// — failure is unreachable in practice.
pub(crate) async fn buffer_response(
  response: axum::response::Response,
) -> Result<
  (axum::http::response::Parts, axum::body::Bytes),
  axum::Error,
> {
  let (parts, body) = response.into_parts();
  let bytes = axum::body::to_bytes(body, usize::MAX).await?;
  Ok((parts, bytes))
}

/// The request a `/read/{Type}` or `/write/{Type}` route names,
/// built from its bare params. A name no request has, or params of
/// the wrong shape, are the caller's error: `422`, as the tagged
/// `/read` and `/write` routes' body extractor answers for the same
/// input, never a `500`.
pub(crate) fn request_from_variant<R: serde::de::DeserializeOwned>(
  variant: &str,
  params: serde_json::Value,
) -> mogh_error::Result<R> {
  use mogh_error::{AddStatusCode as _, anyhow::Context as _};
  serde_json::from_value(serde_json::json!({
    "type": variant,
    "params": params,
  }))
  .with_context(|| format!("Failed to deserialize {variant} params"))
  .status_code(axum::http::StatusCode::UNPROCESSABLE_ENTITY)
}

pub fn app() -> Router {
  let config = core_config();
  Router::new()
    .merge(serve_docs("Cicada API Docs", &CicadaApi::openapi()))
    .route("/version", get(|| async { env!("CARGO_PKG_VERSION") }))
    .route(
      "/public_key",
      get(|| async { core_keys().load().public().to_string() }),
    )
    .nest("/auth", auth_router())
    .nest("/supporter", supporter_router())
    .nest("/user", user_router())
    .nest("/read", read::router())
    .nest("/write", write::router())
    // Vault / OpenBao compatible KV v2 facade over secrets.
    .nest("/vault/v1", vault::router())
    // Device realtime api: all periphery read / write traffic
    // plus server-pushed change events and commands.
    .nest("/ws", crate::ws::router())
    // .nest("/client", ts_client::router())
    // A signed request's body must arrive within the timestamp
    // tolerance plus a bounded wait of its timestamp (408 after),
    // on every api reading one: the replay check relies on it.
    .layer(axum::middleware::from_fn(
      crate::auth::replay::body_deadline,
    ))
    .layer(memory_session_layer(config))
    .fallback_service(serve_static_ui(
      &config.ui_path,
      config.ui_index_force_no_cache,
    ))
    .layer(cors_layer(config))
}

/// The auth server's api, nested at `/auth`. It records its writes
/// to the audit trail from its hooks, against the request context
/// the audit layer provides.
pub(crate) fn auth_router() -> Router {
  mogh_auth_server::api::router::<CicadaAuthImpl>()
    .layer(axum::middleware::from_fn(crate::auth::audit::layer))
    // What the audit layer and the auth server read of a body:
    // Core's limit (axum's 2 MiB default, stated).
    .layer(axum::extract::DefaultBodyLimit::max(
      cicada_client::MAX_HTTP_BODY_BYTES,
    ))
    // An expired session is refused before anything reads the body,
    // and not counted as a failed authentication.
    .layer(axum::middleware::from_fn(
      crate::auth::middleware::refuse_expired_sessions::<true>,
    ))
}

/// The supporter key api (mogh_supporter), nested at `/supporter`:
/// the badge's signed key for every user, its management for super
/// admins. Authenticated like the auth management api.
pub(crate) fn supporter_router() -> Router {
  mogh_supporter::server::router::<CicadaAuthImpl>().layer(
    axum::middleware::from_fn(
      crate::auth::middleware::refuse_expired_sessions::<false>,
    ),
  )
}

fn user_router() -> Router {
  Router::new()
    .route(
      "/",
      get(|Extension(client): Extension<Client>| async {
        mogh_error::Ok(Json(client.into_user()?))
      }),
    )
    .layer(axum::middleware::from_fn(
      authenticate_request_with_tokens::<false>,
    ))
}

#[cfg(test)]
mod tests {
  use std::collections::BTreeSet;

  use cicada_client::entities::{
    device::{DeviceId, DeviceRecord},
    typeid::ResourceId as _,
    user::UserEntity,
  };
  use strum::IntoEnumIterator as _;

  use super::*;

  /// Every read / write request is documented at `/docs`, and every
  /// documented `/read/` / `/write/` path is a request. The path
  /// stubs and their `#[openapi(paths(..))]` lists are kept by hand
  /// in cicada_client, beside the dispatcher enums.
  #[test]
  fn openapi_documents_every_request() {
    let api = CicadaApi::openapi();
    let documented = api
      .paths
      .paths
      .keys()
      .filter(|path| {
        path.starts_with("/read/") || path.starts_with("/write/")
      })
      .cloned()
      .collect::<BTreeSet<_>>();
    let served = read::ReadRequestMethod::iter()
      .map(|method| format!("/read/{method}"))
      .chain(
        write::WriteRequestMethod::iter()
          .map(|method| format!("/write/{method}")),
      )
      .collect::<BTreeSet<_>>();
    let undocumented =
      served.difference(&documented).collect::<Vec<_>>();
    let unserved = documented.difference(&served).collect::<Vec<_>>();
    assert!(
      undocumented.is_empty() && unserved.is_empty(),
      "requests missing from the OpenAPI paths: {undocumented:?}; documented paths no request serves: {unserved:?}"
    );
  }

  /// A caller's `traceparent` is honoured from devices only: users
  /// and api key callers can't choose the trace Core's spans join.
  #[test]
  fn traceparent_is_honoured_from_devices_only() {
    let parent =
      "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
      cicada_client::TRACEPARENT_HEADER,
      parent.parse().unwrap(),
    );
    let now = chrono::Utc::now();
    let device = Client::Device(DeviceRecord {
      id: DeviceId::from_u128(1),
      name: String::from("traceparent-device"),
      public_keys: Vec::new(),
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
      key_max_age_secs: 0,
    });
    assert_eq!(traceparent(&device, &headers), Some(parent));
    let user: UserEntity =
      serde_json::from_value(serde_json::json!({
        "id": "user_01m3av7p9cebnayfcrnr07s47g",
        "username": "traceparent-user",
        "avatar": "",
        "enabled": true,
        "password": true,
        "external_logins": [],
        "passkey": false,
        "totp": false,
        "external_skip_2fa": false,
        "groups": [],
        "admin": true,
        "super_admin": true,
        "workload": null,
        "created_at": now,
        "updated_at": now,
      }))
      .unwrap();
    assert_eq!(traceparent(&Client::User(user), &headers), None);
  }

  #[test]
  fn variant_requests_refuse_bad_params_as_client_errors() {
    use crate::api::read::ReadRequest;
    use crate::api::write::WriteRequest;
    let status = |res: mogh_error::Result<ReadRequest>| {
      res.map(|_| ()).unwrap_err().status
    };
    assert!(
      request_from_variant::<ReadRequest>(
        "ListSecrets",
        serde_json::json!({ "terms": ["x"] }),
      )
      .is_ok()
    );
    // Params of the wrong shape (a string where a list goes).
    assert_eq!(
      status(request_from_variant(
        "ListSecrets",
        serde_json::json!({ "terms": "x" }),
      )),
      axum::http::StatusCode::UNPROCESSABLE_ENTITY
    );
    // A name no request has.
    assert_eq!(
      status(request_from_variant(
        "NoSuchRequest",
        serde_json::json!({})
      )),
      axum::http::StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
      request_from_variant::<WriteRequest>(
        "CreateEnvironment",
        serde_json::json!({ "name": 5 }),
      )
      .map(|_| ())
      .unwrap_err()
      .status,
      axum::http::StatusCode::UNPROCESSABLE_ENTITY
    );
  }
}
