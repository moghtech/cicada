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

// pub(crate) so `crate::db::tests`' audit_enrich_suite reaches
// the record / enrich glue.
pub(crate) mod audit;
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

/// An error with its causes, as `{:#}` renders them, for a message
/// a caller or the audit log reads. A failure the auth rate limiter
/// counted ([mogh_rate_limit::FailedAttempt]) ends at the limiter's
/// note, which already repeats the causes below it:
/// `Invalid api key | You have 4 attempts remaining`, not that
/// followed by `: Invalid api key` again.
pub(crate) fn error_text(
  error: &mogh_error::anyhow::Error,
) -> String {
  let failed_attempt = error
    .downcast_ref::<mogh_rate_limit::FailedAttempt>()
    .map(ToString::to_string);
  let mut parts = Vec::new();
  for cause in error.chain() {
    let text = cause.to_string();
    let last = failed_attempt.as_deref() == Some(text.as_str());
    parts.push(text);
    if last {
      break;
    }
  }
  parts.join(": ")
}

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

pub fn app() -> Router {
  let config = core_config();
  Router::new()
    .merge(serve_docs("Cicada API Docs", &CicadaApi::openapi()))
    .route("/version", get(|| async { env!("CARGO_PKG_VERSION") }))
    .route(
      "/public_key",
      get(|| async { core_keys().load().public().to_string() }),
    )
    // The auth surface records its writes to the audit trail from
    // its hooks, against the request context the layer provides.
    // Its credential hook sees no headers either: the replay layer
    // keeps a signed request's signature at hand for it.
    .nest(
      "/auth",
      mogh_auth_server::api::router::<CicadaAuthImpl>()
        .layer(axum::middleware::from_fn(crate::auth::audit::layer))
        .layer(axum::middleware::from_fn(crate::auth::replay::layer))
        // What the audit layer and the auth server read of a body:
        // Core's limit (axum's 2 MiB default, stated).
        .layer(axum::extract::DefaultBodyLimit::max(
          cicada_client::MAX_HTTP_BODY_BYTES,
        )),
    )
    // The supporter key api (mogh_supporter): the badge's signed key
    // for every user, its management for super admins. Authenticated
    // like the auth management api, whose credential hook checks a
    // signed request's signature for a replay: the replay layer
    // keeps it at hand, as for `/auth`.
    .nest(
      "/supporter",
      mogh_supporter::server::router::<CicadaAuthImpl>()
        .layer(axum::middleware::from_fn(crate::auth::replay::layer)),
    )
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
  use cicada_client::entities::{
    device::{DeviceId, DeviceRecord},
    typeid::ResourceId as _,
    user::UserEntity,
  };

  use super::*;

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
}
