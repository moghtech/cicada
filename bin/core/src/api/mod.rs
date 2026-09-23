use axum::{Extension, Router, routing::get};
use mogh_error::Json;
use mogh_server::{
  cors::cors_layer, session::memory_session_layer,
  ui::serve_static_ui,
};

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
mod openapi;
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
/// [mogh_logger::current_traceparent]). Nothing from the UI and
/// api key callers.
pub(crate) fn traceparent(
  headers: &axum::http::HeaderMap,
) -> Option<&str> {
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
    .merge(openapi::serve_docs())
    .route("/version", get(|| async { env!("CARGO_PKG_VERSION") }))
    .route(
      "/public_key",
      get(|| async { core_keys().load().public().to_string() }),
    )
    // The auth surface records its writes to the audit trail from
    // its hooks, against the request context the layer provides.
    .nest(
      "/auth",
      mogh_auth_server::api::router::<CicadaAuthImpl>()
        .layer(axum::middleware::from_fn(crate::auth::audit::layer)),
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
