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

mod audit;
mod openapi;
mod read;
mod vault;
mod write;

// Test-only re-exports for `crate::db::tests`' full_db_suite (the
// api submodules are private to this one).
#[cfg(test)]
pub(crate) use read::ReadArgs;
#[cfg(test)]
pub(crate) use read::secret::environments_fingerprint;
#[cfg(test)]
pub(crate) use vault::vault_kv_suite;
#[cfg(test)]
pub(crate) use write::WriteArgs;

#[derive(serde::Deserialize)]
struct Variant {
  variant: String,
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
    .nest("/auth", mogh_auth_server::api::router::<CicadaAuthImpl>())
    .nest("/user", user_router())
    .nest("/read", read::router())
    .nest("/write", write::router())
    // Vault / OpenBao compatible KV v2 facade over secrets.
    .nest("/vault/v1", vault::router())
    // .nest("/listener", listener::router())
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
