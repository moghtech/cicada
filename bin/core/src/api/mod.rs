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
  config::{core_config, core_id},
};

pub(crate) mod read;
pub(crate) mod requirement;
mod vault;
pub(crate) mod write;

// Test-only re-exports for `crate::db::tests`' full_db_suite (the
// api submodules are private to this one).
#[cfg(test)]
pub(crate) use read::ReadArgs;
#[cfg(test)]
pub(crate) use read::secret::environments_fingerprint;
#[cfg(test)]
pub(crate) use vault::{
  vault_auth_suite, vault_capability_suite, vault_kv_suite,
  vault_retention_suite,
};
#[cfg(test)]
pub(crate) use write::WriteArgs;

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
    .route("/id", get(|| async { core_id() }))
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
    .layer(memory_session_layer(config))
    .fallback_service(serve_static_ui(
      &config.ui_directory,
      config.ui_index_force_no_cache,
    ))
    .layer(cors_layer(config))
}

/// The auth server's api, nested at `/auth`. It records its writes
/// to the audit trail from its hooks, against the request context
/// the auth server scopes for each request (see
/// [crate::auth::audit]).
pub(crate) fn auth_router() -> Router {
  mogh_auth_server::api::router::<CicadaAuthImpl>()
    // The management api takes a short lived api token in
    // X-API-TOKEN too, as the request apis do.
    .layer(axum::middleware::from_fn(manage_api_token_as_bearer))
    .layer(axum::middleware::from_fn(crate::auth::audit::refinable))
    // What the auth server reads of a body: Core's limit (axum's
    // 2 MiB default, stated).
    .layer(axum::extract::DefaultBodyLimit::max(
      cicada_client::MAX_HTTP_BODY_BYTES,
    ))
    // Outermost, so it covers the layers' errors too.
    .layer(hide_auth_server_errors())
}

/// Applies
/// [api_token_as_bearer](crate::auth::middleware::api_token_as_bearer)
/// only to the `/manage` requests. The other auth paths (the logins,
/// the token exchange) do not accept an api token.
async fn manage_api_token_as_bearer(
  ip: mogh_auth_server::request_ip::RequestIp,
  req: axum::extract::Request,
  next: axum::middleware::Next,
) -> mogh_error::Result<axum::response::Response> {
  if req.uri().path().starts_with("/manage") {
    crate::auth::middleware::api_token_as_bearer(ip, req, next).await
  } else {
    Ok(next.run(req).await)
  }
}

/// How the auth router answers a server error (5xx): with its
/// top-level message alone, the chain of causes only in Core's log
/// (target `mogh_error`). The logins, sign ups and external login
/// routes answer anyone, and the causes of a database error name
/// internals, while the top-level message is Core's own (its
/// queries add one, "Failed to query database for user") or a
/// reason meant for the user (a 503 "TOTP codes can't be checked
/// right now: ... log in with a recovery code"), which the status'
/// reason alone would lose. Two paths keep the whole error: the
/// management api (`/manage`), whose requests authenticate first,
/// and the token exchange (`/token`), whose 503 is an OAuth error
/// body its clients parse.
fn hide_auth_server_errors() -> mogh_error::HideServerErrorDetailsLayer
{
  mogh_error::hide_server_error_details(
    mogh_error::ServerErrorDetail::Message,
  )
  .except(|path| path.starts_with("/manage") || path == "/token")
}

/// The supporter key api (mogh_supporter), nested at `/supporter`:
/// the badge's signed key for every user, its management for
/// admins. Authenticated like the auth management api, see
/// [hide_supporter_server_errors] for its server errors.
pub(crate) fn supporter_router() -> Router {
  mogh_supporter::server::router::<CicadaAuthImpl>()
    // A short lived api token in X-API-TOKEN, as the request apis
    // take it.
    .layer(axum::middleware::from_fn(
      crate::auth::middleware::api_token_as_bearer,
    ))
    .layer(hide_supporter_server_errors())
}

/// How the supporter router answers a server error (5xx): with its
/// top-level message alone, the causes only in Core's log, as the
/// auth router's logins. The authentication runs inside the router,
/// so any bearer reaches its errors, and the causes of a database
/// error name internals (the connection target, the query).
fn hide_supporter_server_errors()
-> mogh_error::HideServerErrorDetailsLayer {
  mogh_error::hide_server_error_details(
    mogh_error::ServerErrorDetail::Message,
  )
}

fn user_router() -> Router {
  Router::new()
    .route(
      "/",
      // The caller as authentication found it, with its external
      // logins (authentication leaves them out, no check reads them).
      get(|Extension(client): Extension<Client>| async {
        let user = client.into_user()?;
        mogh_error::Ok(Json(
          crate::db::query::user::get_user_entity(user.id.0).await?,
        ))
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
      delete_after_disconnect_secs: 0,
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
        "workload": null,
        "created_at": now,
        "updated_at": now,
      }))
      .unwrap();
    assert_eq!(traceparent(&Client::User(user), &headers), None);
  }

  /// The auth router keeps a server error's causes from the routes
  /// which answer anyone (their top-level message stays, Core's own
  /// or a reason meant for the user), and leaves the management
  /// api's and the token exchange's whole.
  #[tokio::test]
  async fn auth_server_errors_are_hidden_outside_manage_and_token() {
    use axum::{body::Body, routing::post};
    use mogh_error::{
      AddStatusCode as _,
      anyhow::{Context as _, anyhow},
    };
    use tower::ServiceExt as _;
    async fn failing() -> mogh_error::Result<()> {
      Err(anyhow!("db.internal:5432 refused the connection"))
        .context("Failed to get user")
        .status_code(axum::http::StatusCode::INTERNAL_SERVER_ERROR)
    }
    let app = Router::new()
      .route("/login/LoginLocalUser", post(failing))
      .route("/external/oidc/callback", post(failing))
      .route("/manage/CreateApiKey", post(failing))
      .route("/token", post(failing))
      .layer(hide_auth_server_errors());
    let body_of = async |path: &str| {
      let response = app
        .clone()
        .oneshot(
          axum::http::Request::post(path)
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
      assert_eq!(response.status(), 500, "{path}");
      let body = axum::body::to_bytes(response.into_body(), 1 << 16)
        .await
        .unwrap();
      String::from_utf8(body.to_vec()).unwrap()
    };
    for hidden in ["/login/LoginLocalUser", "/external/oidc/callback"]
    {
      let body = body_of(hidden).await;
      assert!(body.contains("Failed to get user"), "{body}");
      assert!(!body.contains("db.internal"), "{hidden}: {body}");
    }
    for kept in ["/manage/CreateApiKey", "/token"] {
      let body = body_of(kept).await;
      assert!(body.contains("db.internal"), "{kept}: {body}");
    }
  }

  /// The supporter router keeps a server error's causes from every
  /// route (any bearer reaches them): its top-level message stays.
  #[tokio::test]
  async fn supporter_server_errors_are_hidden() {
    use axum::{body::Body, routing::post};
    use mogh_error::{
      AddStatusCode as _,
      anyhow::{Context as _, anyhow},
    };
    use tower::ServiceExt as _;
    async fn failing() -> mogh_error::Result<()> {
      Err(anyhow!("db.internal:5432 refused the connection"))
        .context("Failed to get user")
        .status_code(axum::http::StatusCode::INTERNAL_SERVER_ERROR)
    }
    let app = Router::new()
      .route("/read/GetSupporterKey", post(failing))
      .route("/write/UpdateSupporterKey", post(failing))
      .layer(hide_supporter_server_errors());
    for path in ["/read/GetSupporterKey", "/write/UpdateSupporterKey"]
    {
      let response = app
        .clone()
        .oneshot(
          axum::http::Request::post(path)
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
      assert_eq!(response.status(), 500, "{path}");
      let body = axum::body::to_bytes(response.into_body(), 1 << 16)
        .await
        .unwrap();
      let body = String::from_utf8(body.to_vec()).unwrap();
      assert!(body.contains("Failed to get user"), "{path}: {body}");
      assert!(!body.contains("db.internal"), "{path}: {body}");
    }
  }

  /// The `/read/{Type}` and `/write/{Type}` routes build their
  /// request with [mogh_error::variant_request]: a name no request
  /// has, or params of the wrong shape, are the caller's error
  /// (`422`, as the tagged routes' body extractor answers), never a
  /// `500`, and the error never repeats a param's value (a secret's
  /// value is a param of the secret writes).
  #[test]
  fn variant_requests_refuse_bad_params_as_client_errors() {
    use mogh_error::variant_request;

    use crate::api::read::ReadRequest;
    use crate::api::write::WriteRequest;
    let refused = |res: mogh_error::Result<ReadRequest>| {
      let e = res.map(|_| ()).unwrap_err();
      (e.status, format!("{:#}", e.error))
    };
    assert!(
      variant_request::<ReadRequest>(
        "ListSecrets",
        serde_json::json!({ "terms": ["x"] }),
      )
      .is_ok()
    );
    // Params of the wrong shape (a string where a list goes): the
    // field is named, its value is not.
    let (status, error) = refused(variant_request(
      "ListSecrets",
      serde_json::json!({ "terms": "hunter2" }),
    ));
    assert_eq!(status, axum::http::StatusCode::UNPROCESSABLE_ENTITY);
    assert!(error.contains("terms"), "{error}");
    assert!(!error.contains("hunter2"), "{error}");
    // A name no request has.
    let (status, error) = refused(variant_request(
      "NoSuchRequest",
      serde_json::json!({}),
    ));
    assert_eq!(status, axum::http::StatusCode::UNPROCESSABLE_ENTITY);
    assert!(error.contains("NoSuchRequest"), "{error}");
    let e = variant_request::<WriteRequest>(
      "CreateEnvironment",
      serde_json::json!({ "name": 5 }),
    )
    .map(|_| ())
    .unwrap_err();
    assert_eq!(
      e.status,
      axum::http::StatusCode::UNPROCESSABLE_ENTITY
    );
  }
}
