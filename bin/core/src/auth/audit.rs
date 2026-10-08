//! The audit trail of the auth surface (`/auth`): every write the
//! auth server makes through the [AuthImpl](super::CicadaAuthImpl)
//! hooks which changes how someone can log in, or what they may
//! do, lands in the `logs` table like a `/write` request would.
//!
//! The hooks receive ids, never the request: [layer] runs on the
//! nested router and puts what a record needs (the client ip, the
//! request method, the caller when a management request carries a
//! session jwt) in a task local, which the hooks read through
//! [record]. A
//! request carrying an api key instead (the provider and issuer
//! management, for automation) is named by the credential override
//! once it has verified the key ([set_actor]), and a request whose
//! flow only a hook tells apart is renamed after what it turned
//! out to be, for its records from then on ([set_method]: the
//! callback of an external login completing a link,
//! `LinkExternalLogin`, rather than a login). Hooks called outside
//! a request (tests) record nothing; Core's own work at startup runs
//! in a [system_scoped] context, recorded as the `System` actor.
//!
//! Only successful writes and the hooks' own failures are
//! recorded: a request the auth server refuses before its hook
//! (bad input, no permission, a stale session) leaves no record,
//! unlike the `/write` dispatcher's per-request rows, and neither
//! does a failure with nobody to attribute it to (a sign up or
//! token exchange whose insert failed: the actor would have been
//! the user it did not create). Logins are recorded through the
//! auth server's `record_login` hook, once per granted session or
//! token (`Login` operations); refused ones are not.

use std::{
  net::IpAddr,
  sync::{Arc, OnceLock},
};

use axum::{
  body::{Body, Bytes},
  extract::{FromRequest as _, Request},
  middleware::Next,
  response::{IntoResponse as _, Response},
};
use cicada_client::entities::{
  ClientType, Iso8601Timestamp, log::LogOperation,
  typeid::ResourceId as _, user::UserId,
};
use mogh_auth_server::{
  middleware::{extract_request_jwt, get_jwt_user_id},
  request_ip::RequestIp,
};
use mogh_error::{AddStatusCodeError as _, anyhow::anyhow};
use uuid::Uuid;

use crate::audit::{AuditActor, AuditTarget, record_actor};

/// What the records of one auth request share.
#[derive(Clone)]
struct RequestContext {
  ip: IpAddr,
  /// The auth api request name (`CreateApiKey`), or the flow
  /// for the browser navigations (`ExternalLoginCallback`), as
  /// [layer] derived it from the request.
  method: String,
  /// What a hook found the request to be instead ([set_method]):
  /// the callback of an external login completing a link
  /// (`LinkExternalLogin`). Names the records from then on.
  refined_method: Arc<OnceLock<String>>,
  /// The caller of a management request: the user of the session
  /// jwt it carries, or of its api key once verified
  /// ([set_actor]).
  actor: Arc<OnceLock<Uuid>>,
  /// Core's own work outside any request ([system_scoped]): records
  /// name the `System` actor.
  system: bool,
}

impl RequestContext {
  /// The name of the request's records: what a hook found the
  /// request to be, else the name the layer derived.
  fn method(&self) -> String {
    self.refined_method.get().unwrap_or(&self.method).clone()
  }
}

tokio::task_local! {
  static CONTEXT: RequestContext;
}

/// The middleware on the `/auth` router: derives the context and
/// runs the request inside it. The jwt is only decoded, never
/// authenticated here: the auth server does that, and a request
/// with a bad one is refused before any hook could record.
///
/// Only a management request acts for the session it carries. A jwt
/// riding on any other request (a login, a sign up, an external
/// login's callback, a token exchange), which the auth server
/// ignores there, names nobody: those records name the user the
/// hook acted for, who logged in, was created or linked.
pub async fn layer(
  RequestIp(ip): RequestIp,
  req: Request,
  next: Next,
) -> Response {
  let manage = super::middleware::is_manage_path(req.uri().path());
  // As the auth server reads it: `Bearer <jwt>` (the scheme in any
  // case) or the bare jwt.
  let actor = manage
    .then(|| extract_request_jwt(req.headers()).ok().flatten())
    .flatten()
    .and_then(|jwt| {
      get_jwt_user_id(&super::CicadaAuthImpl, &jwt).ok()
    })
    .and_then(|user_id| UserId(user_id).to_u128().ok())
    .map(Uuid::from_u128);
  let (req, method) = match method_of_request(req).await {
    Ok(named) => named,
    Err(refused) => return refused.into_response(),
  };
  scoped(ip, method, actor, next.run(req)).await
}

/// Runs `fut` as a request of the auth surface, so the hooks it
/// reaches record against it: for the exchange the Vault api
/// serves (`auth/jwt/login`), which never passes through the
/// layer. `actor` is the session's user, if the request has one.
pub async fn scoped<T>(
  ip: IpAddr,
  method: impl Into<String>,
  actor: Option<Uuid>,
  fut: impl Future<Output = T>,
) -> T {
  let context = RequestContext {
    ip,
    method: method.into(),
    refined_method: Arc::default(),
    actor: Arc::new(actor.map(OnceLock::from).unwrap_or_default()),
    system: false,
  };
  CONTEXT.scope(context, fut).await
}

/// Runs `fut` as Core's own work, outside any request (the startup
/// sync of the workload users): its records name the `System`
/// actor ([AuditActor::system]), with the ip `0.0.0.0` and `method`.
pub async fn system_scoped<T>(
  method: impl Into<String>,
  fut: impl Future<Output = T>,
) -> T {
  let context = RequestContext {
    ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
    method: method.into(),
    refined_method: Arc::default(),
    actor: Arc::default(),
    system: true,
  };
  CONTEXT.scope(context, fut).await
}

/// Names the caller of the request in progress, for its records:
/// the credential override calls it once it has verified an api
/// key (a session jwt names the caller from the layer already; a
/// second name for the same request is left alone). Nothing
/// happens outside a request.
pub fn set_actor(user_id: &str) {
  let Some(actor) = UserId(user_id.to_string())
    .to_u128()
    .ok()
    .map(Uuid::from_u128)
  else {
    return;
  };
  let _ = CONTEXT.try_with(|context| {
    let _ = context.actor.set(actor);
  });
}

/// Names the request in progress after what a hook found it to
/// be, for its records from then on: the callback of an external
/// login is named for the login a callback usually completes
/// (`ExternalLoginCallback`), and the link hook renames the one
/// completing a link (`LinkExternalLogin`), for its own record and
/// the sync of the provider's report that follows it. The first
/// name sticks; nothing happens outside a request.
pub fn set_method(method: impl Into<String>) {
  let method = method.into();
  let _ = CONTEXT.try_with(|context| {
    let _ = context.refined_method.set(method);
  });
}

/// The name of the auth api request in progress (`CreateApiKey`),
/// as [layer] derived it: from the path, or from the body's `type`
/// on the untyped roots (the root's own name when the body could
/// not be read); or as a hook refined it ([set_method]). `None`
/// outside a request.
pub fn current_method() -> Option<String> {
  CONTEXT.try_with(RequestContext::method).ok()
}

/// The request name, from the path, or for the untyped roots from
/// the body's `type` (read whole and put back as it came: a signed
/// request's signature covers those exact bytes). The root's own
/// name when the body is no typed request. A body the auth server
/// wouldn't read either (over the router's limit,
/// [MAX_HTTP_BODY_BYTES](cicada_client::MAX_HTTP_BODY_BYTES), 413)
/// or which failed to arrive is refused here, as the auth server
/// would.
async fn method_of_request(
  req: Request,
) -> mogh_error::Result<(Request, String)> {
  let path = req.uri().path().trim_matches('/').to_string();
  if path != "manage" && path != "login" {
    return Ok((req, method_of(&path)));
  }
  let (parts, body) = req.into_parts();
  // As the auth server reads it: limited by the router's
  // DefaultBodyLimit (2 MiB).
  let bytes = Bytes::from_request(
    Request::from_parts(parts.clone(), body),
    &(),
  )
  .await
  .map_err(|rejection| {
    anyhow!(rejection.body_text()).status_code(rejection.status())
  })?;
  #[derive(serde::Deserialize)]
  struct Typed {
    r#type: String,
  }
  let method = serde_json::from_slice::<Typed>(&bytes)
    .map(|typed| typed.r#type)
    .unwrap_or(path);
  Ok((Request::from_parts(parts, Body::from(bytes)), method))
}

/// The request name behind a path of the auth router (the nested
/// router sees it without the `/auth` prefix).
fn method_of(path: &str) -> String {
  let path = path.trim_matches('/');
  if let Some(request) = path
    .strip_prefix("manage/")
    .or_else(|| path.strip_prefix("login/"))
  {
    return request.to_string();
  }
  match path {
    "token" => String::from("TokenExchange"),
    // A login's, or a link's: the link hook renames the latter
    // ([set_method]).
    path if path.ends_with("/callback") => {
      String::from("ExternalLoginCallback")
    }
    path if path.ends_with("/login") => String::from("ExternalLogin"),
    path if path.ends_with("/link") => String::from("ExternalLink"),
    path => path.to_string(),
  }
  .replace('/', "")
}

/// Records what a hook did, for the request it runs in.
///
/// `subject` is the user the hook acted for, and stands in as the
/// actor of every request but a management one (which names the
/// caller, see [layer]): a login, a sign up, the browser
/// navigations of an external login (a link), and the token
/// exchange. The actor of a sign up is the user it created.
/// Nothing is recorded outside a request, or without anyone to
/// attribute it to.
pub fn record(
  operation: LogOperation,
  subject: Option<&str>,
  target: Option<AuditTarget>,
  error: Option<&mogh_error::Error>,
) {
  record_inner(operation, subject, target, error, None);
}

/// [record] for a granted login (a `Login` operation, never an
/// error): also stamps when the credential the login issued
/// expires. `subject` is the user who logged in.
pub fn record_granted_login(
  subject: &str,
  target: Option<AuditTarget>,
  expires_at: Iso8601Timestamp,
) {
  record_inner(
    LogOperation::Login,
    Some(subject),
    target,
    None,
    Some(expires_at),
  );
}

fn record_inner(
  operation: LogOperation,
  subject: Option<&str>,
  target: Option<AuditTarget>,
  error: Option<&mogh_error::Error>,
  login_expires_at: Option<Iso8601Timestamp>,
) {
  let Ok(context) = CONTEXT.try_with(Clone::clone) else {
    return;
  };
  let Some(actor) = actor_of(&context, subject) else {
    return;
  };
  record_actor(
    operation,
    context.method(),
    actor,
    context.ip,
    target.into_iter().collect(),
    error,
    login_expires_at,
  );
}

/// Who the records of the context are made by: Core in a
/// [system_scoped] context, else the caller (see [record]).
fn actor_of(
  context: &RequestContext,
  subject: Option<&str>,
) -> Option<AuditActor> {
  if context.system {
    return Some(AuditActor::system());
  }
  let subject = subject
    .and_then(|id| UserId(id.to_string()).to_u128().ok())
    .map(Uuid::from_u128);
  let actor = context.actor.get().copied().or(subject)?;
  Some(AuditActor {
    kind: ClientType::User,
    id: actor,
    name: None,
  })
}

/// Records one row per target, for the request (or [system_scoped]
/// work) in progress: what a hook did to several resources at
/// once (the workload users an issuer's save changed). Nothing
/// without targets (unlike [record], no target-less row), outside a
/// request, or without anyone to attribute it to.
pub fn record_targets(
  operation: LogOperation,
  targets: Vec<AuditTarget>,
) {
  if targets.is_empty() {
    return;
  }
  let Ok(context) = CONTEXT.try_with(Clone::clone) else {
    return;
  };
  let Some(actor) = actor_of(&context, None) else {
    return;
  };
  record_actor(
    operation,
    context.method(),
    actor,
    context.ip,
    targets,
    None,
    None,
  );
}

/// [record] around a hook's result: recorded either way, and
/// handed back unchanged. `target` sees the outcome, so a create
/// can point at the row it made.
pub fn recorded<T>(
  operation: LogOperation,
  subject: Option<&str>,
  target: impl FnOnce(&mogh_error::Result<T>) -> Option<AuditTarget>,
  result: mogh_error::Result<T>,
) -> mogh_error::Result<T> {
  record(operation, subject, target(&result), result.as_ref().err());
  result
}

/// The user a hook acted for, as the record's target.
pub fn user_target(user_id: &str) -> Option<AuditTarget> {
  AuditTarget::id(
    cicada_client::entities::log::LogTargetKind::User,
    &UserId(user_id.to_string()),
  )
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn untyped_root_requests_are_named_from_the_body() {
    let post = |path: &str, body: &str| {
      axum::http::Request::post(path)
        .body(Body::from(body.to_string()))
        .unwrap()
    };
    let (req, method) = method_of_request(post(
      "/manage",
      r#"{"type":"DeleteExternalLoginProvider","params":{"id":"x"}}"#,
    ))
    .await
    .unwrap();
    assert_eq!(method, "DeleteExternalLoginProvider");
    // The body is put back for the auth server.
    let body = axum::body::to_bytes(req.into_body(), 1 << 16)
      .await
      .unwrap();
    assert!(body.starts_with(b"{\"type\""));
    let (_, method) =
      method_of_request(post("/login", "not json")).await.unwrap();
    assert_eq!(method, "login");
    let (_, method) =
      method_of_request(post("/manage/CreateApiKey", "{}"))
        .await
        .unwrap();
    assert_eq!(method, "CreateApiKey");
  }

  /// A root request's body is kept whole up to Core's body limit
  /// (a signed one's signature covers the exact bytes: the audit
  /// layer used to drop bodies over 256 KiB, failing the signature
  /// with 401), and refused above it (413) as the auth server
  /// would.
  #[tokio::test]
  async fn large_root_bodies_are_passed_on_whole() {
    let post = |body: Vec<u8>| {
      axum::http::Request::post("/manage")
        .body(Body::from(body))
        .unwrap()
    };
    let padding = "x".repeat(300 * 1024);
    let typed = format!(
      r#"{{"type":"UpdateTrustedIssuer","params":{{"pad":"{padding}"}}}}"#
    )
    .into_bytes();
    let (req, method) =
      method_of_request(post(typed.clone())).await.unwrap();
    assert_eq!(method, "UpdateTrustedIssuer");
    let body = axum::body::to_bytes(req.into_body(), usize::MAX)
      .await
      .unwrap();
    assert_eq!(&body[..], &typed[..]);
    // Not a typed request: the root's name, the bytes as they came.
    let untyped = format!("not json {padding}").into_bytes();
    let (req, method) =
      method_of_request(post(untyped.clone())).await.unwrap();
    assert_eq!(method, "manage");
    let body = axum::body::to_bytes(req.into_body(), usize::MAX)
      .await
      .unwrap();
    assert_eq!(&body[..], &untyped[..]);
    // Right at the limit: passed on.
    let (req, _) = method_of_request(post(vec![
      b' ';
      cicada_client::MAX_HTTP_BODY_BYTES
    ]))
    .await
    .unwrap();
    let body = axum::body::to_bytes(req.into_body(), usize::MAX)
      .await
      .unwrap();
    assert_eq!(body.len(), cicada_client::MAX_HTTP_BODY_BYTES);
    // Over it: 413.
    let Err(refused) = method_of_request(post(vec![
      b' ';
      cicada_client::MAX_HTTP_BODY_BYTES
        + 1
    ]))
    .await
    else {
      panic!("a body over the limit must be refused");
    };
    assert_eq!(
      refused.status,
      axum::http::StatusCode::PAYLOAD_TOO_LARGE
    );
  }

  #[test]
  fn method_names_follow_the_auth_router() {
    assert_eq!(method_of("/manage/CreateApiKey"), "CreateApiKey");
    assert_eq!(
      method_of("/login/SignUpLocalUser"),
      "SignUpLocalUser"
    );
    assert_eq!(method_of("/token"), "TokenExchange");
    assert_eq!(
      method_of("/external/a1B2/callback"),
      "ExternalLoginCallback"
    );
    assert_eq!(method_of("/oidc/callback"), "ExternalLoginCallback");
    assert_eq!(method_of("/github/login"), "ExternalLogin");
    assert_eq!(method_of("/external/a1B2/link"), "ExternalLink");
  }

  /// A hook which finds the request to be something else than
  /// the layer could name it renames its records from then on;
  /// the first name sticks, and outside a request nothing happens.
  #[tokio::test]
  async fn a_hook_refines_the_request_name() {
    set_method("LinkExternalLogin");
    assert_eq!(current_method(), None);
    let ip = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    scoped(ip, "ExternalLoginCallback", None, async {
      assert_eq!(
        current_method().as_deref(),
        Some("ExternalLoginCallback")
      );
      set_method("LinkExternalLogin");
      assert_eq!(
        current_method().as_deref(),
        Some("LinkExternalLogin")
      );
      set_method("Other");
      assert_eq!(
        current_method().as_deref(),
        Some("LinkExternalLogin")
      );
    })
    .await;
  }

  /// Hooks called outside a request (startup, tests) have nothing
  /// to record against, and must not fail for it.
  #[tokio::test]
  async fn recording_outside_a_request_is_a_no_op() {
    record(LogOperation::Update, Some("user_x"), None, None);
    let result = recorded(
      LogOperation::Create,
      None,
      |_| None,
      mogh_error::Result::Ok(1),
    );
    assert_eq!(result.unwrap(), 1);
  }
}
