//! The audit trail of the auth surface (`/auth`): every write the
//! auth server makes through the [AuthImpl](super::CicadaAuthImpl)
//! hooks which changes how someone can log in, or what they may
//! do, lands in the `logs` table like a `/write` request would.
//!
//! The hooks receive ids, never the request: [layer] runs on the
//! nested router and puts what a record needs (the client ip, the
//! request method, the caller when the request carries a session
//! jwt) in a task local, which the hooks read through [record]. A
//! request carrying an api key instead (the provider and issuer
//! management, for automation) is named by the credential override
//! once it has verified the key ([set_actor]). Hooks called outside
//! a request (tests, startup) record nothing.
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
  body::Body, extract::Request, middleware::Next, response::Response,
};
use cicada_client::entities::{
  ClientType, log::LogOperation, typeid::ResourceId as _,
  user::UserId,
};
use mogh_auth_server::{
  middleware::get_jwt_user_id, request_ip::RequestIp,
};
use uuid::Uuid;

use crate::api::audit::{AuditActor, AuditTarget, record_actor};

/// What the records of one auth request share.
#[derive(Clone)]
struct RequestContext {
  ip: IpAddr,
  /// The auth api request name (`CreateApiKey`), or the flow
  /// for the browser navigations (`ExternalLoginCallback`).
  method: String,
  /// The caller: the user of the session jwt the request carries,
  /// or of its api key once verified ([set_actor]).
  actor: Arc<OnceLock<Uuid>>,
}

tokio::task_local! {
  static CONTEXT: RequestContext;
}

/// Requests to the untyped roots (`POST /manage`, `POST /login`)
/// name the request in the body; larger ones keep the root's name.
const MAX_INSPECTED_BODY: usize = 256 * 1024;

/// The middleware on the `/auth` router: derives the context and
/// runs the request inside it. The jwt is only decoded, never
/// authenticated here: the auth server does that, and a request
/// with a bad one is refused before any hook could record.
pub async fn layer(
  RequestIp(ip): RequestIp,
  req: Request,
  next: Next,
) -> Response {
  // As the auth server reads it: `Bearer <jwt>` or the bare jwt.
  let actor = req
    .headers()
    .get(axum::http::header::AUTHORIZATION)
    .and_then(|value| value.to_str().ok())
    .map(|value| value.trim())
    .map(|value| value.strip_prefix("Bearer ").unwrap_or(value))
    .and_then(|jwt| get_jwt_user_id(&super::CicadaAuthImpl, jwt).ok())
    .and_then(|user_id| UserId(user_id).to_u128().ok())
    .map(Uuid::from_u128);
  let (req, method) = method_of_request(req).await;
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
    actor: Arc::new(actor.map(OnceLock::from).unwrap_or_default()),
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

/// The name of the auth api request in progress (`CreateApiKey`),
/// as [layer] derived it: from the path, or from the body's `type`
/// on the untyped roots (the root's own name when the body could
/// not be read). `None` outside a request.
pub fn current_method() -> Option<String> {
  CONTEXT.try_with(|context| context.method.clone()).ok()
}

/// The request name, from the path, or for the untyped roots from
/// the body's `type` (read and put back).
async fn method_of_request(req: Request) -> (Request, String) {
  let path = req.uri().path().trim_matches('/').to_string();
  if path != "manage" && path != "login" {
    return (req, method_of(&path));
  }
  let (parts, body) = req.into_parts();
  let Ok(bytes) =
    axum::body::to_bytes(body, MAX_INSPECTED_BODY).await
  else {
    // Over the limit (the auth server refuses it anyway): the body
    // is consumed, an empty one takes its place.
    return (Request::from_parts(parts, Body::empty()), path);
  };
  #[derive(serde::Deserialize)]
  struct Typed {
    r#type: String,
  }
  let method = serde_json::from_slice::<Typed>(&bytes)
    .map(|typed| typed.r#type)
    .unwrap_or(path);
  (Request::from_parts(parts, Body::from(bytes)), method)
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
/// actor when the request carries no session: the browser
/// navigations of an external login (a sign up, a link), and the
/// token exchange. The actor of a sign up is the user it created.
/// Nothing is recorded outside a request, or without anyone to
/// attribute it to.
pub fn record(
  operation: LogOperation,
  subject: Option<&str>,
  target: Option<AuditTarget>,
  error: Option<&mogh_error::Error>,
) {
  let Ok(context) = CONTEXT.try_with(Clone::clone) else {
    return;
  };
  let subject = subject
    .and_then(|id| UserId(id.to_string()).to_u128().ok())
    .map(Uuid::from_u128);
  let Some(actor) = context.actor.get().copied().or(subject) else {
    return;
  };
  record_actor(
    operation,
    context.method,
    AuditActor {
      kind: ClientType::User,
      id: actor,
      name: None,
    },
    context.ip,
    target.into_iter().collect(),
    error,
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
    .await;
    assert_eq!(method, "DeleteExternalLoginProvider");
    // The body is put back for the auth server.
    let body = axum::body::to_bytes(req.into_body(), 1 << 16)
      .await
      .unwrap();
    assert!(body.starts_with(b"{\"type\""));
    let (_, method) =
      method_of_request(post("/login", "not json")).await;
    assert_eq!(method, "login");
    let (_, method) =
      method_of_request(post("/manage/CreateApiKey", "{}")).await;
    assert_eq!(method, "CreateApiKey");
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
