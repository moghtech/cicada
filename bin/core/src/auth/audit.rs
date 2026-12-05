//! The audit trail of the auth surface (`/auth`): every write the
//! auth server makes through the [AuthImpl](super::CicadaAuthImpl)
//! hooks which changes how someone can log in, or what they may
//! do, lands in the `logs` table like a `/write` request would.
//!
//! The hooks receive ids, never the request: what a record needs of
//! it (the client ip, the request, the caller once it authenticated)
//! is mogh_auth_server's [request_context], which its router scopes
//! around each request (also for the work it carries on in a task of
//! its own, the store and sync of a trusted issuer update), and
//! which [scope_request_context] gives code calling the server
//! outside of its router (the Vault api's `auth/jwt/login`). Nothing
//! is read of the request for it: no second decode of the session,
//! no body. A request whose flow only a hook tells apart is renamed
//! after what it turned out to be, for its records from then on
//! ([set_method]: the callback of an external login completing a
//! link, `LinkExternalLogin`, rather than a login), through the one
//! thing Cicada scopes itself on the router ([refinable]). Hooks
//! called outside a request (tests) record nothing; Core's own work
//! at startup runs in a [system_scoped] context, recorded as the
//! `System` actor.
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
//!
//! [scope_request_context]: mogh_auth_server::scope_request_context

use std::{
  net::IpAddr,
  sync::{Arc, OnceLock},
};

use axum::{extract::Request, middleware::Next, response::Response};
use cicada_client::entities::{
  ClientType, Iso8601Timestamp, log::LogOperation,
  typeid::ResourceId as _, user::UserId,
};
use mogh_auth_server::{context::EXTERNAL_CALLBACK, request_context};
use uuid::Uuid;

use crate::audit::{AuditActor, AuditTarget, record_actor};

tokio::task_local! {
  /// Core's own work outside any request ([system_scoped]): the
  /// name of its records.
  static SYSTEM: &'static str;
  /// What a hook found the request of the auth router to be
  /// ([set_method]), scoped by [refinable].
  static REFINED: Arc<OnceLock<&'static str>>;
}

/// The middleware on the `/auth` router: a place for its hooks to
/// rename the request they run in ([set_method]). Reads nothing of
/// the request: what the records say of it is the auth server's
/// [request_context].
pub async fn refinable(req: Request, next: Next) -> Response {
  REFINED.scope(Arc::default(), next.run(req)).await
}

/// Runs `fut` as Core's own work, outside any request (the startup
/// sync of the workload users, the first encryption key, the init
/// admin): its records name the `System` actor
/// ([AuditActor::system]), with the ip `0.0.0.0` and `method`.
pub async fn system_scoped<T>(
  method: &'static str,
  fut: impl Future<Output = T>,
) -> T {
  SYSTEM.scope(method, fut).await
}

/// Names the request in progress after what a hook found it to be,
/// for its records from then on: the callback of an external login
/// is named for the login a callback usually completes
/// (`ExternalLoginCallback`), and the link hook renames the one
/// completing a link (`LinkExternalLogin`), for its own record and
/// the sync of the provider's report that follows it. The first
/// name sticks; nothing happens outside the auth router.
pub fn set_method(method: &'static str) {
  let _ = REFINED.try_with(|refined| {
    let _ = refined.set(method);
  });
}

/// The name of the auth api request in progress, as the auth server
/// knows it (`CompleteTotpLogin`; see [request_context]). `None`
/// outside a request.
pub fn current_method() -> Option<&'static str> {
  request_context().map(|context| context.method)
}

/// What a record says of the request (or Core's own work) in
/// progress. `None` outside of both.
struct RecordContext {
  ip: IpAddr,
  method: String,
  /// The caller once it authenticated (a management request), see
  /// [record].
  actor: Option<Uuid>,
  system: bool,
}

fn record_context() -> Option<RecordContext> {
  if let Ok(method) = SYSTEM.try_with(|method| *method) {
    return Some(RecordContext {
      ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
      method: method.to_string(),
      actor: None,
      system: true,
    });
  }
  let context = request_context()?;
  let refined = REFINED
    .try_with(|refined| refined.get().copied())
    .ok()
    .flatten();
  let method = match (refined, context.method) {
    (Some(refined), _) => refined,
    // The trail's name for the callback since before the auth
    // server named its requests.
    (None, EXTERNAL_CALLBACK) => "ExternalLoginCallback",
    (None, method) => method,
  };
  Some(RecordContext {
    ip: context.ip,
    method: method.to_string(),
    actor: context.user_id.as_deref().and_then(user_uuid),
    system: false,
  })
}

fn user_uuid(user_id: &str) -> Option<Uuid> {
  UserId(user_id.to_string())
    .to_u128()
    .ok()
    .map(Uuid::from_u128)
}

/// Records what a hook did, for the request it runs in.
///
/// `subject` is the user the hook acted for, and stands in as the
/// actor of every request but a management one (which names the
/// caller it authenticated, the auth server's
/// [request_context]`.user_id`): a login, a sign up, the browser
/// navigations of an external login (a link), and the token
/// exchange. A session jwt riding on a login is never the actor:
/// the auth server ignores it there. The actor of a sign up is the
/// user it created. Nothing is recorded outside a request, or
/// without anyone to attribute it to.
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
  let Some(context) = record_context() else {
    return;
  };
  let Some(actor) = actor_of(&context, subject) else {
    return;
  };
  record_actor(
    operation,
    context.method,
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
  context: &RecordContext,
  subject: Option<&str>,
) -> Option<AuditActor> {
  if context.system {
    return Some(AuditActor::system());
  }
  let actor =
    context.actor.or_else(|| subject.and_then(user_uuid))?;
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
  let Some(context) = record_context() else {
    return;
  };
  let Some(actor) = actor_of(&context, None) else {
    return;
  };
  record_actor(
    operation,
    context.method,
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
  use axum::{Router, body::Body, routing::post};
  use mogh_auth_server::{RequestContext, scope_request_context};
  use tower::ServiceExt as _;

  use super::*;

  /// A hook which finds the request to be something else than the
  /// auth server named it renames its records from then on, on the
  /// router [refinable] is on; the first name sticks, and outside of
  /// it nothing happens.
  #[tokio::test]
  async fn a_hook_refines_the_request_name() {
    set_method("LinkExternalLogin");
    assert!(record_context().is_none());
    let ip = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    let app = Router::new()
      .route(
        "/external/x/callback",
        post(move || {
          scope_request_context(
            RequestContext::new(ip, EXTERNAL_CALLBACK, None),
            async {
              let named = || record_context().unwrap().method;
              assert_eq!(named(), "ExternalLoginCallback");
              set_method("LinkExternalLogin");
              assert_eq!(named(), "LinkExternalLogin");
              set_method("Other");
              assert_eq!(named(), "LinkExternalLogin");
              "ok"
            },
          )
        }),
      )
      .layer(axum::middleware::from_fn(refinable));
    let response = app
      .oneshot(
        axum::http::Request::post("/external/x/callback")
          .body(Body::empty())
          .unwrap(),
      )
      .await
      .unwrap();
    assert_eq!(response.status(), 200);
  }

  /// The records name the caller the auth server authenticated, else
  /// the subject; Core's own work names the System actor.
  #[tokio::test]
  async fn records_name_who_acted() {
    let ip = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    let caller = "user_01h455vb4pex5vsknk084sn02q";
    let subject = "user_01h455vb4pex5vsknk084sn02r";
    let actor = |context: Option<RecordContext>| {
      let context = context.unwrap();
      let actor = actor_of(&context, Some(subject)).unwrap();
      (context.method, actor.id)
    };
    let (method, id) = scope_request_context(
      RequestContext::new(ip, "CreateApiKey", Some(caller.into())),
      async { actor(record_context()) },
    )
    .await;
    assert_eq!(method, "CreateApiKey");
    assert_eq!(Some(id), user_uuid(caller));
    let (method, id) = scope_request_context(
      RequestContext::new(ip, "LoginLocalUser", None),
      async { actor(record_context()) },
    )
    .await;
    assert_eq!(method, "LoginLocalUser");
    assert_eq!(Some(id), user_uuid(subject));
    let system =
      system_scoped("SyncWorkloadUsers", async { record_context() })
        .await
        .unwrap();
    assert!(system.system);
    assert_eq!(system.method, "SyncWorkloadUsers");
    assert_eq!(
      actor_of(&system, Some(subject)).unwrap().kind,
      ClientType::System
    );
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
