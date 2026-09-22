use super::*;

/// The auth surface's audit trail: writes the auth server makes
/// through the hooks are recorded against the request they run
/// in (its ip, method and session), as a `/write` request would
/// be, and hooks running outside a request record nothing.
pub(super) async fn auth_audit_suite() {
  use axum::{
    Router, body::Body, extract::ConnectInfo, routing::post,
  };
  use cicada_client::entities::log::{
    LogOperation, LogRecord, LogTargetKind,
  };
  use mogh_auth_server::AuthImpl as _;
  use tower::ServiceExt as _;

  use crate::{auth::CicadaAuthImpl, db::query::log::LogFilters};

  async fn wait_logs(method: &str, count: usize) -> Vec<LogRecord> {
    for _ in 0..250 {
      let logs = query::log::list_logs(
        LogFilters::default(),
        &[String::from(method)],
        Page::ALL,
        Default::default(),
      )
      .await
      .unwrap();
      if logs.len() >= count {
        return logs;
      }
      tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for {count} audit log(s) for {method}");
  }

  let alice = query::user::create_user(CreateUser {
    username: String::from("auth-audit-alice"),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: None,
    super_admin: None,
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  let jwt = CicadaAuthImpl
    .jwt_provider()
    .encode_sub(&alice.id.0)
    .unwrap()
    .jwt;

  // A router shaped like the nested auth router: the layer sees
  // the path without `/auth`, and the handler plays the auth
  // server calling a hook for the session's user.
  let alice_id = alice.id.0.clone();
  let app = Router::new()
    .route(
      "/manage/CreateApiKey",
      post(move || async move {
        CicadaAuthImpl
          .create_api_key(
            alice_id,
            mogh_auth_client::api::manage::CreateApiKey {
              name: String::from("audited-key"),
              expires: 0,
              cidr_whitelist: Vec::new(),
            },
            String::from("K_auditedkey_K"),
            String::from("hashed"),
          )
          .await
          .map(|_| "ok")
      }),
    )
    .route(
      "/login/SignUpLocalUser",
      post(|| async {
        CicadaAuthImpl
          .sign_up_local_user(
            String::from("auth-audit-signup"),
            String::from("hashed"),
            false,
          )
          .await
      }),
    )
    .layer(axum::middleware::from_fn(crate::auth::audit::layer));
  let request = |path: &str, jwt: Option<&str>| {
    let mut request = axum::http::Request::post(path);
    if let Some(jwt) = jwt {
      request =
        request.header("authorization", format!("Bearer {jwt}"));
    }
    let mut request = request.body(Body::empty()).unwrap();
    request
      .extensions_mut()
      .insert(ConnectInfo(std::net::SocketAddr::new(TEST_IP, 12345)));
    request
  };

  // A management request: the session's user is the actor, the
  // hook's row the target, the request name the method.
  let response = app
    .clone()
    .oneshot(request("/manage/CreateApiKey", Some(&jwt)))
    .await
    .unwrap();
  assert_eq!(response.status(), 200);
  let logs = wait_logs("CreateApiKey", 1).await;
  let log = &logs[0];
  assert_eq!(log.operation, LogOperation::Create);
  assert_eq!(log.actor.id, alice.id.0);
  assert_eq!(log.actor.name, "auth-audit-alice");
  assert_eq!(log.ip, TEST_IP.to_string());
  let target = log.target.as_ref().unwrap();
  assert_eq!(target.kind, LogTargetKind::ApiKey);
  assert_eq!(target.name.as_deref(), Some("audited-key"));
  assert!(target.id.is_some());

  // A sign up carries no session: the created user is its own
  // actor and target.
  let response = app
    .clone()
    .oneshot(request("/login/SignUpLocalUser", None))
    .await
    .unwrap();
  assert_eq!(response.status(), 200);
  let logs = wait_logs("SignUpLocalUser", 1).await;
  let log = &logs[0];
  assert_eq!(log.operation, LogOperation::Create);
  assert_eq!(log.actor.name, "auth-audit-signup");
  assert_eq!(
    log.target.as_ref().unwrap().id.as_deref(),
    Some(log.actor.id.as_str())
  );

  // The same hook outside a request records nothing, and works.
  let before = wait_logs("CreateApiKey", 1).await.len();
  CicadaAuthImpl
    .create_api_key(
      alice.id.0.clone(),
      mogh_auth_client::api::manage::CreateApiKey {
        name: String::from("unaudited-key"),
        expires: 0,
        cidr_whitelist: Vec::new(),
      },
      String::from("K_unauditedkey_K"),
      String::from("hashed"),
    )
    .await
    .unwrap();
  tokio::time::sleep(std::time::Duration::from_millis(100)).await;
  assert_eq!(wait_logs("CreateApiKey", 1).await.len(), before);

  // A hook's own failure is recorded too, without a target id.
  let response = app
    .oneshot(request("/manage/CreateApiKey", Some(&jwt)))
    .await
    .unwrap();
  assert_ne!(response.status(), 200, "the key name is taken");
  let logs = wait_logs("CreateApiKey", 2).await;
  let failed = logs.iter().find(|log| log.error.is_some()).unwrap();
  assert!(failed.target.as_ref().unwrap().id.is_none());
  assert_eq!(
    failed.target.as_ref().unwrap().name.as_deref(),
    Some("audited-key")
  );
}
