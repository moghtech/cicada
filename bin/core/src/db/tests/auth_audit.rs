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
  use cicada_client::entities::typeid::ResourceId as _;
  use mogh_auth_client::config::{TrustedIssuer, TrustedIssuerKeys};
  use mogh_auth_server::{
    AuthImpl as _, Login, LoginKind, RequestAuthentication,
  };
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

  // A stored issuer, for the workload login's target.
  fn issuer_fixture(id: &str) -> TrustedIssuer {
    TrustedIssuer {
      id: String::from(id),
      name: String::from(if id == "wlIssuerAudit001" {
        "Audit CI"
      } else {
        "Audit Key CI"
      }),
      enabled: true,
      issuer: String::from("https://ci.example.com"),
      keys: TrustedIssuerKeys::Discovery {},
      audiences: vec![String::from("cicada")],
      max_token_age_secs: 0,
      rules: Vec::new(),
    }
  }
  crate::auth::trusted_issuer::create_issuer(issuer_fixture(
    "wlIssuerAudit001",
  ))
  .await
  .unwrap();
  let issuer_id =
    query::trusted_issuer::find_trusted_issuer_id("wlIssuerAudit001")
      .await
      .unwrap()
      .unwrap();

  // The logins the auth server reports, as the user of each.
  let login = |kind: LoginKind| {
    Login::of(
      &crate::auth::AuthUser(alice.clone()),
      TEST_IP,
      kind,
      None,
    )
  };
  let local_login = login(LoginKind::Local);
  let provider_login = login(LoginKind::Provider {
    provider_id: String::from("oidc"),
    provider_name: String::from("Corp OIDC"),
  });
  let workload_login = login(LoginKind::Workload {
    issuer_id: String::from("wlIssuerAudit001"),
    issuer_name: String::from("Audit CI"),
    rule_id: String::from("wlRuleAudit00001"),
    rule_name: String::from("Deploy"),
  });

  // A router shaped like the nested auth router: the layer sees
  // the path without `/auth`, and the handler plays the auth
  // server calling a hook for the session's user.
  let alice_id = alice.id.0.clone();
  let app = Router::new()
    .route(
      "/login/LoginLocalUser",
      post(move || async move {
        CicadaAuthImpl.record_login(local_login).await.map(|_| "ok")
      }),
    )
    .route(
      "/external/corp/callback",
      post(move || async move {
        CicadaAuthImpl
          .record_login(provider_login)
          .await
          .map(|_| "ok")
      }),
    )
    .route(
      "/token",
      post(move || async move {
        CicadaAuthImpl
          .record_login(workload_login)
          .await
          .map(|_| "ok")
      }),
    )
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

  // A login is a record of its own: the user is the actor, and a
  // password login targets nothing.
  let response = app
    .clone()
    .oneshot(request("/login/LoginLocalUser", None))
    .await
    .unwrap();
  assert_eq!(response.status(), 200);
  let logs = wait_logs("LoginLocalUser", 1).await;
  let log =
    logs.iter().find(|log| log.actor.id == alice.id.0).unwrap();
  assert_eq!(log.operation, LogOperation::Login);
  assert_eq!(log.actor.name, "auth-audit-alice");
  assert_eq!(log.ip, TEST_IP.to_string());
  assert!(log.target.is_none());
  assert!(log.error.is_none());

  // Through a provider from the Core config, which has no row:
  // targeted by name.
  let response = app
    .clone()
    .oneshot(request("/external/corp/callback", None))
    .await
    .unwrap();
  assert_eq!(response.status(), 200);
  let logs = wait_logs("ExternalLoginCallback", 1).await;
  let log =
    logs.iter().find(|log| log.actor.id == alice.id.0).unwrap();
  assert_eq!(log.operation, LogOperation::Login);
  let target = log.target.as_ref().unwrap();
  assert_eq!(target.kind, LogTargetKind::LoginProvider);
  assert!(target.id.is_none());
  assert_eq!(target.name.as_deref(), Some("Corp OIDC"));

  // A workload's exchange: the stored issuer by its row, named
  // when the record is written.
  let response =
    app.clone().oneshot(request("/token", None)).await.unwrap();
  assert_eq!(response.status(), 200);
  let logs = wait_logs("TokenExchange", 1).await;
  let log =
    logs.iter().find(|log| log.actor.id == alice.id.0).unwrap();
  assert_eq!(log.operation, LogOperation::Login);
  let target = log.target.as_ref().unwrap();
  assert_eq!(target.kind, LogTargetKind::TrustedIssuer);
  assert_eq!(target.id.as_deref(), Some(issuer_id.0.as_str()));
  assert_eq!(target.name.as_deref(), Some("Audit CI"));

  // The name filter lists the config provider's logins (with the
  // kind, names are only unique within one), the id filter the
  // stored issuer's.
  let logs = query::log::list_logs(
    LogFilters {
      target_kinds: vec![LogTargetKind::LoginProvider],
      target_names: vec![String::from("Corp OIDC")],
      ..Default::default()
    },
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(logs.len(), 1);
  assert_eq!(logs[0].method, "ExternalLoginCallback");
  let logs = query::log::list_logs(
    LogFilters {
      targets: vec![uuid::Uuid::from_u128(
        issuer_id.to_u128().unwrap(),
      )],
      ..Default::default()
    },
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(logs.len(), 1);
  assert_eq!(logs[0].method, "TokenExchange");

  // An api key on the management surface: the credential override
  // verifies it (the secret, the key's whitelist, the user) and
  // names the key's user for the records; the auth server lets it
  // manage providers and issuers and nothing else.
  let super_admin = query::user::create_user(CreateUser {
    username: String::from("auth-audit-super"),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: Some(true),
    super_admin: Some(true),
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  let dispatch_client = crate::auth::middleware::Client::User(
    query::user::get_user_entity(super_admin.id.0.clone())
      .await
      .unwrap(),
  );
  CicadaAuthImpl
    .create_api_key(
      super_admin.id.0.clone(),
      mogh_auth_client::api::manage::CreateApiKey {
        name: String::from("audit-key-key"),
        expires: 0,
        cidr_whitelist: Vec::new(),
      },
      String::from("K_auditkeykey_K"),
      bcrypt::hash("audit-key-secret", 4).unwrap(),
    )
    .await
    .unwrap();
  let key_auth = |secret: &str| RequestAuthentication::ApiKey {
    key: String::from("K_auditkeykey_K"),
    secret: String::from(secret),
  };
  assert_eq!(
    CicadaAuthImpl
      .get_user_id_from_request_authentication(
        key_auth("audit-key-secret"),
        TEST_IP
      )
      .await
      .unwrap(),
    super_admin.id.0
  );
  assert!(
    CicadaAuthImpl
      .get_user_id_from_request_authentication(
        key_auth("wrong"),
        TEST_IP
      )
      .await
      .is_err()
  );
  assert_eq!(
    CicadaAuthImpl
      .get_user_id_from_request_authentication(
        RequestAuthentication::PublicKey(String::from("device")),
        TEST_IP
      )
      .await
      .unwrap_err()
      .status,
    403
  );
  // Through the layer, as the auth server serves a key request:
  // the override names the caller, the hook records the row.
  let keyed = Router::new()
    .route(
      "/manage/CreateTrustedIssuer",
      post(move || async move {
        CicadaAuthImpl
          .get_user_id_from_request_authentication(
            key_auth("audit-key-secret"),
            TEST_IP,
          )
          .await?;
        CicadaAuthImpl
          .create_trusted_issuer(issuer_fixture("wlIssuerAuditKey1"))
          .await
          .map(|_| "ok")
      }),
    )
    .route(
      "/manage/DeleteTrustedIssuer",
      post(move || async move {
        CicadaAuthImpl
          .get_user_id_from_request_authentication(
            key_auth("audit-key-secret"),
            TEST_IP,
          )
          .await?;
        CicadaAuthImpl
          .delete_trusted_issuer(String::from("wlIssuerAuditKey1"))
          .await
          .map(|_| "ok")
      }),
    )
    .layer(axum::middleware::from_fn(crate::auth::audit::layer));
  let response = keyed
    .clone()
    .oneshot(request("/manage/CreateTrustedIssuer", None))
    .await
    .unwrap();
  assert_eq!(response.status(), 200);
  let logs = wait_logs("CreateTrustedIssuer", 1).await;
  let log = logs
    .iter()
    .find(|log| log.actor.id == super_admin.id.0)
    .unwrap();
  assert_eq!(log.operation, LogOperation::Create);
  assert_eq!(log.actor.name, "auth-audit-super");
  assert_eq!(log.ip, TEST_IP.to_string());
  let target = log.target.as_ref().unwrap();
  assert_eq!(target.kind, LogTargetKind::TrustedIssuer);
  assert_eq!(target.name.as_deref(), Some("Audit Key CI"));
  let keyed_id = target.id.clone().unwrap();
  let response = keyed
    .oneshot(request("/manage/DeleteTrustedIssuer", None))
    .await
    .unwrap();
  assert_eq!(response.status(), 200);
  let logs = wait_logs("DeleteTrustedIssuer", 1).await;
  let log = logs
    .iter()
    .find(|log| log.actor.id == super_admin.id.0)
    .unwrap();
  assert_eq!(log.operation, LogOperation::Delete);
  // The row is gone; its name was taken along.
  let target = log.target.as_ref().unwrap();
  assert_eq!(target.id.as_deref(), Some(keyed_id.as_str()));
  assert_eq!(target.name.as_deref(), Some("Audit Key CI"));

  // The write dispatcher snapshots the names of what a request
  // deletes before it runs, for the same reason.
  let temp = query::user::create_user(CreateUser {
    username: String::from("auth-audit-temp"),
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
  crate::api::write::dispatch(
    crate::api::write::WriteRequest::DeleteUser(
      cicada_client::api::write::DeleteUser {
        id: temp.id.clone(),
      },
    ),
    dispatch_client,
    TEST_IP,
    None,
    None,
    None,
  )
  .await
  .unwrap();
  let logs = wait_logs("DeleteUser", 1).await;
  let log = logs
    .iter()
    .find(|log| {
      log.target.as_ref().and_then(|target| target.id.as_deref())
        == Some(temp.id.0.as_str())
    })
    .unwrap();
  assert_eq!(
    log.target.as_ref().unwrap().name.as_deref(),
    Some("auth-audit-temp")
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
