use super::*;

/// A test router shaped like the nested auth router (paths without
/// `/auth`, routes playing the auth server calling a hook) under
/// the request context the auth server scopes for each request:
/// the client ip, the request by the name the auth server gives it
/// (its last path segment; `ExternalCallback` for a callback,
/// `TokenExchange` for `/token`), and on a management request the
/// user of its session jwt (which the auth server sets once the
/// request authenticated). Then Cicada's own layer, as Core's
/// [auth_router](crate::api::auth_router) has it.
fn as_the_auth_server(router: axum::Router) -> axum::Router {
  router
    .layer(axum::middleware::from_fn(crate::auth::audit::refinable))
    .layer(axum::middleware::from_fn(scope_as_the_auth_server))
}

async fn scope_as_the_auth_server(
  mogh_auth_server::request_ip::RequestIp(ip): mogh_auth_server::request_ip::RequestIp,
  req: axum::extract::Request,
  next: axum::middleware::Next,
) -> axum::response::Response {
  use mogh_auth_server::{
    AuthImpl as _, RequestContext, context,
    middleware::extract_request_jwt, scope_request_context,
  };
  let path = req.uri().path().trim_matches('/').to_string();
  let method: &'static str = if path.ends_with("/callback") {
    context::EXTERNAL_CALLBACK
  } else if path == "token" {
    context::TOKEN_EXCHANGE
  } else {
    // A few names per test process.
    Box::leak(
      path
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_string()
        .into_boxed_str(),
    )
  };
  let user_id = path
    .starts_with("manage/")
    .then(|| extract_request_jwt(req.headers()).ok().flatten())
    .flatten()
    .and_then(|jwt| {
      crate::auth::CicadaAuthImpl
        .jwt_provider()
        .decode_sub(&jwt)
        .ok()
    });
  scope_request_context(
    RequestContext::new(ip, method, user_id),
    next.run(req),
  )
  .await
}

/// The auth surface's audit trail: writes the auth server makes
/// through the hooks are recorded against the request they run
/// in (its ip, method and authenticated caller, the auth server's
/// request context), as a `/write` request would be, and hooks
/// running outside a request record nothing.
pub(super) async fn auth_audit_suite() {
  use axum::{
    Router, body::Body, extract::ConnectInfo, routing::post,
  };
  use cicada_client::entities::log::{LogOperation, LogTargetKind};
  use cicada_client::entities::typeid::ResourceId as _;
  use mogh_auth_client::config::{
    ExternalLoginProvider, ExternalLoginProviderConfig, OidcConfig,
    TokenExchangeConfig, TrustedIssuer, TrustedIssuerKeys,
  };
  use mogh_auth_server::{
    AuthImpl as _, Login, LoginKind, RequestAuthentication,
  };
  use tower::ServiceExt as _;

  use crate::{
    auth::{
      CicadaAuthImpl, link_external_login_recorded,
      sync_external_user_recorded,
    },
    db::query::{
      log::LogFilters,
      user::{ExternalLoginLink, ExternalUserReport},
    },
  };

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

  // The logins the auth server reports, as the user of each, with
  // the expiry it stamps ([Login::token_expires], computed by the
  // server's own arithmetic at grant time): sessions at the jwt
  // ttl, the workload exchange at its rule's 900s. This suite
  // covers Cicada's recording of the stamp; the arithmetic is the
  // auth server's, tested there.
  let session_expires =
    CicadaAuthImpl.jwt_provider().default_expires_at().unwrap();
  let workload_expires = CicadaAuthImpl
    .jwt_provider()
    .expires_at(900 * 1000)
    .unwrap();
  let login = |kind: LoginKind, token_expires: u64| {
    Login::of(
      &crate::auth::AuthUser::from(alice.clone()),
      TEST_IP,
      kind,
      None,
      token_expires,
    )
  };
  let local_login = login(LoginKind::Local, session_expires);
  let provider_login = login(
    LoginKind::Provider {
      provider_id: String::from("oidc"),
      provider_name: String::from("Corp OIDC"),
    },
    session_expires,
  );
  let workload_login = login(
    LoginKind::Workload {
      issuer_id: String::from("wlIssuerAudit001"),
      issuer_name: String::from("Audit CI"),
      rule_id: String::from("wlRuleAudit00001"),
      rule_name: String::from("Deploy"),
    },
    workload_expires,
  );

  // A stored provider for the link below (an empty client secret
  // needs no key to seal it): its row is held while a link to it
  // is written or followed.
  let link_provider_id = String::from("lpAuditLink00001");
  crate::auth::login_provider::create_provider(
    ExternalLoginProvider {
      id: link_provider_id.clone(),
      name: String::from("Audit Link"),
      slug: String::from("audit-link"),
      registration_disabled: false,
      token_exchange: TokenExchangeConfig::default(),
      config: ExternalLoginProviderConfig::Oidc(OidcConfig {
        enabled: true,
        provider: String::from("https://idp.example.com"),
        client_id: String::from("client-id"),
        ..Default::default()
      }),
    },
  )
  .await
  .unwrap();

  // A router shaped like the nested auth router, under the auth
  // server's request context ([as_the_auth_server]): the handler
  // plays the auth server calling a hook for the session's user.
  let alice_id = alice.id.0.clone();
  let alice_link_id = alice.id.0.clone();
  let route_link_provider_id = link_provider_id.clone();
  let app = as_the_auth_server(
    Router::new()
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
      .route(
        "/external/audit-link/callback",
        post(move || async move {
          // As the auth server completes a link: the link hook, then
          // the sync of the provider's report. The hooks' bodies are
          // called (the server's own info type can't be built here).
          link_external_login_recorded(
            alice_link_id.clone(),
            ExternalLoginLink {
              provider_id: route_link_provider_id.clone(),
              kind: ExternalLoginKind::Oidc,
              external_id: String::from("auth-audit-alice-sub"),
              report: Default::default(),
              stored_provider: true,
            },
          )
          .await?;
          sync_external_user_recorded(
            alice_link_id,
            route_link_provider_id,
            ExternalUserReport {
              groups: Some(vec![String::from("audit-linked")]),
              admin: None,
            },
          )
          .await
          .map(|_| "ok")
        }),
      ),
  );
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
  // Only Login rows stamp a credential expiry.
  assert!(log.login_expires_at.is_none());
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
  // Every granted login stamps when its credential expires. The
  // session flows run at the jwt ttl.
  let jwt_ttl_ms = CicadaAuthImpl.jwt_provider().ttl_ms();
  let assert_expires_in =
    |log: &cicada_client::entities::log::LogRecord, ttl_ms: u128| {
      let expires = log
        .login_expires_at
        .expect("a granted login records its credential expiry");
      let expected = log.created_at
        + chrono::Duration::milliseconds(
          i64::try_from(ttl_ms).unwrap(),
        );
      let slack = chrono::Duration::seconds(5);
      assert!(
        expires > expected - slack && expires < expected + slack,
        "login expiry {expires} should be about {expected}",
      );
    };
  assert_expires_in(log, jwt_ttl_ms);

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
  // A provider login (callback or exchange) runs at the jwt ttl.
  assert_expires_in(log, jwt_ttl_ms);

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
  // A workload exchange stamps its rule's ttl (capped at the jwt
  // ttl), looked up on the stored issuer at record time.
  assert!(u128::from(900u64 * 1000) < jwt_ttl_ms);
  assert_expires_in(log, 900 * 1000);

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

  // A link completed through the callback of an external login:
  // the trail names the request for the login a callback usually
  // completes, the link hook renames it after the update it makes,
  // and the sync of the provider's report that follows in the same
  // request goes by that name too. The user is the actor (the
  // navigation carries no session jwt) and the target.
  let callbacks = wait_logs("ExternalLoginCallback", 1).await.len();
  let response = app
    .clone()
    .oneshot(request("/external/audit-link/callback", None))
    .await
    .unwrap();
  assert_eq!(response.status(), 200);
  let logs = wait_logs("LinkExternalLogin", 2).await;
  assert_eq!(logs.len(), 2);
  for log in &logs {
    assert_eq!(log.method, "LinkExternalLogin");
    assert_eq!(log.operation, LogOperation::Update);
    assert_eq!(log.actor.id, alice.id.0);
    assert_eq!(log.ip, TEST_IP.to_string());
    assert!(log.error.is_none());
    let target = log.target.as_ref().unwrap();
    assert_eq!(target.kind, LogTargetKind::User);
    assert_eq!(target.id.as_deref(), Some(alice.id.0.as_str()));
  }
  assert_eq!(
    wait_logs("ExternalLoginCallback", callbacks).await.len(),
    callbacks,
    "a link leaves no record under the login callback's name"
  );
  // The provider goes (its links and what they granted with it):
  // the suites after this one count the stored providers.
  crate::auth::login_provider::delete_provider(link_provider_id)
    .await
    .unwrap();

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
  // A public key no signing key has: no credential (a device's
  // own key is 403, see the auth suite).
  assert_eq!(
    CicadaAuthImpl
      .get_user_id_from_request_authentication(
        RequestAuthentication::PublicKey(String::from("device")),
        TEST_IP
      )
      .await
      .unwrap_err()
      .status,
    401
  );
  // As the auth server serves a key request: the override
  // authenticates the key, the server names its user as the caller
  // of the request (played here), and the hook records the row.
  let as_the_caller = |method: &'static str, user_id: String| {
    move |fut| {
      mogh_auth_server::scope_request_context(
        mogh_auth_server::RequestContext::new(
          TEST_IP,
          method,
          Some(user_id),
        ),
        fut,
      )
    }
  };
  let keyed = as_the_auth_server(
    Router::new()
      .route(
        "/manage/CreateTrustedIssuer",
        post(move || async move {
          let user_id = CicadaAuthImpl
            .get_user_id_from_request_authentication(
              key_auth("audit-key-secret"),
              TEST_IP,
            )
            .await?;
          as_the_caller("CreateTrustedIssuer", user_id)(
            CicadaAuthImpl.create_trusted_issuer(issuer_fixture(
              "wlIssuerAuditKey1",
            )),
          )
          .await
          .map(|_| "ok")
        }),
      )
      .route(
        "/manage/DeleteTrustedIssuer",
        post(move || async move {
          let user_id = CicadaAuthImpl
            .get_user_id_from_request_authentication(
              key_auth("audit-key-secret"),
              TEST_IP,
            )
            .await?;
          as_the_caller("DeleteTrustedIssuer", user_id)(
            CicadaAuthImpl.delete_trusted_issuer(String::from(
              "wlIssuerAuditKey1",
            )),
          )
          .await
          .map(|_| "ok")
        }),
      ),
  );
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

  // A hook's own failure is recorded too, without a target id. Its
  // record doubles as the marker for the unaudited call above
  // (rather than a timer): once it is in, a record of that call
  // (spawned first) would be too, so exactly one row is new and
  // none names the unaudited key.
  let response = app
    .oneshot(request("/manage/CreateApiKey", Some(&jwt)))
    .await
    .unwrap();
  assert_ne!(response.status(), 200, "the key name is taken");
  let logs = wait_logs("CreateApiKey", before + 1).await;
  assert_eq!(logs.len(), before + 1);
  assert!(logs.iter().all(|log| {
    log
      .target
      .as_ref()
      .and_then(|target| target.name.as_deref())
      != Some("unaudited-key")
  }));
  let failed = logs.iter().find(|log| log.error.is_some()).unwrap();
  assert!(failed.target.as_ref().unwrap().id.is_none());
  assert_eq!(
    failed.target.as_ref().unwrap().name.as_deref(),
    Some("audited-key")
  );

  // The auth server's management api as Core serves it (the
  // super admin's api key from above): issuer and login provider
  // urls carrying credentials are refused (400) by the auth server
  // itself, before any hook (its message, not the hooks' backstop,
  // see the workload identity / login provider suites), and the
  // refusal never echoes the credential.
  let served = Router::new()
    .nest("/auth", crate::api::auth_router())
    .layer(mogh_server::session::memory_session_layer(
      crate::config::core_config(),
    ));
  let manage = |variant: &str, params: serde_json::Value| {
    let mut request =
      axum::http::Request::post(format!("/auth/manage/{variant}"))
        .header("content-type", "application/json")
        .header("x-api-key", "K_auditkeykey_K")
        .header("x-api-secret", "audit-key-secret")
        .body(Body::from(params.to_string()))
        .unwrap();
    request
      .extensions_mut()
      .insert(ConnectInfo(std::net::SocketAddr::new(TEST_IP, 12345)));
    request
  };
  let issuer = |keys: serde_json::Value| {
    serde_json::json!({
      "issuer": {
        "id": "",
        "name": "Credentials CI",
        "enabled": true,
        "issuer": "https://ci.example.com",
        "keys": keys,
        "audiences": ["cicada"],
        "rules": [],
      }
    })
  };
  let provider = |url: &str| {
    serde_json::json!({
      "name": "Credentials SSO",
      "config": {
        "kind": "Oidc",
        "params": {
          "enabled": true,
          "provider": url,
          "client_id": "client-id",
        },
      },
    })
  };
  for (variant, params, field) in [
    (
      "CreateTrustedIssuer",
      issuer(serde_json::json!({
        "source": "JwksUri",
        "params": "http://ci:hunter2@ci.example.com/jwks",
      })),
      "'keys url'",
    ),
    (
      "CreateTrustedIssuer",
      serde_json::json!({
        "issuer": {
          "id": "",
          "name": "Credentials CI",
          "enabled": true,
          "issuer": "https://ci:hunter2@ci.example.com",
          "audiences": ["cicada"],
        }
      }),
      "'issuer'",
    ),
    (
      "CreateExternalLoginProvider",
      provider("https://sso:hunter2@idp.example.com"),
      "'provider'",
    ),
  ] {
    let response = served
      .clone()
      .oneshot(manage(variant, params))
      .await
      .unwrap();
    assert_eq!(response.status(), 400, "{variant} {field}");
    let body = String::from_utf8(
      axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec(),
    )
    .unwrap();
    assert!(
      body.contains(&format!("{field} must not carry credentials"))
        && body.contains("used without authentication"),
      "{variant}: {body}"
    );
    assert!(!body.contains("hunter2"), "{variant}: {body}");
  }
  // The auth server's signing keys (enabled by Core's server key):
  // a session creates one (a generated pair, the private key
  // returned once), and deleting a key nobody has is 404.
  let session = |variant: &str, params: serde_json::Value| {
    let mut request =
      axum::http::Request::post(format!("/auth/manage/{variant}"))
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {jwt}"))
        .body(Body::from(params.to_string()))
        .unwrap();
    request
      .extensions_mut()
      .insert(ConnectInfo(std::net::SocketAddr::new(TEST_IP, 12345)));
    request
  };
  for (variant, params, status) in [
    (
      "CreateSigningKey",
      serde_json::json!({ "name": "signing" }),
      200,
    ),
    (
      "DeleteSigningKey",
      serde_json::json!({
        "public_key": mogh_pki::EncodedKeyPair::generate(
          mogh_pki::PkiKind::Signature
        )
        .unwrap()
        .public
        .as_str()
      }),
      404,
    ),
  ] {
    let response = served
      .clone()
      .oneshot(session(variant, params))
      .await
      .unwrap();
    assert_eq!(response.status(), status, "{variant}");
  }

  assert!(
    crate::auth::trusted_issuer::list_issuers()
      .await
      .unwrap()
      .iter()
      .all(|issuer| issuer.name != "Credentials CI")
  );
  assert!(
    crate::auth::login_provider::list_providers()
      .await
      .unwrap()
      .iter()
      .all(|provider| provider.name != "Credentials SSO")
  );
}

/// A session jwt riding on a request that doesn't act for a session
/// (a login, a sign up, a token exchange: the auth server ignores
/// it there) names nobody: the records name the user the hook acted
/// for, who logged in or was created. Only the management api acts
/// for the session's user.
pub(super) async fn auth_audit_foreign_session_suite() {
  use axum::{
    Router, body::Body, extract::ConnectInfo, routing::post,
  };
  use cicada_client::entities::log::LogOperation;
  use mogh_auth_server::{AuthImpl as _, Login, LoginKind};
  use tower::ServiceExt as _;

  use crate::auth::CicadaAuthImpl;

  let create = |username: &str| {
    query::user::create_user(CreateUser {
      username: String::from(username),
      password: None,
      avatar: None,
      enabled: true,
      groups: None,
      admin: None,
      super_admin: None,
      cidr_whitelist: None,
    })
  };
  let carol = create("auth-audit-foreign-carol").await.unwrap();
  let mallory = create("auth-audit-foreign-mallory").await.unwrap();
  let mallory_jwt = CicadaAuthImpl
    .jwt_provider()
    .encode_sub(&mallory.id.0)
    .unwrap()
    .jwt;

  let login = |kind: LoginKind| {
    Login::of(
      &crate::auth::AuthUser::from(carol.clone()),
      TEST_IP,
      kind,
      None,
      CicadaAuthImpl.jwt_provider().default_expires_at().unwrap(),
    )
  };
  let local_login = login(LoginKind::Local);
  let workload_login = login(LoginKind::Workload {
    issuer_id: String::from("wlIssuerForeign01"),
    issuer_name: String::from("Foreign CI"),
    rule_id: String::from("wlRuleForeign0001"),
    rule_name: String::from("Deploy"),
  });
  let app = as_the_auth_server(
    Router::new()
      .route(
        "/login/LoginLocalUser",
        post(move || async move {
          CicadaAuthImpl.record_login(local_login).await.map(|_| "ok")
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
        "/login/SignUpLocalUser",
        post(|| async {
          CicadaAuthImpl
            .sign_up_local_user(
              String::from("auth-audit-foreign-signup"),
              String::from("hashed"),
              false,
            )
            .await
        }),
      ),
  );
  let send = |path: &str| {
    let mut request = axum::http::Request::post(path)
      .header("authorization", format!("Bearer {mallory_jwt}"))
      .body(Body::empty())
      .unwrap();
    request
      .extensions_mut()
      .insert(ConnectInfo(std::net::SocketAddr::new(TEST_IP, 12345)));
    let app = app.clone();
    async move { app.oneshot(request).await.unwrap().status() }
  };
  // The rows of the request (by method) made after `before` of them.
  let rows_of = async |method: &str, count: usize| {
    let logs = wait_logs(method, count).await;
    logs
      .into_iter()
      .filter(|log| {
        log.actor.id == carol.id.0
          || log.actor.id == mallory.id.0
          || log.actor.name == "auth-audit-foreign-signup"
      })
      .collect::<Vec<_>>()
  };

  let local_before = wait_logs("LoginLocalUser", 0).await.len();
  assert_eq!(send("/login/LoginLocalUser").await, 200);
  let rows = rows_of("LoginLocalUser", local_before + 1).await;
  assert_eq!(rows.len(), 1);
  assert_eq!(rows[0].operation, LogOperation::Login);
  assert_eq!(rows[0].actor.id, carol.id.0);

  let token_before = wait_logs("TokenExchange", 0).await.len();
  assert_eq!(send("/token").await, 200);
  let rows = rows_of("TokenExchange", token_before + 1).await;
  assert_eq!(rows.len(), 1);
  assert_eq!(rows[0].actor.id, carol.id.0);

  let sign_up_before = wait_logs("SignUpLocalUser", 0).await.len();
  assert_eq!(send("/login/SignUpLocalUser").await, 200);
  let rows = rows_of("SignUpLocalUser", sign_up_before + 1).await;
  assert_eq!(rows.len(), 1);
  assert_eq!(rows[0].operation, LogOperation::Create);
  assert_eq!(rows[0].actor.name, "auth-audit-foreign-signup");
  assert_eq!(
    rows[0].target.as_ref().unwrap().id.as_deref(),
    Some(rows[0].actor.id.as_str())
  );
}
