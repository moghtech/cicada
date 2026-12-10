//! Short lived api tokens that signing keys make (a signed
//! `CreateApiToken`), with the router of Core. The token
//! authenticates the request APIs, `/user`, the `/auth/manage` API
//! and the supporter API, in `X-API-TOKEN` and as the bearer of
//! `Authorization`. It operates as its signing key. The state of
//! the key (enabled, expiry, source IP whitelist) is applicable to
//! it, and the delete of the key revokes it. The token of an api
//! key operates on the `/auth/manage` API too. A value in
//! `X-API-TOKEN` without the token prefix gets 401, and the auth
//! rate limiter counts it.

use super::*;

use cicada_client::entities::api_token::{
  ApiTokenId, ApiTokenRecord,
};

use crate::{
  auth::{
    middleware::{Client, KeySession},
    token::{TOKEN_PREFIX, mint_api_token, resolve_api_token},
  },
  db::query::log::LogFilters,
};

/// A request that `token` authenticates: in `X-API-TOKEN`, or as
/// the bearer of `Authorization` (`bearer`).
fn token_request(
  method: Method,
  path: &str,
  token: &str,
  bearer: bool,
  body: serde_json::Value,
) -> axum::http::Request<Body> {
  let request = axum::http::Request::builder()
    .method(method)
    .uri(path)
    .header("content-type", "application/json");
  let request = if bearer {
    request.header("authorization", format!("Bearer {token}"))
  } else {
    request.header("x-api-token", token)
  };
  let mut request =
    request.body(Body::from(body.to_string())).unwrap();
  request
    .extensions_mut()
    .insert(ConnectInfo(SocketAddr::new(next_ip(), 12345)));
  request
}

/// The live tokens of `user`.
async fn tokens_of(
  user: &crate::db::records::UserRecord,
  signing_key: Option<&str>,
) -> Vec<ApiTokenRecord> {
  query::api_token::list_api_tokens(
    user.id.clone(),
    None,
    signing_key,
    &[],
    Page::ALL,
    Sort::default(),
  )
  .await
  .unwrap()
}

/// Sets a column of `key` directly (`set` is a literal of the
/// test).
async fn set_key_column(key: &SigningKeyRecord, set: &str) {
  sqlx::query(sqlx::AssertSqlSafe(format!(
    "UPDATE signing_keys SET {set} WHERE id = $1"
  )))
  .bind(key_uuid(key))
  .execute(crate::db::pool())
  .await
  .unwrap();
}

pub(in super::super) async fn signing_key_tokens_suite() {
  let app = crate::api::app();
  let owner = create_user("sigtoken-owner", false).await;
  let other = create_user("sigtoken-other", false).await;
  let root = create_user("sigtoken-root", true).await;

  let (status, body) = send(
    &app,
    session_request(
      &jwt_of(&owner),
      "CreateSigningKey",
      serde_json::json!({ "name": "sigtoken-key" }),
    ),
  )
  .await;
  assert_eq!(status, StatusCode::OK, "{body}");
  let private = body["private_key"].as_str().unwrap().to_string();
  let key = keys_of(&owner)
    .await
    .into_iter()
    .find(|key| key.name == "sigtoken-key")
    .unwrap();

  // ==== make a token with a signed request ====

  let mint = |private: &str| {
    signed_request(
      &Signed::user(private),
      Method::POST,
      "/write/CreateApiToken",
      br#"{"ttl_seconds":600,"name":"terraform"}"#,
    )
  };
  let (status, body) = send(&app, mint(&private)).await;
  assert_eq!(status, StatusCode::OK, "{body}");
  let token = body["token"].as_str().unwrap().to_string();
  assert!(token.starts_with(TOKEN_PREFIX), "{token}");
  assert_eq!(body["renewable"], true);
  // The token operates as the signing key that made it.
  let (client, session) =
    resolve_api_token(&token, TEST_IP, true).await.unwrap();
  assert!(matches!(client, Client::User(u) if u.id.0 == owner.id.0));
  assert!(
    matches!(&session.key, KeySession::SigningKey(id) if id.0 == key.id.0)
  );
  assert!(
    session.ttl_seconds() > 500 && session.ttl_seconds() <= 600
  );
  // The write is recorded as the owner.
  let mut minted = Vec::new();
  for _ in 0..250 {
    minted = query::log::list_logs(
      LogFilters {
        actors: vec![crate::db::sql::id_uuid(&owner.id).unwrap()],
        methods: vec![String::from("CreateApiToken")],
        ..Default::default()
      },
      &[],
      Page::ALL,
      Default::default(),
    )
    .await
    .unwrap();
    if !minted.is_empty() {
      break;
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  assert_eq!(minted.len(), 1, "{minted:?}");
  assert_eq!(minted[0].operation, LogOperation::Create);

  // Listed with its signing key, and found by the signing key
  // filter. The token of an other user's key is not.
  let listed = tokens_of(&owner, None).await;
  assert_eq!(listed.len(), 1);
  assert_eq!(listed[0].name, "terraform");
  assert_eq!(listed[0].key_name, "sigtoken-key");
  assert!(listed[0].api_key.is_none());
  assert_eq!(listed[0].signing_key.as_ref().unwrap().0, key.id.0);
  assert_eq!(tokens_of(&owner, Some(&key.id.0)).await.len(), 1);
  assert!(tokens_of(&other, Some(&key.id.0)).await.is_empty());
  assert!(tokens_of(&other, None).await.is_empty());

  // ==== each API takes the token, in either header ====

  for bearer in [false, true] {
    let (status, body) = send(
      &app,
      token_request(
        Method::POST,
        "/read/GetVersion",
        &token,
        bearer,
        serde_json::json!({}),
      ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "read {bearer}: {body}");
    let (status, body) = send(
      &app,
      token_request(
        Method::GET,
        "/user",
        &token,
        bearer,
        serde_json::json!({}),
      ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "user {bearer}: {body}");
    assert_eq!(body["id"], owner.id.0);
    let (status, body) = send(
      &app,
      token_request(
        Method::POST,
        "/auth/manage/GetUserId",
        &token,
        bearer,
        serde_json::json!({}),
      ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "manage {bearer}: {body}");
    assert_eq!(body["id"], owner.id.0);
    let (status, body) = send(
      &app,
      token_request(
        Method::POST,
        "/supporter/read/GetSupporterKey",
        &token,
        bearer,
        serde_json::json!({ "nonce": mogh_supporter::fixture::NONCE }),
      ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "supporter {bearer}: {body}");
  }
  // X-API-TOKEN goes before the Authorization of a proxy (the
  // userinfo of the address of a client).
  for path in ["/auth/manage/GetUserId", "/read/GetVersion"] {
    let mut request = token_request(
      Method::POST,
      path,
      &token,
      false,
      serde_json::json!({}),
    );
    request.headers_mut().insert(
      "authorization",
      axum::http::HeaderValue::from_static("Basic dXNlcjpwYXNz"),
    );
    let (status, body) = send(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{path}: {body}");
  }
  // A token has no login: the account requests are refused.
  let (status, body) = send(
    &app,
    token_request(
      Method::POST,
      "/auth/manage/CreateApiKey",
      &token,
      false,
      serde_json::json!({ "name": "sigtoken-minted" }),
    ),
  )
  .await;
  assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
  // A token does not make a token.
  let (status, body) = send(
    &app,
    token_request(
      Method::POST,
      "/write/CreateApiToken",
      &token,
      false,
      serde_json::json!({}),
    ),
  )
  .await;
  assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
  // A value which is not a token, and a token that Cicada did not
  // make.
  for (value, bearer) in [
    (String::from("not-a-token"), false),
    (format!("{TOKEN_PREFIX}unknown_T"), false),
    (format!("{TOKEN_PREFIX}unknown_T"), true),
  ] {
    for path in ["/auth/manage/GetUserId", "/read/GetVersion"] {
      let (status, body) = send(
        &app,
        token_request(
          Method::POST,
          path,
          &value,
          bearer,
          serde_json::json!({}),
        ),
      )
      .await;
      assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "{path} {value} {bearer}: {body}"
      );
    }
  }

  // ==== the state of the signing key ====

  let manage = |token: &str| {
    token_request(
      Method::POST,
      "/auth/manage/GetUserId",
      token,
      false,
      serde_json::json!({}),
    )
  };
  let read = |token: &str| {
    token_request(
      Method::POST,
      "/read/GetVersion",
      token,
      false,
      serde_json::json!({}),
    )
  };
  for (set, expected) in [
    ("enabled = FALSE", StatusCode::UNAUTHORIZED),
    (
      "expires_at = now() - interval '1 hour'",
      StatusCode::UNAUTHORIZED,
    ),
    // 192.0.2.0/24 (TEST-NET-1) has none of the test ips.
    ("cidr_whitelist = '{192.0.2.0/24}'", StatusCode::FORBIDDEN),
  ] {
    set_key_column(&key, set).await;
    assert_eq!(send(&app, read(&token)).await.0, expected, "{set}");
    assert_eq!(send(&app, manage(&token)).await.0, expected, "{set}");
    set_key_column(
      &key,
      "enabled = TRUE, expires_at = NULL, cidr_whitelist = '{}'",
    )
    .await;
    assert_eq!(send(&app, read(&token)).await.0, StatusCode::OK);
  }
  // A disabled user: refused on each API.
  sqlx::query("UPDATE users SET enabled = FALSE WHERE id = $1")
    .bind(crate::db::sql::id_uuid(&owner.id).unwrap())
    .execute(crate::db::pool())
    .await
    .unwrap();
  assert_eq!(send(&app, read(&token)).await.0, StatusCode::FORBIDDEN);
  assert_eq!(
    send(&app, manage(&token)).await.0,
    StatusCode::FORBIDDEN
  );
  sqlx::query("UPDATE users SET enabled = TRUE WHERE id = $1")
    .bind(crate::db::sql::id_uuid(&owner.id).unwrap())
    .execute(crate::db::pool())
    .await
    .unwrap();
  assert_eq!(send(&app, manage(&token)).await.0, StatusCode::OK);
  // RevokeApiToken by id: the owner revokes the token of the
  // signing key. A different user gets 404 for it.
  let (status, body) = send(&app, mint(&private)).await;
  assert_eq!(status, StatusCode::OK, "{body}");
  let second = body["token"].as_str().unwrap().to_string();
  let (_, second_session) =
    resolve_api_token(&second, TEST_IP, true).await.unwrap();
  let second_id = ApiTokenId::from_u128(second_session.id.as_u128());
  let (status, body) = send(
    &app,
    token_request(
      Method::POST,
      "/write/RevokeApiToken",
      &jwt_of(&other),
      true,
      serde_json::json!({ "id": second_id.0 }),
    ),
  )
  .await;
  assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
  let (status, body) = send(
    &app,
    token_request(
      Method::POST,
      "/write/RevokeApiToken",
      &token,
      false,
      serde_json::json!({ "id": second_id.0 }),
    ),
  )
  .await;
  assert_eq!(status, StatusCode::OK, "{body}");
  assert_eq!(
    send(&app, read(&second)).await.0,
    StatusCode::UNAUTHORIZED
  );
  // The delete of the signing key revokes its tokens.
  query::signing_key::delete_signing_key_with_public_key(
    &key.public_key,
  )
  .await
  .unwrap();
  assert!(tokens_of(&owner, None).await.is_empty());
  assert_eq!(
    send(&app, read(&token)).await.0,
    StatusCode::UNAUTHORIZED
  );
  assert_eq!(
    send(&app, manage(&token)).await.0,
    StatusCode::UNAUTHORIZED
  );

  // ==== the token of an api key on the auth management API ====

  // The token of an admin's api key manages the trusted issuers, the
  // same as the key (for Terraform).
  query::api_key::create_api_key(query::api_key::CreateApiKeyQuery {
    user: root.id.clone(),
    name: String::from("sigtoken-root-key"),
    key: String::from("K_sigtoken_root_K"),
    secret: bcrypt::hash("sigtoken-root-secret", 4).unwrap(),
    enabled: true,
    expires_at: None,
    cidr_whitelist: Vec::new(),
  })
  .await
  .unwrap();
  let root_token = mint_api_token(
    String::from("K_sigtoken_root_K"),
    String::from("sigtoken-root-secret"),
    TEST_IP,
    String::new(),
    None,
  )
  .await
  .unwrap()
  .token;
  let (status, body) = send(
    &app,
    token_request(
      Method::POST,
      "/auth/manage/CreateTrustedIssuer",
      &root_token,
      false,
      serde_json::json!({
        "name": "Token CI",
        "enabled": true,
        "issuer": "https://token-ci.example.com",
        "audiences": ["cicada"],
      }),
    ),
  )
  .await;
  assert_eq!(status, StatusCode::OK, "{body}");
  let issuer_id = body["issuer"]["id"].as_str().unwrap().to_string();
  let (status, body) = send(
    &app,
    token_request(
      Method::POST,
      "/auth/manage/ListTrustedIssuers",
      &root_token,
      true,
      serde_json::json!({}),
    ),
  )
  .await;
  assert_eq!(status, StatusCode::OK, "{body}");
  let (status, body) = send(
    &app,
    token_request(
      Method::POST,
      "/auth/manage/DeleteTrustedIssuer",
      &root_token,
      false,
      serde_json::json!({ "id": issuer_id }),
    ),
  )
  .await;
  assert_eq!(status, StatusCode::OK, "{body}");

  // ==== X-API-TOKEN values that are not tokens are counted ====

  let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 81));
  let at = |value: &str| {
    let mut request = token_request(
      Method::POST,
      "/auth/manage/GetUserId",
      value,
      false,
      serde_json::json!({}),
    );
    request
      .extensions_mut()
      .insert(ConnectInfo(SocketAddr::new(ip, 12345)));
    request
  };
  let max_attempts =
    crate::config::core_config().auth_rate_limit_max_attempts;
  for attempt in 0..max_attempts {
    assert_eq!(
      send(&app, at("not-a-token")).await.0,
      StatusCode::UNAUTHORIZED,
      "attempt {attempt}"
    );
  }
  // The ip is locked out: a valid token too.
  assert_eq!(
    send(&app, at(&root_token)).await.0,
    StatusCode::TOO_MANY_REQUESTS
  );

  for user in [owner, other, root] {
    query::user::delete_user(user.id).await.unwrap();
  }
}
