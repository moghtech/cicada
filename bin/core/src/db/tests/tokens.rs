use super::*;

/// Short lived api tokens: hash lookup carries the parent key
/// status, renew updates expiry, revoke and the parent key cascade
/// both cut the token off, and the mint-time purge drops expired
/// rows.
pub(super) async fn api_tokens_suite() {
  let user = query::user::create_user(CreateUser {
    username: String::from("token-user"),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: Some(false),
    super_admin: None,
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  let key = query::api_key::create_api_key(
    query::api_key::CreateApiKeyQuery {
      user: user.id.clone(),
      name: String::from("token-key"),
      key: String::from("K_test_token_key_K"),
      secret: String::from("bcrypt-hash"),
      enabled: true,
      expires_at: None,
      cidr_whitelist: Vec::new(),
    },
  )
  .await
  .unwrap();

  let now = chrono::Utc::now();
  let expires = now + chrono::Duration::hours(1);
  let max_expires = now + chrono::Duration::hours(24);
  query::api_token::create_api_token(
    query::api_token::CreateApiTokenQuery {
      api_key: key.id.clone(),
      user: user.id.clone(),
      name: String::from("test"),
      token_hash: String::from("hash-1"),
      expires_at: expires,
      max_expires_at: max_expires,
    },
  )
  .await
  .unwrap();

  let found = query::api_token::find_api_token("hash-1")
    .await
    .unwrap()
    .expect("token should be found by hash");
  assert_eq!(found.user.0, user.id.0);
  assert!(found.key_enabled);
  // Postgres stores microseconds, Utc::now() nanoseconds.
  use chrono::SubsecRound as _;
  assert_eq!(found.expires_at, expires.trunc_subsecs(6));
  assert!(
    query::api_token::find_api_token("hash-other")
      .await
      .unwrap()
      .is_none()
  );

  // Renew moves the expiry.
  let renewed = now + chrono::Duration::hours(2);
  query::api_token::renew_api_token(found.id, renewed)
    .await
    .unwrap();
  let found = query::api_token::find_api_token("hash-1")
    .await
    .unwrap()
    .unwrap();
  assert_eq!(found.expires_at, renewed.trunc_subsecs(6));

  // An expired row is dropped by the mint-time purge.
  query::api_token::create_api_token(
    query::api_token::CreateApiTokenQuery {
      api_key: key.id.clone(),
      user: user.id.clone(),
      name: String::new(),
      token_hash: String::from("hash-expired"),
      expires_at: now - chrono::Duration::hours(1),
      max_expires_at: max_expires,
    },
  )
  .await
  .unwrap();
  assert_eq!(
    query::api_token::delete_expired_api_tokens().await.unwrap(),
    1
  );
  assert!(
    query::api_token::find_api_token("hash-expired")
      .await
      .unwrap()
      .is_none()
  );

  // Revoke deletes the row.
  query::api_token::delete_api_token(found.id).await.unwrap();
  assert!(
    query::api_token::find_api_token("hash-1")
      .await
      .unwrap()
      .is_none()
  );

  // A renew racing that revoke updates no row: UNAUTHORIZED,
  // rather than an Ok reporting an expiry for a token that no
  // longer authenticates.
  let err = query::api_token::renew_api_token(found.id, renewed)
    .await
    .unwrap_err();
  assert_eq!(err.status, mogh_error::StatusCode::UNAUTHORIZED);

  // Deleting the parent key cascades its tokens away.
  query::api_token::create_api_token(
    query::api_token::CreateApiTokenQuery {
      api_key: key.id.clone(),
      user: user.id.clone(),
      name: String::new(),
      token_hash: String::from("hash-2"),
      expires_at: expires,
      max_expires_at: max_expires,
    },
  )
  .await
  .unwrap();
  query::api_key::batch_delete_api_keys(vec![key.id])
    .await
    .unwrap();
  assert!(
    query::api_token::find_api_token("hash-2")
      .await
      .unwrap()
      .is_none()
  );

  // Clean up so later suites see an unchanged db.
  query::user::delete_user(user.id).await.unwrap();
}

/// The short lived api token flow over real credentials
/// (`crate::auth::token`): bcrypt-verified minting, hashed
/// storage, the resolution guards (token expiry, parent key
/// disabled / expired, user disabled), the renewal cap, and
/// revocation.
pub(super) async fn token_auth_suite() {
  use mogh_error::StatusCode;
  use sha2::Digest as _;

  use crate::auth::{
    middleware::Client,
    token::{
      DEFAULT_TOKEN_TTL_SECONDS, MAX_TOKEN_TTL_SECONDS,
      mint_api_token, renew_api_token, resolve_api_token,
      revoke_api_token,
    },
  };

  // The Ok arm carries no Debug: unwrap the failure by hand.
  async fn resolve_failure(token: &str) -> mogh_error::Error {
    match crate::auth::token::resolve_api_token(token, TEST_IP, true)
      .await
    {
      Ok(_) => panic!("expected token resolution to fail"),
      Err(e) => e,
    }
  }

  let user = query::user::create_user(CreateUser {
    username: String::from("token-auth-user"),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: Some(false),
    super_admin: None,
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  let key_string = String::from("K_token_auth_K");
  let secret = "token-auth-secret";
  let key = query::api_key::create_api_key(
    query::api_key::CreateApiKeyQuery {
      user: user.id.clone(),
      name: String::from("token-auth-key"),
      key: key_string.clone(),
      // Low cost keeps the bcrypt verifications fast in tests.
      secret: bcrypt::hash(secret, 4).unwrap(),
      enabled: true,
      expires_at: None,
      cidr_whitelist: Vec::new(),
    },
  )
  .await
  .unwrap();
  let key_uuid = crate::db::sql::id_uuid(&key.id).unwrap();

  // A wrong secret never mints.
  let err = match mint_api_token(
    key_string.clone(),
    String::from("wrong"),
    TEST_IP,
    String::new(),
    None,
  )
  .await
  {
    Ok(_) => panic!("wrong api key secret must not mint a token"),
    Err(e) => e,
  };
  assert_eq!(err.status, StatusCode::UNAUTHORIZED);

  let minted = mint_api_token(
    key_string.clone(),
    String::from(secret),
    TEST_IP,
    String::from("cli"),
    None,
  )
  .await
  .unwrap();
  assert!(
    minted.token.starts_with("T_") && minted.token.ends_with("_T"),
    "{}",
    minted.token
  );
  assert_eq!(minted.user.id.0, user.id.0);
  // Default ttl and the hard cap.
  let now = chrono::Utc::now();
  let ttl = (minted.expires - now).num_seconds();
  assert!(
    (DEFAULT_TOKEN_TTL_SECONDS - 5..=DEFAULT_TOKEN_TTL_SECONDS)
      .contains(&ttl),
    "{ttl}"
  );
  let max_ttl = (minted.max_expires - now).num_seconds();
  assert!(
    (MAX_TOKEN_TTL_SECONDS - 5..=MAX_TOKEN_TTL_SECONDS)
      .contains(&max_ttl),
    "{max_ttl}"
  );

  // The store holds sha256(token), never the token itself.
  let hash = data_encoding::HEXLOWER
    .encode(&sha2::Sha256::digest(&minted.token));
  assert!(
    query::api_token::find_api_token(&hash)
      .await
      .unwrap()
      .is_some(),
    "row should be found by the token hash"
  );
  assert!(
    query::api_token::find_api_token(&minted.token)
      .await
      .unwrap()
      .is_none(),
    "the plaintext token must not be stored"
  );

  // Resolution returns the key holder.
  let (client, session) =
    resolve_api_token(&minted.token, TEST_IP, true)
      .await
      .unwrap();
  match &client {
    Client::User(resolved) => assert_eq!(resolved.id.0, user.id.0),
    _ => panic!("expected a user client"),
  }

  // Disabling the parent key cuts the token off immediately...
  sqlx::query("UPDATE api_keys SET enabled = FALSE WHERE id = $1")
    .bind(key_uuid)
    .execute(crate::db::pool())
    .await
    .unwrap();
  let err = resolve_failure(&minted.token).await;
  assert_eq!(err.status, StatusCode::UNAUTHORIZED);
  sqlx::query("UPDATE api_keys SET enabled = TRUE WHERE id = $1")
    .bind(key_uuid)
    .execute(crate::db::pool())
    .await
    .unwrap();

  // ...so does an expired parent key...
  sqlx::query(
    "UPDATE api_keys SET expires_at = now() - interval '1 hour' \
     WHERE id = $1",
  )
  .bind(key_uuid)
  .execute(crate::db::pool())
  .await
  .unwrap();
  let err = resolve_failure(&minted.token).await;
  assert_eq!(err.status, StatusCode::UNAUTHORIZED);
  sqlx::query("UPDATE api_keys SET expires_at = NULL WHERE id = $1")
    .bind(key_uuid)
    .execute(crate::db::pool())
    .await
    .unwrap();

  // ...and a disabled user, when the route requires enablement.
  query::user::update_user(UpdateUser {
    id: user.id.clone(),
    username: None,
    enabled: Some(false),
    groups: None,
    admin: None,
    super_admin: None,
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  let err = resolve_failure(&minted.token).await;
  assert_eq!(err.status, StatusCode::UNAUTHORIZED);
  resolve_api_token(&minted.token, TEST_IP, false)
    .await
    .unwrap();
  query::user::update_user(UpdateUser {
    id: user.id.clone(),
    username: None,
    enabled: Some(true),
    groups: None,
    admin: None,
    super_admin: None,
    cidr_whitelist: None,
  })
  .await
  .unwrap();

  // Renewal: a huge increment is capped at the mint-time hard max.
  let expires =
    renew_api_token(&session, Some(MAX_TOKEN_TTL_SECONDS * 10))
      .await
      .unwrap();
  assert_eq!(expires, session.max_expires);
  // A tiny increment clamps up to the 60 second floor.
  let expires = renew_api_token(&session, Some(1)).await.unwrap();
  let ttl = (expires - chrono::Utc::now()).num_seconds();
  assert!((50..=60).contains(&ttl), "{ttl}");

  // Revocation stops authentication immediately.
  revoke_api_token(&session).await.unwrap();
  assert_eq!(
    resolve_failure(&minted.token).await.status,
    StatusCode::UNAUTHORIZED,
    "revoked token must not resolve",
  );

  // The read / write api requests carry the same semantics:
  // minting requires the api key session the middleware records,
  // and the self-ops act on the token session.
  {
    use cicada_client::api::{
      read::GetApiTokenInfo,
      write::{CreateApiToken, RenewApiToken, RevokeApiToken},
    };
    use mogh_resolver::Resolve as _;

    use crate::{
      api::{ReadArgs, WriteArgs},
      auth::middleware::ApiKeySession,
    };

    let key_args = WriteArgs {
      client: client.clone(),
      api_key: Some(ApiKeySession { id: key.id.clone() }),
      token: None,
      device_key: None,
      ip: TEST_IP,
    };
    // Any other auth kind cannot mint.
    let err = CreateApiToken::default()
      .resolve(&write_args(client.clone()))
      .await
      .expect_err("minting without an api key session must fail");
    assert_eq!(err.status, StatusCode::BAD_REQUEST);
    let created = CreateApiToken {
      ttl_seconds: None,
      name: String::from("resolver"),
    }
    .resolve(&key_args)
    .await
    .unwrap();
    assert!(created.renewable);
    let (_, session) =
      resolve_api_token(&created.token, TEST_IP, true)
        .await
        .unwrap();

    let token_write_args = WriteArgs {
      client: client.clone(),
      api_key: None,
      token: Some(session.clone()),
      device_key: None,
      ip: TEST_IP,
    };
    let info = GetApiTokenInfo {}
      .resolve(&ReadArgs {
        client: client.clone(),
        token: Some(session.clone()),
        device_key: None,
      })
      .await
      .unwrap();
    assert!(
      (0..=DEFAULT_TOKEN_TTL_SECONDS).contains(&info.ttl_seconds)
    );
    let renewed = RenewApiToken {
      increment_seconds: Some(MAX_TOKEN_TTL_SECONDS * 10),
    }
    .resolve(&token_write_args)
    .await
    .unwrap();
    assert_eq!(renewed.expires, session.max_expires);
    RevokeApiToken {}.resolve(&token_write_args).await.unwrap();
    assert_eq!(
      resolve_failure(&created.token).await.status,
      StatusCode::UNAUTHORIZED,
      "revoked token must not resolve",
    );
    // The self-ops without a token session are refused.
    let err = RevokeApiToken {}
      .resolve(&key_args)
      .await
      .expect_err("revoke without a token session must fail");
    assert_eq!(err.status, StatusCode::BAD_REQUEST);
  }

  // Purge the fixtures so later suites see an unchanged db.
  query::api_key::batch_delete_api_keys(vec![key.id])
    .await
    .unwrap();
  query::user::delete_user(user.id).await.unwrap();
}
