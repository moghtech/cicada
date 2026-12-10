use super::*;

use crate::auth::middleware::KeySession;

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
      key: KeySession::ApiKey(key.id.clone()),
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
      key: KeySession::ApiKey(key.id.clone()),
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
      key: KeySession::ApiKey(key.id.clone()),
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

  // A signing key as the parent key: the lookup has the state of
  // the signing key, and the delete of the key deletes the token.
  let signing_key = query::signing_key::create_signing_key(
    query::signing_key::CreateSigningKeyQuery {
      user: user.id.clone(),
      name: String::from("token-signing-key"),
      public_key: mogh_pki::EncodedKeyPair::generate(
        mogh_pki::PkiKind::Signature,
      )
      .unwrap()
      .public
      .as_str()
      .to_string(),
      post_quantum: None,
      enabled: false,
      expires_at: Some(now + chrono::Duration::hours(2)),
      cidr_whitelist: vec![String::from("10.0.0.0/8")],
    },
  )
  .await
  .unwrap();
  query::api_token::create_api_token(
    query::api_token::CreateApiTokenQuery {
      key: KeySession::SigningKey(signing_key.id.clone()),
      name: String::from("signed"),
      token_hash: String::from("hash-3"),
      expires_at: expires,
      max_expires_at: max_expires,
    },
  )
  .await
  .unwrap();
  let found = query::api_token::find_api_token("hash-3")
    .await
    .unwrap()
    .unwrap();
  assert!(matches!(
    &found.key,
    KeySession::SigningKey(id) if id.0 == signing_key.id.0
  ));
  assert_eq!(found.user.0, user.id.0);
  assert!(!found.key_enabled);
  assert_eq!(
    found.key_expires,
    Some((now + chrono::Duration::hours(2)).trunc_subsecs(6))
  );
  assert_eq!(found.key_cidr_whitelist, ["10.0.0.0/8"]);
  // Each row has one parent key (api_tokens_one_key): the two, or
  // none, are refused.
  let other_key = query::api_key::create_api_key(
    query::api_key::CreateApiKeyQuery {
      user: user.id.clone(),
      name: String::from("token-key-2"),
      key: String::from("K_test_token_key_2_K"),
      secret: String::from("bcrypt-hash"),
      enabled: true,
      expires_at: None,
      cidr_whitelist: Vec::new(),
    },
  )
  .await
  .unwrap();
  let api_key_uuid = crate::db::sql::id_uuid(&other_key.id).unwrap();
  let signing_key_uuid =
    crate::db::sql::id_uuid(&signing_key.id).unwrap();
  for (api_key, signing_key, hash) in [
    (None, None, "hash-none"),
    (Some(api_key_uuid), Some(signing_key_uuid), "hash-both"),
  ] {
    let err = sqlx::query(
      "INSERT INTO api_tokens (id, api_key_id, signing_key_id, \
      token_hash, expires_at, max_expires_at, created_at, \
      updated_at) VALUES (gen_random_uuid(), $1, $2, $3, now(), \
      now(), now(), now())",
    )
    .bind(api_key)
    .bind(signing_key)
    .bind(hash)
    .execute(crate::db::pool())
    .await
    .unwrap_err();
    assert!(err.to_string().contains("api_tokens_one_key"), "{err}");
  }
  query::signing_key::delete_signing_key_with_public_key(
    &signing_key.public_key,
  )
  .await
  .unwrap();
  assert!(
    query::api_token::find_api_token("hash-3")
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

  // A token nobody minted is a guess: refused, and counted.
  let err = resolve_failure("T_made_up_T").await;
  assert_eq!(err.status, StatusCode::UNAUTHORIZED);
  assert!(!err.is_uncounted());

  // Disabling the parent key cuts the token off immediately: the
  // token is authentic, so the refusal counts nothing against the
  // ip...
  sqlx::query("UPDATE api_keys SET enabled = FALSE WHERE id = $1")
    .bind(key_uuid)
    .execute(crate::db::pool())
    .await
    .unwrap();
  let err = resolve_failure(&minted.token).await;
  assert_eq!(err.status, StatusCode::UNAUTHORIZED);
  assert!(err.is_uncounted());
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
  assert!(err.is_uncounted());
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
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  let err = resolve_failure(&minted.token).await;
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  assert!(err.is_uncounted());
  resolve_api_token(&minted.token, TEST_IP, false)
    .await
    .unwrap();
  query::user::update_user(UpdateUser {
    id: user.id.clone(),
    username: None,
    enabled: Some(true),
    groups: None,
    admin: None,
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
  // minting requires the key session the middleware records (an api
  // key or a signing key), and the self-ops act on the token
  // session.
  {
    use cicada_client::api::{
      read::GetApiTokenInfo,
      write::{CreateApiToken, RenewApiToken, RevokeApiToken},
    };
    use mogh_resolver::Resolve as _;

    use crate::api::{ReadArgs, WriteArgs};

    let key_args = WriteArgs {
      client: client.clone(),
      key: Some(KeySession::ApiKey(key.id.clone())),
      token: None,
      device_key: None,
      ip: TEST_IP,
      authenticated_at: None,
    };
    // A request without a key session (a jwt, a token) cannot
    // mint.
    let err = CreateApiToken::default()
      .resolve(&write_args(client.clone()))
      .await
      .expect_err("minting without a key session must fail");
    assert_eq!(err.status, StatusCode::BAD_REQUEST);
    // A label follows the api key name rule (at most 200
    // characters, no control characters); none at all is fine.
    for name in [
      "t".repeat(201),
      String::from("deploy\nFAKE LOG LINE"),
      String::from("deploy\u{1b}[2J"),
      String::from("   "),
    ] {
      let err = CreateApiToken {
        ttl_seconds: None,
        name: name.clone(),
      }
      .resolve(&key_args)
      .await
      .unwrap_err();
      assert_eq!(err.status, StatusCode::BAD_REQUEST, "{name:?}");
    }
    CreateApiToken {
      ttl_seconds: None,
      name: String::new(),
    }
    .resolve(&key_args)
    .await
    .unwrap();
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
      key: None,
      token: Some(session.clone()),
      device_key: None,
      ip: TEST_IP,
      authenticated_at: None,
    };
    let info = GetApiTokenInfo {}
      .resolve(&ReadArgs {
        client: client.clone(),
        token: Some(session.clone()),
        device_key: None,
        found_node: Default::default(),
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
    RevokeApiToken { id: None }
      .resolve(&token_write_args)
      .await
      .unwrap();
    assert_eq!(
      resolve_failure(&created.token).await.status,
      StatusCode::UNAUTHORIZED,
      "revoked token must not resolve",
    );
    // The self-ops without a token session are refused.
    let err = RevokeApiToken { id: None }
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

/// ListApiTokens (scoped to the caller's keys through the join,
/// live rows only, the key filter, terms, sorting) and
/// RevokeApiToken by id (reaches exactly the caller's own tokens,
/// 404 for anyone else's).
pub(super) async fn list_api_tokens_suite() {
  use cicada_client::{
    api::{read::ListApiTokens, write::RevokeApiToken},
    entities::api_token::{ApiTokenId, ApiTokenSortBy},
  };
  use mogh_error::StatusCode;
  use mogh_resolver::Resolve as _;

  let create_user = |username: &str| CreateUser {
    username: String::from(username),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: Some(false),
    cidr_whitelist: None,
  };
  let user = query::user::create_user(create_user("token-list-user"))
    .await
    .unwrap();
  let other =
    query::user::create_user(create_user("token-list-other"))
      .await
      .unwrap();
  let create_key = |user: &UserId, name: &str, key: &str| {
    query::api_key::CreateApiKeyQuery {
      user: user.clone(),
      name: String::from(name),
      key: String::from(key),
      secret: String::from("bcrypt-hash"),
      enabled: true,
      expires_at: None,
      cidr_whitelist: Vec::new(),
    }
  };
  let key_a = query::api_key::create_api_key(create_key(
    &user.id,
    "list-key-a",
    "K_list_a_K",
  ))
  .await
  .unwrap();
  let key_b = query::api_key::create_api_key(create_key(
    &user.id,
    "list-key-b",
    "K_list_b_K",
  ))
  .await
  .unwrap();
  let foreign = query::api_key::create_api_key(create_key(
    &other.id,
    "list-key-f",
    "K_list_f_K",
  ))
  .await
  .unwrap();

  let now = chrono::Utc::now();
  let expires = now + chrono::Duration::hours(1);
  let mint =
    |api_key: &cicada_client::entities::api_key::ApiKeyId,
     name: &str,
     hash: &str,
     expires_at| {
      query::api_token::CreateApiTokenQuery {
        key: KeySession::ApiKey(api_key.clone()),
        name: String::from(name),
        token_hash: String::from(hash),
        expires_at,
        max_expires_at: now + chrono::Duration::hours(24),
      }
    };
  query::api_token::create_api_token(mint(
    &key_a.id, "alpha", "lt-1", expires,
  ))
  .await
  .unwrap();
  query::api_token::create_api_token(mint(
    &key_a.id, "beta", "lt-2", expires,
  ))
  .await
  .unwrap();
  let gamma = query::api_token::create_api_token(mint(
    &key_b.id, "gamma", "lt-3", expires,
  ))
  .await
  .unwrap();
  // Expired rows no longer authenticate (and are purged on the
  // next mint): never listed.
  query::api_token::create_api_token(mint(
    &key_a.id,
    "stale",
    "lt-4",
    now - chrono::Duration::hours(1),
  ))
  .await
  .unwrap();
  let foreign_token = query::api_token::create_api_token(mint(
    &foreign.id,
    "foreign",
    "lt-5",
    expires,
  ))
  .await
  .unwrap();
  // A token that a signing key of the user made.
  let signing_key = query::signing_key::create_signing_key(
    query::signing_key::CreateSigningKeyQuery {
      user: user.id.clone(),
      name: String::from("list-key-s"),
      public_key: mogh_pki::EncodedKeyPair::generate(
        mogh_pki::PkiKind::Signature,
      )
      .unwrap()
      .public
      .as_str()
      .to_string(),
      post_quantum: None,
      enabled: true,
      expires_at: None,
      cidr_whitelist: Vec::new(),
    },
  )
  .await
  .unwrap();
  let delta = query::api_token::create_api_token(
    query::api_token::CreateApiTokenQuery {
      key: KeySession::SigningKey(signing_key.id.clone()),
      name: String::from("delta"),
      token_hash: String::from("lt-6"),
      expires_at: expires,
      max_expires_at: now + chrono::Duration::hours(24),
    },
  )
  .await
  .unwrap();

  let client = crate::auth::middleware::Client::User(
    query::user::get_user_entity(user.id.0.clone())
      .await
      .unwrap(),
  );
  let args = read_args(client.clone());

  // The default listing: the caller's live tokens, newest first —
  // never another user's, never an expired row.
  let names = |tokens: &[cicada_client::entities::api_token::ApiTokenRecord]| {
    tokens.iter().map(|t| t.name.clone()).collect::<Vec<_>>()
  };
  let listed = ListApiTokens::default().resolve(&args).await.unwrap();
  assert_eq!(names(&listed), ["delta", "gamma", "beta", "alpha"]);
  assert!(
    listed.iter().all(|t| t.key_name.starts_with("list-key-")),
    "records carry the parent key's name",
  );
  let by_name = ListApiTokens {
    sort_by: ApiTokenSortBy::Name,
    ..Default::default()
  }
  .resolve(&args)
  .await
  .unwrap();
  assert_eq!(names(&by_name), ["alpha", "beta", "delta", "gamma"]);
  // The key sort: the names of the api keys and of the signing key
  // together.
  let by_key = ListApiTokens {
    sort_by: ApiTokenSortBy::Key,
    ..Default::default()
  }
  .resolve(&args)
  .await
  .unwrap();
  assert_eq!(names(&by_key), ["alpha", "beta", "gamma", "delta"]);
  let by_key_desc = ListApiTokens {
    sort_by: ApiTokenSortBy::Key,
    sort_desc: Some(true),
    ..Default::default()
  }
  .resolve(&args)
  .await
  .unwrap();
  assert_eq!(names(&by_key_desc)[0], "delta");
  // The key filter narrows to one key's mints; another user's key
  // id matches nothing (the scope is the caller's keys).
  let of_b = ListApiTokens {
    api_key: Some(key_b.id.0.clone()),
    ..Default::default()
  }
  .resolve(&args)
  .await
  .unwrap();
  assert_eq!(names(&of_b), ["gamma"]);
  assert_eq!(of_b[0].api_key.as_ref().unwrap().0, key_b.id.0);
  assert!(of_b[0].signing_key.is_none());
  assert_eq!(of_b[0].key_name, "list-key-b");
  assert!(
    ListApiTokens {
      api_key: Some(foreign.id.0.clone()),
      ..Default::default()
    }
    .resolve(&args)
    .await
    .unwrap()
    .is_empty()
  );
  // The signing key filter.
  let of_s = ListApiTokens {
    signing_key: Some(signing_key.id.0.clone()),
    ..Default::default()
  }
  .resolve(&args)
  .await
  .unwrap();
  assert_eq!(names(&of_s), ["delta"]);
  assert!(of_s[0].api_key.is_none());
  assert_eq!(
    of_s[0].signing_key.as_ref().unwrap().0,
    signing_key.id.0
  );
  assert_eq!(of_s[0].key_name, "list-key-s");
  // The two filters together: a token has one key.
  assert!(
    ListApiTokens {
      api_key: Some(key_b.id.0.clone()),
      signing_key: Some(signing_key.id.0.clone()),
      ..Default::default()
    }
    .resolve(&args)
    .await
    .unwrap()
    .is_empty()
  );
  // The signing key of a different user: none of its tokens.
  assert!(
    ListApiTokens {
      signing_key: Some(signing_key.id.0.clone()),
      ..Default::default()
    }
    .resolve(&read_args(crate::auth::middleware::Client::User(
      query::user::get_user_entity(other.id.0.clone())
        .await
        .unwrap(),
    )))
    .await
    .unwrap()
    .is_empty()
  );
  let terms = ListApiTokens {
    terms: vec![String::from("alph")],
    ..Default::default()
  }
  .resolve(&args)
  .await
  .unwrap();
  assert_eq!(names(&terms), ["alpha"]);

  // Revoke by id: the caller's own token is gone at once; a second
  // attempt, or another user's token, is 404 (the id space is
  // scoped to the caller's keys, so foreign ids can't be probed).
  let gamma_id = ApiTokenId::from_u128(gamma.as_u128());
  RevokeApiToken {
    id: Some(gamma_id.clone()),
  }
  .resolve(&write_args(client.clone()))
  .await
  .unwrap();
  assert!(
    query::api_token::find_api_token("lt-3")
      .await
      .unwrap()
      .is_none(),
    "a token revoked by id stops resolving",
  );
  let err = RevokeApiToken { id: Some(gamma_id) }
    .resolve(&write_args(client.clone()))
    .await
    .expect_err("a revoked token no longer exists");
  assert_eq!(err.status, StatusCode::NOT_FOUND);
  let err = RevokeApiToken {
    id: Some(ApiTokenId::from_u128(foreign_token.as_u128())),
  }
  .resolve(&write_args(client.clone()))
  .await
  .expect_err("another user's token is out of reach");
  assert_eq!(err.status, StatusCode::NOT_FOUND);
  assert!(
    query::api_token::find_api_token("lt-5")
      .await
      .unwrap()
      .is_some(),
    "the foreign token survives the probe",
  );
  // The token of a signing key: the other user gets 404, the owner
  // revokes it.
  let delta_id = ApiTokenId::from_u128(delta.as_u128());
  let other_client = crate::auth::middleware::Client::User(
    query::user::get_user_entity(other.id.0.clone())
      .await
      .unwrap(),
  );
  let err = RevokeApiToken {
    id: Some(delta_id.clone()),
  }
  .resolve(&write_args(other_client))
  .await
  .expect_err("the token of a different user");
  assert_eq!(err.status, StatusCode::NOT_FOUND);
  RevokeApiToken { id: Some(delta_id) }
    .resolve(&write_args(client.clone()))
    .await
    .unwrap();
  assert!(
    query::api_token::find_api_token("lt-6")
      .await
      .unwrap()
      .is_none()
  );

  // Cleanup: the users cascade their keys and tokens away.
  query::user::delete_user(user.id).await.unwrap();
  query::user::delete_user(other.id).await.unwrap();
}

/// A short lived api token is a credential like the others on the
/// request apis: a bad one (in `X-API-TOKEN`, or as the bearer)
/// counts against the auth rate limiter by client ip, and a client
/// the limiter locked out is refused (429) before any lookup, a
/// valid token included, as the auth server does for a jwt, an api
/// key or a signature.
pub(super) async fn token_rate_limit_suite() {
  use axum::{
    Router, body::Body, extract::ConnectInfo, http::StatusCode,
    routing::post,
  };
  use tower::ServiceExt as _;

  use crate::auth::token::mint_api_token;

  let user = query::user::create_user(CreateUser {
    username: String::from("token-rate-limit-user"),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: Some(false),
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  query::api_key::create_api_key(query::api_key::CreateApiKeyQuery {
    user: user.id.clone(),
    name: String::from("token-rate-limit-key"),
    key: String::from("K_token_rate_limit_K"),
    secret: bcrypt::hash("token-rate-limit-secret", 4).unwrap(),
    enabled: true,
    expires_at: None,
    cidr_whitelist: Vec::new(),
  })
  .await
  .unwrap();
  let token = mint_api_token(
    String::from("K_token_rate_limit_K"),
    String::from("token-rate-limit-secret"),
    TEST_IP,
    String::from("rate-limit"),
    None,
  )
  .await
  .unwrap()
  .token;

  let app =
    Router::new().route("/", post(|| async { "ok" })).layer(
      axum::middleware::from_fn(
        crate::auth::middleware::authenticate_request_with_tokens::<
          true,
        >,
      ),
    );
  let send = |ip: std::net::IpAddr, header: &str, value: String| {
    let mut request = axum::http::Request::post("/")
      .header(header, value)
      .body(Body::empty())
      .unwrap();
    request
      .extensions_mut()
      .insert(ConnectInfo(std::net::SocketAddr::new(ip, 12345)));
    let app = app.clone();
    async move { app.oneshot(request).await.unwrap().status() }
  };
  let ip = |last: u8| {
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, last))
  };
  let bogus =
    || format!("{}bogus_T", crate::auth::token::TOKEN_PREFIX);

  // A valid token goes through.
  assert_eq!(
    send(ip(62), "x-api-token", token.clone()).await,
    StatusCode::OK
  );
  // Bad tokens are counted, in either header...
  let max_attempts =
    crate::config::core_config().auth_rate_limit_max_attempts;
  for attempt in 0..max_attempts {
    let (header, value) = if attempt % 2 == 0 {
      ("x-api-token", bogus())
    } else {
      ("authorization", format!("Bearer {}", bogus()))
    };
    assert_eq!(
      send(ip(62), header, value).await,
      StatusCode::UNAUTHORIZED,
      "attempt {attempt}"
    );
  }
  // ...until the client is locked out, a valid token included.
  assert_eq!(
    send(ip(62), "x-api-token", bogus()).await,
    StatusCode::TOO_MANY_REQUESTS
  );
  assert_eq!(
    send(ip(62), "x-api-token", token.clone()).await,
    StatusCode::TOO_MANY_REQUESTS
  );
  // Other clients are not.
  assert_eq!(
    send(ip(63), "authorization", format!("Bearer {token}")).await,
    StatusCode::OK
  );
}
