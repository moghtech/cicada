use super::*;

pub(super) async fn users_suite() {
  assert!(query::user::no_users_exist().await.unwrap());

  let user = query::user::create_user(CreateUser {
    username: String::from("alice"),
    password: Some(String::from("hashed-password")),
    avatar: None,
    enabled: true,
    groups: Some(vec![String::from("admins")]),
    admin: Some(true),
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  assert_eq!(user.username, "alice");
  assert_eq!(user.groups, vec![String::from("admins")]);
  assert!(user.admin);
  assert!(!query::user::no_users_exist().await.unwrap());

  // Rename actually renames (regression: old code updated a
  // non-existent `name` field).
  let renamed = query::user::update_user_fields(
    user.id.0.clone(),
    query::user::UpdateUserFields {
      name: Some(String::from("alice2")),
      ..Default::default()
    },
  )
  .await
  .unwrap();
  assert_eq!(renamed.username, "alice2");
  assert!(renamed.updated_at > user.updated_at);

  let update = query::user::update_user(UpdateUser {
    id: user.id.clone(),
    username: Some(String::from("alice")),
    enabled: None,
    groups: None,
    admin: None,
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  // None fields left untouched
  assert!(update.enabled);
  assert_eq!(update.groups, vec![String::from("admins")]);

  // External login sign up is transactional and linkable. (The
  // `no_users_exist` the body is handed is the count taken inside
  // the insert's transaction; users exist by now, so it is false.)
  let external_user_id = query::user::sign_up_user(
    |no_users_exist| {
      assert!(!no_users_exist);
      CreateUser {
        username: String::from("bob"),
        password: None,
        avatar: None,
        enabled: true,
        groups: None,
        admin: None,
        cidr_whitelist: None,
      }
    },
    Some(query::user::ExternalLoginLink {
      provider_id: String::from("github"),
      kind: ExternalLoginKind::Github,
      external_id: String::from("github-id-1"),
      report: Default::default(),
      stored_provider: false,
    }),
    false,
  )
  .await
  .unwrap();
  let found = query::user::find_user_with_external_login(
    String::from("github"),
    String::from("github-id-1"),
  )
  .await
  .unwrap()
  .expect("external user should be findable");
  assert_eq!(found.id.0, external_user_id);
  // External ids are only unique per provider: the same id issued
  // by another provider must not find (log in as) the user.
  assert!(
    query::user::find_user_with_external_login(
      String::from("another-provider"),
      String::from("github-id-1"),
    )
    .await
    .unwrap()
    .is_none()
  );
  let entity = query::user::get_user_entity(external_user_id.clone())
    .await
    .unwrap();
  assert_eq!(entity.external_logins.len(), 1);
  assert!(!entity.password);

  // Duplicate external id (at the same provider) must fail without
  // leaving an orphan user
  let count_before: i64 =
    sqlx::query_scalar("SELECT COUNT(*) FROM users")
      .fetch_one(crate::db::pool())
      .await
      .unwrap();
  let duplicate = query::user::sign_up_user(
    |_| CreateUser {
      username: String::from("mallory"),
      password: None,
      avatar: None,
      enabled: true,
      groups: None,
      admin: None,
      cidr_whitelist: None,
    },
    Some(query::user::ExternalLoginLink {
      provider_id: String::from("github"),
      kind: ExternalLoginKind::Github,
      external_id: String::from("github-id-1"),
      report: Default::default(),
      stored_provider: false,
    }),
    false,
  )
  .await
  .expect_err("duplicate external id should fail");
  assert_eq!(
    crate::db::sql::conflict_on_unique_violation(duplicate).status,
    mogh_error::StatusCode::CONFLICT
  );
  let count_after: i64 =
    sqlx::query_scalar("SELECT COUNT(*) FROM users")
      .fetch_one(crate::db::pool())
      .await
      .unwrap();
  assert_eq!(count_before, count_after, "no orphan user left behind");

  // Deleting the user cascades its external logins
  query::user::delete_user(UserId(external_user_id))
    .await
    .unwrap();
  let logins: i64 =
    sqlx::query_scalar("SELECT COUNT(*) FROM external_logins")
      .fetch_one(crate::db::pool())
      .await
      .unwrap();
  assert_eq!(logins, 0);

  // ==== TOTP ====

  // The secret is an app secret: envelope encrypted under the app
  // key (any kind), else under a fallback which loads by itself,
  // never a Memory key nobody chose for it. Choosing an app key
  // moves every app secret onto it. Enrollment stores the recovery
  // codes' hashes with it (the auth server shows the codes once), a
  // recovery login finds its code among them and consumes it, so
  // each works once; re-enrolling replaces them, unenrolling clears
  // them.
  {
    use cicada_client::api::{
      read::GetEncryptionKeyUsage,
      write::{DeleteEncryptionKey, RotateEncryptionKey},
    };
    use data_encoding::BASE32_NOPAD;
    use mogh_auth_server::{AuthImpl as _, user::AuthUserImpl as _};
    use mogh_error::StatusCode;
    use mogh_resolver::Resolve as _;

    use crate::auth::{AuthUser, CicadaAuthImpl};
    use crate::encryption::encryption_keys;

    // 160 bits, as the auth server generates them (TOTP wants
    // at least 128).
    const SECRET: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";

    let id = user.id.0.clone();
    let stored = || async {
      AuthUser::load(query::user::get_user(&id).await.unwrap()).await
    };
    let enroll = |secret: &str, hashes: Vec<String>| {
      CicadaAuthImpl.update_user_stored_totp(
        id.clone(),
        String::from(secret),
        hashes,
      )
    };
    let seed = |key: &cicada_client::entities::encryption_key::EncryptionKeyRecord,
                byte: u8| {
      encryption_keys().insert(
        &key.id.0,
        mogh_encryption::Key::from_bytes(&mut [byte; 32]),
        Default::default(),
      ).unwrap()
    };
    let totp_key = || async {
      query::user::get_user(&id)
        .await
        .unwrap()
        .totp_encryption_key
        .map(|key| key.0)
    };
    // What the UpdateEncryptionKey resolver does with `app: true`
    // (the admin gate aside, covered by the gate suite):
    // commit the flag, then move every app secret onto the key.
    let choose_app_key =
      |key: cicada_client::entities::encryption_key::EncryptionKeyId| async move {
        query::encryption_key::update_encryption_key(set_app_key(
          &key, true,
        ))
        .await
        .unwrap();
        crate::encryption::rotate_app_secrets_onto_key(&key).await
      };

    // No key may hold the secret: enrollment is refused (400), and
    // nothing is stored. So is a login provider's client secret,
    // the other app secret, which never takes a fallback key: 409
    // until an app key is chosen (an admin's choice).
    let refused = |err: mogh_error::Error| {
      assert_eq!(err.status, StatusCode::BAD_REQUEST);
      assert!(
        format!("{:#}", err.error)
          .contains("No encryption key to seal app secrets under"),
        "{:#}",
        err.error
      );
    };
    let provider = |id: &str, slug: &str| {
      mogh_auth_client::config::ExternalLoginProvider {
        id: String::from(id),
        name: String::from(slug),
        slug: String::from(slug),
        registration_disabled: false,
        token_exchange: Default::default(),
        config:
          mogh_auth_client::config::ExternalLoginProviderConfig::Github(
            mogh_auth_client::config::NamedOauthConfig {
              enabled: true,
              client_id: String::from("client-id"),
              client_secret: String::from("client-secret"),
            },
          ),
      }
    };
    let no_app_key = |err: mogh_error::Error| {
      assert_eq!(err.status, StatusCode::CONFLICT);
      assert!(
        format!("{:#}", err.error)
          .contains("choose an app key first"),
        "{:#}",
        err.error
      );
    };
    refused(enroll(SECRET, Vec::new()).await.unwrap_err());
    no_app_key(
      crate::auth::login_provider::create_provider(provider(
        "usersNoKeyProv01",
        "users-no-key",
      ))
      .await
      .unwrap_err(),
    );
    assert!(
      query::login_provider::list_login_providers()
        .await
        .unwrap()
        .is_empty()
    );
    // Nor does the fallback pick a Memory key, even an initialized
    // default one: after a restart its admin would have to pass
    // TOTP to log in and initialize it. Only choosing it does.
    let memory = seeded_memory_key("totp-memory", 81).await;
    query::encryption_key::update_encryption_key(set_default_key(
      &memory.id, true,
    ))
    .await
    .unwrap();
    refused(enroll(SECRET, Vec::new()).await.unwrap_err());
    assert!(
      !query::user::get_user_entity(id.clone()).await.unwrap().totp
    );
    assert!(stored().await.totp_secret().is_none());

    // With the Memory key still the default, a Disk key is picked
    // (its material seeded, as if loaded from its file).
    let disk = disk_key("totp-disk").await;
    seed(&disk, 82);
    let codes =
      ["recovery-code-a", "recovery-code-b", "recovery-code-c"];
    let hashes = codes
      .iter()
      .map(|code| bcrypt::hash(code, 4).unwrap())
      .collect::<Vec<_>>();
    enroll(SECRET, hashes.clone()).await.unwrap();
    assert_eq!(totp_key().await, Some(disk.id.0.clone()));
    // The fallback an admin's default flag (or the oldest active
    // key loading by itself) picks
    // never takes a login provider's client secret: still 409, and
    // nothing stored.
    no_app_key(
      crate::auth::login_provider::create_provider(provider(
        "usersFallbackPr1",
        "users-fallback",
      ))
      .await
      .unwrap_err(),
    );
    assert!(
      query::login_provider::list_login_providers()
        .await
        .unwrap()
        .is_empty()
    );
    // A key chosen as the app key wins whatever its kind, over the
    // fallback too, and the enrolled secret moves onto it; choosing
    // another moves it again. Unsetting the choice moves nothing:
    // new secrets go back to the fallback.
    let pick = || async {
      query::encryption_key::app_encryption_key()
        .await
        .unwrap()
        .map(|key| key.id.0)
    };
    assert_eq!(pick().await, Some(disk.id.0.clone()));
    assert_eq!(choose_app_key(memory.id.clone()).await.unwrap(), 1);
    assert_eq!(pick().await, Some(memory.id.0.clone()));
    assert_eq!(totp_key().await, Some(memory.id.0.clone()));
    assert_eq!(stored().await.totp_secret(), Some(SECRET));
    // Nothing left to move: the app key is healthy.
    assert_eq!(
      query::encryption_key::count_unrotated_app_secrets(&memory.id)
        .await
        .unwrap(),
      0
    );
    assert_eq!(choose_app_key(disk.id.clone()).await.unwrap(), 1);
    assert_eq!(totp_key().await, Some(disk.id.0.clone()));
    assert!(
      !query::encryption_key::get_encryption_key(&memory.id.0)
        .await
        .unwrap()
        .app
    );
    query::encryption_key::update_encryption_key(set_app_key(
      &disk.id, false,
    ))
    .await
    .unwrap();
    assert_eq!(pick().await, Some(disk.id.0.clone()));
    assert_eq!(totp_key().await, Some(disk.id.0.clone()));
    // A chosen key awaiting initialization is never swapped for
    // another: enrollment is refused (409) until it is initialized
    // or another key is chosen, and the enrolled secret stays.
    let unloaded = query::encryption_key::create_encryption_key(
      query::encryption_key::CreateEncryptionKeyQuery {
        kind: cicada_client::entities::encryption_key::EncryptionKeyKind::Memory,
        path: None,
        app: true,
        ..disk_key_query("totp-memory-unloaded")
      },
    )
    .await
    .unwrap();
    let err = enroll(SECRET, Vec::new()).await.unwrap_err();
    assert_eq!(err.status, StatusCode::CONFLICT);
    assert!(
      format!("{:#}", err.error).contains(
        "The app key 'totp-memory-unloaded' awaits initialization"
      ),
      "{:#}",
      err.error
    );
    // Nor can the secret move onto it: the move needs the key
    // usable, and leaves the secret where it is.
    assert!(
      crate::encryption::rotate_app_secrets_onto_key(&unloaded.id)
        .await
        .is_err()
    );
    assert_eq!(
      query::encryption_key::count_unrotated_app_secrets(
        &unloaded.id
      )
      .await
      .unwrap(),
      1
    );
    assert_eq!(totp_key().await, Some(disk.id.0.clone()));
    assert_eq!(stored().await.totp_secret(), Some(SECRET));
    purge_key(&unloaded.id).await;
    assert_eq!(pick().await, Some(disk.id.0.clone()));
    // The row holds the envelope, never the secret.
    let row: String = sqlx::query_scalar(
      "SELECT row_to_json(users)::text FROM users WHERE id = $1",
    )
    .bind(crate::db::sql::parse_id::<UserId>(&id).unwrap())
    .fetch_one(crate::db::pool())
    .await
    .unwrap();
    assert!(!row.contains(SECRET), "{row}");
    // The envelope is bound to its user (the associated data).
    let envelope = query::user::get_user(&id)
      .await
      .unwrap()
      .totp_secret
      .unwrap();
    assert!(
      crate::encryption::decrypt_string(
        &disk.id.0,
        envelope,
        &String::from("user_01h455vb4pex5vsknk084sn02q"),
      )
      .await
      .is_err()
    );
    let enrolled = stored().await;
    assert_eq!(enrolled.totp_secret(), Some(SECRET));
    assert_eq!(enrolled.hashed_totp_recovery_codes(), hashes);
    // The auth server gets the secret decrypted only in the request
    // checking a code: anywhere else (a manage request, outside any
    // request) it stays sealed, even with its key loaded, and still
    // says the user is enrolled.
    let sealed_outside =
      |user: mogh_auth_server::user::BoxAuthUser| {
        let reported = user.totp_secret().unwrap().to_string();
        assert_ne!(reported, SECRET);
        assert!(BASE32_NOPAD.decode(reported.as_bytes()).is_err());
        assert_eq!(user.hashed_totp_recovery_codes(), hashes);
      };
    sealed_outside(
      CicadaAuthImpl.get_user(id.clone()).await.unwrap(),
    );
    let in_request = |method: &'static str| {
      mogh_auth_server::scope_request_context(
        mogh_auth_server::RequestContext::new(TEST_IP, method, None),
        CicadaAuthImpl.get_user(id.clone()),
      )
    };
    sealed_outside(in_request("UnenrollTotp").await.unwrap());
    let checking = in_request("CompleteTotpLogin").await.unwrap();
    assert_eq!(checking.totp_secret(), Some(SECRET));
    assert!(
      query::user::get_user_entity(id.clone()).await.unwrap().totp
    );
    // The key is in use while the secret rests under it.
    assert!(
      query::encryption_key::encryption_key_in_use(
        crate::db::pool(),
        &disk.id
      )
      .await
      .unwrap()
    );

    // A login's code check, through the auth router as Core serves
    // it: the first factor (which Cicada's config keeps off in the
    // tests) is played by a route leaving the session as the
    // password login does. The code goes to the request's own route
    // (`/login/CompleteTotpLogin`), or with `root` to the untyped
    // root, the body naming the request: the secret is decrypted for
    // the request as the auth server names it, either way.
    let totp_login = |code: String, root: bool| {
      use axum::{
        Router, body::Body, extract::ConnectInfo, routing::post,
      };
      use tower::ServiceExt as _;
      let user_id = id.clone();
      async move {
        let app = Router::new()
          .route(
            "/first-factor",
            post(move |session: mogh_server::session::Session| async move {
              // The pinned auth server's session value for a
              // pending TOTP login (`insert_totp_login_user_id`):
              // the user id, and when its first factor passed (unix
              // seconds), since pending logins expire.
              let begun_at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
              session
                .insert("totp-login-begun", (user_id, begun_at))
                .await
                .unwrap();
            }),
          )
          .nest(
            "/auth",
            crate::api::auth_router(),
          )
          .layer(mogh_server::session::memory_session_layer(
            crate::config::core_config(),
          ));
        let request =
          |path: &str, cookie: Option<&str>, body: String| {
            let mut request = axum::http::Request::post(path)
              .header("content-type", "application/json");
            if let Some(cookie) = cookie {
              request = request.header("cookie", cookie);
            }
            let mut request = request.body(Body::from(body)).unwrap();
            request.extensions_mut().insert(ConnectInfo(
              std::net::SocketAddr::new(TEST_IP, 12345),
            ));
            request
          };
        let response = app
          .clone()
          .oneshot(request("/first-factor", None, String::new()))
          .await
          .unwrap();
        assert!(response.status().is_success());
        let cookie = response
          .headers()
          .get("set-cookie")
          .unwrap()
          .to_str()
          .unwrap()
          .split(';')
          .next()
          .unwrap()
          .to_string();
        let (path, body) = if root {
          (
            "/auth/login",
            serde_json::json!({
              "type": "CompleteTotpLogin",
              "params": { "code": code },
            }),
          )
        } else {
          (
            "/auth/login/CompleteTotpLogin",
            serde_json::json!({ "code": code }),
          )
        };
        let response = app
          .oneshot(request(path, Some(&cookie), body.to_string()))
          .await
          .unwrap();
        let status = response.status();
        let body =
          axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
      }
    };
    let current_code = || {
      CicadaAuthImpl
        .make_totp(
          BASE32_NOPAD.decode(SECRET.as_bytes()).unwrap(),
          None,
        )
        .unwrap()
        .generate_current()
        .to_string()
    };
    // The next step's code: accepted one step either side, and
    // after the current one (a step is used once, in order).
    let next_code = || {
      let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
      CicadaAuthImpl
        .make_totp(
          BASE32_NOPAD.decode(SECRET.as_bytes()).unwrap(),
          None,
        )
        .unwrap()
        .generate(now + 30)
        .to_string()
    };
    let (status, body) = totp_login(current_code(), false).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let jwt = serde_json::from_str::<serde_json::Value>(&body)
      .unwrap()["jwt"]
      .as_str()
      .unwrap()
      .to_string();
    assert_eq!(
      CicadaAuthImpl.jwt_provider().decode_sub(&jwt).unwrap(),
      id
    );
    // Through the untyped root as well.
    let code = next_code();
    let (status, body) = totp_login(code.clone(), true).await;
    assert_eq!(status, StatusCode::OK, "root form: {body}");
    // The same code again, after a new first factor: refused, a
    // code logs in once.
    let (status, body) = totp_login(code, false).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(body.contains("already used"), "{body}");
    // Recorded as the user's logins. The rows go again: the logs
    // suite counts the rows from an empty table.
    let logins = wait_logs("CompleteTotpLogin", 2).await;
    assert_eq!(
      logins[0].operation,
      cicada_client::entities::log::LogOperation::Login
    );
    assert_eq!(logins[0].actor.id, id);
    sqlx::query(
      "DELETE FROM logs WHERE method = 'CompleteTotpLogin'",
    )
    .execute(crate::db::pool())
    .await
    .unwrap();

    // The step a login accepted stays on the user's row (RFC 6238
    // §5.2, across Core restarts): its code is refused again, also
    // by a fresh auth impl with nothing of it in the process (a
    // Core started since), and so is an earlier step. Only a later
    // step passes. The write is no change of the user: `updated_at`
    // stays.
    let last_step = || async {
      sqlx::query_scalar::<_, Option<i64>>(
        "SELECT totp_last_step FROM users WHERE id = $1",
      )
      .bind(crate::db::sql::parse_id::<UserId>(&id).unwrap())
      .fetch_one(crate::db::pool())
      .await
      .unwrap()
    };
    let updated_at = || async {
      query::user::get_user(&id).await.unwrap().updated_at
    };
    let before = updated_at().await;
    let now_step = std::time::SystemTime::now()
      .duration_since(std::time::UNIX_EPOCH)
      .unwrap()
      .as_secs()
      / 30;
    // The root form login's step: the next one, read after it.
    let login_step =
      last_step().await.expect("a login stores its step");
    assert!(
      (now_step as i64..=now_step as i64 + 1).contains(&login_step),
      "{login_step} for {now_step}"
    );
    let login_step = login_step as u64;
    let restarted = CicadaAuthImpl::new();
    for auth in [&CicadaAuthImpl, &restarted] {
      for step in [login_step, login_step - 1] {
        assert!(
          !auth.consume_totp_step(id.clone(), step).await.unwrap(),
          "{step}"
        );
      }
    }
    // Nothing of it is in the process: the auth server's own store
    // (the default Cicada replaces) would take the step. The
    // refusals above came from the row.
    assert!(
      mogh_auth_server::api::login::totp::consume_totp_step_in_process(
        &id, login_step
      )
    );
    // A step a previous Core left on the row: refused, as is one
    // before it, and the next one passes.
    sqlx::query("UPDATE users SET totp_last_step = $2 WHERE id = $1")
      .bind(crate::db::sql::parse_id::<UserId>(&id).unwrap())
      .bind(login_step as i64 + 10)
      .execute(crate::db::pool())
      .await
      .unwrap();
    for (step, fresh) in [(10, false), (5, false), (11, true)] {
      assert_eq!(
        restarted
          .consume_totp_step(id.clone(), login_step + step)
          .await
          .unwrap(),
        fresh,
        "+{step}"
      );
    }
    assert_eq!(last_step().await, Some(login_step as i64 + 11));
    // Two logins racing with one code: exactly one passes.
    let (first, second) = tokio::join!(
      CicadaAuthImpl.consume_totp_step(id.clone(), login_step + 12),
      CicadaAuthImpl.consume_totp_step(id.clone(), login_step + 12),
    );
    assert!(
      first.unwrap() != second.unwrap(),
      "one of the two passes"
    );
    // No such user: no step is taken.
    assert!(
      !CicadaAuthImpl
        .consume_totp_step(
          String::from("user_01h455vb4pex5vsknk084sn02q"),
          login_step + 13,
        )
        .await
        .unwrap()
    );
    assert_eq!(updated_at().await, before);

    // The key can't be loaded (the Disk key file is missing): the
    // code check is refused with the reason, the user stays
    // enrolled (the second factor is still asked for), and
    // everything else goes on as before.
    encryption_keys().remove(&disk.id.0);
    let sealed = stored().await;
    let reported = sealed.totp_secret().unwrap();
    assert_ne!(reported, SECRET);
    // Never decodes into a TOTP key.
    assert!(BASE32_NOPAD.decode(reported.as_bytes()).is_err());
    assert_eq!(sealed.hashed_totp_recovery_codes(), hashes);
    let (status, body) = totp_login(current_code(), false).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(body.contains("Log in with a recovery code"), "{body}");
    // Loading the user for anything else works.
    assert!(CicadaAuthImpl.get_user(id.clone()).await.is_ok());
    assert_eq!(totp_key().await, Some(disk.id.0.clone()));
    seed(&disk, 82);

    // What the auth server's recovery login does: find the code
    // among the hashes, then consume it.
    let used = enrolled
      .hashed_totp_recovery_codes()
      .iter()
      .find(|hash| bcrypt::verify(codes[1], hash).unwrap())
      .unwrap()
      .clone();
    CicadaAuthImpl
      .remove_totp_recovery_code(id.clone(), used.clone())
      .await
      .unwrap();
    assert_eq!(
      stored().await.hashed_totp_recovery_codes(),
      [hashes[0].clone(), hashes[2].clone()]
    );
    // The same code again (a replay, or the loser of a race): 401.
    let err = CicadaAuthImpl
      .remove_totp_recovery_code(id.clone(), used)
      .await
      .unwrap_err();
    assert_eq!(err.status, StatusCode::UNAUTHORIZED);
    // Two concurrent uses of one code: exactly one passes.
    let (first, second) = tokio::join!(
      CicadaAuthImpl
        .remove_totp_recovery_code(id.clone(), hashes[0].clone()),
      CicadaAuthImpl
        .remove_totp_recovery_code(id.clone(), hashes[0].clone()),
    );
    assert!(first.is_ok() != second.is_ok(), "one of the two passes");
    assert_eq!(
      stored().await.hashed_totp_recovery_codes(),
      [hashes[2].clone()]
    );

    // The credentials never leave through a sanitized record, the
    // entity only says TOTP is on.
    let mut sanitized = query::user::get_user(&id).await.unwrap();
    sanitized.sanitize();
    assert_eq!(sanitized.totp_recovery_codes, ["redacted"]);
    assert_eq!(sanitized.totp_secret.unwrap().data, "redacted");

    // The key's usage lists the user, and moving the key's contents
    // moves the secret, onto any kind of key.
    let admin = crate::auth::middleware::Client::User(
      query::user::get_user_entity(id.clone()).await.unwrap(),
    );
    let usage = GetEncryptionKeyUsage {
      id: disk.id.clone(),
    }
    .resolve(&read_args(admin.clone()))
    .await
    .unwrap();
    assert_eq!(
      usage
        .users
        .iter()
        .map(|user| &user.id.0)
        .collect::<Vec<_>>(),
      [&id]
    );
    // Nor can the key be archived while it holds one: users are
    // never archived, so an enrolled user always counts.
    let err = DeleteEncryptionKey {
      id: disk.id.clone(),
    }
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST);
    assert!(
      format!("{:#}", err.error).contains("still in use"),
      "{:#}",
      err.error
    );
    let rotate = |from: &cicada_client::entities::encryption_key::EncryptionKeyRecord,
                  to: &cicada_client::entities::encryption_key::EncryptionKeyRecord| {
      RotateEncryptionKey {
        from: from.id.clone(),
        to: to.id.clone(),
      }
    };
    // A Memory key too: the operator's call.
    let moved = rotate(&disk, &memory)
      .resolve(&write_args(admin.clone()))
      .await
      .unwrap();
    assert_eq!(moved.users, 1);
    assert_eq!(totp_key().await, Some(memory.id.0.clone()));
    assert_eq!(stored().await.totp_secret(), Some(SECRET));
    let moved_to = disk_key("totp-disk-2").await;
    seed(&moved_to, 83);
    let moved = rotate(&memory, &moved_to)
      .resolve(&write_args(admin.clone()))
      .await
      .unwrap();
    assert_eq!(moved.users, 1);
    assert_eq!(totp_key().await, Some(moved_to.id.0.clone()));
    assert_eq!(stored().await.totp_secret(), Some(SECRET));
    assert!(
      !query::encryption_key::encryption_key_in_use(
        crate::db::pool(),
        &disk.id
      )
      .await
      .unwrap()
    );

    // Re-enrolling replaces the secret and the codes: the old codes
    // stop working. The new secret starts without a used step: a
    // step at or before the last one of the previous secret passes.
    let replaced = vec![bcrypt::hash("recovery-code-d", 4).unwrap()];
    enroll("KRSXG5CTMVRXEZLU", replaced.clone()).await.unwrap();
    let reenrolled = stored().await;
    assert_eq!(reenrolled.totp_secret(), Some("KRSXG5CTMVRXEZLU"));
    assert_eq!(reenrolled.hashed_totp_recovery_codes(), replaced);
    assert_eq!(last_step().await, None);
    assert!(
      CicadaAuthImpl
        .consume_totp_step(id.clone(), login_step)
        .await
        .unwrap()
    );
    assert_eq!(last_step().await, Some(login_step as i64));
    let err = CicadaAuthImpl
      .remove_totp_recovery_code(id.clone(), hashes[2].clone())
      .await
      .unwrap_err();
    assert_eq!(err.status, StatusCode::UNAUTHORIZED);

    // Unenrolling clears them with the secret and the used step,
    // and frees the key.
    CicadaAuthImpl
      .remove_user_stored_totp(id.clone())
      .await
      .unwrap();
    let unenrolled = stored().await;
    assert_eq!(unenrolled.totp_secret(), None);
    assert!(unenrolled.hashed_totp_recovery_codes().is_empty());
    assert_eq!(totp_key().await, None);
    assert_eq!(last_step().await, None);
    let err = CicadaAuthImpl
      .remove_totp_recovery_code(id.clone(), replaced[0].clone())
      .await
      .unwrap_err();
    assert_eq!(err.status, StatusCode::UNAUTHORIZED);
    assert!(
      !query::user::get_user_entity(id.clone()).await.unwrap().totp
    );

    // Later suites start without these keys.
    for key in [&memory, &disk, &moved_to] {
      purge_key(&key.id).await;
    }
  }
}

pub(super) async fn groups_suite() {
  // alice (admins) exists from users_suite; the dev-access
  // policy (devs) was deleted in policies_suite.
  // When this suite runs alone, alice is not in the database. Then
  // the suite creates a user of that name in the admins group, and
  // deletes it at the end. This user is not an admin, because the
  // delete of the last admin fails.
  let created_alice =
    match query::user::find_user_with_username(String::from("alice"))
      .await
      .unwrap()
    {
      Some(_) => None,
      None => Some(
        query::user::create_user(CreateUser {
          username: String::from("alice"),
          password: None,
          avatar: None,
          enabled: true,
          groups: Some(vec![String::from("admins")]),
          admin: Some(false),
          cidr_whitelist: None,
        })
        .await
        .unwrap(),
      ),
    };
  let groups = query::group::list_groups(&[], Page::ALL, true)
    .await
    .unwrap();
  let admins = groups
    .iter()
    .find(|g| g.name == "admins")
    .expect("admins group should exist");
  assert_eq!(admins.users.len(), 1);
  assert!(!groups.iter().any(|g| g.name == "devs"));
  assert!(
    admins.environment.is_none() && admins.filesystem.is_none()
  );

  // A group carries its implied targets: the active environment at
  // its path and the active filesystem of its name (none with
  // implied access off, or once archived).
  let env = environment("grp-implied").await;
  let fs = filesystem("grp-implied").await;
  let policy = query::policy::create_policy(
    cicada_client::api::write::CreatePolicy {
      name: String::from("grp-implied"),
      enabled: true,
      groups: Some(vec![String::from("grp-implied")]),
      roles: None,
      capabilities: None,
      environments: None,
      filesystems: None,
      encryption_keys: None,
      providers: Default::default(),
      managed_groups: Default::default(),
    },
  )
  .await
  .unwrap();
  let implied = async |implied: bool| {
    let group = query::group::list_groups(
      &[String::from("grp-implied")],
      Page::ALL,
      implied,
    )
    .await
    .unwrap()
    .into_iter()
    .find(|g| g.name == "grp-implied")
    .expect("grp-implied group should exist");
    (
      group.environment.map(|id| id.0),
      group.filesystem.map(|id| id.0),
    )
  };
  assert_eq!(
    implied(true).await,
    (Some(env.0.clone()), Some(fs.id.0.clone()))
  );
  assert_eq!(implied(false).await, (None, None));
  query::filesystem::delete_filesystem(fs.id.clone())
    .await
    .unwrap();
  assert_eq!(implied(true).await, (Some(env.0.clone()), None));

  query::policy::delete_policy(policy.id).await.unwrap();
  // Archived above: the second delete purges.
  query::filesystem::delete_filesystem(fs.id).await.unwrap();
  purge_env(&env).await;
  if let Some(alice) = created_alice {
    query::user::delete_user(alice.id).await.unwrap();
  }
}

/// GetUsername names the caller's own user without any capability,
/// with the user's avatar (null when the user has none): the UI's
/// account menu shows both for each signed in account, read with
/// that account's own token. Another user's name requires
/// `user:list` reaching it, an admin's included (ExplainAccess
/// agrees), checked before the lookup.
pub(super) async fn username_suite() {
  use cicada_client::{
    api::{read::GetUsername, write::CreatePolicy},
    entities::{
      capability::Capability, policy::SCOPE_ALL,
      typeid::ResourceId as _,
    },
  };
  use mogh_error::StatusCode;
  use mogh_resolver::Resolve as _;

  let create = async |username: &str, avatar: Option<&str>| {
    query::user::create_user(CreateUser {
      username: String::from(username),
      password: None,
      avatar: avatar.map(String::from),
      enabled: true,
      groups: None,
      admin: Some(false),
      cidr_whitelist: None,
    })
    .await
    .unwrap()
  };
  let pictured =
    create("uname-pictured", Some("https://example.com/me.png"))
      .await;
  let plain = create("uname-plain", None).await;
  let reader_client =
    user_client("uname-reader", false, Vec::new()).await;
  let reader_id = reader_client.as_user().unwrap().id.0.clone();
  let reader = read_args(reader_client);

  // The caller's own name needs no capability.
  let own = GetUsername {
    user_id: reader_id.clone(),
  }
  .resolve(&reader)
  .await
  .unwrap();
  assert_eq!(own.username, "uname-reader");
  // Another user's is refused without `user:list` reaching it.
  let err = GetUsername {
    user_id: pictured.id.0.clone(),
  }
  .resolve(&reader)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);

  // `user:list` over every group names anyone, groupless users too.
  let policy = query::policy::create_policy(CreatePolicy {
    name: String::from("uname-listers"),
    enabled: true,
    groups: Some(vec![String::from("uname-listers")]),
    roles: None,
    capabilities: Some(vec![Capability::UserList]),
    environments: None,
    filesystems: None,
    encryption_keys: None,
    providers: None,
    managed_groups: Some(vec![String::from(SCOPE_ALL)]),
  })
  .await
  .unwrap();
  let lister = read_args(
    user_client(
      "uname-lister",
      false,
      vec![String::from("uname-listers")],
    )
    .await,
  );
  let read = GetUsername {
    user_id: pictured.id.0.clone(),
  }
  .resolve(&lister)
  .await
  .unwrap();
  assert_eq!(read.username, "uname-pictured");
  assert_eq!(
    read.avatar.as_deref(),
    Some("https://example.com/me.png")
  );
  let read = GetUsername {
    user_id: plain.id.0.clone(),
  }
  .resolve(&lister)
  .await
  .unwrap();
  assert_eq!(read.username, "uname-plain");
  assert_eq!(read.avatar, None);

  // An admin's name too: admins show as the actors of the audit
  // log, which `user:list` reads. ExplainAccess says what the read
  // says: allowed, no AdminTarget denial.
  let admin = query::user::create_user(CreateUser {
    username: String::from("uname-admin"),
    password: None,
    avatar: None,
    enabled: true,
    groups: Some(vec![String::from("uname-admins")]),
    admin: Some(true),
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  let read = GetUsername {
    user_id: admin.id.0.clone(),
  }
  .resolve(&lister)
  .await
  .unwrap();
  assert_eq!(read.username, "uname-admin");
  {
    use cicada_client::{
      api::read::ExplainAccess,
      entities::access::{
        AccessDenial, AccessPrincipal, AccessTarget,
      },
    };
    let asked_by =
      read_args(admin_client("uname-explaining-admin").await);
    let explain = |principal: &str| ExplainAccess {
      principal: AccessPrincipal::User(String::from(principal)),
      capability: Capability::UserList,
      target: Some(AccessTarget::User(admin.id.0.clone())),
    };
    let answer =
      explain("uname-lister").resolve(&asked_by).await.unwrap();
    assert!(answer.allowed, "{answer:?}");
    assert_eq!(answer.denial, None);
    // Without `user:list` reaching it: not granted, like the read.
    let answer =
      explain("uname-reader").resolve(&asked_by).await.unwrap();
    assert!(!answer.allowed);
    assert_eq!(answer.denial, Some(AccessDenial::NotGranted));
  }
  let err = GetUsername {
    user_id: admin.id.0.clone(),
  }
  .resolve(&reader)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  // `user:list` is required before the lookup: without it, an id no
  // user has and a malformed one answer the same 403 as a real
  // user's, so the read tells nothing of which ids exist.
  let unknown =
    cicada_client::entities::user::UserId::from_u128(4242).0;
  for user_id in [unknown.clone(), String::from("not-an-id")] {
    let err = GetUsername {
      user_id: user_id.clone(),
    }
    .resolve(&reader)
    .await
    .unwrap_err();
    assert_eq!(err.status, StatusCode::FORBIDDEN, "{user_id}");
  }
  // With it, they are the 404 and the 400 they are.
  let err = GetUsername { user_id: unknown }
    .resolve(&lister)
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::NOT_FOUND);
  let err = GetUsername {
    user_id: String::from("not-an-id"),
  }
  .resolve(&lister)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  query::user::delete_user(admin.id.clone()).await.unwrap();
  query::policy::delete_policy(policy.id.clone())
    .await
    .unwrap();
  // The refused read above is audited: the logs suites count the
  // table from empty.
  sqlx::query("DELETE FROM logs WHERE method = 'GetUsername'")
    .execute(crate::db::pool())
    .await
    .unwrap();
}
