use super::*;

/// The source ip whitelists: a user's `cidr_whitelist` gates its
/// api key and token requests, the api key's own whitelist narrows
/// further, a device's gates its public-key requests, every
/// refusal is 403 (distinct from the 401 credential failures), a
/// whitelist change applies to already-minted tokens on their next
/// request, jwt sessions are gated per request too, a device
/// onboarded through a restricted key inherits the key's list
/// unless it declares its own, and
/// the write resolvers trim entries and refuse invalid ones with
/// 400 before they reach the database.
pub(super) async fn cidr_whitelist_suite() {
  use std::net::{IpAddr, Ipv4Addr};

  use axum::http::{HeaderMap, HeaderValue, StatusCode};
  use cicada_client::api::write::{
    CreateDevice, CreateOnboardingKey, UpdateApiKey, UpdateDevice,
    UpdateOnboardingKey,
  };
  use mogh_auth_server::{AuthImpl as _, RequestAuthentication};
  use mogh_resolver::Resolve as _;

  use crate::auth::{
    CicadaAuthImpl,
    middleware::{Authenticated, Client, get_client_from_auth},
    token::{mint_api_token, resolve_api_token},
  };

  // 10.1.2.3
  const INSIDE: IpAddr = TEST_IP;
  // Within the user's /24 below, but not the key's single ip.
  const NEIGHBOR: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 1, 2, 4));
  const OUTSIDE: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
  // How a dual-stack socket reports INSIDE.
  const MAPPED: IpAddr =
    IpAddr::V6(Ipv4Addr::new(10, 1, 2, 3).to_ipv6_mapped());

  // ==== users + api keys ====

  let user = query::user::create_user(CreateUser {
    username: String::from("cidr-user"),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: Some(false),
    cidr_whitelist: Some(vec![String::from("10.1.2.0/24")]),
  })
  .await
  .unwrap();
  assert_eq!(user.cidr_whitelist, ["10.1.2.0/24"]);
  let secret = "cidr-secret";
  let key = query::api_key::create_api_key(
    query::api_key::CreateApiKeyQuery {
      user: user.id.clone(),
      name: String::from("cidr-key"),
      key: String::from("K_cidr_K"),
      // Low cost keeps the bcrypt verifications fast in tests.
      secret: bcrypt::hash(secret, 4).unwrap(),
      enabled: true,
      expires_at: None,
      cidr_whitelist: Vec::new(),
    },
  )
  .await
  .unwrap();
  assert!(key.cidr_whitelist.is_empty());
  let headers = HeaderMap::new();
  let auth = || RequestAuthentication::ApiKey {
    key: key.key.clone(),
    secret: String::from(secret),
  };
  let resolve = |ip| get_client_from_auth(auth(), ip, true, &headers);
  fn forbidden<T>(result: mogh_error::Result<T>, label: &str) {
    match result {
      Ok(_) => panic!("{label} must be refused"),
      Err(e) => {
        assert_eq!(e.status, StatusCode::FORBIDDEN, "{label}")
      }
    }
  }

  // Inside the user's whitelist, also as an IPv4-mapped IPv6
  // address.
  for ip in [INSIDE, NEIGHBOR, MAPPED] {
    let Authenticated {
      client,
      api_key: session,
      ..
    } = resolve(ip).await.unwrap();
    assert!(matches!(client, Client::User(u) if u.id.0 == user.id.0));
    assert!(session.is_some());
  }
  forbidden(resolve(OUTSIDE).await, "user whitelist, outside");
  // The user entity carries the whitelist for the UI / admins.
  let entity = query::user::get_user_entity(user.id.0.clone())
    .await
    .unwrap();
  assert_eq!(entity.cidr_whitelist, ["10.1.2.0/24"]);

  // ==== jwt sessions (the UI's path) ====

  // The user whitelist gates every request of a session, not just
  // the login; a session from elsewhere is 403 on its next request.
  let jwt = CicadaAuthImpl
    .jwt_provider()
    .encode_sub(&user.id.0)
    .unwrap()
    .jwt;
  let resolve_jwt = |ip| {
    get_client_from_auth(
      RequestAuthentication::Jwt(jwt.clone()),
      ip,
      true,
      &headers,
    )
  };
  let Authenticated {
    client,
    api_key: session,
    ..
  } = resolve_jwt(INSIDE).await.unwrap();
  assert!(matches!(client, Client::User(u) if u.id.0 == user.id.0));
  assert!(session.is_none(), "a jwt carries no api key session");
  assert!(resolve_jwt(MAPPED).await.is_ok());
  forbidden(
    resolve_jwt(OUTSIDE).await,
    "jwt, outside user whitelist",
  );
  // The credential failures stay 401: a forged / foreign jwt. A
  // disabled user (when the route requires an enabled one) is 403,
  // uncounted: the credential authenticated.
  fn unauthorized<T>(result: mogh_error::Result<T>, label: &str) {
    match result {
      Ok(_) => panic!("{label} must be refused"),
      Err(e) => {
        assert_eq!(e.status, StatusCode::UNAUTHORIZED, "{label}")
      }
    }
  }
  unauthorized(
    get_client_from_auth(
      RequestAuthentication::Jwt(format!("{jwt}x")),
      INSIDE,
      true,
      &headers,
    )
    .await,
    "tampered jwt",
  );
  let set_enabled = |enabled: bool| {
    query::user::update_user(UpdateUser {
      id: user.id.clone(),
      username: None,
      enabled: Some(enabled),
      groups: None,
      admin: None,
      cidr_whitelist: None,
    })
  };
  set_enabled(false).await.unwrap();
  let refused = resolve_jwt(INSIDE).await.err().unwrap();
  assert_eq!(
    refused.status,
    StatusCode::FORBIDDEN,
    "jwt, disabled user"
  );
  assert!(refused.is_uncounted(), "jwt, disabled user");
  // Outside the whitelist is checked first: 403 even when disabled.
  forbidden(resolve_jwt(OUTSIDE).await, "jwt, disabled user outside");
  let Authenticated { client, .. } = get_client_from_auth(
    RequestAuthentication::Jwt(jwt.clone()),
    INSIDE,
    false,
    &headers,
  )
  .await
  .unwrap();
  assert!(matches!(client, Client::User(u) if !u.enabled));
  set_enabled(true).await.unwrap();

  // The key's own whitelist narrows further, on top of the user's.
  let key = query::api_key::update_api_key(UpdateApiKey {
    id: key.id.clone(),
    name: None,
    enabled: None,
    cidr_whitelist: Some(vec![String::from("10.1.2.3")]),
  })
  .await
  .unwrap();
  assert_eq!(key.cidr_whitelist, ["10.1.2.3"]);
  assert!(resolve(INSIDE).await.is_ok());
  forbidden(resolve(NEIGHBOR).await, "key whitelist, neighbor");
  forbidden(resolve(OUTSIDE).await, "key whitelist, outside");

  // Clearing the user's whitelist keeps the key's in force, and
  // clearing both allows every ip again.
  let clear_user = |cidr_whitelist: Vec<String>| {
    query::user::update_user(UpdateUser {
      id: user.id.clone(),
      username: None,
      enabled: None,
      groups: None,
      admin: None,
      cidr_whitelist: Some(cidr_whitelist),
    })
  };
  assert!(
    clear_user(Vec::new())
      .await
      .unwrap()
      .cidr_whitelist
      .is_empty()
  );
  assert!(resolve(INSIDE).await.is_ok());
  forbidden(resolve(NEIGHBOR).await, "key whitelist alone, neighbor");
  query::api_key::update_api_key(UpdateApiKey {
    id: key.id.clone(),
    name: None,
    enabled: None,
    cidr_whitelist: Some(Vec::new()),
  })
  .await
  .unwrap();
  assert!(resolve(NEIGHBOR).await.is_ok());
  assert!(resolve(OUTSIDE).await.is_ok());

  // ==== short lived tokens ====

  // Minting is a login: the key's whitelist applies...
  query::api_key::update_api_key(UpdateApiKey {
    id: key.id.clone(),
    name: None,
    enabled: None,
    cidr_whitelist: Some(vec![String::from("10.1.2.0/24")]),
  })
  .await
  .unwrap();
  let mint = |ip| {
    mint_api_token(
      key.key.clone(),
      String::from(secret),
      ip,
      String::from("cidr"),
      None,
    )
  };
  forbidden(mint(OUTSIDE).await, "mint, outside key whitelist");
  let minted = mint(INSIDE).await.unwrap();
  // ...and so does every request presenting the token.
  assert!(
    resolve_api_token(&minted.token, INSIDE, true).await.is_ok()
  );
  forbidden(
    resolve_api_token(&minted.token, OUTSIDE, true).await,
    "token, outside key whitelist",
  );
  // A user whitelist change cuts an existing token off from
  // anywhere else on its next request, no re-login involved.
  clear_user(vec![String::from("203.0.113.0/24")])
    .await
    .unwrap();
  forbidden(
    resolve_api_token(&minted.token, INSIDE, true).await,
    "token, outside user whitelist",
  );
  forbidden(
    resolve_api_token(&minted.token, OUTSIDE, true).await,
    "token, outside key whitelist (user allows)",
  );
  clear_user(Vec::new()).await.unwrap();
  assert!(
    resolve_api_token(&minted.token, INSIDE, true).await.is_ok()
  );

  // ==== devices ====

  let device = query::device::create_device(CreateDevice {
    name: String::from("cidr-device"),
    public_keys: vec![test_public_key("cidr-device-pk")],
    enabled: true,
    groups: Vec::new(),
    cidr_whitelist: vec![String::from("192.168.0.0/16")],
    key_max_age_secs: 0,
    delete_after_disconnect_secs: 0,
  })
  .await
  .unwrap();
  assert_eq!(device.cidr_whitelist, ["192.168.0.0/16"]);
  let mut device_headers = HeaderMap::new();
  device_headers
    .insert("x-api-type", HeaderValue::from_static("Device"));
  let resolve_device = |ip| {
    get_client_from_auth(
      RequestAuthentication::PublicKey(
        mogh_auth_server::SignedBy::ed25519(
          device.public_keys[0].public_key.clone(),
        ),
      ),
      ip,
      true,
      &device_headers,
    )
  };
  let lan = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
  let client = resolve_device(lan).await.unwrap().client;
  assert!(
    matches!(client, Client::Device(d) if d.id.0 == device.id.0)
  );
  let Err(err) = resolve_device(INSIDE).await else {
    panic!("device whitelist, outside must be refused");
  };
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  // In a text of the device's own, which its client tells a refusal
  // of the device by, with the reason underneath.
  let said = format!("{:#}", err.error);
  assert!(
    said.contains(
      cicada_client::entities::device::DEVICE_ADDRESS_NOT_ALLOWED
    ),
    "{said}"
  );
  assert!(said.contains("CIDR whitelist"), "{said}");
  // A recovery key acts as its device: refused outside the device's
  // whitelist in the same text, so the device's client tells it from
  // a disabled device. Signed with both keys, as each recovery key
  // is stored with its fingerprint.
  let recovery = query::recovery_key::create_recovery_key(
    query::recovery_key::CreateRecoveryKeyQuery {
      device_id: crate::db::sql::id_uuid(&device.id).unwrap(),
      public_key: test_public_key("cidr-device-recovery-pk"),
      post_quantum: String::from("cidr-device-recovery-fingerprint"),
      expires_at: None,
    },
  )
  .await
  .unwrap();
  let mut recovery_headers = HeaderMap::new();
  recovery_headers
    .insert("x-api-type", HeaderValue::from_static("RecoveryKey"));
  let resolve_recovery = |ip| {
    get_client_from_auth(
      RequestAuthentication::PublicKey(
        mogh_auth_server::SignedBy::new(
          recovery.public_key.clone(),
          Some(recovery.post_quantum.clone()),
        ),
      ),
      ip,
      true,
      &recovery_headers,
    )
  };
  let client = resolve_recovery(lan).await.unwrap().client;
  assert!(matches!(client, Client::RecoveryKey(..)));
  let Err(err) = resolve_recovery(INSIDE).await else {
    panic!("recovery key of a whitelisted device, outside");
  };
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let said = format!("{:#}", err.error);
  assert!(
    said.contains(
      cicada_client::entities::device::DEVICE_ADDRESS_NOT_ALLOWED
    ),
    "{said}"
  );
  assert!(said.contains("CIDR whitelist"), "{said}");
  assert!(
    !said.contains(cicada_client::entities::device::DEVICE_DISABLED),
    "{said}"
  );
  query::device::update_device(UpdateDevice {
    id: device.id.clone(),
    name: None,
    public_keys: None,
    enabled: None,
    groups: None,
    cidr_whitelist: Some(Vec::new()),
    key_max_age_secs: None,
    delete_after_disconnect_secs: None,
  })
  .await
  .unwrap();
  assert!(resolve_device(INSIDE).await.is_ok());

  // ==== onboarding keys ====

  let onboarding_key = query::onboarding_key::create_onboarding_key(
    query::onboarding_key::CreateOnboardingKeyQuery {
      name: String::from("cidr-onboarding-key"),
      public_key: Some(String::from("cidr-onboarding-key-pk")),
      post_quantum: None,
      enabled: true,
      expires_at: None,
      groups: None,
      cidr_whitelist: vec![String::from("192.168.0.0/16")],
      device_key_max_age_secs: 0,
      device_delete_after_disconnect_secs: 0,
      issuer_id: None,
      rule_id: None,
    },
  )
  .await
  .unwrap();
  assert_eq!(onboarding_key.cidr_whitelist, ["192.168.0.0/16"]);
  let mut onboarding_headers = HeaderMap::new();
  onboarding_headers
    .insert("x-api-type", HeaderValue::from_static("OnboardingKey"));
  let resolve_onboarding = |ip| {
    get_client_from_auth(
      RequestAuthentication::PublicKey(
        mogh_auth_server::SignedBy::ed25519(
          onboarding_key.public_key.clone(),
        ),
      ),
      ip,
      true,
      &onboarding_headers,
    )
  };
  let Authenticated { client, .. } =
    resolve_onboarding(lan).await.unwrap();
  assert!(
    matches!(client, Client::OnboardingKey(k) if k.id.0 == onboarding_key.id.0)
  );
  forbidden(
    resolve_onboarding(INSIDE).await,
    "onboarding key whitelist, outside",
  );
  // A device registered through the key inherits its whitelist
  // when it declares none (groups are always the key's), and keeps
  // its own (`device_cidr_whitelist` on the periphery) otherwise.
  let onboarding_client =
    resolve_onboarding(lan).await.unwrap().client;
  // Args carry the ip the key authenticated from (the auth path
  // already checked it against the key's list), like the handler.
  let wargs_onboarding = crate::api::write::WriteArgs {
    client: onboarding_client,
    ip: lan,
    api_key: None,
    token: None,
    device_key: None,
    authenticated_at: None,
  };
  let onboarded = CreateDevice {
    name: String::from("cidr-onboarded-device"),
    public_keys: vec![test_public_key("cidr-onboarded-device-pk")],
    enabled: true,
    groups: vec![String::from("not-the-keys-groups")],
    cidr_whitelist: Vec::new(),
    key_max_age_secs: 0,
    delete_after_disconnect_secs: 0,
  }
  .resolve(&wargs_onboarding)
  .await
  .unwrap();
  assert_eq!(onboarded.cidr_whitelist, ["192.168.0.0/16"]);
  assert!(onboarded.groups.is_empty());
  let onboarded = CreateDevice {
    name: String::from("cidr-onboarded-device-own"),
    public_keys: vec![test_public_key(
      "cidr-onboarded-device-own-pk",
    )],
    enabled: true,
    groups: Vec::new(),
    cidr_whitelist: vec![String::from(" 192.168.1.0/24 ")],
    key_max_age_secs: 0,
    delete_after_disconnect_secs: 0,
  }
  .resolve(&wargs_onboarding)
  .await
  .unwrap();
  assert_eq!(onboarded.cidr_whitelist, ["192.168.1.0/24"]);
  bad_request(
    CreateDevice {
      name: String::from("cidr-onboarded-device-bad"),
      public_keys: vec![test_public_key(
        "cidr-onboarded-device-bad-pk",
      )],
      enabled: true,
      groups: Vec::new(),
      cidr_whitelist: vec![String::from("nope")],
      key_max_age_secs: 0,
      delete_after_disconnect_secs: 0,
    }
    .resolve(&wargs_onboarding)
    .await,
    "onboarding with an invalid whitelist",
  );
  // No self-lockout: the periphery onboards from `lan`
  // (192.168.1.1); a declared whitelist without it would leave the
  // new device unable to connect, so it is refused instead.
  bad_request(
    CreateDevice {
      name: String::from("cidr-onboarded-device-locked"),
      public_keys: vec![test_public_key(
        "cidr-onboarded-device-locked-pk",
      )],
      enabled: true,
      groups: Vec::new(),
      cidr_whitelist: vec![String::from("10.0.0.0/8")],
      key_max_age_secs: 0,
      delete_after_disconnect_secs: 0,
    }
    .resolve(&wargs_onboarding)
    .await,
    "onboarding with a whitelist excluding the onboarding ip",
  );
  assert!(
    query::device::find_device_with_public_key(test_public_key(
      "cidr-onboarded-device-locked-pk"
    ))
    .await
    .unwrap()
    .is_none()
  );
  query::onboarding_key::update_onboarding_key(UpdateOnboardingKey {
    id: onboarding_key.id.clone(),
    name: None,
    public_key: None,
    enabled: None,
    groups: None,
    cidr_whitelist: Some(Vec::new()),
    device_key_max_age_secs: None,
    device_delete_after_disconnect_secs: None,
    issuer_id: None,
    rule_id: None,
  })
  .await
  .unwrap();
  assert!(resolve_onboarding(INSIDE).await.is_ok());

  // ==== write resolvers: trim + validate ====

  let admin = user_client("cidr-admin", true, Vec::new()).await;
  let wargs = write_args(admin.clone());
  let device = UpdateDevice {
    id: device.id.clone(),
    name: None,
    public_keys: None,
    enabled: None,
    groups: None,
    cidr_whitelist: Some(vec![
      String::from(" 10.0.0.0/8 "),
      String::from("::1"),
      String::from("::ffff:1.2.3.4"),
    ]),
    key_max_age_secs: None,
    delete_after_disconnect_secs: None,
  }
  .resolve(&wargs)
  .await
  .unwrap();
  // Trimmed; entries are stored as given otherwise (the matcher
  // canonicalizes IPv4-mapped forms itself).
  assert_eq!(
    device.cidr_whitelist,
    ["10.0.0.0/8", "::1", "::ffff:1.2.3.4"]
  );
  fn bad_request<T>(result: mogh_error::Result<T>, label: &str) {
    match result {
      Ok(_) => panic!("{label} must be refused"),
      Err(e) => {
        assert_eq!(e.status, StatusCode::BAD_REQUEST, "{label}")
      }
    }
  }
  // A blank entry is dropped rather than refused: the clients
  // split a comma separated field, so a trailing comma is a typo,
  // not a range that would fail closed.
  let device = UpdateDevice {
    id: device.id.clone(),
    name: None,
    public_keys: None,
    enabled: None,
    groups: None,
    cidr_whitelist: Some(vec![
      String::from("10.0.0.0/8"),
      String::from("  "),
    ]),
    key_max_age_secs: None,
    delete_after_disconnect_secs: None,
  }
  .resolve(&wargs)
  .await
  .unwrap();
  assert_eq!(device.cidr_whitelist, ["10.0.0.0/8"]);

  for invalid in ["not-a-cidr", "10.0.0.0/33", "10.0.0.1/8/8"] {
    bad_request(
      UpdateDevice {
        id: device.id.clone(),
        name: None,
        public_keys: None,
        enabled: None,
        groups: None,
        cidr_whitelist: Some(vec![String::from(invalid)]),
        key_max_age_secs: None,
        delete_after_disconnect_secs: None,
      }
      .resolve(&wargs)
      .await,
      &format!("UpdateDevice {invalid:?}"),
    );
    bad_request(
      CreateDevice {
        name: String::from("cidr-device-invalid"),
        public_keys: vec![test_public_key("cidr-device-invalid-pk")],
        enabled: true,
        groups: Vec::new(),
        cidr_whitelist: vec![String::from(invalid)],
        key_max_age_secs: 0,
        delete_after_disconnect_secs: 0,
      }
      .resolve(&wargs)
      .await,
      &format!("CreateDevice {invalid:?}"),
    );
    bad_request(
      UpdateUser {
        id: user.id.clone(),
        username: None,
        enabled: None,
        groups: None,
        admin: None,
        cidr_whitelist: Some(vec![String::from(invalid)]),
      }
      .resolve(&wargs)
      .await,
      &format!("UpdateUser {invalid:?}"),
    );
    bad_request(
      CreateUser {
        username: String::from("cidr-user-invalid"),
        password: None,
        avatar: None,
        enabled: true,
        groups: None,
        admin: None,
        cidr_whitelist: Some(vec![String::from(invalid)]),
      }
      .resolve(&wargs)
      .await,
      &format!("CreateUser {invalid:?}"),
    );
    bad_request(
      UpdateApiKey {
        id: key.id.clone(),
        name: None,
        enabled: None,
        cidr_whitelist: Some(vec![String::from(invalid)]),
      }
      .resolve(&wargs)
      .await,
      &format!("UpdateApiKey {invalid:?}"),
    );
    bad_request(
      UpdateOnboardingKey {
        id: onboarding_key.id.clone(),
        name: None,
        public_key: None,
        enabled: None,
        groups: None,
        cidr_whitelist: Some(vec![String::from(invalid)]),
        device_key_max_age_secs: None,
        device_delete_after_disconnect_secs: None,
        issuer_id: None,
        rule_id: None,
      }
      .resolve(&wargs)
      .await,
      &format!("UpdateOnboardingKey {invalid:?}"),
    );
    bad_request(
      CreateOnboardingKey {
        name: String::from("cidr-onboarding-key-invalid"),
        private_key: None,
        enabled: true,
        expires: 0,
        groups: None,
        cidr_whitelist: Some(vec![String::from(invalid)]),
        device_key_max_age_secs: 0,
        device_delete_after_disconnect_secs: 0,
        issuer_id: None,
        rule_id: None,
      }
      .resolve(&wargs)
      .await,
      &format!("CreateOnboardingKey {invalid:?}"),
    );
  }
  // A chosen onboarding private key mogh_pki refuses (the all-zero
  // key, a key everyone knows) is the caller's to fix: 400, not
  // 500. 32 bytes: a shorter one is refused before mogh_pki sees
  // it (chosen_onboarding_key_suite).
  bad_request(
    CreateOnboardingKey {
      name: String::from("cidr-onboarding-key-zero"),
      private_key: Some("\u{0}".repeat(32)),
      enabled: true,
      expires: 0,
      groups: None,
      cidr_whitelist: None,
      device_key_max_age_secs: 0,
      device_delete_after_disconnect_secs: 0,
      issuer_id: None,
      rule_id: None,
    }
    .resolve(&wargs)
    .await,
    "CreateOnboardingKey with an all-zero private key",
  );
  // A trimmed, valid onboarding key whitelist lands on create.
  let created = CreateOnboardingKey {
    name: String::from("cidr-onboarding-key-2"),
    private_key: None,
    enabled: true,
    expires: 0,
    groups: None,
    cidr_whitelist: Some(vec![String::from(" 172.16.0.0/12 ")]),
    device_key_max_age_secs: 0,
    device_delete_after_disconnect_secs: 0,
    issuer_id: None,
    rule_id: None,
  }
  .resolve(&wargs)
  .await
  .unwrap();
  assert_eq!(created.created.cidr_whitelist, ["172.16.0.0/12"]);
  // Nothing invalid landed.
  assert_eq!(
    query::user::get_user(&user.id.0)
      .await
      .unwrap()
      .cidr_whitelist,
    Vec::<String>::new()
  );
  assert!(
    query::device::find_device_with_public_key(test_public_key(
      "cidr-device-invalid-pk"
    ))
    .await
    .unwrap()
    .is_none()
  );
  assert!(
    query::user::find_user_with_username(String::from(
      "cidr-user-invalid"
    ))
    .await
    .unwrap()
    .is_none()
  );
  // An admin configures devices for other machines, so their
  // whitelist may exclude the ip the request comes from
  // (TEST_IP): only the onboarding self-lockout guard above
  // refuses that, and only for onboarding key clients.
  let elsewhere = CreateDevice {
    name: String::from("cidr-device-elsewhere"),
    public_keys: vec![test_public_key("cidr-device-elsewhere-pk")],
    enabled: true,
    groups: Vec::new(),
    cidr_whitelist: vec![String::from("192.168.5.0/24")],
    key_max_age_secs: 0,
    delete_after_disconnect_secs: 0,
  }
  .resolve(&wargs)
  .await
  .unwrap();
  assert_eq!(elsewhere.cidr_whitelist, ["192.168.5.0/24"]);
  // ...and the created device really is locked to that range.
  assert!(
    get_client_from_auth(
      RequestAuthentication::PublicKey(
        mogh_auth_server::SignedBy::ed25519(
          elsewhere.public_keys[0].public_key.clone()
        )
      ),
      IpAddr::V4(Ipv4Addr::new(192, 168, 5, 5)),
      true,
      &device_headers,
    )
    .await
    .is_ok()
  );
  forbidden(
    get_client_from_auth(
      RequestAuthentication::PublicKey(
        mogh_auth_server::SignedBy::ed25519(
          elsewhere.public_keys[0].public_key.clone(),
        ),
      ),
      TEST_IP,
      true,
      &device_headers,
    )
    .await,
    "admin-created device whitelist, outside",
  );

  // A trimmed, valid user whitelist lands through the resolver.
  let user = UpdateUser {
    id: user.id.clone(),
    username: None,
    enabled: None,
    groups: None,
    admin: None,
    cidr_whitelist: Some(vec![String::from("  fd00::/8")]),
  }
  .resolve(&wargs)
  .await
  .unwrap();
  assert_eq!(user.cidr_whitelist, ["fd00::/8"]);

  // ==== no self-lockout ====

  // An admin's own whitelist must include the ip they are writing
  // it from (TEST_IP): excluding it is refused whole (400), while
  // a list containing it, or clearing the list, applies. Another
  // user's whitelist is the admin's call regardless (above).
  let admin_id = admin.as_user().unwrap().id.clone();
  let self_update = |cidr_whitelist: Vec<String>| UpdateUser {
    id: admin_id.clone(),
    username: None,
    enabled: None,
    groups: None,
    admin: None,
    cidr_whitelist: Some(cidr_whitelist),
  };
  bad_request(
    self_update(vec![String::from("203.0.113.0/24")])
      .resolve(&wargs)
      .await,
    "self whitelist excluding own ip",
  );
  assert!(
    query::user::get_user(&admin_id.0)
      .await
      .unwrap()
      .cidr_whitelist
      .is_empty(),
    "the refused whitelist must not land"
  );
  let updated = self_update(vec![
    String::from("203.0.113.0/24"),
    String::from("10.1.2.0/24"),
  ])
  .resolve(&wargs)
  .await
  .unwrap();
  assert_eq!(
    updated.cidr_whitelist,
    ["203.0.113.0/24", "10.1.2.0/24"]
  );
  let updated =
    self_update(Vec::new()).resolve(&wargs).await.unwrap();
  assert!(updated.cidr_whitelist.is_empty());
}
