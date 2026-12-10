use super::*;

/// The first-user bootstrap: the first sign up of an instance
/// becomes its (enabled) admin, and two sign ups arriving
/// together both pass the auth server's "no users exist" check.
/// The insert re-decides it under the AdminGuard's advisory
/// lock, so exactly one of them takes the flags and the loser is a
/// plain user.
///
/// Runs first, on the empty users table, and empties it again so
/// `users_suite` still starts from nothing.
pub(super) async fn bootstrap_race_suite() {
  use mogh_auth_server::AuthImpl as _;

  use crate::{auth::CicadaAuthImpl, config::core_config};

  assert!(query::user::no_users_exist().await.unwrap());

  // A workload of a trusted issuer from the Core config can get
  // here before anybody signed up. Its user is not the first user:
  // it never takes the admin flag, and must not take it away
  // from whoever signs up first either.
  let (workload, created) = crate::db::tests::orphan_workload_user(
    "bootstrapCi00001",
    "deploy",
    "Bootstrap Deploy",
    &["deployers"],
    "repo:org/repo:ref:refs/heads/main",
  )
  .await;
  assert!(created);
  // A rule makes no admin.
  assert!(workload.enabled && !workload.admin);
  assert!(query::user::no_users_exist().await.unwrap());

  // Both are told no users exist, exactly as the auth server
  // would after both of its pre-checks ran on the empty table.
  let sign_up = |username: &str| {
    CicadaAuthImpl.sign_up_local_user(
      String::from(username),
      String::from("bootstrap-hashed-password"),
      true,
    )
  };
  let (a, b) = tokio::join!(
    sign_up("bootstrap-race-a"),
    sign_up("bootstrap-race-b")
  );
  let ids = [a.unwrap(), b.unwrap()];

  let mut supers = Vec::new();
  for id in &ids {
    let user = query::user::get_user(id).await.unwrap();
    if user.admin {
      assert!(user.admin, "the admin is an admin");
      assert!(user.enabled, "the admin is enabled");
      supers.push(user.username.clone());
    } else {
      // The loser is a plain user, enabled only if the instance
      // enables new users at all.
      assert!(!user.admin, "{}", user.username);
      assert_eq!(
        user.enabled,
        core_config().enable_new_users,
        "{}",
        user.username
      );
    }
  }
  assert_eq!(supers.len(), 1, "exactly one admin: {supers:?}");

  // Leave the empty table the next race (and suite) expects. The
  // guard refuses to delete the last admin, so this goes
  // around it (nothing else exists to protect yet).
  let empty_users = async || {
    sqlx::query("DELETE FROM users WHERE workload_issuer IS NULL")
      .execute(crate::db::pool())
      .await
      .unwrap();
  };
  empty_users().await;

  // With registration disabled, the loser of the race is refused
  // rather than created: only the first sign up of an instance
  // gets past a closed registration (for a provider's sign up, its
  // own registration flag decides the same way).
  let sign_up_closed = |username: &str| {
    let username = String::from(username);
    query::user::sign_up_user(
      move |first| cicada_client::api::write::CreateUser {
        username,
        password: Some(String::from("bootstrap-hashed-password")),
        avatar: None,
        enabled: first,
        admin: Some(first),
        groups: None,
        cidr_whitelist: None,
      },
      None,
      true,
    )
  };
  let (a, b) = tokio::join!(
    sign_up_closed("bootstrap-closed-a"),
    sign_up_closed("bootstrap-closed-b")
  );
  let (created, refused): (Vec<_>, Vec<_>) =
    [a, b].into_iter().partition(Result::is_ok);
  assert_eq!(created.len(), 1, "exactly one sign up");
  let refused = refused.into_iter().next().unwrap().unwrap_err();
  assert_eq!(
    refused.status,
    axum::http::StatusCode::UNAUTHORIZED,
    "{:#}",
    refused.error
  );
  assert!(
    format!("{:#}", refused.error)
      .contains("registration is disabled")
  );
  let first = created.into_iter().next().unwrap().unwrap();
  assert!(query::user::get_user(&first).await.unwrap().admin);

  // Leave the empty table the next suite expects (the workload
  // user goes too).
  sqlx::query("DELETE FROM users")
    .execute(crate::db::pool())
    .await
    .unwrap();
}

/// The public-key authentication paths of
/// [crate::auth::middleware::get_client_from_auth]: the device
/// 401 (unknown — the periphery onboarding trigger) vs 403
/// (known but disabled) split, and onboarding key enablement /
/// expiry. Then the client-type gates of the resolvers: an
/// unscoped (all_filesystems / all_environments) non-admin gets
/// the admin's counts but never the policies, and the admin-only
/// writes refuse non-admin users and devices before touching
/// anything.
pub(super) async fn auth_client_suite() {
  use axum::http::{HeaderMap, HeaderValue, StatusCode};
  use cicada_client::api::write::CreateDevice;
  use mogh_auth_server::RequestAuthentication;

  use crate::auth::middleware::{Client, get_client_from_auth};

  ensure_base_policy().await;
  let resolve = |kind: &'static str, public_key: String| async move {
    let mut headers = HeaderMap::new();
    headers.insert("x-api-type", HeaderValue::from_static(kind));
    get_client_from_auth(
      RequestAuthentication::PublicKey(
        mogh_auth_server::SignedBy::ed25519(public_key),
      ),
      TEST_IP,
      true,
      &headers,
    )
    .await
  };

  // ==== devices ====

  let device = query::device::create_device(CreateDevice {
    name: String::from("auth-suite-device"),
    public_keys: vec![test_public_key("auth-suite-device-pk")],
    enabled: true,
    groups: Vec::new(),
    cidr_whitelist: Vec::new(),
    key_max_age_secs: 0,
    delete_after_disconnect_secs: 0,
  })
  .await
  .unwrap();

  let client =
    resolve("Device", device.public_keys[0].public_key.clone())
      .await
      .unwrap()
      .client;
  assert!(matches!(client, Client::Device(_)));

  // Unknown public key: 401, the onboarding trigger.
  let err = resolve("Device", String::from("auth-suite-unknown-pk"))
    .await
    .err()
    .unwrap();
  assert_eq!(err.status, StatusCode::UNAUTHORIZED);

  // Known but disabled: 403, so periphery waits instead of
  // looping a doomed re-registration.
  sqlx::query("UPDATE devices SET enabled = FALSE WHERE id = $1")
    .bind(
      crate::db::sql::parse_id::<
        cicada_client::entities::device::DeviceId,
      >(&device.id.0)
      .unwrap(),
    )
    .execute(crate::db::pool())
    .await
    .unwrap();
  let err =
    resolve("Device", device.public_keys[0].public_key.clone())
      .await
      .err()
      .unwrap();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  // In the text its client tells a refusal of the device by (a 403
  // is also the answer to a request for what it may not read).
  assert!(
    format!("{:#}", err.error)
      .contains(cicada_client::entities::device::DEVICE_DISABLED),
    "{:#}",
    err.error
  );

  // ==== onboarding keys ====

  let live = query::onboarding_key::create_onboarding_key(
    query::onboarding_key::CreateOnboardingKeyQuery {
      name: String::from("auth-suite-live-key"),
      public_key: Some(String::from("auth-suite-live-key-pk")),
      post_quantum: None,
      enabled: true,
      expires_at: None,
      groups: None,
      cidr_whitelist: Vec::new(),
      device_key_max_age_secs: 0,
      device_delete_after_disconnect_secs: 0,
      issuer_id: None,
      rule_id: None,
    },
  )
  .await
  .unwrap();
  let client = resolve("OnboardingKey", live.public_key.clone())
    .await
    .unwrap()
    .client;
  assert!(matches!(client, Client::OnboardingKey(_)));

  // A future expiry still authenticates.
  query::onboarding_key::create_onboarding_key(
    query::onboarding_key::CreateOnboardingKeyQuery {
      name: String::from("auth-suite-future-key"),
      public_key: Some(String::from("auth-suite-future-key-pk")),
      post_quantum: None,
      enabled: true,
      expires_at: Some(
        chrono::Utc::now() + chrono::TimeDelta::hours(1),
      ),
      groups: None,
      cidr_whitelist: Vec::new(),
      device_key_max_age_secs: 0,
      device_delete_after_disconnect_secs: 0,
      issuer_id: None,
      rule_id: None,
    },
  )
  .await
  .unwrap();
  resolve("OnboardingKey", String::from("auth-suite-future-key-pk"))
    .await
    .unwrap();

  // Expired: 401, indistinguishable from unknown credentials.
  query::onboarding_key::create_onboarding_key(
    query::onboarding_key::CreateOnboardingKeyQuery {
      name: String::from("auth-suite-expired-key"),
      public_key: Some(String::from("auth-suite-expired-key-pk")),
      post_quantum: None,
      enabled: true,
      expires_at: Some(
        chrono::Utc::now() - chrono::TimeDelta::hours(1),
      ),
      groups: None,
      cidr_whitelist: Vec::new(),
      device_key_max_age_secs: 0,
      device_delete_after_disconnect_secs: 0,
      issuer_id: None,
      rule_id: None,
    },
  )
  .await
  .unwrap();
  let err = resolve(
    "OnboardingKey",
    String::from("auth-suite-expired-key-pk"),
  )
  .await
  .err()
  .unwrap();
  assert_eq!(err.status, StatusCode::UNAUTHORIZED);

  // Disabled: 401 as well.
  query::onboarding_key::create_onboarding_key(
    query::onboarding_key::CreateOnboardingKeyQuery {
      name: String::from("auth-suite-disabled-key"),
      public_key: Some(String::from("auth-suite-disabled-key-pk")),
      post_quantum: None,
      enabled: false,
      expires_at: None,
      groups: None,
      cidr_whitelist: Vec::new(),
      device_key_max_age_secs: 0,
      device_delete_after_disconnect_secs: 0,
      issuer_id: None,
      rule_id: None,
    },
  )
  .await
  .unwrap();
  let err = resolve(
    "OnboardingKey",
    String::from("auth-suite-disabled-key-pk"),
  )
  .await
  .err()
  .unwrap();
  assert_eq!(err.status, StatusCode::UNAUTHORIZED);

  // ==== unscoped non-admin: admin's counts, never the policies ====

  {
    use cicada_client::api::read::{GetCounts, Search};
    use mogh_resolver::Resolve as _;

    let admin =
      user_client("auth-suite-admin", true, Vec::new()).await;
    let unscoped = user_client(
      "auth-suite-unscoped",
      false,
      vec![String::from("auth-suite-all")],
    )
    .await;
    query::policy::create_policy(CreatePolicy {
      name: String::from("auth-suite-all-policy"),
      enabled: true,
      groups: Some(vec![String::from("auth-suite-all")]),
      roles: None,
      capabilities: Some(vec![
        Capability::SecretList,
        Capability::SecretRead,
        Capability::EnvironmentList,
        Capability::MappingList,
        Capability::FileList,
        Capability::FileRead,
        Capability::FilesystemList,
      ]),
      environments: scope_all(),
      filesystems: scope_all(),
      encryption_keys: None,
      providers: Default::default(),
      managed_groups: Default::default(),
    })
    .await
    .unwrap();
    // Every filesystem and environment granted: the scoped
    // counts collapse to the admin's.
    let admin_counts = GetCounts {}
      .resolve(&read_args(admin.clone()))
      .await
      .unwrap();
    let counts = GetCounts {}
      .resolve(&read_args(unscoped.clone()))
      .await
      .unwrap();
    assert_eq!(counts.filesystems, admin_counts.filesystems);
    assert_eq!(counts.files, admin_counts.files);
    assert_eq!(counts.secret_mappings, admin_counts.secret_mappings);
    // The access counts are an admin surface regardless of scope.
    assert!(counts.access.is_none());
    let access = admin_counts.access.unwrap();
    assert!(access.users >= 2, "{access:?}");
    assert!(access.enabled_users <= access.users);
    assert!(access.enabled_policies <= access.policies);
    assert!(access.connected_devices <= access.devices);
    // Policies are an admin surface regardless of scope.
    let search = async |client: Client| {
      Search {
        keyword: String::from("auth-suite-all"),
      }
      .resolve(&read_args(client))
      .await
    };
    let results = search(admin.clone()).await.unwrap();
    assert!(
      results
        .policies
        .iter()
        .any(|p| p.name == "auth-suite-all-policy")
    );
    let results = search(unscoped.clone()).await.unwrap();
    assert!(results.policies.is_empty());
    // As are the other admin-only categories, whatever the scope.
    assert!(
      results.devices.is_empty()
        && results.onboarding_keys.is_empty()
        && results.users.is_empty()
    );
  }

  // ==== admin-only writes: gated before any lookup ====

  {
    use cicada_client::{
      api::write::{
        DeletePolicy, RefreshFilesystem, RefreshProvider,
        RotateEncryptionKey, RotateProviderEnvelopeKey, TestProvider,
        TestRepository, TestSecretMapping, UpdateOnboardingKey,
        UpdateProviderEncryptionKey,
      },
      entities::{
        encryption_key::EncryptionKeyId, filesystem::FilesystemId,
        onboarding_key::OnboardingKeyId, policy::PolicyId,
        provider::ProviderId, secret_mapping::SecretMappingId,
      },
    };
    use mogh_resolver::Resolve as _;

    use crate::api::write::{WriteRequest, WriteRequestMethod};

    let user =
      user_client("auth-suite-user", false, Vec::new()).await;
    let device_client = Client::Device(device.clone());
    // None of these ids exist: the admin gate must fire before the
    // lookup would 404 (a 404 here would be an existence oracle).
    let key = || EncryptionKeyId::from_u128(1);
    let requests = vec![
      WriteRequest::UpdateOnboardingKey(UpdateOnboardingKey {
        id: OnboardingKeyId::from_u128(1),
        name: Some(String::from("x")),
        public_key: None,
        enabled: None,
        groups: None,
        cidr_whitelist: None,
        device_key_max_age_secs: None,
        device_delete_after_disconnect_secs: None,
        issuer_id: None,
        rule_id: None,
      }),
      WriteRequest::DeletePolicy(DeletePolicy {
        id: PolicyId::from_u128(1),
      }),
      WriteRequest::RotateEncryptionKey(RotateEncryptionKey {
        from: key(),
        to: EncryptionKeyId::from_u128(2),
      }),
      WriteRequest::UpdateProviderEncryptionKey(
        UpdateProviderEncryptionKey {
          id: ProviderId::from_u128(1),
          encryption_key: key(),
        },
      ),
      WriteRequest::RotateProviderEnvelopeKey(
        RotateProviderEnvelopeKey {
          id: ProviderId::from_u128(1),
        },
      ),
      WriteRequest::TestProvider(TestProvider {
        id: ProviderId::from_u128(1),
      }),
      WriteRequest::UpdateProviderEncryptionKey(
        UpdateProviderEncryptionKey {
          id: ProviderId::from_u128(1),
          encryption_key: key(),
        },
      ),
      WriteRequest::RotateProviderEnvelopeKey(
        RotateProviderEnvelopeKey {
          id: ProviderId::from_u128(1),
        },
      ),
      WriteRequest::TestProvider(TestProvider {
        id: ProviderId::from_u128(1),
      }),
      WriteRequest::UpdateProviderEncryptionKey(
        UpdateProviderEncryptionKey {
          id: ProviderId::from_u128(1),
          encryption_key: key(),
        },
      ),
      WriteRequest::RotateProviderEnvelopeKey(
        RotateProviderEnvelopeKey {
          id: ProviderId::from_u128(1),
        },
      ),
      WriteRequest::RefreshProvider(RefreshProvider {
        id: ProviderId::from_u128(1),
      }),
      WriteRequest::TestRepository(TestRepository {
        provider: ProviderId::from_u128(1),
        repo: String::from("org/repo"),
      }),
      WriteRequest::RefreshFilesystem(RefreshFilesystem {
        id: FilesystemId::from_u128(1),
      }),
      WriteRequest::TestSecretMapping(TestSecretMapping {
        id: SecretMappingId::from_u128(1),
      }),
    ];
    for request in requests {
      let method: WriteRequestMethod = (&request).into();
      for (label, client) in
        [("user", &user), ("device", &device_client)]
      {
        let err = match request
          .clone()
          .resolve(&write_args(client.clone()))
          .await
        {
          Ok(_) => panic!("{method} must refuse a {label}"),
          Err(e) => e,
        };
        assert_eq!(
          err.status,
          StatusCode::FORBIDDEN,
          "{method} as {label}"
        );
      }
    }
  }

  // ==== api keys: the owner or an admin, nobody else ====

  {
    use cicada_client::{
      api::write::{BatchDeleteApiKeys, UpdateApiKey},
      entities::api_key::ApiKeyId,
    };
    use mogh_auth_server::AuthImpl as _;
    use mogh_resolver::Resolve as _;

    use crate::auth::CicadaAuthImpl;

    let owner =
      user_client("auth-suite-key-owner", false, Vec::new()).await;
    let other =
      user_client("auth-suite-key-other", false, Vec::new()).await;
    let key_manager = manager_client("auth-suite-key-manager").await;
    let device_client = Client::Device(device.clone());
    let mint = |client: &Client, name: &str| {
      let user = client.as_user().unwrap().id.clone();
      let name = String::from(name);
      query::api_key::create_api_key(
        query::api_key::CreateApiKeyQuery {
          key: format!("K_{name}_K"),
          user,
          name,
          // Low cost keeps the bcrypt hashing fast in tests.
          secret: bcrypt::hash("auth-suite-key-secret", 4).unwrap(),
          enabled: true,
          expires_at: None,
          cidr_whitelist: Vec::new(),
        },
      )
    };
    let owned = mint(&owner, "auth-suite-owned").await.unwrap();
    let foreign = mint(&other, "auth-suite-foreign").await.unwrap();

    let update = async |client: &Client, id: &ApiKeyId| {
      UpdateApiKey {
        id: id.clone(),
        name: None,
        enabled: Some(false),
        cidr_whitelist: None,
      }
      .resolve(&write_args(client.clone()))
      .await
    };
    // A plain user disables their own key (the profile page).
    assert!(!update(&owner, &owned.id).await.unwrap().enabled);
    // Another user's key is FORBIDDEN, and so is an id that does
    // not exist at all: a 404 would confirm which ids are real.
    for (label, id) in [
      ("another user's key", &foreign.id),
      ("an unknown key", &ApiKeyId::from_u128(2)),
    ] {
      let err = update(&owner, id).await.unwrap_err();
      assert_eq!(err.status, StatusCode::FORBIDDEN, "{label}");
      assert!(
        format!("{:#}", err.error)
          .contains("This api key belongs to another user"),
        "{label}: {:#}",
        err.error
      );
    }
    // The key stayed untouched.
    assert!(
      query::api_key::find_api_key(foreign.key.clone())
        .await
        .unwrap()
        .enabled
    );
    // Managers manage the keys of users without admin...
    assert!(
      !update(&key_manager, &foreign.id).await.unwrap().enabled
    );
    // ...and their own, but not an admin's, not even to disable
    // it: that is an admin's.
    let peer_admin =
      user_client("auth-suite-key-peer", true, Vec::new()).await;
    let key_root = admin_client("auth-suite-key-root").await;
    let own =
      mint(&key_manager, "auth-suite-manager-own").await.unwrap();
    let peer = mint(&peer_admin, "auth-suite-peer").await.unwrap();
    assert!(!update(&key_manager, &own.id).await.unwrap().enabled);
    let err = update(&key_manager, &peer.id).await.unwrap_err();
    assert_eq!(err.status, StatusCode::FORBIDDEN, "an admin's");
    assert!(
      format!("{:#}", err.error)
        .contains("Only an admin can manage another admin's api key"),
      "{:#}",
      err.error
    );
    let deleted = BatchDeleteApiKeys {
      ids: vec![peer.id.clone()],
    }
    .resolve(&write_args(key_manager.clone()))
    .await
    .unwrap();
    assert!(deleted.is_empty(), "an admin's key is dropped");
    assert!(
      query::api_key::find_api_key(peer.key.clone())
        .await
        .unwrap()
        .enabled
    );
    assert!(!update(&key_root, &peer.id).await.unwrap().enabled);
    // Devices and onboarding keys are not users at all.
    let err = update(&device_client, &owned.id).await.unwrap_err();
    assert_eq!(err.status, StatusCode::FORBIDDEN, "device");

    // The batch delete drops what the caller may not manage
    // (batch filter contract) rather than refusing the request...
    let deleted = BatchDeleteApiKeys {
      ids: vec![owned.id.clone(), foreign.id.clone()],
    }
    .resolve(&write_args(owner.clone()))
    .await
    .unwrap();
    assert_eq!(
      deleted.iter().map(|k| k.id.0.as_str()).collect::<Vec<_>>(),
      [owned.id.0.as_str()]
    );
    // ...and the manager's batch deletes whatever it names.
    let deleted = BatchDeleteApiKeys {
      ids: vec![foreign.id.clone()],
    }
    .resolve(&write_args(key_manager.clone()))
    .await
    .unwrap();
    assert_eq!(
      deleted.iter().map(|k| k.id.0.as_str()).collect::<Vec<_>>(),
      [foreign.id.0.as_str()]
    );

    // The auth surface's own DeleteApiKey checks ownership by key
    // string through the same rows: another user's key is 403, an
    // unknown one 404 (like DeleteSigningKey: the key is what the
    // request addresses, not its credential, so no 401).
    let manage = mint(&owner, "auth-suite-manage").await.unwrap();
    assert_eq!(
      CicadaAuthImpl
        .get_api_key_owner_id(manage.key.clone())
        .await
        .unwrap(),
      owner.as_user().unwrap().id.0
    );
    // The key authenticates with its secret (the auth server's
    // default `get_api_key` over Core's `find_api_key`); disabled or
    // expired it never does (401, uncounted: the secret verified),
    // and keeps its owner all the same (the auth server's ownership
    // check finds it: it stays deletable).
    let authenticates = async || {
      CicadaAuthImpl
        .get_api_key(
          manage.key.clone(),
          String::from("auth-suite-key-secret"),
        )
        .await
        .map(|key| key.user_id().to_string())
    };
    assert_eq!(
      authenticates().await.unwrap(),
      owner.as_user().unwrap().id.0
    );
    for unusable in [
      "UPDATE api_keys SET enabled = FALSE WHERE key = $1",
      "UPDATE api_keys SET expires_at = now() - interval '1 hour' \
      WHERE key = $1",
      "UPDATE api_keys SET expires_at = to_timestamp(0) \
      WHERE key = $1",
    ] {
      sqlx::query(unusable)
        .bind(&manage.key)
        .execute(crate::db::pool())
        .await
        .unwrap();
      let refused = authenticates().await.unwrap_err();
      assert_eq!(
        refused.status,
        StatusCode::UNAUTHORIZED,
        "{unusable}"
      );
      assert!(refused.is_uncounted(), "{unusable}");
      assert_eq!(
        CicadaAuthImpl
          .get_api_key_owner_id(manage.key.clone())
          .await
          .unwrap(),
        owner.as_user().unwrap().id.0,
        "{unusable}"
      );
      sqlx::query(
        "UPDATE api_keys SET enabled = TRUE, expires_at = NULL \
        WHERE key = $1",
      )
      .bind(&manage.key)
      .execute(crate::db::pool())
      .await
      .unwrap();
    }
    let delete = async |user: &Client, key: &str| {
      mogh_auth_server::api::manage::api_key::delete_api_key(
        &CicadaAuthImpl,
        &user.as_user().unwrap().id.0,
        String::from(key),
      )
      .await
    };
    let err = delete(&other, &manage.key).await.unwrap_err();
    assert_eq!(err.status, StatusCode::FORBIDDEN);
    let err =
      delete(&owner, "K_auth_suite_unknown_K").await.unwrap_err();
    assert_eq!(err.status, StatusCode::NOT_FOUND);
    delete(&owner, &manage.key).await.unwrap();
    // Deleted already (a stale page, a retried script): 404 too.
    let err = delete(&owner, &manage.key).await.unwrap_err();
    assert_eq!(err.status, StatusCode::NOT_FOUND);
  }

  // ==== access counts: connected comes from the live registry ====

  {
    use cicada_client::entities::{
      device::DeviceId, typeid::ResourceId as _,
    };

    // Every other figure is a table count; `connected_devices` is
    // the intersection of the devices table with the ids the ws
    // registry hands in, so it needs a real connection to mean
    // anything (the resolver passes registry::connected_ids()).
    let counts = query::dashboard::access_counts(
      std::slice::from_ref(&device.id),
    )
    .await
    .unwrap();
    assert_eq!(counts.connected_devices, 1);
    assert!(counts.devices >= 1, "{counts:?}");
    assert!(counts.users >= 2, "{counts:?}");
    // A registry id with no row behind it (a device purged while
    // connected) counts for nothing.
    let stale =
      DeviceId::from_u128(crate::db::sql::new_id().as_u128());
    let counts =
      query::dashboard::access_counts(&[stale]).await.unwrap();
    assert_eq!(counts.connected_devices, 0);
  }
}

/// The instance-metadata read tier (secret / key providers,
/// encryption keys, secret mappings): devices and onboarding keys
/// are refused outright (periphery consumes rendered content,
/// never provider topology), non-admin users get config-redacted
/// records — and, for mappings, only their policy-granted
/// environments — while admins read everything.
pub(super) async fn metadata_read_suite() {
  use cicada_client::{
    api::read::{
      GetEncryptionKey, GetEnvironment, GetProvider, GetSecretInfo,
      GetSecretMapping, GetUsername, ListEncryptionKeys,
      ListEnvironments, ListGroups, ListProviders,
      ListSecretMappings, ListSecrets,
    },
    entities::{
      encryption_key::EncryptionKeyKind, provider::ProviderKind,
      secret_mapping::SecretMappingMode,
    },
  };
  use mogh_error::StatusCode;
  use mogh_resolver::Resolve as _;

  use crate::auth::middleware::Client;

  ensure_base_policy().await;
  let admin = user_client("meta-admin", true, Vec::new()).await;
  let user = listing_user_client(
    "meta-user",
    vec![String::from("meta-readers")],
  )
  .await;
  let device = Client::Device(
    query::device::create_device(
      cicada_client::api::write::CreateDevice {
        name: String::from("meta-device"),
        public_keys: vec![test_public_key("meta-device-pk")],
        enabled: true,
        groups: vec![String::from("meta-readers")],
        cidr_whitelist: Vec::new(),
        key_max_age_secs: 0,
        delete_after_disconnect_secs: 0,
      },
    )
    .await
    .unwrap(),
  );
  let onboarding = Client::OnboardingKey(
    query::onboarding_key::create_onboarding_key(
      query::onboarding_key::CreateOnboardingKeyQuery {
        name: String::from("meta-onboarding-key"),
        public_key: Some(String::from("meta-onboarding-key-pk")),
        post_quantum: None,
        enabled: true,
        expires_at: None,
        groups: None,
        cidr_whitelist: Vec::new(),
        device_key_max_age_secs: 0,
        device_delete_after_disconnect_secs: 0,
        issuer_id: None,
        rule_id: None,
      },
    )
    .await
    .unwrap(),
  );
  let args = |client: &Client| read_args(client.clone());

  // ==== fixtures ====

  let sp = query::provider::create_provider(
    query::provider::CreateProviderQuery {
      kms_id: None,
      certificate_path: None,
      certificate_key_path: None,
      poll_interval_secs: 300,
      id: crate::db::sql::new_id(),
      name: String::from("meta-sp"),
      kind: ProviderKind::Barbican,
      endpoint: String::from("https://keymanager.example.com:9311"),
      auth_endpoint: Some(String::from(
        "https://keystone.example.com:5000",
      )),
      credential_id: Some(String::from("meta-app-cred-id")),
      token_path: Some(String::from("/run/secrets/keystone")),
      encryption_key: None,
      credential: None,
      cache_ttl_secs: 120,
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      jwt_path: None,
    },
  )
  .await
  .unwrap();

  let mut kp_query = query::provider::CreateProviderQuery {
    cache_ttl_secs: 120,
    poll_interval_secs: 300,
    id: crate::db::sql::new_id(),
    name: String::from("meta-kp"),
    kind: ProviderKind::OvhKms,
    endpoint: String::from("https://eu-west-rbx.okms.ovh.net"),
    auth_endpoint: Some(String::from(
      "https://auth.example.com:5000",
    )),
    kms_id: None,
    credential_id: Some(String::from("meta-app-cred")),
    token_path: Some(String::from("/var/lib/cicada/meta-token")),
    certificate_path: Some(String::from("/etc/cicada/meta.crt")),
    certificate_key_path: Some(String::from("/etc/cicada/meta.key")),
    encryption_key: None,
    credential: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    jwt_path: None,
  };
  kp_query.kms_id = Some(String::from("meta-kms-uuid"));
  let kp = query::provider::create_provider(kp_query).await.unwrap();

  let key = query::encryption_key::create_encryption_key(
    query::encryption_key::CreateEncryptionKeyQuery {
      kms: false,
      name: String::from("meta-disk-key"),
      kind: EncryptionKeyKind::Disk,
      key: None,
      path: Some(String::from("/var/lib/cicada/keys/meta.key")),
      provider: None,
      key_id: Some(String::from("meta-remote-key-uuid")),
      verification: String::from("verification"),
      verification_encrypted: String::from("verification-encrypted"),
      verification_nonce: String::from("verification-nonce"),
      cipher: Default::default(),
      default: false,
      app: false,
    },
  )
  .await
  .unwrap();

  let fp = query::provider::create_provider(
    query::provider::CreateProviderQuery {
      auth_endpoint: None,
      kms_id: None,
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      certificate_path: None,
      certificate_key_path: None,
      cache_ttl_secs: 120,
      credential_id: None,
      id: crate::db::sql::new_id(),
      name: String::from("meta-fp"),
      kind: cicada_client::entities::provider::ProviderKind::Git,
      endpoint: String::from("https://github.com"),
      poll_interval_secs: 300,
      token_path: Some(String::from("/run/secrets/git-token")),
      encryption_key: None,
      credential: None,
      jwt_path: None,
    },
  )
  .await
  .unwrap();

  let env_granted = environment("meta-env-granted").await;
  let env_other = environment("meta-env-other").await;
  let fs_granted = filesystem("meta-fs-granted").await;
  let fs_other = filesystem("meta-fs-other").await;
  let mapping = |name: &str, env: &EnvironmentId, position| {
    query::secret_mapping::CreateSecretMappingQuery {
      id: crate::db::sql::new_id(),
      name: String::from(name),
      environment: crate::db::sql::id_uuid(env).unwrap(),
      provider: crate::db::sql::id_uuid(&sp.id).unwrap(),
      position,
      mode: SecretMappingMode::Map,
      path: String::from("secret/data/meta"),
      field: None,
    }
  };
  let mapping_granted = query::secret_mapping::create_secret_mapping(
    mapping("meta-mapping-granted", &env_granted, 0),
  )
  .await
  .unwrap();
  let mapping_other = query::secret_mapping::create_secret_mapping(
    mapping("meta-mapping-other", &env_other, 1),
  )
  .await
  .unwrap();
  query::policy::create_policy(CreatePolicy {
    name: String::from("meta-policy"),
    enabled: true,
    groups: Some(vec![String::from("meta-readers")]),
    roles: None,
    capabilities: Some(vec![
      Capability::SecretList,
      Capability::SecretRead,
      Capability::EnvironmentList,
      Capability::MappingList,
      Capability::FileList,
      Capability::FileRead,
      Capability::FilesystemList,
    ]),
    environments: scope(Some(vec![env_granted.clone()])),
    filesystems: scope(Some(vec![fs_granted.id.clone()])),
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();

  // ==== devices and onboarding keys: refused outright ====

  let list_keys = || ListEncryptionKeys {
    terms: Vec::new(),
    limit: Some(0),
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
    provider: None,
  };
  for client in [&device, &onboarding] {
    let err = list_keys().resolve(&args(client)).await.err().unwrap();
    assert_eq!(err.status, StatusCode::FORBIDDEN);
  }
  let err = ListProviders {
    kind: None,
    serves: None,
    terms: Vec::new(),
    limit: None,
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
  }
  .resolve(&args(&device))
  .await
  .err()
  .unwrap();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = ListProviders {
    kind: None,
    serves: None,
    terms: Vec::new(),
    limit: None,
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
  }
  .resolve(&args(&device))
  .await
  .err()
  .unwrap();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = ListSecretMappings {
    terms: Vec::new(),
    limit: None,
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
    provider: None,
    environment: None,
  }
  .resolve(&args(&device))
  .await
  .err()
  .unwrap();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = ListProviders {
    kind: None,
    serves: None,
    terms: Vec::new(),
    limit: None,
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
  }
  .resolve(&args(&device))
  .await
  .err()
  .unwrap();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = GetProvider { id: sp.id.clone() }
    .resolve(&args(&device))
    .await
    .err()
    .unwrap();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = GetProvider { id: kp.id.clone() }
    .resolve(&args(&device))
    .await
    .err()
    .unwrap();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = GetEncryptionKey { id: key.id.clone() }
    .resolve(&args(&device))
    .await
    .err()
    .unwrap();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = GetSecretMapping {
    id: mapping_granted.id.clone(),
  }
  .resolve(&args(&device))
  .await
  .err()
  .unwrap();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  // Search and GetCounts span the same families: refused too.
  let err = cicada_client::api::read::Search {
    keyword: String::from("meta-"),
  }
  .resolve(&args(&device))
  .await
  .err()
  .unwrap();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = cicada_client::api::read::GetCounts {}
    .resolve(&args(&device))
    .await
    .err()
    .unwrap();
  assert_eq!(err.status, StatusCode::FORBIDDEN);

  // ==== non-admin users: identity kept, config redacted ====

  let fetched = GetProvider { id: sp.id.clone() }
    .resolve(&args(&user))
    .await
    .unwrap();
  assert_eq!(fetched.name, "meta-sp");
  assert_eq!(fetched.kind, ProviderKind::Barbican);
  assert!(fetched.endpoint.is_empty());
  assert_eq!(fetched.auth_endpoint, None);
  assert_eq!(fetched.credential_id, None);
  assert_eq!(fetched.token_path, None);

  let fetched = GetProvider { id: kp.id.clone() }
    .resolve(&args(&user))
    .await
    .unwrap();
  assert_eq!(fetched.name, "meta-kp");
  assert!(fetched.endpoint.is_empty());
  assert_eq!(fetched.auth_endpoint, None);
  assert_eq!(fetched.kms_id, None);
  assert_eq!(fetched.credential_id, None);
  assert_eq!(fetched.token_path, None);
  assert_eq!(fetched.certificate_path, None);
  assert_eq!(fetched.certificate_key_path, None);

  let fetched = GetEncryptionKey { id: key.id.clone() }
    .resolve(&args(&user))
    .await
    .unwrap();
  assert_eq!(fetched.name, "meta-disk-key");
  assert_eq!(fetched.path, None);
  assert_eq!(fetched.key_id, None);

  let fetched = GetProvider { id: fp.id.clone() }
    .resolve(&args(&user))
    .await
    .unwrap();
  assert_eq!(fetched.name, "meta-fp");
  assert!(fetched.endpoint.is_empty());
  assert_eq!(fetched.token_path, None);

  // List rows carry the same redaction as the gets.
  let providers = ListProviders {
    kind: None,
    serves: None,
    terms: Vec::new(),
    limit: Some(0),
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
  }
  .resolve(&args(&user))
  .await
  .unwrap();
  let row = providers
    .iter()
    .find(|p| p.name == "meta-sp")
    .expect("non-admin provider list must include every provider");
  assert!(row.endpoint.is_empty());
  assert_eq!(row.token_path, None);
  let providers = ListProviders {
    kind: None,
    serves: None,
    terms: Vec::new(),
    limit: Some(0),
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
  }
  .resolve(&args(&user))
  .await
  .unwrap();
  let row = providers.iter().find(|p| p.name == "meta-kp").unwrap();
  assert!(row.endpoint.is_empty());
  assert_eq!(row.certificate_path, None);
  let providers = ListProviders {
    kind: None,
    serves: None,
    terms: Vec::new(),
    limit: Some(0),
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
  }
  .resolve(&args(&user))
  .await
  .unwrap();
  let row = providers.iter().find(|p| p.name == "meta-fp").unwrap();
  assert!(row.endpoint.is_empty());
  assert_eq!(row.token_path, None);

  // Selectors keep working: the full key list resolves by name,
  // with the config redacted on every row.
  let keys = list_keys().resolve(&args(&user)).await.unwrap();
  let row = keys
    .iter()
    .find(|k| k.name == "meta-disk-key")
    .expect("non-admin key list must include every key");
  assert_eq!(row.path, None);

  // ==== mappings scope to policy-granted environments ====

  let mappings = ListSecretMappings {
    terms: Vec::new(),
    limit: Some(0),
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
    provider: None,
    environment: None,
  }
  .resolve(&args(&user))
  .await
  .unwrap();
  assert!(
    mappings.iter().any(|m| m.id.0 == mapping_granted.id.0),
    "granted environment's mapping must be listed"
  );
  assert!(
    !mappings.iter().any(|m| m.id.0 == mapping_other.id.0),
    "ungranted environment's mapping must be filtered"
  );
  GetSecretMapping {
    id: mapping_granted.id.clone(),
  }
  .resolve(&args(&user))
  .await
  .unwrap();
  let err = GetSecretMapping {
    id: mapping_other.id.clone(),
  }
  .resolve(&args(&user))
  .await
  .err()
  .unwrap();
  assert_eq!(err.status, StatusCode::FORBIDDEN);

  // The scoping runs in SQL before paging: a limit-1 first page
  // holds a granted row, never an invisible ungranted one.
  let mappings = ListSecretMappings {
    terms: Vec::new(),
    limit: Some(1),
    page: Some(0),
    sort_by: Default::default(),
    sort_desc: None,
    provider: Some(sp.id.clone()),
    environment: None,
  }
  .resolve(&args(&user))
  .await
  .unwrap();
  assert_eq!(mappings.len(), 1);
  assert_eq!(mappings[0].id.0, mapping_granted.id.0);

  // ==== Search and GetCounts serve the same tier ====

  let results = cicada_client::api::read::Search {
    keyword: String::from("meta-"),
  }
  .resolve(&args(&user))
  .await
  .unwrap();
  let row = results
    .providers
    .iter()
    .find(|p| p.name == "meta-sp")
    .expect("search must surface the provider for non-admins");
  assert!(row.endpoint.is_empty());
  assert_eq!(row.token_path, None);
  let row = results
    .providers
    .iter()
    .find(|p| p.name == "meta-kp")
    .expect("search must surface the key provider for non-admins");
  assert!(row.endpoint.is_empty());
  let row = results
    .encryption_keys
    .iter()
    .find(|k| k.name == "meta-disk-key")
    .expect("search must surface the encryption key for non-admins");
  assert_eq!(row.path, None);
  let row = results
    .providers
    .iter()
    .find(|p| p.name == "meta-fp")
    .expect("search must surface the fs provider for non-admins");
  assert!(row.endpoint.is_empty());
  assert!(
    !results
      .secret_mappings
      .iter()
      .any(|m| m.id.0 == mapping_other.id.0),
    "search must not surface ungranted environments' mappings"
  );

  // Non-admins never see policies, not even their own.
  assert!(results.policies.is_empty());
  let results = cicada_client::api::read::Search {
    keyword: String::from("meta-"),
  }
  .resolve(&args(&admin))
  .await
  .unwrap();
  assert!(results.policies.iter().any(|p| p.name == "meta-policy"));

  // The mapping and filesystem counts match the scoped listings,
  // not the tables; the admin's match the unscoped listing.
  let counts = cicada_client::api::read::GetCounts {}
    .resolve(&args(&user))
    .await
    .unwrap();
  assert_eq!(counts.secret_mappings, 1);
  assert_eq!(counts.filesystems, 1);
  let admin_counts = cicada_client::api::read::GetCounts {}
    .resolve(&args(&admin))
    .await
    .unwrap();
  let all_mappings = ListSecretMappings {
    terms: Vec::new(),
    limit: Some(0),
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
    provider: None,
    environment: None,
  }
  .resolve(&args(&admin))
  .await
  .unwrap();
  assert!(all_mappings.len() >= 2);
  assert_eq!(
    admin_counts.secret_mappings as usize,
    all_mappings.len()
  );
  assert!(admin_counts.filesystems >= 2);

  // ==== environments and secrets scope to the grants ====

  // The environment listing / lookup, the secret inventory, the
  // search and the counts all narrow to the granted environments
  // for non-admins: an ungranted environment is invisible in
  // listings and FORBIDDEN on direct lookup, exactly like its
  // secrets. Admins see everything.
  let list_environments = || ListEnvironments {
    parent: None,
    terms: Vec::new(),
    limit: Some(0),
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
  };
  let environments =
    list_environments().resolve(&args(&user)).await.unwrap();
  let granted = environments
    .iter()
    .find(|e| e.id == env_granted)
    .expect("granted environment must be listed");
  assert!(granted.capabilities.contains(&Capability::SecretRead));
  assert!(!granted.capabilities.contains(&Capability::SecretUpdate));
  assert!(
    !environments.iter().any(|e| e.id == env_other),
    "ungranted environment must not be listed"
  );
  let environments =
    list_environments().resolve(&args(&admin)).await.unwrap();
  assert!(environments.iter().any(|e| e.id == env_other));
  assert!(environments.iter().all(|e| {
    e.capabilities.contains(&Capability::SecretRead)
      && e.capabilities.contains(&Capability::SecretUpdate)
  }));
  GetEnvironment {
    environment: env_granted.0.clone(),
  }
  .resolve(&args(&user))
  .await
  .unwrap();
  let err = GetEnvironment {
    environment: env_other.0.clone(),
  }
  .resolve(&args(&user))
  .await
  .err()
  .unwrap();
  assert_eq!(err.status, StatusCode::FORBIDDEN, "GetEnvironment");
  GetEnvironment {
    environment: env_other.0.clone(),
  }
  .resolve(&args(&admin))
  .await
  .unwrap();

  let secret_granted = query::secret::create_secret_without_data(
    query::secret::CreateSecretQuery {
      checkpoint_retention: None,
      name: String::from("meta-secret-granted"),
      environment: env_granted.clone(),
      description: String::new(),
    },
  )
  .await
  .unwrap();
  let secret_other = query::secret::create_secret_without_data(
    query::secret::CreateSecretQuery {
      checkpoint_retention: None,
      name: String::from("meta-secret-other"),
      environment: env_other.clone(),
      description: String::new(),
    },
  )
  .await
  .unwrap();
  let list_secrets = |environments: Vec<EnvironmentId>| ListSecrets {
    environments,
    terms: Vec::new(),
    limit: Some(0),
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
    // The stored secrets alone: a listing of every environment
    // would read the other suites' secret mappings too.
    local_only: true,
  };
  // No environments named: the granted ones, never every one.
  let secrets = list_secrets(Vec::new())
    .resolve(&args(&user))
    .await
    .unwrap()
    .secrets;
  assert_eq!(
    secrets.iter().map(|s| s.id.0.as_str()).collect::<Vec<_>>(),
    vec![secret_granted.id.0.as_str()]
  );
  // Naming an ungranted environment narrows to nothing rather
  // than listing it.
  let secrets = list_secrets(vec![env_other.clone()])
    .resolve(&args(&user))
    .await
    .unwrap()
    .secrets;
  assert!(secrets.is_empty());
  let secrets =
    list_secrets(vec![env_other.clone(), env_granted.clone()])
      .resolve(&args(&user))
      .await
      .unwrap()
      .secrets;
  assert_eq!(secrets.len(), 1);
  let secrets = list_secrets(Vec::new())
    .resolve(&args(&admin))
    .await
    .unwrap()
    .secrets;
  assert!(secrets.iter().any(|s| s.id.0 == secret_other.id.0));
  GetSecretInfo {
    id: secret_granted.id.clone(),
  }
  .resolve(&args(&user))
  .await
  .unwrap();
  let err = GetSecretInfo {
    id: secret_other.id.clone(),
  }
  .resolve(&args(&user))
  .await
  .err()
  .unwrap();
  assert_eq!(err.status, StatusCode::FORBIDDEN, "GetSecretInfo");

  // Search narrows environments and secrets the same way.
  let results = cicada_client::api::read::Search {
    keyword: String::from("meta-"),
  }
  .resolve(&args(&user))
  .await
  .unwrap();
  assert!(results.environments.iter().any(|e| e.id == env_granted));
  assert!(!results.environments.iter().any(|e| e.id == env_other));
  assert!(
    results
      .environments
      .iter()
      .all(|e| e.capabilities.contains(&Capability::SecretRead))
  );
  assert!(
    results
      .secrets
      .iter()
      .any(|s| s.id.0 == secret_granted.id.0)
  );
  assert!(
    !results.secrets.iter().any(|s| s.id.0 == secret_other.id.0)
  );
  let results = cicada_client::api::read::Search {
    keyword: String::from("meta-secret"),
  }
  .resolve(&args(&admin))
  .await
  .unwrap();
  assert!(
    results.secrets.iter().any(|s| s.id.0 == secret_other.id.0)
  );

  // The environment and secret counts match the scoped listings.
  let counts = cicada_client::api::read::GetCounts {}
    .resolve(&args(&user))
    .await
    .unwrap();
  assert_eq!(counts.environments, 1);
  assert_eq!(counts.secrets, 1);
  let admin_counts = cicada_client::api::read::GetCounts {}
    .resolve(&args(&admin))
    .await
    .unwrap();
  assert!(admin_counts.environments >= 2);
  assert!(admin_counts.secrets >= 2);

  // ==== the user-only and admin-only metadata reads ====

  // Devices consume rendered content, never the secret inventory,
  // usernames or groups; groups are an admin surface (a non-admin
  // user is refused too).
  for client in [&device, &onboarding] {
    let err = list_secrets(Vec::new())
      .resolve(&args(client))
      .await
      .err()
      .unwrap();
    assert_eq!(err.status, StatusCode::FORBIDDEN, "ListSecrets");
    let err = GetSecretInfo {
      id: secret_granted.id.clone(),
    }
    .resolve(&args(client))
    .await
    .err()
    .unwrap();
    assert_eq!(err.status, StatusCode::FORBIDDEN, "GetSecretInfo");
    let err = GetUsername {
      user_id: String::from("user_none"),
    }
    .resolve(&args(client))
    .await
    .err()
    .unwrap();
    assert_eq!(err.status, StatusCode::FORBIDDEN, "GetUsername");
  }
  let list_groups = || ListGroups {
    terms: Vec::new(),
    names: Vec::new(),
    limit: Some(0),
    page: None,
  };
  for client in [&device, &onboarding, &user] {
    let err =
      list_groups().resolve(&args(client)).await.err().unwrap();
    assert_eq!(err.status, StatusCode::FORBIDDEN, "ListGroups");
  }
  assert!(
    list_groups()
      .resolve(&args(&admin))
      .await
      .unwrap()
      .iter()
      .any(|g| g.name == "meta-readers")
  );

  // ==== Search categories take exactly their own `:list` ====

  // A content list (`secret:list`, `file:list`) shows its rows and
  // never the container's record or the mappings next to them:
  // every category narrows by its own capability, like the direct
  // listings (which refuse this client).
  let narrow = user_client(
    "meta-narrow",
    false,
    vec![String::from("meta-narrow-readers")],
  )
  .await;
  let narrow_policy = query::policy::create_policy(CreatePolicy {
    name: String::from("meta-narrow-policy"),
    enabled: true,
    groups: Some(vec![String::from("meta-narrow-readers")]),
    roles: None,
    capabilities: Some(vec![
      Capability::SecretList,
      Capability::FileList,
    ]),
    environments: scope(Some(vec![env_granted.clone()])),
    filesystems: scope(Some(vec![fs_granted.id.clone()])),
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  query::node::create_node(query::node::CreateNodeQuery {
    checkpoint_retention: None,
    filesystem: fs_granted.id.clone(),
    parent: 1,
    name: String::from("meta-node-file"),
    kind: cicada_client::entities::node::NodeKind::File,
    perm: None,
    checkpointing: None,
    interpolation: None,
  })
  .await
  .unwrap();
  let results = cicada_client::api::read::Search {
    keyword: String::from("meta-"),
  }
  .resolve(&args(&narrow))
  .await
  .unwrap();
  assert!(
    results
      .secrets
      .iter()
      .any(|s| s.id.0 == secret_granted.id.0),
    "secret:list shows the environment's secrets"
  );
  assert!(
    results.nodes.iter().any(|n| n.name == "meta-node-file"),
    "file:list shows the filesystem's nodes"
  );
  assert!(
    results.secret_mappings.is_empty(),
    "mapping records take mapping:list"
  );
  assert!(
    results.environments.is_empty(),
    "environment records take environment:list"
  );
  assert!(
    results.filesystems.is_empty(),
    "filesystem records take filesystem:list"
  );
  query::policy::delete_policy(narrow_policy.id)
    .await
    .unwrap();

  // ==== admins: everything, unredacted ====

  let fetched = GetProvider { id: sp.id.clone() }
    .resolve(&args(&admin))
    .await
    .unwrap();
  assert_eq!(fetched.endpoint, "https://keymanager.example.com:9311");
  assert_eq!(
    fetched.token_path.as_deref(),
    Some("/run/secrets/keystone")
  );
  let fetched = GetEncryptionKey { id: key.id.clone() }
    .resolve(&args(&admin))
    .await
    .unwrap();
  assert_eq!(
    fetched.path.as_deref(),
    Some("/var/lib/cicada/keys/meta.key")
  );
  let mappings = ListSecretMappings {
    terms: Vec::new(),
    limit: Some(0),
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
    provider: None,
    environment: None,
  }
  .resolve(&args(&admin))
  .await
  .unwrap();
  assert!(mappings.iter().any(|m| m.id.0 == mapping_other.id.0));

  // The filesystems were only here for the counts.
  purge_fs(&fs_granted.id).await;
  purge_fs(&fs_other.id).await;

  // ==== GetCounts.files: the grants, and active files only ====

  {
    use cicada_client::api::read::GetCounts;

    let granted = filesystem("meta-files-granted").await;
    let other = filesystem("meta-files-other").await;
    let archived = filesystem("meta-files-archived").await;
    let reader = user_client(
      "meta-files-reader",
      false,
      vec![String::from("meta-files-readers")],
    )
    .await;
    query::policy::create_policy(CreatePolicy {
      name: String::from("meta-files-policy"),
      enabled: true,
      groups: Some(vec![String::from("meta-files-readers")]),
      roles: None,
      capabilities: Some(vec![
        Capability::FileList,
        Capability::FileRead,
        Capability::FilesystemList,
      ]),
      environments: None,
      filesystems: scope(Some(vec![granted.id.clone()])),
      encryption_keys: None,
      providers: Default::default(),
      managed_groups: Default::default(),
    })
    .await
    .unwrap();
    let admin_files = async || {
      GetCounts {}.resolve(&args(&admin)).await.unwrap().files
    };
    let before = admin_files().await;

    // Counted: a file at the root and one inside an active
    // folder. Not counted: the folder itself, an archived file,
    // an archived folder's children (archiving stamps the whole
    // subtree), and everything in an archived filesystem.
    node(&granted.id, 1, "kept.txt", NodeKind::File).await;
    let notes = node(&granted.id, 1, "notes", NodeKind::Folder).await;
    node(&granted.id, notes.inode, "inner.txt", NodeKind::File).await;
    let stale =
      node(&granted.id, 1, "stale.txt", NodeKind::File).await;
    query::node::delete_node(stale.id, &stale.filesystem, None)
      .await
      .unwrap();
    let attic = node(&granted.id, 1, "attic", NodeKind::Folder).await;
    node(&granted.id, attic.inode, "hidden.txt", NodeKind::File)
      .await;
    query::node::delete_node(attic.id, &attic.filesystem, None)
      .await
      .unwrap();
    node(&other.id, 1, "other.txt", NodeKind::File).await;
    node(&archived.id, 1, "in-archived.txt", NodeKind::File).await;
    query::filesystem::delete_filesystem(archived.id.clone())
      .await
      .unwrap();

    // The scoped reader counts only the granted filesystem's
    // active files — never the ungranted one's, which would be an
    // oracle against a filesystem it cannot list.
    let counts = GetCounts {}.resolve(&args(&reader)).await.unwrap();
    assert_eq!(counts.filesystems, 1);
    assert_eq!(counts.files, 2);
    // The admin counts the same two plus the ungranted file, and
    // nothing from the archived filesystem.
    assert_eq!(admin_files().await, before + 3);

    purge_fs(&granted.id).await;
    purge_fs(&other.id).await;
    // Already archived: one more delete purges it.
    query::filesystem::delete_filesystem(archived.id)
      .await
      .unwrap();
  }
}

/// Api key header authentication through `get_client_from_auth`:
/// a valid key / secret pair yields the user plus its key session;
/// a wrong secret, a disabled key, an expired key and an unknown
/// key are all 401 (one message, no oracle); a disabled user is
/// refused only when the request requires an enabled user.
pub(super) async fn api_key_auth_suite() {
  use axum::http::{HeaderMap, StatusCode};
  use mogh_auth_server::RequestAuthentication;

  use crate::auth::middleware::{
    Authenticated, Client, KeySession, get_client_from_auth,
  };

  let user = query::user::create_user(CreateUser {
    username: String::from("api-key-auth-user"),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: Some(false),
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  let secret = "api-key-auth-secret";
  let create = |name: &str, enabled: bool, expires_at| {
    query::api_key::create_api_key(
      query::api_key::CreateApiKeyQuery {
        user: user.id.clone(),
        name: String::from(name),
        key: format!("K_{name}_K"),
        // Low cost keeps the bcrypt verifications fast in tests.
        secret: bcrypt::hash(secret, 4).unwrap(),
        enabled,
        expires_at,
        cidr_whitelist: Vec::new(),
      },
    )
  };
  let valid = create("aka_valid", true, None).await.unwrap();
  let disabled = create("aka_disabled", false, None).await.unwrap();
  let expired = create(
    "aka_expired",
    true,
    Some(chrono::Utc::now() - chrono::Duration::hours(1)),
  )
  .await
  .unwrap();
  let auth =
    |key: &str, secret: &str| RequestAuthentication::ApiKey {
      key: String::from(key),
      secret: String::from(secret),
    };
  let headers = HeaderMap::new();

  let Authenticated {
    client,
    key: session,
    ..
  } = get_client_from_auth(
    auth(&valid.key, secret),
    TEST_IP,
    true,
    &headers,
  )
  .await
  .unwrap();
  match client {
    Client::User(entity) => assert_eq!(entity.id.0, user.id.0),
    _ => panic!("expected a user client"),
  }
  assert!(
    matches!(session, Some(KeySession::ApiKey(id)) if id.0 == valid.id.0)
  );

  for (label, auth) in [
    ("wrong secret", auth(&valid.key, "nope")),
    ("disabled key", auth(&disabled.key, secret)),
    ("expired key", auth(&expired.key, secret)),
    ("unknown key", auth("K_aka_unknown_K", secret)),
  ] {
    let err =
      match get_client_from_auth(auth, TEST_IP, true, &headers).await
      {
        Ok(_) => panic!("{label} must not authenticate"),
        Err(e) => e,
      };
    assert_eq!(err.status, StatusCode::UNAUTHORIZED, "{label}");
  }

  // A disabled user: refused when the request requires an enabled
  // one (403, uncounted: the key authenticated), resolved otherwise
  // (the auth-flow endpoints).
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
  let err = match get_client_from_auth(
    auth(&valid.key, secret),
    TEST_IP,
    true,
    &headers,
  )
  .await
  {
    Ok(_) => panic!("disabled user must not authenticate"),
    Err(e) => e,
  };
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  assert!(err.is_uncounted());
  let Authenticated {
    client,
    key: session,
    ..
  } = get_client_from_auth(
    auth(&valid.key, secret),
    TEST_IP,
    false,
    &headers,
  )
  .await
  .unwrap();
  assert!(matches!(client, Client::User(entity) if !entity.enabled));
  assert!(session.is_some());

  // ==== /auth/manage: login sessions, keys for providers ====

  // The profile surface (password, 2FA enrollment, minting api
  // keys) authenticates through
  // `get_user_id_from_request_authentication`: a session for the
  // account requests, so a leaked api key cannot mint replacement
  // credentials or unenroll 2FA (whatever the reauthentication
  // window), an api key for the provider / issuer management, and
  // a disabled or deleted user's still valid jwt is a credential
  // failure.
  {
    use mogh_auth_server::AuthImpl as _;

    use crate::auth::CicadaAuthImpl;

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
    set_enabled(true).await.unwrap();
    let jwt = CicadaAuthImpl
      .jwt_provider()
      .encode_sub(&user.id.0)
      .unwrap()
      .jwt;
    let manage = |auth| {
      CicadaAuthImpl
        .get_user_id_from_request_authentication(auth, TEST_IP)
    };
    assert_eq!(
      manage(RequestAuthentication::Jwt(jwt.clone()))
        .await
        .unwrap(),
      user.id.0
    );
    // An api key names its user as well (the auth server then
    // refuses it every request the app has not opened to keys);
    // verified like the request apis verify one.
    assert_eq!(
      manage(auth(&valid.key, secret)).await.unwrap(),
      user.id.0,
      "api key"
    );
    // Inside a request of the auth router (named by the auth
    // server's request context, as scoped here) an api key gets past
    // the credential check whatever the request: which requests a
    // key may make is the auth server's call (below).
    let in_request = |method: &'static str, credentials| {
      mogh_auth_server::scope_request_context(
        mogh_auth_server::RequestContext::new(TEST_IP, method, None),
        manage(credentials),
      )
    };
    for method in ["CreateApiKey", "CreateTrustedIssuer"] {
      assert_eq!(
        in_request(method, auth(&valid.key, secret)).await.unwrap(),
        user.id.0,
        "{method}"
      );
    }
    // Through the auth server's own router: an api key is refused
    // the account requests (minting keys, the password, 2FA) with
    // 403, whatever `reauthentication_window_seconds` is, and
    // keeps the requests needing no login.
    {
      use axum::{body::Body, extract::ConnectInfo};
      use tower::ServiceExt as _;
      let app = axum::Router::new()
        .nest(
          "/auth",
          mogh_auth_server::api::router::<CicadaAuthImpl>().layer(
            axum::middleware::from_fn(crate::auth::audit::refinable),
          ),
        )
        .layer(mogh_server::session::memory_session_layer(
          crate::config::core_config(),
        ));
      let keyed = |path: &str, body: serde_json::Value| {
        let mut request = axum::http::Request::post(path)
          .header("content-type", "application/json")
          .header("x-api-key", &valid.key)
          .header("x-api-secret", secret)
          .body(Body::from(body.to_string()))
          .unwrap();
        request.extensions_mut().insert(ConnectInfo(
          std::net::SocketAddr::new(TEST_IP, 12345),
        ));
        request
      };
      for (method, body) in [
        ("CreateApiKey", serde_json::json!({ "name": "leaked" })),
        (
          "UpdatePassword",
          serde_json::json!({ "password": "replaced-password" }),
        ),
        ("UnenrollTotp", serde_json::json!({})),
      ] {
        let response = app
          .clone()
          .oneshot(keyed(&format!("/auth/manage/{method}"), body))
          .await
          .unwrap();
        assert_eq!(
          response.status(),
          StatusCode::FORBIDDEN,
          "{method}"
        );
      }
      let response = app
        .oneshot(keyed(
          "/auth/manage/GetUserId",
          serde_json::json!({}),
        ))
        .await
        .unwrap();
      assert_eq!(response.status(), StatusCode::OK, "GetUserId");
    }
    // A session is left to the auth server.
    assert_eq!(
      in_request(
        "CreateApiKey",
        RequestAuthentication::Jwt(jwt.clone())
      )
      .await
      .unwrap(),
      user.id.0,
      "session"
    );
    // The key is verified first: a wrong secret stays a 401.
    let err = in_request("CreateApiKey", auth(&valid.key, "wrong"))
      .await
      .err()
      .unwrap();
    assert_eq!(err.status, StatusCode::UNAUTHORIZED, "wrong secret");
    let err = manage(auth(&valid.key, "wrong")).await.err().unwrap();
    assert_eq!(err.status, StatusCode::UNAUTHORIZED, "wrong secret");
    // Device keys never reach the management api (403, the key is
    // a credential, not for this); a public key nobody holds is
    // no signing key either (401).
    let device = query::device::create_device(
      cicada_client::api::write::CreateDevice {
        name: String::from("api-key-auth-device"),
        public_keys: vec![test_public_key("api-key-auth-device-pk")],
        enabled: true,
        groups: Vec::new(),
        cidr_whitelist: Vec::new(),
        key_max_age_secs: 0,
        delete_after_disconnect_secs: 0,
      },
    )
    .await
    .unwrap();
    let err = manage(RequestAuthentication::PublicKey(
      mogh_auth_server::SignedBy::ed25519(test_public_key(
        "api-key-auth-device-pk",
      )),
    ))
    .await
    .err()
    .unwrap();
    assert_eq!(err.status, StatusCode::FORBIDDEN, "device key");
    query::device::delete_device(device.id.0.clone())
      .await
      .unwrap();
    let err = manage(RequestAuthentication::PublicKey(
      mogh_auth_server::SignedBy::ed25519(test_public_key(
        "api-key-auth-device-pk",
      )),
    ))
    .await
    .err()
    .unwrap();
    assert_eq!(err.status, StatusCode::UNAUTHORIZED, "unknown key");
    // A disabled user: the auth server's manage middleware loads
    // the user without checking `enabled`, so this is where it is
    // refused, whatever the credential: 403 saying so, and uncounted
    // (the credential authenticated: a disabled account's script
    // must not lock its ip out).
    set_enabled(false).await.unwrap();
    for (label, credentials) in [
      ("disabled user", RequestAuthentication::Jwt(jwt.clone())),
      ("disabled user's api key", auth(&valid.key, secret)),
    ] {
      let err = manage(credentials).await.err().unwrap();
      assert_eq!(err.status, StatusCode::FORBIDDEN, "{label}");
      assert!(err.is_uncounted(), "{label}");
      assert!(
        format!("{:#}", err.error).contains("User is not enabled"),
        "{label}"
      );
    }
    // A jwt naming a user that no longer exists is 401 too (not
    // the 404 of the plain lookup), on both surfaces, uncounted.
    query::user::delete_user(user.id.clone()).await.unwrap();
    let err = manage(RequestAuthentication::Jwt(jwt.clone()))
      .await
      .err()
      .unwrap();
    assert_eq!(err.status, StatusCode::UNAUTHORIZED, "deleted user");
    assert!(err.is_uncounted(), "deleted user");
    let err = get_client_from_auth(
      RequestAuthentication::Jwt(jwt),
      TEST_IP,
      true,
      &headers,
    )
    .await
    .err()
    .unwrap();
    assert_eq!(err.status, StatusCode::UNAUTHORIZED, "deleted user");
  }
}

/// A stored passkey Cicada can't read (a format another version
/// wrote, a row edited by hand) fails closed. The auth server takes
/// the `None` it gets for it ([AuthUser](crate::auth::AuthUser)'s
/// `passkey`) for "not enrolled" and asks for no second factor, so
/// Cicada's `record_login` refuses the login that leaves it out:
/// the password alone never logs the user in. Through the auth
/// server's own password login, then the hook for the other kinds.
pub(super) async fn unreadable_passkey_suite() {
  use axum::{
    Router, body::Body, extract::ConnectInfo, http::StatusCode,
  };
  use mogh_auth_server::{
    AuthImpl, DynFuture, Login, LoginKind, RequestAuthentication,
    SecondFactor,
    provider::{jwt::JwtProvider, passkey::PasskeyProvider},
    user::BoxAuthUser,
  };
  use mogh_rate_limit::RateLimiter;
  use tower::ServiceExt as _;

  use crate::auth::CicadaAuthImpl;

  /// Cicada's auth with its password login on, which the tests'
  /// config keeps off.
  struct PasswordLogins;

  impl AuthImpl for PasswordLogins {
    fn new() -> Self {
      PasswordLogins
    }
    fn app_name(&self) -> &'static str {
      CicadaAuthImpl.app_name()
    }
    fn host(&self) -> &str {
      CicadaAuthImpl.host()
    }
    fn get_user(
      &self,
      user_id: String,
    ) -> DynFuture<mogh_error::Result<BoxAuthUser>> {
      CicadaAuthImpl.get_user(user_id)
    }
    fn handle_request_authentication(
      &self,
      auth: RequestAuthentication,
      ip: std::net::IpAddr,
      require_user_enabled: bool,
      req: axum::extract::Request,
    ) -> DynFuture<mogh_error::Result<axum::extract::Request>> {
      CicadaAuthImpl.handle_request_authentication(
        auth,
        ip,
        require_user_enabled,
        req,
      )
    }
    fn jwt_provider(&self) -> &JwtProvider {
      CicadaAuthImpl.jwt_provider()
    }
    fn passkey_provider(&self) -> Option<&PasskeyProvider> {
      CicadaAuthImpl.passkey_provider()
    }
    fn general_rate_limiter(&self) -> &RateLimiter {
      CicadaAuthImpl.general_rate_limiter()
    }
    fn local_login_rate_limiter(&self) -> &RateLimiter {
      CicadaAuthImpl.local_login_rate_limiter()
    }
    fn local_auth_enabled(&self) -> bool {
      true
    }
    fn find_user_with_username(
      &self,
      username: String,
    ) -> DynFuture<mogh_error::Result<Option<BoxAuthUser>>> {
      CicadaAuthImpl.find_user_with_username(username)
    }
    fn record_login(
      &self,
      login: Login,
    ) -> DynFuture<mogh_error::Result<()>> {
      CicadaAuthImpl.record_login(login)
    }
  }

  // An ip of its own: the refusals count against it.
  let ip =
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 61));
  const PASSWORD: &str = "unreadable-passkey-password";
  let user = query::user::create_user(CreateUser {
    username: String::from("unreadable-passkey-user"),
    password: Some(bcrypt::hash(PASSWORD, 4).unwrap()),
    avatar: None,
    enabled: true,
    groups: None,
    admin: None,
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  let user_uuid =
    crate::db::sql::parse_id::<UserId>(&user.id.0).unwrap();
  sqlx::query(
    "UPDATE users SET passkey = '{\"bogus\": 1}'::jsonb WHERE id = $1",
  )
  .bind(user_uuid)
  .execute(crate::db::pool())
  .await
  .unwrap();
  // The auth server sees no passkey...
  assert!(
    CicadaAuthImpl
      .find_user_with_username(user.username.clone())
      .await
      .unwrap()
      .unwrap()
      .passkey()
      .is_none()
  );

  let app = Router::new()
    .nest(
      "/auth",
      mogh_auth_server::api::router::<PasswordLogins>().layer(
        axum::middleware::from_fn(crate::auth::audit::refinable),
      ),
    )
    .layer(mogh_server::session::memory_session_layer(
      crate::config::core_config(),
    ));
  let login = |password: &str| {
    let mut request =
      axum::http::Request::post("/auth/login/LoginLocalUser")
        .header("content-type", "application/json")
        .body(Body::from(
          serde_json::json!({
            "username": user.username,
            "password": password,
          })
          .to_string(),
        ))
        .unwrap();
    request
      .extensions_mut()
      .insert(ConnectInfo(std::net::SocketAddr::new(ip, 12345)));
    let app = app.clone();
    async move {
      let response = app.oneshot(request).await.unwrap();
      let status = response.status();
      let body =
        axum::body::to_bytes(response.into_body(), usize::MAX)
          .await
          .unwrap();
      (status, String::from_utf8(body.to_vec()).unwrap())
    }
  };

  // ...so the right password would be the whole login. Refused,
  // with the reason, and no session or jwt is issued.
  let (status, body) = login(PASSWORD).await;
  assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
  assert!(body.contains("passkey can't be read"), "{body}");
  assert!(!body.contains("\"jwt\""), "{body}");
  // A wrong password is still just that: the refusal never tells a
  // guesser anything about the account.
  let (status, body) = login("wrong-password").await;
  assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
  assert!(!body.contains("passkey"), "{body}");
  // A refused login is not recorded.
  tokio::time::sleep(std::time::Duration::from_millis(200)).await;
  let recorded: i64 = sqlx::query_scalar(
    "SELECT COUNT(*) FROM logs WHERE actor_id = $1",
  )
  .bind(user_uuid)
  .fetch_one(crate::db::pool())
  .await
  .unwrap();
  assert_eq!(recorded, 0);

  // The hook, for the other logins.
  let login_of = |kind: LoginKind, second_factor| {
    CicadaAuthImpl.record_login(Login::of(
      &crate::auth::AuthUser::from(user.clone()),
      ip,
      kind,
      second_factor,
      CicadaAuthImpl.jwt_provider().default_expires_at().unwrap(),
    ))
  };
  let provider = || LoginKind::Provider {
    provider_id: String::from("oidc"),
    provider_name: String::from("Corp OIDC"),
  };
  // A provider login of a user who skips the second factor there
  // (the default) never asked for it: let through...
  login_of(provider(), None).await.unwrap();
  // ...and refused once the user requires it for external logins.
  sqlx::query(
    "UPDATE users SET external_skip_2fa = FALSE WHERE id = $1",
  )
  .bind(user_uuid)
  .execute(crate::db::pool())
  .await
  .unwrap();
  let err = login_of(provider(), None).await.unwrap_err();
  assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
  // A login completing a second factor the user also enrolled
  // (TOTP) is one.
  login_of(LoginKind::Local, Some(SecondFactor::Totp))
    .await
    .unwrap();
  // Clearing the passkey (unenrolling it) restores the password
  // login.
  sqlx::query("UPDATE users SET passkey = NULL WHERE id = $1")
    .bind(user_uuid)
    .execute(crate::db::pool())
    .await
    .unwrap();
  login_of(LoginKind::Local, None).await.unwrap();
}

/// An expired session jwt (one of Core's which verifies, its `exp`
/// past) is refused (401) without counting against the auth rate
/// limiter (the auth server marks it uncounted): a stale tab polling
/// with it doesn't lock its ip out of logging in again. A forged or
/// malformed jwt still counts. On the three surfaces where the auth
/// server authenticates a jwt: the request apis, the auth management
/// api and the supporter api, mounted as Core mounts them.
pub(super) async fn expired_session_suite() {
  use axum::{
    Router, body::Body, extract::ConnectInfo, http::StatusCode,
    routing::post,
  };
  use mogh_auth_server::{
    AuthImpl as _, jsonwebtoken,
    provider::jwt::{DEFAULT_ISS_AUD, JwtClaims, JwtProvider},
  };
  use tower::ServiceExt as _;

  use crate::auth::{CicadaAuthImpl, sign_session_jwt};

  let user = query::user::create_user(CreateUser {
    username: String::from("expired-session-user"),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: Some(false),
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  let now = chrono::Utc::now().timestamp() as u64;
  let valid = CicadaAuthImpl
    .jwt_provider()
    .encode_sub(&user.id.0)
    .unwrap()
    .jwt;
  // Expired an hour ago, well past the clock skew tolerance.
  let expired =
    sign_session_jwt(&user.id.0, now - 7_200, now - 3_600);
  // Past its `exp`, but within the tolerance: still a session.
  let just_expired = sign_session_jwt(&user.id.0, now - 60, now - 5);
  // Signed with another secret, current or expired: forged.
  const OTHER_SECRET: &[u8] = b"expired-session-suite-another-secret";
  let forged = JwtProvider::new(OTHER_SECRET, 60_000)
    .encode_sub(&user.id.0)
    .unwrap()
    .jwt;
  let forged_expired = jsonwebtoken::encode(
    &jsonwebtoken::Header::default(),
    &JwtClaims {
      sub: user.id.0.clone(),
      iss: DEFAULT_ISS_AUD.to_string(),
      aud: DEFAULT_ISS_AUD.to_string(),
      iat: now - 7_200,
      exp: now - 3_600,
      auth_time: None,
    },
    &jsonwebtoken::EncodingKey::from_secret(OTHER_SECRET).unwrap(),
  )
  .unwrap();
  const MALFORMED: &str = "not-a-jwt";

  // As the auth server decodes them: only the expired session is
  // an uncounted refusal, a token past its `exp` within the clock
  // skew tolerance is still a session.
  let decoded = |jwt: &str| {
    CicadaAuthImpl
      .jwt_provider()
      .decode_claims(jwt)
      .map(|_| ())
      .map_err(mogh_error::Error::from)
  };
  assert!(decoded(&expired).unwrap_err().is_uncounted());
  for jwt in [&valid, &just_expired] {
    decoded(jwt).unwrap();
  }
  for jwt in [forged.as_str(), &forged_expired, MALFORMED, ""] {
    assert!(!decoded(jwt).unwrap_err().is_uncounted(), "{jwt}");
  }

  let app =
    Router::new()
      .route("/read", post(|| async { "ok" }))
      .route_layer(axum::middleware::from_fn(
        crate::auth::middleware::authenticate_request_with_tokens::<
          true,
        >,
      ))
      .nest("/auth", crate::api::auth_router())
      .nest("/supporter", crate::api::supporter_router())
      .layer(mogh_server::session::memory_session_layer(
        crate::config::core_config(),
      ));
  let send = |ip: std::net::IpAddr, path: &str, jwt: &str| {
    let mut request = axum::http::Request::post(path)
      .header("content-type", "application/json")
      .header("authorization", format!("Bearer {jwt}"))
      .body(Body::from("{}"))
      .unwrap();
    request
      .extensions_mut()
      .insert(ConnectInfo(std::net::SocketAddr::new(ip, 12345)));
    let app = app.clone();
    async move {
      let response = app.oneshot(request).await.unwrap();
      let status = response.status();
      let body =
        axum::body::to_bytes(response.into_body(), usize::MAX)
          .await
          .unwrap();
      (status, String::from_utf8_lossy(&body).into_owned())
    }
  };
  // An ip of its own per surface and case: the refusals count
  // against it.
  let ip = |last: u8| {
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, last))
  };
  let max_attempts =
    crate::config::core_config().auth_rate_limit_max_attempts;

  for (path, last) in [
    ("/read", 80),
    ("/auth/manage/GetUserId", 81),
    ("/supporter/read/GetSupporterKeyInfo", 82),
  ] {
    // The expired session, well past the limiter's budget: refused
    // every time, and never locked out...
    for attempt in 0..max_attempts + 2 {
      let (status, body) = send(ip(last), path, &expired).await;
      assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "{path} attempt {attempt}: {body}"
      );
    }
    // ...so a valid session from the same ip still gets in (the
    // supporter info is for admins: 403).
    let (status, body) = send(ip(last), path, &valid).await;
    assert!(
      status != StatusCode::UNAUTHORIZED
        && status != StatusCode::TOO_MANY_REQUESTS,
      "{path}: {status} {body}"
    );

    // Forged and malformed jwts count...
    let forging = ip(last + 10);
    for attempt in 0..max_attempts {
      let jwt = [forged.as_str(), &forged_expired, MALFORMED]
        [attempt as usize % 3];
      let (status, body) = send(forging, path, jwt).await;
      assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "{path} attempt {attempt}: {body}"
      );
    }
    // ...until the ip is locked out, a valid and an expired session
    // included: the limiter refuses a locked out ip before it looks
    // at the credential (the expired session counted nothing).
    for jwt in [&forged, &valid, &expired] {
      assert_eq!(
        send(forging, path, jwt).await.0,
        StatusCode::TOO_MANY_REQUESTS,
        "{path}"
      );
    }
  }

  // A disabled user's valid session: refused saying so (403), on
  // every surface and every time, and never counted: a disabled
  // account's tab or script doesn't lock its ip out.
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
  for path in [
    "/read",
    "/auth/manage/GetUserId",
    "/supporter/read/GetSupporterKeyInfo",
  ] {
    for attempt in 0..max_attempts + 2 {
      let (status, body) = send(ip(120), path, &valid).await;
      assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "{path} attempt {attempt}: {body}"
      );
      assert!(body.contains("User is not enabled"), "{path}: {body}");
    }
  }

  query::user::delete_user(user.id).await.unwrap();
}

/// Ending sessions (C1-5): a change of how the user logs in ends the
/// user's other session jwts and keeps the one which made it, on
/// both jwt entry points (the request apis, the auth management
/// api), refused as a 401 the auth rate limiter doesn't count;
/// EndUserSessions ends them all, the caller's own included, for
/// the user or a manager (an admin's for an admin); the
/// passkey login's counter write never restores a passkey removed or
/// replaced during the login.
pub(super) async fn end_user_sessions_suite() {
  use axum::http::{HeaderMap, StatusCode};
  use cicada_client::api::write::EndUserSessions;
  use data_encoding::BASE64URL_NOPAD;
  use mogh_auth_server::{
    AuthImpl as _, CredentialChange, RequestAuthentication,
    passkey::Passkey,
  };
  use mogh_resolver::Resolve as _;

  use crate::auth::{
    CicadaAuthImpl,
    middleware::{Client, get_client_from_auth},
    sign_session_jwt,
  };

  let alice = user_client("sessions-alice", false, Vec::new()).await;
  let bob = user_client("sessions-bob", false, Vec::new()).await;
  let manager = manager_client("sessions-manager").await;
  let admin = admin_client("sessions-admin").await;
  let id = |client: &Client| client.as_user().unwrap().id.0.clone();
  let now = chrono::Utc::now().timestamp() as u64;
  // Two sessions of alice from before, distinct tokens.
  let older = sign_session_jwt(&id(&alice), now - 60, now + 3_600);
  let current = sign_session_jwt(&id(&alice), now - 30, now + 3_600);
  let request_api = |jwt: &str| {
    let jwt = jwt.to_string();
    async move {
      get_client_from_auth(
        RequestAuthentication::Jwt(jwt),
        TEST_IP,
        true,
        &HeaderMap::new(),
      )
      .await
      .map(|_| ())
    }
  };
  let manage_api = |jwt: &str| {
    CicadaAuthImpl.get_user_id_from_request_authentication(
      RequestAuthentication::Jwt(jwt.to_string()),
      TEST_IP,
    )
  };
  let assert_ended = |res: mogh_error::Result<()>, label: &str| {
    let e = res.expect_err(label);
    assert_eq!(e.status, StatusCode::UNAUTHORIZED, "{label}");
    assert!(e.is_uncounted(), "{label}");
    assert!(
      format!("{:#}", e.error).contains("session has ended"),
      "{label}: {:#}",
      e.error
    );
  };
  for jwt in [&older, &current] {
    request_api(jwt).await.unwrap();
    manage_api(jwt).await.unwrap();
  }

  // A password change made with `current`: `older` ends, `current`
  // stays, and a session issued after the change is good.
  CicadaAuthImpl
    .credentials_changed(
      id(&alice),
      CredentialChange::Password,
      Some(current.clone()),
    )
    .await
    .unwrap();
  assert_ended(request_api(&older).await, "older, request api");
  assert_ended(
    manage_api(&older).await.map(|_| ()),
    "older, manage api",
  );
  request_api(&current).await.unwrap();
  manage_api(&current).await.unwrap();
  let after = sign_session_jwt(&id(&alice), now + 2, now + 3_600);
  request_api(&after).await.unwrap();

  // The 2FA skip of external logins turned on ends no session;
  // turned off (a provider login alone no longer enough), it ends
  // the others like a password change. From sessions not ended yet:
  // `older` stands again.
  sqlx::query(
    "UPDATE users SET sessions_valid_after = NULL, sessions_kept = '' \
     WHERE id = $1",
  )
  .bind(crate::db::sql::parse_id::<UserId>(&id(&alice)).unwrap())
  .execute(crate::db::pool())
  .await
  .unwrap();
  let skip_2fa = async |external_skip_2fa| {
    CicadaAuthImpl
      .credentials_changed(
        id(&alice),
        CredentialChange::ExternalSkip2faChanged {
          external_skip_2fa,
        },
        Some(current.clone()),
      )
      .await
      .unwrap()
  };
  skip_2fa(true).await;
  request_api(&older).await.unwrap();
  manage_api(&older).await.unwrap();
  skip_2fa(false).await;
  assert_ended(request_api(&older).await, "older, skip 2fa off");
  request_api(&current).await.unwrap();

  // Log out everywhere: alice ends her own, the one making the
  // request included.
  EndUserSessions { id: None }
    .resolve(&write_args(alice.clone()))
    .await
    .unwrap();
  assert_ended(request_api(&current).await, "current, ended");
  let later = sign_session_jwt(&id(&alice), now + 3, now + 3_600);
  request_api(&later).await.unwrap();

  // Another user's: `user:session` on its groups, an admin's for an
  // admin.
  let end = async |caller: &Client, target: &Client| {
    EndUserSessions {
      id: Some(target.as_user().unwrap().id.clone()),
    }
    .resolve(&write_args(caller.clone()))
    .await
  };
  assert_eq!(
    end(&bob, &alice).await.unwrap_err().status,
    StatusCode::FORBIDDEN
  );
  assert_eq!(
    end(&manager, &admin).await.unwrap_err().status,
    StatusCode::FORBIDDEN
  );
  end(&admin, &manager).await.unwrap();
  end(&manager, &alice).await.unwrap();
  // An unknown user: 404.
  assert_eq!(
    EndUserSessions {
      id: Some(cicada_client::entities::user::UserId::from_u128(7)),
    }
    .resolve(&write_args(manager.clone()))
    .await
    .unwrap_err()
    .status,
    StatusCode::NOT_FOUND
  );

  // The passkey login's counter write keeps to the credential the
  // login used.
  let passkey = |cred_id: u8, counter: u32| -> Passkey {
    serde_json::from_value(serde_json::json!({
      "cred": {
        "cred_id": BASE64URL_NOPAD.encode(&[cred_id; 16]),
        "cred": {
          "type_": "ES256",
          "key": {
            "EC_EC2": {
              "curve": "SECP256R1",
              "x": BASE64URL_NOPAD.encode(&[2; 32]),
              "y": BASE64URL_NOPAD.encode(&[3; 32]),
            }
          }
        },
        "counter": counter,
        "transports": null,
        "user_verified": true,
        "backup_eligible": false,
        "backup_state": false,
        "registration_policy": "required",
        "extensions": {},
        "attestation": { "data": "None", "metadata": "None" },
        "attestation_format": "none",
      }
    }))
    .unwrap()
  };
  let stored_counter = async || {
    query::user::get_user(&id(&bob)).await.unwrap().passkey.map(
      |stored| {
        (
          stored["cred"]["cred_id"].as_str().unwrap().to_string(),
          stored["cred"]["counter"].as_u64().unwrap(),
        )
      },
    )
  };
  CicadaAuthImpl
    .update_user_stored_passkey(id(&bob), Some(passkey(1, 1)))
    .await
    .unwrap();
  CicadaAuthImpl
    .update_user_passkey_counter(id(&bob), passkey(1, 5))
    .await
    .unwrap();
  assert_eq!(
    stored_counter().await,
    Some((BASE64URL_NOPAD.encode(&[1; 16]), 5))
  );
  // Replaced during the login: refused, the new one stays.
  CicadaAuthImpl
    .update_user_stored_passkey(id(&bob), Some(passkey(2, 1)))
    .await
    .unwrap();
  let e = CicadaAuthImpl
    .update_user_passkey_counter(id(&bob), passkey(1, 6))
    .await
    .unwrap_err();
  assert_eq!(e.status, StatusCode::CONFLICT);
  assert_eq!(
    stored_counter().await,
    Some((BASE64URL_NOPAD.encode(&[2; 16]), 1))
  );
  // Removed during the login: refused, and not restored.
  CicadaAuthImpl
    .update_user_stored_passkey(id(&bob), None)
    .await
    .unwrap();
  assert!(
    CicadaAuthImpl
      .update_user_passkey_counter(id(&bob), passkey(2, 2))
      .await
      .is_err()
  );
  assert_eq!(stored_counter().await, None);
}

/// Unlinking a login never leaves the user without one (C1-7):
/// the password goes only while a linked provider remains, the last
/// provider only while a password does, decided on the locked user
/// row, so two unlinks sent at once can't both pass.
pub(super) async fn unlink_guard_suite() {
  use axum::http::StatusCode;
  use mogh_auth_server::AuthImpl as _;

  use crate::auth::CicadaAuthImpl;

  let link = |external_id: &str| query::user::ExternalLoginLink {
    provider_id: String::from("oidc"),
    kind: ExternalLoginKind::Oidc,
    external_id: String::from(external_id),
    report: Default::default(),
    stored_provider: false,
  };
  let sign_up = async |username: &str, password: bool| {
    let username = String::from(username);
    let external_id = format!("{username}-sub");
    query::user::sign_up_user(
      move |_| CreateUser {
        username,
        password: password.then(|| String::from("hashed")),
        avatar: None,
        enabled: true,
        groups: None,
        admin: None,
        cidr_whitelist: None,
      },
      Some(link(&external_id)),
      false,
    )
    .await
    .unwrap()
  };
  let refused = |res: mogh_error::Result<()>, label: &str| {
    let e = res.expect_err(label);
    assert_eq!(e.status, StatusCode::BAD_REQUEST, "{label}");
    assert!(
      format!("{:#}", e.error).contains("only way to log in"),
      "{label}"
    );
  };
  let password_set = async |id: &str| {
    !query::user::get_user(id).await.unwrap().password.is_empty()
  };

  // A password and one provider: either goes, not both.
  let both = sign_up("unlink-both", true).await;
  CicadaAuthImpl
    .unlink_local_login(both.clone())
    .await
    .unwrap();
  assert!(!password_set(&both).await);
  refused(
    CicadaAuthImpl
      .unlink_external_login(both.clone(), String::from("oidc"))
      .await,
    "the last provider without a password",
  );

  // A password alone: it stays.
  let local_only = query::user::create_user(CreateUser {
    username: String::from("unlink-local-only"),
    password: Some(String::from("hashed")),
    avatar: None,
    enabled: true,
    groups: None,
    admin: None,
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  refused(
    CicadaAuthImpl
      .unlink_local_login(local_only.id.0.clone())
      .await,
    "the password alone",
  );
  assert!(password_set(&local_only.id.0).await);

  // Both unlinks at once: exactly one passes, a login remains.
  let racing = sign_up("unlink-racing", true).await;
  let (local, external) = tokio::join!(
    CicadaAuthImpl.unlink_local_login(racing.clone()),
    CicadaAuthImpl
      .unlink_external_login(racing.clone(), String::from("oidc")),
  );
  assert!(local.is_ok() != external.is_ok(), "exactly one passes");
  let linked = query::user::get_user_entity(racing.clone())
    .await
    .unwrap()
    .external_logins
    .len();
  assert!(password_set(&racing).await || linked == 1);
}
