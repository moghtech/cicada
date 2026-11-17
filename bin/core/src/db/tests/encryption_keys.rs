use super::*;

pub(super) async fn encryption_keys_suite()
-> cicada_client::entities::encryption_key::EncryptionKeyRecord {
  use cicada_client::entities::{
    encryption_key::EncryptionKeyKind, provider::ProviderKind,
  };
  use query::{encryption_key as ek, provider as kp};

  fn provider_query(
    name: &str,
    kind: ProviderKind,
    endpoint: &str,
  ) -> kp::CreateProviderQuery {
    kp::CreateProviderQuery {
      cache_ttl_secs: 120,
      poll_interval_secs: 300,
      id: crate::db::sql::new_id(),
      name: String::from(name),
      kind,
      endpoint: String::from(endpoint),
      auth_endpoint: None,
      kms_id: None,
      credential_id: None,
      token_path: Some(format!("/var/lib/cicada/{name}-token")),
      certificate_path: None,
      certificate_key_path: None,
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
    }
  }
  fn key_query(
    name: &str,
    kind: EncryptionKeyKind,
    key: Option<&str>,
    provider: Option<&cicada_client::entities::provider::ProviderId>,
  ) -> ek::CreateEncryptionKeyQuery {
    ek::CreateEncryptionKeyQuery {
      kms: false,
      name: String::from(name),
      kind,
      key: key.map(String::from),
      path: None,
      provider: provider.map(|p| crate::db::sql::id_uuid(p).unwrap()),
      key_id: None,
      verification: String::from("verification"),
      verification_encrypted: String::from("verification-encrypted"),
      verification_nonce: String::from("verification-nonce"),
      cipher: Default::default(),
      default: false,
      app: false,
    }
  }

  // Remote keys live on a key provider of their kind, which holds
  // the connection config; the key row keeps only its location
  // on the provider.
  let mut okms = provider_query(
    "okms",
    ProviderKind::OvhKms,
    "https://eu-west-rbx.okms.ovh.net",
  );
  okms.kms_id = Some(String::from("kms-uuid"));
  let okms = kp::create_provider(okms).await.unwrap();
  let okms = kp::get_provider(&okms.id.0).await.unwrap();
  assert_eq!(okms.endpoint, "https://eu-west-rbx.okms.ovh.net");
  assert_eq!(okms.kms_id.as_deref(), Some("kms-uuid"));
  assert_eq!(
    okms.token_path.as_deref(),
    Some("/var/lib/cicada/okms-token")
  );
  assert!(!okms.credential_set);
  assert!(okms.encryption_key.is_none());

  let mut kms = key_query(
    "kms-key",
    EncryptionKeyKind::External,
    Some("wrapped-jwe"),
    Some(&okms.id),
  );
  kms.key_id = Some(String::from("service-key-uuid"));
  let kms = ek::create_encryption_key(kms).await.unwrap();
  let kms = ek::get_encryption_key(&kms.id.0).await.unwrap();
  assert_eq!(kms.key.as_deref(), Some("wrapped-jwe"));
  assert_eq!(kms.provider.as_ref().unwrap().0, okms.id.0);
  assert_eq!(kms.key_id.as_deref(), Some("service-key-uuid"));

  // Vault keys store the KV location, on a Vault provider.
  let vault_provider = kp::create_provider(provider_query(
    "ek-vault",
    ProviderKind::Vault,
    "http://127.0.0.1:8200",
  ))
  .await
  .unwrap();
  let vault = ek::create_encryption_key(key_query(
    "vault-key",
    EncryptionKeyKind::External,
    Some("secret/cicada/master-key"),
    Some(&vault_provider.id),
  ))
  .await
  .unwrap();
  let vault = ek::get_encryption_key(&vault.id.0).await.unwrap();
  assert_eq!(vault.key.as_deref(), Some("secret/cicada/master-key"));
  assert_eq!(vault.provider.as_ref().unwrap().0, vault_provider.id.0);
  assert!(vault.kind.tracks_initialization());
  assert!(vault.kind.is_external());

  // Exactly the External kind carries a provider (database CHECK).
  ek::create_encryption_key(key_query(
    "vault-no-provider",
    EncryptionKeyKind::External,
    Some("secret/x"),
    None,
  ))
  .await
  .expect_err("remote key without a provider should fail");
  ek::create_encryption_key(key_query(
    "memory-with-provider",
    EncryptionKeyKind::Memory,
    None,
    Some(&vault_provider.id),
  ))
  .await
  .expect_err("local key with a provider should fail");

  // The provider filter on the listing.
  let on_vault = ek::list_all_encryption_keys(
    &[],
    Page::ALL,
    Default::default(),
    Some(&vault_provider.id),
    None,
  )
  .await
  .unwrap();
  assert_eq!(on_vault.len(), 1);
  assert_eq!(on_vault[0].id.0, vault.id.0);
  assert!(
    kp::provider_in_use(&vault_provider.id, false)
      .await
      .unwrap()
  );

  // The stored location only means something on the same kind of
  // KMS: a key moves between providers of its provider's kind, and
  // a move onto another kind is a 400 before anything is touched.
  // Likewise `key_id` (OvhKms's wrapping service key) off an
  // OvhKms provider, `provider` on a local kind, and an External
  // key without one are refused up front.
  {
    use cicada_client::api::write::{
      CreateEncryptionKey, UpdateEncryptionKey,
    };
    use mogh_resolver::Resolve as _;
    // Moving a key takes custody, which an admin holds (admin_gates'
    // key_provider_gate_suite): the kind rule is the next refusal.
    let args =
      write_args(user_client("ek-kind-ops", true, Vec::new()).await);
    let refused = UpdateEncryptionKey {
      kms: None,
      id: vault.id.clone(),
      name: None,
      path: None,
      provider: Some(okms.id.clone()),
      default: None,
      app: None,
      cipher: None,
      parts: None,
    }
    .resolve(&args)
    .await
    .expect_err("provider kind mismatch");
    assert_eq!(refused.status, axum::http::StatusCode::BAD_REQUEST);
    assert!(
      format!("{:#}", refused.error).contains("has kind 'OvhKms'"),
      "{:#}",
      refused.error
    );
    let refused = CreateEncryptionKey {
      kms: false,
      name: String::from("key-id-on-vault"),
      kind: EncryptionKeyKind::External,
      key: None,
      path: Some(String::from("secret/cicada/other")),
      provider: Some(vault_provider.id.clone()),
      key_id: Some(String::from("service-key-uuid")),
      default: false,
      app: false,
      cipher: None,
      parts: Vec::new(),
    }
    .resolve(&args)
    .await
    .expect_err("key_id off OvhKms");
    assert_eq!(refused.status, axum::http::StatusCode::BAD_REQUEST);
    assert!(
      format!("{:#}", refused.error)
        .contains("'key_id' only applies"),
      "{:#}",
      refused.error
    );
    let refused = CreateEncryptionKey {
      kms: false,
      name: String::from("memory-on-provider"),
      kind: EncryptionKeyKind::Memory,
      key: None,
      path: None,
      provider: Some(vault_provider.id.clone()),
      key_id: None,
      default: false,
      app: false,
      cipher: None,
      parts: Vec::new(),
    }
    .resolve(&args)
    .await
    .expect_err("provider on a local kind");
    assert_eq!(refused.status, axum::http::StatusCode::BAD_REQUEST);
    let refused = CreateEncryptionKey {
      kms: false,
      name: String::from("external-without-provider"),
      kind: EncryptionKeyKind::External,
      key: None,
      path: Some(String::from("secret/cicada/other")),
      provider: None,
      key_id: None,
      default: false,
      app: false,
      cipher: None,
      parts: Vec::new(),
    }
    .resolve(&args)
    .await
    .expect_err("External without a provider");
    assert_eq!(refused.status, axum::http::StatusCode::BAD_REQUEST);
  }

  // The instance default the later suites take: flagged, since the
  // fallback (the oldest active key) is the unreachable kms-key, and
  // loaded, as a running instance's default is, so a keyless
  // environment or filesystem created through the api lands under a
  // usable key. (Before D-C5 the newest key was the default, which
  // the suites creating seeded keys kept loaded by chance.)
  let main =
    ek::create_encryption_key(ek::CreateEncryptionKeyQuery {
      default: true,
      ..key_query("main-key", EncryptionKeyKind::Memory, None, None)
    })
    .await
    .unwrap();
  crate::encryption::encryption_keys()
    .insert(
      &main.id.0,
      mogh_encryption::Key::from_bytes(&mut [17; 32]),
      Default::default(),
    )
    .unwrap();
  main
}

/// The default flag: only one key can hold it, creates / updates
/// move it, archiving clears it, and selection falls back to the
/// OLDEST active key when no key holds it (D-C5): creating a key
/// never moves the effective default, nor does restoring a key newer
/// than it; restoring an older one does, and takes what moving the
/// flag takes (`encryption_key:update` on every key).
pub(super) async fn default_encryption_key_suite(
  latest: &cicada_client::entities::encryption_key::EncryptionKeyRecord,
) {
  use query::encryption_key as ek;

  fn key_query(
    name: &str,
    default: bool,
  ) -> ek::CreateEncryptionKeyQuery {
    ek::CreateEncryptionKeyQuery {
      default,
      ..disk_key_query(name)
    }
  }

  // The instance default (flagged by encryption_keys_suite).
  assert!(latest.default);
  assert_eq!(
    ek::default_encryption_key().await.unwrap().id.0,
    latest.id.0
  );
  // The oldest active key, as an independent query reads it.
  let oldest = || async {
    sqlx::query_scalar::<_, uuid::Uuid>(
      "SELECT id FROM encryption_keys WHERE archived IS NULL \
      AND created_at = (SELECT min(created_at) FROM encryption_keys \
      WHERE archived IS NULL) ORDER BY id LIMIT 1",
    )
    .fetch_one(crate::db::pool())
    .await
    .unwrap()
  };
  let id_of = |id: &cicada_client::entities::encryption_key::EncryptionKeyId| {
    crate::db::sql::id_uuid(id).unwrap()
  };

  // Creating a key as default makes it win over later creates.
  let a = ek::create_encryption_key(key_query("default-a", true))
    .await
    .unwrap();
  assert!(a.default);
  let b = ek::create_encryption_key(key_query("default-b", false))
    .await
    .unwrap();
  assert!(!b.default);
  assert_eq!(
    ek::default_encryption_key().await.unwrap().id.0,
    a.id.0
  );

  // Making another key the default takes the flag off the holder.
  let b = ek::update_encryption_key(set_default_key(&b.id, true))
    .await
    .unwrap();
  assert!(b.default);
  assert!(!ek::get_encryption_key(&a.id.0).await.unwrap().default);
  assert_eq!(
    ek::default_encryption_key().await.unwrap().id.0,
    b.id.0
  );

  // So does creating a new key as default.
  let c = ek::create_encryption_key(key_query("default-c", true))
    .await
    .unwrap();
  assert!(c.default);
  assert!(!ek::get_encryption_key(&b.id.0).await.unwrap().default);

  // Archiving the default clears the flag, falling back to the
  // oldest active key: neither b nor the newest.
  let archived =
    ek::delete_encryption_key(c.id.0.clone()).await.unwrap();
  assert!(archived.archived.is_some());
  assert!(!archived.default);
  let fallback = ek::default_encryption_key().await.unwrap();
  assert_eq!(id_of(&fallback.id), oldest().await);
  assert_ne!(fallback.id.0, b.id.0);
  assert!(fallback.created_at < a.created_at);

  // A restored key comes back non-default, and a created one
  // unflagged: neither moves the effective default (the restored
  // key is newer than it; an older one is the case further down).
  let c = ek::restore_encryption_key(c.id.clone()).await.unwrap();
  assert!(!c.default);
  assert_eq!(
    ek::default_encryption_key().await.unwrap().id.0,
    fallback.id.0
  );
  let newest =
    ek::create_encryption_key(key_query("default-newest", false))
      .await
      .unwrap();
  assert_eq!(
    ek::default_encryption_key().await.unwrap().id.0,
    fallback.id.0,
    "a new key takes the default from nobody"
  );
  purge_key(&newest.id).await;

  // Unsetting the flag falls back to the oldest again.
  let b = ek::update_encryption_key(set_default_key(&b.id, true))
    .await
    .unwrap();
  assert!(b.default);
  assert_eq!(
    ek::default_encryption_key().await.unwrap().id.0,
    b.id.0
  );
  let b = ek::update_encryption_key(set_default_key(&b.id, false))
    .await
    .unwrap();
  assert!(!b.default);
  assert_eq!(
    ek::default_encryption_key().await.unwrap().id.0,
    fallback.id.0
  );

  // The app flag works the same way: one holder, creates /
  // updates move it, archiving clears it. Its holder wins the app
  // pick over the default key; without one the pick falls back to
  // the default key (a Disk one here).
  let app_pick = || async {
    ek::app_encryption_key().await.unwrap().unwrap().id.0
  };
  let a = ek::update_encryption_key(set_app_key(&a.id, true))
    .await
    .unwrap();
  assert!(a.app);
  let b = ek::update_encryption_key(set_default_key(&b.id, true))
    .await
    .unwrap();
  assert_eq!(app_pick().await, a.id.0);
  let b = ek::update_encryption_key(set_app_key(&b.id, true))
    .await
    .unwrap();
  assert!(b.app);
  assert!(!ek::get_encryption_key(&a.id.0).await.unwrap().app);
  let d = ek::create_encryption_key(ek::CreateEncryptionKeyQuery {
    app: true,
    ..disk_key_query("default-d")
  })
  .await
  .unwrap();
  assert!(d.app);
  assert!(!ek::get_encryption_key(&b.id.0).await.unwrap().app);
  assert_eq!(app_pick().await, d.id.0);
  // The entity carries the app key's health: no app secret exists
  // yet, so none rests under another key.
  let entity = crate::encryption::encryption_key_entity(d.clone())
    .await
    .unwrap();
  assert!(entity.app);
  assert_eq!(entity.unrotated_app_secrets, 0);
  let archived =
    ek::delete_encryption_key(d.id.0.clone()).await.unwrap();
  assert!(!archived.app);
  assert_eq!(app_pick().await, b.id.0);
  // An archived key can't be chosen, like the default (400).
  {
    use mogh_resolver::Resolve as _;
    let args = write_args(admin_client("ek-app-flag").await);
    let refused = set_app_key(&d.id, true)
      .resolve(&args)
      .await
      .expect_err("archived app key");
    assert_eq!(refused.status, axum::http::StatusCode::BAD_REQUEST);
    assert!(
      format!("{:#}", refused.error)
        .contains("cannot be made the app key"),
      "{:#}",
      refused.error
    );
  }
  ek::delete_encryption_key(d.id.0).await.unwrap();
  let b = ek::update_encryption_key(set_default_key(&b.id, false))
    .await
    .unwrap();
  let b = ek::update_encryption_key(set_app_key(&b.id, false))
    .await
    .unwrap();
  assert!(!b.default && !b.app);

  // Without an app key, the fallback only picks a key which loads
  // by itself: never a Memory default (the oldest self-loading key
  // wins over it), nor an External key whose provider chain ends
  // at a Memory key, default or not. An External key on a provider
  // with a credential file loads by itself: picked as the default.
  // Creating a key never moves the pick.
  let oldest_loading = || async {
    let id = sqlx::query_scalar::<_, uuid::Uuid>(
      "SELECT id FROM encryption_keys WHERE archived IS NULL \
      AND encryption_key_self_loading(id) \
      ORDER BY created_at, id LIMIT 1",
    )
    .fetch_one(crate::db::pool())
    .await
    .unwrap();
    cicada_client::entities::encryption_key::EncryptionKeyId::from_u128(
      id.as_u128(),
    )
    .0
  };
  {
    use crate::db::{query::provider as kp, sql::new_id};
    use cicada_client::entities::{
      encryption_key::EncryptionKeyKind, provider::ProviderKind,
    };
    let provider_query = |name: &str,
                          bootstrap: Option<uuid::Uuid>|
     -> kp::CreateProviderQuery {
      kp::CreateProviderQuery {
        cache_ttl_secs: 120,
        poll_interval_secs: 300,
        id: new_id(),
        name: name.to_string(),
        kind: ProviderKind::Vault,
        endpoint: String::from("http://127.0.0.1:8200"),
        auth_endpoint: None,
        kms_id: None,
        credential_id: None,
        token_path: bootstrap
          .is_none()
          .then(|| String::from("/var/lib/cicada/vault-token")),
        certificate_path: None,
        certificate_key_path: None,
        encryption_key: bootstrap,
        credential: bootstrap.map(|_| encrypted_data("app-chain")),
        namespace: None,
        kv_mount: None,
        auth_mount: None,
        role: None,
        federation_idp: None,
        federation_protocol: None,
        project_id: None,
        jwt_path: None,
      }
    };
    let external_query =
      |name: &str,
       provider: &cicada_client::entities::provider::ProviderRecord|
       -> ek::CreateEncryptionKeyQuery {
        ek::CreateEncryptionKeyQuery {
          kind: EncryptionKeyKind::External,
          path: None,
          key: Some(String::from("secret/cicada/app-chain")),
          provider: Some(
            crate::db::sql::id_uuid(&provider.id).unwrap(),
          ),
          ..disk_key_query(name)
        }
      };

    let memory =
      ek::create_encryption_key(ek::CreateEncryptionKeyQuery {
        kind: EncryptionKeyKind::Memory,
        path: None,
        default: true,
        ..disk_key_query("default-app-memory")
      })
      .await
      .unwrap();
    let fallback = oldest_loading().await;
    assert_eq!(app_pick().await, fallback);
    assert_ne!(fallback, c.id.0, "the oldest, not the newest");
    let chained = kp::create_provider(provider_query(
      "default-app-chained",
      Some(crate::db::sql::id_uuid(&memory.id).unwrap()),
    ))
    .await
    .unwrap();
    let external = ek::create_encryption_key(external_query(
      "default-app-external",
      &chained,
    ))
    .await
    .unwrap();
    assert_eq!(app_pick().await, fallback);
    let external =
      ek::update_encryption_key(set_default_key(&external.id, true))
        .await
        .unwrap();
    assert!(external.default);
    assert_eq!(app_pick().await, fallback);
    // The chain, not the kind, decides: on a provider holding its
    // credential in a file the External key loads by itself.
    let standalone = kp::create_provider(provider_query(
      "default-app-standalone",
      None,
    ))
    .await
    .unwrap();
    let loads = ek::create_encryption_key(external_query(
      "default-app-loads",
      &standalone,
    ))
    .await
    .unwrap();
    assert_eq!(app_pick().await, fallback, "a new key moves nothing");
    ek::update_encryption_key(set_default_key(&loads.id, true))
      .await
      .unwrap();
    assert_eq!(app_pick().await, loads.id.0);
    // A chosen app key is picked whatever its chain.
    ek::update_encryption_key(set_app_key(&external.id, true))
      .await
      .unwrap();
    assert_eq!(app_pick().await, external.id.0);

    for key in [&loads, &external] {
      purge_key(&key.id).await;
    }
    for provider in [standalone, chained] {
      kp::delete_provider(provider.id.0.clone()).await.unwrap();
      kp::delete_provider(provider.id.0).await.unwrap();
    }
    purge_key(&memory.id).await;
    assert_eq!(app_pick().await, fallback);
  }

  // Who moves the flag: the default key is the instance's (every
  // container created without a key lands under it, with no
  // attach), so setting it at create, setting it on another key or
  // taking it off its holder takes `encryption_key:update` on every
  // key, like the kms flag at create takes custody on every key. A
  // key manager scoped to its team's keys is refused (403, naming
  // the rule); `true` re-sent on the holder and `false` on another
  // key change nothing, and its other fields still apply.
  {
    use cicada_client::{
      api::write::{
        CreateEncryptionKey, CreatePolicy, UpdateEncryptionKey,
      },
      entities::{
        capability::Capability, encryption_key::EncryptionKeyKind,
      },
    };
    use mogh_resolver::Resolve as _;

    let team_a =
      ek::create_encryption_key(key_query("default-team-a", false))
        .await
        .unwrap();
    let team_b =
      ek::create_encryption_key(key_query("default-team-b", false))
        .await
        .unwrap();
    for (name, roles, capabilities, keys) in [
      (
        "ek-default-team",
        Some(vec![String::from("key-manager")]),
        None,
        scope(Some(vec![team_a.id.clone(), team_b.id.clone()])),
      ),
      (
        "ek-default-everywhere",
        None,
        Some(vec![
          Capability::EncryptionKeyCreate,
          Capability::EncryptionKeyUpdate,
        ]),
        scope_all(),
      ),
    ] {
      query::policy::create_policy(CreatePolicy {
        name: String::from(name),
        enabled: true,
        groups: Some(vec![String::from(name)]),
        roles,
        capabilities,
        environments: None,
        filesystems: None,
        encryption_keys: keys,
        providers: None,
        managed_groups: None,
      })
      .await
      .unwrap();
    }
    let team = write_args(
      user_client(
        "ek-default-team-manager",
        false,
        vec![String::from("ek-default-team")],
      )
      .await,
    );
    let everywhere = write_args(
      user_client(
        "ek-default-updater",
        false,
        vec![String::from("ek-default-everywhere")],
      )
      .await,
    );
    let create = |name: &str| CreateEncryptionKey {
      kms: false,
      name: String::from(name),
      kind: EncryptionKeyKind::Memory,
      key: None,
      path: None,
      provider: None,
      key_id: None,
      default: true,
      app: false,
      cipher: None,
      parts: Vec::new(),
    };
    let refused = |e: mogh_error::Error, case: &str| {
      assert_eq!(
        e.status,
        axum::http::StatusCode::FORBIDDEN,
        "{case}"
      );
      assert!(
        format!("{:#}", e.error)
          .contains("needs 'encryption_key:update' on every key"),
        "{case}: {:#}",
        e.error
      );
    };
    let holder =
      || async { ek::default_encryption_key().await.unwrap().id.0 };
    let named = |name: &'static str| async move {
      sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM encryption_keys WHERE name = $1",
      )
      .bind(name)
      .fetch_one(crate::db::pool())
      .await
      .unwrap()
    };

    refused(
      create("default-team-new")
        .resolve(&team)
        .await
        .map(|_| ())
        .unwrap_err(),
      "a key created with the default flag",
    );
    assert_eq!(named("default-team-new").await, 0);
    refused(
      set_default_key(&team_a.id, true)
        .resolve(&team)
        .await
        .unwrap_err(),
      "a team key made the default",
    );
    set_default_key(&team_a.id, true)
      .resolve(&everywhere)
      .await
      .unwrap();
    assert_eq!(holder().await, team_a.id.0);
    refused(
      set_default_key(&team_a.id, false)
        .resolve(&team)
        .await
        .unwrap_err(),
      "the default flag taken off its holder",
    );
    assert_eq!(holder().await, team_a.id.0);
    // No move: `true` re-sent on the holder (with a rename, which
    // applies) and `false` on another key.
    let renamed = UpdateEncryptionKey {
      name: Some(String::from("default-team-a-renamed")),
      ..set_default_key(&team_a.id, true)
    }
    .resolve(&team)
    .await
    .unwrap();
    assert_eq!(renamed.name, "default-team-a-renamed");
    assert!(renamed.default);
    let unchanged = set_default_key(&team_b.id, false)
      .resolve(&team)
      .await
      .unwrap();
    assert!(!unchanged.default);
    assert_eq!(holder().await, team_a.id.0);
    // On every key, each move is allowed.
    let created = create("default-everywhere-new")
      .resolve(&everywhere)
      .await
      .unwrap();
    assert!(created.default);
    assert_eq!(holder().await, created.id.0);
    let unset = set_default_key(&created.id, false)
      .resolve(&everywhere)
      .await
      .unwrap();
    assert!(!unset.default);

    // Restoring a key moves the default too while no key holds the
    // flag, when the key is older than the oldest active one: it
    // comes back without the flag, and the oldest active key is the
    // default. Such a restore takes `encryption_key:update` on every
    // key as well. The team's key B, archived, dates from before
    // every active key (its creation time set back as the fixture).
    use cicada_client::api::write::{
      BatchRestoreEncryptionKeys, RestoreEncryptionKey,
    };
    let pick = || async {
      sqlx::query_as::<_, (Option<uuid::Uuid>, Option<uuid::Uuid>)>(
        "SELECT \
          (SELECT id FROM encryption_keys WHERE archived IS NULL \
            ORDER BY is_default DESC, created_at, id LIMIT 1), \
          (SELECT id FROM encryption_keys WHERE archived IS NULL \
            AND (is_app OR encryption_key_self_loading(id)) \
            ORDER BY is_app DESC, is_default DESC, created_at, id \
            LIMIT 1)",
      )
      .fetch_one(crate::db::pool())
      .await
      .unwrap()
    };
    let archived = |id: &cicada_client::entities::encryption_key::EncryptionKeyId| {
      let id = crate::db::sql::id_uuid(id).unwrap();
      async move {
        sqlx::query_scalar::<_, bool>(
          "SELECT archived IS NOT NULL FROM encryption_keys \
          WHERE id = $1",
        )
        .bind(id)
        .fetch_one(crate::db::pool())
        .await
        .unwrap()
      }
    };
    assert!(
      ek::app_encryption_key()
        .await
        .unwrap()
        .is_none_or(|key| !key.app),
      "no app key: the app pick is a fallback"
    );
    for key in [&team_a, &team_b] {
      ek::delete_encryption_key(key.id.0.clone()).await.unwrap();
    }
    sqlx::query(
      "UPDATE encryption_keys \
      SET created_at = '2000-01-01T00:00:00Z' WHERE id = $1",
    )
    .bind(crate::db::sql::id_uuid(&team_b.id).unwrap())
    .execute(crate::db::pool())
    .await
    .unwrap();
    let before = pick().await;
    let refused_restore = |e: mogh_error::Error, says: &str| {
      assert_eq!(e.status, axum::http::StatusCode::FORBIDDEN);
      let message = format!("{:#}", e.error);
      assert!(
        message.contains("default-team-b")
          && message.contains(says)
          && message
            .contains("needs 'encryption_key:update' on every key"),
        "{message}"
      );
    };
    // No key flagged: B would become the default.
    refused_restore(
      RestoreEncryptionKey {
        id: team_b.id.clone(),
      }
      .resolve(&team)
      .await
      .map(|_| ())
      .unwrap_err(),
      "would make it the default key",
    );
    assert!(archived(&team_b.id).await);
    assert_eq!(pick().await, before);
    // A batch leaves B out, as an id the client may not act on, and
    // restores the newer key A, which moves nothing.
    let batch = BatchRestoreEncryptionKeys {
      ids: vec![team_b.id.clone(), team_a.id.clone()],
    }
    .resolve(&team)
    .await
    .unwrap();
    assert_eq!(
      batch
        .iter()
        .map(|key| key.id.0.as_str())
        .collect::<Vec<_>>(),
      [team_a.id.0.as_str()]
    );
    assert!(archived(&team_b.id).await);
    assert!(!archived(&team_a.id).await);
    assert_eq!(pick().await, before);
    // A Memory key flagged default (it does not load by itself):
    // the default stays, but B, loading by itself, would become the
    // key of new app secrets, which no app flag decides either.
    set_default_key(&created.id, true)
      .resolve(&everywhere)
      .await
      .unwrap();
    let before = pick().await;
    refused_restore(
      RestoreEncryptionKey {
        id: team_b.id.clone(),
      }
      .resolve(&team)
      .await
      .map(|_| ())
      .unwrap_err(),
      "would make it the key of new app secrets",
    );
    assert!(archived(&team_b.id).await);
    let batch = BatchRestoreEncryptionKeys {
      ids: vec![team_b.id.clone()],
    }
    .resolve(&team)
    .await
    .unwrap();
    assert!(batch.is_empty());
    assert!(archived(&team_b.id).await);
    assert_eq!(pick().await, before);
    // With a key flagged default that loads by itself (A, a Disk
    // key), B's return moves neither pick: the team restores it.
    set_default_key(&team_a.id, true)
      .resolve(&everywhere)
      .await
      .unwrap();
    let before = pick().await;
    let restored = RestoreEncryptionKey {
      id: team_b.id.clone(),
    }
    .resolve(&team)
    .await
    .unwrap();
    assert_eq!(restored.id.0, team_b.id.0);
    assert!(!archived(&team_b.id).await);
    assert_eq!(pick().await, before);
    set_default_key(&team_a.id, false)
      .resolve(&everywhere)
      .await
      .unwrap();

    for key in [&team_a.id, &team_b.id, &created.id] {
      purge_key(key).await;
    }
  }

  // Purge the suite's keys, restoring the pre-suite selection (the
  // flag back on the instance default).
  for id in [a.id, b.id, c.id] {
    ek::delete_encryption_key(id.0.clone()).await.unwrap();
    ek::delete_encryption_key(id.0).await.unwrap();
  }
  ek::update_encryption_key(set_default_key(&latest.id, true))
    .await
    .unwrap();
  assert_eq!(
    ek::default_encryption_key().await.unwrap().id.0,
    latest.id.0
  );
}

pub(super) async fn encryption_key_usage_suite(
  encryption_key: &cicada_client::entities::encryption_key::EncryptionKeyRecord,
) {
  use query::encryption_key as ek;

  let other =
    ek::create_encryption_key(ek::CreateEncryptionKeyQuery {
      kms: false,
      name: String::from("other-key"),
      kind:
        cicada_client::entities::encryption_key::EncryptionKeyKind::Disk,
      key: None,
      path: Some(String::from("/var/lib/cicada/other-key")),
      provider: None,
      key_id: None,
      verification: String::from("verification"),
      verification_encrypted: String::from("verification-encrypted"),
      verification_nonce: String::from("verification-nonce"),
      cipher: Default::default(),
      default: false,
      app: false,
    })
    .await
    .unwrap();
  assert_eq!(
    other.path.as_deref(),
    Some("/var/lib/cicada/other-key")
  );

  // A filesystem defaulting to the key, a secret holding data
  // under it, and a checkpoint encrypted with it.
  let fs = keyed_filesystem("usage-fs", &encryption_key.id).await;
  let secret = query::secret::create_secret_without_data(
    query::secret::CreateSecretQuery {
      checkpoint_retention: None,
      name: String::from("usage-secret"),
      environment: environment("base").await,
      description: String::new(),
    },
  )
  .await
  .unwrap();
  query::secret::update_secret_data(
    secret.id.clone(),
    encryption_key.id.clone(),
    encrypted_data("usage"),
  )
  .await
  .unwrap();
  query::checkpoint::create_checkpoint_on(
    &mut crate::db::pool().acquire().await.unwrap(),
    query::checkpoint::CreateCheckpointQuery {
      id: checkpoint_id(),
      target: CheckpointTarget::Secret(secret.id.clone()),
      name: None,
      description: None,
      encryption_key: encryption_key.id.clone(),
      data: encrypted_data("usage-checkpoint"),
    },
  )
  .await
  .unwrap();

  // The usage queries see them all, and only on the right key
  assert!(
    ek::encryption_key_in_use(crate::db::pool(), &encryption_key.id)
      .await
      .unwrap()
  );
  assert_eq!(
    ek::list_filesystems_by_encryption_key(&encryption_key.id)
      .await
      .unwrap()
      .len(),
    1
  );
  assert_eq!(
    ek::list_secrets_by_encryption_key(&encryption_key.id)
      .await
      .unwrap()
      .len(),
    1
  );
  assert_eq!(
    ek::list_checkpoints_by_encryption_key(&encryption_key.id)
      .await
      .unwrap()
      .len(),
    1
  );
  // The rotation's view of them: the wrapped data keys alone.
  let data_keys = query::data_key::list_data_keys(
    &query::data_key::DataKeySet::Under(
      query::data_key::EnvelopeTable::Secrets,
      &encryption_key.id,
    ),
    None,
    query::data_key::PAGE,
  )
  .await
  .unwrap();
  assert_eq!(data_keys.len(), 1);
  assert!(!data_keys[0].key.is_empty());
  assert!(
    ek::list_filesystems_by_encryption_key(&other.id)
      .await
      .unwrap()
      .is_empty()
  );

  // Repoint moves only the default key pointers
  let repointed =
    ek::repoint_encryption_key(&encryption_key.id, &other.id)
      .await
      .unwrap();
  assert_eq!((repointed.filesystems, repointed.environments), (1, 0));
  assert_eq!(
    ek::list_filesystems_by_encryption_key(&other.id)
      .await
      .unwrap()
      .len(),
    1
  );
  // The data-holding secret stays on the original key
  assert_eq!(
    ek::list_secrets_by_encryption_key(&encryption_key.id)
      .await
      .unwrap()
      .len(),
    1
  );

  // Purge everything so later suites start clean
  query::secret::delete_secret(secret.id.0.clone())
    .await
    .unwrap();
  query::secret::delete_secret(secret.id.0.clone())
    .await
    .unwrap();
  query::filesystem::delete_filesystem(fs.id.clone())
    .await
    .unwrap();
  query::filesystem::delete_filesystem(fs.id).await.unwrap();
  ek::delete_encryption_key(other.id.0.clone()).await.unwrap();
  ek::delete_encryption_key(other.id.0.clone()).await.unwrap();
}

/// The filesystem-wide key model: pinning a keyless filesystem,
/// the derived `unrotated_nodes` count, and the rotation-remainder
/// listing (archived nodes included).
pub(super) async fn filesystem_key_rotation_suite(
  encryption_key: &cicada_client::entities::encryption_key::EncryptionKeyRecord,
) {
  use query::encryption_key as ek;

  let other =
    ek::create_encryption_key(ek::CreateEncryptionKeyQuery {
      kms: false,
      name: String::from("rotation-other-key"),
      kind:
        cicada_client::entities::encryption_key::EncryptionKeyKind::Disk,
      key: None,
      path: Some(String::from("/var/lib/cicada/rotation-other-key")),
      provider: None,
      key_id: None,
      verification: String::from("verification"),
      verification_encrypted: String::from("verification-encrypted"),
      verification_nonce: String::from("verification-nonce"),
      cipher: Default::default(),
      default: false,
      app: false,
    })
    .await
    .unwrap();

  // A keyless filesystem pins the first key offered, and only the
  // first: pinning is create-if-absent, not an update.
  let fs = filesystem("rotation-fs").await;
  assert!(fs.encryption_key.is_none());
  query::filesystem::pin_encryption_key(&fs.id, &encryption_key.id)
    .await
    .unwrap();
  query::filesystem::pin_encryption_key(&fs.id, &other.id)
    .await
    .unwrap();
  let fs = query::filesystem::get_filesystem(fs.id.0.clone())
    .await
    .unwrap();
  assert_eq!(
    fs.encryption_key.as_ref().map(|key| key.0.as_str()),
    Some(encryption_key.id.0.as_str())
  );
  assert_eq!(fs.unrotated_nodes, 0);

  // Data under the filesystem key is healthy; data under another
  // key counts as unrotated. Folders / empty files never count.
  let on_key =
    query::node::create_node(query::node::CreateNodeQuery {
      checkpoint_retention: None,
      filesystem: fs.id.clone(),
      parent: 1,
      name: String::from("on-key.txt"),
      kind: NodeKind::File,
      perm: None,
      checkpointing: None,
      interpolation: None,
    })
    .await
    .unwrap();
  query::node::update_node_data_on(
    crate::db::pool(),
    on_key.id.clone(),
    encryption_key.id.clone(),
    encrypted_data("rotation-on-key"),
    16,
  )
  .await
  .unwrap();
  let stray =
    query::node::create_node(query::node::CreateNodeQuery {
      checkpoint_retention: None,
      filesystem: fs.id.clone(),
      parent: 1,
      name: String::from("stray.txt"),
      kind: NodeKind::File,
      perm: None,
      checkpointing: None,
      interpolation: None,
    })
    .await
    .unwrap();
  query::node::update_node_data_on(
    crate::db::pool(),
    stray.id.clone(),
    other.id.clone(),
    encrypted_data("rotation-stray"),
    16,
  )
  .await
  .unwrap();
  query::node::create_node(query::node::CreateNodeQuery {
    checkpoint_retention: None,
    filesystem: fs.id.clone(),
    parent: 1,
    name: String::from("empty-folder"),
    kind: NodeKind::Folder,
    perm: None,
    checkpointing: None,
    interpolation: None,
  })
  .await
  .unwrap();

  let fs = query::filesystem::get_filesystem(fs.id.0.clone())
    .await
    .unwrap();
  assert_eq!(fs.unrotated_nodes, 1);
  let remainder =
    query::node::list_unrotated_nodes(&fs.id, &encryption_key.id)
      .await
      .unwrap();
  assert_eq!(remainder.len(), 1);
  assert_eq!(remainder[0].id.0, stray.id.0);

  // Archived nodes still count (and still list): nothing may keep
  // pinning the old key invisibly.
  query::node::delete_node(
    NodeId(stray.id.0.clone()),
    &stray.filesystem,
    None,
  )
  .await
  .unwrap();
  let fs = query::filesystem::get_filesystem(fs.id.0.clone())
    .await
    .unwrap();
  assert_eq!(fs.unrotated_nodes, 1);
  let remainder =
    query::node::list_unrotated_nodes(&fs.id, &encryption_key.id)
      .await
      .unwrap();
  assert_eq!(remainder.len(), 1);

  // Moving the straggler onto the filesystem key clears the flag.
  query::node::update_node_data_on(
    crate::db::pool(),
    remainder[0].id.clone(),
    encryption_key.id.clone(),
    encrypted_data("rotation-stray-rotated"),
    16,
  )
  .await
  .unwrap();
  let fs = query::filesystem::get_filesystem(fs.id.0.clone())
    .await
    .unwrap();
  assert_eq!(fs.unrotated_nodes, 0);
  assert!(
    query::node::list_unrotated_nodes(&fs.id, &encryption_key.id)
      .await
      .unwrap()
      .is_empty()
  );

  // Leave the archive empty for the suites that follow.
  query::node::restore_node(
    NodeId(stray.id.0.clone()),
    &stray.filesystem,
  )
  .await
  .unwrap();

  // ==== the chosen key must be usable: 409 / 503 ====

  // One check (usable_encryption_key) for every write about to use
  // a key, with one answer: 409 for a key archived or awaiting
  // initialization, 503 for one failing to load (its KMS / key
  // provider unreachable, a key file missing), the reason in the
  // message, and nothing written (a filesystem would otherwise
  // accept no file until its key is set again, a secret or file
  // be left without data).
  {
    use axum::http::StatusCode;
    use cicada_client::{
      api::write::{
        CreateEnvironment, CreateFilesystem, CreateNode,
        CreateSecret, RotateEncryptionKey, UninitializeEncryptionKey,
        UpdateEnvironment, UpdateFilesystem,
      },
      entities::{
        encryption_key::{EncryptionKeyId, EncryptionKeyKind},
        node::NodeKind,
        provider::ProviderKind,
      },
    };
    use mogh_resolver::Resolve as _;
    use query::provider as kp;

    let admin = write_args(
      user_client("fs-create-key-admin", true, Vec::new()).await,
    );
    let archived = seeded_memory_key("fs-create-archived", 72).await;
    ek::delete_encryption_key(archived.id.0.clone())
      .await
      .unwrap();
    // As the archive api does: the loaded key is evicted.
    crate::encryption::encryption_keys().remove(&archived.id.0);
    let uninitialized =
      ek::create_encryption_key(ek::CreateEncryptionKeyQuery {
        kind: EncryptionKeyKind::Memory,
        path: None,
        ..disk_key_query("fs-create-uninitialized")
      })
      .await
      .unwrap();
    // Its key file does not exist.
    let unloadable = disk_key("fs-create-unloadable").await;
    // An External key whose KMS cannot be reached: nothing listens
    // on its provider's endpoint any more.
    let closed = {
      let listener =
        std::net::TcpListener::bind("127.0.0.1:0").unwrap();
      listener.local_addr().unwrap().port()
    };
    let token = std::env::temp_dir().join(format!(
      "cicada-test-{}-unreachable-token",
      crate::db::sql::new_id()
    ));
    std::fs::write(&token, "test-token").unwrap();
    let unreachable_provider =
      kp::create_provider(kp::CreateProviderQuery {
        cache_ttl_secs: 120,
        poll_interval_secs: 300,
        id: crate::db::sql::new_id(),
        name: String::from("fs-create-unreachable"),
        kind: ProviderKind::Vault,
        endpoint: format!("http://127.0.0.1:{closed}"),
        auth_endpoint: None,
        kms_id: None,
        credential_id: None,
        token_path: Some(token.to_string_lossy().to_string()),
        certificate_path: None,
        certificate_key_path: None,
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
      })
      .await
      .unwrap();
    let unreachable =
      ek::create_encryption_key(ek::CreateEncryptionKeyQuery {
        kind: EncryptionKeyKind::External,
        path: None,
        key: Some(String::from(
          "secret/cicada/fs-create-unreachable",
        )),
        provider: Some(
          crate::db::sql::id_uuid(&unreachable_provider.id).unwrap(),
        ),
        ..disk_key_query("fs-create-unreachable")
      })
      .await
      .unwrap();
    let usable = seeded_memory_key("fs-create-usable", 73).await;
    // An environment and a filesystem on the usable key, for the
    // updates setting another one.
    let env =
      query::environment::create_environment(CreateEnvironment {
        checkpoint_retention: None,
        parent: None,
        name: String::from("env-usable-target"),
        description: String::new(),
        encryption_key: Some(usable.id.clone()),
      })
      .await
      .unwrap();
    let fs = keyed_filesystem("fs-usable-target", &usable.id).await;
    let unknown = EncryptionKeyId::from_u128(7);
    // A client's id is a string up to the body limit.
    let malformed = EncryptionKeyId("x".repeat(64 << 10));
    fn refused<T>(
      result: mogh_error::Result<T>,
      status: StatusCode,
      what: &str,
    ) {
      let Err(err) = result else {
        panic!("{what} must be refused");
      };
      assert_eq!(err.status, status, "{what}: {:#}", err.error);
      assert!(
        format!("{:#}", err.error)
          .contains("Encryption key is not usable"),
        "{what}: {:#}",
        err.error
      );
    }
    for (label, key, status) in [
      ("archived", &archived.id, StatusCode::CONFLICT),
      ("uninitialized", &uninitialized.id, StatusCode::CONFLICT),
      (
        "unloadable",
        &unloadable.id,
        StatusCode::SERVICE_UNAVAILABLE,
      ),
      (
        "unreachable",
        &unreachable.id,
        StatusCode::SERVICE_UNAVAILABLE,
      ),
      ("unknown", &unknown, StatusCode::BAD_REQUEST),
      ("malformed", &malformed, StatusCode::BAD_REQUEST),
    ] {
      // A key that does not exist leaves the key map as it was:
      // nothing (a load lock, a removal count) stays behind for an
      // id a client named.
      let entries = crate::encryption::encryption_keys().entries();
      let name = format!("fs-create-{label}");
      refused(
        CreateFilesystem {
          encryption_key: Some(key.clone()),
          ..filesystem_body(&name)
        }
        .resolve(&admin)
        .await,
        status,
        &format!("CreateFilesystem on the {label} key"),
      );
      assert_eq!(
        query::filesystem::get_filesystem(name)
          .await
          .unwrap_err()
          .status,
        StatusCode::NOT_FOUND,
        "{label}: nothing is created"
      );
      refused(
        CreateEnvironment {
          checkpoint_retention: None,
          parent: None,
          name: format!("env-create-{label}"),
          description: String::new(),
          encryption_key: Some(key.clone()),
        }
        .resolve(&admin)
        .await,
        status,
        &format!("CreateEnvironment on the {label} key"),
      );
      refused(
        UpdateEnvironment {
          checkpoint_retention: None,
          clear_checkpoint_retention: None,
          id: env.id.clone(),
          name: None,
          parent: None,
          description: None,
          encryption_key: Some(key.clone()),
        }
        .resolve(&admin)
        .await,
        status,
        &format!("UpdateEnvironment onto the {label} key"),
      );
      refused(
        UpdateFilesystem {
          checkpoint_retention: None,
          clear_checkpoint_retention: None,
          id: fs.id.clone(),
          name: None,
          checkpointing: None,
          interpolation: None,
          encryption_key: Some(key.clone()),
          provider: None,
          repo: None,
          git_ref: None,
          subpath: None,
          clear_source: None,
          source_environments: None,
        }
        .resolve(&admin)
        .await,
        status,
        &format!("UpdateFilesystem onto the {label} key"),
      );
      // A rotation's target, once it exists and is active.
      if !matches!(label, "archived" | "unknown" | "malformed") {
        refused(
          RotateEncryptionKey {
            from: usable.id.clone(),
            to: key.clone(),
          }
          .resolve(&admin)
          .await,
          status,
          &format!("RotateEncryptionKey onto the {label} key"),
        );
      }
      if matches!(label, "unknown" | "malformed") {
        // Nor does unloading it: 404 for an id naming no key, 400
        // for a malformed one, not `removed: false`.
        let err = UninitializeEncryptionKey { id: key.clone() }
          .resolve(&admin)
          .await
          .unwrap_err();
        let expected = if label == "unknown" {
          StatusCode::NOT_FOUND
        } else {
          StatusCode::BAD_REQUEST
        };
        assert_eq!(err.status, expected, "{label}");
        let keys = crate::encryption::encryption_keys();
        assert_eq!(keys.entries(), entries, "{label}");
        assert!(!keys.tracks(&key.0), "{label}");
      }
    }
    // Nothing moved off the usable key.
    assert_eq!(
      query::environment::get_environment(&env.id.0)
        .await
        .unwrap()
        .encryption_key
        .map(|key| key.0),
      Some(usable.id.0.clone())
    );
    // A secret or a file encrypting under its container's key: the
    // same answers, nothing created.
    let cold = seeded_memory_key("fs-create-cold", 74).await;
    for (label, key, status) in [
      ("cold", &cold.id, StatusCode::CONFLICT),
      (
        "unreachable",
        &unreachable.id,
        StatusCode::SERVICE_UNAVAILABLE,
      ),
    ] {
      let env =
        query::environment::create_environment(CreateEnvironment {
          checkpoint_retention: None,
          parent: None,
          name: format!("env-data-{label}"),
          description: String::new(),
          encryption_key: Some(key.clone()),
        })
        .await
        .unwrap();
      let fs =
        keyed_filesystem(&format!("fs-data-{label}"), key).await;
      // Loaded until here: then it awaits initialization again.
      crate::encryption::encryption_keys().remove(&cold.id.0);
      refused(
        CreateSecret {
          checkpoint_retention: None,
          name: String::from("SECRET"),
          environment: env.id.clone(),
          description: String::new(),
          data: Some(String::from("value")),
          checkpoint_name: None,
          checkpoint_description: None,
        }
        .resolve(&admin)
        .await,
        status,
        &format!("CreateSecret under the {label} key"),
      );
      refused(
        CreateNode {
          filesystem: fs.id.clone(),
          parent: 1,
          name: String::from("file.txt"),
          kind: NodeKind::File,
          data: Some(String::from("contents")),
          ..Default::default()
        }
        .resolve(&admin)
        .await,
        status,
        &format!("CreateNode under the {label} key"),
      );
      assert!(
        query::node::list_filesystem_nodes(&fs.id)
          .await
          .unwrap()
          .iter()
          .all(|node| node.name != "file.txt"),
        "{label}: no file is created"
      );
      purge_fs(&fs.id).await;
      purge_env(&env.id).await;
    }
    // A usable key creates the filesystem on it.
    let created = CreateFilesystem {
      encryption_key: Some(usable.id.clone()),
      ..filesystem_body("fs-create-usable")
    }
    .resolve(&admin)
    .await
    .unwrap();
    assert_eq!(
      created.encryption_key.as_ref().map(|key| key.0.as_str()),
      Some(usable.id.0.as_str())
    );

    purge_fs(&created.id).await;
    purge_fs(&fs.id).await;
    purge_env(&env.id).await;
    // Already archived: one more delete purges it.
    ek::delete_encryption_key(archived.id.0.clone())
      .await
      .unwrap();
    for key in [
      &uninitialized.id,
      &unloadable.id,
      &unreachable.id,
      &usable.id,
      &cold.id,
    ] {
      purge_key(key).await;
    }
    for _ in 0..2 {
      kp::delete_provider(unreachable_provider.id.0.clone())
        .await
        .unwrap();
    }
    std::fs::remove_file(token).unwrap();
  }
}

/// Initialize / Uninitialize: a Memory key created through the
/// api is initialized at once and hands back its material once;
/// uninitializing drops it from the process (idempotent, reported
/// through `removed`); re-initializing verifies the submitted key
/// against the stored verification before accepting it; kinds
/// that don't track initialization and archived keys refuse. Both
/// are admin only.
pub(super) async fn key_initialization_suite() {
  use axum::http::StatusCode;
  use cicada_client::{
    api::write::{
      CreateEncryptionKey, InitializeEncryptionKey,
      UninitializeEncryptionKey,
    },
    entities::encryption_key::{EncryptionKeyId, EncryptionKeyKind},
  };
  use mogh_encryption::BASE64URL;
  use mogh_resolver::Resolve as _;

  use crate::encryption::encryption_keys;

  let admin =
    write_args(user_client("init-admin", true, Vec::new()).await);
  let user =
    write_args(user_client("init-user", false, Vec::new()).await);

  let created = CreateEncryptionKey {
    kms: false,
    cipher: None,
    name: String::from("init-memory"),
    kind: EncryptionKeyKind::Memory,
    key: None,
    path: None,
    provider: None,
    key_id: None,
    default: false,
    app: false,
    parts: Vec::new(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  let material =
    created.key.clone().expect("the create hands back the key");
  assert!(encryption_keys().contains(&created.id.0));

  let err = UninitializeEncryptionKey {
    id: created.id.clone(),
  }
  .resolve(&user)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  assert!(encryption_keys().contains(&created.id.0));
  let res = UninitializeEncryptionKey {
    id: created.id.clone(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert!(res.removed);
  assert!(!encryption_keys().contains(&created.id.0));
  let res = UninitializeEncryptionKey {
    id: created.id.clone(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert!(!res.removed);

  // The wrong key fails verification and is not installed.
  let err = InitializeEncryptionKey {
    id: created.id.clone(),
    key: BASE64URL.encode(&[7u8; 32]),
  }
  .resolve(&admin)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  assert!(!encryption_keys().contains(&created.id.0));
  let err = InitializeEncryptionKey {
    id: created.id.clone(),
    key: material.clone(),
  }
  .resolve(&user)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  // The material as handed out is padded base64url; the unpadded
  // form other tools produce is accepted as well.
  assert!(material.ends_with('='));
  InitializeEncryptionKey {
    id: created.id.clone(),
    key: material.trim_end_matches('=').to_string(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert!(encryption_keys().contains(&created.id.0));
  // A key supplied at creation likewise, while material of the
  // wrong length is refused naming what is expected.
  let supplied = CreateEncryptionKey {
    kms: false,
    cipher: None,
    name: String::from("init-supplied"),
    kind: EncryptionKeyKind::Database,
    key: Some(
      BASE64URL
        .encode(&[9u8; 32])
        .trim_end_matches('=')
        .to_string(),
    ),
    path: None,
    provider: None,
    key_id: None,
    default: false,
    app: false,
    parts: Vec::new(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(
    supplied.key.as_deref(),
    Some(BASE64URL.encode(&[9u8; 32]).as_str())
  );
  let err = CreateEncryptionKey {
    kms: false,
    cipher: None,
    name: String::from("init-short"),
    kind: EncryptionKeyKind::Database,
    key: Some(BASE64URL.encode(&[9u8; 16])),
    path: None,
    provider: None,
    key_id: None,
    default: false,
    app: false,
    parts: Vec::new(),
  }
  .resolve(&admin)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  assert!(
    format!("{:#}", err.error).contains("Expected a 32 byte key"),
    "{:#}",
    err.error
  );

  // Ids decode case-insensitively, and the key map is keyed by the
  // decoded id: a key loaded under an upper-case spelling of its id
  // (a client's, through any write loading the key it names) is
  // one entry, the one Uninitialize removes under either spelling,
  // no copy of the material left behind under the alias.
  let upper = EncryptionKeyId(format!(
    "enckey_{}",
    supplied
      .id
      .0
      .strip_prefix("enckey_")
      .unwrap()
      .to_uppercase()
  ));
  assert_ne!(upper.0, supplied.id.0);
  for (loaded_as, removed_as) in
    [(&upper, &supplied.id), (&supplied.id, &upper)]
  {
    encryption_keys().remove(&supplied.id.0);
    encryption_keys().get_or_insert(&loaded_as.0).await.unwrap();
    assert!(encryption_keys().contains(&supplied.id.0));
    assert!(encryption_keys().contains(&upper.0));
    // The other spelling is served from the same entry.
    let entries = encryption_keys().entries();
    for spelling in [&upper, &supplied.id] {
      encryption_keys().get_or_insert(&spelling.0).await.unwrap();
    }
    assert_eq!(encryption_keys().entries(), entries);
    let res = UninitializeEncryptionKey {
      id: removed_as.clone(),
    }
    .resolve(&admin)
    .await
    .unwrap();
    assert!(res.removed);
    assert!(!encryption_keys().contains(&supplied.id.0));
    assert!(!encryption_keys().contains(&upper.0));
  }
  purge_key(&supplied.id).await;

  // A Disk key is loaded from its file, never initialized by hand;
  // an archived key refuses too.
  let disk = disk_key("init-disk").await;
  let err = InitializeEncryptionKey {
    id: disk.id.clone(),
    key: material.clone(),
  }
  .resolve(&admin)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  query::encryption_key::delete_encryption_key(created.id.0.clone())
    .await
    .unwrap();
  let err = InitializeEncryptionKey {
    id: created.id.clone(),
    key: material,
  }
  .resolve(&admin)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);

  query::encryption_key::delete_encryption_key(created.id.0.clone())
    .await
    .unwrap();
  encryption_keys().remove(&created.id.0);
  purge_key(&disk.id).await;
}

/// DeleteEncryptionKey / BatchDeleteEncryptionKeys: the in-use
/// check and the archive share one transaction with the key rows
/// locked, so a key something active references is refused (400)
/// — the batch as a whole, leaving every key in it untouched — an
/// unknown id is 404, and a free key archives. Archived items do
/// not count, but pin the archived key until restored or purged
/// ([archived_references]).
///
/// UpdateEncryptionKey `path` verifies the new key file the way
/// create verifies an existing one: it must parse and hold this
/// key's material, or the key would stop loading at the next
/// restart.
pub(super) async fn encryption_key_delete_suite() {
  use axum::http::StatusCode;
  use cicada_client::{
    api::write::{
      BatchDeleteEncryptionKeys, CreateEncryptionKey,
      DeleteEncryptionKey, UpdateEncryptionKey,
    },
    entities::{
      encryption_key::{EncryptionKeyId, EncryptionKeyKind},
      typeid::encode,
    },
  };
  use mogh_resolver::Resolve as _;

  use crate::db::sql::new_id;
  use crate::encryption::encryption_keys;

  let manager =
    write_args(manager_client("delete-key-manager").await);

  let used = disk_key("delete-used").await;
  let free = disk_key("delete-free").await;
  let secret = query::secret::create_secret_without_data(
    query::secret::CreateSecretQuery {
      checkpoint_retention: None,
      name: String::from("delete-key-secret"),
      environment: environment("base").await,
      description: String::new(),
    },
  )
  .await
  .unwrap();
  query::secret::update_secret_data(
    secret.id.clone(),
    used.id.clone(),
    encrypted_data("delete-key"),
  )
  .await
  .unwrap();

  // The referenced key is refused, and so is the whole batch that
  // names it: the free key next to it stays active.
  let err = DeleteEncryptionKey {
    id: used.id.clone(),
  }
  .resolve(&manager)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  assert!(
    format!("{:#}", err.error).contains("still in use"),
    "{:#}",
    err.error
  );
  let err = BatchDeleteEncryptionKeys {
    ids: vec![free.id.clone(), used.id.clone()],
  }
  .resolve(&manager)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  for id in [&used.id, &free.id] {
    assert!(
      query::encryption_key::get_encryption_key(&id.0)
        .await
        .unwrap()
        .archived
        .is_none(),
      "a refused batch archives nothing",
    );
  }

  // An unknown (but well formed) id is a 404, not a silent no-op.
  let err = DeleteEncryptionKey {
    id: EncryptionKeyId(encode("enckey", new_id().as_u128())),
  }
  .resolve(&manager)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::NOT_FOUND);

  // Once nothing references it, the key archives — and the second
  // delete purges it.
  query::secret::delete_secret(secret.id.0.clone())
    .await
    .unwrap();
  query::secret::delete_secret(secret.id.0.clone())
    .await
    .unwrap();
  let archived = DeleteEncryptionKey {
    id: used.id.clone(),
  }
  .resolve(&manager)
  .await
  .unwrap();
  assert!(archived.archived.is_some());
  DeleteEncryptionKey {
    id: used.id.clone(),
  }
  .resolve(&manager)
  .await
  .unwrap();
  // The batch takes the same route: archive, then purge.
  for _ in 0..2 {
    BatchDeleteEncryptionKeys {
      ids: vec![free.id.clone()],
    }
    .resolve(&manager)
    .await
    .unwrap();
  }
  assert_eq!(
    query::encryption_key::get_encryption_key(&free.id.0)
      .await
      .unwrap_err()
      .status,
    StatusCode::NOT_FOUND,
  );

  // A Disk key pointed at another file: the file must exist, parse
  // and hold this key's material.
  let dir = std::env::temp_dir();
  let path = |what: &str| {
    dir
      .join(format!("cicada-test-{}-{what}.key", new_id()))
      .to_string_lossy()
      .to_string()
  };
  let (key_file, other_file, missing) =
    (path("key"), path("other"), path("missing"));
  // A Disk key's path is a file on the Core host, which the create
  // reads (adopting and returning the key it holds) or creates: an
  // admin's (403 for a manager, before the file is touched).
  let admin = write_args(admin_client("delete-key-admin").await);
  let disk_create = |name: &str, path: &str| CreateEncryptionKey {
    kms: false,
    cipher: None,
    name: String::from(name),
    kind: EncryptionKeyKind::Disk,
    key: None,
    path: Some(String::from(path)),
    provider: None,
    key_id: None,
    default: false,
    app: false,
    parts: Vec::new(),
  };
  let err = disk_create("delete-key-disk-refused", &key_file)
    .resolve(&manager)
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN, "{:#}", err.error);
  assert!(
    !std::path::Path::new(&key_file).exists(),
    "the refused create wrote no key file"
  );
  let created = CreateEncryptionKey {
    kms: false,
    cipher: None,
    name: String::from("delete-key-disk"),
    kind: EncryptionKeyKind::Disk,
    key: None,
    path: Some(key_file.clone()),
    provider: None,
    key_id: None,
    default: false,
    app: false,
    parts: Vec::new(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  let material =
    created.key.clone().expect("the create hands back the key");
  // Another key's material at the new path is refused...
  let other = CreateEncryptionKey {
    kms: false,
    cipher: None,
    name: String::from("delete-key-disk-other"),
    kind: EncryptionKeyKind::Disk,
    key: None,
    path: Some(other_file.clone()),
    provider: None,
    key_id: None,
    default: false,
    app: false,
    parts: Vec::new(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  let update = |path: &str| UpdateEncryptionKey {
    kms: None,
    id: created.id.clone(),
    name: None,
    path: Some(String::from(path)),
    provider: None,
    cipher: None,
    default: None,
    app: None,
    parts: None,
  };
  // A manager can't point the key at another file (403 before
  // the file is read), but re-sending the key's own path, or leaving
  // it out, changes nothing and stays open.
  let err = update(&other_file).resolve(&manager).await.unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN, "{:#}", err.error);
  update(&key_file).resolve(&manager).await.unwrap();
  // An admin may point the key elsewhere, but not at another
  // key's file: no two keys share one (409).
  let err = update(&other_file).resolve(&admin).await.unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT, "{:#}", err.error);
  // A path with no file at all is refused too (400).
  let err = update(&missing).resolve(&admin).await.unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  assert_eq!(
    query::encryption_key::get_encryption_key(&created.id.0)
      .await
      .unwrap()
      .path
      .as_deref(),
    Some(key_file.as_str()),
    "a refused path update leaves the key on its file",
  );
  // A copy of the key's own file is accepted.
  let copy = path("copy");
  tokio::fs::write(&copy, material.as_bytes()).await.unwrap();
  let updated = update(&copy).resolve(&admin).await.unwrap();
  assert_eq!(updated.path.as_deref(), Some(copy.as_str()));

  for key in [&created.id, &other.id] {
    encryption_keys().remove(&key.0);
    purge_key(key).await;
  }
  for file in [key_file, other_file, copy] {
    let _ = tokio::fs::remove_file(file).await;
  }

  archived_references(&admin).await;
}

/// Only active items keep a key from archiving: items archived
/// under it (a `tofu destroy` of everything encrypted with it)
/// keep referencing it without holding its archive back — but a
/// checkpoint of an active file still does. Restoring any of those
/// items while the key sits archived is a 409 on every restore
/// path (filesystems, nodes with their subtree and checkpoints,
/// environments, secrets, the three provider families, and the
/// batches, which roll back whole), with nothing written. Purging
/// the key is refused (400) while the archived items still pin it;
/// once the key is restored, they restore too.
async fn archived_references(admin: &crate::api::write::WriteArgs) {
  use axum::http::StatusCode;
  use cicada_client::{
    api::{
      read::GetSecret,
      write::{
        BatchRestoreSecrets, CreateEnvironment, DeleteEncryptionKey,
        RestoreEncryptionKey, RestoreNode,
      },
    },
    entities::provider::ProviderKind,
  };
  use mogh_resolver::Resolve as _;

  use crate::db::query::{
    encryption_key as ek, provider as fp, provider as kp,
    provider as sp,
  };
  use crate::db::sql::{id_uuid, new_id};

  let key = seeded_memory_key("ar-key", 73).await;
  let key_uuid = Some(id_uuid(&key.id).unwrap());
  let other = disk_key("ar-other-key").await;

  // Everything that can hold the key: a filesystem defaulting to
  // it, a file holding data under it, a folder whose child does,
  // a file on another key with a checkpoint under it, an
  // environment and a secret (with a checkpoint) on it, and the
  // credentials of a secret, filesystem and key provider.
  let fs = keyed_filesystem("ar-fs", &key.id).await;
  let other_fs = keyed_filesystem("ar-other-fs", &other.id).await;
  let file = node(&fs.id, 1, "ar.txt", NodeKind::File).await;
  let dir = node(&fs.id, 1, "ar-dir", NodeKind::Folder).await;
  let child =
    node(&fs.id, dir.inode, "ar-child.txt", NodeKind::File).await;
  let stray =
    node(&other_fs.id, 1, "ar-stray.txt", NodeKind::File).await;
  for (file, key) in
    [(&file, &key.id), (&child, &key.id), (&stray, &other.id)]
  {
    query::node::update_node_data_on(
      crate::db::pool(),
      file.id.clone(),
      key.clone(),
      encrypted_data("ar-node"),
      0,
    )
    .await
    .unwrap();
  }
  query::checkpoint::create_checkpoint_on(
    &mut crate::db::pool().acquire().await.unwrap(),
    query::checkpoint::CreateCheckpointQuery {
      id: checkpoint_id(),
      target: CheckpointTarget::Node(stray.id.clone()),
      name: None,
      description: None,
      encryption_key: key.id.clone(),
      data: encrypted_data("ar-stray-checkpoint"),
    },
  )
  .await
  .unwrap();
  let env =
    query::environment::create_environment(CreateEnvironment {
      checkpoint_retention: None,
      parent: None,
      name: String::from("ar-env"),
      description: String::new(),
      encryption_key: Some(key.id.clone()),
    })
    .await
    .unwrap();
  let secret = query::secret::create_secret_without_data(
    query::secret::CreateSecretQuery {
      checkpoint_retention: None,
      name: String::from("ar-secret"),
      environment: env.id.clone(),
      description: String::new(),
    },
  )
  .await
  .unwrap();
  query::secret::update_secret_data(
    secret.id.clone(),
    key.id.clone(),
    encrypted_data("ar-secret"),
  )
  .await
  .unwrap();
  query::checkpoint::create_checkpoint_on(
    &mut crate::db::pool().acquire().await.unwrap(),
    query::checkpoint::CreateCheckpointQuery {
      id: checkpoint_id(),
      target: CheckpointTarget::Secret(secret.id.clone()),
      name: None,
      description: None,
      encryption_key: key.id.clone(),
      data: encrypted_data("ar-secret-checkpoint"),
    },
  )
  .await
  .unwrap();
  let secret_provider =
    sp::create_provider(sp::CreateProviderQuery {
      kms_id: None,
      certificate_path: None,
      certificate_key_path: None,
      poll_interval_secs: 300,
      id: new_id(),
      name: String::from("ar-sp"),
      kind: ProviderKind::Vault,
      endpoint: String::from("https://vault.example.com:8200"),
      auth_endpoint: None,
      credential_id: None,
      token_path: None,
      encryption_key: key_uuid,
      credential: Some(encrypted_data("ar-sp")),
      cache_ttl_secs: 120,
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      jwt_path: None,
    })
    .await
    .unwrap();
  let filesystem_provider =
    fp::create_provider(fp::CreateProviderQuery {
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
      id: new_id(),
      name: String::from("ar-fp"),
      kind: ProviderKind::Git,
      endpoint: String::from("https://git.example.com"),
      poll_interval_secs: 60,
      token_path: None,
      encryption_key: key_uuid,
      credential: Some(encrypted_data("ar-fp")),
      jwt_path: None,
    })
    .await
    .unwrap();
  let key_provider = kp::create_provider(kp::CreateProviderQuery {
    cache_ttl_secs: 120,
    poll_interval_secs: 300,
    id: new_id(),
    name: String::from("ar-kp"),
    kind: ProviderKind::Vault,
    endpoint: String::from("https://vault.example.com:8200"),
    auth_endpoint: None,
    kms_id: None,
    credential_id: None,
    token_path: None,
    certificate_path: None,
    certificate_key_path: None,
    encryption_key: key_uuid,
    credential: Some(encrypted_data("ar-kp")),
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    jwt_path: None,
  })
  .await
  .unwrap();

  let delete_key = async || {
    DeleteEncryptionKey { id: key.id.clone() }
      .resolve(admin)
      .await
  };
  let key_archived = async || {
    ek::get_encryption_key(&key.id.0)
      .await
      .unwrap()
      .archived
      .is_some()
  };

  // Archive every item (the order a destroy would), except the
  // file on the other key: its checkpoint under the key still
  // holds the archive back.
  query::node::delete_node(file.id.clone(), &file.filesystem, None)
    .await
    .unwrap();
  query::node::delete_node(dir.id.clone(), &dir.filesystem, None)
    .await
    .unwrap();
  query::filesystem::delete_filesystem(fs.id.clone())
    .await
    .unwrap();
  query::secret::delete_secret(secret.id.0.clone())
    .await
    .unwrap();
  query::environment::delete_environment(env.id.clone())
    .await
    .unwrap();
  sp::delete_provider(secret_provider.id.0.clone())
    .await
    .unwrap();
  fp::delete_provider(filesystem_provider.id.0.clone())
    .await
    .unwrap();
  kp::delete_provider(key_provider.id.0.clone())
    .await
    .unwrap();
  assert!(
    ek::encryption_key_in_use(crate::db::pool(), &key.id)
      .await
      .unwrap()
  );
  let err = delete_key().await.unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  assert!(format!("{:#}", err.error).contains("still in use"));
  assert!(!key_archived().await);

  // Archiving that file too frees the key: it archives, though
  // every archived item still references it.
  query::node::delete_node(stray.id.clone(), &stray.filesystem, None)
    .await
    .unwrap();
  assert!(
    !ek::encryption_key_in_use(crate::db::pool(), &key.id)
      .await
      .unwrap()
  );
  let archived = delete_key().await.unwrap();
  assert!(archived.archived.is_some());

  // No item comes back under the archived key: 409, and nothing
  // restored.
  let refused = |err: mogh_error::Error, what: &str| {
    assert_eq!(err.status, StatusCode::CONFLICT, "{what}");
    assert!(
      format!("{:#}", err.error).contains(
        "Encryption key 'ar-key' is archived. Restore the encryption key first."
      ),
      "{what}: {:#}",
      err.error
    );
  };
  // Reading an archived item's contents meanwhile is a 409 too
  // (the key is not loaded while archived), not a 500.
  refused(
    GetSecret {
      id: secret.id.clone(),
    }
    .resolve(&super::read_args(admin.client.clone()))
    .await
    .unwrap_err(),
    "secret read",
  );
  refused(
    query::filesystem::restore_filesystem(fs.id.clone())
      .await
      .unwrap_err(),
    "filesystem",
  );
  // The node's own key, a descendant's, and a checkpoint's: the
  // folder holds no key itself, the stray file is on the other
  // (active) key.
  for (node, what) in [
    (&file, "file"),
    (&dir, "folder with a child on the key"),
    (&stray, "file with a checkpoint on the key"),
  ] {
    refused(
      RestoreNode {
        id: node.id.clone(),
        interpolated: false,
        environments: Vec::new(),
      }
      .resolve(admin)
      .await
      .unwrap_err(),
      what,
    );
  }
  refused(
    query::environment::restore_environment(env.id.clone())
      .await
      .unwrap_err(),
    "environment",
  );
  refused(
    query::secret::restore_secret(secret.id.clone())
      .await
      .unwrap_err(),
    "secret",
  );
  refused(
    sp::restore_provider(secret_provider.id.clone())
      .await
      .unwrap_err(),
    "secret provider",
  );
  refused(
    fp::restore_provider(filesystem_provider.id.clone())
      .await
      .unwrap_err(),
    "filesystem provider",
  );
  refused(
    kp::restore_provider(key_provider.id.clone())
      .await
      .unwrap_err(),
    "key provider",
  );
  // A batch rolls back whole: the free secret next to the refused
  // one stays archived too.
  let free = query::secret::create_secret_without_data(
    query::secret::CreateSecretQuery {
      checkpoint_retention: None,
      name: String::from("ar-free-secret"),
      environment: environment("base").await,
      description: String::new(),
    },
  )
  .await
  .unwrap();
  query::secret::delete_secret(free.id.0.clone())
    .await
    .unwrap();
  refused(
    BatchRestoreSecrets {
      ids: vec![free.id.clone(), secret.id.clone()],
    }
    .resolve(admin)
    .await
    .unwrap_err(),
    "secret batch",
  );
  for id in [&free.id, &secret.id] {
    assert!(
      query::secret::get_secret(&id.0)
        .await
        .unwrap()
        .archived
        .is_some()
    );
  }
  for id in [&file.id, &dir.id, &child.id, &stray.id] {
    assert!(
      query::node::get_node(&id.0)
        .await
        .unwrap()
        .archived
        .is_some()
    );
  }

  // Purging the key is refused while archived items pin it: the
  // foreign key restriction, a 400 through the central mapping.
  let err = delete_key().await.unwrap_err();
  let err = crate::db::sql::conflict_on_unique_violation(err);
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  assert!(
    format!("{:#}", err.error).contains("still referenced"),
    "{:#}",
    err.error
  );
  assert!(key_archived().await);

  // Restore the key first, then everything restores.
  RestoreEncryptionKey { id: key.id.clone() }
    .resolve(admin)
    .await
    .unwrap();
  query::filesystem::restore_filesystem(fs.id.clone())
    .await
    .unwrap();
  for node in [&file, &dir, &stray] {
    query::node::restore_node(node.id.clone(), &node.filesystem)
      .await
      .unwrap();
  }
  assert!(
    query::node::get_node(&child.id.0)
      .await
      .unwrap()
      .archived
      .is_none()
  );
  query::environment::restore_environment(env.id.clone())
    .await
    .unwrap();
  BatchRestoreSecrets {
    ids: vec![free.id.clone(), secret.id.clone()],
  }
  .resolve(admin)
  .await
  .unwrap();
  sp::restore_provider(secret_provider.id.clone())
    .await
    .unwrap();
  fp::restore_provider(filesystem_provider.id.clone())
    .await
    .unwrap();
  kp::restore_provider(key_provider.id.clone()).await.unwrap();

  // Cleanup: everything purged, then the keys.
  for _ in 0..2 {
    sp::delete_provider(secret_provider.id.0.clone())
      .await
      .unwrap();
    fp::delete_provider(filesystem_provider.id.0.clone())
      .await
      .unwrap();
    kp::delete_provider(key_provider.id.0.clone())
      .await
      .unwrap();
    query::secret::delete_secret(free.id.0.clone())
      .await
      .unwrap();
  }
  purge_env(&env.id).await;
  purge_fs(&fs.id).await;
  purge_fs(&other_fs.id).await;
  purge_key(&key.id).await;
  purge_key(&other.id).await;
}

/// External keys on a Vault provider are created only where
/// nothing else lives: a location holding a key is adopted, a
/// secret without a `key` field is refused (409) and left as it
/// is, and the write is create-only (KV v2 check-and-set), so of
/// two creates racing for one location the second adopts the
/// first's key instead of replacing it. A location whose current
/// version is deleted is refused too, never written over.
pub(super) async fn vault_key_create_suite() {
  use cicada_client::{
    api::write::CreateEncryptionKey,
    entities::{
      encryption_key::EncryptionKeyKind, provider::ProviderKind,
    },
  };
  use mogh_error::StatusCode;
  use mogh_resolver::Resolve as _;
  use query::{encryption_key as ek, provider as kp};
  use serde_json::json;

  let vault = super::vault_mock::MockVault::start().await;
  let token = std::env::temp_dir().join(format!(
    "cicada-test-{}-vault-token",
    crate::db::sql::new_id()
  ));
  std::fs::write(&token, "test-token").unwrap();
  let provider = kp::create_provider(kp::CreateProviderQuery {
    cache_ttl_secs: 120,
    poll_interval_secs: 300,
    id: crate::db::sql::new_id(),
    name: String::from("vkc-vault"),
    kind: ProviderKind::Vault,
    endpoint: vault.endpoint(),
    auth_endpoint: None,
    kms_id: None,
    credential_id: None,
    token_path: Some(token.to_string_lossy().to_string()),
    certificate_path: None,
    certificate_key_path: None,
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
  })
  .await
  .unwrap();
  let manager = write_args(manager_client("vkc-manager").await);
  // Adopting a location's key returns its material: an admin's.
  let admin = write_args(admin_client("vkc-admin").await);
  fn adoption_refused<T: std::fmt::Debug>(
    result: mogh_error::Result<T>,
    what: &str,
  ) {
    let e = result.expect_err(what);
    assert_eq!(e.status, StatusCode::FORBIDDEN, "{what}");
    assert!(
      format!("{:#}", e.error).contains(
        "Only an admin can create a key on a Vault location that \
        already holds a key"
      ),
      "{what}: {:#}",
      e.error
    );
  }
  let create = |name: &str, path: &str, key: Option<String>| {
    CreateEncryptionKey {
      name: String::from(name),
      kind: EncryptionKeyKind::External,
      key,
      path: Some(String::from(path)),
      provider: Some(provider.id.clone()),
      key_id: None,
      default: false,
      app: false,
      kms: false,
      cipher: None,
      parts: Vec::new(),
    }
  };

  // A fresh location: the key is written there, create-only.
  let fresh = create("vkc-fresh", "secret/vkc/fresh", None)
    .resolve(&manager)
    .await
    .unwrap();
  let writes = vault.writes();
  assert_eq!(writes.len(), 1);
  assert_eq!(writes[0].0, "secret/vkc/fresh");
  assert_eq!(writes[0].1.pointer("/options/cas"), Some(&json!(0)));
  assert_eq!(
    vault.get("secret/vkc/fresh"),
    Some(json!({ "key": fresh.key.as_deref().unwrap() }))
  );

  // A location holding a key: adopted by an admin, nothing
  // written. A manager gets 403 and no key (nor material),
  // also with the key itself provided.
  adoption_refused(
    create("vkc-adopted", "secret/vkc/fresh", None)
      .resolve(&manager)
      .await,
    "a manager adopting a location's key",
  );
  adoption_refused(
    create("vkc-adopted", "secret/vkc/fresh", fresh.key.clone())
      .resolve(&manager)
      .await,
    "a manager adopting a location's key it provides",
  );
  assert!(ek::find_encryption_key("vkc-adopted").await.is_err());
  let adopted = create("vkc-adopted", "secret/vkc/fresh", None)
    .resolve(&admin)
    .await
    .unwrap();
  assert_eq!(adopted.key, fresh.key);
  assert_eq!(vault.writes().len(), 1);

  // A secret without a `key` field: refused, and left as it is.
  vault.put("secret/vkc/foreign", json!({ "foo": "bar" }));
  let refused = create("vkc-foreign", "secret/vkc/foreign", None)
    .resolve(&manager)
    .await
    .expect_err("a secret without a key field");
  assert_eq!(
    refused.status,
    StatusCode::CONFLICT,
    "{:#}",
    refused.error
  );
  assert_eq!(
    vault.get("secret/vkc/foreign"),
    Some(json!({ "foo": "bar" }))
  );
  assert_eq!(vault.writes().len(), 1);
  assert!(ek::find_encryption_key("vkc-foreign").await.is_err());

  // Another create's key lands between the read and the write: the
  // write is refused, and the key adopts the winner's material
  // instead of replacing it, so both keys hold what Vault holds.
  // An adoption all the same: a manager's create gets 403.
  let winner = mogh_encryption::Key::generate().to_base64url();
  vault
    .race("secret/vkc/race-admin", json!({ "key": winner.as_str() }));
  adoption_refused(
    create("vkc-raced", "secret/vkc/race-admin", None)
      .resolve(&manager)
      .await,
    "a manager's create losing the race",
  );
  assert!(ek::find_encryption_key("vkc-raced").await.is_err());
  vault.race("secret/vkc/race", json!({ "key": winner.as_str() }));
  let raced = create("vkc-raced", "secret/vkc/race", None)
    .resolve(&admin)
    .await
    .unwrap();
  assert_eq!(raced.key.as_deref(), Some(winner.as_str()));
  assert_eq!(
    vault.get("secret/vkc/race"),
    Some(json!({ "key": winner.as_str() }))
  );
  // It loads (and verifies) from Vault.
  crate::encryption::encryption_keys().remove(&raced.id.0);
  crate::encryption::encryption_keys()
    .get_or_insert(&raced.id.0)
    .await
    .unwrap();
  // A provided key losing such a race is refused like any key
  // differing from the location's.
  vault.race(
    "secret/vkc/race-provided",
    json!({ "key": winner.as_str() }),
  );
  let provided = mogh_encryption::Key::generate().to_base64url();
  let refused = create(
    "vkc-race-provided",
    "secret/vkc/race-provided",
    Some(provided.to_string()),
  )
  .resolve(&admin)
  .await
  .expect_err("a provided key losing the race");
  assert_eq!(refused.status, StatusCode::BAD_REQUEST);
  assert_eq!(
    vault.get("secret/vkc/race-provided"),
    Some(json!({ "key": winner.as_str() }))
  );

  // A location escaping its mount: refused before Vault is asked,
  // the message naming the whole rule (a mapping's path's).
  let writes = vault.writes().len();
  for path in [
    "secret/../sys/policy",
    "secret//vkc",
    "secret/./vkc",
    "secret\\vkc",
    "secret/v\tkc",
  ] {
    let refused = create("vkc-escape", path, None)
      .resolve(&manager)
      .await
      .expect_err("a path escaping its mount");
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{path:?}");
    let message = format!("{:#}", refused.error);
    assert!(
      message.ends_with("'%', '?', '#', '\\' or control characters"),
      "{message}"
    );
  }
  assert_eq!(vault.writes().len(), writes);

  // A location whose current version is deleted: refused, not
  // written over.
  vault.put("secret/vkc/deleted", json!({ "key": winner.as_str() }));
  vault.delete_current("secret/vkc/deleted");
  let refused = create("vkc-deleted", "secret/vkc/deleted", None)
    .resolve(&manager)
    .await
    .expect_err("a deleted current version");
  assert_eq!(
    refused.status,
    StatusCode::CONFLICT,
    "{:#}",
    refused.error
  );
  assert_eq!(vault.get("secret/vkc/deleted"), None);

  for key in [&fresh, &adopted, &raced] {
    purge_key(&key.id).await;
  }
  for _ in 0..2 {
    kp::delete_provider(provider.id.0.clone()).await.unwrap();
  }
  std::fs::remove_file(token).unwrap();
}

/// Encryption key and provider names are trimmed and never empty,
/// like every other resource name (no path rule: nothing addresses
/// them by path).
pub(super) async fn plain_names_suite() {
  use cicada_client::{
    api::write::{
      CreateEncryptionKey, CreateProvider, UpdateEncryptionKey,
    },
    entities::{
      encryption_key::EncryptionKeyKind, provider::ProviderKind,
    },
  };
  use mogh_error::StatusCode;
  use mogh_resolver::Resolve as _;

  let admin = write_args(admin_client("pn-admin").await);
  fn bad_request<T>(result: mogh_error::Result<T>, what: &str) {
    match result {
      Ok(_) => panic!("{what} must be refused"),
      Err(e) => {
        assert_eq!(e.status, StatusCode::BAD_REQUEST, "{what}")
      }
    }
  }
  let key = |name: &str| CreateEncryptionKey {
    name: String::from(name),
    kind: EncryptionKeyKind::Memory,
    key: None,
    path: None,
    provider: None,
    key_id: None,
    default: false,
    app: false,
    kms: false,
    cipher: None,
    parts: Vec::new(),
  };
  bad_request(key("  ").resolve(&admin).await, "a blank key name");
  let trimmed = key(" pn-key ").resolve(&admin).await.unwrap();
  assert_eq!(trimmed.name, "pn-key");
  bad_request(
    UpdateEncryptionKey {
      name: Some(String::from(" \t")),
      ..set_default_key(&trimmed.id, false)
    }
    .resolve(&admin)
    .await,
    "a blank key rename",
  );
  bad_request(
    CreateProvider {
      cache_ttl_secs: None,
      poll_interval_secs: None,
      name: String::from(""),
      kind: ProviderKind::Vault,
      endpoint: String::from("https://pn.invalid"),
      auth_endpoint: None,
      kms_id: None,
      credential_id: None,
      credential: Some(String::from("token")),
      certificate: None,
      certificate_key: None,
      encryption_key: Some(trimmed.id.clone()),
      token_path: None,
      certificate_path: None,
      certificate_key_path: None,
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      jwt_path: None,
    }
    .resolve(&admin)
    .await,
    "a blank key provider name",
  );
  bad_request(
    CreateProvider {
      kms_id: None,
      certificate: None,
      certificate_key: None,
      certificate_path: None,
      certificate_key_path: None,
      poll_interval_secs: None,
      name: String::from("  "),
      kind: ProviderKind::Vault,
      endpoint: String::from("https://pn.invalid"),
      auth_endpoint: None,
      credential_id: None,
      credential: Some(String::from("token")),
      encryption_key: None,
      token_path: None,
      cache_ttl_secs: None,
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      jwt_path: None,
    }
    .resolve(&admin)
    .await,
    "a blank secret provider name",
  );
  bad_request(
    CreateProvider {
      kms_id: None,
      auth_endpoint: None,
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      certificate: None,
      certificate_key: None,
      certificate_path: None,
      certificate_key_path: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      cache_ttl_secs: None,
      credential_id: None,
      name: String::from("\n"),
      kind: ProviderKind::Git,
      endpoint: String::from("https://pn.invalid"),
      poll_interval_secs: None,
      credential: None,
      encryption_key: None,
      token_path: None,
      jwt_path: None,
    }
    .resolve(&admin)
    .await,
    "a blank filesystem provider name",
  );
  purge_key(&trimmed.id).await;
}

/// GetEncryptionKeyUsage serves each list on the caller's own
/// listings: `encryption_key:read` alone shows where none of the
/// key's data rests outside the caller's scopes, a list grant shows
/// its resources, and an admin sees everything. `in_use` counts
/// everything for everyone.
pub(super) async fn encryption_key_usage_scope_suite() {
  use cicada_client::{
    api::{read::GetEncryptionKeyUsage, write::CreateEnvironment},
    entities::capability::Capability,
  };
  use mogh_resolver::Resolve as _;

  let key = seeded_memory_key("usage-scope-key", 161).await;
  let fs = keyed_filesystem("usage-scope-fs", &key.id).await;
  let env =
    query::environment::create_environment(CreateEnvironment {
      checkpoint_retention: None,
      parent: None,
      name: String::from("usage-scope-env"),
      description: String::new(),
      encryption_key: Some(key.id.clone()),
    })
    .await
    .unwrap();
  let mut policies = Vec::new();
  for (group, capabilities, filesystems) in [
    (
      "usage-scope-key-readers",
      &[Capability::EncryptionKeyRead][..],
      None,
    ),
    (
      "usage-scope-fs-listers",
      &[Capability::FilesystemList],
      Some(vec![fs.id.0.clone()]),
    ),
  ] {
    policies.push(
      query::policy::create_policy(CreatePolicy {
        name: String::from(group),
        enabled: true,
        groups: Some(vec![String::from(group)]),
        roles: None,
        capabilities: Some(capabilities.to_vec()),
        environments: None,
        filesystems,
        encryption_keys: Some(vec![key.id.0.clone()]),
        providers: Default::default(),
        managed_groups: Default::default(),
      })
      .await
      .unwrap(),
    );
  }
  let usage = async |client: &crate::auth::middleware::Client| {
    GetEncryptionKeyUsage { id: key.id.clone() }
      .resolve(&read_args(client.clone()))
      .await
      .unwrap()
  };
  let names = |usage: &cicada_client::api::read::GetEncryptionKeyUsageResponse| {
    (
      usage
        .filesystems
        .iter()
        .map(|fs| fs.name.clone())
        .collect::<Vec<_>>(),
      usage
        .environments
        .iter()
        .map(|env| env.name.clone())
        .collect::<Vec<_>>(),
    )
  };

  let reader = user_client(
    "usage-scope-reader",
    false,
    vec![String::from("usage-scope-key-readers")],
  )
  .await;
  let seen = usage(&reader).await;
  assert_eq!(names(&seen), (Vec::new(), Vec::new()));
  assert!(seen.in_use, "the count stays whole");

  let lister = user_client(
    "usage-scope-lister",
    false,
    vec![
      String::from("usage-scope-key-readers"),
      String::from("usage-scope-fs-listers"),
    ],
  )
  .await;
  assert_eq!(
    names(&usage(&lister).await),
    (vec![String::from("usage-scope-fs")], Vec::new())
  );

  let admin = admin_client("usage-scope-admin").await;
  assert_eq!(
    names(&usage(&admin).await),
    (
      vec![String::from("usage-scope-fs")],
      vec![String::from("usage-scope-env")]
    )
  );

  for client in [&reader, &lister] {
    query::user::delete_user(client.as_user().unwrap().id.clone())
      .await
      .unwrap();
  }
  for policy in policies {
    query::policy::delete_policy(policy.id).await.unwrap();
  }
  purge_fs(&fs.id).await;
  purge_env(&env.id).await;
  purge_key(&key.id).await;
}
