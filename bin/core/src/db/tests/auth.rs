use super::*;

/// The public-key authentication paths of
/// [crate::auth::middleware::get_client_from_auth]: the device
/// 401 (unknown — the periphery onboarding trigger) vs 403
/// (known but disabled) split, and onboarding key enablement /
/// expiry.
pub(super) async fn auth_client_suite() {
  use axum::http::{HeaderMap, HeaderValue, StatusCode};
  use cicada_client::api::write::CreateDevice;
  use mogh_auth_server::RequestAuthentication;

  use crate::auth::middleware::{Client, get_client_from_auth};

  let resolve = |kind: &'static str, public_key: String| async move {
    let mut headers = HeaderMap::new();
    headers.insert("x-api-type", HeaderValue::from_static(kind));
    get_client_from_auth(
      RequestAuthentication::PublicKey(public_key),
      true,
      &headers,
    )
    .await
  };

  // ==== devices ====

  let device = query::device::create_device(CreateDevice {
    name: String::from("auth-suite-device"),
    public_key: String::from("auth-suite-device-pk"),
    enabled: true,
    groups: Vec::new(),
  })
  .await
  .unwrap();

  let (client, _) =
    resolve("Device", device.public_key.clone()).await.unwrap();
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
  let err = resolve("Device", device.public_key.clone())
    .await
    .err()
    .unwrap();
  assert_eq!(err.status, StatusCode::FORBIDDEN);

  // ==== onboarding keys ====

  let live = query::onboarding_key::create_onboarding_key(
    query::onboarding_key::CreateOnboardingKeyQuery {
      name: String::from("auth-suite-live-key"),
      public_key: String::from("auth-suite-live-key-pk"),
      enabled: true,
      expires_at: None,
      groups: None,
    },
  )
  .await
  .unwrap();
  let (client, _) = resolve("OnboardingKey", live.public_key.clone())
    .await
    .unwrap();
  assert!(matches!(client, Client::OnboardingKey(_)));

  // A future expiry still authenticates.
  query::onboarding_key::create_onboarding_key(
    query::onboarding_key::CreateOnboardingKeyQuery {
      name: String::from("auth-suite-future-key"),
      public_key: String::from("auth-suite-future-key-pk"),
      enabled: true,
      expires_at: Some(
        chrono::Utc::now() + chrono::TimeDelta::hours(1),
      ),
      groups: None,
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
      public_key: String::from("auth-suite-expired-key-pk"),
      enabled: true,
      expires_at: Some(
        chrono::Utc::now() - chrono::TimeDelta::hours(1),
      ),
      groups: None,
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
      public_key: String::from("auth-suite-disabled-key-pk"),
      enabled: false,
      expires_at: None,
      groups: None,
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
      GetEncryptionKey, GetFilesystemProvider, GetKeyProvider,
      GetSecretMapping, GetSecretProvider, ListEncryptionKeys,
      ListFilesystemProviders, ListKeyProviders, ListSecretMappings,
      ListSecretProviders,
    },
    entities::{
      encryption_key::EncryptionKeyKind,
      key_provider::KeyProviderKind,
      secret_mapping::SecretMappingMode,
      secret_provider::SecretProviderKind,
    },
  };
  use mogh_error::StatusCode;
  use mogh_resolver::Resolve as _;

  use crate::auth::middleware::Client;

  let admin = user_client("meta-admin", true, Vec::new()).await;
  let user = user_client(
    "meta-user",
    false,
    vec![String::from("meta-readers")],
  )
  .await;
  let device = Client::Device(
    query::device::create_device(
      cicada_client::api::write::CreateDevice {
        name: String::from("meta-device"),
        public_key: String::from("meta-device-pk"),
        enabled: true,
        groups: vec![String::from("meta-readers")],
      },
    )
    .await
    .unwrap(),
  );
  let onboarding = Client::OnboardingKey(
    query::onboarding_key::create_onboarding_key(
      query::onboarding_key::CreateOnboardingKeyQuery {
        name: String::from("meta-onboarding-key"),
        public_key: String::from("meta-onboarding-key-pk"),
        enabled: true,
        expires_at: None,
        groups: None,
      },
    )
    .await
    .unwrap(),
  );
  let args = |client: &Client| read_args(client.clone());

  // ==== fixtures ====

  let sp = query::secret_provider::create_secret_provider(
    query::secret_provider::CreateSecretProviderQuery {
      id: crate::db::sql::new_id(),
      name: String::from("meta-sp"),
      kind: SecretProviderKind::Vault,
      endpoint: String::from("https://vault.example.com:8200"),
      auth_endpoint: Some(String::from(
        "https://keystone.example.com:5000",
      )),
      credential_id: Some(String::from("meta-approle-role")),
      token_path: Some(String::from("/run/secrets/vault-token")),
      encryption_key: None,
      credential: None,
      cache_ttl_secs: 120,
    },
  )
  .await
  .unwrap();

  let mut kp_query = query::key_provider::CreateKeyProviderQuery {
    id: crate::db::sql::new_id(),
    name: String::from("meta-kp"),
    kind: KeyProviderKind::OvhKms,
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
  };
  kp_query.kms_id = Some(String::from("meta-kms-uuid"));
  let kp = query::key_provider::create_key_provider(kp_query)
    .await
    .unwrap();

  let key = query::encryption_key::create_encryption_key(
    query::encryption_key::CreateEncryptionKeyQuery {
      name: String::from("meta-disk-key"),
      kind: EncryptionKeyKind::Disk,
      key: None,
      path: Some(String::from("/var/lib/cicada/keys/meta.key")),
      provider: None,
      key_id: Some(String::from("meta-remote-key-uuid")),
      verification: String::from("verification"),
      verification_encrypted: String::from("verification-encrypted"),
      verification_nonce: String::from("verification-nonce"),
      default: false,
    },
  )
  .await
  .unwrap();

  let fp = query::filesystem_provider::create_filesystem_provider(
    query::filesystem_provider::CreateFilesystemProviderQuery {
      id: crate::db::sql::new_id(),
      name: String::from("meta-fp"),
      kind:
        cicada_client::entities::filesystem_provider::FilesystemProviderKind::Git,
      endpoint: String::from("https://github.com"),
      poll_interval_secs: 300,
      token_path: Some(String::from("/run/secrets/git-token")),
      encryption_key: None,
      credential: None,
    },
  )
  .await
  .unwrap();

  let env_granted = environment("meta-env-granted").await;
  let env_other = environment("meta-env-other").await;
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
    filesystems: None,
    environments: Some(vec![env_granted.clone()]),
    filesystem_write: false,
    secret_write: false,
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
  let err = ListSecretProviders {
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
  let err = ListKeyProviders {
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
  let err = ListFilesystemProviders {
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
  let err = GetSecretProvider { id: sp.id.clone() }
    .resolve(&args(&device))
    .await
    .err()
    .unwrap();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = GetKeyProvider { id: kp.id.clone() }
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

  let fetched = GetSecretProvider { id: sp.id.clone() }
    .resolve(&args(&user))
    .await
    .unwrap();
  assert_eq!(fetched.name, "meta-sp");
  assert_eq!(fetched.kind, SecretProviderKind::Vault);
  assert!(fetched.endpoint.is_empty());
  assert_eq!(fetched.auth_endpoint, None);
  assert_eq!(fetched.credential_id, None);
  assert_eq!(fetched.token_path, None);

  let fetched = GetKeyProvider { id: kp.id.clone() }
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

  let fetched = GetFilesystemProvider { id: fp.id.clone() }
    .resolve(&args(&user))
    .await
    .unwrap();
  assert_eq!(fetched.name, "meta-fp");
  assert!(fetched.endpoint.is_empty());
  assert_eq!(fetched.token_path, None);

  // List rows carry the same redaction as the gets.
  let providers = ListSecretProviders {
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
  let providers = ListKeyProviders {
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
  let providers = ListFilesystemProviders {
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
    .secret_providers
    .iter()
    .find(|p| p.name == "meta-sp")
    .expect("search must surface the provider for non-admins");
  assert!(row.endpoint.is_empty());
  assert_eq!(row.token_path, None);
  let row = results
    .key_providers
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
    .filesystem_providers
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

  // The mapping count matches the scoped listing, not the table.
  let counts = cicada_client::api::read::GetCounts {}
    .resolve(&args(&user))
    .await
    .unwrap();
  assert_eq!(counts.secret_mappings, 1);
  let admin_counts = cicada_client::api::read::GetCounts {}
    .resolve(&args(&admin))
    .await
    .unwrap();
  assert!(admin_counts.secret_mappings >= 2);

  // ==== admins: everything, unredacted ====

  let fetched = GetSecretProvider { id: sp.id.clone() }
    .resolve(&args(&admin))
    .await
    .unwrap();
  assert_eq!(fetched.endpoint, "https://vault.example.com:8200");
  assert_eq!(
    fetched.token_path.as_deref(),
    Some("/run/secrets/vault-token")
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
}

/// Api key header authentication through `get_client_from_auth`:
/// a valid key / secret pair yields the user plus its key session;
/// a wrong secret, a disabled key, an expired key and an unknown
/// key are all 401 (one message, no oracle); a disabled user is
/// refused only when the request requires an enabled user.
pub(super) async fn api_key_auth_suite() {
  use axum::http::{HeaderMap, StatusCode};
  use mogh_auth_server::RequestAuthentication;

  use crate::auth::middleware::{Client, get_client_from_auth};

  let user = query::user::create_user(CreateUser {
    username: String::from("api-key-auth-user"),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: Some(false),
    super_admin: None,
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

  let (client, session) =
    get_client_from_auth(auth(&valid.key, secret), true, &headers)
      .await
      .unwrap();
  match client {
    Client::User(entity) => assert_eq!(entity.id.0, user.id.0),
    _ => panic!("expected a user client"),
  }
  assert_eq!(session.unwrap().id.0, valid.id.0);

  for (label, auth) in [
    ("wrong secret", auth(&valid.key, "nope")),
    ("disabled key", auth(&disabled.key, secret)),
    ("expired key", auth(&expired.key, secret)),
    ("unknown key", auth("K_aka_unknown_K", secret)),
  ] {
    let err = match get_client_from_auth(auth, true, &headers).await {
      Ok(_) => panic!("{label} must not authenticate"),
      Err(e) => e,
    };
    assert_eq!(err.status, StatusCode::UNAUTHORIZED, "{label}");
  }

  // A disabled user: refused when the request requires an enabled
  // one, resolved otherwise (the auth-flow endpoints).
  query::user::update_user(UpdateUser {
    id: user.id.clone(),
    username: None,
    enabled: Some(false),
    groups: None,
    admin: None,
    super_admin: None,
  })
  .await
  .unwrap();
  let err = match get_client_from_auth(
    auth(&valid.key, secret),
    true,
    &headers,
  )
  .await
  {
    Ok(_) => panic!("disabled user must not authenticate"),
    Err(e) => e,
  };
  assert_eq!(err.status, StatusCode::UNAUTHORIZED);
  let (client, session) =
    get_client_from_auth(auth(&valid.key, secret), false, &headers)
      .await
      .unwrap();
  assert!(matches!(client, Client::User(entity) if !entity.enabled));
  assert!(session.is_some());
}
