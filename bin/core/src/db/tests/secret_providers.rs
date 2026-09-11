use super::*;

/// Inode allocation from the per-filesystem counter row:
/// concurrent creates into one filesystem never collide or exhaust
/// retries (the old MAX(inode) + 1 scheme did at ~8 writers), and
/// purging the node holding the highest inode never frees it for
/// reuse.
pub(super) async fn secret_providers_suite() {
  use cicada_client::{
    api::write::{UpdateSecretMapping, UpdateSecretProvider},
    entities::{
      secret_mapping::{SecretMappingId, SecretMappingMode},
      secret_provider::SecretProviderKind,
    },
  };

  use crate::db::query::secret_mapping as sm;
  use crate::db::query::secret_provider as sp;
  use crate::db::sql::new_id;

  fn vault_query(
    id: uuid::Uuid,
    name: &str,
  ) -> sp::CreateSecretProviderQuery {
    sp::CreateSecretProviderQuery {
      id,
      name: String::from(name),
      kind: SecretProviderKind::Vault,
      endpoint: String::from("https://vault.example.com:8200"),
      auth_endpoint: None,
      credential_id: None,
      token_path: Some(String::from("/run/secrets/vault-token")),
      encryption_key: None,
      credential: None,
      cache_ttl_secs: 120,
    }
  }
  fn mapping_query(
    id: uuid::Uuid,
    name: &str,
    environment: &EnvironmentId,
    provider: uuid::Uuid,
    position: i64,
    path: &str,
  ) -> sm::CreateSecretMappingQuery {
    sm::CreateSecretMappingQuery {
      id,
      name: String::from(name),
      environment: crate::db::sql::id_uuid(environment).unwrap(),
      provider,
      position,
      mode: SecretMappingMode::Map,
      path: String::from(path),
      field: None,
    }
  }

  let sp_prod = environment("sp-prod").await;
  let sp_dev = environment("sp-dev").await;
  let sp_staging = environment("sp-staging").await;
  let sp_unclaimed = environment("sp-unclaimed").await;

  // The provider is just the connection: endpoint + credential.
  let vault_id = new_id();
  let vault =
    sp::create_secret_provider(vault_query(vault_id, "vault"))
      .await
      .unwrap();
  assert_eq!(sp::count_secret_providers().await.unwrap(), 1);

  // Barbican providers store the Keystone connection config.
  let barbican =
    sp::create_secret_provider(sp::CreateSecretProviderQuery {
      id: new_id(),
      name: String::from("barbican"),
      kind: SecretProviderKind::Barbican,
      endpoint: String::from("https://keymanager.example.com:9311"),
      auth_endpoint: Some(String::from(
        "https://keystone.example.com:5000",
      )),
      credential_id: Some(String::from("app-cred-id")),
      token_path: Some(String::from("/run/secrets/keystone")),
      encryption_key: None,
      credential: None,
      cache_ttl_secs: 60,
    })
    .await
    .unwrap();
  assert_eq!(
    sp::get_secret_provider(&barbican.id.0)
      .await
      .unwrap()
      .auth_endpoint
      .as_deref(),
    Some("https://keystone.example.com:5000")
  );

  // Two mappings on the same provider: different paths, one
  // credential — the whole point of the split.
  let prod = sm::create_secret_mapping(mapping_query(
    new_id(),
    "vault-prod",
    &sp_prod,
    vault_id,
    0,
    "kv/prod",
  ))
  .await
  .unwrap();
  assert_eq!(prod.environment.0, sp_prod.0);
  assert_eq!(prod.environment_name, "sp-prod");
  let dev = sm::create_secret_mapping(mapping_query(
    new_id(),
    "vault-dev",
    &sp_dev,
    vault_id,
    0,
    "kv/dev",
  ))
  .await
  .unwrap();
  assert_eq!(sm::count_secret_mappings(None).await.unwrap(), 2);

  // Mapping names are scoped to their environment: a duplicate in
  // the same environment fails, the same name elsewhere is fine.
  sm::create_secret_mapping(mapping_query(
    new_id(),
    "vault-prod",
    &sp_prod,
    vault_id,
    1,
    "kv/other",
  ))
  .await
  .expect_err("duplicate (environment, name) should fail");
  let namesake = sm::create_secret_mapping(mapping_query(
    new_id(),
    "vault-prod",
    &sp_staging,
    vault_id,
    0,
    "kv/staging",
  ))
  .await
  .unwrap();
  sm::delete_secret_mapping(namesake.id.0.clone())
    .await
    .unwrap();
  assert_eq!(sm::count_secret_mappings(None).await.unwrap(), 2);

  // Listing, provider / environment filters.
  assert_eq!(
    sm::list_all_secret_mappings(
      &[],
      Page::ALL,
      Default::default(),
      None,
      None,
      None
    )
    .await
    .unwrap()
    .len(),
    2
  );
  assert_eq!(
    sm::list_all_secret_mappings(
      &[],
      Page::ALL,
      Default::default(),
      Some(&barbican.id),
      None,
      None
    )
    .await
    .unwrap()
    .len(),
    0
  );
  assert_eq!(
    sm::list_all_secret_mappings(
      &[],
      Page::ALL,
      Default::default(),
      None,
      Some(&sp_dev),
      None
    )
    .await
    .unwrap()
    .len(),
    1
  );

  // An environment can hold several mappings: they resolve as a
  // fallback chain in position order (created_at breaks ties).
  let fallback = sm::create_secret_mapping(mapping_query(
    new_id(),
    "vault-prod-fallback",
    &sp_prod,
    vault_id,
    1,
    "kv/prod-fallback",
  ))
  .await
  .unwrap();
  let resolved = sm::mappings_for_environments(&[
    sp_prod.clone(),
    sp_dev.clone(),
    sp_unclaimed.clone(),
  ])
  .await
  .unwrap();
  assert_eq!(resolved.len(), 2);
  let prod_chain = &resolved[&sp_prod.0];
  assert_eq!(
    prod_chain
      .iter()
      .map(|(mapping, _)| mapping.id.0.as_str())
      .collect::<Vec<_>>(),
    vec![prod.id.0.as_str(), fallback.id.0.as_str()],
  );
  assert_eq!(prod_chain[0].1.id.0, vault.id.0);
  assert_eq!(resolved[&sp_dev.0][0].0.path, "kv/dev");

  // Repositioning reorders the chain.
  sm::update_secret_mapping(&UpdateSecretMapping {
    id: prod.id.clone(),
    name: None,
    environment: None,
    provider: None,
    position: Some(5),
    mode: None,
    path: None,
    field: None,
  })
  .await
  .unwrap();
  let resolved =
    sm::mappings_for_environments(std::slice::from_ref(&sp_prod))
      .await
      .unwrap();
  assert_eq!(
    resolved[&sp_prod.0]
      .iter()
      .map(|(mapping, _)| mapping.id.0.as_str())
      .collect::<Vec<_>>(),
    vec![fallback.id.0.as_str(), prod.id.0.as_str()],
  );

  // Updating config, and moving between environments.
  let updated = sm::update_secret_mapping(&UpdateSecretMapping {
    id: dev.id.clone(),
    name: None,
    environment: Some(sp_staging.clone()),
    provider: None,
    position: None,
    mode: None,
    path: Some(String::from("kv/dev2")),
    field: None,
  })
  .await
  .unwrap();
  assert_eq!(updated.path, "kv/dev2");
  assert_eq!(updated.environment.0, sp_staging.0);
  assert!(
    sm::mappings_for_environments(std::slice::from_ref(&sp_dev))
      .await
      .unwrap()
      .is_empty()
  );
  sm::update_secret_mapping(&UpdateSecretMapping {
    id: dev.id.clone(),
    name: None,
    environment: Some(sp_dev.clone()),
    provider: None,
    position: None,
    mode: None,
    path: None,
    field: None,
  })
  .await
  .unwrap();

  // Moving a mapping onto another provider.
  let moved = sm::update_secret_mapping(&UpdateSecretMapping {
    id: dev.id.clone(),
    name: None,
    environment: None,
    provider: Some(barbican.id.clone()),
    position: None,
    mode: None,
    path: None,
    field: None,
  })
  .await
  .unwrap();
  assert_eq!(moved.provider.0, barbican.id.0);
  assert_eq!(
    sm::mapping_ids_for_provider(&barbican.id)
      .await
      .unwrap()
      .len(),
    1
  );
  sm::update_secret_mapping(&UpdateSecretMapping {
    id: dev.id.clone(),
    name: None,
    environment: None,
    provider: Some(vault.id.clone()),
    position: None,
    mode: None,
    path: None,
    field: None,
  })
  .await
  .unwrap();

  // Inline credential storage on the provider.
  let key = query::encryption_key::create_encryption_key(
    query::encryption_key::CreateEncryptionKeyQuery {
      name: String::from("sp-cred-key"),
      default: false,
      kind:
        cicada_client::entities::encryption_key::EncryptionKeyKind::Database,
      key: Some(String::from("k")),
      path: None,
      provider: None,
      key_id: None,
      verification: String::from("v"),
      verification_encrypted: String::from("ve"),
      verification_nonce: String::from("vn"),
      cipher: Default::default(),
    },
  )
  .await
  .unwrap();
  let stored = sp::update_secret_provider(
    UpdateSecretProvider {
      id: vault.id.clone(),
      name: None,
      endpoint: None,
      auth_endpoint: None,
      credential_id: None,
      credential: None,
      password: None,
      encryption_key: None,
      token_path: None,
      cache_ttl_secs: Some(300),
    },
    sp::UpdateCredential::Inline(
      key.id.clone(),
      encrypted_data("sp"),
    ),
    false,
    false,
  )
  .await
  .unwrap();
  assert!(stored.credential_set);
  assert!(stored.token_path.is_none());
  assert_eq!(stored.cache_ttl_secs, 300);
  assert_eq!(
    sp::get_secret_provider_credential(&vault.id)
      .await
      .unwrap()
      .unwrap()
      .data,
    "sp-data"
  );
  assert!(
    query::encryption_key::encryption_key_in_use(
      crate::db::pool(),
      &key.id
    )
    .await
    .unwrap()
  );
  // Switching back to a token file clears the stored credential.
  let filed = sp::update_secret_provider(
    UpdateSecretProvider {
      id: vault.id.clone(),
      name: None,
      endpoint: None,
      auth_endpoint: None,
      credential_id: None,
      credential: None,
      password: None,
      encryption_key: None,
      token_path: Some(String::from("/run/secrets/vault-token")),
      cache_ttl_secs: None,
    },
    sp::UpdateCredential::File,
    false,
    false,
  )
  .await
  .unwrap();
  assert!(!filed.credential_set);
  assert!(
    sp::get_secret_provider_credential(&vault.id)
      .await
      .unwrap()
      .is_none()
  );

  // The credential id sets like any optional field, and the clear
  // flag NULLs it (an absent field leaves it unchanged).
  let with_role = sp::update_secret_provider(
    UpdateSecretProvider {
      id: vault.id.clone(),
      name: None,
      endpoint: None,
      auth_endpoint: None,
      credential_id: Some(String::from("approle-role-id")),
      credential: None,
      password: None,
      encryption_key: None,
      token_path: None,
      cache_ttl_secs: None,
    },
    sp::UpdateCredential::Keep,
    false,
    false,
  )
  .await
  .unwrap();
  assert_eq!(
    with_role.credential_id.as_deref(),
    Some("approle-role-id")
  );
  let kept = sp::update_secret_provider(
    UpdateSecretProvider {
      id: vault.id.clone(),
      name: None,
      endpoint: None,
      auth_endpoint: None,
      credential_id: None,
      credential: None,
      password: None,
      encryption_key: None,
      token_path: None,
      cache_ttl_secs: None,
    },
    sp::UpdateCredential::Keep,
    false,
    false,
  )
  .await
  .unwrap();
  assert_eq!(kept.credential_id.as_deref(), Some("approle-role-id"));
  let cleared = sp::update_secret_provider(
    UpdateSecretProvider {
      id: vault.id.clone(),
      name: None,
      endpoint: None,
      auth_endpoint: None,
      credential_id: None,
      credential: None,
      password: None,
      encryption_key: None,
      token_path: None,
      cache_ttl_secs: None,
    },
    sp::UpdateCredential::Keep,
    true,
    false,
  )
  .await
  .unwrap();
  assert!(cleared.credential_id.is_none());

  // Archiving the provider suspends resolution but KEEPS the
  // mappings.
  let archived = sp::delete_secret_provider(vault.id.0.clone())
    .await
    .unwrap();
  assert!(archived.archived.is_some());
  assert_eq!(
    sm::mapping_ids_for_provider(&vault.id).await.unwrap().len(),
    3
  );
  assert!(
    sm::mappings_for_environments(std::slice::from_ref(&sp_prod))
      .await
      .unwrap()
      .is_empty()
  );

  // Restore: the mappings resolve again.
  let restored =
    sp::restore_secret_provider(vault.id.clone()).await.unwrap();
  assert!(restored.archived.is_none());
  assert_eq!(
    sm::mappings_for_environments(std::slice::from_ref(&sp_prod))
      .await
      .unwrap()[&sp_prod.0]
      .len(),
    2
  );

  // Deleting a mapping shortens the chain immediately.
  sm::delete_secret_mapping(prod.id.0.clone()).await.unwrap();
  assert_eq!(
    sm::mappings_for_environments(std::slice::from_ref(&sp_prod))
      .await
      .unwrap()[&sp_prod.0]
      .len(),
    1
  );

  // Purging the provider cascades its mappings.
  sp::delete_secret_provider(vault.id.0.clone())
    .await
    .unwrap();
  sp::delete_secret_provider(vault.id.0.clone())
    .await
    .unwrap();
  assert_eq!(
    sp::get_secret_provider(&vault.id.0)
      .await
      .unwrap_err()
      .status,
    axum::http::StatusCode::NOT_FOUND
  );
  assert_eq!(
    sm::get_secret_mapping(&fallback.id.0)
      .await
      .unwrap_err()
      .status,
    axum::http::StatusCode::NOT_FOUND
  );
  assert!(
    sm::mappings_for_environments(std::slice::from_ref(&sp_prod))
      .await
      .unwrap()
      .is_empty()
  );

  // Batch delete of mappings, then provider cleanup.
  let sp_batch = environment("sp-batch").await;
  let extra = sm::create_secret_mapping(mapping_query(
    new_id(),
    "barbican-map",
    &sp_batch,
    id_uuid_of(&barbican.id),
    0,
    "map-secret",
  ))
  .await
  .unwrap();
  let deleted = sm::batch_delete_secret_mappings(vec![
    extra.id.clone(),
    // Already gone (cascaded with the vault purge): absent from
    // the result, like any unknown id.
    dev.id.clone(),
    SecretMappingId(cicada_client::entities::typeid::encode(
      "secmap",
      new_id().as_u128(),
    )),
  ])
  .await
  .unwrap();
  assert_eq!(deleted.len(), 1);
  assert_eq!(deleted[0].id.0, extra.id.0);
  assert_eq!(sm::count_secret_mappings(None).await.unwrap(), 0);

  // A credential move is compare-and-swap on the envelope it read
  // (like every other envelope move): an UpdateSecretProvider that
  // stored a fresh credential in between is never silently
  // reverted to the old one.
  let cas =
    sp::create_secret_provider(sp::CreateSecretProviderQuery {
      id: new_id(),
      name: String::from("vault-cas"),
      kind: SecretProviderKind::Vault,
      endpoint: String::from("https://vault.example.com:8200"),
      auth_endpoint: None,
      credential_id: None,
      token_path: None,
      encryption_key: Some(crate::db::sql::id_uuid(&key.id).unwrap()),
      credential: Some(encrypted_data("sp-cas")),
      cache_ttl_secs: 120,
    })
    .await
    .unwrap();
  let read = sp::get_secret_provider_credential(&cas.id)
    .await
    .unwrap()
    .unwrap();
  // The concurrent credential update lands after the move read
  // the envelope it means to rewrap.
  assert!(
    sp::update_secret_provider_credential_if(
      &cas.id,
      &key.id,
      encrypted_data("sp-cas-new"),
      &read.key,
    )
    .await
    .unwrap()
  );
  let refused =
    crate::api::write::secret_provider::store_moved_credential(
      &cas.id,
      &key.id,
      encrypted_data("sp-cas-moved"),
      &read.key,
    )
    .await
    .expect_err("a move from a stale read must not land");
  assert_eq!(refused.status, axum::http::StatusCode::CONFLICT);
  let current = sp::get_secret_provider_credential(&cas.id)
    .await
    .unwrap()
    .unwrap();
  assert_eq!(
    current.data, "sp-cas-new-data",
    "the concurrent credential survives the refused move"
  );
  // Guarded on the envelope the row actually holds, it lands.
  crate::api::write::secret_provider::store_moved_credential(
    &cas.id,
    &key.id,
    encrypted_data("sp-cas-moved"),
    &current.key,
  )
  .await
  .unwrap();
  assert_eq!(
    sp::get_secret_provider_credential(&cas.id)
      .await
      .unwrap()
      .unwrap()
      .data,
    "sp-cas-moved-data"
  );
  sp::delete_secret_provider(cas.id.0.clone()).await.unwrap();
  sp::delete_secret_provider(cas.id.0.clone()).await.unwrap();

  // Endpoints never carry URL userinfo: a token pasted in as
  // `https://<token>@host` would ride along everywhere the
  // endpoint shows up, where a credential never goes. 400 at
  // create and at update, before any connection is attempted
  // (`http://` stays allowed here, in-cluster OpenBao is common).
  use cicada_client::api::write::CreateSecretProvider;
  use mogh_resolver::Resolve as _;
  let args = write_args(
    user_client("sp-endpoint-admin", true, Vec::new()).await,
  );
  let refused = CreateSecretProvider {
    name: String::from("vault-userinfo"),
    kind: SecretProviderKind::Vault,
    endpoint: String::from("https://token@vault.example.com:8200"),
    auth_endpoint: None,
    credential_id: None,
    credential: None,
    password: None,
    encryption_key: None,
    token_path: Some(String::from("/run/secrets/vault-token")),
    cache_ttl_secs: None,
  }
  .resolve(&args)
  .await
  .expect_err("userinfo endpoints are refused");
  assert_eq!(refused.status, axum::http::StatusCode::BAD_REQUEST);
  assert!(
    format!("{:#}", refused.error)
      .contains("must not carry credentials"),
    "{:#}",
    refused.error
  );
  let refused = UpdateSecretProvider {
    id: barbican.id.clone(),
    name: None,
    endpoint: None,
    auth_endpoint: Some(String::from(
      "https://user:password@keystone.example.com:5000",
    )),
    credential_id: None,
    credential: None,
    password: None,
    encryption_key: None,
    token_path: None,
    cache_ttl_secs: None,
  }
  .resolve(&args)
  .await
  .expect_err("userinfo endpoints are refused");
  assert_eq!(refused.status, axum::http::StatusCode::BAD_REQUEST);
  assert_eq!(
    sp::get_secret_provider(&barbican.id.0)
      .await
      .unwrap()
      .auth_endpoint
      .as_deref(),
    Some("https://keystone.example.com:5000"),
    "the refused update leaves the endpoint alone"
  );

  // Bitwarden providers carry a two part credential: the API key
  // client secret in `credential`, the master password in
  // `password`, stored as one document. The request checks fire
  // before any connection is attempted.
  use crate::clients::bitwarden::Credential as BitwardenCredential;
  use cicada_client::{
    api::write::{CreateEncryptionKey, CreateSecretMapping},
    entities::{
      encryption_key::EncryptionKeyKind,
      secret_provider::SecretProviderId, typeid::ResourceId as _,
    },
  };
  use secrecy::ExposeSecret as _;
  fn expect_400(e: &mogh_error::Error, needle: &str) {
    assert_eq!(
      e.status,
      axum::http::StatusCode::BAD_REQUEST,
      "{:#}",
      e.error
    );
    assert!(
      format!("{:#}", e.error).contains(needle),
      "{:#}",
      e.error
    );
  }
  let bitwarden_create =
    |credential_id: Option<&str>,
     credential: Option<&str>,
     password: Option<&str>,
     token_path: Option<&str>| {
      CreateSecretProvider {
        name: String::from("bw"),
        kind: SecretProviderKind::Bitwarden,
        endpoint: String::from("https://vw.example.com"),
        auth_endpoint: None,
        credential_id: credential_id.map(String::from),
        credential: credential.map(String::from),
        password: password.map(String::from),
        encryption_key: None,
        token_path: token_path.map(String::from),
        cache_ttl_secs: None,
      }
    };
  let refused = CreateSecretProvider {
    name: String::from("vault-with-password"),
    kind: SecretProviderKind::Vault,
    endpoint: String::from("https://vault.example.com:8200"),
    auth_endpoint: None,
    credential_id: None,
    credential: None,
    password: Some(String::from("nope")),
    encryption_key: None,
    token_path: Some(String::from("/run/secrets/vault-token")),
    cache_ttl_secs: None,
  }
  .resolve(&args)
  .await
  .expect_err("password is Bitwarden only");
  expect_400(&refused, "'password' only applies to 'Bitwarden'");
  let refused =
    bitwarden_create(Some("user.1"), Some("secret"), None, None)
      .resolve(&args)
      .await
      .expect_err("both parts are required inline");
  expect_400(&refused, "requires 'password'");
  let refused =
    bitwarden_create(None, Some("secret"), Some("pw"), None)
      .resolve(&args)
      .await
      .expect_err("the api key client id is required");
  expect_400(&refused, "requires 'credential_id'");
  let refused = bitwarden_create(
    Some("organization.1"),
    Some("secret"),
    Some("pw"),
    None,
  )
  .resolve(&args)
  .await
  .expect_err("organization api keys cannot read items");
  expect_400(&refused, "personal API key client id");
  let refused = bitwarden_create(
    Some("user.1"),
    None,
    Some("pw"),
    Some("/run/secrets/bw.json"),
  )
  .resolve(&args)
  .await
  .expect_err("a token_path file carries both parts");
  expect_400(&refused, "only applies alongside 'credential'");

  // The stored document round trips, and an update of one part
  // keeps the other (rotating the api key needs no password).
  let cred_key = CreateEncryptionKey {
    name: String::from("bw-cred-key"),
    kind: EncryptionKeyKind::Database,
    key: None,
    path: None,
    provider: None,
    key_id: None,
    default: false,
    cipher: None,
  }
  .resolve(&args)
  .await
  .unwrap();
  let bw_id = new_id();
  let envelope = crate::encryption::encrypt_data(
    &cred_key.id.0,
    BitwardenCredential::new("s1", "p1")
      .unwrap()
      .to_json()
      .as_bytes(),
    &SecretProviderId::from_u128(bw_id.as_u128()).0,
  )
  .await
  .unwrap();
  let bw =
    sp::create_secret_provider(sp::CreateSecretProviderQuery {
      id: bw_id,
      name: String::from("bw"),
      kind: SecretProviderKind::Bitwarden,
      endpoint: String::from("https://vw.example.com"),
      auth_endpoint: Some(String::from(
        "https://identity.example.com",
      )),
      credential_id: Some(String::from("user.1")),
      token_path: None,
      encryption_key: Some(
        crate::db::sql::id_uuid(&cred_key.id).unwrap(),
      ),
      credential: Some(envelope),
      cache_ttl_secs: 120,
    })
    .await
    .unwrap();
  async fn stored_parts(
    provider: &cicada_client::entities::secret_provider::SecretProviderRecord,
  ) -> (String, String) {
    let stored = BitwardenCredential::from_source(
      &crate::secret_providers::resolve_credential(provider)
        .await
        .unwrap(),
    )
    .await
    .unwrap();
    (
      stored.client_secret.expose_secret().to_string(),
      stored.password.expose_secret().to_string(),
    )
  }
  assert_eq!(
    stored_parts(&bw).await,
    (String::from("s1"), String::from("p1"))
  );
  let bw_update = |credential: Option<&str>,
                   password: Option<&str>,
                   auth_endpoint: Option<&str>,
                   token_path: Option<&str>| {
    UpdateSecretProvider {
      id: bw.id.clone(),
      name: None,
      endpoint: None,
      auth_endpoint: auth_endpoint.map(String::from),
      credential_id: None,
      credential: credential.map(String::from),
      password: password.map(String::from),
      encryption_key: None,
      token_path: token_path.map(String::from),
      cache_ttl_secs: None,
    }
  };
  let updated = bw_update(None, Some("p2"), None, None)
    .resolve(&args)
    .await
    .unwrap();
  assert!(updated.credential_set);
  assert_eq!(
    stored_parts(&updated).await,
    (String::from("s1"), String::from("p2"))
  );
  let updated = bw_update(Some("s2"), None, None, None)
    .resolve(&args)
    .await
    .unwrap();
  assert_eq!(
    stored_parts(&updated).await,
    (String::from("s2"), String::from("p2"))
  );
  // An empty identity endpoint clears the override.
  let updated = bw_update(None, None, Some(""), None)
    .resolve(&args)
    .await
    .unwrap();
  assert!(
    updated.auth_endpoint.is_none(),
    "{:?}",
    updated.auth_endpoint
  );
  // Inline parts and a credential file never mix.
  let refused =
    bw_update(None, Some("p3"), None, Some("/run/secrets/bw.json"))
      .resolve(&args)
      .await
      .expect_err("parts and a file never mix");
  expect_400(&refused, "only one of");
  assert_eq!(
    stored_parts(&sp::get_secret_provider(&bw.id.0).await.unwrap())
      .await,
    (String::from("s2"), String::from("p2")),
    "the refused update leaves the credential alone"
  );

  // Mapping config on Bitwarden providers is checked before the
  // store is reached: Map mode needs the item, `field` must parse.
  let bw_mapping =
    |mode: SecretMappingMode, path: &str, field: Option<&str>| {
      CreateSecretMapping {
        name: String::from("bw-map"),
        environment: sp_prod.clone(),
        provider: bw.id.clone(),
        position: None,
        mode: Some(mode),
        path: Some(String::from(path)),
        field: field.map(String::from),
      }
    };
  let refused = bw_mapping(SecretMappingMode::Map, "", None)
    .resolve(&args)
    .await
    .expect_err("map mode needs the item");
  expect_400(&refused, "Bitwarden Map mode requires 'path'");
  let refused =
    bw_mapping(SecretMappingMode::Map, "app-env", Some("password"))
      .resolve(&args)
      .await
      .expect_err("map source must parse");
  expect_400(&refused, "Unknown Bitwarden map source");
  let refused =
    bw_mapping(SecretMappingMode::Path, "cicada", Some("bogus"))
      .resolve(&args)
      .await
      .expect_err("attribute must parse");
  expect_400(&refused, "Unknown Bitwarden item attribute");
  assert_eq!(
    sm::mapping_ids_for_provider(&bw.id).await.unwrap().len(),
    0,
    "refused mappings are never created"
  );

  sp::delete_secret_provider(bw.id.0.clone()).await.unwrap();
  sp::delete_secret_provider(bw.id.0.clone()).await.unwrap();
  query::encryption_key::delete_encryption_key(cred_key.id.0.clone())
    .await
    .unwrap();
  query::encryption_key::delete_encryption_key(cred_key.id.0)
    .await
    .unwrap();

  sp::delete_secret_provider(barbican.id.0.clone())
    .await
    .unwrap();
  sp::delete_secret_provider(barbican.id.0.clone())
    .await
    .unwrap();
  query::encryption_key::delete_encryption_key(key.id.0.clone())
    .await
    .unwrap();
  query::encryption_key::delete_encryption_key(key.id.0)
    .await
    .unwrap();
}
