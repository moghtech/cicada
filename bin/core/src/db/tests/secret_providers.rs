use super::*;

/// Inode allocation from the per-filesystem counter row:
/// concurrent creates into one filesystem never collide or exhaust
/// retries (the old MAX(inode) + 1 scheme did at ~8 writers), and
/// purging the node holding the highest inode never frees it for
/// reuse.
pub(super) async fn secret_providers_suite() {
  use cicada_client::{
    api::write::{UpdateProvider, UpdateSecretMapping},
    entities::{
      provider::ProviderKind,
      secret_mapping::{SecretMappingId, SecretMappingMode},
    },
  };

  use crate::db::query::provider as sp;
  use crate::db::query::secret_mapping as sm;
  use crate::db::sql::new_id;

  fn vault_query(
    id: uuid::Uuid,
    name: &str,
  ) -> sp::CreateProviderQuery {
    sp::CreateProviderQuery {
      kms_id: None,
      certificate_path: None,
      certificate_key_path: None,
      poll_interval_secs: 300,
      id,
      name: String::from(name),
      kind: ProviderKind::Vault,
      endpoint: String::from("https://vault.example.com:8200"),
      auth_endpoint: None,
      credential_id: None,
      token_path: Some(String::from("/run/secrets/vault-token")),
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
  let before = sp::count_providers(None).await.unwrap();
  let vault_id = new_id();
  let vault = sp::create_provider(vault_query(vault_id, "vault"))
    .await
    .unwrap();
  assert_eq!(sp::count_providers(None).await.unwrap(), before + 1);

  // Barbican providers store the Keystone connection config.
  let barbican = sp::create_provider(sp::CreateProviderQuery {
    kms_id: None,
    certificate_path: None,
    certificate_key_path: None,
    poll_interval_secs: 300,
    id: new_id(),
    name: String::from("barbican"),
    kind: ProviderKind::Barbican,
    endpoint: String::from("https://keymanager.example.com:9311"),
    auth_endpoint: Some(String::from(
      "https://keystone.example.com:5000",
    )),
    credential_id: Some(String::from("app-cred-id")),
    token_path: Some(String::from("/run/secrets/keystone")),
    encryption_key: None,
    credential: None,
    cache_ttl_secs: 60,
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
  assert_eq!(
    sp::get_provider(&barbican.id.0)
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
  assert_eq!(
    sm::count_secret_mappings(None, false).await.unwrap(),
    2
  );

  // Mapping names are scoped to their environment: a duplicate in
  // the same environment fails, the same name elsewhere is fine.
  let duplicate = sm::create_secret_mapping(mapping_query(
    new_id(),
    "vault-prod",
    &sp_prod,
    vault_id,
    1,
    "kv/other",
  ))
  .await
  .expect_err("duplicate (environment, name) should fail");
  assert_eq!(
    crate::db::sql::conflict_on_unique_violation(duplicate).status,
    axum::http::StatusCode::CONFLICT
  );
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
  assert_eq!(
    sm::count_secret_mappings(None, false).await.unwrap(),
    2
  );

  // Listing, provider / environment filters.
  assert_eq!(
    sm::list_all_secret_mappings(
      &[],
      Page::ALL,
      Default::default(),
      None,
      None,
      None,
      false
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
      None,
      false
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
      None,
      false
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
      kms: false,
      name: String::from("sp-cred-key"),
      default: false,
      app: false,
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
  let stored = sp::update_provider(
    UpdateProvider {
      certificate: None,
      certificate_key: None,
      certificate_path: None,
      certificate_key_path: None,
      clear_credential: None,
      poll_interval_secs: None,
      id: vault.id.clone(),
      name: None,
      endpoint: None,
      auth_endpoint: None,
      credential_id: None,
      credential: None,
      encryption_key: None,
      token_path: None,
      cache_ttl_secs: Some(300),
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      jwt_path: None,
    },
    sp::UpdateCredential::Inline(
      key.id.clone(),
      encrypted_data("sp"),
      None,
    ),
    sp::ClearFields {
      credential_id: false,
      jwt_path: false,
      ..Default::default()
    },
    |_, _| Ok(()),
    |_| Ok(()),
  )
  .await
  .unwrap();
  assert!(stored.credential_set);
  assert!(stored.token_path.is_none());
  assert_eq!(stored.cache_ttl_secs, 300);
  assert_eq!(
    sp::get_provider_credential(&vault.id)
      .await
      .unwrap()
      .unwrap()
      .data,
    encrypted_data("sp").data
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
  let filed = sp::update_provider(
    UpdateProvider {
      certificate: None,
      certificate_key: None,
      certificate_path: None,
      certificate_key_path: None,
      clear_credential: None,
      poll_interval_secs: None,
      id: vault.id.clone(),
      name: None,
      endpoint: None,
      auth_endpoint: None,
      credential_id: None,
      credential: None,
      encryption_key: None,
      token_path: Some(String::from("/run/secrets/vault-token")),
      cache_ttl_secs: None,
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      jwt_path: None,
    },
    sp::UpdateCredential::Clear,
    sp::ClearFields {
      credential_id: false,
      jwt_path: false,
      ..Default::default()
    },
    |_, _| Ok(()),
    |_| Ok(()),
  )
  .await
  .unwrap();
  assert!(!filed.credential_set);
  assert!(
    sp::get_provider_credential(&vault.id)
      .await
      .unwrap()
      .is_none()
  );

  // The credential id sets like any optional field, and the clear
  // flag NULLs it (an absent field leaves it unchanged).
  let with_role = sp::update_provider(
    UpdateProvider {
      certificate: None,
      certificate_key: None,
      certificate_path: None,
      certificate_key_path: None,
      clear_credential: None,
      poll_interval_secs: None,
      id: vault.id.clone(),
      name: None,
      endpoint: None,
      auth_endpoint: None,
      credential_id: Some(String::from("approle-role-id")),
      credential: None,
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
    },
    sp::UpdateCredential::Keep,
    sp::ClearFields {
      credential_id: false,
      jwt_path: false,
      ..Default::default()
    },
    |_, _| Ok(()),
    |_| Ok(()),
  )
  .await
  .unwrap();
  assert_eq!(
    with_role.credential_id.as_deref(),
    Some("approle-role-id")
  );
  let kept = sp::update_provider(
    UpdateProvider {
      certificate: None,
      certificate_key: None,
      certificate_path: None,
      certificate_key_path: None,
      clear_credential: None,
      poll_interval_secs: None,
      id: vault.id.clone(),
      name: None,
      endpoint: None,
      auth_endpoint: None,
      credential_id: None,
      credential: None,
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
    },
    sp::UpdateCredential::Keep,
    sp::ClearFields {
      credential_id: false,
      jwt_path: false,
      ..Default::default()
    },
    |_, _| Ok(()),
    |_| Ok(()),
  )
  .await
  .unwrap();
  assert_eq!(kept.credential_id.as_deref(), Some("approle-role-id"));
  let cleared = sp::update_provider(
    UpdateProvider {
      certificate: None,
      certificate_key: None,
      certificate_path: None,
      certificate_key_path: None,
      clear_credential: None,
      poll_interval_secs: None,
      id: vault.id.clone(),
      name: None,
      endpoint: None,
      auth_endpoint: None,
      credential_id: None,
      credential: None,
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
    },
    sp::UpdateCredential::Keep,
    sp::ClearFields {
      credential_id: true,
      jwt_path: false,
      ..Default::default()
    },
    |_, _| Ok(()),
    |_| Ok(()),
  )
  .await
  .unwrap();
  assert!(cleared.credential_id.is_none());

  // Archiving the provider suspends resolution but KEEPS the
  // mappings.
  let archived =
    sp::delete_provider(vault.id.0.clone()).await.unwrap();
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
    sp::restore_provider(vault.id.clone()).await.unwrap();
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
  sp::delete_provider(vault.id.0.clone()).await.unwrap();
  sp::delete_provider(vault.id.0.clone()).await.unwrap();
  assert_eq!(
    sp::get_provider(&vault.id.0).await.unwrap_err().status,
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
  assert_eq!(
    sm::count_secret_mappings(None, false).await.unwrap(),
    0
  );

  // A credential move is compare-and-swap on the envelope it read
  // (like every other envelope move): an UpdateProvider that
  // stored a fresh credential in between is never silently
  // reverted to the old one.
  let cas = sp::create_provider(sp::CreateProviderQuery {
    kms_id: None,
    certificate_path: None,
    certificate_key_path: None,
    poll_interval_secs: 300,
    id: new_id(),
    name: String::from("vault-cas"),
    kind: ProviderKind::Vault,
    endpoint: String::from("https://vault.example.com:8200"),
    auth_endpoint: None,
    credential_id: None,
    token_path: None,
    encryption_key: Some(crate::db::sql::id_uuid(&key.id).unwrap()),
    credential: Some(encrypted_data("sp-cas")),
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
  let read =
    sp::get_provider_credential(&cas.id).await.unwrap().unwrap();
  // The concurrent credential update lands after the move read
  // the envelope it means to rewrap.
  assert!(
    sp::update_provider_credential_if(
      &cas.id,
      &key.id,
      encrypted_data("sp-cas-new"),
      &read.key,
    )
    .await
    .unwrap()
  );
  let refused = crate::encryption::store_moved_credential(
    &cas,
    &key.id,
    encrypted_data("sp-cas-moved"),
    &read.key,
  )
  .await
  .expect_err("a move from a stale read must not land");
  assert_eq!(refused.status, axum::http::StatusCode::CONFLICT);
  let current =
    sp::get_provider_credential(&cas.id).await.unwrap().unwrap();
  assert_eq!(
    current.data,
    encrypted_data("sp-cas-new").data,
    "the concurrent credential survives the refused move"
  );
  // Guarded on the envelope the row actually holds, it lands.
  crate::encryption::store_moved_credential(
    &cas,
    &key.id,
    encrypted_data("sp-cas-moved"),
    &current.key,
  )
  .await
  .unwrap();
  assert_eq!(
    sp::get_provider_credential(&cas.id)
      .await
      .unwrap()
      .unwrap()
      .data,
    encrypted_data("sp-cas-moved").data
  );
  sp::delete_provider(cas.id.0.clone()).await.unwrap();
  sp::delete_provider(cas.id.0.clone()).await.unwrap();

  // Endpoints never carry URL userinfo: a token pasted in as
  // `https://<token>@host` would ride along everywhere the
  // endpoint shows up, where a credential never goes. 400 at
  // create and at update, before any connection is attempted
  // (`http://` stays allowed here, in-cluster OpenBao is common).
  use cicada_client::api::write::CreateProvider;
  use mogh_resolver::Resolve as _;
  let args = write_args(admin_client("sp-endpoint-admin").await);
  let refused = CreateProvider {
    kms_id: None,
    certificate: None,
    certificate_key: None,
    certificate_path: None,
    certificate_key_path: None,
    poll_interval_secs: None,
    name: String::from("vault-userinfo"),
    kind: ProviderKind::Vault,
    endpoint: String::from("https://token@vault.example.com:8200"),
    auth_endpoint: None,
    credential_id: None,
    credential: None,
    encryption_key: None,
    token_path: Some(String::from("/run/secrets/vault-token")),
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
  let refused = UpdateProvider {
    certificate: None,
    certificate_key: None,
    certificate_path: None,
    certificate_key_path: None,
    clear_credential: None,
    poll_interval_secs: None,
    id: barbican.id.clone(),
    name: None,
    endpoint: None,
    auth_endpoint: Some(String::from(
      "https://user:password@keystone.example.com:5000",
    )),
    credential_id: None,
    credential: None,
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
  .resolve(&args)
  .await
  .expect_err("userinfo endpoints are refused");
  assert_eq!(refused.status, axum::http::StatusCode::BAD_REQUEST);
  assert_eq!(
    sp::get_provider(&barbican.id.0)
      .await
      .unwrap()
      .auth_endpoint
      .as_deref(),
    Some("https://keystone.example.com:5000"),
    "the refused update leaves the endpoint alone"
  );

  // auth_endpoint is Barbican's Keystone endpoint: any other kind
  // is refused it at create, never silently drops it.
  let refused = CreateProvider {
    kms_id: None,
    certificate: None,
    certificate_key: None,
    certificate_path: None,
    certificate_key_path: None,
    poll_interval_secs: None,
    name: String::from("vault-auth-endpoint"),
    kind: ProviderKind::Vault,
    endpoint: String::from("https://vault.example.com:8200"),
    auth_endpoint: Some(String::from(
      "https://keystone.example.com:5000",
    )),
    credential_id: None,
    credential: None,
    encryption_key: None,
    token_path: Some(String::from("/run/secrets/vault-token")),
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
  .resolve(&args)
  .await
  .expect_err(
    "'auth_endpoint' only applies to 'Barbican' and 'OvhKms'",
  );
  assert_eq!(refused.status, axum::http::StatusCode::BAD_REQUEST);
  assert!(
    format!("{:#}", refused.error).contains("auth_endpoint"),
    "{:#}",
    refused.error
  );

  // Cicada providers (another Cicada Core): the auth mode follows
  // `credential_id` (set: the remote api key, the credential its
  // secret; unset: the credential is a signing key's private key),
  // and a config that cannot work is refused before anything
  // reaches the remote (400, nothing created): `auth_endpoint`, a
  // key id that is no remote api key, a credential of the wrong
  // mode or form (never echoed back), and an endpoint that is no
  // http(s) url of a host.
  let signing =
    mogh_pki::EncodedKeyPair::generate(mogh_pki::PkiKind::Signature)
      .unwrap();
  let cicada =
    |credential_id: Option<&str>, credential: &str| CreateProvider {
      kms_id: None,
      certificate: None,
      certificate_key: None,
      certificate_path: None,
      certificate_key_path: None,
      poll_interval_secs: None,
      name: String::from("sp-cicada-refused"),
      kind: ProviderKind::Cicada,
      endpoint: String::from("https://cicada.example.com"),
      auth_endpoint: None,
      credential_id: credential_id.map(String::from),
      credential: Some(String::from(credential)),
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
    };
  let providers = sp::count_providers(None).await.unwrap();
  let public_pem = signing.public.as_pem();
  for (request, expected) in [
    (
      CreateProvider {
        auth_endpoint: Some(String::from(
          "https://keystone.example.com:5000",
        )),
        ..cicada(None, signing.private.as_str())
      },
      "'auth_endpoint' only applies to 'Barbican' and 'OvhKms'",
    ),
    (
      cicada(Some("role-id"), "S_sp_cicada_secret_S"),
      "must be the remote api key (K_…_K)",
    ),
    // The combined `key:secret` form: the key goes in
    // credential_id.
    (
      cicada(Some("K_sp_cicada_K"), "K_sp_cicada_K:S_sp_cicada_S"),
      "goes in 'credential_id'",
    ),
    (
      cicada(Some("K_sp_cicada_K"), "not-an-api-secret"),
      "the remote api key's secret (S_…_S)",
    ),
    // Signing key mode (no credential_id): an api secret, a public
    // key (PEM or spki base64), and a short raw key.
    (
      cicada(None, "S_sp_cicada_secret_S"),
      "looks like an api key",
    ),
    (cicada(None, &public_pem), "is a public key"),
    (cicada(None, signing.public.as_str()), "is a public key"),
    (cicada(None, "shortkey"), "A raw key is not accepted"),
    (
      CreateProvider {
        endpoint: String::from("file:///var/lib/cicada"),
        ..cicada(None, signing.private.as_str())
      },
      "must be an https:// (or http://) url",
    ),
    (
      CreateProvider {
        endpoint: String::from("https://cicada.example.com/#f"),
        ..cicada(None, signing.private.as_str())
      },
      "must not carry a query or a fragment",
    ),
    (
      CreateProvider {
        endpoint: String::from("https://cicada.example.com/?q=1"),
        ..cicada(None, signing.private.as_str())
      },
      "must not carry a query or a fragment",
    ),
  ] {
    let credential = request.credential.clone().unwrap_or_default();
    let refused = request
      .resolve(&args)
      .await
      .expect_err("the Cicada config is refused");
    let message = format!("{:#}", refused.error);
    assert_eq!(
      refused.status,
      axum::http::StatusCode::BAD_REQUEST,
      "{message}"
    );
    assert!(message.contains(expected), "{expected}: {message}");
    assert!(
      !message.contains(&credential),
      "the credential is echoed: {message}"
    );
  }
  assert_eq!(sp::count_providers(None).await.unwrap(), providers);

  sp::delete_provider(barbican.id.0.clone()).await.unwrap();
  sp::delete_provider(barbican.id.0.clone()).await.unwrap();
  query::encryption_key::delete_encryption_key(key.id.0.clone())
    .await
    .unwrap();
  query::encryption_key::delete_encryption_key(key.id.0)
    .await
    .unwrap();
}
