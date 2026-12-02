//! The inline credentials of the secret, filesystem and key
//! providers: decrypted under the key they rest under when read.

use axum::http::StatusCode;
use cicada_client::entities::{
  encryption_key::EncryptionKeyRecord,
  provider::{ProviderId, ProviderKind},
};
use secrecy::ExposeSecret as _;

use super::{cicada_mock::MockCore, *};

/// A provider's inline credential decrypts under the key it rests
/// under when it is read, never the key of a provider record read
/// before: a credential moved onto another key in between
/// (Update*ProviderEncryptionKey, a key-wide rotation) failed with
/// "Decryption failed" (a secret provider's interpolations, a
/// filesystem provider's syncs) until the next read. And one under
/// a key awaiting initialization answers 409, recognizably so (as
/// a local secret under that key does), where it was a 500.
pub(super) async fn provider_credentials_suite() {
  let k1 = seeded_memory_key("pc-k1", 161).await;
  let k2 = seeded_memory_key("pc-k2", 162).await;
  let cold = seeded_memory_key("pc-cold", 163).await;
  let key_uuid = |key: &cicada_client::entities::encryption_key::EncryptionKeyRecord| {
    crate::db::sql::id_uuid(&key.id).unwrap()
  };

  // ==== a secret provider (Vault: the token reaches the probe) ====
  let vault = MockCore::start().await;
  let probe_path = "/v1/auth/token/lookup-self";
  let secret_provider =
    async |name: &str, key: &EncryptionKeyRecord| {
      let id = crate::db::sql::new_id();
      let typed = ProviderId::from_u128(id.as_u128());
      let credential = crate::encryption::encrypt_data(
        &key.id.0,
        &inline_token(&format!("{name}-token")),
        &typed.0,
      )
      .await
      .unwrap();
      query::provider::create_provider(
        query::provider::CreateProviderQuery {
          kms_id: None,
          certificate_path: None,
          certificate_key_path: None,
          poll_interval_secs: 300,
          id,
          name: String::from(name),
          kind: ProviderKind::Vault,
          endpoint: vault.endpoint(),
          auth_endpoint: None,
          credential_id: None,
          token_path: None,
          encryption_key: Some(key_uuid(key)),
          credential: Some(credential),
          cache_ttl_secs: 60,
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
      .unwrap()
    };
  let moved = secret_provider("pc-secret", &k1).await;
  let secret_provider_id = moved.id.0.clone();
  // Read before its credential moves onto k2.
  let stale = moved.clone();
  crate::encryption::move_provider_credential(
    query::provider::get_provider(&moved.id.0).await.unwrap(),
    Some(&k2.id),
  )
  .await
  .unwrap();
  vault.script(probe_path, StatusCode::OK, r#"{"data": {}}"#);
  crate::providers::probe_provider(&stale, None)
    .await
    .unwrap();
  assert_eq!(
    vault
      .seen_at(probe_path)
      .pop()
      .unwrap()
      .header("x-vault-token"),
    Some("pc-secret-token")
  );
  let cold_secret = secret_provider("pc-secret-cold", &cold).await;

  // ==== a filesystem provider ====
  let filesystem_provider =
    async |name: &str, key: &EncryptionKeyRecord| {
      let id = crate::db::sql::new_id();
      let typed = ProviderId::from_u128(id.as_u128());
      let credential = crate::encryption::encrypt_data(
        &key.id.0,
        &inline_token(&format!("{name}-token")),
        &typed.0,
      )
      .await
      .unwrap();
      query::provider::create_provider(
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
          id,
          name: String::from(name),
          kind: ProviderKind::Git,
          endpoint: format!("https://{name}.pc.invalid"),
          credential_id: None,
          poll_interval_secs: 300,
          token_path: None,
          encryption_key: Some(key_uuid(key)),
          credential: Some(credential),
          jwt_path: None,
        },
      )
      .await
      .unwrap()
    };
  let moved = filesystem_provider("pc-fs", &k1).await;
  let filesystem_provider_id = moved.id.0.clone();
  let stale = moved.clone();
  crate::encryption::move_provider_credential(
    query::provider::get_provider(&moved.id.0).await.unwrap(),
    Some(&k2.id),
  )
  .await
  .unwrap();
  let token = crate::filesystem_providers::git_token(
    &stale,
    crate::providers::resolve_credential(&stale).await.unwrap(),
  )
  .await
  .unwrap()
  .unwrap();
  assert_eq!(token.expose_secret(), "pc-fs-token");
  let cold_filesystem =
    filesystem_provider("pc-fs-cold", &cold).await;

  // ==== a key provider (already read its key with the envelope) ====
  let key_provider = async |name: &str, key: &EncryptionKeyRecord| {
    let id = crate::db::sql::new_id();
    let typed = ProviderId::from_u128(id.as_u128());
    let credential = crate::encryption::encrypt_data(
      &key.id.0,
      format!(r#"{{"token": "{name}-token"}}"#).as_bytes(),
      &typed.0,
    )
    .await
    .unwrap();
    query::provider::create_provider(
      query::provider::CreateProviderQuery {
        cache_ttl_secs: 120,
        poll_interval_secs: 300,
        id,
        name: String::from(name),
        kind: ProviderKind::Vault,
        endpoint: format!("https://{name}.pc.invalid"),
        auth_endpoint: None,
        kms_id: None,
        credential_id: None,
        token_path: None,
        certificate_path: None,
        certificate_key_path: None,
        encryption_key: Some(key_uuid(key)),
        credential: Some(credential),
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
    .unwrap()
  };
  let moved = key_provider("pc-key", &k1).await;
  let key_provider_id = moved.id.0.clone();
  let stale = moved.clone();
  crate::encryption::move_provider_credential(
    query::provider::get_provider(&moved.id.0).await.unwrap(),
    Some(&k2.id),
  )
  .await
  .unwrap();
  let credential = crate::providers::resolve_key_credential(&stale)
    .await
    .unwrap()
    .unwrap();
  assert_eq!(
    credential.token.unwrap().expose_secret(),
    "pc-key-token"
  );
  let cold_key = key_provider("pc-key-cold", &cold).await;

  // ==== under a key awaiting initialization: 409 ====
  crate::encryption::encryption_keys().remove(&cold.id.0);
  let awaits = |result: mogh_error::Result<()>, what: &str| {
    let Err(err) = result else {
      panic!("{what} must be refused");
    };
    assert_eq!(
      err.status,
      StatusCode::CONFLICT,
      "{what}: {:#}",
      err.error
    );
    assert!(
      crate::encryption::is_not_initialized(&err),
      "{what}: {:#}",
      err.error
    );
  };
  awaits(
    crate::providers::probe_provider(&cold_secret, None).await,
    "the secret provider's credential",
  );
  awaits(
    crate::providers::resolve_credential(&cold_filesystem)
      .await
      .map(|_| ()),
    "the filesystem provider's credential",
  );
  awaits(
    crate::providers::resolve_key_credential(&cold_key)
      .await
      .map(|_| ()),
    "the key provider's credential",
  );
  // An interpolation through a mapping on that secret provider:
  // the 409 a local secret under the key gets (it was a 500, the
  // mapping's error losing its status), naming the mapping.
  let env = query::environment::create_environment(
    cicada_client::api::write::CreateEnvironment {
      checkpoint_retention: None,
      parent: None,
      name: String::from("pc-env"),
      description: String::new(),
      encryption_key: Some(k2.id.clone()),
    },
  )
  .await
  .unwrap();
  let mapping = query::secret_mapping::create_secret_mapping(
    query::secret_mapping::CreateSecretMappingQuery {
      id: crate::db::sql::new_id(),
      name: String::from("pc-mapping"),
      environment: crate::db::sql::id_uuid(&env.id).unwrap(),
      provider: crate::db::sql::id_uuid(&cold_secret.id).unwrap(),
      position: 0,
      mode: cicada_client::entities::secret_mapping::SecretMappingMode::Map,
      path: String::from("kv/app"),
      field: None,
    },
  )
  .await
  .unwrap();
  let interpolated = crate::interpolate::interpolate_secrets(
    mogh_encryption::Zeroizing::new(String::from("V=[[NAME]]")),
    cicada_client::entities::InterpolationMode::Brackets,
    std::slice::from_ref(&env.id),
  )
  .await
  .map(|_| ());
  let message = interpolated
    .as_ref()
    .err()
    .map(|err| format!("{:#}", err.error))
    .unwrap_or_default();
  awaits(interpolated, "an interpolation through the mapping");
  assert!(
    message.contains("pc-mapping") && message.contains("pc-cold"),
    "{message}"
  );
  // The env file and secrets exports through it: the same 409 (a
  // 500 while the enumeration's error lost its status), naming
  // the mapping and the key.
  {
    use mogh_resolver::Resolve as _;
    let exporter = user_client("pc-exporter", true, Vec::new()).await;
    let environments = vec![env.id.0.clone()];
    let exported = cicada_client::api::read::GetEnvironmentEnvFile {
      environments: environments.clone(),
      local_only: false,
      keys: Vec::new(),
    }
    .resolve(&read_args(exporter.clone()))
    .await
    .map(|_| ());
    let message = exported
      .as_ref()
      .err()
      .map(|err| format!("{:#}", err.error))
      .unwrap_or_default();
    awaits(exported, "an env file export through the mapping");
    assert!(
      message.contains("pc-mapping") && message.contains("pc-cold"),
      "{message}"
    );
    awaits(
      cicada_client::api::read::GetEnvironmentSecrets {
        environments,
        local_only: false,
        keys: Vec::new(),
      }
      .resolve(&read_args(exporter.clone()))
      .await
      .map(|_| ()),
      "a secrets export through the mapping",
    );
    if let crate::auth::middleware::Client::User(user) = exporter {
      query::user::delete_user(user.id).await.unwrap();
    }
  }
  query::secret_mapping::delete_secret_mapping(mapping.id.0.clone())
    .await
    .unwrap();
  purge_env(&env.id).await;

  // Purged again: the providers, then their keys.
  for id in [&cold_secret.id.0, &secret_provider_id] {
    for _ in 0..2 {
      query::provider::delete_provider(id.clone()).await.unwrap();
    }
  }
  for id in [&cold_filesystem.id.0, &filesystem_provider_id] {
    for _ in 0..2 {
      query::provider::delete_provider(id.clone()).await.unwrap();
    }
  }
  for id in [&cold_key.id.0, &key_provider_id] {
    for _ in 0..2 {
      query::provider::delete_provider(id.clone()).await.unwrap();
    }
  }
  for key in [&k1.id, &k2.id, &cold.id] {
    purge_key(key).await;
  }
}
