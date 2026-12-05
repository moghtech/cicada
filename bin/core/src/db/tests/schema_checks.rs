//! The schema's CHECK constraints and the write-side guards /
//! validations that front them: each rule is refused with a 400 by
//! its handler before the database sees it, and a write that slips
//! past (or races) the handler maps to a client error through
//! [conflict_on_unique_violation], never a 500.

use cicada_client::{
  api::write::{
    CreateProvider, CreateSecretMapping, UpdateProvider,
    UpdateSecretMapping,
  },
  entities::{
    encryption_key::EncryptionKeyId, provider::ProviderKind,
    secret_mapping::SecretMappingMode,
  },
};
use mogh_error::StatusCode;
use mogh_resolver::Resolve as _;

use super::*;
use crate::db::{
  query::{
    encryption_key as ek, provider as fp, provider as kp,
    provider as sp, secret_mapping as sm,
  },
  sql::{conflict_on_unique_violation, id_uuid, new_id, query_dyn},
};

/// The client error a raw statement's failure maps to, and its
/// message.
fn mapped(e: sqlx::Error) -> (StatusCode, String) {
  let e = conflict_on_unique_violation(
    mogh_error::anyhow::Error::from(e).into(),
  );
  (e.status, format!("{:#}", e.error))
}

/// A raw statement expected to violate `constraint`: 400 naming it.
async fn refused_check(
  sql: &'static str,
  id: uuid::Uuid,
  constraint: &str,
) {
  let e = sqlx::query(sql)
    .bind(id)
    .execute(crate::db::pool())
    .await
    .expect_err(constraint);
  let db = e.as_database_error().expect("a database error");
  assert_eq!(db.code().as_deref(), Some("23514"), "{sql}");
  assert_eq!(db.constraint(), Some(constraint), "{sql}");
  let (status, message) = mapped(e);
  assert_eq!(status, StatusCode::BAD_REQUEST, "{message}");
  assert!(message.contains(constraint), "{message}");
}

pub(super) async fn schema_checks_suite() {
  let admin = write_args(admin_client("sc-admin").await);

  // The content tables keep their ciphertext as bytes, every other
  // envelope column stays text (db::payload): `data_data` of the
  // supporter key, and each envelope column but these three.
  let types: Vec<(String, String, String)> = sqlx::query_as(
    "SELECT table_name::text, column_name::text, data_type::text \
    FROM information_schema.columns \
    WHERE table_schema = current_schema() \
      AND column_name ~ '_(key|key_nonce|data|data_nonce)$' \
      AND table_name IN ('nodes', 'secrets', 'checkpoints', \
        'supporter_key', 'providers', 'login_providers', \
        'trusted_issuers', 'users', 'encryption_key_parts') \
      AND column_name NOT IN ('encryption_key', 'totp_encryption_key', \
        'split_key') \
    ORDER BY 1, 2",
  )
  .fetch_all(crate::db::pool())
  .await
  .unwrap();
  let bytea = types
    .iter()
    .filter(|(_, _, ty)| ty == "bytea")
    .map(|(table, column, _)| format!("{table}.{column}"))
    .collect::<Vec<_>>();
  assert_eq!(
    bytea,
    [
      "checkpoints.data_data",
      "nodes.data_data",
      "secrets.data_data"
    ]
  );
  assert!(
    types
      .iter()
      .filter(|(_, _, ty)| ty != "bytea")
      .all(|(_, _, ty)| ty == "text"),
    "{types:?}"
  );
  assert!(types.len() > 3 * 4, "{types:?}");

  // 1.1: filesystem provider poll intervals stay within 100 years,
  // so the poller's interval arithmetic stays in range.
  let refused = CreateProvider {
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
    name: String::from("sc-fp-poll"),
    kind: ProviderKind::Git,
    endpoint: String::from("https://sc-fp.example.com"),
    poll_interval_secs: Some(fp::MAX_POLL_INTERVAL_SECS + 1),
    credential: None,
    encryption_key: None,
    token_path: None,
    jwt_path: None,
  }
  .resolve(&admin)
  .await
  .expect_err("a poll interval past 100 years is refused");
  assert_eq!(refused.status, StatusCode::BAD_REQUEST);
  assert!(
    format!("{:#}", refused.error).contains("poll interval"),
    "{:#}",
    refused.error
  );
  let refused = CreateProvider {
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
    name: String::from("sc-fp-poll"),
    kind: ProviderKind::Git,
    endpoint: String::from("https://sc-fp.example.com"),
    // Would wrap negative through an `as i64` cast.
    poll_interval_secs: Some(u64::MAX),
    credential: None,
    encryption_key: None,
    token_path: None,
    jwt_path: None,
  }
  .resolve(&admin)
  .await
  .expect_err("u64::MAX is refused");
  assert_eq!(refused.status, StatusCode::BAD_REQUEST);
  let provider = CreateProvider {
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
    name: String::from("sc-fp-poll"),
    kind: ProviderKind::Git,
    endpoint: String::from("https://sc-fp.example.com"),
    poll_interval_secs: Some(fp::MAX_POLL_INTERVAL_SECS),
    credential: None,
    encryption_key: None,
    token_path: None,
    jwt_path: None,
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(provider.poll_interval_secs, fp::MAX_POLL_INTERVAL_SECS);
  let refused = UpdateProvider {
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
    id: provider.id.clone(),
    name: None,
    endpoint: None,
    poll_interval_secs: Some(u64::MAX),
    credential: None,
    encryption_key: None,
    token_path: None,
    clear_credential: None,
    jwt_path: None,
  }
  .resolve(&admin)
  .await
  .expect_err("the update validates too");
  assert_eq!(refused.status, StatusCode::BAD_REQUEST);
  // The longest interval keeps the poll query in range, with a
  // sync stamp to subtract from.
  sqlx::query("UPDATE providers SET last_sync = now() WHERE id = $1")
    .bind(id_uuid(&provider.id).unwrap())
    .execute(crate::db::pool())
    .await
    .unwrap();
  let due = fp::list_providers_to_sync().await.unwrap();
  assert!(!due.iter().any(|p| p.id == provider.id));
  refused_check(
    "UPDATE providers SET poll_interval_secs = -1 \
    WHERE id = $1",
    id_uuid(&provider.id).unwrap(),
    "providers_poll_interval_range",
  )
  .await;
  refused_check(
    "UPDATE providers \
    SET poll_interval_secs = 3153600001 WHERE id = $1",
    id_uuid(&provider.id).unwrap(),
    "providers_poll_interval_range",
  )
  .await;

  // 1.4: a provider still sourcing a filesystem cannot be purged
  // under it (RESTRICT, 23001: "still referenced", a 400).
  let sourced = query::filesystem::create_filesystem(
    cicada_client::api::write::CreateFilesystem {
      provider: Some(provider.id.clone()),
      repo: Some(String::from("org/sc")),
      ..filesystem_body("sc-sourced")
    },
  )
  .await
  .unwrap();
  let e = sqlx::query("DELETE FROM providers WHERE id = $1")
    .bind(id_uuid(&provider.id).unwrap())
    .execute(crate::db::pool())
    .await
    .expect_err("the sourced filesystem pins its provider");
  assert_eq!(
    e.as_database_error().unwrap().code().as_deref(),
    Some("23001")
  );
  let (status, message) = mapped(e);
  assert_eq!(status, StatusCode::BAD_REQUEST);
  assert!(message.contains("still referenced"), "{message}");
  purge_fs(&sourced.id).await;
  fp::delete_provider(provider.id.0.clone()).await.unwrap();
  fp::delete_provider(provider.id.0.clone()).await.unwrap();

  // 1.2: secret provider cache ttls and mapping positions must fit
  // the BIGINT columns (an `as i64` cast wrapped them negative, and
  // a wrapped position resolved first).
  let refused = CreateProvider {
    kms_id: None,
    certificate: None,
    certificate_key: None,
    certificate_path: None,
    certificate_key_path: None,
    poll_interval_secs: None,
    name: String::from("sc-sp-ttl"),
    kind: ProviderKind::Vault,
    endpoint: String::from("https://sc-sp.invalid"),
    auth_endpoint: None,
    credential_id: None,
    credential: None,
    encryption_key: None,
    token_path: Some(String::from("/run/secrets/sc-sp")),
    cache_ttl_secs: Some(u64::MAX),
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
  .await
  .expect_err("a ttl past i64::MAX is refused before any probe");
  assert_eq!(refused.status, StatusCode::BAD_REQUEST);
  assert!(
    format!("{:#}", refused.error).contains("cache_ttl_secs"),
    "{:#}",
    refused.error
  );
  let secret_provider =
    sp::create_provider(sp::CreateProviderQuery {
      kms_id: None,
      certificate_path: None,
      certificate_key_path: None,
      poll_interval_secs: 300,
      id: new_id(),
      name: String::from("sc-sp"),
      kind: ProviderKind::Vault,
      endpoint: String::from("https://sc-sp.invalid"),
      auth_endpoint: None,
      credential_id: None,
      token_path: Some(String::from("/run/secrets/sc-sp")),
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
  let refused = UpdateProvider {
    certificate: None,
    certificate_key: None,
    certificate_path: None,
    certificate_key_path: None,
    clear_credential: None,
    poll_interval_secs: None,
    id: secret_provider.id.clone(),
    name: None,
    endpoint: None,
    auth_endpoint: None,
    credential_id: None,
    credential: None,
    encryption_key: None,
    token_path: None,
    cache_ttl_secs: Some(i64::MAX as u64 + 1),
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
  .await
  .expect_err("the update validates too");
  assert_eq!(refused.status, StatusCode::BAD_REQUEST);
  assert_eq!(
    sp::get_provider(&secret_provider.id.0)
      .await
      .unwrap()
      .cache_ttl_secs,
    60
  );
  // The ttl is a setting of the provider's config, held by its
  // type instead of a CHECK (see config_columns_suite).

  let env = environment("sc-env").await;
  let refused = CreateSecretMapping {
    name: String::from("sc-mapping"),
    environment: env.clone(),
    provider: secret_provider.id.clone(),
    position: Some(u64::MAX),
    mode: Some(SecretMappingMode::Map),
    path: Some(String::from("secret/sc")),
    field: None,
  }
  .resolve(&admin)
  .await
  .expect_err("u64::MAX ('last') is refused, not wrapped to first");
  assert_eq!(refused.status, StatusCode::BAD_REQUEST);
  assert!(
    format!("{:#}", refused.error).contains("position"),
    "{:#}",
    refused.error
  );
  let mapping =
    sm::create_secret_mapping(sm::CreateSecretMappingQuery {
      id: new_id(),
      name: String::from("sc-mapping"),
      environment: id_uuid(&env).unwrap(),
      provider: id_uuid(&secret_provider.id).unwrap(),
      position: 0,
      mode: SecretMappingMode::Map,
      path: String::from("secret/sc"),
      field: None,
    })
    .await
    .unwrap();
  let update_position = |position| UpdateSecretMapping {
    id: mapping.id.clone(),
    name: None,
    environment: None,
    provider: None,
    position: Some(position),
    mode: None,
    path: None,
    field: None,
  };
  let refused = update_position(u64::MAX)
    .resolve(&admin)
    .await
    .expect_err("the update validates too");
  assert_eq!(refused.status, StatusCode::BAD_REQUEST);
  // So does the query layer.
  let refused = sm::update_secret_mapping(&update_position(u64::MAX))
    .await
    .expect_err("the query layer never casts");
  assert_eq!(refused.status, StatusCode::BAD_REQUEST);
  let moved = update_position(i64::MAX as u64)
    .resolve(&admin)
    .await
    .unwrap();
  assert_eq!(moved.position, i64::MAX as u64);
  refused_check(
    "UPDATE secret_mappings SET position = -1 WHERE id = $1",
    id_uuid(&mapping.id).unwrap(),
    "secret_mappings_position_nonneg",
  )
  .await;
  sm::delete_secret_mapping(mapping.id.0.clone())
    .await
    .unwrap();

  // 2.5: a provider names a key exactly when it holds an inline
  // credential envelope under it.
  let key = disk_key("sc-key").await;
  let key_uuid = id_uuid(&key.id).unwrap();
  let e = sp::create_provider(sp::CreateProviderQuery {
    kms_id: None,
    certificate_path: None,
    certificate_key_path: None,
    poll_interval_secs: 300,
    id: new_id(),
    name: String::from("sc-sp-stray-key"),
    kind: ProviderKind::Vault,
    endpoint: String::from("https://sc-sp.invalid"),
    auth_endpoint: None,
    credential_id: None,
    token_path: Some(String::from("/run/secrets/sc-sp")),
    encryption_key: Some(key_uuid),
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
  .expect_err("a key without a credential envelope is refused");
  let e = conflict_on_unique_violation(e);
  assert_eq!(e.status, StatusCode::BAD_REQUEST);
  assert!(
    format!("{:#}", e.error)
      .contains("providers_credential_envelope"),
    "{:#}",
    e.error
  );
  let e = fp::create_provider(fp::CreateProviderQuery {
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
    name: String::from("sc-fp-stray-key"),
    kind: ProviderKind::Git,
    endpoint: String::from("https://sc-fp.example.com"),
    poll_interval_secs: 0,
    token_path: None,
    encryption_key: Some(key_uuid),
    credential: None,
    jwt_path: None,
  })
  .await
  .expect_err("a key without a credential envelope is refused");
  let e = conflict_on_unique_violation(e);
  assert_eq!(e.status, StatusCode::BAD_REQUEST);
  assert!(
    format!("{:#}", e.error)
      .contains("providers_credential_envelope"),
    "{:#}",
    e.error
  );
  let e = kp::create_provider(kp::CreateProviderQuery {
    cache_ttl_secs: 120,
    poll_interval_secs: 300,
    id: new_id(),
    name: String::from("sc-kp-stray-key"),
    kind: ProviderKind::Vault,
    endpoint: String::from("https://sc-kp.invalid"),
    auth_endpoint: None,
    kms_id: None,
    credential_id: None,
    token_path: Some(String::from("/run/secrets/sc-kp")),
    certificate_path: None,
    certificate_key_path: None,
    encryption_key: Some(key_uuid),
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
  .expect_err("a stray bootstrap key pointer is refused");
  let e = conflict_on_unique_violation(e);
  assert_eq!(e.status, StatusCode::BAD_REQUEST);
  assert!(
    format!("{:#}", e.error)
      .contains("providers_credential_envelope"),
    "{:#}",
    e.error
  );
  sp::delete_provider(secret_provider.id.0.clone())
    .await
    .unwrap();
  sp::delete_provider(secret_provider.id.0.clone())
    .await
    .unwrap();

  // 2.6: node / secret data always names its key, and only files
  // hold data.
  let fs = keyed_filesystem("sc-fs", &key.id).await;
  let file = node(&fs.id, 1, "sc-file", NodeKind::File).await;
  let folder = node(&fs.id, 1, "sc-folder", NodeKind::Folder).await;
  query::node::update_node_data_checkpointed(
    file.id.clone(),
    &fs.id,
    key.id.clone(),
    encrypted_data("sc-file"),
    7,
    None,
  )
  .await
  .unwrap();
  refused_check(
    "UPDATE nodes SET encryption_key = NULL WHERE id = $1",
    id_uuid(&file.id).unwrap(),
    "nodes_data_keyed",
  )
  .await;
  refused_check(
    "UPDATE nodes SET kind = 'Folder' WHERE id = $1",
    id_uuid(&file.id).unwrap(),
    "nodes_data_on_files",
  )
  .await;
  refused_check(
    "UPDATE nodes SET encryption_key = (SELECT encryption_key \
    FROM filesystems WHERE id = nodes.filesystem) WHERE id = $1",
    id_uuid(&folder.id).unwrap(),
    "nodes_data_keyed",
  )
  .await;
  let secret = query::secret::create_secret_without_data(
    query::secret::CreateSecretQuery {
      checkpoint_retention: None,
      name: String::from("sc-secret"),
      environment: env.clone(),
      description: String::new(),
    },
  )
  .await
  .unwrap();
  refused_check(
    "UPDATE secrets SET encryption_key = (SELECT id FROM \
    encryption_keys WHERE name = 'sc-key') WHERE id = $1",
    id_uuid(&secret.id).unwrap(),
    "secrets_data_keyed",
  )
  .await;
  query::secret::update_secret_data(
    secret.id.clone(),
    key.id.clone(),
    encrypted_data("sc-secret"),
  )
  .await
  .unwrap();
  // The envelope's four columns are all or none.
  refused_check(
    "UPDATE nodes SET data_key_nonce = NULL WHERE id = $1",
    id_uuid(&file.id).unwrap(),
    "nodes_data_envelope",
  )
  .await;
  refused_check(
    "UPDATE secrets SET data_key_nonce = NULL WHERE id = $1",
    id_uuid(&secret.id).unwrap(),
    "secrets_data_envelope",
  )
  .await;
  // A checkpoint has exactly one target, an environment is never
  // its own parent.
  refused_check(
    "INSERT INTO checkpoints (id, encryption_key, data_key, \
      data_key_nonce, data_data, data_data_nonce, created_at, \
      updated_at) \
    SELECT $1, id, 'k', 'n', 'd', 'n', now(), now() \
    FROM encryption_keys WHERE archived IS NULL LIMIT 1",
    new_id(),
    "checkpoints_one_target",
  )
  .await;
  // A live checkpoint holds its whole envelope and key, a destroyed
  // version's tombstone none of it.
  let checkpoint = query::checkpoint::create_checkpoint_on(
    &mut crate::db::pool().acquire().await.unwrap(),
    query::checkpoint::CreateCheckpointQuery {
      id: checkpoint_id(),
      target: CheckpointTarget::Secret(secret.id.clone()),
      name: None,
      description: None,
      encryption_key: key.id.clone(),
      data: encrypted_data("sc-checkpoint"),
    },
  )
  .await
  .unwrap();
  let checkpoint_uuid = id_uuid(&checkpoint.id).unwrap();
  refused_check(
    "UPDATE checkpoints SET data_key = NULL WHERE id = $1",
    checkpoint_uuid,
    "checkpoints_destroyed_no_data",
  )
  .await;
  refused_check(
    "UPDATE checkpoints SET destroyed_at = now() WHERE id = $1",
    checkpoint_uuid,
    "checkpoints_destroyed_no_data",
  )
  .await;
  refused_check(
    "UPDATE checkpoints SET destroyed_at = now(), \
    encryption_key = NULL, data_key = NULL, data_key_nonce = NULL, \
    data_data = NULL WHERE id = $1",
    checkpoint_uuid,
    "checkpoints_destroyed_no_data",
  )
  .await;
  sqlx::query(
    "UPDATE checkpoints SET destroyed_at = now(), \
    encryption_key = NULL, data_key = NULL, data_key_nonce = NULL, \
    data_data = NULL, data_data_nonce = NULL WHERE id = $1",
  )
  .bind(checkpoint_uuid)
  .execute(crate::db::pool())
  .await
  .unwrap();
  refused_check(
    "UPDATE environments SET parent = id WHERE id = $1",
    id_uuid(&env).unwrap(),
    "environments_not_own_parent",
  )
  .await;
  // The supporter tables hold one row each.
  refused_check(
    "INSERT INTO supporter_key (id, encryption_key, data_key, \
      data_key_nonce, data_data, data_data_nonce, created_at, \
      updated_at) \
    SELECT 2, id, 'k', 'n', 'd', 'n', now(), now() \
    FROM encryption_keys WHERE $1::uuid IS NOT NULL \
      AND archived IS NULL ORDER BY created_at LIMIT 1",
    new_id(),
    "supporter_key_singleton",
  )
  .await;
  refused_check(
    "INSERT INTO supporter_branding (id, branding, created_at, \
      updated_at) \
    SELECT 2, '{}', now(), now() WHERE $1::uuid IS NOT NULL",
    new_id(),
    "supporter_branding_singleton",
  )
  .await;
  refused_check(
    "UPDATE secrets SET encryption_key = NULL WHERE id = $1",
    id_uuid(&secret.id).unwrap(),
    "secrets_data_keyed",
  )
  .await;
  // The rotation indexes name the key in their predicate (keeping
  // content writes HOT), and the unrotated counts still find the
  // envelope rows through it.
  for index in ["nodes_fs_key", "secrets_env_key"] {
    let def: String = sqlx::query_scalar(
      "SELECT indexdef FROM pg_indexes WHERE indexname = $1",
    )
    .bind(index)
    .fetch_one(crate::db::pool())
    .await
    .unwrap();
    assert!(
      def.ends_with("WHERE (encryption_key IS NOT NULL)"),
      "{def}"
    );
  }
  let other = disk_key("sc-key-other").await;
  assert_eq!(
    query::node::list_unrotated_nodes(&fs.id, &other.id)
      .await
      .unwrap()
      .len(),
    1,
    "the file holds data under another key; the folder holds none"
  );
  assert_eq!(
    query::secret::list_unrotated_secrets(&env, &other.id)
      .await
      .unwrap()
      .len(),
    1
  );
  assert_eq!(
    query::filesystem::get_filesystem(fs.id.0.clone())
      .await
      .unwrap()
      .unrotated_nodes,
    0
  );
  // The unrotated counts read the two index ranges around the
  // container's key, never a walk over every keyed row of the
  // container (each filesystem / environment read pays for them):
  // rows under a lower or a higher key than the container's, or a
  // container without a key, count what `IS DISTINCT FROM` counted.
  let (fs_uuid, env_uuid) =
    (id_uuid(&fs.id).unwrap(), id_uuid(&env).unwrap());
  let (file_uuid, secret_uuid) =
    (id_uuid(&file.id).unwrap(), id_uuid(&secret.id).unwrap());
  let env_key: Option<uuid::Uuid> = sqlx::query_scalar(
    "SELECT encryption_key FROM environments WHERE id = $1",
  )
  .bind(env_uuid)
  .fetch_one(crate::db::pool())
  .await
  .unwrap();
  // `other` is newer, so its uuid (v7) is the higher one.
  let (key_uuid, other_uuid) =
    (id_uuid(&key.id).unwrap(), id_uuid(&other.id).unwrap());
  let set_key =
    async |table: &str, id: uuid::Uuid, key: Option<uuid::Uuid>| {
      query_dyn(format!(
        "UPDATE {table} SET encryption_key = $1 WHERE id = $2"
      ))
      .bind(key)
      .bind(id)
      .execute(crate::db::pool())
      .await
      .unwrap();
    };
  for (container_key, row_key, unrotated) in [
    (Some(key_uuid), key_uuid, 0),
    (Some(other_uuid), key_uuid, 1),
    (Some(key_uuid), other_uuid, 1),
    (None, key_uuid, 1),
  ] {
    set_key("filesystems", fs_uuid, container_key).await;
    set_key("environments", env_uuid, container_key).await;
    set_key("nodes", file_uuid, Some(row_key)).await;
    set_key("secrets", secret_uuid, Some(row_key)).await;
    assert_eq!(
      query::filesystem::get_filesystem(fs.id.0.clone())
        .await
        .unwrap()
        .unrotated_nodes,
      unrotated,
      "{container_key:?} / {row_key}"
    );
    assert_eq!(
      query::environment::get_environment(&env.0)
        .await
        .unwrap()
        .unrotated_secrets,
      unrotated,
      "{container_key:?} / {row_key}"
    );
  }
  set_key("filesystems", fs_uuid, Some(key_uuid)).await;
  set_key("environments", env_uuid, env_key).await;
  set_key("nodes", file_uuid, Some(key_uuid)).await;
  set_key("secrets", secret_uuid, Some(key_uuid)).await;
  // The plan is read for how each count scans, not matched as
  // text: on statistics the earlier suites leave stale (and
  // autovacuum refreshes at its own times), near equal costs could
  // flip a count to another index with the container as a filter,
  // which failed a text match once in five runs. The tables are
  // analyzed first (in the check's transaction, rolled back with
  // it), and each range count must scan an index of the children
  // with its range as an index condition, whichever index and scan
  // type the planner takes: neither `IS DISTINCT FROM` (no index
  // range) nor an `OR` of the two ranges (a filter) can be one.
  let mut tx = crate::db::pool().begin().await.unwrap();
  sqlx::query("ANALYZE filesystems, environments, nodes, secrets")
    .execute(&mut *tx)
    .await
    .unwrap();
  for setting in ["enable_seqscan", "enable_bitmapscan"] {
    query_dyn(format!("SET LOCAL {setting} = off"))
      .execute(&mut *tx)
      .await
      .unwrap();
  }
  for (table, children, id) in [
    ("filesystems", "nodes", fs_uuid),
    ("environments", "secrets", env_uuid),
  ] {
    let cols = if table == "filesystems" {
      query::filesystem::record_cols(table)
    } else {
      query::environment::record_cols(table)
    };
    let plan: serde_json::Value = sqlx::Row::get(
      &query_dyn(format!(
        "EXPLAIN (COSTS OFF, FORMAT JSON) \
        SELECT {cols} FROM {table} WHERE id = $1"
      ))
      .bind(id)
      .fetch_one(&mut *tx)
      .await
      .unwrap(),
      0,
    );
    let mut nodes = Vec::new();
    plan_nodes(&plan, &mut nodes);
    for range in ["<", ">"] {
      let condition =
        format!("(encryption_key {range} {table}.encryption_key)");
      assert!(
        nodes.iter().any(|node| {
          node["Index Name"]
            .as_str()
            .is_some_and(|index| index.starts_with(children))
            && node["Index Cond"]
              .as_str()
              .is_some_and(|cond| cond.contains(&condition))
        }),
        "{range}: {plan:#}"
      );
    }
    assert!(
      !plan.to_string().contains("IS DISTINCT FROM"),
      "{plan:#}"
    );
  }
  tx.rollback().await.unwrap();
  checkpoint_retention_checks([
    ("environments", env_uuid),
    ("filesystems", fs_uuid),
    ("nodes", file_uuid),
    ("secrets", secret_uuid),
  ])
  .await;
  query::secret::delete_secret(secret.id.0.clone())
    .await
    .unwrap();
  query::secret::delete_secret(secret.id.0.clone())
    .await
    .unwrap();
  purge_fs(&fs.id).await;

  // 1.3: an archived key never holds the default / app flag.
  archived_key_flags(&key.id, &other.id).await;

  // Archived by the flag checks: one more delete purges it.
  ek::delete_encryption_key(other.id.0.clone()).await.unwrap();
  crate::encryption::encryption_keys().remove(&other.id.0);
  purge_key(&key.id).await;

  cicada_checks().await;
  config_column_checks().await;
  archived_key_guard_coverage().await;
  bump_trigger_coverage().await;
  log_target_kinds_and_node_perms().await;

  // A NUL in a text value (Postgres text cannot hold U+0000) is
  // the client's mistake on both dispatch paths: 400, refused up
  // front naming the field (names, group tags, descriptions,
  // checkpoint labels, search terms), never with the database's
  // error as the message (the central 22021 mapping is the
  // fallback for what nothing checks).
  nul_refusals(&admin.client).await;

  // 2.2: a token's user is its key's user; the table no longer
  // repeats it.
  let user_id: Option<String> = sqlx::query_scalar(
    "SELECT column_name::text FROM information_schema.columns \
    WHERE table_name = 'api_tokens' AND column_name = 'user_id'",
  )
  .fetch_optional(crate::db::pool())
  .await
  .unwrap();
  assert!(user_id.is_none());

  // 2.1 / 2.3 / 2.4: the index shapes.
  for (index, def) in [
    ("logs_created_at", "(created_at)"),
    (
      "logs_login",
      "(created_at) WHERE (operation = 'Login'::text)",
    ),
    ("logs_failed", "(created_at) WHERE (error IS NOT NULL)"),
    (
      "logs_writes",
      "(created_at) WHERE (operation = ANY (ARRAY['Create'::text, \
      'Update'::text, 'Archive'::text, 'Delete'::text]))",
    ),
    ("nodes_archived", "(archived) WHERE (archived IS NOT NULL)"),
    (
      "secrets_archived",
      "(archived) WHERE (archived IS NOT NULL)",
    ),
    ("secrets_environment_name", "(environment, name)"),
    // The version indexes carry the history listing too (the
    // version order is the creation order): no created_at index.
    (
      "checkpoints_node_version",
      "(node_id, version) WHERE (node_id IS NOT NULL)",
    ),
    (
      "checkpoints_secret_version",
      "(secret_id, version) WHERE (secret_id IS NOT NULL)",
    ),
    (
      "logs_search_trgm",
      "USING gin (log_search_text(method, actor_name, target_name, \
      ip, error) gin_trgm_ops)",
    ),
  ] {
    let found: String = sqlx::query_scalar(
      "SELECT indexdef FROM pg_indexes WHERE indexname = $1",
    )
    .bind(index)
    .fetch_one(crate::db::pool())
    .await
    .unwrap();
    assert!(found.ends_with(def), "{index}: {found}");
  }
  // The logs terms filter computes its text by the call the trigram
  // index holds, so the planner can serve it from the index. With
  // sequential scans off, the index is the one plan left.
  let mut tx = crate::db::pool().begin().await.unwrap();
  sqlx::query("SET LOCAL enable_seqscan = off")
    .execute(&mut *tx)
    .await
    .unwrap();
  let plan: Vec<String> =
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
      "EXPLAIN SELECT id FROM logs WHERE {} ILIKE '%term%'",
      crate::db::query::log::LOG_SEARCH_TEXT
    )))
    .fetch_all(&mut *tx)
    .await
    .unwrap();
  assert!(
    plan.iter().any(|line| line.contains("logs_search_trgm")),
    "{plan:#?}"
  );
  tx.rollback().await.unwrap();
  // Nothing searches checkpoint names across targets, nor api key
  // or signing key names but within one user's keys (narrowed by
  // the (user_id, name) unique index first): no trigram index the
  // planner could never use.
  let trigram: Vec<String> = sqlx::query_scalar(
    "SELECT indexname::text FROM pg_indexes \
    WHERE indexname IN ('checkpoints_name_trgm', \
      'api_keys_name_trgm', 'signing_keys_name_trgm')",
  )
  .fetch_all(crate::db::pool())
  .await
  .unwrap();
  assert!(trigram.is_empty(), "{trigram:?}");
}

/// Every LogTargetKind is a `logs.target_type` the enum CHECK takes
/// and the logs listing maps back, an unknown one is refused (400
/// through the mapping): an audit row outlives code versions, so a
/// kind the code no longer knows must never be stored. And
/// `nodes.perm` holds the u16 range the api takes and the mapper
/// reads it back as, nothing it would wrap.
async fn log_target_kinds_and_node_perms() {
  use cicada_client::entities::log::LogTargetKind::{self, *};
  // Exhaustive: a new variant fails to compile here until it is
  // listed (in the array too, and in the CHECK).
  let listed = |kind: LogTargetKind| match kind {
    Filesystem | Node | Secret | Environment | Provider
    | SecretMapping | LoginProvider | TrustedIssuer
    | EncryptionKey | Checkpoint | Policy | Role | User | Device
    | OnboardingKey | RecoveryKey | ApiKey | ApiToken
    | SigningKey => kind,
  };
  let kinds = [
    Filesystem,
    Node,
    Secret,
    Environment,
    Provider,
    SecretMapping,
    LoginProvider,
    TrustedIssuer,
    EncryptionKey,
    Checkpoint,
    Policy,
    Role,
    User,
    Device,
    OnboardingKey,
    RecoveryKey,
    ApiKey,
    ApiToken,
    SigningKey,
  ]
  .map(listed);
  for kind in kinds {
    sqlx::query(
      "INSERT INTO logs (id, operation, method, actor_type, \
        actor_id, actor_name, ip, target_type, created_at, \
        updated_at) \
      VALUES ($1, 'Read', 'SchemaCheckTargetKinds', 'System', \
        '00000000-0000-0000-0000-000000000000', 'Core', '0.0.0.0', \
        $2, now(), now())",
    )
    .bind(new_id())
    .bind(kind.as_ref())
    .execute(crate::db::pool())
    .await
    .unwrap();
  }
  let logs = query::log::list_logs(
    query::log::LogFilters::default(),
    &[String::from("SchemaCheckTargetKinds")],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  let mut mapped = logs
    .iter()
    .map(|log| log.target.as_ref().unwrap().kind)
    .collect::<Vec<_>>();
  mapped.sort_by_key(|kind| kind.as_ref().to_string());
  let mut expected = kinds.to_vec();
  expected.sort_by_key(|kind| kind.as_ref().to_string());
  assert_eq!(mapped, expected);
  refused_check(
    "INSERT INTO logs (id, operation, method, actor_type, actor_id, \
      actor_name, ip, target_type, created_at, updated_at) \
    VALUES ($1, 'Read', 'SchemaCheckTargetKinds', 'System', \
      '00000000-0000-0000-0000-000000000000', 'Core', '0.0.0.0', \
      'Retired', now(), now())",
    new_id(),
    "logs_target_type_check",
  )
  .await;
  sqlx::query(
    "DELETE FROM logs WHERE method = 'SchemaCheckTargetKinds'",
  )
  .execute(crate::db::pool())
  .await
  .unwrap();

  let fs = filesystem("sc-perm-fs").await;
  let folder = node(
    &fs.id,
    1,
    "sc-perm",
    cicada_client::entities::node::NodeKind::Folder,
  )
  .await;
  let folder_uuid = id_uuid(&folder.id).unwrap();
  // A file mode, at most 0o7777 (D25).
  for sql in [
    "UPDATE nodes SET perm = 4096 WHERE id = $1",
    "UPDATE nodes SET perm = 65536 WHERE id = $1",
    "UPDATE nodes SET perm = -1 WHERE id = $1",
  ] {
    refused_check(sql, folder_uuid, "nodes_perm_range").await;
  }
  sqlx::query("UPDATE nodes SET perm = 4095 WHERE id = $1")
    .bind(folder_uuid)
    .execute(crate::db::pool())
    .await
    .unwrap();
  let read = query::node::get_node_list_item(folder.id.clone())
    .await
    .unwrap();
  assert_eq!(read.perm, Some(0o7777));
  purge_fs(&fs.id).await;
}

/// Every column referencing an encryption key carries the
/// `refuse_archived_encryption_key` trigger, on insert and on an
/// update of that column: a table (or key column) added without it
/// would let its writes land on a key being archived (see the
/// key_archive_races suite). The exceptions land no ciphertext on
/// the key: the policy grant (`policy_encryption_keys`), which
/// outlives the archive like the other grants while the kms api
/// refuses an archived key itself, and a share's Split key
/// (`encryption_key_parts.split_key`), the owner of the share, which
/// rests under its part (`encryption_key`, guarded).
async fn archived_key_guard_coverage() {
  let references: Vec<(String, String)> = sqlx::query_as(
    "SELECT c.conrelid::regclass::text, a.attname::text
     FROM pg_constraint c
     JOIN pg_attribute a
       ON a.attrelid = c.conrelid AND a.attnum = ANY (c.conkey)
     WHERE c.contype = 'f'
       AND c.confrelid = 'encryption_keys'::regclass
       AND c.conrelid <> 'policy_encryption_keys'::regclass
       AND NOT (c.conrelid = 'encryption_key_parts'::regclass
         AND a.attname = 'split_key')
     ORDER BY 1, 2",
  )
  .fetch_all(crate::db::pool())
  .await
  .unwrap();
  assert_eq!(references.len(), 11, "{references:?}");
  let guarded: Vec<(String, String)> = sqlx::query_as(
    "SELECT t.tgrelid::regclass::text, a.attname::text
     FROM pg_trigger t
     JOIN pg_proc p ON p.oid = t.tgfoid
     JOIN pg_attribute a
       ON a.attrelid = t.tgrelid AND a.attnum = ANY (t.tgattr)
     WHERE p.proname = 'refuse_archived_encryption_key'
       -- BEFORE (2) ROW (1), on INSERT (4) and UPDATE (16).
       AND t.tgtype & (1 | 2 | 4 | 16) = (1 | 2 | 4 | 16)
     ORDER BY 1, 2",
  )
  .fetch_all(crate::db::pool())
  .await
  .unwrap();
  assert_eq!(guarded, references);
}

/// The config columns (crate::db::config): on the tables holding
/// one, a NOT NULL jsonb defaulting to an empty object, which the
/// database holds to be an object and nothing more (the merge of an
/// update relies on it). The fields are Core's to type.
async fn config_column_checks() {
  const TABLES: [&str; 5] = [
    "devices",
    "environments",
    "filesystems",
    "onboarding_keys",
    "providers",
  ];
  let columns: Vec<(String, String, bool, Option<String>)> =
    sqlx::query_as(
      "SELECT table_name::text, data_type::text, \
        is_nullable = 'NO', column_default::text \
      FROM information_schema.columns \
      WHERE table_schema = 'public' AND column_name = 'config' \
        AND table_name = ANY($1) \
      ORDER BY 1",
    )
    .bind(TABLES.map(String::from).to_vec())
    .fetch_all(crate::db::pool())
    .await
    .unwrap();
  assert_eq!(
    columns,
    TABLES.map(|table| (
      String::from(table),
      String::from("jsonb"),
      true,
      Some(String::from("'{}'::jsonb")),
    ))
  );
  for (sql, constraint) in [
    (
      "INSERT INTO providers (id, name, kind, endpoint, config, \
      created_at, updated_at) VALUES ($1, 'sc-config-shape', 'Git', \
      'https://sc.example.com', '[]', now(), now())",
      "providers_config_object",
    ),
    (
      "INSERT INTO devices (id, name, config, created_at, \
      updated_at) VALUES ($1, 'sc-config-shape', 'null', now(), \
      now())",
      "devices_config_object",
    ),
    (
      "INSERT INTO onboarding_keys (id, name, public_key, config, \
      created_at, updated_at) VALUES ($1, 'sc-config-shape', \
      'sc-config-shape-pk', '\"x\"', now(), now())",
      "onboarding_keys_config_object",
    ),
    (
      "INSERT INTO filesystems (id, name, config, created_at, \
      updated_at) VALUES ($1, 'sc-config-shape', '1', now(), now())",
      "filesystems_config_object",
    ),
    (
      "INSERT INTO environments (id, name, path, config, \
      created_at, updated_at) VALUES ($1, 'sc-config-shape', \
      'sc-config-shape', '[{}]', now(), now())",
      "environments_config_object",
    ),
  ] {
    refused_check(sql, new_id(), constraint).await;
  }
}

/// `checkpoint_retention` is a column (a setting of every row, not
/// a config field): a nullable INTEGER on the four tables that hold
/// it, from 0 (every checkpoint kept) to
/// [MAX_CHECKPOINT_RETENTION](cicada_client::entities::checkpoint::MAX_CHECKPOINT_RETENTION).
/// The range tests of this function update one row of each table,
/// from `rows`. The suite gives the rows that it made, because a
/// table can be empty when the suite is the only selected suite.
async fn checkpoint_retention_checks(rows: [(&str, uuid::Uuid); 4]) {
  use cicada_client::entities::checkpoint::MAX_CHECKPOINT_RETENTION;
  const TABLES: [&str; 4] =
    ["environments", "filesystems", "nodes", "secrets"];
  let columns: Vec<(String, String, bool, Option<String>)> =
    sqlx::query_as(
      "SELECT table_name::text, data_type::text, \
        is_nullable = 'YES', column_default::text \
      FROM information_schema.columns \
      WHERE table_schema = current_schema() \
        AND column_name = 'checkpoint_retention' \
      ORDER BY 1",
    )
    .fetch_all(crate::db::pool())
    .await
    .unwrap();
  assert_eq!(
    columns,
    TABLES.map(|table| (
      String::from(table),
      String::from("integer"),
      true,
      None,
    ))
  );
  // The bounds of each table's range check, as Core validates them.
  for (table, id) in rows {
    let refused = |value: i64| {
      let table = table.to_string();
      async move {
        let e = query_dyn(format!(
          "UPDATE {table} SET checkpoint_retention = $1 \
          WHERE id = $2"
        ))
        .bind(value)
        .bind(id)
        .execute(crate::db::pool())
        .await;
        match e {
          Err(e) => e
            .as_database_error()
            .and_then(|e| e.constraint().map(String::from)),
          Ok(_) => None,
        }
      }
    };
    let constraint = format!("{table}_checkpoint_retention_range");
    assert_eq!(
      refused(-1).await.as_deref(),
      Some(constraint.as_str())
    );
    assert_eq!(
      refused(i64::from(MAX_CHECKPOINT_RETENTION) + 1)
        .await
        .as_deref(),
      Some(constraint.as_str())
    );
  }
  // The bounds themselves are accepted (rolled back).
  let mut tx = crate::db::pool().begin().await.unwrap();
  for (table, id) in rows {
    for value in [0, i64::from(MAX_CHECKPOINT_RETENTION)] {
      let updated = query_dyn(format!(
        "UPDATE {table} SET checkpoint_retention = $1 WHERE id = $2"
      ))
      .bind(value)
      .bind(id)
      .execute(&mut *tx)
      .await
      .unwrap();
      assert_eq!(updated.rows_affected(), 1, "{table}");
    }
  }
  tx.rollback().await.unwrap();
}

/// Every table with an `updated_at` column carries a BEFORE UPDATE
/// row trigger on one of the `*bump_updated_at` functions (the
/// migrations README's rule), so no UPDATE can forget the stamp —
/// and the stamp never moves on the exempted writes (rewraps,
/// telemetry) the per-table variants carve out. A table added
/// without its trigger fails here.
async fn bump_trigger_coverage() {
  let stamped: Vec<String> = sqlx::query_scalar(
    "SELECT a.attrelid::regclass::text
     FROM pg_attribute a
     JOIN pg_class c ON c.oid = a.attrelid
     JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE a.attname = 'updated_at' AND NOT a.attisdropped
       AND c.relkind = 'r' AND n.nspname = 'public'
       AND c.relname NOT LIKE E'\\_sqlx%'
     ORDER BY 1",
  )
  .fetch_all(crate::db::pool())
  .await
  .unwrap();
  assert!(!stamped.is_empty());
  let triggered: Vec<String> = sqlx::query_scalar(
    "SELECT DISTINCT t.tgrelid::regclass::text
     FROM pg_trigger t
     JOIN pg_proc p ON p.oid = t.tgfoid
     WHERE p.proname LIKE '%bump_updated_at'
       AND NOT t.tgisinternal
       -- BEFORE (2) ROW (1), on UPDATE (16).
       AND t.tgtype & (1 | 2 | 16) = (1 | 2 | 16)
     ORDER BY 1",
  )
  .fetch_all(crate::db::pool())
  .await
  .unwrap();
  assert_eq!(triggered, stamped);
}

/// The flag writes on a key archived after the handler's check:
/// the guarded UPDATE matches no row (409, or 404 for a key that
/// is gone), the move of the app flag rolls back leaving it on its
/// holder, and the CHECK refuses a raw write (409 through the
/// mapping, which says to retry).
async fn archived_key_flags(
  active: &EncryptionKeyId,
  archived: &EncryptionKeyId,
) {
  let archived_uuid = id_uuid(archived).unwrap();
  let active_uuid = id_uuid(active).unwrap();
  // Archive the second key straight on the table, as a concurrent
  // archive committing after the handler's read would.
  sqlx::query(
    "UPDATE encryption_keys SET archived = now() WHERE id = $1",
  )
  .bind(archived_uuid)
  .execute(crate::db::pool())
  .await
  .unwrap();
  let default_holder = async || -> Option<uuid::Uuid> {
    sqlx::query_scalar(
      "SELECT id FROM encryption_keys WHERE is_default",
    )
    .fetch_optional(crate::db::pool())
    .await
    .unwrap()
  };
  let app_holder = async || -> Option<uuid::Uuid> {
    sqlx::query_scalar("SELECT id FROM encryption_keys WHERE is_app")
      .fetch_optional(crate::db::pool())
      .await
      .unwrap()
  };
  let default_before = default_holder().await;
  let app_before = app_holder().await;

  let refused =
    ek::update_encryption_key(set_default_key(archived, true))
      .await
      .expect_err("an archived key cannot take the default flag");
  assert_eq!(refused.status, StatusCode::CONFLICT);
  let refused =
    ek::update_encryption_key(set_app_key(archived, true))
      .await
      .expect_err("an archived key cannot take the app flag");
  assert_eq!(refused.status, StatusCode::CONFLICT);
  // Rolled back: the flags' holders did not lose them.
  assert_eq!(default_holder().await, default_before);
  assert_eq!(app_holder().await, app_before);
  let refused = ek::update_encryption_key(set_default_key(
    &EncryptionKeyId::from_u128(new_id().as_u128()),
    true,
  ))
  .await
  .expect_err("an unknown key");
  assert_eq!(refused.status, StatusCode::NOT_FOUND);
  // Clearing a flag, or a plain update, on an archived key is not
  // guarded (the key holds no flag to begin with).
  ek::update_encryption_key(set_default_key(archived, false))
    .await
    .unwrap();

  // The app flag move onto an archived key: 409, and the flag stays
  // on its holder. Lend the flag to the active fixture key for it
  // (straight on the table, moving no app secret), then hand it
  // back.
  sqlx::query(
    "UPDATE encryption_keys SET is_app = FALSE WHERE is_app",
  )
  .execute(crate::db::pool())
  .await
  .unwrap();
  sqlx::query(
    "UPDATE encryption_keys SET is_app = TRUE WHERE id = $1",
  )
  .bind(active_uuid)
  .execute(crate::db::pool())
  .await
  .unwrap();
  let refused = ek::move_app_flag(active, archived)
    .await
    .expect_err("the flag never moves onto an archived key");
  assert_eq!(refused.status, StatusCode::CONFLICT);
  assert_eq!(app_holder().await, Some(active_uuid));

  // is_kms is deliberately not in the flags CHECK: the flag
  // survives the archive (wrap / unwrap refuse an archived key at
  // the api instead, and resume on restore).
  sqlx::query(
    "UPDATE encryption_keys SET is_kms = TRUE WHERE id = $1",
  )
  .bind(archived_uuid)
  .execute(crate::db::pool())
  .await
  .expect("is_kms survives the archive");
  sqlx::query(
    "UPDATE encryption_keys SET is_kms = FALSE WHERE id = $1",
  )
  .bind(archived_uuid)
  .execute(crate::db::pool())
  .await
  .unwrap();

  // The CHECK itself, for a writer without the guard: 409 (retry).
  let e = sqlx::query(
    "UPDATE encryption_keys SET is_default = TRUE WHERE id = $1",
  )
  .bind(archived_uuid)
  .execute(crate::db::pool())
  .await
  .expect_err("encryption_keys_flags_active");
  assert_eq!(
    e.as_database_error().unwrap().constraint(),
    Some("encryption_keys_flags_active")
  );
  let (status, message) = mapped(e);
  assert_eq!(status, StatusCode::CONFLICT, "{message}");
  assert!(message.contains("retry"), "{message}");

  sqlx::query(
    "UPDATE encryption_keys SET is_app = FALSE WHERE id = $1",
  )
  .bind(active_uuid)
  .execute(crate::db::pool())
  .await
  .unwrap();
  if let Some(holder) = app_before {
    sqlx::query(
      "UPDATE encryption_keys SET is_app = TRUE WHERE id = $1",
    )
    .bind(holder)
    .execute(crate::db::pool())
    .await
    .unwrap();
  }
  assert_eq!(app_holder().await, app_before);

  credential_registry_checks().await;
}

/// The credential_public_keys registry the row triggers keep: every
/// credential table's public key lands in it on insert, moves with
/// an update of the key, and leaves with a delete (a cascade
/// included), and a second holder of any kind is refused (23505 on
/// the registry, 409 "already in use").
async fn credential_registry_checks() {
  let kind = async |public_key: &str| {
    query::signing_key::find_credential_public_key_kind(public_key)
      .await
      .unwrap()
  };
  let device_key = test_public_key("registry-device-pk");
  let device = query::device::create_device(
    cicada_client::api::write::CreateDevice {
      name: String::from("registry-device"),
      public_keys: vec![device_key.clone()],
      enabled: true,
      groups: Vec::new(),
      cidr_whitelist: Vec::new(),
      key_max_age_secs: 0,
      delete_after_disconnect_secs: 0,
    },
  )
  .await
  .unwrap();
  assert_eq!(kind(&device_key).await.as_deref(), Some("Device"));
  let onboarding = query::onboarding_key::create_onboarding_key(
    query::onboarding_key::CreateOnboardingKeyQuery {
      name: String::from("registry-onboarding"),
      public_key: Some(String::from("registry-onboarding-pk")),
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
  assert_eq!(
    kind("registry-onboarding-pk").await.as_deref(),
    Some("OnboardingKey")
  );
  // Key lifetimes are never negative.
  refused_check(
    "UPDATE devices SET key_max_age_secs = -1 WHERE id = $1",
    id_uuid(&device.id).unwrap(),
    "devices_key_max_age_nonneg",
  )
  .await;
  refused_check(
    "UPDATE onboarding_keys SET device_key_max_age_secs = -1 \
    WHERE id = $1",
    id_uuid(&onboarding.id).unwrap(),
    "onboarding_keys_device_key_max_age_nonneg",
  )
  .await;
  // An update of the key moves its entry.
  sqlx::query(
    "UPDATE onboarding_keys SET public_key = 'registry-onboarding-pk2' \
    WHERE id = $1",
  )
  .bind(id_uuid(&onboarding.id).unwrap())
  .execute(crate::db::pool())
  .await
  .unwrap();
  assert_eq!(kind("registry-onboarding-pk").await, None);
  assert_eq!(
    kind("registry-onboarding-pk2").await.as_deref(),
    Some("OnboardingKey")
  );
  // A second holder, of another kind: refused by the registry.
  let e = sqlx::query(
    "INSERT INTO signing_keys (id, user_id, name, public_key, \
    created_at, updated_at) \
    SELECT $1, id, 'registry-signing', $2, now(), \
    now() FROM users LIMIT 1",
  )
  .bind(new_id())
  .bind(&device_key)
  .execute(crate::db::pool())
  .await
  .expect_err("credential_public_keys_pkey");
  assert_eq!(
    e.as_database_error().unwrap().constraint(),
    Some("credential_public_keys_pkey")
  );
  let (status, message) = mapped(e);
  assert_eq!(status, StatusCode::CONFLICT, "{message}");
  assert!(message.contains("already in use"), "{message}");
  // A device's delete cascades to its keys, and their entries go.
  query::device::delete_device(device.id.0.clone())
    .await
    .unwrap();
  assert_eq!(kind(&device_key).await, None);
  query::onboarding_key::delete_onboarding_key(
    onboarding.id.0.clone(),
  )
  .await
  .unwrap();
  assert_eq!(kind("registry-onboarding-pk2").await, None);
}

/// The Cicada provider kinds (another Cicada Core): both kind
/// CHECKs take 'Cicada', a Cicada provider carries no Keystone
/// endpoint or KMS domain and a git host no credential id (settings
/// of the provider's config, held by the query layer), a Cicada
/// provider always holds a credential, and remote environments (a
/// rendered source) only go with a provider source pinning no git
/// ref — every statement releasing a source resets them.
async fn cicada_checks() {
  use cicada_client::api::write::UpdateFilesystem;

  use crate::db::query::filesystem::SourceChange;

  let secret_provider =
    sp::create_provider(sp::CreateProviderQuery {
      kms_id: None,
      certificate_path: None,
      certificate_key_path: None,
      poll_interval_secs: 300,
      id: new_id(),
      name: String::from("sc-sp-cicada"),
      kind: ProviderKind::Cicada,
      endpoint: String::from("https://sc-cicada.example.com"),
      auth_endpoint: None,
      credential_id: Some(String::from("K_sc_cicada_K")),
      token_path: Some(String::from("/run/secrets/sc-cicada")),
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
  assert_eq!(secret_provider.kind, ProviderKind::Cicada);

  let fp_query =
    |name: &str, kind: ProviderKind| fp::CreateProviderQuery {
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
      name: String::from(name),
      kind,
      endpoint: String::from("https://sc-cicada.example.com"),
      poll_interval_secs: 0,
      token_path: None,
      encryption_key: None,
      credential: None,
      jwt_path: None,
    };
  let cicada = fp::create_provider(fp::CreateProviderQuery {
    credential_id: Some(String::from("K_sc_cicada_K")),
    token_path: Some(String::from("/run/secrets/sc-cicada-fp")),
    ..fp_query("sc-fp-cicada", ProviderKind::Cicada)
  })
  .await
  .unwrap();
  assert_eq!(cicada.kind, ProviderKind::Cicada);
  assert_eq!(cicada.credential_id.as_deref(), Some("K_sc_cicada_K"));
  let cicada_uuid = id_uuid(&cicada.id).unwrap();
  refused_check(
    "UPDATE providers SET token_path = NULL WHERE id = $1",
    cicada_uuid,
    "providers_credential_required",
  )
  .await;
  // The settings only some kinds take (a Keystone endpoint, a
  // credential id, a KMS domain) rest in the provider's config: the
  // query layer holds every write to the rule, as a CHECK did while
  // they were columns (config_columns_suite has the updates).
  for (query, refused) in [
    (
      fp::CreateProviderQuery {
        auth_endpoint: Some(String::from(
          "https://keystone.example.com",
        )),
        token_path: Some(String::from("/run/secrets/sc-cicada-fp")),
        ..fp_query("sc-fp-cicada-keystone", ProviderKind::Cicada)
      },
      "'auth_endpoint' does not apply to Cicada providers",
    ),
    (
      fp::CreateProviderQuery {
        kms_id: Some(String::from("junk")),
        token_path: Some(String::from("/run/secrets/sc-cicada-fp")),
        ..fp_query("sc-fp-cicada-extras", ProviderKind::Cicada)
      },
      "'kms_id' does not apply to Cicada providers",
    ),
    (
      fp::CreateProviderQuery {
        credential_id: Some(String::from("K_sc_K")),
        ..fp_query("sc-fp-git-cred", ProviderKind::Git)
      },
      "'credential_id' does not apply to Git providers",
    ),
  ] {
    let e = fp::create_provider(query).await.expect_err(refused);
    assert_eq!(e.status, StatusCode::BAD_REQUEST, "{refused}");
    assert_eq!(format!("{:#}", e.error), refused);
  }
  let e = fp::create_provider(fp_query(
    "sc-fp-cicada-bare",
    ProviderKind::Cicada,
  ))
  .await
  .expect_err("a Cicada provider holds a credential");
  let e = conflict_on_unique_violation(e);
  assert_eq!(e.status, StatusCode::BAD_REQUEST);
  assert!(
    format!("{:#}", e.error)
      .contains("providers_credential_required"),
    "{:#}",
    e.error
  );
  let git =
    fp::create_provider(fp_query("sc-fp-git-id", ProviderKind::Git))
      .await
      .unwrap();

  // Remote environments: not on a local filesystem, not with a git
  // ref, fine on a provider source without one.
  let fs = filesystem("sc-fs-envs").await;
  let fs_uuid = id_uuid(&fs.id).unwrap();
  refused_check(
    "UPDATE filesystems SET source_environments = '{app/prod}' \
    WHERE id = $1",
    fs_uuid,
    "filesystems_source_environments",
  )
  .await;
  refused_check(
    "UPDATE filesystems SET provider = (SELECT id FROM \
    providers WHERE name = 'sc-fp-cicada'), \
    repo = 'sc-remote', git_ref = 'main', \
    source_environments = '{app/prod}' WHERE id = $1",
    fs_uuid,
    "filesystems_source_environments",
  )
  .await;
  sqlx::query(
    "UPDATE filesystems SET provider = $2, repo = 'sc-remote', \
    source_environments = '{app/prod,env_0}' WHERE id = $1",
  )
  .bind(fs_uuid)
  .bind(cicada_uuid)
  .execute(crate::db::pool())
  .await
  .unwrap();
  let sourced = query::filesystem::get_filesystem(fs.id.0.clone())
    .await
    .unwrap();
  assert_eq!(sourced.source_environments, ["app/prod", "env_0"]);
  // The derived link names the remote filesystem's page.
  assert_eq!(
    sourced.link.as_deref(),
    Some("https://sc-cicada.example.com/filesystems/sc-remote")
  );
  let released = query::filesystem::update_filesystem(
    &UpdateFilesystem {
      checkpoint_retention: None,
      clear_checkpoint_retention: None,
      source_environments: None,
      id: fs.id.clone(),
      name: None,
      checkpointing: None,
      interpolation: None,
      encryption_key: None,
      provider: None,
      repo: None,
      git_ref: None,
      subpath: None,
      clear_source: Some(true),
    },
    SourceChange::Clear,
  )
  .await
  .unwrap();
  assert!(released.provider.is_none());
  assert!(released.source_environments.is_empty());
  // The provider purge releases its sources the same way.
  sqlx::query(
    "UPDATE filesystems SET provider = $2, repo = 'sc-remote', \
    source_environments = '{app/prod}' WHERE id = $1",
  )
  .bind(fs_uuid)
  .bind(cicada_uuid)
  .execute(crate::db::pool())
  .await
  .unwrap();
  for _ in 0..2 {
    sp::delete_provider(secret_provider.id.0.clone())
      .await
      .unwrap();
    for id in [&cicada.id, &git.id] {
      fp::delete_provider(id.0.clone()).await.unwrap();
    }
  }
  let released = query::filesystem::get_filesystem(fs.id.0.clone())
    .await
    .unwrap();
  assert!(released.provider.is_none());
  assert!(released.source_environments.is_empty());
  purge_fs(&fs.id).await;

  // Fields a key provider kind does not use are refused at create,
  // never silently dropped (matching the secret provider api).
  let admin = write_args(admin_client("sc-kp-strict").await);
  let kp_query = |kind: ProviderKind| CreateProvider {
    cache_ttl_secs: None,
    poll_interval_secs: None,
    name: String::from("sc-kp-strict"),
    kind,
    endpoint: String::from("https://sc-kms.example.com"),
    auth_endpoint: None,
    kms_id: None,
    credential_id: None,
    credential: None,
    certificate: None,
    certificate_key: None,
    encryption_key: None,
    token_path: Some(String::from("/run/secrets/sc-kms")),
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
  };
  for (request, field) in [
    (
      CreateProvider {
        auth_endpoint: Some(String::from(
          "https://keystone.example.com",
        )),
        ..kp_query(ProviderKind::Vault)
      },
      "auth_endpoint",
    ),
    (
      CreateProvider {
        kms_id: Some(String::from("sc-domain")),
        ..kp_query(ProviderKind::Cicada)
      },
      "kms_id",
    ),
    // An OvhKms client id (a service account login) takes the client
    // secret as the credential: no certificate alongside.
    (
      CreateProvider {
        credential_id: Some(String::from("sc-client-id")),
        kms_id: Some(String::from("sc-domain")),
        certificate_path: Some(String::from("/run/secrets/sc-cert")),
        ..kp_query(ProviderKind::OvhKms)
      },
      "credential_id",
    ),
    (
      CreateProvider {
        jwt_path: Some(String::from("/run/secrets/sc-jwt")),
        token_path: None,
        kms_id: Some(String::from("sc-domain")),
        ..kp_query(ProviderKind::OvhKms)
      },
      "jwt_path",
    ),
    (
      CreateProvider {
        role: Some(String::from("sc-role")),
        ..kp_query(ProviderKind::Vault)
      },
      "role",
    ),
    (
      CreateProvider {
        federation_idp: Some(String::from("sc-idp")),
        ..kp_query(ProviderKind::Vault)
      },
      "federation_idp",
    ),
  ] {
    let refused = request.resolve(&admin).await.expect_err(field);
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{field}");
    assert!(
      format!("{:#}", refused.error).contains(field),
      "{field}: {:#}",
      refused.error
    );
  }
  // The credential sources stay columns, and their CHECKs keep
  // hand writes honest: only OvhKms presents a certificate, and
  // only the kinds with a token login take a workload identity.
  refused_check(
    "INSERT INTO providers (id, name, kind, endpoint, \
    certificate_path, created_at, updated_at) VALUES ($1, \
    'sc-kp-cicada-cert', 'Cicada', 'https://sc.example.com', \
    '/run/secrets/sc-cert', now(), now())",
    new_id(),
    "providers_certificate_kind",
  )
  .await;
  refused_check(
    "INSERT INTO providers (id, name, kind, endpoint, jwt_path, \
    created_at, updated_at) VALUES ($1, 'sc-kp-ovh-jwt', 'OvhKms', \
    'https://sc.example.com', '/run/secrets/sc-jwt', now(), now())",
    new_id(),
    "providers_jwt_kind",
  )
  .await;

  // The remaining named CHECKs, tripped raw: a hand write (or a
  // race slipping past a handler) maps to a 400 naming the
  // constraint, never a 500.
  // Exactly the External kind carries a key provider.
  refused_check(
    "INSERT INTO encryption_keys (id, name, kind, verification, \
    verification_encrypted, verification_nonce, created_at, \
    updated_at) VALUES ($1, 'sc-ek-extkind', 'External', 'v', 'v', \
    'v', now(), now())",
    new_id(),
    "encryption_keys_provider_by_kind",
  )
  .await;
  // A TOTP envelope is all five columns or none.
  refused_check(
    "INSERT INTO users (id, username, totp_key, created_at, \
    updated_at) VALUES ($1, 'sc-totp-envelope', 'k', now(), now())",
    new_id(),
    "users_totp_envelope",
  )
  .await;
  // A login provider credential envelope is all or none.
  refused_check(
    "INSERT INTO login_providers (id, provider_id, name, slug, \
    config, credential_key, created_at, updated_at) VALUES ($1, \
    'sc-lp-envelope', 'sc-lp-envelope', 'sc-lp-envelope', \
    '{\"kind\": \"Oidc\"}', 'k', now(), now())",
    new_id(),
    "login_providers_credential_envelope",
  )
  .await;
  // A source is a provider and a repository together.
  refused_check(
    "INSERT INTO filesystems (id, name, repo, created_at, \
    updated_at) VALUES ($1, 'sc-fs-pair', 'org/repo', now(), now())",
    new_id(),
    "filesystems_source_pair",
  )
  .await;
  // A credential expiry is a Login row's alone.
  refused_check(
    "INSERT INTO logs (id, operation, method, actor_type, \
    actor_id, actor_name, ip, login_expires_at, created_at, \
    updated_at) VALUES ($1, 'Read', 'ScLoginExpires', 'System', \
    $1, 'Core', '0.0.0.0', now(), now(), now())",
    new_id(),
    "logs_login_expires",
  )
  .await;

  // The load-chain loop guard walks a Cicada provider like any
  // other kind: a bootstrap-key edge closing a loop through one is
  // refused by the trigger, mapped to a 400.
  let boot = new_id();
  sqlx::query(
    "INSERT INTO encryption_keys (id, name, kind, verification, \
    verification_encrypted, verification_nonce, path, created_at, \
    updated_at) VALUES ($1, 'sc-cic-chain-boot', 'Disk', 'v', 'v', \
    'v', '/run/keys/sc-chain', now(), now())",
  )
  .bind(boot)
  .execute(crate::db::pool())
  .await
  .unwrap();
  let provider = new_id();
  sqlx::query(
    "INSERT INTO providers (id, name, kind, endpoint, \
    token_path, created_at, updated_at) VALUES ($1, \
    'sc-cic-chain-prov', 'Cicada', 'https://sc.example.com', \
    '/run/secrets/sc-chain', now(), now())",
  )
  .bind(provider)
  .execute(crate::db::pool())
  .await
  .unwrap();
  let external = new_id();
  sqlx::query(
    "INSERT INTO encryption_keys (id, name, kind, verification, \
    verification_encrypted, verification_nonce, provider, key_id, \
    created_at, updated_at) VALUES ($1, 'sc-cic-chain-ext', \
    'External', 'v', 'v', 'v', $2, 'remote-kms-key', now(), now())",
  )
  .bind(external)
  .bind(provider)
  .execute(crate::db::pool())
  .await
  .unwrap();
  let e = sqlx::query(
    "UPDATE providers SET encryption_key = $2, \
    credential_key = 'k', credential_key_nonce = 'n', \
    credential_data = 'd', credential_data_nonce = 'dn', \
    token_path = NULL WHERE id = $1",
  )
  .bind(provider)
  .bind(external)
  .execute(crate::db::pool())
  .await
  .expect_err("a loop through a Cicada provider is refused");
  let db = e.as_database_error().expect("a database error");
  assert_eq!(db.constraint(), Some("encryption_key_chain_acyclic"));
  let (status, message) = mapped(e);
  assert_eq!(status, StatusCode::BAD_REQUEST, "{message}");
  assert!(message.contains("load through itself"), "{message}");
  // Cleanup, in reverse past the RESTRICT foreign keys.
  sqlx::query("DELETE FROM encryption_keys WHERE id = $1")
    .bind(external)
    .execute(crate::db::pool())
    .await
    .unwrap();
  sqlx::query("DELETE FROM providers WHERE id = $1")
    .bind(provider)
    .execute(crate::db::pool())
    .await
    .unwrap();
  sqlx::query("DELETE FROM encryption_keys WHERE id = $1")
    .bind(boot)
    .execute(crate::db::pool())
    .await
    .unwrap();
}

/// Every node of an `EXPLAIN (FORMAT JSON)` plan (the objects with a
/// "Node Type"), subplans included, depth first.
fn plan_nodes<'a>(
  value: &'a serde_json::Value,
  nodes: &mut Vec<&'a serde_json::Value>,
) {
  match value {
    serde_json::Value::Array(items) => {
      for item in items {
        plan_nodes(item, nodes);
      }
    }
    serde_json::Value::Object(map) => {
      if map.contains_key("Node Type") {
        nodes.push(value);
      }
      for item in map.values() {
        plan_nodes(item, nodes);
      }
    }
    _ => {}
  }
}

/// The NUL refusals of [schema_checks_suite]: each request carries a
/// NUL in one field, and is refused with a 400 naming that field.
async fn nul_refusals(admin: &crate::auth::middleware::Client) {
  use cicada_client::{
    api::{read::*, write::*},
    entities::{
      checkpoint::CheckpointId, environment::EnvironmentId,
      node::NodeKind,
    },
  };

  use crate::api::{read::ReadRequest, write::WriteRequest};

  let key = seeded_memory_key("sc-nul-key", 231).await;
  let fs = keyed_filesystem("sc-nul-fs", &key.id).await;
  let reads = [
    (
      ReadRequest::ListSecrets(ListSecrets {
        environments: Vec::new(),
        terms: vec![String::from("a\0b")],
        limit: None,
        page: None,
        sort_by: Default::default(),
        sort_desc: None,
        // The stored secrets alone: a listing of every environment
        // would read the other suites' secret mappings too.
        local_only: true,
      }),
      "'terms'",
    ),
    (
      ReadRequest::ListUsers(ListUsers {
        terms: Vec::new(),
        groups: vec![String::from("o\0ps")],
        limit: None,
        page: None,
        sort_by: Default::default(),
        sort_desc: None,
      }),
      "'groups'",
    ),
  ];
  let mut refused = Vec::new();
  for (request, field) in reads {
    let err = crate::api::read::dispatch(
      request,
      admin.clone(),
      TEST_IP,
      None,
      None,
    )
    .await
    .unwrap_err();
    refused.push((err, field));
  }
  let writes = [
    (
      WriteRequest::CreateEnvironment(CreateEnvironment {
        checkpoint_retention: None,
        name: String::from("sc-nul-env"),
        parent: None,
        description: String::from("a\0b"),
        encryption_key: None,
      }),
      "'description'",
    ),
    (
      WriteRequest::CreateUser(CreateUser {
        username: String::from("sc-nul-user"),
        password: None,
        avatar: None,
        enabled: true,
        groups: Some(vec![
          String::from("ops"),
          String::from("o\0ps"),
        ]),
        admin: None,
        cidr_whitelist: None,
      }),
      "'groups'",
    ),
    (
      WriteRequest::AssignUserGroups(AssignUserGroups {
        user: String::from("sc-nul-user"),
        add: Vec::new(),
        remove: vec![String::from("o\0ps")],
      }),
      "'remove'",
    ),
    (
      WriteRequest::CreatePolicy(CreatePolicy {
        name: String::from("sc-nul-policy"),
        enabled: true,
        groups: None,
        roles: None,
        capabilities: None,
        environments: None,
        filesystems: None,
        encryption_keys: None,
        providers: None,
        managed_groups: Some(vec![String::from("team\0/*")]),
      }),
      "'managed_groups'",
    ),
    (
      WriteRequest::CreateRole(CreateRole {
        name: String::from("sc-nul-role"),
        description: String::from("a\0b"),
        capabilities: Vec::new(),
      }),
      "'description'",
    ),
    (
      WriteRequest::UpdateCheckpoint(UpdateCheckpoint {
        id: CheckpointId::from_u128(1),
        name: Some(String::from("a\0b")),
        description: None,
      }),
      "'name'",
    ),
    (
      WriteRequest::CreateNode(CreateNode {
        filesystem: fs.id.clone(),
        parent: 1,
        name: String::from("sc-nul-file"),
        kind: NodeKind::File,
        checkpoint: Some(true),
        checkpoint_name: Some(String::from("a\0b")),
        ..Default::default()
      }),
      "'checkpoint_name'",
    ),
    (
      WriteRequest::UpdateEnvironmentEnvFile(
        UpdateEnvironmentEnvFile {
          environment: EnvironmentId::from_u128(1),
          env_file: String::from("# a\0b\nA=1\n"),
          delete_unlisted: false,
        },
      ),
      "line 2",
    ),
  ];
  for (request, field) in writes {
    let err = crate::api::write::dispatch(
      request,
      admin.clone(),
      TEST_IP,
      None,
      None,
      None,
      None,
    )
    .await
    .unwrap_err();
    refused.push((err, field));
  }
  for (err, field) in refused {
    let message = format!("{:#}", err.error);
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{message}");
    assert!(
      message.contains(field) && message.contains("NUL"),
      "{field}: {message}"
    );
    assert!(!message.contains("database"), "{field}: {message}");
  }
  // Nothing was written.
  assert!(
    query::user::find_user_with_username(String::from("sc-nul-user"))
      .await
      .unwrap()
      .is_none(),
    "the user with a NUL group was created"
  );
  assert!(
    query::node::list_child_nodes(
      fs.id.clone(),
      1,
      &[],
      crate::db::sql::Page::ALL,
      Default::default(),
    )
    .await
    .unwrap()
    .is_empty(),
    "the file with a NUL checkpoint name was created"
  );
  purge_fs(&fs.id).await;
  purge_key(&key.id).await;
}
