use cicada_client::{
  api::write::{
    CreateFilesystem, CreateNode, CreateSecret,
    RotateCheckpointEnvelopeKey, RotateEncryptionKey,
    RotateSecretEnvelopeKey, UpdateCheckpointEncryptionKey,
    UpdateSecretData,
  },
  entities::{
    checkpoint::CheckpointId,
    encryption_key::EncryptionKeyId,
    node::NodeKind,
    provider::{ProviderId, ProviderKind},
    secret::SecretId,
  },
};
use mogh_error::StatusCode;
use mogh_resolver::Resolve as _;

use super::*;
use crate::db::query::{encryption_key as ek, provider as sp};

/// The wrapped data key of a secret's stored envelope.
async fn secret_dek(id: &SecretId) -> String {
  query::secret::get_secret(&id.0)
    .await
    .unwrap()
    .data
    .unwrap()
    .key
}

/// A checkpoint's stored key and wrapped data key.
async fn checkpoint_envelope(id: &CheckpointId) -> (String, String) {
  let checkpoint =
    query::checkpoint::get_checkpoint(&id.0).await.unwrap();
  (checkpoint.encryption_key.0, checkpoint.data.key)
}

/// A checkpoint target's versions: each record's key, and its
/// contents decrypted (sorted by contents).
async fn checkpoint_versions(
  target: CheckpointTarget,
) -> Vec<(String, String)> {
  let mut versions = Vec::new();
  for record in query::checkpoint::list_checkpoint_records(target)
    .await
    .unwrap()
  {
    let key = record.encryption_key.0.clone();
    let checkpoint =
      crate::encryption::decrypt_checkpoint(record).await.unwrap();
    versions.push((key, checkpoint.data.unwrap()));
  }
  versions.sort_by(|a, b| a.1.cmp(&b.1));
  versions
}

/// The key-wide rotation (RotateEncryptionKey) round trip: every
/// envelope under the old key — secret data, the secrets' and
/// files' checkpoint chains (each under its own id as associated
/// data), file contents, an inline provider credential —
/// moves onto the new key and still decrypts with the old key
/// gone, the rows referencing it without data (the environment and
/// filesystem defaults) are re-pointed, and a rotation onto itself
/// is refused. Then the single-row envelope
/// rotations: RotateSecretEnvelopeKey (secret write permission),
/// UpdateCheckpointEncryptionKey and RotateCheckpointEnvelopeKey
/// (admin), each keeping the plaintext.
pub(super) async fn key_wide_rotation_suite() {
  let admin = user_client("kw-admin", true, Vec::new()).await;
  let member =
    user_client("kw-member", false, vec![String::from("kw-group")])
      .await;
  let outsider = user_client("kw-outsider", false, Vec::new()).await;
  let wargs = |client: &crate::auth::middleware::Client| {
    write_args(client.clone())
  };
  let k1 = seeded_memory_key("kw-k1", 41).await;
  let k2 = seeded_memory_key("kw-k2", 42).await;
  let k3 = seeded_memory_key("kw-k3", 43).await;
  let key_of = |key: &Option<EncryptionKeyId>| {
    key.as_ref().map(|key| key.0.clone())
  };

  // ==== fixtures, all under k1 ====

  let env = CreateEnvironment {
    checkpoint_retention: None,
    name: String::from("kw-env"),
    parent: None,
    description: String::new(),
    encryption_key: Some(k1.id.clone()),
  }
  .resolve(&wargs(&admin))
  .await
  .unwrap();
  let create_secret = async |name: &str, data: Option<&str>| {
    CreateSecret {
      checkpoint_retention: None,
      name: String::from(name),
      environment: env.id.clone(),
      description: String::new(),
      data: data.map(String::from),
      checkpoint_name: None,
      checkpoint_description: None,
    }
    .resolve(&wargs(&admin))
    .await
    .unwrap()
  };
  let secret = create_secret("kw-secret", Some("kw-v1")).await;
  UpdateSecretData {
    id: secret.id.clone(),
    data: String::from("kw-v2"),
    checkpoint_name: None,
    checkpoint_description: None,
  }
  .resolve(&wargs(&admin))
  .await
  .unwrap();
  // Without data the secret still gets an envelope (and its
  // create's checkpoint): of the empty string.
  let empty = create_secret("kw-empty", None).await;
  assert_eq!(key_of(&empty.encryption_key), Some(k1.id.0.clone()));
  assert_eq!(empty.data.as_deref(), Some(""));
  assert_eq!(
    checkpoint_versions(CheckpointTarget::Secret(secret.id.clone()))
      .await,
    [
      (k1.id.0.clone(), String::from("kw-v1")),
      (k1.id.0.clone(), String::from("kw-v2")),
    ]
  );

  let fs = CreateFilesystem {
    encryption_key: Some(k1.id.clone()),
    ..filesystem_body("kw-fs")
  }
  .resolve(&wargs(&admin))
  .await
  .unwrap();
  let file = CreateNode {
    filesystem: fs.id.clone(),
    parent: 1,
    name: String::from("kw-file.txt"),
    kind: NodeKind::File,
    data: Some(String::from("kw-file")),
    checkpoint: Some(true),
    ..Default::default()
  }
  .resolve(&wargs(&admin))
  .await
  .unwrap();

  // An inline credential encrypted the way CreateProvider
  // does (the resolver probes the remote first): the provider id
  // is the associated data.
  let provider_uuid = crate::db::sql::new_id();
  let provider_id = ProviderId::from_u128(provider_uuid.as_u128());
  let credential = crate::encryption::encrypt_data(
    &k1.id.0,
    &inline_token("kw-credential"),
    &provider_id.0,
  )
  .await
  .unwrap();
  let provider = sp::create_provider(sp::CreateProviderQuery {
    kms_id: None,
    certificate_path: None,
    certificate_key_path: None,
    poll_interval_secs: 300,
    id: provider_uuid,
    name: String::from("kw-provider"),
    kind: ProviderKind::Vault,
    endpoint: String::from("https://vault.kw.invalid"),
    auth_endpoint: None,
    credential_id: None,
    token_path: None,
    encryption_key: Some(crate::db::sql::id_uuid(&k1.id).unwrap()),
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
  })
  .await
  .unwrap();
  assert_eq!(provider.id.0, provider_id.0);

  // ==== the key-wide rotation ====

  let err = RotateEncryptionKey {
    from: k1.id.clone(),
    to: k1.id.clone(),
  }
  .resolve(&wargs(&admin))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);

  let moved = RotateEncryptionKey {
    from: k1.id.clone(),
    to: k2.id.clone(),
  }
  .resolve(&wargs(&admin))
  .await
  .unwrap();
  // Both secrets' envelopes moved.
  assert_eq!(moved.secrets, 2);
  // Two versions of the secret, the empty one's and the file's.
  assert_eq!(moved.checkpoints, 4);
  // The file (the root folder holds no envelope or key).
  assert_eq!(moved.nodes, 1);
  assert_eq!(moved.environments, 1);
  assert_eq!(moved.filesystems, 1);
  assert_eq!(moved.providers, 1);
  assert_eq!(moved.login_providers, 0);

  // With k1 gone, anything still under it fails to decrypt.
  crate::encryption::encryption_keys().remove(&k1.id.0);

  // Secret data...
  let record = query::secret::get_secret(&secret.id.0).await.unwrap();
  assert_eq!(key_of(&record.encryption_key), Some(k2.id.0.clone()));
  let entity =
    crate::encryption::decrypt_secret(record).await.unwrap();
  assert_eq!(entity.data.as_deref(), Some("kw-v2"));
  let record = query::secret::get_secret(&empty.id.0).await.unwrap();
  assert_eq!(key_of(&record.encryption_key), Some(k2.id.0.clone()));
  let entity =
    crate::encryption::decrypt_secret(record).await.unwrap();
  assert_eq!(entity.data.as_deref(), Some(""));
  // ...the whole checkpoint chain (each checkpoint's own id as
  // associated data)...
  assert_eq!(
    checkpoint_versions(CheckpointTarget::Secret(secret.id.clone()))
      .await,
    [
      (k2.id.0.clone(), String::from("kw-v1")),
      (k2.id.0.clone(), String::from("kw-v2")),
    ]
  );
  // ...the file (the node's id) and its checkpoint (its own)...
  let node = query::node::get_node(&file.id.0).await.unwrap();
  assert_eq!(key_of(&node.encryption_key), Some(k2.id.0.clone()));
  let node = crate::encryption::decrypt_node(
    node,
    &crate::encryption::Interpolation::Disabled,
  )
  .await
  .unwrap();
  assert_eq!(node.data.as_deref(), Some("kw-file"));
  assert_eq!(
    checkpoint_versions(CheckpointTarget::Node(file.id.clone()))
      .await,
    [(k2.id.0.clone(), String::from("kw-file"))]
  );
  // ...and the provider credential (the provider's id).
  assert_eq!(
    key_of(
      &sp::get_provider(&provider.id.0)
        .await
        .unwrap()
        .encryption_key
    ),
    Some(k2.id.0.clone())
  );
  let stored = sp::get_provider_credential(&provider.id)
    .await
    .unwrap()
    .unwrap();
  let credential = crate::encryption::decrypt_string(
    &k2.id.0,
    stored,
    &provider.id.0,
  )
  .await
  .unwrap()
  .unwrap();
  assert_eq!(credential.as_str(), r#"{"token":"kw-credential"}"#);
  // The containers now default to k2, with nothing left behind.
  let environment = query::environment::get_environment(&env.id.0)
    .await
    .unwrap();
  assert_eq!(
    key_of(&environment.encryption_key),
    Some(k2.id.0.clone())
  );
  assert_eq!(environment.unrotated_secrets, 0);
  let filesystem = query::filesystem::get_filesystem(fs.id.0.clone())
    .await
    .unwrap();
  assert_eq!(
    key_of(&filesystem.encryption_key),
    Some(k2.id.0.clone())
  );
  assert_eq!(filesystem.unrotated_nodes, 0);
  assert!(
    ek::list_secrets_by_encryption_key(&k1.id)
      .await
      .unwrap()
      .is_empty()
  );
  assert!(
    ek::list_nodes_by_encryption_key(&k1.id)
      .await
      .unwrap()
      .is_empty()
  );
  assert!(
    ek::list_checkpoints_by_encryption_key(&k1.id)
      .await
      .unwrap()
      .is_empty()
  );
  assert!(
    query::provider::list_providers_by_encryption_key(&k1.id)
      .await
      .unwrap()
      .is_empty()
  );
  assert!(
    ek::list_filesystems_by_encryption_key(&k1.id)
      .await
      .unwrap()
      .is_empty()
  );
  assert!(
    query::environment::list_environments_by_encryption_key(&k1.id)
      .await
      .unwrap()
      .is_empty()
  );
  assert!(
    !ek::encryption_key_in_use(crate::db::pool(), &k1.id)
      .await
      .unwrap()
  );

  // ==== never onto an archived key ====

  // Archived, yet still loaded here (as on another Core instance,
  // whose key map the archive does not reach): the rotation reads
  // the key's state from the database, and moves nothing.
  let archived = seeded_memory_key("kw-archived", 44).await;
  ek::delete_encryption_key(archived.id.0.clone())
    .await
    .unwrap();
  crate::encryption::encryption_keys()
    .insert(
      &archived.id.0,
      mogh_encryption::Key::from_bytes(&mut [44; 32]),
      Default::default(),
    )
    .unwrap();
  let err = RotateEncryptionKey {
    from: k2.id.clone(),
    to: archived.id.clone(),
  }
  .resolve(&wargs(&admin))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST, "{:#}", err.error);
  assert_eq!(
    key_of(
      &query::secret::get_secret(&secret.id.0)
        .await
        .unwrap()
        .encryption_key
    ),
    Some(k2.id.0.clone())
  );
  // The re-point checks again, under a lock: one archived after
  // the rotation's check is a 409, nothing re-pointed.
  let Err(err) =
    ek::repoint_encryption_key(&k2.id, &archived.id).await
  else {
    panic!("re-pointed onto an archived key");
  };
  assert_eq!(err.status, StatusCode::CONFLICT, "{:#}", err.error);
  assert_eq!(
    key_of(
      &query::environment::get_environment(&env.id.0)
        .await
        .unwrap()
        .encryption_key
    ),
    Some(k2.id.0.clone())
  );
  ek::delete_encryption_key(archived.id.0.clone())
    .await
    .unwrap();
  crate::encryption::encryption_keys().remove(&archived.id.0);

  // ==== RotateSecretEnvelopeKey: secret write on the environment ====

  let policy = query::policy::create_policy(CreatePolicy {
    name: String::from("kw-policy"),
    enabled: true,
    groups: Some(vec![String::from("kw-group")]),
    roles: None,
    capabilities: Some(vec![Capability::SecretRead]),
    environments: scope(Some(vec![env.id.clone()])),
    filesystems: None,
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  let rotate_secret = async |client, id: &SecretId| {
    RotateSecretEnvelopeKey { id: id.clone() }
      .resolve(&wargs(client))
      .await
  };
  // No grant, or a read-only one: FORBIDDEN, nothing moved.
  let before = secret_dek(&secret.id).await;
  for client in [&outsider, &member] {
    let err = rotate_secret(client, &secret.id).await.unwrap_err();
    assert_eq!(err.status, StatusCode::FORBIDDEN);
  }
  assert_eq!(secret_dek(&secret.id).await, before);
  query::policy::update_policy(UpdatePolicy {
    id: policy.id.clone(),
    name: None,
    enabled: None,
    groups: None,
    roles: Some(vec![String::from("writer")]),
    capabilities: None,
    environments: None,
    filesystems: None,
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  // A fresh data key under the same master key, same plaintext.
  let rotated = rotate_secret(&member, &secret.id).await.unwrap();
  assert_eq!(rotated.data.as_deref(), Some("kw-v2"));
  assert_eq!(key_of(&rotated.encryption_key), Some(k2.id.0.clone()));
  assert_ne!(secret_dek(&secret.id).await, before);
  let entity = crate::encryption::decrypt_secret(
    query::secret::get_secret(&secret.id.0).await.unwrap(),
  )
  .await
  .unwrap();
  assert_eq!(entity.data.as_deref(), Some("kw-v2"));
  // The empty string's envelope rotates like any other...
  let rotated = rotate_secret(&member, &empty.id).await.unwrap();
  assert_eq!(rotated.data.as_deref(), Some(""));
  // ...and a secret row with no envelope at all is a no-op.
  let bare = query::secret::create_secret_without_data(
    query::secret::CreateSecretQuery {
      checkpoint_retention: None,
      name: String::from("kw-bare"),
      environment: env.id.clone(),
      description: String::new(),
    },
  )
  .await
  .unwrap();
  let rotated = rotate_secret(&member, &bare.id).await.unwrap();
  assert!(rotated.data.is_none());
  assert!(
    query::secret::get_secret(&bare.id.0)
      .await
      .unwrap()
      .data
      .is_none()
  );

  // ==== the single-checkpoint rotations: admin only ====

  let checkpoints = [
    (
      query::checkpoint::list_checkpoint_records(
        CheckpointTarget::Secret(secret.id.clone()),
      )
      .await
      .unwrap()
      .remove(0),
      "secret",
    ),
    (
      query::checkpoint::list_checkpoint_records(
        CheckpointTarget::Node(file.id.clone()),
      )
      .await
      .unwrap()
      .remove(0),
      "node",
    ),
  ];
  for (record, label) in checkpoints {
    let id = record.id.clone();
    let plaintext = crate::encryption::decrypt_checkpoint(record)
      .await
      .unwrap()
      .data
      .unwrap();
    let err = UpdateCheckpointEncryptionKey {
      id: id.clone(),
      encryption_key: k3.id.clone(),
    }
    .resolve(&wargs(&member))
    .await
    .unwrap_err();
    assert_eq!(err.status, StatusCode::FORBIDDEN, "{label}");

    // Onto k3: the plaintext survives the move...
    let (_, dek) = checkpoint_envelope(&id).await;
    let updated = UpdateCheckpointEncryptionKey {
      id: id.clone(),
      encryption_key: k3.id.clone(),
    }
    .resolve(&wargs(&admin))
    .await
    .unwrap();
    assert_eq!(updated.data.as_deref(), Some(plaintext.as_str()));
    assert_eq!(updated.encryption_key.0, k3.id.0, "{label}");
    let (key, moved_dek) = checkpoint_envelope(&id).await;
    assert_eq!(key, k3.id.0, "{label}");
    assert_ne!(moved_dek, dek, "{label}");
    // ...and a fresh data key under k3 keeps it too.
    let rotated = RotateCheckpointEnvelopeKey { id: id.clone() }
      .resolve(&wargs(&admin))
      .await
      .unwrap();
    assert_eq!(rotated.data.as_deref(), Some(plaintext.as_str()));
    let (key, rotated_dek) = checkpoint_envelope(&id).await;
    assert_eq!(key, k3.id.0, "{label}");
    assert_ne!(rotated_dek, moved_dek, "{label}");
    let checkpoint = crate::encryption::decrypt_checkpoint(
      query::checkpoint::get_checkpoint(&id.0).await.unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(checkpoint.data.as_deref(), Some(plaintext.as_str()));
  }

  // Purge the fixtures (the containers cascade their contents;
  // the keys go last, everything references them).
  query::policy::delete_policy(policy.id).await.unwrap();
  sp::delete_provider(provider.id.0.clone()).await.unwrap();
  sp::delete_provider(provider.id.0.clone()).await.unwrap();
  purge_fs(&fs.id).await;
  purge_env(&env.id).await;
  for key in [&k1.id, &k2.id, &k3.id] {
    purge_key(key).await;
  }
}

/// The rotations walk their rows a page at a time and read the
/// wrapped data keys alone. With a page of 2 rows: the key-wide
/// rotation moves every node, secret and checkpoint (exact counts,
/// the contents still decrypting, the data half of each envelope
/// untouched), so do the filesystem / environment wide ones, and a
/// row that fails to rotate is passed by (never read again, so the
/// rotation ends) and reported.
pub(super) async fn chunked_rotation_suite() {
  use cicada_client::api::write::{
    UpdateEnvironment, UpdateFilesystem,
  };

  let admin =
    write_args(user_client("cr-admin", true, Vec::new()).await);
  let k1 = seeded_memory_key("cr-k1", 51).await;
  let k2 = seeded_memory_key("cr-k2", 52).await;
  let k3 = seeded_memory_key("cr-k3", 53).await;
  crate::encryption::set_test_page_size(2);

  let env = CreateEnvironment {
    checkpoint_retention: None,
    name: String::from("cr-env"),
    parent: None,
    description: String::new(),
    encryption_key: Some(k1.id.clone()),
  }
  .resolve(&admin)
  .await
  .unwrap();
  let mut secrets = Vec::new();
  for i in 0..5 {
    secrets.push(
      CreateSecret {
        checkpoint_retention: None,
        name: format!("CR_{i}"),
        environment: env.id.clone(),
        description: String::new(),
        data: Some(format!("cr-v{i}")),
        checkpoint_name: None,
        checkpoint_description: None,
      }
      .resolve(&admin)
      .await
      .unwrap(),
    );
  }
  let fs = CreateFilesystem {
    encryption_key: Some(k1.id.clone()),
    ..filesystem_body("cr-fs")
  }
  .resolve(&admin)
  .await
  .unwrap();
  for i in 0..5 {
    CreateNode {
      filesystem: fs.id.clone(),
      parent: 1,
      name: format!("cr-{i}.txt"),
      kind: NodeKind::File,
      data: Some(format!("cr-file-{i}")),
      checkpoint: Some(true),
      ..Default::default()
    }
    .resolve(&admin)
    .await
    .unwrap();
  }
  let count = async |table: &str, key: &EncryptionKeyId| -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
      "SELECT COUNT(*) FROM {table} WHERE encryption_key = $1"
    )))
    .bind(crate::db::sql::id_uuid(key).unwrap())
    .fetch_one(crate::db::pool())
    .await
    .unwrap()
  };
  let data_half = async |id: &SecretId| -> (Vec<u8>, String) {
    sqlx::query_as(
      "SELECT data_data, data_data_nonce FROM secrets WHERE id = $1",
    )
    .bind(crate::db::sql::id_uuid(id).unwrap())
    .fetch_one(crate::db::pool())
    .await
    .unwrap()
  };
  let checkpoints = count("checkpoints", &k1.id).await;
  assert_eq!(checkpoints, 10, "one per secret and file");
  let before = data_half(&secrets[0].id).await;

  // ==== key-wide ====
  let moved = RotateEncryptionKey {
    from: k1.id.clone(),
    to: k2.id.clone(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(moved.secrets, 5);
  assert_eq!(moved.nodes, 5);
  assert_eq!(moved.checkpoints as i64, checkpoints);
  for table in ["secrets", "nodes", "checkpoints"] {
    assert_eq!(count(table, &k1.id).await, 0, "{table} left on k1");
  }
  // Only the wrapped data key moved: the data half is as it was,
  // and decrypts under the new key.
  assert_eq!(data_half(&secrets[0].id).await, before);
  for (i, secret) in secrets.iter().enumerate() {
    let entity = crate::encryption::decrypt_secret(
      query::secret::get_secret(&secret.id.0).await.unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
      entity.data.as_deref(),
      Some(format!("cr-v{i}").as_str())
    );
  }
  assert_eq!(
    checkpoint_versions(CheckpointTarget::Secret(
      secrets[4].id.clone()
    ))
    .await,
    [(k2.id.0.clone(), String::from("cr-v4"))]
  );

  // ==== filesystem / environment wide ====
  UpdateFilesystem {
    checkpoint_retention: None,
    clear_checkpoint_retention: None,
    source_environments: None,
    id: fs.id.clone(),
    name: None,
    checkpointing: None,
    interpolation: None,
    encryption_key: Some(k3.id.clone()),
    provider: None,
    repo: None,
    git_ref: None,
    subpath: None,
    clear_source: None,
  }
  .resolve(&admin)
  .await
  .unwrap();
  UpdateEnvironment {
    checkpoint_retention: None,
    clear_checkpoint_retention: None,
    id: env.id.clone(),
    name: None,
    parent: None,
    description: None,
    encryption_key: Some(k3.id.clone()),
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(count("nodes", &k3.id).await, 5);
  assert_eq!(count("secrets", &k3.id).await, 5);
  assert_eq!(count("checkpoints", &k3.id).await, checkpoints);
  for table in ["secrets", "nodes", "checkpoints"] {
    assert_eq!(count(table, &k2.id).await, 0, "{table} left on k2");
  }

  // ==== a row that fails ====
  // A secret whose wrapped data key no longer unwraps: passed by,
  // the others move, the rotation ends and reports it.
  sqlx::query("UPDATE secrets SET data_key = 'broken' WHERE id = $1")
    .bind(crate::db::sql::id_uuid(&secrets[2].id).unwrap())
    .execute(crate::db::pool())
    .await
    .unwrap();
  let err = tokio::time::timeout(
    std::time::Duration::from_secs(10),
    UpdateEnvironment {
      checkpoint_retention: None,
      clear_checkpoint_retention: None,
      id: env.id.clone(),
      name: None,
      parent: None,
      description: None,
      encryption_key: Some(k1.id.clone()),
    }
    .resolve(&admin),
  )
  .await
  .expect("the rotation read the failed row again")
  .unwrap_err();
  let message = format!("{:#}", err.error);
  assert!(message.contains("Rotated 4 of 5 secrets"), "{message}");
  assert_eq!(count("secrets", &k1.id).await, 4);

  crate::encryption::set_test_page_size(0);
  purge_env(&env.id).await;
  purge_fs(&fs.id).await;
  for key in [&k1.id, &k2.id, &k3.id] {
    purge_key(key).await;
  }
}

/// Rotations that only rewrap a row's data key (environment-wide,
/// filesystem-wide, key-wide, a moved subtree, the checkpoints
/// moving along, UpdateCheckpointEncryptionKey) leave its
/// `updated_at` alone, so devices do not refetch unchanged contents
/// and the environment's fingerprint holds still, while everything
/// still decrypts under the new key. Content writes, and the
/// envelope key rotations re-encrypting the data, still bump.
pub(super) async fn rewrap_updated_at_suite() {
  use cicada_client::api::write::{
    UpdateEnvironment, UpdateFilesystem,
  };

  let admin = user_client("ru-admin", true, Vec::new()).await;
  let args = write_args(admin.clone());
  let k1 = seeded_memory_key("ru-k1", 71).await;
  let k2 = seeded_memory_key("ru-k2", 72).await;
  let k3 = seeded_memory_key("ru-k3", 73).await;

  let env = CreateEnvironment {
    checkpoint_retention: None,
    name: String::from("ru-env"),
    parent: None,
    description: String::new(),
    encryption_key: Some(k1.id.clone()),
  }
  .resolve(&args)
  .await
  .unwrap();
  let secret = CreateSecret {
    checkpoint_retention: None,
    name: String::from("RU_SECRET"),
    environment: env.id.clone(),
    description: String::new(),
    data: Some(String::from("ru-v1")),
    checkpoint_name: None,
    checkpoint_description: None,
  }
  .resolve(&args)
  .await
  .unwrap();
  UpdateSecretData {
    id: secret.id.clone(),
    data: String::from("ru-v2"),
    checkpoint_name: None,
    checkpoint_description: None,
  }
  .resolve(&args)
  .await
  .unwrap();
  let fs = CreateFilesystem {
    encryption_key: Some(k1.id.clone()),
    ..filesystem_body("ru-fs")
  }
  .resolve(&args)
  .await
  .unwrap();
  let folder = CreateNode {
    filesystem: fs.id.clone(),
    parent: 1,
    name: String::from("ru-dir"),
    kind: NodeKind::Folder,
    ..Default::default()
  }
  .resolve(&args)
  .await
  .unwrap();
  let file = CreateNode {
    filesystem: fs.id.clone(),
    parent: folder.inode,
    name: String::from("ru.txt"),
    kind: NodeKind::File,
    data: Some(String::from("ru-file")),
    checkpoint: Some(true),
    ..Default::default()
  }
  .resolve(&args)
  .await
  .unwrap();
  let secret_target = CheckpointTarget::Secret(secret.id.clone());
  let file_target = CheckpointTarget::Node(file.id.clone());
  // A secret provider whose inline credential rests under k2 (the
  // key-wide rotation below moves it): its updated_at goes into the
  // fingerprint of every environment mapped through it.
  let provider_uuid = crate::db::sql::new_id();
  let provider = sp::create_provider(sp::CreateProviderQuery {
    kms_id: None,
    certificate_path: None,
    certificate_key_path: None,
    poll_interval_secs: 300,
    id: provider_uuid,
    name: String::from("ru-provider"),
    kind: ProviderKind::Vault,
    endpoint: String::from("https://vault.ru.invalid"),
    auth_endpoint: None,
    credential_id: None,
    token_path: None,
    encryption_key: Some(crate::db::sql::id_uuid(&k2.id).unwrap()),
    credential: Some(
      crate::encryption::encrypt_data(
        &k2.id.0,
        &inline_token("ru-credential"),
        &ProviderId::from_u128(provider_uuid.as_u128()).0,
      )
      .await
      .unwrap(),
    ),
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

  // The stamps a rewrap must keep (the secret's, the file's and
  // their checkpoints'), the key everything rests under, and the
  // fingerprint.
  let stamps = async || {
    let mut stamps = vec![
      query::secret::get_secret(&secret.id.0)
        .await
        .unwrap()
        .updated_at,
      query::node::get_node(&file.id.0).await.unwrap().updated_at,
    ];
    for target in [&secret_target, &file_target] {
      for checkpoint in
        query::checkpoint::list_checkpoint_records(target.clone())
          .await
          .unwrap()
      {
        stamps.push(checkpoint.updated_at);
      }
    }
    stamps
  };
  let environment = query::environment::get_environment(&env.id.0)
    .await
    .unwrap();
  let fingerprint = async || {
    crate::api::environments_fingerprint(std::slice::from_ref(
      &environment,
    ))
    .await
    .unwrap()
    .fingerprint
  };
  // Everything under `key`, still decrypting to what was written.
  let check_under = async |key: &EncryptionKeyId| {
    let record =
      query::secret::get_secret(&secret.id.0).await.unwrap();
    assert_eq!(
      record.encryption_key.as_ref().map(|key| &key.0),
      Some(&key.0)
    );
    let entity =
      crate::encryption::decrypt_secret(record).await.unwrap();
    assert_eq!(entity.data.as_deref(), Some("ru-v2"));
    let node = query::node::get_node(&file.id.0).await.unwrap();
    assert_eq!(
      node.encryption_key.as_ref().map(|key| &key.0),
      Some(&key.0)
    );
    let node = crate::encryption::decrypt_node(
      node,
      &crate::encryption::Interpolation::Disabled,
    )
    .await
    .unwrap();
    assert_eq!(node.data.as_deref(), Some("ru-file"));
    assert_eq!(
      checkpoint_versions(secret_target.clone()).await,
      [
        (key.0.clone(), String::from("ru-v1")),
        (key.0.clone(), String::from("ru-v2")),
      ]
    );
    assert_eq!(
      checkpoint_versions(file_target.clone()).await,
      [(key.0.clone(), String::from("ru-file"))]
    );
  };
  let before = stamps().await;
  let fingerprint_before = fingerprint().await;
  check_under(&k1.id).await;

  // Environment-wide and filesystem-wide: k1 -> k2.
  UpdateEnvironment {
    checkpoint_retention: None,
    clear_checkpoint_retention: None,
    parent: None,
    id: env.id.clone(),
    name: None,
    description: None,
    encryption_key: Some(k2.id.clone()),
  }
  .resolve(&args)
  .await
  .unwrap();
  UpdateFilesystem {
    checkpoint_retention: None,
    clear_checkpoint_retention: None,
    source_environments: None,
    id: fs.id.clone(),
    name: None,
    checkpointing: None,
    interpolation: None,
    encryption_key: Some(k2.id.clone()),
    provider: None,
    repo: None,
    git_ref: None,
    subpath: None,
    clear_source: None,
  }
  .resolve(&args)
  .await
  .unwrap();
  check_under(&k2.id).await;
  assert_eq!(stamps().await, before);
  assert_eq!(fingerprint().await, fingerprint_before);

  // Key-wide: k2 -> k3.
  let moved = RotateEncryptionKey {
    from: k2.id.clone(),
    to: k3.id.clone(),
  }
  .resolve(&args)
  .await
  .unwrap();
  check_under(&k3.id).await;
  assert_eq!(stamps().await, before);
  assert_eq!(fingerprint().await, fingerprint_before);
  // The provider's credential moved with it, and its rewrap is no
  // change of the provider either.
  assert_eq!(moved.providers, 1);
  let rotated = sp::get_provider(&provider.id.0).await.unwrap();
  assert_eq!(
    rotated.encryption_key.as_ref().map(|key| &key.0),
    Some(&k3.id.0)
  );
  assert_eq!(rotated.updated_at, provider.updated_at);

  // A subtree brought along under another key (the cross
  // filesystem move's rotation): the folder's back onto k1.
  crate::encryption::rotate_subtree_onto_key(
    &fs.id,
    folder.inode,
    &k1.id,
  )
  .await
  .unwrap();
  let node = query::node::get_node(&file.id.0).await.unwrap();
  assert_eq!(
    node.encryption_key.as_ref().map(|key| &key.0),
    Some(&k1.id.0)
  );
  assert_eq!(stamps().await, before);
  // Back for the checks below.
  crate::encryption::rotate_subtree_onto_key(
    &fs.id,
    folder.inode,
    &k3.id,
  )
  .await
  .unwrap();
  check_under(&k3.id).await;
  assert_eq!(stamps().await, before);

  // A single checkpoint moved onto another key keeps its stamp, an
  // envelope key rotation re-encrypting its data does not.
  let checkpoint =
    query::checkpoint::list_checkpoint_records(file_target.clone())
      .await
      .unwrap()
      .remove(0);
  let moved = UpdateCheckpointEncryptionKey {
    id: checkpoint.id.clone(),
    encryption_key: k1.id.clone(),
  }
  .resolve(&args)
  .await
  .unwrap();
  assert_eq!(moved.updated_at, checkpoint.updated_at);
  assert_eq!(moved.data.as_deref(), Some("ru-file"));
  let rotated = RotateCheckpointEnvelopeKey {
    id: checkpoint.id.clone(),
  }
  .resolve(&args)
  .await
  .unwrap();
  assert!(rotated.updated_at > checkpoint.updated_at);
  assert_eq!(rotated.data.as_deref(), Some("ru-file"));

  // So does the secret's envelope key rotation, and any content
  // write moves the fingerprint.
  let rotated = RotateSecretEnvelopeKey {
    id: secret.id.clone(),
  }
  .resolve(&args)
  .await
  .unwrap();
  assert!(rotated.updated_at > before[0]);
  assert_eq!(rotated.data.as_deref(), Some("ru-v2"));
  let fingerprint_rotated = fingerprint().await;
  assert_ne!(fingerprint_rotated, fingerprint_before);
  UpdateSecretData {
    id: secret.id.clone(),
    data: String::from("ru-v3"),
    checkpoint_name: None,
    checkpoint_description: None,
  }
  .resolve(&args)
  .await
  .unwrap();
  assert_ne!(fingerprint().await, fingerprint_rotated);

  // The exception is narrow: a rewrap changing anything else, and
  // an update changing nothing at all, bump as usual.
  let secret_uuid = crate::db::sql::id_uuid(&secret.id).unwrap();
  let stamp = async || {
    query::secret::get_secret(&secret.id.0)
      .await
      .unwrap()
      .updated_at
  };
  let raw = async |sql: &'static str| {
    sqlx::query(sql)
      .bind(secret_uuid)
      .execute(crate::db::pool())
      .await
      .unwrap();
  };
  let start = stamp().await;
  raw("UPDATE secrets SET data_key = data_key || '' WHERE id = $1")
    .await;
  assert!(stamp().await > start, "an unchanged data key bumps");
  let start = stamp().await;
  raw(
    "UPDATE secrets SET data_key = 'ru-moved', \
    description = 'ru-changed' WHERE id = $1",
  )
  .await;
  assert!(
    stamp().await > start,
    "a rewrap with another change bumps"
  );
  let start = stamp().await;
  raw("UPDATE secrets SET data_key = 'ru-moved-again' WHERE id = $1")
    .await;
  assert_eq!(stamp().await, start, "a bare rewrap keeps it");
  let start = stamp().await;
  raw(
    "UPDATE secrets SET data_key = 'ru-moved-thrice', \
    data_data_nonce = 'ru-nonce-ru-nonce-ru-nonce-ru-no' WHERE id = $1",
  )
  .await;
  assert!(stamp().await > start, "a new ciphertext nonce bumps");

  // The same narrow exception on the credential tables: the secret
  // provider here (key and login providers share its trigger
  // function) and a filesystem provider (its own, which also skips
  // the sync stamp).
  let filesystem_provider =
    crate::db::query::provider::create_provider(
      crate::db::query::provider::CreateProviderQuery {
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
        id: crate::db::sql::new_id(),
        name: String::from("ru-fs-provider"),
        kind: cicada_client::entities::provider::ProviderKind::Git,
        endpoint: String::from("https://git.ru.invalid"),
        credential_id: None,
        poll_interval_secs: 300,
        token_path: None,
        encryption_key: Some(
          crate::db::sql::id_uuid(&k3.id).unwrap(),
        ),
        credential: Some(encrypted_data("ru-fs-provider")),
        jwt_path: None,
      },
    )
    .await
    .unwrap();
  for (table, id) in [
    ("providers", crate::db::sql::id_uuid(&provider.id).unwrap()),
    (
      "providers",
      crate::db::sql::id_uuid(&filesystem_provider.id).unwrap(),
    ),
  ] {
    let stamp = async || -> chrono::DateTime<chrono::Utc> {
      sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT updated_at FROM {table} WHERE id = $1"
      )))
      .bind(id)
      .fetch_one(crate::db::pool())
      .await
      .unwrap()
    };
    let raw = async |set: &str| {
      sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE {table} SET {set} WHERE id = $1"
      )))
      .bind(id)
      .execute(crate::db::pool())
      .await
      .unwrap();
    };
    let start = stamp().await;
    raw(
      "credential_key = credential_key || '-moved', \
      credential_key_nonce = 'ru-key-nonce', \
      encryption_key = encryption_key",
    )
    .await;
    assert_eq!(
      stamp().await,
      start,
      "{table}: a bare rewrap keeps it"
    );
    raw("credential_key = 'ru-moved-2', name = name || '-renamed'")
      .await;
    let renamed = stamp().await;
    assert!(renamed > start, "{table}: a rewrap with a rename bumps");
    raw(
      "credential_key = 'ru-moved-3', credential_data_nonce = 'n2'",
    )
    .await;
    assert!(stamp().await > renamed, "{table}: a new nonce bumps");
  }
  let functions: Vec<(String, String)> = sqlx::query_as(
    "SELECT t.tgrelid::regclass::text, p.proname::text
     FROM pg_trigger t JOIN pg_proc p ON p.oid = t.tgfoid
     WHERE t.tgname LIKE '%_updated_at'
       AND t.tgrelid::regclass::text IN ('providers', \
         'login_providers')
     ORDER BY 1",
  )
  .fetch_all(crate::db::pool())
  .await
  .unwrap();
  assert_eq!(
    functions,
    [
      ("login_providers", "credential_bump_updated_at"),
      ("providers", "providers_bump_updated_at"),
    ]
    .map(|(table, function)| (
      table.to_string(),
      function.to_string()
    ))
  );
  for _ in 0..2 {
    sp::delete_provider(provider.id.0.clone()).await.unwrap();
    crate::db::query::provider::delete_provider(
      filesystem_provider.id.0.clone(),
    )
    .await
    .unwrap();
  }

  // Leave nothing on the keys for later suites.
  purge_fs(&fs.id).await;
  query::secret::delete_secret(secret.id.0.clone())
    .await
    .unwrap();
  query::secret::delete_secret(secret.id.0.clone())
    .await
    .unwrap();
  purge_env(&env.id).await;
}

/// An envelope whose data layer no longer opens with its own data
/// key (another row's data spliced in) is not moved onto a new key
/// as if it were readable where the whole envelope is at hand (a
/// checkpoint's own rotation, the credentials and app secrets): the
/// rewrap (mogh_encryption's envelope_rewrap) decrypts the data
/// layer too, so the move fails and the row keeps its key. The
/// paged rotations of a key's / container's rows move the key half
/// alone (the data never leaves the row): they still check that the
/// data key unwraps to 32 bytes.
pub(super) async fn unreadable_data_rotation_suite() {
  use cicada_client::entities::EncryptedData;
  use mogh_encryption::{Key, aead};

  use crate::{
    db::sql::{encrypted_data_update, id_uuid},
    encryption::{
      rewrap_data_key, rotate_encryption_key,
      rotate_environment_encryption_key,
    },
  };

  let admin =
    write_args(user_client("ud-admin", true, Vec::new()).await);
  let k1 = seeded_memory_key("ud-k1", 61).await;
  let k2 = seeded_memory_key("ud-k2", 62).await;
  let env = CreateEnvironment {
    checkpoint_retention: None,
    name: String::from("ud-env"),
    parent: None,
    description: String::new(),
    encryption_key: Some(k1.id.clone()),
  }
  .resolve(&admin)
  .await
  .unwrap();
  let create = async |name: &str| {
    CreateSecret {
      checkpoint_retention: None,
      name: String::from(name),
      environment: env.id.clone(),
      description: String::new(),
      data: Some(format!("{name}-value")),
      checkpoint_name: None,
      checkpoint_description: None,
    }
    .resolve(&admin)
    .await
    .unwrap()
  };
  let broken = create("UD_BROKEN").await;
  let fine = create("UD_FINE").await;
  let checkpoint_of = async |id: &SecretId| {
    query::checkpoint::list_checkpoint_records(
      CheckpointTarget::Secret(id.clone()),
    )
    .await
    .unwrap()
    .remove(0)
  };
  // The broken checkpoint's data key over the other one's data.
  let broken_checkpoint = checkpoint_of(&broken.id).await;
  let fine_checkpoint = checkpoint_of(&fine.id).await;
  let spliced = EncryptedData {
    key: broken_checkpoint.data.key.clone(),
    key_nonce: broken_checkpoint.data.key_nonce.clone(),
    data: fine_checkpoint.data.data.clone(),
    data_nonce: fine_checkpoint.data.data_nonce.clone(),
  };

  // The rewrap itself refuses it.
  let err = rotate_encryption_key(
    &k1.id.0,
    spliced.clone(),
    &broken_checkpoint.id.0,
    &k2.id.0,
  )
  .await
  .unwrap_err();
  assert!(
    format!("{:#}", err.error).contains("does not decrypt"),
    "{:#}",
    err.error
  );
  // Stored so, the checkpoint's own rotation fails, and it stays
  // under its key.
  encrypted_data_update(
    "checkpoints",
    id_uuid(&k1.id).unwrap(),
    spliced,
  )
  .unwrap()
  .fetch_updated(
    id_uuid(&broken_checkpoint.id).unwrap(),
    crate::db::pool(),
  )
  .await
  .unwrap()
  .expect("the checkpoint to update");
  let refused = UpdateCheckpointEncryptionKey {
    id: broken_checkpoint.id.clone(),
    encryption_key: k2.id.clone(),
  }
  .resolve(&admin)
  .await
  .unwrap_err();
  assert!(
    format!("{:#}", refused.error).contains("does not decrypt"),
    "{:#}",
    refused.error
  );
  assert_eq!(
    query::checkpoint::get_checkpoint(&broken_checkpoint.id.0)
      .await
      .unwrap()
      .encryption_key
      .0,
    k1.id.0
  );

  // The key half alone: a data key which isn't 32 bytes is refused.
  let short = aead::encrypt(
    &[1u8; 16],
    &Key::from_bytes(&mut [61; 32]),
    &fine.id.0,
    Default::default(),
  )
  .unwrap();
  let err = rewrap_data_key(
    &k1.id.0,
    EncryptedData {
      key: short.data,
      key_nonce: short.nonce,
      data: String::new(),
      data_nonce: String::new(),
    },
    &fine.id.0,
    &k2.id.0,
  )
  .await
  .unwrap_err();
  assert!(
    format!("{:#}", err.error).contains("not 32 bytes"),
    "{:#}",
    err.error
  );
  // The environment's (paged) rotation moves both secrets and their
  // checkpoints by their key halves: the spliced checkpoint's data
  // stays as unreadable as it was.
  assert_eq!(
    rotate_environment_encryption_key(&env.id, &k2.id)
      .await
      .unwrap(),
    2
  );
}
