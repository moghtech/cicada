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
    secret::SecretId,
    secret_provider::{SecretProviderId, SecretProviderKind},
  },
};
use mogh_error::StatusCode;
use mogh_resolver::Resolve as _;

use super::*;
use crate::db::query::{encryption_key as ek, secret_provider as sp};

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
/// files' checkpoint chains (each under its own target as
/// associated data), file contents, an inline provider credential —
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
  // "Create secret" checkpoint): of the empty string.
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

  // An inline credential encrypted the way CreateSecretProvider
  // does (the resolver probes the remote first): the provider id
  // is the associated data.
  let provider_uuid = crate::db::sql::new_id();
  let provider_id =
    SecretProviderId::from_u128(provider_uuid.as_u128());
  let credential = crate::encryption::encrypt_data(
    &k1.id.0,
    b"kw-credential",
    &provider_id.0,
  )
  .await
  .unwrap();
  let provider =
    sp::create_secret_provider(sp::CreateSecretProviderQuery {
      id: provider_uuid,
      name: String::from("kw-provider"),
      kind: SecretProviderKind::Vault,
      endpoint: String::from("https://vault.kw.invalid"),
      auth_endpoint: None,
      credential_id: None,
      token_path: None,
      encryption_key: Some(crate::db::sql::id_uuid(&k1.id).unwrap()),
      credential: Some(credential),
      cache_ttl_secs: 60,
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
  assert_eq!(moved.secret_providers, 1);
  assert_eq!(moved.filesystem_providers, 0);
  assert_eq!(moved.key_providers, 0);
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
  // ...the whole checkpoint chain (the secret's id as associated
  // data)...
  assert_eq!(
    checkpoint_versions(CheckpointTarget::Secret(secret.id.clone()))
      .await,
    [
      (k2.id.0.clone(), String::from("kw-v1")),
      (k2.id.0.clone(), String::from("kw-v2")),
    ]
  );
  // ...the file and its checkpoint (the node's id)...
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
      &sp::get_secret_provider(&provider.id.0)
        .await
        .unwrap()
        .encryption_key
    ),
    Some(k2.id.0.clone())
  );
  let stored = sp::get_secret_provider_credential(&provider.id)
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
  assert_eq!(credential.as_str(), "kw-credential");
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
    ek::list_secret_providers_by_encryption_key(&k1.id)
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

  // ==== RotateSecretEnvelopeKey: secret write on the environment ====

  let policy = query::policy::create_policy(CreatePolicy {
    name: String::from("kw-policy"),
    enabled: true,
    groups: Some(vec![String::from("kw-group")]),
    filesystems: None,
    all_filesystems: false,
    environments: Some(vec![env.id.clone()]),
    all_environments: false,
    filesystem_write: false,
    secret_write: false,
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
    filesystems: None,
    all_filesystems: None,
    environments: None,
    all_environments: None,
    filesystem_write: None,
    secret_write: Some(true),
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
  sp::delete_secret_provider(provider.id.0.clone())
    .await
    .unwrap();
  sp::delete_secret_provider(provider.id.0.clone())
    .await
    .unwrap();
  purge_fs(&fs.id).await;
  purge_env(&env.id).await;
  for key in [&k1.id, &k2.id, &k3.id] {
    purge_key(key).await;
  }
}
