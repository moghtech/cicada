use super::*;

pub(super) async fn encryption_keys_suite()
-> cicada_client::entities::encryption_key::EncryptionKeyRecord {
  use cicada_client::entities::{
    encryption_key::EncryptionKeyKind, key_provider::KeyProviderKind,
  };
  use query::{encryption_key as ek, key_provider as kp};

  fn provider_query(
    name: &str,
    kind: KeyProviderKind,
    endpoint: &str,
  ) -> kp::CreateKeyProviderQuery {
    kp::CreateKeyProviderQuery {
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
    }
  }
  fn key_query(
    name: &str,
    kind: EncryptionKeyKind,
    key: Option<&str>,
    provider: Option<
      &cicada_client::entities::key_provider::KeyProviderId,
    >,
  ) -> ek::CreateEncryptionKeyQuery {
    ek::CreateEncryptionKeyQuery {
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
    }
  }

  // Remote keys live on a key provider of their kind, which holds
  // the connection config; the key row keeps only its location
  // on the provider.
  let mut okms = provider_query(
    "okms",
    KeyProviderKind::OvhKms,
    "https://eu-west-rbx.okms.ovh.net",
  );
  okms.kms_id = Some(String::from("kms-uuid"));
  let okms = kp::create_key_provider(okms).await.unwrap();
  let okms = kp::get_key_provider(&okms.id.0).await.unwrap();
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
  let vault_provider = kp::create_key_provider(provider_query(
    "vault",
    KeyProviderKind::Vault,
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

  // Exactly the remote kinds carry a provider (database CHECK).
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
  )
  .await
  .unwrap();
  assert_eq!(on_vault.len(), 1);
  assert_eq!(on_vault[0].id.0, vault.id.0);
  assert!(
    kp::key_provider_in_use(&vault_provider.id, false)
      .await
      .unwrap()
  );

  // Bitwarden keys store the vault item id, on a Bitwarden
  // provider (which needs the api key client id).
  let mut bw_provider = provider_query(
    "bitwarden",
    KeyProviderKind::Bitwarden,
    "https://vw.example.com",
  );
  bw_provider.credential_id =
    Some(String::from("user.11111111-1111-1111-1111-111111111111"));
  let bw_provider =
    kp::create_key_provider(bw_provider).await.unwrap();
  let bw = ek::create_encryption_key(key_query(
    "bitwarden-key",
    EncryptionKeyKind::External,
    Some("3f2c6f8e-0000-4000-8000-000000000001"),
    Some(&bw_provider.id),
  ))
  .await
  .unwrap();
  assert_eq!(
    bw.key.as_deref(),
    Some("3f2c6f8e-0000-4000-8000-000000000001")
  );
  assert!(bw.kind.is_external());
  ek::create_encryption_key(key_query(
    "bitwarden-no-provider",
    EncryptionKeyKind::External,
    Some("3f2c6f8e-0000-4000-8000-000000000002"),
    None,
  ))
  .await
  .expect_err("remote key without a provider should fail");
  // The stored location only means something on the same kind of
  // KMS: a key moves between providers of its provider's kind, and
  // a move onto another kind is a 400 before anything is touched.
  // Likewise `key_id` (OvhKms's wrapping service key) and
  // `provider` on a local kind are refused up front.
  {
    use cicada_client::api::write::{
      CreateEncryptionKey, UpdateEncryptionKey,
    };
    use mogh_resolver::Resolve as _;
    let args =
      write_args(user_client("ek-kind-ops", true, Vec::new()).await);
    let refused = UpdateEncryptionKey {
      id: bw.id.clone(),
      name: None,
      path: None,
      provider: Some(vault_provider.id.clone()),
      default: None,
      cipher: None,
    }
    .resolve(&args)
    .await
    .expect_err("provider kind mismatch");
    assert_eq!(refused.status, axum::http::StatusCode::BAD_REQUEST);
    assert!(
      format!("{:#}", refused.error).contains("has kind 'Vault'"),
      "{:#}",
      refused.error
    );
    let refused = CreateEncryptionKey {
      name: String::from("key-id-on-bitwarden"),
      kind: EncryptionKeyKind::External,
      key: None,
      path: Some(String::from("cicada-master")),
      provider: Some(bw_provider.id.clone()),
      key_id: Some(String::from("service-key-uuid")),
      default: false,
      cipher: None,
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
      name: String::from("memory-on-provider"),
      kind: EncryptionKeyKind::Memory,
      key: None,
      path: None,
      provider: Some(bw_provider.id.clone()),
      key_id: None,
      default: false,
      cipher: None,
    }
    .resolve(&args)
    .await
    .expect_err("provider on a local kind");
    assert_eq!(refused.status, axum::http::StatusCode::BAD_REQUEST);
    let refused = CreateEncryptionKey {
      name: String::from("external-without-provider"),
      kind: EncryptionKeyKind::External,
      key: None,
      path: Some(String::from("cicada-master")),
      provider: None,
      key_id: None,
      default: false,
      cipher: None,
    }
    .resolve(&args)
    .await
    .expect_err("External without a provider");
    assert_eq!(refused.status, axum::http::StatusCode::BAD_REQUEST);
  }
  ek::delete_encryption_key(bw.id.0.clone()).await.unwrap();
  ek::delete_encryption_key(bw.id.0).await.unwrap();
  kp::delete_key_provider(bw_provider.id.0.clone())
    .await
    .unwrap();
  kp::delete_key_provider(bw_provider.id.0).await.unwrap();

  ek::create_encryption_key(key_query(
    "main-key",
    EncryptionKeyKind::Memory,
    None,
    None,
  ))
  .await
  .unwrap()
}

/// The default flag: only one key can hold it, creates / updates
/// move it, archiving clears it, and selection falls back to the
/// most recently created active key when no key holds it.
pub(super) async fn default_encryption_key_suite(
  latest: &cicada_client::entities::encryption_key::EncryptionKeyRecord,
) {
  use cicada_client::{
    api::write::UpdateEncryptionKey,
    entities::encryption_key::{EncryptionKeyId, EncryptionKeyKind},
  };
  use query::encryption_key as ek;

  fn key_query(
    name: &str,
    default: bool,
  ) -> ek::CreateEncryptionKeyQuery {
    ek::CreateEncryptionKeyQuery {
      name: name.to_string(),
      kind: EncryptionKeyKind::Disk,
      key: None,
      path: Some(format!("/var/lib/cicada/{name}.key")),
      provider: None,
      key_id: None,
      verification: String::from("verification"),
      verification_encrypted: String::from("verification-encrypted"),
      verification_nonce: String::from("verification-nonce"),
      cipher: Default::default(),
      default,
    }
  }
  fn set_default(
    id: &EncryptionKeyId,
    default: bool,
  ) -> UpdateEncryptionKey {
    UpdateEncryptionKey {
      cipher: None,
      id: id.clone(),
      name: None,
      path: None,
      provider: None,
      default: Some(default),
    }
  }

  // No explicit default: the most recently created active key.
  assert_eq!(
    ek::default_encryption_key().await.unwrap().id.0,
    latest.id.0
  );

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
  let b = ek::update_encryption_key(set_default(&b.id, true))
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
  // most recently created active key (c was it; now b).
  let archived =
    ek::delete_encryption_key(c.id.0.clone()).await.unwrap();
  assert!(archived.archived.is_some());
  assert!(!archived.default);
  assert_eq!(
    ek::default_encryption_key().await.unwrap().id.0,
    b.id.0
  );

  // A restored key comes back non-default — but as the most
  // recently created active key it wins the fallback again.
  let c = ek::restore_encryption_key(c.id.clone()).await.unwrap();
  assert!(!c.default);
  assert_eq!(
    ek::default_encryption_key().await.unwrap().id.0,
    c.id.0
  );

  // Unsetting the flag falls back to the most recently created.
  let b = ek::update_encryption_key(set_default(&b.id, true))
    .await
    .unwrap();
  assert!(b.default);
  assert_eq!(
    ek::default_encryption_key().await.unwrap().id.0,
    b.id.0
  );
  let b = ek::update_encryption_key(set_default(&b.id, false))
    .await
    .unwrap();
  assert!(!b.default);
  assert_eq!(
    ek::default_encryption_key().await.unwrap().id.0,
    c.id.0
  );

  // Purge the suite's keys, restoring the pre-suite selection.
  for id in [a.id, b.id, c.id] {
    ek::delete_encryption_key(id.0.clone()).await.unwrap();
    ek::delete_encryption_key(id.0).await.unwrap();
  }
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
    })
    .await
    .unwrap();
  assert_eq!(
    other.path.as_deref(),
    Some("/var/lib/cicada/other-key")
  );

  // A filesystem defaulting to the key, a secret holding data
  // under it, and a checkpoint encrypted with it.
  let fs = query::filesystem::create_filesystem(
    cicada_client::api::write::CreateFilesystem {
      name: String::from("usage-fs"),
      checkpointing: None,
      interpolation: None,
      encryption_key: Some(encryption_key.id.clone()),
      provider: None,
      repo: None,
      git_ref: None,
      subpath: None,
    },
  )
  .await
  .unwrap();
  let secret =
    query::secret::create_secret(query::secret::CreateSecretQuery {
      name: String::from("usage-secret"),
      environment: environment("base").await,
      description: String::new(),
    })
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
    crate::db::pool(),
    query::checkpoint::CreateCheckpointQuery {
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
  let secret_records =
    ek::list_secret_records_by_encryption_key(&encryption_key.id)
      .await
      .unwrap();
  assert_eq!(secret_records.len(), 1);
  assert!(secret_records[0].data.is_some());
  assert!(
    ek::list_filesystems_by_encryption_key(&other.id)
      .await
      .unwrap()
      .is_empty()
  );

  // Repoint moves only rows without a data envelope
  let repointed =
    ek::repoint_encryption_key(&encryption_key.id, &other.id)
      .await
      .unwrap();
  assert_eq!(
    (
      repointed.filesystems,
      repointed.environments,
      repointed.nodes,
      repointed.secrets,
      repointed.secret_providers,
      repointed.filesystem_providers,
      repointed.key_providers,
    ),
    (1, 0, 0, 0, 0, 0, 0)
  );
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
  query::node::delete_node(NodeId(stray.id.0.clone()), None)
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
  query::node::restore_node(NodeId(stray.id.0.clone()))
    .await
    .unwrap();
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
    entities::encryption_key::EncryptionKeyKind,
  };
  use mogh_encryption::BASE64URL;
  use mogh_resolver::Resolve as _;

  use crate::encryption::encryption_keys;

  let admin =
    write_args(user_client("init-admin", true, Vec::new()).await);
  let user =
    write_args(user_client("init-user", false, Vec::new()).await);

  let created = CreateEncryptionKey {
    cipher: None,
    name: String::from("init-memory"),
    kind: EncryptionKeyKind::Memory,
    key: None,
    path: None,
    provider: None,
    key_id: None,
    default: false,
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
  InitializeEncryptionKey {
    id: created.id.clone(),
    key: material.clone(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert!(encryption_keys().contains(&created.id.0));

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
/// locked, so a key something references is refused (400) — the
/// batch as a whole, leaving every key in it untouched — an
/// unknown id is 404, and a free key archives.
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

  let admin = write_args(
    user_client("delete-key-admin", true, Vec::new()).await,
  );

  let used = disk_key("delete-used").await;
  let free = disk_key("delete-free").await;
  let secret =
    query::secret::create_secret(query::secret::CreateSecretQuery {
      name: String::from("delete-key-secret"),
      environment: environment("base").await,
      description: String::new(),
    })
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
  .resolve(&admin)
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
  .resolve(&admin)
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
  .resolve(&admin)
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
  .resolve(&admin)
  .await
  .unwrap();
  assert!(archived.archived.is_some());
  DeleteEncryptionKey {
    id: used.id.clone(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  // The batch takes the same route: archive, then purge.
  for _ in 0..2 {
    BatchDeleteEncryptionKeys {
      ids: vec![free.id.clone()],
    }
    .resolve(&admin)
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
  let created = CreateEncryptionKey {
    cipher: None,
    name: String::from("delete-key-disk"),
    kind: EncryptionKeyKind::Disk,
    key: None,
    path: Some(key_file.clone()),
    provider: None,
    key_id: None,
    default: false,
  }
  .resolve(&admin)
  .await
  .unwrap();
  let material =
    created.key.clone().expect("the create hands back the key");
  // Another key's material at the new path is refused...
  let other = CreateEncryptionKey {
    cipher: None,
    name: String::from("delete-key-disk-other"),
    kind: EncryptionKeyKind::Disk,
    key: None,
    path: Some(other_file.clone()),
    provider: None,
    key_id: None,
    default: false,
  }
  .resolve(&admin)
  .await
  .unwrap();
  let update = |path: &str| UpdateEncryptionKey {
    id: created.id.clone(),
    name: None,
    path: Some(String::from(path)),
    provider: None,
    cipher: None,
    default: None,
  };
  let err = update(&other_file).resolve(&admin).await.unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  // ...as is a path with no file at all.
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
}
