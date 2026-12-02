use super::*;

/// Encrypt / decrypt round trips over seeded Memory keys, envelope
/// re-wrapping under master key rotation, full envelope key
/// rotation, and the uninitialized-key posture (absent data, never
/// an error — and never a silent write).
pub(super) async fn encryption_suite() {
  use crate::encryption::{
    decrypt_data, decrypt_string, encrypt_data, encryption_keys,
    rotate_encryption_key, rotate_envelope_key,
  };

  let k1 = seeded_memory_key("enc-suite-k1", 11).await;
  let k2 = seeded_memory_key("enc-suite-k2", 22).await;
  let ad = String::from("enc-suite-ad");

  let data = encrypt_data(&k1.id.0, b"enc-suite-plaintext", &ad)
    .await
    .unwrap();
  assert_ne!(data.data.as_bytes(), b"enc-suite-plaintext");
  let round =
    decrypt_string(&k1.id.0, data.clone(), &ad).await.unwrap();
  assert_eq!(
    round.as_deref().map(String::as_str),
    Some("enc-suite-plaintext")
  );

  // The wrong master key or associated data fails loudly: silent
  // misdecryption would look like data corruption.
  assert!(decrypt_data(&k2.id.0, data.clone(), &ad).await.is_err());
  assert!(
    decrypt_data(
      &k1.id.0,
      data.clone(),
      &String::from("enc-suite-other-ad"),
    )
    .await
    .is_err()
  );

  // Master rotation re-wraps only the envelope: the inner
  // ciphertext is untouched, and the result decrypts under the new
  // key but no longer under the old.
  let rotated =
    rotate_encryption_key(&k1.id.0, data.clone(), &ad, &k2.id.0)
      .await
      .unwrap();
  assert_eq!(rotated.data, data.data);
  assert_eq!(rotated.data_nonce, data.data_nonce);
  assert_ne!(rotated.key, data.key);
  let round = decrypt_string(&k2.id.0, rotated.clone(), &ad)
    .await
    .unwrap();
  assert_eq!(
    round.as_deref().map(String::as_str),
    Some("enc-suite-plaintext")
  );
  assert!(decrypt_data(&k1.id.0, rotated, &ad).await.is_err());

  // Envelope key rotation re-encrypts the data itself under a
  // fresh envelope key on the same master.
  let refreshed = rotate_envelope_key(&k1.id.0, data.clone(), &ad)
    .await
    .unwrap();
  assert_ne!(refreshed.data, data.data);
  let round = decrypt_string(&k1.id.0, refreshed, &ad).await.unwrap();
  assert_eq!(
    round.as_deref().map(String::as_str),
    Some("enc-suite-plaintext")
  );

  // An uninitialized Memory key reads as absent data (Ok(None),
  // not Err), and refuses to encrypt anything.
  let cold = query::encryption_key::create_encryption_key(
    query::encryption_key::CreateEncryptionKeyQuery {
      kms: false,
      name: String::from("enc-suite-cold"),
      kind:
        cicada_client::entities::encryption_key::EncryptionKeyKind::Memory,
      key: None,
      path: None,
      provider: None,
      key_id: None,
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
  let missing =
    decrypt_data(&cold.id.0, data.clone(), &ad).await.unwrap();
  assert!(missing.is_none());
  // Encrypting has no "absent" outcome: the uninitialized key is
  // an error, recognizable as the not-initialized case, with the
  // key-usable status every load answers with (409), as the check
  // the writes make first (usable_encryption_key) does.
  let err = encrypt_data(&cold.id.0, b"x", &ad).await.unwrap_err();
  assert_eq!(err.status, mogh_error::StatusCode::CONFLICT);
  assert!(crate::encryption::is_not_initialized(&err));
  let Err(err) =
    crate::encryption::usable_encryption_key(&cold.id.0).await
  else {
    panic!("an uninitialized key is not usable");
  };
  assert_eq!(err.status, mogh_error::StatusCode::CONFLICT);
  assert!(crate::encryption::is_not_initialized(&err));

  // ==== ciphers and format markers ====

  // Every ciphertext carries the cipher it was written with, so a
  // key's data can mix ciphers: the key's setting steers new
  // writes (and the wrapping layer of a master rotation), and
  // decryption follows the marker.
  use cicada_client::entities::encryption_key::EncryptionKeyCipher;
  let aes = query::encryption_key::create_encryption_key(
    query::encryption_key::CreateEncryptionKeyQuery {
      kms: false,
      name: String::from("enc-suite-aes"),
      kind:
        cicada_client::entities::encryption_key::EncryptionKeyKind::Memory,
      cipher: EncryptionKeyCipher::Aes256Gcm,
      key: None,
      path: None,
      provider: None,
      key_id: None,
      verification: String::from("verification"),
      verification_encrypted: String::from("verification-encrypted"),
      verification_nonce: String::from("verification-nonce"),
      default: false,
      app: false,
    },
  )
  .await
  .unwrap();
  assert_eq!(aes.cipher, EncryptionKeyCipher::Aes256Gcm);
  encryption_keys()
    .insert(
      &aes.id.0,
      mogh_encryption::Key::from_bytes(&mut [33; 32]),
      EncryptionKeyCipher::Aes256Gcm,
    )
    .unwrap();
  assert!(data.data.starts_with("$xchacha20poly1305$"));
  let aes_data = encrypt_data(&aes.id.0, b"enc-suite-aes", &ad)
    .await
    .unwrap();
  assert!(aes_data.data.starts_with("$aes256gcm$"));
  assert!(aes_data.key.starts_with("$aes256gcm$"));
  let round = decrypt_string(&aes.id.0, aes_data.clone(), &ad)
    .await
    .unwrap();
  assert_eq!(
    round.as_deref().map(String::as_str),
    Some("enc-suite-aes")
  );
  // A master rotation rewraps with the target key's cipher; the
  // data layer keeps its own.
  let onto_aes =
    rotate_encryption_key(&k1.id.0, data.clone(), &ad, &aes.id.0)
      .await
      .unwrap();
  assert!(onto_aes.key.starts_with("$aes256gcm$"));
  assert!(onto_aes.data.starts_with("$xchacha20poly1305$"));
  let round = decrypt_string(&aes.id.0, onto_aes.clone(), &ad)
    .await
    .unwrap();
  assert_eq!(
    round.as_deref().map(String::as_str),
    Some("enc-suite-plaintext")
  );
  // Switching the key's cipher applies to new writes and envelope
  // rotations; the mixed row still reads.
  let updated = query::encryption_key::update_encryption_key(
    cicada_client::api::write::UpdateEncryptionKey {
      kms: None,
      id: aes.id.clone(),
      cipher: Some(EncryptionKeyCipher::XChaCha20Poly1305),
      name: None,
      path: None,
      provider: None,
      default: None,
      app: None,
      parts: None,
    },
  )
  .await
  .unwrap();
  assert_eq!(updated.cipher, EncryptionKeyCipher::XChaCha20Poly1305);
  encryption_keys().set_cipher(&aes.id.0, updated.cipher);
  let refreshed =
    rotate_envelope_key(&aes.id.0, onto_aes.clone(), &ad)
      .await
      .unwrap();
  assert!(refreshed.key.starts_with("$xchacha20poly1305$"));
  assert!(refreshed.data.starts_with("$xchacha20poly1305$"));
  for row in [onto_aes, refreshed] {
    let round = decrypt_string(&aes.id.0, row, &ad).await.unwrap();
    assert_eq!(
      round.as_deref().map(String::as_str),
      Some("enc-suite-plaintext")
    );
  }
  // Unmarked ciphertext (written before markers) reads as
  // XChaCha20-Poly1305.
  let legacy = cicada_client::entities::EncryptedData {
    key: data
      .key
      .trim_start_matches("$xchacha20poly1305$")
      .to_string(),
    key_nonce: data.key_nonce.clone(),
    data: data
      .data
      .trim_start_matches("$xchacha20poly1305$")
      .to_string(),
    data_nonce: data.data_nonce.clone(),
  };
  let round = decrypt_string(&k1.id.0, legacy, &ad).await.unwrap();
  assert_eq!(
    round.as_deref().map(String::as_str),
    Some("enc-suite-plaintext")
  );

  // Purge the keys (rows and process map) so later suites see an
  // unchanged db.
  for key in [k1.id, k2.id, cold.id, aes.id] {
    query::encryption_key::delete_encryption_key(key.0.clone())
      .await
      .unwrap();
    query::encryption_key::delete_encryption_key(key.0.clone())
      .await
      .unwrap();
    encryption_keys().remove(&key.0);
  }
}

/// Container-wide keys through the write resolvers: a secret moved
/// between environments rotates (checkpoints first) onto the
/// destination's key, re-keying an environment rotates every
/// secret and checkpoint, environment names reject `/`, and a node
/// moved between filesystems re-keys the same way.
pub(super) async fn secret_move_rotation_suite() {
  use cicada_client::api::write::{
    CreateFilesystem, CreateNode, CreateSecret, MoveNode,
    UpdateEnvironment, UpdateSecret,
  };
  use cicada_client::entities::node::NodeKind;
  use mogh_error::StatusCode;
  use mogh_resolver::Resolve as _;

  let args =
    write_args(user_client("rot-admin", true, Vec::new()).await);
  let k1 = seeded_memory_key("rot-k1", 31).await;
  let k2 = seeded_memory_key("rot-k2", 32).await;

  // `/` cannot appear in environment names: they address secrets
  // as `<environment>/<name>` over the Vault compatible api.
  let err = CreateEnvironment {
    checkpoint_retention: None,
    parent: None,
    name: String::from("rot/a"),
    description: String::new(),
    encryption_key: None,
  }
  .resolve(&args)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);

  let create_env = async |name: &str, key| {
    CreateEnvironment {
      checkpoint_retention: None,
      parent: None,
      name: String::from(name),
      description: String::new(),
      encryption_key: Some(key),
    }
    .resolve(&args)
    .await
    .unwrap()
  };
  let env_a = create_env("rot-a", k1.id.clone()).await;
  let env_b = create_env("rot-b", k2.id.clone()).await;

  // Renames reject `/` the same way.
  let err = UpdateEnvironment {
    checkpoint_retention: None,
    clear_checkpoint_retention: None,
    parent: None,
    id: env_a.id.clone(),
    name: Some(String::from("rot/a")),
    description: None,
    encryption_key: None,
  }
  .resolve(&args)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);

  // A secret created in A encrypts (data and checkpoint) under K1.
  let create_secret = async |name: &str, environment, data: &str| {
    CreateSecret {
      checkpoint_retention: None,
      name: String::from(name),
      environment,
      description: String::new(),
      data: Some(String::from(data)),
      checkpoint_name: None,
      checkpoint_description: None,
    }
    .resolve(&args)
    .await
    .unwrap()
  };
  let secret = create_secret(
    "rot-move-secret",
    env_a.id.clone(),
    "rot-plaintext",
  )
  .await;
  assert_eq!(secret.data.as_deref(), Some("rot-plaintext"));
  assert_eq!(secret.encryption_key.as_ref().unwrap().0, k1.id.0);

  // Moving it to B rotates the whole chain onto K2...
  let moved = UpdateSecret {
    checkpoint_retention: None,
    clear_checkpoint_retention: None,
    id: secret.id.clone(),
    name: None,
    environment: Some(env_b.id.clone()),
    description: None,
  }
  .resolve(&args)
  .await
  .unwrap();
  assert_eq!(moved.environment.0, env_b.id.0);
  assert_eq!(moved.encryption_key.as_ref().unwrap().0, k2.id.0);
  // ...with the data still decrypting to the original plaintext...
  assert_eq!(moved.data.as_deref(), Some("rot-plaintext"));
  // ...its checkpoints on K2 as well...
  let checkpoints = query::checkpoint::list_checkpoint_records(
    CheckpointTarget::Secret(secret.id.clone()),
  )
  .await
  .unwrap();
  assert!(!checkpoints.is_empty());
  for checkpoint in checkpoints {
    assert_eq!(checkpoint.encryption_key.0, k2.id.0);
    let checkpoint =
      crate::encryption::decrypt_checkpoint(checkpoint)
        .await
        .unwrap();
    assert_eq!(checkpoint.data.as_deref(), Some("rot-plaintext"));
  }
  // ...so the destination reports no rotation remainder.
  assert_eq!(
    query::environment::get_environment(&env_b.id.0)
      .await
      .unwrap()
      .unrotated_secrets,
    0
  );

  // Environment re-key end-to-end: real data written under K1, the
  // key update moves every secret (and checkpoint) onto K2, with
  // everything still decrypting.
  let env_c = create_env("rot-c", k1.id.clone()).await;
  let mut ids = Vec::new();
  for name in ["rot-c-one", "rot-c-two"] {
    ids.push(
      create_secret(name, env_c.id.clone(), &format!("{name}-data"))
        .await
        .id,
    );
  }
  let rekeyed = UpdateEnvironment {
    checkpoint_retention: None,
    clear_checkpoint_retention: None,
    parent: None,
    id: env_c.id.clone(),
    name: None,
    description: None,
    encryption_key: Some(k2.id.clone()),
  }
  .resolve(&args)
  .await
  .unwrap();
  assert_eq!(rekeyed.encryption_key.as_ref().unwrap().0, k2.id.0);
  assert_eq!(rekeyed.unrotated_secrets, 0);
  for (id, name) in ids.iter().zip(["rot-c-one", "rot-c-two"]) {
    let record = query::secret::get_secret(&id.0).await.unwrap();
    assert_eq!(record.encryption_key.as_ref().unwrap().0, k2.id.0);
    let entity =
      crate::encryption::decrypt_secret(record).await.unwrap();
    assert_eq!(entity.data, Some(format!("{name}-data")));
    for checkpoint in query::checkpoint::list_checkpoint_records(
      CheckpointTarget::Secret(id.clone()),
    )
    .await
    .unwrap()
    {
      assert_eq!(checkpoint.encryption_key.0, k2.id.0);
    }
  }

  // The same for a node moved between filesystems: the subtree
  // arrives under the source filesystem's key, and the move
  // re-wraps it (checkpoints included) onto the destination's, so
  // the destination reports no rotation remainder.
  let create_fs = async |name: &str,
                         key: &cicada_client::entities::encryption_key::EncryptionKeyId| {
    CreateFilesystem {
      encryption_key: Some(key.clone()),
      ..filesystem_body(name)
    }
    .resolve(&args)
    .await
    .unwrap()
  };
  let fs_a = create_fs("rot-fs-a", &k1.id).await;
  let fs_b = create_fs("rot-fs-b", &k2.id).await;
  let folder = CreateNode {
    filesystem: fs_a.id.clone(),
    parent: 1,
    name: String::from("rot-dir"),
    kind: NodeKind::Folder,
    ..Default::default()
  }
  .resolve(&args)
  .await
  .unwrap();
  let file = CreateNode {
    filesystem: fs_a.id.clone(),
    parent: folder.inode,
    name: String::from("rot-file.txt"),
    kind: NodeKind::File,
    data: Some(String::from("rot-node-plaintext")),
    checkpoint: Some(true),
    ..Default::default()
  }
  .resolve(&args)
  .await
  .unwrap();
  let node_key =
    async |id: &cicada_client::entities::node::NodeId| {
      query::node::get_node(&id.0)
        .await
        .unwrap()
        .encryption_key
        .unwrap()
        .0
    };
  assert_eq!(node_key(&file.id).await, k1.id.0);

  let moved = MoveNode {
    id: folder.id.clone(),
    filesystem: Some(fs_b.id.clone()),
    parent: None,
    interpolated: None,
    environments: Vec::new(),
  }
  .resolve(&args)
  .await
  .unwrap();
  assert_eq!(moved.filesystem.0, fs_b.id.0);
  // The whole moved subtree rests on the destination's key...
  assert_eq!(node_key(&file.id).await, k2.id.0);
  // ...with the contents still decrypting...
  let entity = crate::encryption::decrypt_node(
    query::node::get_node(&file.id.0).await.unwrap(),
    &crate::encryption::Interpolation::Disabled,
  )
  .await
  .unwrap();
  assert_eq!(entity.data.as_deref(), Some("rot-node-plaintext"));
  // ...its checkpoints moved along (they would otherwise pin the
  // source key, unrestorable once it is gone)...
  let checkpoints = query::checkpoint::list_checkpoint_records(
    CheckpointTarget::Node(file.id.clone()),
  )
  .await
  .unwrap();
  assert!(!checkpoints.is_empty());
  for checkpoint in checkpoints {
    assert_eq!(checkpoint.encryption_key.0, k2.id.0);
    let checkpoint =
      crate::encryption::decrypt_checkpoint(checkpoint)
        .await
        .unwrap();
    assert_eq!(
      checkpoint.data.as_deref(),
      Some("rot-node-plaintext")
    );
  }
  // ...and the destination's health count back at 0.
  assert_eq!(
    query::filesystem::get_filesystem(fs_b.id.0.clone())
      .await
      .unwrap()
      .unrotated_nodes,
    0
  );
  purge_fs(&fs_a.id).await;
  purge_fs(&fs_b.id).await;

  // Purge the fixtures (environments cascade their secrets and
  // checkpoints; keys go last: environments reference them).
  for env in [env_a.id, env_b.id, env_c.id] {
    query::environment::delete_environment(env.clone())
      .await
      .unwrap();
    query::environment::delete_environment(env).await.unwrap();
  }
  for key in [k1.id, k2.id] {
    query::encryption_key::delete_encryption_key(key.0.clone())
      .await
      .unwrap();
    query::encryption_key::delete_encryption_key(key.0.clone())
      .await
      .unwrap();
    crate::encryption::encryption_keys().remove(&key.0);
  }
}

/// Secret writes re-check, under the secret's lock, the decisions
/// their handler took on its own read of the secret before the
/// write: the environment the write was authorized on (a secret
/// moved off it meanwhile is a conflict, 409, never a write in an
/// environment the caller was not checked on), and for a value
/// write the key the value was sealed under (a secret moved or
/// re-keyed onto another one meanwhile is a conflict too, never
/// put back on the key it was rotated off).
pub(super) async fn secret_rechecks_suite() {
  use cicada_client::api::write::{
    CreateSecret, UpdateEnvironment, UpdateSecret,
  };
  use mogh_error::StatusCode;
  use mogh_resolver::Resolve as _;

  let admin = user_client("recheck-admin", true, Vec::new()).await;
  let args = write_args(admin.clone());
  let k1 = seeded_memory_key("recheck-k1", 35).await;
  let k2 = seeded_memory_key("recheck-k2", 36).await;
  let create_env = async |name: &str, key: &cicada_client::entities::encryption_key::EncryptionKeyRecord| {
    query::environment::create_environment(CreateEnvironment { checkpoint_retention: None,
      parent: None,
      name: String::from(name),
      description: String::new(),
      encryption_key: Some(key.id.clone()),
    })
    .await
    .unwrap()
    .id
  };
  let env_a = create_env("recheck-a", &k1).await;
  let env_b = create_env("recheck-b", &k2).await;
  let secret = CreateSecret {
    checkpoint_retention: None,
    name: String::from("RECHECK"),
    environment: env_a.clone(),
    description: String::new(),
    data: Some(String::from("v1")),
    checkpoint_name: None,
    checkpoint_description: None,
  }
  .resolve(&args)
  .await
  .unwrap();
  let id = secret.id.clone();
  let value = async || {
    crate::encryption::decrypt_secret(
      query::secret::get_secret(&id.0).await.unwrap(),
    )
    .await
    .unwrap()
  };
  let write = async |environment: &EnvironmentId,
                     key: &cicada_client::entities::encryption_key::EncryptionKeyRecord,
                     value: &str| {
    let data = crate::encryption::encrypt_data(
      &key.id.0,
      value.as_bytes(),
      &secret.id.0,
    )
    .await
    .unwrap();
    let checkpoint = crate::encryption::encrypt_checkpoint(
      CheckpointTarget::Secret(secret.id.clone()),
      None,
      None,
      key.id.clone(),
      value.as_bytes(),
    )
    .await
    .unwrap();
    query::secret::update_secret_data_checkpointed(
      secret.id.clone(),
      environment,
      key.id.clone(),
      data,
      checkpoint,
      None,
    )
    .await
  };
  let conflict = |what: &str, result: mogh_error::Result<()>| {
    let err = result.expect_err(what);
    assert_eq!(err.status, StatusCode::CONFLICT, "{what}");
    assert!(
      format!("{:#}", err.error).contains("concurrently"),
      "{what}: {:#}",
      err.error
    );
  };

  // The handlers' reads: the secret in A, under K1. Then the move
  // to B lands first, rotating it onto K2.
  UpdateSecret {
    checkpoint_retention: None,
    clear_checkpoint_retention: None,
    id: secret.id.clone(),
    name: None,
    environment: Some(env_b.clone()),
    description: None,
  }
  .resolve(&args)
  .await
  .unwrap();
  let moved = value().await;
  assert_eq!(moved.environment.0, env_b.0);
  assert_eq!(moved.encryption_key.as_ref().unwrap().0, k2.id.0);

  // Every write authorized on A refuses, and nothing changes.
  conflict(
    "value write",
    write(&env_a, &k1, "stale").await.map(drop),
  );
  conflict(
    "update",
    query::secret::update_secret(
      UpdateSecret {
        checkpoint_retention: None,
        clear_checkpoint_retention: None,
        id: secret.id.clone(),
        name: Some(String::from("RECHECK_RENAMED")),
        environment: None,
        description: Some(String::from("stale")),
      },
      &env_a,
    )
    .await
    .map(drop),
  );
  conflict(
    "delete",
    query::secret::delete_secret_in(secret.id.clone(), &env_a)
      .await
      .map(drop),
  );
  conflict(
    "batch delete",
    query::secret::batch_delete_secrets_in(vec![(
      secret.id.clone(),
      env_a.clone(),
    )])
    .await
    .map(drop),
  );
  let current = value().await;
  assert_eq!(current.data.as_deref(), Some("v1"));
  assert_eq!(current.encryption_key.as_ref().unwrap().0, k2.id.0);
  assert_eq!(current.name, "RECHECK");
  assert_eq!(current.description, "");
  assert!(current.archived.is_none());

  // Authorized on B, a value sealed under K1 (read before the move
  // rotated it) refuses as well: written, it would put the secret
  // back on A's key.
  conflict("stale key", write(&env_b, &k1, "stale").await.map(drop));
  // So does one sealed before an environment re-key of B onto K1.
  UpdateEnvironment {
    checkpoint_retention: None,
    clear_checkpoint_retention: None,
    id: env_b.clone(),
    parent: None,
    name: None,
    description: None,
    encryption_key: Some(k1.id.clone()),
  }
  .resolve(&args)
  .await
  .unwrap();
  assert_eq!(
    value().await.encryption_key.as_ref().unwrap().0,
    k1.id.0
  );
  conflict("re-keyed", write(&env_b, &k2, "stale").await.map(drop));
  assert_eq!(value().await.data.as_deref(), Some("v1"));
  // On the current environment and key, the write lands.
  let written = write(&env_b, &k1, "v2").await.unwrap();
  assert_eq!(written.encryption_key.as_ref().unwrap().0, k1.id.0);
  assert_eq!(value().await.data.as_deref(), Some("v2"));

  // A restore authorized on A, of the secret archived in B.
  query::secret::delete_secret_in(secret.id.clone(), &env_b)
    .await
    .unwrap();
  conflict(
    "restore",
    query::secret::restore_secret_in(secret.id.clone(), &env_a)
      .await
      .map(drop),
  );
  assert!(value().await.archived.is_some());
  query::secret::restore_secret_in(secret.id.clone(), &env_b)
    .await
    .unwrap();
  // And the delete on the right environment archives, then purges.
  for _ in 0..2 {
    query::secret::delete_secret_in(secret.id.clone(), &env_b)
      .await
      .unwrap();
  }
  assert_eq!(
    query::secret::get_secret(&secret.id.0)
      .await
      .unwrap_err()
      .status,
    StatusCode::NOT_FOUND
  );

  // An env file import's `delete_unlisted` archives, never purges:
  // a secret another request archives after the import listed it
  // stays in the archive. The archive in flight (the row stamped,
  // not committed), the import reads the secret active and plans
  // its removal, waits for the row, then finds it archived and
  // leaves it there, where the two-stage delete would purge it.
  let raced = CreateSecret {
    checkpoint_retention: None,
    name: String::from("RECHECK_RACED"),
    environment: env_a.clone(),
    description: String::new(),
    data: Some(String::from("r")),
    checkpoint_name: None,
    checkpoint_description: None,
  }
  .resolve(&args)
  .await
  .unwrap();
  let mut archive = crate::db::pool().begin().await.unwrap();
  sqlx::query("UPDATE secrets SET archived = now() WHERE id = $1")
    .bind(crate::db::sql::id_uuid(&raced.id).unwrap())
    .execute(&mut *archive)
    .await
    .unwrap();
  let importing = tokio::spawn({
    let (admin, environment) = (admin.clone(), env_a.clone());
    async move {
      cicada_client::api::write::UpdateEnvironmentEnvFile {
        environment,
        env_file: String::new(),
        delete_unlisted: true,
      }
      .resolve(&write_args(admin))
      .await
    }
  });
  assert_blocked(
    &importing,
    &[backend_pid(&mut archive).await],
    "the import",
  )
  .await;
  archive.commit().await.unwrap();
  let res = importing.await.unwrap().unwrap();
  assert!(res.deleted.is_empty(), "{:?}", res.deleted);
  let raced = query::secret::get_secret(&raced.id.0).await.unwrap();
  assert!(raced.archived.is_some(), "still in the archive");

  for environment in [&env_a, &env_b] {
    purge_env(environment).await;
  }
  for key in [&k1, &k2] {
    purge_key(&key.id).await;
  }
}

/// GetEnvironmentsFingerprint must move exactly when the served
/// secret material can have changed, and hold still otherwise —
/// peripheries skip audited content reads while it holds.
/// Mapping / remote-store coverage needs a live store and lives in
/// the acceptance recipe; this covers the local inputs.
pub(super) async fn fingerprint_suite(
  encryption_key: &cicada_client::entities::encryption_key::EncryptionKeyRecord,
) {
  use crate::api::environments_fingerprint;

  let a_id = environment("fp-a").await;
  let b_id = environment("fp-b").await;
  let a = query::environment::get_environment(&a_id.0).await.unwrap();
  let b = query::environment::get_environment(&b_id.0).await.unwrap();

  let fp = |environments: Vec<_>| async move {
    let response =
      environments_fingerprint(&environments).await.unwrap();
    // No mappings anywhere in this suite: never volatile.
    assert!(!response.volatile);
    response.fingerprint
  };

  // Stable across calls, including for no environments.
  assert_eq!(fp(vec![]).await, fp(vec![]).await);
  let base = fp(vec![a.clone()]).await;
  assert_eq!(base, fp(vec![a.clone()]).await);
  assert_ne!(base, fp(vec![]).await);

  // The environment order is part of the material (later wins).
  assert_ne!(
    fp(vec![a.clone(), b.clone()]).await,
    fp(vec![b.clone(), a.clone()]).await
  );

  // Creating a secret moves it.
  let secret = query::secret::create_secret_without_data(
    query::secret::CreateSecretQuery {
      checkpoint_retention: None,
      name: String::from("FP_SECRET"),
      environment: a_id.clone(),
      description: String::new(),
    },
  )
  .await
  .unwrap();
  let with_secret = fp(vec![a.clone()]).await;
  assert_ne!(with_secret, base);

  // Updating its data moves it (updated_at trigger).
  query::secret::update_secret_data(
    secret.id.clone(),
    encryption_key.id.clone(),
    encrypted_data("fp"),
  )
  .await
  .unwrap();
  let with_data = fp(vec![a.clone()]).await;
  assert_ne!(with_data, with_secret);

  // A secret in another environment does not move it.
  query::secret::create_secret_without_data(
    query::secret::CreateSecretQuery {
      checkpoint_retention: None,
      name: String::from("FP_OTHER"),
      environment: b_id.clone(),
      description: String::new(),
    },
  )
  .await
  .unwrap();
  assert_eq!(with_data, fp(vec![a.clone()]).await);

  // Archiving the secret moves it (drops out of the material).
  query::secret::delete_secret(secret.id.0.clone())
    .await
    .unwrap();
  let archived = fp(vec![a.clone()]).await;
  assert_ne!(archived, with_data);

  // Through the resolver, a child's fingerprint covers what it
  // inherits: a secret written in the parent moves it.
  use cicada_client::api::read::GetEnvironmentsFingerprint;
  use mogh_resolver::Resolve as _;
  let admin = user_client("fp-admin", true, Vec::new()).await;
  let child =
    query::environment::create_environment(CreateEnvironment {
      checkpoint_retention: None,
      parent: Some(a_id.clone()),
      name: String::from("child"),
      description: String::new(),
      encryption_key: None,
    })
    .await
    .unwrap();
  let child_fp = |client: crate::auth::middleware::Client| async move {
    GetEnvironmentsFingerprint {
      environments: vec![String::from("fp-a/child")],
      keys: Vec::new(),
    }
    .resolve(&read_args(client))
    .await
    .unwrap()
    .fingerprint
  };
  // Grants flow up: a client granted the child alone fingerprints
  // what it inherits too, the same material an admin gets.
  let policy = query::policy::create_policy(CreatePolicy {
    name: String::from("fp-scoped"),
    enabled: true,
    groups: Some(vec![String::from("fp-scoped")]),
    roles: None,
    capabilities: Some(vec![Capability::SecretRead]),
    environments: scope(Some(vec![child.id.clone()])),
    filesystems: None,
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  let scoped =
    user_client("fp-scoped", false, vec![String::from("fp-scoped")])
      .await;
  let before = child_fp(admin.clone()).await;
  assert_eq!(before, child_fp(admin.clone()).await);
  assert_eq!(before, child_fp(scoped.clone()).await);
  query::secret::create_secret_without_data(
    query::secret::CreateSecretQuery {
      checkpoint_retention: None,
      name: String::from("FP_INHERITED"),
      environment: a_id.clone(),
      description: String::new(),
    },
  )
  .await
  .unwrap();
  assert_ne!(before, child_fp(admin.clone()).await);
  assert_eq!(
    child_fp(admin.clone()).await,
    child_fp(scoped.clone()).await
  );
  // ...never down: granted the parent alone, the child is
  // FORBIDDEN.
  query::policy::update_policy(UpdatePolicy {
    id: policy.id.clone(),
    name: None,
    enabled: None,
    groups: None,
    roles: None,
    capabilities: None,
    environments: scope(Some(vec![a_id.clone()])),
    filesystems: None,
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  let err = GetEnvironmentsFingerprint {
    environments: vec![String::from("fp-a/child")],
    keys: Vec::new(),
  }
  .resolve(&read_args(scoped))
  .await
  .unwrap_err();
  assert_eq!(err.status, mogh_error::StatusCode::FORBIDDEN);
  query::policy::delete_policy(policy.id).await.unwrap();
  query::environment::delete_environment(child.id.clone())
    .await
    .unwrap();
  query::environment::delete_environment(child.id)
    .await
    .unwrap();
}

/// The env file round trip: `UpdateEnvironmentEnvFile` diffs the
/// file against the environment (creates / updates / deletes only
/// what changed, descriptions from the comment lines), and
/// `GetEnvironmentEnvFile` renders the environment back into a
/// file that parses to the same entries. Both follow the
/// environment permissions; a malformed file is a 400.
pub(super) async fn env_file_suite() {
  use axum::http::StatusCode;
  use cicada_client::api::{
    read::{GetEnvironmentEnvFile, GetEnvironmentSecrets},
    write::UpdateEnvironmentEnvFile,
  };
  use mogh_resolver::Resolve as _;

  let admin = user_client("envfile-admin", true, Vec::new()).await;
  let user = user_client("envfile-user", false, Vec::new()).await;
  let key = seeded_memory_key("envfile-key", 71).await;
  let env =
    query::environment::create_environment(CreateEnvironment {
      checkpoint_retention: None,
      parent: None,
      name: String::from("envfile-env"),
      description: String::new(),
      encryption_key: Some(key.id.clone()),
    })
    .await
    .unwrap();

  let update = |client: crate::auth::middleware::Client,
                env_file: &str,
                delete_unlisted: bool| {
    let env_file = String::from(env_file);
    let id = env.id.clone();
    async move {
      UpdateEnvironmentEnvFile {
        environment: id,
        env_file,
        delete_unlisted,
      }
      .resolve(&write_args(client))
      .await
    }
  };
  let export = |client: crate::auth::middleware::Client| async move {
    GetEnvironmentEnvFile {
      environments: vec![String::from("envfile-env")],
      local_only: true,
      keys: Vec::new(),
    }
    .resolve(&read_args(client))
    .await
  };
  // The structured export of the same environment, as
  // (name, value, description) in the order served.
  let export_secrets = |client: crate::auth::middleware::Client| async move {
    GetEnvironmentSecrets {
      environments: vec![String::from("envfile-env")],
      local_only: true,
      keys: Vec::new(),
    }
    .resolve(&read_args(client))
    .await
    .map(|entries| {
      entries
        .into_iter()
        .map(|e| (e.name, e.value, e.description))
        .collect::<Vec<_>>()
    })
  };
  // Parsed entries as (name, value, description), name ordered.
  let entries = |file: &str| {
    let mut entries = crate::env_file::parse(file)
      .unwrap()
      .into_iter()
      .map(|e| (e.name, e.value, e.description))
      .collect::<Vec<_>>();
    entries.sort();
    entries
  };

  let res = update(
    admin.clone(),
    "# The database url\nDB_URL=postgres://db/app\nAPI_KEY=abc\n",
    false,
  )
  .await
  .unwrap();
  assert_eq!(res.created, ["DB_URL", "API_KEY"]);
  assert!(res.updated.is_empty());
  assert!(res.deleted.is_empty());
  assert!(res.unchanged.is_empty());

  let file = export(admin.clone()).await.unwrap().env_file;
  assert_eq!(
    entries(&file),
    [
      ("API_KEY".into(), "abc".into(), String::new()),
      (
        "DB_URL".into(),
        "postgres://db/app".into(),
        "The database url".into()
      ),
    ]
  );
  // The structured export serves the same entries, name ordered,
  // values verbatim.
  assert_eq!(
    export_secrets(admin.clone()).await.unwrap(),
    entries(&file)
  );
  // Feeding the export back is a no-op...
  let res = update(admin.clone(), &file, true).await.unwrap();
  assert!(res.created.is_empty() && res.updated.is_empty());
  assert!(res.deleted.is_empty());
  assert_eq!(res.unchanged.len(), 2);
  // Descriptions: one typed with a trailing space or Windows line
  // endings is stored as the export writes it, and a row stored
  // before that rule (planted raw here) reads as unchanged when its
  // unedited export comes back.
  {
    use cicada_client::api::write::{CreateSecret, UpdateSecret};
    let described =
      query::environment::create_environment(CreateEnvironment {
        checkpoint_retention: None,
        parent: None,
        name: String::from("envfile-described"),
        description: String::new(),
        encryption_key: Some(key.id.clone()),
      })
      .await
      .unwrap();
    let created = CreateSecret {
      checkpoint_retention: None,
      name: String::from("DESCRIBED"),
      environment: described.id.clone(),
      description: String::from(
        "Database password \r\nsecond\rthird",
      ),
      data: Some(String::from("pw")),
      checkpoint_name: None,
      checkpoint_description: None,
    }
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap();
    assert_eq!(
      created.description,
      "Database password\nsecond\nthird"
    );
    query::secret::update_secret(
      UpdateSecret {
        checkpoint_retention: None,
        clear_checkpoint_retention: None,
        id: created.id.clone(),
        name: None,
        environment: None,
        description: Some(String::from(
          "Stored before \r\nthe rule ",
        )),
      },
      &described.id,
    )
    .await
    .unwrap();
    let file = GetEnvironmentEnvFile {
      environments: vec![String::from("envfile-described")],
      local_only: true,
      keys: Vec::new(),
    }
    .resolve(&read_args(admin.clone()))
    .await
    .unwrap()
    .env_file;
    assert!(!file.contains('\r'), "{file:?}");
    let res = UpdateEnvironmentEnvFile {
      environment: described.id.clone(),
      env_file: file,
      delete_unlisted: true,
    }
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap();
    assert!(res.updated.is_empty(), "{:?}", res.updated);
    assert_eq!(res.unchanged, ["DESCRIBED"]);
    // Archived, then purged: the key is deleted at the end.
    for _ in 0..2 {
      query::environment::delete_environment(described.id.clone())
        .await
        .unwrap();
    }
  }
  // ...saved with a byte order mark too (as editors on Windows
  // do), which is not part of the first name: nothing is created
  // under a name carrying it, nor the real one deleted.
  let res = update(admin.clone(), &format!("\u{FEFF}{file}"), true)
    .await
    .unwrap();
  assert!(res.created.is_empty() && res.updated.is_empty());
  assert!(res.deleted.is_empty());
  assert_eq!(res.unchanged.len(), 2);
  // A name no secret may hold (one `export ` prefix is stripped,
  // the rest is the name) is refused up front, nothing written.
  // So is a created name holding the interpolation separator `:`,
  // which env syntax carries but no template could reference.
  for bad in [
    "export #A=1\n",
    "B=2\nexport export C=1\n",
    "B=2\ndb:url=x\n",
  ] {
    let err = update(admin.clone(), bad, false).await.unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{bad:?}");
  }
  assert_eq!(
    export_secrets(admin.clone()).await.unwrap(),
    entries(&file)
  );

  // A changed value updates, an unlisted secret deletes only with
  // delete_unlisted, and the export reflects both.
  let res = update(
    admin.clone(),
    "# The database url\nDB_URL=postgres://db/app2\n",
    false,
  )
  .await
  .unwrap();
  assert_eq!(res.updated, ["DB_URL"]);
  assert!(res.deleted.is_empty());
  let res = update(
    admin.clone(),
    "# The database url\nDB_URL=postgres://db/app2\n",
    true,
  )
  .await
  .unwrap();
  assert_eq!(res.unchanged, ["DB_URL"]);
  assert_eq!(res.deleted, ["API_KEY"]);
  let file = export(admin.clone()).await.unwrap().env_file;
  assert_eq!(
    entries(&file),
    [(
      "DB_URL".into(),
      "postgres://db/app2".into(),
      "The database url".into()
    )]
  );

  // The environment tree: a child's export carries what it
  // inherits, annotated with where it comes from, unless
  // `local_only` — which the import round trips use, so a
  // parent's value never gets copied into the child. A local
  // secret overrides the inherited one, unannotated.
  let child =
    query::environment::create_environment(CreateEnvironment {
      checkpoint_retention: None,
      parent: Some(env.id.clone()),
      name: String::from("child"),
      description: String::new(),
      encryption_key: Some(key.id.clone()),
    })
    .await
    .unwrap();
  let update_child = |env_file: &str, delete_unlisted: bool| {
    let env_file = String::from(env_file);
    let id = child.id.clone();
    let client = admin.clone();
    async move {
      UpdateEnvironmentEnvFile {
        environment: id,
        env_file,
        delete_unlisted,
      }
      .resolve(&write_args(client))
      .await
    }
  };
  let export_child = |local_only: bool| {
    let client = admin.clone();
    async move {
      GetEnvironmentEnvFile {
        environments: vec![String::from("envfile-env/child")],
        local_only,
        keys: Vec::new(),
      }
      .resolve(&read_args(client))
      .await
      .unwrap()
      .env_file
    }
  };
  update_child("CHILD_ONLY=c\n", false).await.unwrap();
  let inherited = [
    ("CHILD_ONLY".into(), "c".into(), String::new()),
    (
      "DB_URL".into(),
      "postgres://db/app2".into(),
      "via environment 'envfile-env'\nThe database url".into(),
    ),
  ];
  assert_eq!(entries(&export_child(false).await), inherited);

  // Grants flow up the tree: a client granted the child alone
  // (the usual device grant) reads what it inherits, in both
  // exports, while the parent itself stays FORBIDDEN...
  let policy = query::policy::create_policy(CreatePolicy {
    name: String::from("envfile-scoped"),
    enabled: true,
    groups: Some(vec![String::from("envfile-scoped")]),
    roles: None,
    capabilities: Some(vec![Capability::SecretRead]),
    environments: scope(Some(vec![child.id.clone()])),
    filesystems: None,
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  let scoped = user_client(
    "envfile-scoped",
    false,
    vec![String::from("envfile-scoped")],
  )
  .await;
  let scoped_export = |environment: &str| {
    let environments = vec![String::from(environment)];
    let client = scoped.clone();
    async move {
      GetEnvironmentEnvFile {
        environments,
        local_only: false,
        keys: Vec::new(),
      }
      .resolve(&read_args(client))
      .await
    }
  };
  assert_eq!(
    entries(
      &scoped_export("envfile-env/child").await.unwrap().env_file
    ),
    inherited
  );
  let structured = GetEnvironmentSecrets {
    environments: vec![String::from("envfile-env/child")],
    local_only: false,
    keys: Vec::new(),
  }
  .resolve(&read_args(scoped.clone()))
  .await
  .unwrap()
  .into_iter()
  .map(|e| (e.name, e.value, e.description))
  .collect::<Vec<_>>();
  assert_eq!(structured, inherited);
  let err = scoped_export("envfile-env").await.unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  // ...and an environment that does not exist is the same
  // FORBIDDEN to it (only unscoped clients get the 404), so it
  // cannot probe paths outside its grants.
  let err = scoped_export("envfile-env/nope").await.unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = GetEnvironmentEnvFile {
    environments: vec![String::from("envfile-env/nope")],
    local_only: false,
    keys: Vec::new(),
  }
  .resolve(&read_args(admin.clone()))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::NOT_FOUND);
  // Never down: granted the parent alone, the child is FORBIDDEN.
  query::policy::update_policy(UpdatePolicy {
    id: policy.id.clone(),
    name: None,
    enabled: None,
    groups: None,
    roles: None,
    capabilities: None,
    environments: scope(Some(vec![env.id.clone()])),
    filesystems: None,
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  let err = scoped_export("envfile-env/child").await.unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  scoped_export("envfile-env").await.unwrap();
  query::policy::delete_policy(policy.id).await.unwrap();
  let local = export_child(true).await;
  assert_eq!(
    entries(&local),
    [("CHILD_ONLY".into(), "c".into(), String::new())]
  );
  let res = update_child(&local, true).await.unwrap();
  assert!(res.created.is_empty() && res.deleted.is_empty());
  assert_eq!(res.unchanged, ["CHILD_ONLY"]);
  update_child("CHILD_ONLY=c\nDB_URL=postgres://child\n", false)
    .await
    .unwrap();
  assert_eq!(
    entries(&export_child(false).await),
    [
      ("CHILD_ONLY".into(), "c".into(), String::new()),
      ("DB_URL".into(), "postgres://child".into(), String::new()),
    ]
  );
  // The parent's own export is untouched by its children.
  assert_eq!(
    entries(&export(admin.clone()).await.unwrap().env_file),
    [(
      "DB_URL".into(),
      "postgres://db/app2".into(),
      "The database url".into()
    )]
  );
  query::environment::delete_environment(child.id.clone())
    .await
    .unwrap();
  query::environment::delete_environment(child.id.clone())
    .await
    .unwrap();

  // By path (surrounding `/` dropped like every path lookup): the
  // environment resolves once and every write lands in it, creates
  // included, and the request-level audit record targets its id.
  let by_path = |client: crate::auth::middleware::Client,
                 environment: &str,
                 env_file: &str| {
    let request = UpdateEnvironmentEnvFile {
      environment: EnvironmentId(String::from(environment)),
      env_file: String::from(env_file),
      delete_unlisted: false,
    };
    async move { request.resolve(&write_args(client)).await }
  };
  let res = by_path(admin.clone(), "/envfile-env/", "BY_PATH=p\n")
    .await
    .unwrap();
  assert_eq!(res.created, ["BY_PATH"]);
  let by_path_secret =
    query::secret::find_active_secret(&env.id, "BY_PATH")
      .await
      .unwrap()
      .unwrap();
  assert_eq!(by_path_secret.environment.0, env.id.0);
  // A writer granted the environment by policy writes by path
  // too...
  let writer_policy = query::policy::create_policy(CreatePolicy {
    name: String::from("envfile-writer"),
    enabled: true,
    groups: Some(vec![String::from("envfile-writer")]),
    roles: None,
    capabilities: Some(vec![
      Capability::SecretRead,
      Capability::SecretCreate,
      Capability::SecretUpdate,
      Capability::SecretDelete,
      Capability::SecretRestore,
    ]),
    environments: scope(Some(vec![env.id.clone()])),
    filesystems: None,
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  let writer = user_client(
    "envfile-writer",
    false,
    vec![String::from("envfile-writer")],
  )
  .await;
  let res = by_path(writer.clone(), "envfile-env", "BY_PATH=q\n")
    .await
    .unwrap();
  assert_eq!(res.updated, ["BY_PATH"]);
  // ...while one that does not exist is FORBIDDEN to it (only
  // unscoped clients get the 404), and without the write flag the
  // granted one is too.
  let err = by_path(writer.clone(), "envfile-env/nope", "A=1\n")
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = by_path(admin.clone(), "envfile-env/nope", "A=1\n")
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::NOT_FOUND);
  query::policy::update_policy(UpdatePolicy {
    id: writer_policy.id.clone(),
    name: None,
    enabled: None,
    groups: None,
    roles: None,
    capabilities: Some(vec![Capability::SecretRead]),
    environments: None,
    filesystems: None,
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  let err = by_path(writer.clone(), "envfile-env", "BY_PATH=x\n")
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  query::policy::delete_policy(writer_policy.id)
    .await
    .unwrap();
  crate::api::write::dispatch(
    crate::api::write::WriteRequest::UpdateEnvironmentEnvFile(
      UpdateEnvironmentEnvFile {
        environment: EnvironmentId(String::from("envfile-env")),
        env_file: String::from("BY_PATH=r\n"),
        delete_unlisted: false,
      },
    ),
    admin.clone(),
    TEST_IP,
    None,
    None,
    None,
    None,
  )
  .await
  .unwrap();
  let env_uuid = crate::db::sql::id_uuid(&env.id).unwrap();
  let mut recorded = Vec::new();
  for _ in 0..250 {
    recorded = query::log::list_logs(
      query::log::LogFilters {
        targets: vec![env_uuid],
        target_kinds: vec![
          cicada_client::entities::log::LogTargetKind::Environment,
        ],
        methods: vec![String::from("UpdateEnvironmentEnvFile")],
        ..Default::default()
      },
      &[],
      Page::ALL,
      Default::default(),
    )
    .await
    .unwrap();
    if !recorded.is_empty() {
      break;
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  assert_eq!(recorded.len(), 1, "the request-level record by id");
  let target = recorded[0].target.as_ref().unwrap();
  assert_eq!(target.id.as_deref(), Some(env.id.0.as_str()));
  assert_eq!(target.name.as_deref(), Some("envfile-env"));
  // Back to the file the rest of the suite expects.
  let res = update(
    admin.clone(),
    "# The database url\nDB_URL=postgres://db/app2\n",
    true,
  )
  .await
  .unwrap();
  assert_eq!(res.deleted, ["BY_PATH"]);

  // Several environments merge in request order (their secrets read
  // in one query), a later one winning a name they share. One
  // listed twice counts once, at its first place, under
  // `local_only` as in the inheriting export.
  let mut merged = Vec::new();
  for (name, env_file) in [
    ("envfile-x", "SHARED=x\nONLY_X=1\n"),
    ("envfile-y", "SHARED=y\nONLY_Y=1\n"),
  ] {
    let id =
      query::environment::create_environment(CreateEnvironment {
        checkpoint_retention: None,
        parent: None,
        name: String::from(name),
        description: String::new(),
        encryption_key: Some(key.id.clone()),
      })
      .await
      .unwrap()
      .id;
    by_path(admin.clone(), name, env_file).await.unwrap();
    merged.push(id);
  }
  for (environments, local_only, shared) in [
    (&["envfile-x", "envfile-y"][..], true, "y"),
    (&["envfile-y", "envfile-x"][..], true, "x"),
    (&["envfile-x", "envfile-y", "envfile-x"][..], true, "y"),
    (&["envfile-x", "envfile-y", "envfile-x"][..], false, "y"),
  ] {
    let entries = GetEnvironmentSecrets {
      environments: environments
        .iter()
        .map(|e| e.to_string())
        .collect(),
      local_only,
      keys: Vec::new(),
    }
    .resolve(&read_args(admin.clone()))
    .await
    .unwrap()
    .into_iter()
    .map(|e| (e.name, e.value))
    .collect::<Vec<_>>();
    assert_eq!(
      entries,
      [
        ("ONLY_X".into(), "1".into()),
        ("ONLY_Y".into(), "1".into()),
        ("SHARED".into(), String::from(shared)),
      ],
      "{environments:?} local_only={local_only}"
    );
  }
  for id in &merged {
    purge_env(id).await;
  }

  // Refusals.
  let err = update(admin.clone(), "NOT AN ENV LINE\n", false)
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  let err = update(user.clone(), "X=1\n", false).await.unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = export(user.clone()).await.unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = export_secrets(user).await.unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = GetEnvironmentSecrets {
    environments: Vec::new(),
    local_only: false,
    keys: Vec::new(),
  }
  .resolve(&read_args(admin.clone()))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);

  // A secret whose name env syntax cannot represent (created
  // outside the env file path) makes the whole export a CONFLICT:
  // the secret exists, it just cannot round trip, and silently
  // dropping it would corrupt a later import.
  let odd = query::secret::create_secret_without_data(
    query::secret::CreateSecretQuery {
      checkpoint_retention: None,
      name: String::from("ODD=NAME"),
      environment: env.id.clone(),
      description: String::new(),
    },
  )
  .await
  .unwrap();
  let err = export(admin.clone()).await.unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT);
  query::secret::delete_secret(odd.id.0.clone())
    .await
    .unwrap();
  query::secret::delete_secret(odd.id.0).await.unwrap();
  export(admin.clone()).await.unwrap();

  // A secret named before the `:` rule (renamed beneath the api
  // here) keeps exporting and round tripping unchanged: only
  // created names are held to the rule.
  update(admin.clone(), "LEGACY=l\n", false).await.unwrap();
  let legacy = query::secret::find_active_secret(&env.id, "LEGACY")
    .await
    .unwrap()
    .unwrap();
  query::secret::update_secret(
    cicada_client::api::write::UpdateSecret {
      checkpoint_retention: None,
      clear_checkpoint_retention: None,
      id: legacy.id.clone(),
      name: Some(String::from("legacy:name")),
      environment: None,
      description: None,
    },
    &env.id,
  )
  .await
  .unwrap();
  let file = export(admin.clone()).await.unwrap().env_file;
  assert!(file.contains("legacy:name=l"), "{file}");
  let res = update(admin.clone(), &file, false).await.unwrap();
  assert!(res.created.is_empty() && res.updated.is_empty());
  assert!(res.unchanged.contains(&String::from("legacy:name")));
  query::secret::delete_secret(legacy.id.0.clone())
    .await
    .unwrap();
  query::secret::delete_secret(legacy.id.0).await.unwrap();

  // The environment's key awaiting initialization (its material
  // gone from the process map, as after a restart): the current
  // values cannot be diffed, so an import is a CONFLICT — never a
  // spurious rewrite of hidden values — and so is the export.
  crate::encryption::encryption_keys().remove(&key.id.0);
  let err =
    update(admin.clone(), "DB_URL=postgres://db/app3\n", false)
      .await
      .unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT);
  let err = export(admin.clone()).await.unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT);
  let err = export_secrets(admin.clone()).await.unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT);
  crate::encryption::encryption_keys()
    .insert(
      &key.id.0,
      mogh_encryption::Key::from_bytes(&mut [71; 32]),
      Default::default(),
    )
    .unwrap();
  let file = export(admin.clone()).await.unwrap().env_file;
  assert_eq!(
    entries(&file),
    [(
      "DB_URL".into(),
      "postgres://db/app2".into(),
      "The database url".into()
    )]
  );

  // Which is why the secret writes refuse an unrepresentable name
  // up front (the Vault KV writes go through the same resolvers):
  // one such secret is enough to 409 the whole environment's
  // export. The name is trimmed first, so a name that only needs
  // trimming is stored trimmed rather than refused.
  use cicada_client::api::write::{CreateSecret, UpdateSecret};
  let create = |name: &str| {
    let name = String::from(name);
    let environment = env.id.clone();
    let client = admin.clone();
    async move {
      CreateSecret {
        checkpoint_retention: None,
        name,
        environment,
        description: String::new(),
        data: Some(String::from("value")),
        checkpoint_name: None,
        checkpoint_description: None,
      }
      .resolve(&write_args(client))
      .await
    }
  };
  for name in ["", "   ", "A=B", "#A", "export A", "A\nB"] {
    let err = create(name).await.unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{name:?}");
  }
  let spaced = create(" A ").await.unwrap();
  assert_eq!(spaced.name, "A");
  for name in ["", "   ", "A=B", "#A", "export A", "A\nB"] {
    let err = UpdateSecret {
      checkpoint_retention: None,
      clear_checkpoint_retention: None,
      id: spaced.id.clone(),
      name: Some(String::from(name)),
      environment: None,
      description: None,
    }
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{name:?}");
  }
  // The export still round trips: nothing unrepresentable landed.
  let renamed = UpdateSecret {
    checkpoint_retention: None,
    clear_checkpoint_retention: None,
    id: spaced.id.clone(),
    name: Some(String::from("  RENAMED  ")),
    environment: None,
    description: None,
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();
  assert_eq!(renamed.name, "RENAMED");
  let file = export(admin.clone()).await.unwrap().env_file;
  assert!(entries(&file).iter().any(|(name, ..)| name == "RENAMED"));

  // A secret is created with its value: the row, its data and the
  // create's checkpoint commit together, so the strict
  // export never meets it without a value (a 409). Held on its
  // checkpoint insert (the table locked), the create is not
  // visible at all; the export goes on without it.
  let hold_checkpoints = async || {
    let mut tx = crate::db::pool().begin().await.unwrap();
    sqlx::query("LOCK TABLE checkpoints IN EXCLUSIVE MODE")
      .execute(&mut *tx)
      .await
      .unwrap();
    tx
  };
  let exported = async || {
    entries(&export(admin.clone()).await.unwrap().env_file)
      .into_iter()
      .map(|(name, value, _)| (name, value))
      .collect::<Vec<_>>()
  };
  let held = hold_checkpoints().await;
  let creating = tokio::spawn(create("ATOMIC"));
  tokio::time::sleep(std::time::Duration::from_millis(200)).await;
  assert!(!creating.is_finished(), "the create waits on the lock");
  assert!(
    query::secret::find_secret("ATOMIC", &env.id).await.is_err(),
    "an uncommitted create is invisible"
  );
  assert!(!exported().await.iter().any(|(name, _)| name == "ATOMIC"));
  held.rollback().await.unwrap();
  let created = creating.await.unwrap().unwrap();
  assert_eq!(created.data.as_deref(), Some("value"));
  assert_eq!(
    query::checkpoint::current_version(&CheckpointTarget::Secret(
      created.id.clone()
    ))
    .await
    .unwrap()
    .0,
    1,
    "the create's checkpoint committed with it"
  );
  assert!(
    exported()
      .await
      .contains(&(String::from("ATOMIC"), String::from("value")))
  );
  // The env file import creates the same way.
  let held = hold_checkpoints().await;
  let importing = tokio::spawn(update(
    admin.clone(),
    "ATOMIC_IMPORT=imported\n",
    false,
  ));
  tokio::time::sleep(std::time::Duration::from_millis(200)).await;
  assert!(!importing.is_finished(), "the import waits on the lock");
  assert!(
    !exported()
      .await
      .iter()
      .any(|(name, _)| name == "ATOMIC_IMPORT")
  );
  held.rollback().await.unwrap();
  let imported = importing.await.unwrap().unwrap();
  assert_eq!(imported.created, [String::from("ATOMIC_IMPORT")]);
  assert!(exported().await.contains(&(
    String::from("ATOMIC_IMPORT"),
    String::from("imported")
  )));

  purge_env(&env.id).await;
  purge_key(&key.id).await;
}
