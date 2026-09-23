use super::*;

pub(super) async fn checkpoints_suite(
  encryption_key: &cicada_client::entities::encryption_key::EncryptionKeyRecord,
) {
  let base_env = environment("base").await;
  let prod_env = environment("prod").await;
  let secret = query::secret::create_secret_without_data(
    query::secret::CreateSecretQuery {
      name: String::from("db-password"),
      environment: base_env.clone(),
      description: String::new(),
    },
  )
  .await
  .unwrap();

  // Same name in another environment is fine...
  let prod = query::secret::create_secret_without_data(
    query::secret::CreateSecretQuery {
      name: String::from("db-password"),
      environment: prod_env.clone(),
      description: String::new(),
    },
  )
  .await
  .unwrap();
  // ...but not twice in the same environment
  let err = query::secret::create_secret_without_data(
    query::secret::CreateSecretQuery {
      name: String::from("db-password"),
      environment: prod_env.clone(),
      description: String::new(),
    },
  )
  .await
  .expect_err("duplicate (name, environment) should fail");
  assert_eq!(
    crate::db::sql::conflict_on_unique_violation(err).status,
    mogh_error::StatusCode::CONFLICT
  );

  let matching = query::secret::list_secrets_matching(
    &[String::from("db-password")],
    &[base_env.clone(), prod_env.clone()],
  )
  .await
  .unwrap();
  assert_eq!(matching.len(), 2);
  let only_prod = query::secret::list_secrets_matching(
    &[String::from("db-password")],
    std::slice::from_ref(&prod_env),
  )
  .await
  .unwrap();
  assert_eq!(only_prod.len(), 1);
  assert_eq!(only_prod[0].id.0, prod.id.0);

  let environments = query::environment::list_all_environments(
    None,
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  let names = environments
    .iter()
    .map(|e| e.name.as_str())
    .collect::<Vec<_>>();
  assert!(names.contains(&"base") && names.contains(&"prod"));
  assert_eq!(
    query::secret::list_secrets(
      std::slice::from_ref(&prod_env),
      &[],
      Page::ALL,
      Default::default()
    )
    .await
    .unwrap()
    .len(),
    1
  );
  assert_eq!(
    query::secret::list_secrets(
      &[],
      &[],
      Page::ALL,
      Default::default()
    )
    .await
    .unwrap()
    .len(),
    2
  );

  query::secret::delete_secret(prod.id.0.clone())
    .await
    .unwrap();

  // Data updates go through the shared encrypted_data_update helper
  let with_data = query::secret::update_secret_data(
    secret.id.clone(),
    encryption_key.id.clone(),
    encrypted_data("secret"),
  )
  .await
  .unwrap();
  let envelope = with_data.data.expect("secret data should be set");
  assert_eq!(envelope.key, "secret-key");
  assert_eq!(envelope.data_nonce, "secret-data-nonce");
  assert_eq!(
    with_data.encryption_key.as_ref().map(|k| k.0.as_str()),
    Some(encryption_key.id.0.as_str()),
  );
  assert!(with_data.updated_at > secret.updated_at);

  let checkpoint = query::checkpoint::create_checkpoint_on(
    crate::db::pool(),
    query::checkpoint::CreateCheckpointQuery {
      target: CheckpointTarget::Secret(secret.id.clone()),
      name: Some(String::from("v1")),
      description: None,
      encryption_key: encryption_key.id.clone(),
      data: encrypted_data("checkpoint"),
    },
  )
  .await
  .unwrap();
  assert!(matches!(
    checkpoint.target,
    CheckpointTarget::Secret(ref id) if id.0 == secret.id.0
  ));

  let listed = query::checkpoint::list_checkpoints(
    CheckpointTarget::Secret(secret.id.clone()),
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(listed.len(), 1);

  // The target's newest checkpoint records its current value (the
  // current Vault version): deleting it would rewind the version
  // numbers, so it is refused (400), alone or within a batch.
  let err =
    query::checkpoint::delete_checkpoint(checkpoint.id.0.clone())
      .await
      .expect_err("the newest checkpoint is refused");
  assert_eq!(err.status, mogh_error::StatusCode::BAD_REQUEST);
  assert!(
    format!("{:#}", err.error).contains("'v1' (version 1)"),
    "{:#}",
    err.error
  );

  // delete_checkpoint takes the TypeID string and binds the
  // decoded uuid (regression: it once bound the string itself
  // against the uuid column and always errored).
  let doomed = checkpoint;
  let checkpoint = query::checkpoint::create_checkpoint_on(
    crate::db::pool(),
    query::checkpoint::CreateCheckpointQuery {
      target: CheckpointTarget::Secret(secret.id.clone()),
      name: Some(String::from("v2")),
      description: None,
      encryption_key: encryption_key.id.clone(),
      data: encrypted_data("v2"),
    },
  )
  .await
  .unwrap();
  // A batch naming the newest refuses as a whole: v1 stays too.
  let err = query::checkpoint::batch_delete_checkpoints(vec![
    doomed.id.clone(),
    checkpoint.id.clone(),
  ])
  .await
  .expect_err("a batch naming the newest checkpoint is refused");
  assert_eq!(err.status, mogh_error::StatusCode::BAD_REQUEST);
  assert!(format!("{:#}", err.error).contains("'v2' (version 2)"));
  query::checkpoint::get_checkpoint(&doomed.id.0)
    .await
    .unwrap();
  // v1 has a newer checkpoint now: deletable.
  let deleted =
    query::checkpoint::delete_checkpoint(doomed.id.0.clone())
      .await
      .unwrap();
  assert_eq!(deleted.id.0, doomed.id.0);
  let err = query::checkpoint::get_checkpoint(&doomed.id.0)
    .await
    .expect_err("deleted checkpoint should be gone");
  assert_eq!(err.status, mogh_error::StatusCode::NOT_FOUND);
  // The current version stays 2, and the next one is 3: nothing
  // rewound.
  assert_eq!(
    query::checkpoint::current_version(&CheckpointTarget::Secret(
      secret.id.clone()
    ))
    .await
    .unwrap()
    .0,
    2
  );
  // An unknown (but well formed) id is NOT_FOUND, not a bind error.
  let bogus =
    cicada_client::entities::checkpoint::CheckpointId::from_u128(
      crate::db::sql::new_id().as_u128(),
    );
  let err = query::checkpoint::delete_checkpoint(bogus.0)
    .await
    .unwrap_err();
  assert_eq!(err.status, mogh_error::StatusCode::NOT_FOUND);

  // Point lookups return the same list items without the data
  // envelopes.
  let info =
    query::checkpoint::get_checkpoint_list_item(&checkpoint.id.0)
      .await
      .unwrap();
  assert_eq!(info.name, "v2");
  assert!(matches!(
    info.target,
    CheckpointTarget::Secret(ref id) if id.0 == secret.id.0
  ));
  let secret_info = query::secret::get_secret_list_item(&secret.id.0)
    .await
    .unwrap();
  assert_eq!(secret_info.name, "db-password");
  assert_eq!(secret_info.environment.0, base_env.0);
  assert_eq!(secret_info.environment_name, "base");
  // Environments resolve by id or name.
  let by_name =
    query::environment::get_environment("base").await.unwrap();
  assert_eq!(by_name.id.0, base_env.0);
  let by_id = query::environment::get_environment(&base_env.0)
    .await
    .unwrap();
  assert_eq!(by_id.name, "base");
  let err = query::environment::get_environment("not-an-environment")
    .await
    .expect_err("unknown environment should 404");
  assert_eq!(err.status, mogh_error::StatusCode::NOT_FOUND);

  // Archiving the secret (first delete) keeps its checkpoints
  let archived_secret =
    query::secret::delete_secret(secret.id.0.clone())
      .await
      .unwrap();
  assert!(archived_secret.archived.is_some());
  let count: i64 =
    sqlx::query_scalar("SELECT COUNT(*) FROM checkpoints")
      .fetch_one(crate::db::pool())
      .await
      .unwrap();
  assert_eq!(count, 1);

  // Purging the secret (second delete) cascades its checkpoints
  query::secret::delete_secret(secret.id.0.clone())
    .await
    .unwrap();
  let count: i64 =
    sqlx::query_scalar("SELECT COUNT(*) FROM checkpoints")
      .fetch_one(crate::db::pool())
      .await
      .unwrap();
  assert_eq!(count, 0);

  // Purge the prod secret archived above, so later suites see a
  // clean archive.
  query::secret::delete_secret(prod.id.0.clone())
    .await
    .unwrap();
}

/// Checkpoint version numbers: allocated monotonically per target
/// by the insert trigger, and stable — destroying a checkpoint
/// never renumbers the rest of the chain.
pub(super) async fn checkpoint_versions_suite(
  encryption_key: &cicada_client::entities::encryption_key::EncryptionKeyRecord,
) {
  let secret = query::secret::create_secret_without_data(
    query::secret::CreateSecretQuery {
      name: String::from("versioned"),
      environment: environment("base").await,
      description: String::new(),
    },
  )
  .await
  .unwrap();
  let secret_uuid = crate::db::sql::id_uuid(&secret.id).unwrap();

  for tag in ["one", "two", "three"] {
    query::checkpoint::create_checkpoint_on(
      crate::db::pool(),
      query::checkpoint::CreateCheckpointQuery {
        target: CheckpointTarget::Secret(secret.id.clone()),
        name: Some(tag.to_string()),
        description: None,
        encryption_key: encryption_key.id.clone(),
        data: encrypted_data(tag),
      },
    )
    .await
    .unwrap();
  }

  let versions = |secret_uuid: uuid::Uuid| async move {
    sqlx::query_scalar::<_, i32>(
      "SELECT version FROM checkpoints
       WHERE secret_id = $1 ORDER BY version",
    )
    .bind(secret_uuid)
    .fetch_all(crate::db::pool())
    .await
    .unwrap()
  };
  assert_eq!(versions(secret_uuid).await, vec![1, 2, 3]);

  // Destroying a middle version leaves a gap...
  sqlx::query(
    "DELETE FROM checkpoints WHERE secret_id = $1 AND version = 2",
  )
  .bind(secret_uuid)
  .execute(crate::db::pool())
  .await
  .unwrap();
  assert_eq!(versions(secret_uuid).await, vec![1, 3]);

  // ...and the next checkpoint keeps counting up from the MAX,
  // never reusing the gap.
  query::checkpoint::create_checkpoint_on(
    crate::db::pool(),
    query::checkpoint::CreateCheckpointQuery {
      target: CheckpointTarget::Secret(secret.id.clone()),
      name: Some(String::from("four")),
      description: None,
      encryption_key: encryption_key.id.clone(),
      data: encrypted_data("four"),
    },
  )
  .await
  .unwrap();
  assert_eq!(versions(secret_uuid).await, vec![1, 3, 4]);

  // Vault destroy never removes the newest version, even without
  // the handler's up-front refusal (a destroy racing the write of
  // that version): the statement skips it and deletes the rest.
  let target = CheckpointTarget::Secret(secret.id.clone());
  let destroyed =
    query::checkpoint::destroy_versions(&target, &[1, 4])
      .await
      .unwrap();
  assert_eq!(destroyed.len(), 1);
  assert_eq!(versions(secret_uuid).await, vec![3, 4]);
  assert_eq!(
    query::checkpoint::current_version(&target).await.unwrap().0,
    4
  );

  // Purge so later suites see an unchanged db (cascades the
  // checkpoints). Archive first: two stage delete.
  query::secret::delete_secret(secret.id.0.clone())
    .await
    .unwrap();
  query::secret::delete_secret(secret.id.0.clone())
    .await
    .unwrap();
}
