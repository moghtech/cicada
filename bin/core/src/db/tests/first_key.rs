use super::*;

/// The first encryption key of a new install
/// ([create_first_key](crate::encryption::create_first_key)):
/// created only while no key exists, from or into its key file,
/// with both flags, loaded, and recorded against the `System`
/// actor. Runs first in the suite, on the empty table, and leaves
/// it empty.
pub(super) async fn first_key_suite() {
  use axum::http::StatusCode;
  use cicada_client::entities::{
    ClientType,
    encryption_key::EncryptionKeyKind,
    log::{LogOperation, LogRecord, LogTargetKind},
  };

  use crate::{
    db::query::log::LogFilters,
    encryption::{
      FIRST_KEY_NAME, create_first_key, encryption_keys,
      verify_master_key,
    },
  };

  let dir = std::env::temp_dir().join(format!(
    "cicada-test-first-key-{}",
    crate::db::sql::new_id()
  ));
  // The key file's directory is created on the way (a configured
  // path outside the keys volume).
  let path = dir.join("keys").join("local.ec");
  let path = path.to_string_lossy().to_string();

  // An empty install: the key is created, Disk at the path, with
  // both flags, loaded, and its file holds its material.
  assert!(
    !query::encryption_key::any_encryption_key().await.unwrap()
  );
  let created = create_first_key(&path)
    .await
    .unwrap()
    .expect("a new install gets its first key");
  assert_eq!(created.name, FIRST_KEY_NAME);
  assert_eq!(created.kind, EncryptionKeyKind::Disk);
  assert_eq!(created.path.as_deref(), Some(path.as_str()));
  assert!(created.default, "holds the default flag");
  assert!(created.app, "holds the app flag");
  assert!(!created.kms);
  assert!(created.key.is_none(), "a Disk key stores no material");
  assert!(
    encryption_keys().contains(&created.id.0),
    "the created key is loaded"
  );
  let material = std::fs::read_to_string(&path).unwrap();
  verify_master_key(
    &created.verification,
    created.verification_encrypted.clone(),
    created.verification_nonce.clone(),
    &mogh_encryption::Key::decode(&material).unwrap(),
  )
  .expect("the key file holds the created key's material");
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "owner-only key file");
  }
  // The app key query lands on it, as the chosen key.
  let app = query::encryption_key::app_encryption_key()
    .await
    .unwrap()
    .expect("an app key");
  assert_eq!(app.id.0, created.id.0);
  assert!(app.app);

  // Recorded as Core's own work: a Create targeting the key by id
  // and name, by the System actor. Recording runs on a spawned
  // task.
  let rows = |target: uuid::Uuid| async move {
    for _ in 0..250 {
      let rows: Vec<LogRecord> = query::log::list_logs(
        LogFilters {
          targets: vec![target],
          target_kinds: vec![LogTargetKind::EncryptionKey],
          ..Default::default()
        },
        &[],
        Page::ALL,
        Default::default(),
      )
      .await
      .unwrap();
      if !rows.is_empty() {
        return rows;
      }
      tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("no record of the first key's creation");
  };
  let recorded =
    rows(crate::db::sql::id_uuid(&created.id).unwrap()).await;
  assert_eq!(recorded.len(), 1, "{recorded:?}");
  let row = &recorded[0];
  assert_eq!(row.operation, LogOperation::Create);
  assert_eq!(row.method, "CreateFirstEncryptionKey");
  assert_eq!(row.actor.kind, ClientType::System);
  assert_eq!(row.actor.name, "Core");
  assert_eq!(row.ip, "0.0.0.0");
  let target = row.target.as_ref().expect("targets the key");
  assert_eq!(target.kind, LogTargetKind::EncryptionKey);
  assert_eq!(target.id.as_deref(), Some(created.id.0.as_str()));
  assert_eq!(target.name.as_deref(), Some(FIRST_KEY_NAME));
  assert!(row.error.is_none(), "{row:?}");

  // With a key in place (this one, or any other, archived
  // included), nothing is created again.
  assert!(
    create_first_key(&path).await.unwrap().is_none(),
    "an install with a key gets no second first key"
  );
  query::encryption_key::delete_encryption_key(created.id.0.clone())
    .await
    .unwrap();
  assert!(
    query::encryption_key::any_encryption_key().await.unwrap(),
    "an archived key counts"
  );
  assert!(create_first_key(&path).await.unwrap().is_none());

  // The key gone for good (a wiped database) with its file left on
  // the volume: the file is the source of truth, and the new key
  // holds the same material.
  query::encryption_key::delete_encryption_key(created.id.0.clone())
    .await
    .unwrap();
  encryption_keys().remove(&created.id.0);
  assert!(
    !query::encryption_key::any_encryption_key().await.unwrap()
  );
  let adopted = create_first_key(&path)
    .await
    .unwrap()
    .expect("created again from the file");
  assert_ne!(adopted.id.0, created.id.0);
  assert!(adopted.default && adopted.app);
  verify_master_key(
    &adopted.verification,
    adopted.verification_encrypted.clone(),
    adopted.verification_nonce.clone(),
    &mogh_encryption::Key::decode(&material).unwrap(),
  )
  .expect("the adopted key is the file's key");
  assert_eq!(std::fs::read_to_string(&path).unwrap(), material);
  // Recorded like the first.
  let recorded =
    rows(crate::db::sql::id_uuid(&adopted.id).unwrap()).await;
  assert_eq!(recorded.len(), 1, "{recorded:?}");
  assert_eq!(recorded[0].method, "CreateFirstEncryptionKey");

  // A file at the path that holds no key is refused, and nothing
  // is created (400, as for a Disk key created by hand).
  for _ in 0..2 {
    query::encryption_key::delete_encryption_key(
      adopted.id.0.clone(),
    )
    .await
    .unwrap();
  }
  encryption_keys().remove(&adopted.id.0);
  std::fs::write(&path, "not a key").unwrap();
  let err = create_first_key(&path).await.unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST, "{:#}", err.error);
  assert!(
    !query::encryption_key::any_encryption_key().await.unwrap(),
    "a refused create leaves no key behind"
  );
  // An unwritable path is an error too, with no key behind it.
  std::fs::remove_file(&path).unwrap();
  std::fs::write(dir.join("file"), "").unwrap();
  let under_a_file = dir.join("file").join("local.ec");
  let err = create_first_key(&under_a_file.to_string_lossy())
    .await
    .unwrap_err();
  assert_ne!(err.status, StatusCode::BAD_REQUEST, "{:#}", err.error);
  assert!(
    !query::encryption_key::any_encryption_key().await.unwrap()
  );

  // Leave the tables as found (the logs suite counts every row).
  sqlx::query(
    "DELETE FROM logs WHERE method = 'CreateFirstEncryptionKey'",
  )
  .execute(crate::db::pool())
  .await
  .unwrap();
  std::fs::remove_dir_all(&dir).unwrap();
}
