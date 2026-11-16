//! An encryption key's archive against the writers which chose
//! their key before it (the 2026-10-08 review's C4-1), each race
//! shown with a deterministic interleaving (one side's transaction
//! held open while the other runs into its lock, see
//! [assert_all_blocked]):
//!
//! - a provider sync chunk encrypted from a listing taken before a
//!   key rotation, flushed after the rotation and the old key's
//!   archive, is refused (409): its files stay on the new key and
//!   the archived key unreferenced; its creates, under the
//!   filesystem's former key now archived, are refused too. A secret
//!   created under its environment's former key is refused (409);
//! - a write taking a reference to a key whose archive holds the
//!   key row (its in-use check passed) waits for the archive, then
//!   is refused (409, the `refuse_archived_encryption_key` trigger):
//!   the foreign key's own lock waited too, then let it land on the
//!   archived key;
//! - a write holding its reference before the archive makes the
//!   archive wait, whose in-use check then sees it (400).

use cicada_client::{
  api::write::RotateEncryptionKey,
  entities::{
    checkpoint::CheckpointTarget,
    encryption_key::EncryptionKeyId,
    node::{NodeId, NodeKind},
    secret::SecretId,
  },
};
use mogh_error::StatusCode;
use mogh_resolver::Resolve as _;

use super::*;
use crate::{
  db::{
    pool,
    query::{
      encryption_key as ek,
      node::{
        CreateNodeData, CreateNodeQuery, NewNode, NewNodeParent,
        SyncDataWrite,
      },
      secret::{CreateSecretData, CreateSecretQuery},
    },
    sql::{conflict_on_unique_violation, id_uuid, new_id},
  },
  encryption::{decrypt_string, encrypt_checkpoint, encrypt_data},
};

/// The client error a write's failure answers with (the write and
/// read dispatchers map database errors this way).
fn answered<T: std::fmt::Debug>(
  result: mogh_error::Result<T>,
  what: &str,
) -> (StatusCode, String) {
  let e = conflict_on_unique_violation(
    result.expect_err(&format!("{what} must be refused")),
  );
  (e.status, format!("{:#}", e.error))
}

/// A sync's content write of `contents` to the file, encrypted
/// under `key`.
async fn sync_write(
  file: &NodeId,
  key: &EncryptionKeyId,
  contents: &str,
) -> SyncDataWrite {
  SyncDataWrite {
    id: file.clone(),
    encryption_key: key.clone(),
    data: encrypt_data(&key.0, contents.as_bytes(), &file.0)
      .await
      .unwrap(),
    size: contents.len() as u64,
    synced_oid: format!("oid-{contents}"),
    perm: None,
    interpolation: None,
  }
}

/// The key a node row names, as committed.
async fn node_key(id: &NodeId) -> Option<uuid::Uuid> {
  sqlx::query_scalar("SELECT encryption_key FROM nodes WHERE id = $1")
    .bind(id_uuid(id).unwrap())
    .fetch_one(pool())
    .await
    .unwrap()
}

/// A key's archive as `batch_delete_encryption_keys_checked` runs
/// it, held open right after its archive statement: the key row
/// locked FOR UPDATE, the in-use check passed, the row archived,
/// not yet committed.
async fn archive_in_flight(
  key: &EncryptionKeyId,
) -> sqlx::Transaction<'static, sqlx::Postgres> {
  let id = id_uuid(key).unwrap();
  let mut tx = pool().begin().await.unwrap();
  sqlx::query(
    "SELECT id FROM encryption_keys WHERE id = $1 FOR UPDATE",
  )
  .bind(id)
  .execute(&mut *tx)
  .await
  .unwrap();
  assert!(!ek::encryption_key_in_use(&mut *tx, key).await.unwrap());
  sqlx::query(
    "UPDATE encryption_keys \
    SET archived = now(), is_default = FALSE, is_app = FALSE \
    WHERE id = $1",
  )
  .bind(id)
  .execute(&mut *tx)
  .await
  .unwrap();
  tx
}

pub(super) async fn key_archive_races_suite() {
  let admin =
    write_args(user_client("kar-admin", true, Vec::new()).await);
  let old = seeded_memory_key("kar-old", 181).await;
  let new = seeded_memory_key("kar-new", 182).await;

  // ==== A sync chunk from before a rotation and an archive ====

  let fs = keyed_filesystem("kar-fs", &old.id).await;
  let file_id = NodeId::from_u128(new_id().as_u128());
  let file = query::node::create_file_node(
    CreateNodeQuery {
      checkpoint_retention: None,
      filesystem: fs.id.clone(),
      parent: 1,
      name: String::from("kar-file"),
      kind: NodeKind::File,
      perm: None,
      checkpointing: None,
      interpolation: None,
    },
    CreateNodeData {
      id: file_id.clone(),
      encryption_key: old.id.clone(),
      data: encrypt_data(&old.id.0, b"v1", &file_id.0).await.unwrap(),
      size: 2,
      checkpoint: None,
      synced_oid: Some(String::from("oid-1")),
    },
  )
  .await
  .unwrap();
  // The sync encrypts its chunk from its listing: the file on the
  // old key, a new file under the filesystem's (the old) key.
  let chunk = vec![sync_write(&file.id, &old.id, "v2").await];
  let created_id = NodeId::from_u128(new_id().as_u128());
  let stale_create = NewNode {
    parent: NewNodeParent::Inode(1),
    name: String::from("kar-new-file"),
    perm: None,
    interpolation: None,
    file: Some(CreateNodeData {
      id: created_id.clone(),
      encryption_key: old.id.clone(),
      data: encrypt_data(&old.id.0, b"new", &created_id.0)
        .await
        .unwrap(),
      size: 3,
      checkpoint: None,
      synced_oid: Some(String::from("oid-new")),
    }),
  };
  // Meanwhile: the rotation moves everything onto the new key, the
  // old key is archived (nothing references it any more). This
  // Core keeps it loaded, as one which missed the archive would.
  RotateEncryptionKey {
    from: old.id.clone(),
    to: new.id.clone(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(
    node_key(&file.id).await,
    Some(id_uuid(&new.id).unwrap())
  );
  ek::batch_delete_encryption_keys_checked(
    vec![(old.id.clone(), crate::db::sql::Purge::ALLOWED)],
    true,
    None,
  )
  .await
  .unwrap();
  // The chunk lands after both: refused, and the next poll plans
  // again under the filesystem's key as it is then. The update for
  // the file the rotation moved; the create for the archived key (a
  // create under a former key still active lands, and the
  // filesystem's rotation converges it after the sync).
  let (status, message) = answered(
    query::node::update_nodes_from_sync(&fs.id, chunk).await,
    "a sync chunk under the rotated-off key",
  );
  assert_eq!(status, StatusCode::CONFLICT, "{message}");
  assert!(message.contains("changed encryption key"), "{message}");
  let (status, message) = answered(
    query::node::create_nodes(&fs.id, vec![stale_create]).await,
    "a sync create under the archived key",
  );
  assert_eq!(status, StatusCode::CONFLICT, "{message}");
  assert!(message.contains("'kar-old' is archived"), "{message}");
  // The file kept the rotated contents on the new key; nothing
  // references the archived key.
  assert_eq!(
    node_key(&file.id).await,
    Some(id_uuid(&new.id).unwrap())
  );
  let stored = query::node::get_node(&file.id.0).await.unwrap();
  let contents = decrypt_string(
    &new.id.0,
    stored.data.clone().unwrap(),
    &file.id.0,
  )
  .await
  .unwrap()
  .unwrap();
  assert_eq!(contents.as_str(), "v1");
  assert!(
    query::node::get_node(&created_id.0).await.is_err(),
    "the refused create wrote nothing"
  );
  assert!(!ek::encryption_key_in_use(pool(), &old.id).await.unwrap());
  // A chunk encrypted under the file's current key lands.
  query::node::update_nodes_from_sync(
    &fs.id,
    vec![sync_write(&file.id, &new.id, "v3").await],
  )
  .await
  .unwrap();
  // A file archived in between is refused too.
  query::node::archive_nodes(vec![file.id.clone()], &fs.id)
    .await
    .unwrap();
  let (status, message) = answered(
    query::node::update_nodes_from_sync(
      &fs.id,
      vec![sync_write(&file.id, &new.id, "v4").await],
    )
    .await,
    "a sync write to an archived file",
  );
  assert_eq!(status, StatusCode::CONFLICT, "{message}");
  assert!(message.contains("archived concurrently"), "{message}");

  // ==== A secret created under its environment's former key ====

  let env = environment("kar-env").await;
  let env_key = query::environment::pin_encryption_key(&env, &new.id)
    .await
    .unwrap();
  assert_eq!(env_key.0, new.id.0);
  let other = seeded_memory_key("kar-other", 183).await;
  let secret_id = SecretId::from_u128(new_id().as_u128());
  let stale_secret = CreateSecretData {
    id: secret_id.clone(),
    encryption_key: new.id.clone(),
    data: encrypt_data(&new.id.0, b"value", &secret_id.0)
      .await
      .unwrap(),
    checkpoint: encrypt_checkpoint(
      CheckpointTarget::Secret(secret_id.clone()),
      None,
      None,
      new.id.clone(),
      b"value",
    )
    .await
    .unwrap(),
  };
  // The environment moves onto another key after the create chose
  // its key.
  sqlx::query(
    "UPDATE environments SET encryption_key = $2 WHERE id = $1",
  )
  .bind(id_uuid(&env).unwrap())
  .bind(id_uuid(&other.id).unwrap())
  .execute(pool())
  .await
  .unwrap();
  let (status, message) = answered(
    query::secret::create_secret(
      CreateSecretQuery {
        checkpoint_retention: None,
        name: String::from("KAR_SECRET"),
        environment: env.clone(),
        description: String::new(),
      },
      stale_secret,
    )
    .await,
    "a secret create under the environment's former key",
  );
  assert_eq!(status, StatusCode::CONFLICT, "{message}");
  assert!(message.contains("changed encryption key"), "{message}");

  // ==== A write racing an archive holding the key ====

  let racing = seeded_memory_key("kar-racing", 184).await;
  // A copy keeps its source's key (CopyNode), whatever the
  // filesystem's: here a file under the racing key, which nothing
  // references yet.
  let copy_id = NodeId::from_u128(new_id().as_u128());
  let copy_data = encrypt_data(&racing.id.0, b"copy", &copy_id.0)
    .await
    .unwrap();
  // And an environment adopting it as its key.
  let keyless_env = environment("kar-keyless-env").await;
  let mut holder = archive_in_flight(&racing.id).await;
  let copy = {
    let fs = fs.id.clone();
    let racing = racing.id.clone();
    let copy_id = copy_id.clone();
    tokio::spawn(async move {
      query::node::create_file_node(
        CreateNodeQuery {
          checkpoint_retention: None,
          filesystem: fs,
          parent: 1,
          name: String::from("kar-copy"),
          kind: NodeKind::File,
          perm: None,
          checkpointing: None,
          interpolation: None,
        },
        CreateNodeData {
          id: copy_id,
          encryption_key: racing,
          data: copy_data,
          size: 4,
          checkpoint: None,
          synced_oid: None,
        },
      )
      .await
    })
  };
  let pin = {
    let keyless_env = keyless_env.clone();
    let racing = racing.id.clone();
    tokio::spawn(async move {
      query::environment::pin_encryption_key(&keyless_env, &racing)
        .await
    })
  };
  assert_all_blocked(
    &[copy.abort_handle(), pin.abort_handle()],
    &[backend_pid(&mut holder).await],
    "the writes under the key being archived",
  )
  .await;
  holder.commit().await.unwrap();
  for (result, what) in [
    (copy.await.unwrap().map(|_| ()), "the copy"),
    (pin.await.unwrap().map(|_| ()), "the environment key pin"),
  ] {
    let (status, message) = answered(result, what);
    assert_eq!(status, StatusCode::CONFLICT, "{what}: {message}");
    assert!(
      message.contains("'kar-racing' is archived"),
      "{what}: {message}"
    );
  }
  assert!(query::node::get_node(&copy_id.0).await.is_err());
  assert!(
    find_environment_by_path("kar-keyless-env")
      .await
      .unwrap()
      .unwrap()
      .encryption_key
      .is_none()
  );
  assert!(
    !ek::encryption_key_in_use(pool(), &racing.id).await.unwrap()
  );

  // ==== A write holding its reference before the archive ====

  let held = seeded_memory_key("kar-held", 185).await;
  let held_env = environment("kar-held-env").await;
  let mut writer = pool().begin().await.unwrap();
  sqlx::query(
    "UPDATE environments SET encryption_key = $2 WHERE id = $1",
  )
  .bind(id_uuid(&held_env).unwrap())
  .bind(id_uuid(&held.id).unwrap())
  .execute(&mut *writer)
  .await
  .unwrap();
  let archive = {
    let held = held.id.clone();
    tokio::spawn(async move {
      ek::batch_delete_encryption_keys_checked(
        vec![(held, crate::db::sql::Purge::ALLOWED)],
        true,
        None,
      )
      .await
    })
  };
  assert_all_blocked(
    &[archive.abort_handle()],
    &[backend_pid(&mut writer).await],
    "the archive",
  )
  .await;
  writer.commit().await.unwrap();
  let (status, message) =
    answered(archive.await.unwrap(), "the archive of a key in use");
  assert_eq!(status, StatusCode::BAD_REQUEST, "{message}");
  assert!(message.contains("still in use"), "{message}");

  // Cleanup: the filesystem (its nodes with it), the environments,
  // then the keys.
  purge_fs(&fs.id).await;
  for env in [env, keyless_env, held_env] {
    purge_env(&env).await;
  }
  for key in [&new.id, &other.id, &held.id] {
    purge_key(key).await;
  }
  // Archived already (the old key after its rotation, the racing
  // one by the archive the writes raced): one more delete purges.
  for key in [&old.id, &racing.id] {
    ek::delete_encryption_key(key.0.clone()).await.unwrap();
    crate::encryption::encryption_keys().remove(&key.0);
  }
}
