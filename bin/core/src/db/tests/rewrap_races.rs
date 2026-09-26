//! Races of the 2026-09-24 review, each shown with a deterministic
//! interleaving (one side's transaction held open while the other
//! runs into its lock, then committed, see [assert_blocked]):
//!
//! - the single-row envelope rotations (RotateNodeEnvelopeKey,
//!   RotateSecretEnvelopeKey, RotateCheckpointEnvelopeKey,
//!   UpdateCheckpointEncryptionKey) write back compare-and-swap on
//!   the envelope they read: a write in between is a 409, never
//!   reverted to the re-wrapped old contents;
//! - a restore whose archived descendant is purged in between is a
//!   409 (retry), not a 500;
//! - UpdateKeyProvider switching to credential files clears the
//!   inline credential on the locked row, also one stored after its
//!   early read.

use cicada_client::{
  api::write::*,
  entities::{
    EncryptedData, checkpoint::CheckpointTarget,
    encryption_key::EncryptionKeyId, key_provider::KeyProviderKind,
    node::NodeKind,
  },
};
use mogh_error::StatusCode;
use mogh_resolver::Resolve as _;

use super::*;
use crate::{
  db::{
    pool,
    query::key_provider as kp,
    sql::{encrypted_data_update, id_uuid, new_id},
  },
  encryption::{encrypt_data, rotate_encryption_key},
};

/// A transaction holding `table`'s row `id` locked, its envelope
/// replaced by `data` under `key` (a data write, or another
/// rotation, in flight), not yet committed.
async fn envelope_write_in_flight(
  table: &str,
  id: uuid::Uuid,
  key: &EncryptionKeyId,
  data: EncryptedData,
) -> sqlx::Transaction<'static, sqlx::Postgres> {
  let mut tx = pool().begin().await.unwrap();
  encrypted_data_update(table, id_uuid(key).unwrap(), data)
    .fetch_updated(id, &mut *tx)
    .await
    .unwrap()
    .expect("the row to replace");
  tx
}

/// (encryption key, wrapped DEK) of `table`'s row as committed.
async fn envelope_of(
  table: &str,
  id: uuid::Uuid,
) -> (uuid::Uuid, String) {
  let sql = match table {
    "nodes" => {
      "SELECT encryption_key, data_key FROM nodes WHERE id = $1"
    }
    "secrets" => {
      "SELECT encryption_key, data_key FROM secrets WHERE id = $1"
    }
    "checkpoints" => {
      "SELECT encryption_key, data_key FROM checkpoints WHERE id = $1"
    }
    _ => unreachable!("{table}"),
  };
  sqlx::query_as(sql)
    .bind(id)
    .fetch_one(pool())
    .await
    .unwrap()
}

fn conflict<T>(result: mogh_error::Result<T>, what: &str) {
  match result {
    Ok(_) => panic!("{what} must be refused (409)"),
    Err(e) => {
      assert_eq!(
        e.status,
        StatusCode::CONFLICT,
        "{what}: {:#}",
        e.error
      )
    }
  }
}

pub(super) async fn rewrap_races_suite() {
  let admin_client = user_client("rr-admin", true, Vec::new()).await;
  let admin = write_args(admin_client.clone());
  let super_admin = super_admin_client("rr-super").await;
  let key = seeded_memory_key("rr-key", 171).await;
  let other = seeded_memory_key("rr-other", 172).await;

  // ==== RotateNodeEnvelopeKey vs a data write ====

  let fs = keyed_filesystem("rr-fs", &key.id).await;
  let file = CreateNode {
    filesystem: fs.id.clone(),
    parent: 1,
    name: String::from("rr-file"),
    kind: NodeKind::File,
    data: Some(String::from("v1")),
    ..Default::default()
  }
  .resolve(&admin)
  .await
  .unwrap();
  let file_uuid = id_uuid(&file.id).unwrap();
  // The rotation reads v1, then waits for the row a data write of
  // v2 holds; written anyway, it would put v1 back.
  let v2 = encrypt_data(&key.id.0, b"v2", &file.id.0).await.unwrap();
  let v2_key = v2.key.clone();
  let holder =
    envelope_write_in_flight("nodes", file_uuid, &key.id, v2).await;
  let task = {
    let args = write_args(admin_client.clone());
    let rotate = RotateNodeEnvelopeKey {
      id: file.id.clone(),
      interpolated: false,
      environments: Vec::new(),
    };
    tokio::spawn(async move { rotate.resolve(&args).await })
  };
  assert_blocked(&task, "the node envelope rotation").await;
  holder.commit().await.unwrap();
  conflict(task.await.unwrap(), "a node rotation racing a write");
  assert_eq!(envelope_of("nodes", file_uuid).await.1, v2_key);
  // Uncontended it lands, and the contents stay v2.
  let rotated = RotateNodeEnvelopeKey {
    id: file.id.clone(),
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(rotated.data.as_deref(), Some("v2"));
  assert_ne!(envelope_of("nodes", file_uuid).await.1, v2_key);

  // ==== RotateSecretEnvelopeKey vs a value write ====

  let env = environment("rr-env").await;
  let secret = query::secret::create_secret_without_data(
    query::secret::CreateSecretQuery {
      name: String::from("rr-secret"),
      environment: env.clone(),
      description: String::new(),
    },
  )
  .await
  .unwrap();
  let secret_uuid = id_uuid(&secret.id).unwrap();
  query::secret::update_secret_data(
    secret.id.clone(),
    key.id.clone(),
    encrypt_data(&key.id.0, b"s1", &secret.id.0).await.unwrap(),
  )
  .await
  .unwrap();
  let s2 =
    encrypt_data(&key.id.0, b"s2", &secret.id.0).await.unwrap();
  let s2_key = s2.key.clone();
  let holder =
    envelope_write_in_flight("secrets", secret_uuid, &key.id, s2)
      .await;
  let task = {
    let args = write_args(admin_client.clone());
    let rotate = RotateSecretEnvelopeKey {
      id: secret.id.clone(),
    };
    tokio::spawn(async move { rotate.resolve(&args).await })
  };
  assert_blocked(&task, "the secret envelope rotation").await;
  holder.commit().await.unwrap();
  conflict(task.await.unwrap(), "a secret rotation racing a write");
  assert_eq!(envelope_of("secrets", secret_uuid).await.1, s2_key);
  let rotated = RotateSecretEnvelopeKey {
    id: secret.id.clone(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(rotated.data.as_deref(), Some("s2"));

  // ==== the checkpoint rotations vs a key-wide rotation ====

  let target = CheckpointTarget::Secret(secret.id.clone());
  let checkpoint = query::checkpoint::create_checkpoint_on(
    pool(),
    query::checkpoint::CreateCheckpointQuery {
      target: target.clone(),
      name: None,
      description: None,
      encryption_key: key.id.clone(),
      data: encrypt_data(&key.id.0, b"c1", target.associated_data())
        .await
        .unwrap(),
    },
  )
  .await
  .unwrap();
  let checkpoint_uuid = id_uuid(&checkpoint.id).unwrap();
  // A key-wide rotation moving it onto `other` while each single
  // checkpoint rotation waits: written anyway, the checkpoint would
  // go back under `key`, which the key-wide one is emptying.
  for single in [true, false] {
    let current = query::checkpoint::get_checkpoint(&checkpoint.id.0)
      .await
      .unwrap();
    let (from, to) = if current.encryption_key.0 == key.id.0 {
      (&key.id, &other.id)
    } else {
      (&other.id, &key.id)
    };
    let moved = rotate_encryption_key(
      &from.0,
      current.data,
      target.associated_data(),
      &to.0,
    )
    .await
    .unwrap();
    let moved_key = moved.key.clone();
    let holder = envelope_write_in_flight(
      "checkpoints",
      checkpoint_uuid,
      to,
      moved,
    )
    .await;
    let task = {
      let args = write_args(admin_client.clone());
      let id = checkpoint.id.clone();
      // Onto `from` again: the key the concurrent move leaves.
      let from = from.clone();
      tokio::spawn(async move {
        if single {
          RotateCheckpointEnvelopeKey { id }.resolve(&args).await
        } else {
          UpdateCheckpointEncryptionKey {
            id,
            encryption_key: from,
          }
          .resolve(&args)
          .await
        }
      })
    };
    assert_blocked(&task, "the checkpoint rotation").await;
    holder.commit().await.unwrap();
    conflict(
      task.await.unwrap(),
      "a checkpoint rotation racing a key move",
    );
    assert_eq!(
      envelope_of("checkpoints", checkpoint_uuid).await,
      (id_uuid(to).unwrap(), moved_key)
    );
  }

  // ==== a restore vs a purge of an archived descendant ====

  let tree = filesystem("rr-tree").await;
  let folder = node(&tree.id, 1, "rr-folder", NodeKind::Folder).await;
  let child =
    node(&tree.id, folder.inode, "rr-child", NodeKind::File).await;
  query::node::delete_node(folder.id.clone(), &tree.id, None)
    .await
    .unwrap();
  // The purge (DeleteNode on the archived child's id) deletes it
  // after the restore's walk listed it, before the restore's
  // UPDATE of it lands.
  let mut holder = pool().begin().await.unwrap();
  sqlx::query("DELETE FROM nodes WHERE id = $1")
    .bind(id_uuid(&child.id).unwrap())
    .execute(&mut *holder)
    .await
    .unwrap();
  let task = {
    let id = folder.id.clone();
    let tree = tree.id.clone();
    tokio::spawn(
      async move { query::node::restore_node(id, &tree).await },
    )
  };
  assert_blocked(&task, "the restore").await;
  holder.commit().await.unwrap();
  conflict(task.await.unwrap(), "a restore racing a purge");
  assert!(
    query::node::get_node(&folder.id.0)
      .await
      .unwrap()
      .archived
      .is_some(),
    "rolled back: the folder stays archived"
  );
  // The retry walks what is left.
  let restored =
    query::node::restore_node(folder.id.clone(), &tree.id)
      .await
      .unwrap();
  assert_eq!(restored.len(), 1);

  // ==== UpdateKeyProvider: the file switch clears on the lock ====

  let provider =
    kp::create_key_provider(kp::CreateKeyProviderQuery {
      id: new_id(),
      name: String::from("rr-kp"),
      kind: KeyProviderKind::Vault,
      endpoint: String::from("https://rr-kp-1.invalid"),
      auth_endpoint: None,
      kms_id: None,
      credential_id: None,
      token_path: Some(String::from("/run/secrets/rr-kp-1")),
      certificate_path: None,
      certificate_key_path: None,
      encryption_key: None,
      credential: None,
    })
    .await
    .unwrap();
  let provider_uuid = id_uuid(&provider.id).unwrap();
  // A plain admin's inline credential (entered for the endpoint it
  // saw) commits while a super admin's move onto new files waits:
  // its early read saw no inline credential to clear.
  let mut holder = pool().begin().await.unwrap();
  let inline = encrypted_data("rr-kp-inline");
  sqlx::query(
    "UPDATE key_providers SET token_path = NULL, encryption_key = $2, \
    credential_key = $3, credential_key_nonce = $4, \
    credential_data = $5, credential_data_nonce = $6 WHERE id = $1",
  )
  .bind(provider_uuid)
  .bind(id_uuid(&key.id).unwrap())
  .bind(inline.key)
  .bind(inline.key_nonce)
  .bind(inline.data)
  .bind(inline.data_nonce)
  .execute(&mut *holder)
  .await
  .unwrap();
  let task = {
    let args = write_args(super_admin.clone());
    let update = UpdateKeyProvider {
      id: provider.id.clone(),
      name: None,
      endpoint: Some(String::from("https://rr-kp-2.invalid")),
      auth_endpoint: None,
      credential_id: None,
      credential: None,
      certificate: None,
      certificate_key: None,
      encryption_key: None,
      token_path: Some(String::from("/run/secrets/rr-kp-2")),
      certificate_path: None,
      certificate_key_path: None,
    };
    tokio::spawn(async move { update.resolve(&args).await })
  };
  assert_blocked(&task, "the key provider file switch").await;
  holder.commit().await.unwrap();
  let updated = task.await.unwrap().unwrap();
  assert_eq!(updated.endpoint, "https://rr-kp-2.invalid");
  assert_eq!(
    updated.token_path.as_deref(),
    Some("/run/secrets/rr-kp-2")
  );
  // The inline credential entered for the old endpoint is gone: it
  // never reaches the new one, and the files decide.
  assert!(!updated.credential_set);
  assert!(
    kp::get_key_provider_credential(&provider.id)
      .await
      .unwrap()
      .is_none()
  );

  // ==== CLEANUP ====
  for _ in 0..2 {
    kp::delete_key_provider(provider.id.0.clone())
      .await
      .unwrap();
  }
  purge_fs(&fs.id).await;
  purge_fs(&tree.id).await;
  purge_env(&env).await;
  purge_key(&key.id).await;
  purge_key(&other.id).await;
}
