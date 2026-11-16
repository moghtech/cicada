//! The content tables keep their ciphertext as bytes
//! ([crate::db::payload]): what a writer stores is what a reader
//! gets back in the text form, for nodes, secrets and checkpoints,
//! with every byte value, both ciphers' markers, and a large file
//! through the real encryption.

use cicada_client::entities::secret::SecretId;
use data_encoding::BASE64URL;

use super::*;

/// An envelope's four parts, to compare two of them.
fn parts(data: &EncryptedData) -> [&str; 4] {
  [&data.key, &data.key_nonce, &data.data, &data.data_nonce]
}

/// The stored ciphertext bytes of a row of `table`.
async fn stored_bytes_of(table: &str, id: uuid::Uuid) -> Vec<u8> {
  sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
    "SELECT data_data FROM {table} WHERE id = $1"
  )))
  .bind(id)
  .fetch_one(crate::db::pool())
  .await
  .unwrap()
}

pub(super) async fn content_payload_suite() {
  use crate::db::query::{
    checkpoint::CreateCheckpointQuery,
    node::{CreateNodeData, CreateNodeQuery},
    secret::{CreateSecretData, CreateSecretQuery},
  };
  use crate::db::sql::{id_uuid, new_id};

  let key = seeded_memory_key("payload-key", 61).await;
  let env =
    query::environment::create_environment(CreateEnvironment {
      checkpoint_retention: None,
      parent: None,
      name: String::from("payload-env"),
      description: String::new(),
      encryption_key: Some(key.id.clone()),
    })
    .await
    .unwrap();
  let fs = keyed_filesystem("payload-fs", &key.id).await;

  // ==== every byte value, with each cipher's marker ====
  let every = (0..=255u8).collect::<Vec<_>>();
  for (cipher, nonce_len) in
    [("xchacha20poly1305", 24usize), ("aes256gcm", 12)]
  {
    let data = EncryptedData {
      key: format!("{cipher}-key"),
      key_nonce: format!("{cipher}-key-nonce"),
      data: format!("${cipher}${}", BASE64URL.encode(&every)),
      data_nonce: BASE64URL.encode(&vec![nonce_len as u8; nonce_len]),
    };
    let checkpoint =
      |target: CheckpointTarget| CreateCheckpointQuery {
        id: checkpoint_id(),
        target,
        name: None,
        description: None,
        encryption_key: key.id.clone(),
        data: data.clone(),
      };

    // A secret and the checkpoint of its value.
    let secret_id = SecretId::from_u128(new_id().as_u128());
    let created = query::secret::create_secret(
      CreateSecretQuery {
        checkpoint_retention: None,
        name: format!("PAYLOAD_{cipher}"),
        environment: env.id.clone(),
        description: String::new(),
      },
      CreateSecretData {
        id: secret_id.clone(),
        encryption_key: key.id.clone(),
        data: data.clone(),
        checkpoint: checkpoint(CheckpointTarget::Secret(
          secret_id.clone(),
        )),
      },
    )
    .await
    .unwrap();
    assert_eq!(created.data.unwrap().data, data.data, "{cipher}");
    let read = query::secret::get_secret(&secret_id.0).await.unwrap();
    assert_eq!(
      parts(&read.data.unwrap()),
      parts(&data),
      "{cipher}: secret read"
    );
    assert_eq!(
      stored_bytes_of("secrets", id_uuid(&secret_id).unwrap()).await,
      every,
      "{cipher}: the secret row holds the bytes"
    );
    let checkpoints = query::checkpoint::list_checkpoint_records(
      CheckpointTarget::Secret(secret_id.clone()),
    )
    .await
    .unwrap();
    assert_eq!(checkpoints.len(), 1);
    assert_eq!(
      parts(&checkpoints[0].data),
      parts(&data),
      "{cipher}: checkpoint read"
    );
    assert_eq!(
      stored_bytes_of(
        "checkpoints",
        id_uuid(&checkpoints[0].id).unwrap()
      )
      .await,
      every,
      "{cipher}: the checkpoint row holds the bytes"
    );

    // A file and the checkpoint of its contents.
    let node_id = NodeId::from_u128(new_id().as_u128());
    let created = query::node::create_file_node(
      CreateNodeQuery {
        checkpoint_retention: None,
        filesystem: fs.id.clone(),
        parent: 1,
        name: format!("payload-{cipher}"),
        kind: NodeKind::File,
        perm: None,
        checkpointing: None,
        interpolation: None,
      },
      CreateNodeData {
        id: node_id.clone(),
        encryption_key: key.id.clone(),
        data: data.clone(),
        size: every.len() as u64,
        checkpoint: Some(checkpoint(CheckpointTarget::Node(
          node_id.clone(),
        ))),
        synced_oid: None,
      },
    )
    .await
    .unwrap();
    assert_eq!(created.data.unwrap().data, data.data, "{cipher}");
    let read = query::node::get_node(&node_id.0).await.unwrap();
    assert_eq!(
      parts(&read.data.unwrap()),
      parts(&data),
      "{cipher}: file read"
    );
    assert_eq!(
      stored_bytes_of("nodes", id_uuid(&node_id).unwrap()).await,
      every,
      "{cipher}: the node row holds the bytes"
    );
    let checkpoints = query::checkpoint::list_checkpoint_records(
      CheckpointTarget::Node(node_id.clone()),
    )
    .await
    .unwrap();
    assert_eq!(
      parts(&checkpoints[0].data),
      parts(&data),
      "{cipher}: file checkpoint"
    );
  }

  // ==== a large file, through the real encryption ====
  let large = (0..(8usize << 20))
    .map(|i| (i % 256) as u8)
    .collect::<Vec<_>>();
  let node_id = NodeId::from_u128(new_id().as_u128());
  let data =
    crate::encryption::encrypt_data(&key.id.0, &large, &node_id.0)
      .await
      .unwrap();
  query::node::create_file_node(
    CreateNodeQuery {
      checkpoint_retention: None,
      filesystem: fs.id.clone(),
      parent: 1,
      name: String::from("payload-large"),
      kind: NodeKind::File,
      perm: None,
      checkpointing: None,
      interpolation: None,
    },
    CreateNodeData {
      id: node_id.clone(),
      encryption_key: key.id.clone(),
      data: data.clone(),
      size: large.len() as u64,
      checkpoint: None,
      synced_oid: None,
    },
  )
  .await
  .unwrap();
  let (stored, size): (i32, i64) = sqlx::query_as(
    "SELECT octet_length(data_data), size FROM nodes WHERE id = $1",
  )
  .bind(id_uuid(&node_id).unwrap())
  .fetch_one(crate::db::pool())
  .await
  .unwrap();
  // The ciphertext alone (the plaintext and the 16 byte tag), not
  // the third more of its text form; `size` is the plaintext's.
  assert_eq!(stored as usize, large.len() + 16);
  assert_eq!(size as usize, large.len());
  let read = query::node::get_node(&node_id.0).await.unwrap();
  let read = read.data.unwrap();
  assert_eq!(
    parts(&read),
    parts(&data),
    "the large file reads back as written"
  );
  let opened =
    crate::encryption::decrypt_data(&key.id.0, read, &node_id.0)
      .await
      .unwrap()
      .unwrap();
  assert!(opened.as_slice() == large.as_slice());

  // ==== refused before anything is stored ====
  // A ciphertext whose marker contradicts its nonce could not
  // decrypt: the write is refused and leaves no row.
  let bad_id = SecretId::from_u128(new_id().as_u128());
  let mismatched = EncryptedData {
    data_nonce: BASE64URL.encode(&[1u8; 12]),
    ..encrypted_data("payload-mismatch")
  };
  let err = query::secret::create_secret(
    CreateSecretQuery {
      checkpoint_retention: None,
      name: String::from("PAYLOAD_MISMATCH"),
      environment: env.id.clone(),
      description: String::new(),
    },
    CreateSecretData {
      id: bad_id.clone(),
      encryption_key: key.id.clone(),
      data: mismatched.clone(),
      checkpoint: CreateCheckpointQuery {
        id: checkpoint_id(),
        target: CheckpointTarget::Secret(bad_id.clone()),
        name: None,
        description: None,
        encryption_key: key.id.clone(),
        data: mismatched,
      },
    },
  )
  .await
  .expect_err("a marker of the other cipher is refused");
  assert!(
    format!("{:#}", err.error).contains("format marker"),
    "{:#}",
    err.error
  );
  assert!(query::secret::get_secret(&bad_id.0).await.is_err());
}
