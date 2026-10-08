//! The key half of the data envelopes on nodes, secrets and
//! checkpoints, as the key rotations read and write it. A rewrap
//! moves only the wrapped data key onto another master key: the
//! data stays in the row, under the same data key, so a rotation
//! never reads (or writes back) the data itself, and the row keeps
//! its `updated_at` (the envelope tables' trigger tells a rewrap
//! from a content write, see `envelope_bump_updated_at` in the
//! schema): devices do not refetch rotated contents, nor do the
//! environments' fingerprints move. The rotations walk their rows a
//! page at a time ([PAGE]), each page rewrapped before the next is
//! read.

use cicada_client::entities::{
  EncryptedData,
  checkpoint::{CheckpointId, CheckpointTarget},
  encryption_key::EncryptionKeyId,
  environment::EnvironmentId,
  filesystem::FilesystemId,
  node::NodeId,
  secret::SecretId,
};
use mogh_error::anyhow::Context as _;
use sqlx::{Row as _, postgres::PgRow};
use uuid::Uuid;

use crate::db::{
  pool,
  row::get_id,
  sql::{id_uuid, query_dyn},
};

/// Rows per page of a rotation: a rotation holds this many rows'
/// wrapped keys at most, whatever the size of its set.
pub const PAGE: i64 = 500;

/// The table holding a [DataKeyRow]'s envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeTable {
  Nodes,
  Secrets,
  Checkpoints,
}

impl EnvelopeTable {
  fn table(self) -> &'static str {
    match self {
      EnvelopeTable::Nodes => "nodes",
      EnvelopeTable::Secrets => "secrets",
      EnvelopeTable::Checkpoints => "checkpoints",
    }
  }

  /// The columns a [DataKeyRow] maps from.
  fn columns(self) -> &'static str {
    "id, name, encryption_key, data_key, data_key_nonce"
  }
}

/// A row's wrapped data key: the half of its envelope a rewrap
/// moves.
#[derive(Debug, Clone)]
pub struct DataKeyRow {
  pub table: EnvelopeTable,
  pub id: Uuid,
  pub name: String,
  pub encryption_key: EncryptionKeyId,
  /// The wrapped data key, and its nonce.
  pub key: String,
  pub key_nonce: String,
  /// The envelope's associated data: the row's own id (a
  /// checkpoint's too, not its target's). A rewrap unwraps and
  /// rewraps the data key with it unchanged.
  pub associated_data: String,
  /// A node's / secret's checkpoints, which the container-wide
  /// rotations move ahead of it.
  pub checkpoints: Option<CheckpointTarget>,
}

impl DataKeyRow {
  /// The key half as an envelope, the data half left out (empty):
  /// a rewrap passes it through untouched, and [rewrap_data_key_if]
  /// never writes it.
  pub fn envelope(&self) -> EncryptedData {
    EncryptedData {
      key: self.key.clone(),
      key_nonce: self.key_nonce.clone(),
      data: String::new(),
      data_nonce: String::new(),
    }
  }
}

/// A set of rows a rotation moves, see [list_data_keys].
#[derive(Debug, Clone, Copy)]
pub enum DataKeySet<'a> {
  /// The table's rows under the key (the key-wide rotation).
  Under(EnvelopeTable, &'a EncryptionKeyId),
  /// The filesystem's nodes (archived included) holding data under
  /// any other key than this one (the filesystem-wide rotation).
  Filesystem(&'a FilesystemId, &'a EncryptionKeyId),
  /// The environment's secrets (archived included) holding data
  /// under any other key than this one (the environment-wide
  /// rotation).
  Environment(&'a EnvironmentId, &'a EncryptionKeyId),
  /// The nodes of the subtree under `root_inode` (archived
  /// descendants included) holding data under any other key than
  /// `key`, every data holding one when `key` is None: what a cross
  /// filesystem move brings along under the source's key.
  Subtree {
    filesystem: &'a FilesystemId,
    root_inode: u64,
    key: Option<&'a EncryptionKeyId>,
  },
  /// The checkpoints of a node / secret under any other key than
  /// this one (destroyed versions' tombstones, holding none, left
  /// out).
  Checkpoints(&'a CheckpointTarget, &'a EncryptionKeyId),
}

impl DataKeySet<'_> {
  pub fn table(&self) -> EnvelopeTable {
    match self {
      DataKeySet::Under(table, _) => *table,
      DataKeySet::Filesystem(..) | DataKeySet::Subtree { .. } => {
        EnvelopeTable::Nodes
      }
      DataKeySet::Environment(..) => EnvelopeTable::Secrets,
      DataKeySet::Checkpoints(..) => EnvelopeTable::Checkpoints,
    }
  }
}

/// A page of the set, in id order: at most `limit` rows, past the
/// row `after` (the last one of the previous page). A rotation
/// pages by id, so a row it leaves behind (failed, or written
/// meanwhile) is never read again, while the rows it moved drop out
/// of the set's key filter anyway.
pub async fn list_data_keys(
  set: &DataKeySet<'_>,
  after: Option<Uuid>,
  limit: i64,
) -> mogh_error::Result<Vec<DataKeyRow>> {
  let table = set.table();
  let columns = table.columns();
  let name = table.table();
  let after = after.unwrap_or(Uuid::nil());
  let query = match *set {
    DataKeySet::Under(_, key) => query_dyn(format!(
      "SELECT {columns} FROM {name} WHERE encryption_key = $1 \
      AND data_key IS NOT NULL AND id > $2 ORDER BY id LIMIT $3"
    ))
    .bind(id_uuid(key)?)
    .bind(after)
    .bind(limit),
    DataKeySet::Filesystem(filesystem, key) => query_dyn(format!(
      "SELECT {columns} FROM nodes WHERE filesystem = $1 \
      AND encryption_key IS NOT NULL \
      AND encryption_key IS DISTINCT FROM $2 \
      AND id > $3 ORDER BY id LIMIT $4"
    ))
    .bind(id_uuid(filesystem)?)
    .bind(id_uuid(key)?)
    .bind(after)
    .bind(limit),
    DataKeySet::Environment(environment, key) => query_dyn(format!(
      "SELECT {columns} FROM secrets WHERE environment = $1 \
        AND encryption_key IS NOT NULL \
        AND encryption_key IS DISTINCT FROM $2 \
        AND id > $3 ORDER BY id LIMIT $4"
    ))
    .bind(id_uuid(environment)?)
    .bind(id_uuid(key)?)
    .bind(after)
    .bind(limit),
    DataKeySet::Checkpoints(target, key) => {
      let (column, id) = match target {
        CheckpointTarget::Node(id) => ("node_id", id_uuid(id)?),
        CheckpointTarget::Secret(id) => ("secret_id", id_uuid(id)?),
      };
      // A destroyed version's tombstone holds no envelope.
      query_dyn(format!(
        "SELECT {columns} FROM checkpoints WHERE {column} = $1 \
        AND data_key IS NOT NULL \
        AND encryption_key IS DISTINCT FROM $2 \
        AND id > $3 ORDER BY id LIMIT $4"
      ))
      .bind(id)
      .bind(id_uuid(key)?)
      .bind(after)
      .bind(limit)
    }
    DataKeySet::Subtree {
      filesystem,
      root_inode,
      key,
    } => query_dyn(format!(
      "WITH RECURSIVE subtree AS (
         SELECT id, inode, parent FROM nodes
         WHERE filesystem = $1 AND inode = $2
         UNION ALL
         SELECT n.id, n.inode, n.parent FROM nodes n
         JOIN subtree s
           ON n.filesystem = $1 AND n.parent = s.inode
         WHERE s.inode <> s.parent
       )
       SELECT {columns} FROM nodes
       WHERE id IN (SELECT id FROM subtree)
         AND encryption_key IS NOT NULL
         AND encryption_key IS DISTINCT FROM $3::uuid
         AND id > $4 ORDER BY id LIMIT $5"
    ))
    .bind(id_uuid(filesystem)?)
    .bind(root_inode as i64)
    .bind(key.map(id_uuid).transpose()?)
    .bind(after)
    .bind(limit),
  };
  query
    .fetch_all(pool())
    .await
    .with_context(|| {
      format!("Failed to query {name} pending key rotation")
    })?
    .iter()
    .map(|row| data_key_row(table, row))
    .collect()
}

fn data_key_row(
  table: EnvelopeTable,
  row: &PgRow,
) -> mogh_error::Result<DataKeyRow> {
  let id = row.try_get::<Uuid, _>("id")?;
  let (associated_data, checkpoints) = match table {
    EnvelopeTable::Nodes => {
      let id = get_id::<NodeId>(row, "id")?;
      (id.0.clone(), Some(CheckpointTarget::Node(id)))
    }
    EnvelopeTable::Secrets => {
      let id = get_id::<SecretId>(row, "id")?;
      (id.0.clone(), Some(CheckpointTarget::Secret(id)))
    }
    EnvelopeTable::Checkpoints => {
      (get_id::<CheckpointId>(row, "id")?.0, None)
    }
  };
  Ok(DataKeyRow {
    table,
    id,
    name: row.try_get("name")?,
    encryption_key: get_id(row, "encryption_key")?,
    key: row.try_get("data_key")?,
    key_nonce: row.try_get("data_key_nonce")?,
    associated_data,
    checkpoints,
  })
}

/// The rotations' compare-and-swap: moves the row's wrapped data
/// key onto `to` (the key half of `data`), only while the row still
/// holds `expected_data_key`, the wrapped key it was read with.
/// Every data write wraps a fresh data key, so a row written since
/// fails the guard and keeps that write. The data half is never
/// written: it does not change in a rewrap. True when it landed.
pub async fn rewrap_data_key_if(
  table: EnvelopeTable,
  id: Uuid,
  to: &EncryptionKeyId,
  data: &EncryptedData,
  expected_data_key: &str,
) -> mogh_error::Result<bool> {
  let name = table.table();
  let landed = query_dyn(format!(
    "UPDATE {name} SET encryption_key = $2, data_key = $3, \
    data_key_nonce = $4 WHERE id = $1 AND data_key = $5"
  ))
  .bind(id)
  .bind(id_uuid(to)?)
  .bind(&data.key)
  .bind(&data.key_nonce)
  .bind(expected_data_key)
  .execute(pool())
  .await
  .with_context(|| {
    format!("Failed to rewrap the data key of {name}")
  })?
  .rows_affected()
    > 0;
  Ok(landed)
}
