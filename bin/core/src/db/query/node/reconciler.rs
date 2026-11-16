//! The reconcilers' writes.
//!
//! The reconcilers (the filesystem provider syncs and the folder
//! sync, SyncFilesystemFiles) write in batches, a few hundred nodes
//! per transaction, not ~5 round trips and a commit per node (a
//! provider sync holds its provider's sync lock throughout). A batch
//! binds one array per column, unnested back into rows by a single
//! statement: one statement (and one cached plan) whatever its size,
//! clear of the protocol's 65,535 parameter cap.

use std::collections::HashMap;

use cicada_client::entities::{
  EncryptedData, InterpolationMode,
  encryption_key::EncryptionKeyId,
  filesystem::FilesystemId,
  node::{NodeId, NodeKind, NodeListItem},
  typeid::ResourceId as _,
};
use mogh_error::{
  AddStatusCode as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use uuid::Uuid;

use super::{
  crud::{CreateNodeData, allocate_inodes},
  tree::{
    ensure_still_on, lock_destinations, lock_nodes, lock_trees,
  },
};
use crate::db::{payload::payload_bytes, pool, sql::id_uuid};

/// Where a node created by [create_nodes] goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewNodeParent {
  /// An existing folder by inode, or the root (1).
  Inode(u64),
  /// A folder created earlier in the same batch, by position.
  Batch(usize),
}

/// A node a reconciler creates ([create_nodes]).
pub struct NewNode {
  pub parent: NewNodeParent,
  pub name: String,
  pub perm: Option<u16>,
  pub interpolation: Option<InterpolationMode>,
  /// A file's contents (and id), inserted with its row as
  /// [create_file_node] does; None creates a folder.
  ///
  /// [create_file_node]: super::crud::create_file_node
  pub file: Option<CreateNodeData>,
}

/// The reconcilers' [create_node] / [create_file_node]: the nodes
/// in one transaction, the same rows (checkpointing `Inherit`, a
/// file inserted with its data and checkpoint).
///
/// Locks, in the tree's order ([lock_trees]): the filesystem's tree
/// lock first, since the batch locks several destination folders
/// (an archive locking them layer by layer could deadlock with it
/// otherwise); then the filesystem row and the existing destination
/// folders FOR SHARE, each refused like a single create's
/// destination ([ensure_active_folder_destination]); and the inode
/// counter, one range for the batch. Returns each node's id and
/// inode, in order.
///
/// A reconciler encrypts a new file under its filesystem's key as
/// it read it before this transaction, and a provider sync keeps
/// that key for its whole run ([CreateNodeData::encryption_key]):
/// a filesystem rotation re-keys the filesystem first, then waits
/// for the sync in flight (its provider's sync lock) and converges
/// what it wrote. So the key is not compared with the filesystem's
/// here; a key archived since the read is refused all the same
/// (the `refuse_archived_encryption_key` trigger, a 409).
///
/// [create_node]: super::crud::create_node
/// [create_file_node]: super::crud::create_file_node
/// [ensure_active_folder_destination]: super::tree::ensure_active_folder_destination
pub async fn create_nodes(
  filesystem: &FilesystemId,
  nodes: Vec<NewNode>,
) -> mogh_error::Result<Vec<(NodeId, u64)>> {
  if nodes.is_empty() {
    return Ok(Vec::new());
  }
  let filesystem = id_uuid(filesystem)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;
  lock_trees(&mut tx, [filesystem]).await?;
  let mut destinations = nodes
    .iter()
    .filter_map(|node| match node.parent {
      NewNodeParent::Inode(inode) => Some(inode as i64),
      NewNodeParent::Batch(_) => None,
    })
    .collect::<Vec<_>>();
  destinations.sort_unstable();
  destinations.dedup();
  lock_destinations(&mut tx, filesystem, &destinations).await?;
  let count = nodes.len() as i64;
  let first =
    allocate_inodes(filesystem, count, &mut *tx).await? - count + 1;

  let len = nodes.len();
  let mut created = Vec::with_capacity(len);
  let mut folders = Vec::with_capacity(len);
  let mut ids = Vec::with_capacity(len);
  let mut inodes = Vec::with_capacity(len);
  let mut parents = Vec::with_capacity(len);
  let mut names = Vec::with_capacity(len);
  let mut perms = Vec::with_capacity(len);
  let mut kinds = Vec::with_capacity(len);
  let mut interpolations = Vec::with_capacity(len);
  let mut keys = Vec::with_capacity(len);
  let mut data_keys = Vec::with_capacity(len);
  let mut data_key_nonces = Vec::with_capacity(len);
  let mut data_datas = Vec::with_capacity(len);
  let mut data_data_nonces = Vec::with_capacity(len);
  let mut sizes = Vec::with_capacity(len);
  let mut synced_oids = Vec::with_capacity(len);
  let mut checkpoints = Vec::new();
  for (i, node) in nodes.into_iter().enumerate() {
    let inode = first + i as i64;
    let parent = match node.parent {
      NewNodeParent::Inode(parent) => parent as i64,
      NewNodeParent::Batch(j) if j < i && folders[j] => {
        first + j as i64
      }
      NewNodeParent::Batch(j) => {
        return Err(
          anyhow!(
            "Node '{}' is created under position {j} of its batch, \
            which holds no folder before it",
            node.name
          )
          .into(),
        );
      }
    };
    folders.push(node.file.is_none());
    let id = match &node.file {
      Some(file) => id_uuid(&file.id)?,
      None => crate::db::sql::new_id(),
    };
    created.push((NodeId::from_u128(id.as_u128()), inode as u64));
    ids.push(id);
    inodes.push(inode);
    parents.push(parent);
    names.push(node.name);
    perms.push(node.perm.map(|perm| perm as i32));
    interpolations.push(
      node
        .interpolation
        .unwrap_or(InterpolationMode::Inherit)
        .as_ref()
        .to_string(),
    );
    match node.file {
      Some(file) => {
        kinds.push(NodeKind::File.as_ref().to_string());
        keys.push(Some(id_uuid(&file.encryption_key)?));
        data_keys.push(Some(file.data.key));
        data_key_nonces.push(Some(file.data.key_nonce));
        data_datas.push(Some(payload_bytes(
          &file.data.data,
          &file.data.data_nonce,
        )?));
        data_data_nonces.push(Some(file.data.data_nonce));
        sizes.push(file.size as i64);
        synced_oids.push(file.synced_oid);
        checkpoints.extend(file.checkpoint);
      }
      None => {
        kinds.push(NodeKind::Folder.as_ref().to_string());
        keys.push(None);
        data_keys.push(None);
        data_key_nonces.push(None);
        data_datas.push(None);
        data_data_nonces.push(None);
        sizes.push(0);
        synced_oids.push(None);
      }
    }
  }
  sqlx::query(
    "INSERT INTO nodes (id, filesystem, inode, parent, name, perm, \
      kind, checkpointing, interpolation, encryption_key, data_key, \
      data_key_nonce, data_data, data_data_nonce, size, synced_oid, \
      created_at, updated_at) \
    SELECT n.id, $1, n.inode, n.parent, n.name, n.perm, n.kind, \
      'Inherit', n.interpolation, n.encryption_key, n.data_key, \
      n.data_key_nonce, n.data_data, n.data_data_nonce, n.size, \
      n.synced_oid, $2, $2 \
    FROM UNNEST($3::uuid[], $4::bigint[], $5::bigint[], $6::text[], \
      $7::int4[], $8::text[], $9::text[], $10::uuid[], $11::text[], \
      $12::text[], $13::bytea[], $14::text[], $15::bigint[], \
      $16::text[]) \
      AS n(id, inode, parent, name, perm, kind, interpolation, \
        encryption_key, data_key, data_key_nonce, data_data, \
        data_data_nonce, size, synced_oid)",
  )
  .bind(filesystem)
  .bind(chrono::Utc::now())
  .bind(ids)
  .bind(inodes)
  .bind(parents)
  .bind(names)
  .bind(perms)
  .bind(kinds)
  .bind(interpolations)
  .bind(keys)
  .bind(data_keys)
  .bind(data_key_nonces)
  .bind(data_datas)
  .bind(data_data_nonces)
  .bind(sizes)
  .bind(synced_oids)
  .execute(&mut *tx)
  .await
  .context("Failed to create Nodes on database")?;
  crate::db::query::checkpoint::create_checkpoints_on(
    &mut tx,
    checkpoints,
  )
  .await?;
  tx.commit()
    .await
    .context("Failed to commit node create transaction")?;
  Ok(created)
}

/// A data write of the filesystem provider sync
/// ([update_nodes_from_sync]).
pub struct SyncDataWrite {
  pub id: NodeId,
  /// The key `data` is encrypted under.
  pub encryption_key: EncryptionKeyId,
  pub data: EncryptedData,
  /// The plaintext byte length of `data`.
  pub size: u64,
  /// The source version marker the contents came from (see
  /// `nodes.synced_oid`).
  pub synced_oid: String,
  pub perm: Option<u16>,
  /// None leaves the node's mode.
  pub interpolation: Option<InterpolationMode>,
}

/// The 409 of a write whose contents were encrypted under a key
/// that is no longer the one a write to the node takes.
fn key_changed(name: &str) -> mogh_error::Error {
  mogh_error::Error::from(anyhow!(
    "Node '{name}' changed encryption key concurrently, try again"
  ))
  .status_code(StatusCode::CONFLICT)
}

/// A reconciler's write lands on a node it locked ([lock_nodes])
/// only while the node is still on `filesystem`, the one its sync
/// planned on ([ensure_still_on]), and active: a node archived in
/// between is a conflict (409), the next sync plans against the
/// tree as it is then.
fn ensure_on_active(
  node: &NodeListItem,
  filesystem: Uuid,
) -> mogh_error::Result<()> {
  ensure_still_on(&node.name, &node.filesystem, filesystem)?;
  if node.archived.is_some() {
    return Err(
      mogh_error::Error::from(anyhow!(
        "Node '{}' was archived concurrently, try again",
        node.name
      ))
      .status_code(StatusCode::CONFLICT),
    );
  }
  Ok(())
}

/// New contents land on a node only while `key`, the key the
/// caller encrypted them under from its earlier read, is still the
/// key a write to the node takes: its own, or `filesystem_key` for
/// a file without data. A changed key is a conflict (409): written
/// anyway, the file would go back onto the key a rotation just
/// moved it off (an archived one included, which the
/// `refuse_archived_encryption_key` trigger refuses on its own).
fn ensure_current_key(
  node: &NodeListItem,
  key: Uuid,
  filesystem_key: Option<Uuid>,
) -> mogh_error::Result<()> {
  let current = match &node.encryption_key {
    Some(own) => Some(id_uuid(own)?),
    None => filesystem_key,
  };
  if current != Some(key) {
    return Err(key_changed(&node.name));
  }
  Ok(())
}

/// The data writes of the filesystem provider reconciler, in one
/// transaction: the encrypted contents, the source version marker
/// they came from, the perm, and the interpolation mode when the
/// source sets it.
///
/// The sync encrypted the contents before this transaction, under
/// the keys of its listing ([SyncDataWrite::encryption_key]): a
/// file's own key, or for a file without data the filesystem's
/// (which a filesystem rotation converges after the sync, see
/// [create_nodes]). A chunk is written a while later, so each file
/// is written only while it is still an active node on
/// `filesystem` ([ensure_on_active]) and, holding data, still under
/// the key the sync read: a file moved onto another key since (by
/// a rotation running beside the sync) is a conflict (409), as is
/// any other change, and a node gone in between is a 404. The batch
/// is refused whole, and the next poll plans against the tree as it
/// is then. Written anyway, the chunk would move its files back
/// onto the rotated-off key after the rotation reported them moved,
/// and onto an archived key once that key's archive followed (which
/// the `refuse_archived_encryption_key` trigger refuses on its
/// own).
///
/// Locks, like [update_files_checkpointed]: the filesystem's tree
/// lock, then the files in id order ([lock_nodes]).
pub async fn update_nodes_from_sync(
  filesystem: &FilesystemId,
  writes: Vec<SyncDataWrite>,
) -> mogh_error::Result<()> {
  if writes.is_empty() {
    return Ok(());
  }
  let filesystem = id_uuid(filesystem)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  lock_trees(&mut tx, [filesystem]).await?;
  let locked = lock_nodes(
    &mut tx,
    writes
      .iter()
      .map(|write| id_uuid(&write.id))
      .collect::<mogh_error::Result<_>>()?,
  )
  .await?
  .into_iter()
  .map(|node| (node.id.0.clone(), node))
  .collect::<HashMap<_, _>>();
  let expected = writes.len() as u64;
  let mut ids = Vec::with_capacity(writes.len());
  let mut keys = Vec::with_capacity(writes.len());
  let mut data_keys = Vec::with_capacity(writes.len());
  let mut data_key_nonces = Vec::with_capacity(writes.len());
  let mut data_datas = Vec::with_capacity(writes.len());
  let mut data_data_nonces = Vec::with_capacity(writes.len());
  let mut sizes = Vec::with_capacity(writes.len());
  let mut synced_oids = Vec::with_capacity(writes.len());
  let mut perms = Vec::with_capacity(writes.len());
  let mut interpolations = Vec::with_capacity(writes.len());
  for write in writes {
    let node = locked
      .get(&write.id.0)
      .context("Synced node disappeared")
      .status_code(StatusCode::NOT_FOUND)?;
    let key = id_uuid(&write.encryption_key)?;
    ensure_on_active(node, filesystem)?;
    if let Some(own) = &node.encryption_key
      && id_uuid(own)? != key
    {
      return Err(key_changed(&node.name));
    }
    ids.push(id_uuid(&write.id)?);
    keys.push(key);
    data_keys.push(write.data.key);
    data_key_nonces.push(write.data.key_nonce);
    data_datas
      .push(payload_bytes(&write.data.data, &write.data.data_nonce)?);
    data_data_nonces.push(write.data.data_nonce);
    sizes.push(write.size as i64);
    synced_oids.push(write.synced_oid);
    perms.push(write.perm.map(|perm| perm as i32));
    interpolations.push(
      write.interpolation.map(|mode| mode.as_ref().to_string()),
    );
  }
  let updated = sqlx::query(
    "UPDATE nodes SET encryption_key = w.encryption_key, \
      data_key = w.data_key, data_key_nonce = w.data_key_nonce, \
      data_data = w.data_data, data_data_nonce = w.data_data_nonce, \
      size = w.size, synced_oid = w.synced_oid, perm = w.perm, \
      interpolation = COALESCE(w.interpolation, nodes.interpolation) \
    FROM UNNEST($1::uuid[], $2::uuid[], $3::text[], $4::text[], \
      $5::bytea[], $6::text[], $7::bigint[], $8::text[], $9::int4[], \
      $10::text[]) \
      AS w(id, encryption_key, data_key, data_key_nonce, data_data, \
        data_data_nonce, size, synced_oid, perm, interpolation) \
    WHERE nodes.id = w.id",
  )
  .bind(ids)
  .bind(keys)
  .bind(data_keys)
  .bind(data_key_nonces)
  .bind(data_datas)
  .bind(data_data_nonces)
  .bind(sizes)
  .bind(synced_oids)
  .bind(perms)
  .bind(interpolations)
  .execute(&mut *tx)
  .await
  .context("Failed to write synced node data")?
  .rows_affected();
  // Every row is locked and checked above: a mismatch is a bug,
  // never a race.
  if updated != expected {
    return Err(anyhow!("Synced node disappeared").into());
  }
  tx.commit()
    .await
    .context("Failed to commit synced node data")?;
  Ok(())
}

/// One data write of the filesystem provider reconciler, see
/// [update_nodes_from_sync], leaving the node's perm and mode as
/// they are. Test fixtures only.
#[cfg(test)]
pub async fn update_node_from_sync(
  filesystem: &FilesystemId,
  id: NodeId,
  encryption_key: EncryptionKeyId,
  data: EncryptedData,
  size: u64,
  synced_oid: &str,
) -> mogh_error::Result<()> {
  update_nodes_from_sync(
    filesystem,
    vec![SyncDataWrite {
      id,
      encryption_key,
      data,
      size,
      synced_oid: synced_oid.to_string(),
      perm: None,
      interpolation: None,
    }],
  )
  .await
}

/// The metadata writes of a reconciler (the filesystem provider
/// sync, or the folder sync), in one statement: the content is
/// unchanged, only the perm and / or the interpolation mode (None
/// leaves it) moved.
///
/// `filesystem` is the one the caller authorized the writes on:
/// they land only while the nodes are still on it, like the data
/// writes — a node moved to another filesystem in between (never on
/// provider-managed filesystems, which refuse moves, but possible
/// under the folder sync) is a conflict (409, retry) rather than a
/// write its new filesystem's permissions never allowed. On the
/// caller's executor: the folder sync runs them in its data writes'
/// transaction, which then rolls back.
pub async fn update_nodes_meta_from_sync<'e>(
  executor: impl sqlx::Executor<'e, Database = sqlx::Postgres>,
  filesystem: &FilesystemId,
  writes: Vec<(NodeId, Option<u16>, Option<InterpolationMode>)>,
) -> mogh_error::Result<()> {
  if writes.is_empty() {
    return Ok(());
  }
  let expected = writes.len() as u64;
  let mut ids = Vec::with_capacity(writes.len());
  let mut perms = Vec::with_capacity(writes.len());
  let mut interpolations = Vec::with_capacity(writes.len());
  for (id, perm, interpolation) in writes {
    ids.push(id_uuid(&id)?);
    perms.push(perm.map(|perm| perm as i32));
    interpolations
      .push(interpolation.map(|mode| mode.as_ref().to_string()));
  }
  let updated = sqlx::query(
    "UPDATE nodes SET perm = w.perm, \
      interpolation = COALESCE(w.interpolation, nodes.interpolation) \
    FROM UNNEST($2::uuid[], $3::int4[], $4::text[]) \
      AS w(id, perm, interpolation) \
    WHERE nodes.id = w.id AND nodes.filesystem = $1",
  )
  .bind(id_uuid(filesystem)?)
  .bind(ids)
  .bind(perms)
  .bind(interpolations)
  .execute(executor)
  .await
  .context("Failed to write synced node metadata")?
  .rows_affected();
  if updated != expected {
    return Err(
      mogh_error::Error::from(anyhow!(
        "Node moved to another filesystem (or was deleted) \
        concurrently, try again"
      ))
      .status_code(StatusCode::CONFLICT),
    );
  }
  Ok(())
}

/// One metadata write of a reconciler, see
/// [update_nodes_meta_from_sync]. Test fixtures only.
#[cfg(test)]
pub async fn update_node_meta_from_sync(
  id: NodeId,
  filesystem: &FilesystemId,
  perm: Option<u16>,
  interpolation: Option<InterpolationMode>,
) -> mogh_error::Result<()> {
  update_nodes_meta_from_sync(
    pool(),
    filesystem,
    vec![(id, perm, interpolation)],
  )
  .await
}

/// A write of the folder sync to an existing file
/// ([update_files_checkpointed]): new contents and / or metadata.
pub struct FileWrite {
  pub id: NodeId,
  /// The node's key as the caller read it, which `data` is
  /// encrypted under.
  pub encryption_key: EncryptionKeyId,
  /// The new contents: the envelope, the plaintext byte length and
  /// the checkpoint recording them when the node's mode keeps one.
  pub data: Option<(
    EncryptedData,
    u64,
    Option<crate::db::query::checkpoint::CreateCheckpointQuery>,
  )>,
  /// The new perm and interpolation mode.
  pub meta: Option<(Option<u16>, InterpolationMode)>,
}

/// The folder sync's writes to existing files, in one transaction:
/// [update_node_data_checkpointed] (the contents with their
/// checkpoints) and [update_nodes_meta_from_sync] for each, with the
/// same checks on the locked rows. Each file is written only while
/// it is still on `filesystem` (409 otherwise) and, for new contents,
/// still under the key they were encrypted for (409); a file gone
/// in between is a 404 for a content write, a 409 for a metadata
/// one, and a file archived in between a 409: the next sync plans
/// against the tree as it is then.
///
/// Locks: the filesystem's tree lock, then the files, in id order
/// ([lock_nodes]) — several rows, like an archive's, so the tree
/// lock keeps the two from deadlocking.
///
/// [update_node_data_checkpointed]: super::data::update_node_data_checkpointed
pub async fn update_files_checkpointed(
  filesystem: &FilesystemId,
  writes: Vec<FileWrite>,
) -> mogh_error::Result<()> {
  if writes.is_empty() {
    return Ok(());
  }
  let filesystem_id = filesystem;
  let filesystem = id_uuid(filesystem)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  lock_trees(&mut tx, [filesystem]).await?;
  let locked = lock_nodes(
    &mut tx,
    writes
      .iter()
      .map(|write| id_uuid(&write.id))
      .collect::<mogh_error::Result<_>>()?,
  )
  .await?
  .into_iter()
  .map(|node| (node.id.0.clone(), node))
  .collect::<HashMap<_, _>>();
  // The key a write to a node without its own takes.
  let filesystem_key =
    if locked.values().any(|node| node.encryption_key.is_none()) {
      sqlx::query_scalar::<_, Option<Uuid>>(
        "SELECT encryption_key FROM filesystems WHERE id = $1",
      )
      .bind(filesystem)
      .fetch_optional(&mut *tx)
      .await
      .context("Failed to query database for filesystem")?
      .flatten()
    } else {
      None
    };

  let mut ids = Vec::new();
  let mut keys = Vec::new();
  let mut data_keys = Vec::new();
  let mut data_key_nonces = Vec::new();
  let mut data_datas = Vec::new();
  let mut data_data_nonces = Vec::new();
  let mut sizes = Vec::new();
  let mut checkpoints = Vec::new();
  let mut meta = Vec::new();
  for write in writes {
    let Some(node) = locked.get(&write.id.0) else {
      let (message, status) = if write.data.is_some() {
        ("No node found with given ID", StatusCode::NOT_FOUND)
      } else {
        (
          "Node moved to another filesystem (or was deleted) \
          concurrently, try again",
          StatusCode::CONFLICT,
        )
      };
      return Err(
        mogh_error::Error::from(anyhow!(message)).status_code(status),
      );
    };
    ensure_on_active(node, filesystem)?;
    if let Some((data, size, checkpoint)) = write.data {
      let key = id_uuid(&write.encryption_key)?;
      ensure_current_key(node, key, filesystem_key)?;
      ids.push(id_uuid(&write.id)?);
      keys.push(key);
      data_keys.push(data.key);
      data_key_nonces.push(data.key_nonce);
      data_datas.push(payload_bytes(&data.data, &data.data_nonce)?);
      data_data_nonces.push(data.data_nonce);
      sizes.push(size as i64);
      checkpoints.extend(checkpoint);
    }
    if let Some((perm, interpolation)) = write.meta {
      meta.push((write.id, perm, Some(interpolation)));
    }
  }
  if !ids.is_empty() {
    // Hand-written contents: the source marker goes, like every
    // data write's but a provider sync's (see [node_data_update]).
    sqlx::query(
      "UPDATE nodes SET encryption_key = w.encryption_key, \
        data_key = w.data_key, data_key_nonce = w.data_key_nonce, \
        data_data = w.data_data, \
        data_data_nonce = w.data_data_nonce, size = w.size, \
        synced_oid = NULL \
      FROM UNNEST($1::uuid[], $2::uuid[], $3::text[], $4::text[], \
        $5::bytea[], $6::text[], $7::bigint[]) \
        AS w(id, encryption_key, data_key, data_key_nonce, \
          data_data, data_data_nonce, size) \
      WHERE nodes.id = w.id",
    )
    .bind(ids)
    .bind(keys)
    .bind(data_keys)
    .bind(data_key_nonces)
    .bind(data_datas)
    .bind(data_data_nonces)
    .bind(sizes)
    .execute(&mut *tx)
    .await
    .context("Failed to update Node on database")?;
  }
  crate::db::query::checkpoint::create_checkpoints_on(
    &mut tx,
    checkpoints,
  )
  .await?;
  update_nodes_meta_from_sync(&mut *tx, filesystem_id, meta).await?;
  tx.commit()
    .await
    .context("Failed to commit node data update")?;
  Ok(())
}
