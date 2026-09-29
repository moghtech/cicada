use cicada_client::{
  api::{
    read::{FindNode, FindNodeWithPath},
    write::{MoveNode, UpdateNode},
  },
  entities::{
    CheckpointingMode, EncryptedData, InterpolationMode,
    encryption_key::EncryptionKeyId,
    filesystem::FilesystemId,
    node::{
      ArchivedNodeListItem, NodeId, NodeKind, NodeListItem,
      NodeRecord, NodeSortBy,
    },
  },
};
use mogh_error::{
  AddStatusCode as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::{Postgres, QueryBuilder, Transaction};

use crate::db::sql::{
  free_restored_name, id_uuid, ids_uuid, parse_id,
};
use crate::db::{
  pool,
  row::{
    NODE_LIST_COLS, archived_node_list_item, node_list_item,
    node_record,
  },
  sql::{
    InsertBuilder, Page, Sort, SortKeys, SortWhitelist,
    UpdateBuilder, bind_terms, encrypted_data_update, query_dyn,
    set_fields, set_opt_fields, terms_clause,
  },
};
use uuid::Uuid;

impl SortWhitelist for NodeSortBy {
  fn sort_keys(self) -> SortKeys {
    match self {
      NodeSortBy::Name => SortKeys {
        keys: &["LOWER(name)", "name"],
        tiebreak: &[],
        natural_desc: false,
      },
      NodeSortBy::Kind => SortKeys {
        keys: &["kind"],
        tiebreak: &["LOWER(name)", "name"],
        natural_desc: true,
      },
      NodeSortBy::CreatedAt => SortKeys {
        keys: &["created_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
      NodeSortBy::UpdatedAt => SortKeys {
        keys: &["updated_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
      NodeSortBy::Size => SortKeys {
        keys: &["size"],
        tiebreak: &["LOWER(name)", "name"],
        natural_desc: true,
      },
    }
  }
}

pub async fn list_child_nodes(
  filesystem: FilesystemId,
  parent: u64,
  terms: &[String],
  page: Page,
  sort: Sort<NodeSortBy>,
) -> mogh_error::Result<Vec<NodeListItem>> {
  let (limit, offset) = page.binds();
  let order = sort.order();
  // Folders group before files on every sort except an
  // explicit Kind sort, which controls the grouping itself.
  let prefix = match sort.by {
    NodeSortBy::Kind => "",
    _ => "kind DESC, ",
  };
  let terms_sql = terms_clause("name", 5, terms);
  bind_terms(
    query_dyn(format!(
      "SELECT {NODE_LIST_COLS} FROM nodes
       WHERE filesystem = $1 AND parent = $2
         AND archived IS NULL{terms_sql}
       ORDER BY {prefix}{order}
       LIMIT NULLIF($3, 0) OFFSET $4"
    ))
    .bind(id_uuid(&filesystem)?)
    .bind(parent as i64)
    .bind(limit)
    .bind(offset),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query database for nodes")?
  .iter()
  .map(node_list_item)
  .collect()
}

pub async fn get_node(
  node_id: &str,
) -> mogh_error::Result<NodeRecord> {
  sqlx::query("SELECT * FROM nodes WHERE id = $1")
    .bind(parse_id::<NodeId>(node_id)?)
    .fetch_optional(pool())
    .await
    .context("Failed to query database for node")?
    .as_ref()
    .map(node_record)
    .context("No node found with given ID")
    .status_code(StatusCode::NOT_FOUND)?
}

pub async fn get_node_list_item(
  id: NodeId,
) -> mogh_error::Result<NodeListItem> {
  query_dyn(format!(
    "SELECT {NODE_LIST_COLS} FROM nodes WHERE id = $1"
  ))
  .bind(id_uuid(&id)?)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for node")?
  .as_ref()
  .map(node_list_item)
  .context("No node found with given ID")
  .status_code(StatusCode::NOT_FOUND)?
}

pub async fn find_node(
  body: FindNode,
) -> mogh_error::Result<NodeRecord> {
  sqlx::query(
    "SELECT * FROM nodes
     WHERE filesystem = $1
       AND archived IS NULL
       AND ($2::bigint IS NULL OR inode = $2)
       AND ($3::bigint IS NULL OR parent = $3)
       AND ($4::text IS NULL OR name = $4)
     LIMIT 1",
  )
  .bind(id_uuid(&body.filesystem)?)
  .bind(body.inode.map(|i| i as i64))
  .bind(body.parent.map(|p| p as i64))
  .bind(body.name)
  .fetch_optional(pool())
  .await
  .context("Failed to query database")?
  .as_ref()
  .map(node_record)
  .context("Failed to find Node with given parameters.")
  .status_code(StatusCode::NOT_FOUND)?
}

pub async fn find_node_with_path(
  body: FindNodeWithPath,
) -> mogh_error::Result<NodeRecord> {
  let components = body
    .path
    .components()
    .filter_map(|c| match c {
      std::path::Component::Normal(s) => {
        s.to_str().map(|s| s.to_string())
      }
      _ => None,
    })
    .collect::<Vec<_>>();

  if components.is_empty() {
    return Err(
      mogh_error::Error::from(anyhow!("Path has no components"))
        .status_code(StatusCode::BAD_REQUEST),
    );
  }

  let filesystem = id_uuid(&body.filesystem)?;
  // Walk the path from the root inode (1), one component at a time.
  let mut parent: i64 = 1;
  let last = components.len() - 1;
  for (i, component) in components.into_iter().enumerate() {
    let row = sqlx::query(
      "SELECT * FROM nodes
       WHERE filesystem = $1 AND parent = $2 AND name = $3
         AND archived IS NULL
       LIMIT 1",
    )
    .bind(filesystem)
    .bind(parent)
    .bind(component)
    .fetch_optional(pool())
    .await
    .context("Failed to query database")?;
    let Some(row) = row else {
      return Err(
        mogh_error::Error::from(anyhow!(
          "No node found at given path"
        ))
        .status_code(StatusCode::NOT_FOUND),
      );
    };
    let node = node_record(&row)?;
    if i == last {
      return Ok(node);
    }
    parent = node.inode as i64;
  }
  unreachable!("components is non-empty")
}

pub struct CreateNodeQuery {
  pub filesystem: FilesystemId,
  pub parent: u64,
  pub name: String,
  pub kind: NodeKind,
  pub perm: Option<u16>,
  pub checkpointing: Option<CheckpointingMode>,
  pub interpolation: Option<InterpolationMode>,
}

/// Atomically allocate the next inode on a filesystem from its
/// counter row (created on first use; allocation starts at 2, the
/// root inode 1 has no row). Inodes are never reused, even after
/// the node holding the highest one is purged. Inside a
/// transaction, the first allocation locks the counter row,
/// serializing every other allocation on the filesystem until
/// commit.
pub async fn allocate_inode<'e, E>(
  filesystem: Uuid,
  executor: E,
) -> mogh_error::Result<i64>
where
  E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
  Ok(
    sqlx::query_scalar::<_, i64>(
      "INSERT INTO inode_counters (filesystem, last_inode)
       VALUES ($1, 2)
       ON CONFLICT (filesystem)
       DO UPDATE SET last_inode = inode_counters.last_inode + 1
       RETURNING last_inode",
    )
    .bind(filesystem)
    .fetch_one(executor)
    .await
    .context("Failed to allocate inode for new Node")?,
  )
}

/// A new file's contents, inserted along with its row by
/// [create_file_node].
pub struct CreateNodeData {
  /// The new node's id, generated up front
  /// ([new_id](crate::db::sql::new_id)): the data is encrypted with
  /// it as associated data before the row exists.
  pub id: NodeId,
  /// The key the data envelope is wrapped under.
  pub encryption_key: EncryptionKeyId,
  /// The encrypted contents.
  pub data: EncryptedData,
  /// The plaintext byte length of `data`.
  pub size: u64,
  /// The checkpoint recording the contents, when checkpointing
  /// applies to the new file (targeting `id`).
  pub checkpoint: Option<super::checkpoint::CreateCheckpointQuery>,
  /// The git blob the contents came from, for files created by a
  /// source sync (`None` for api creates).
  pub synced_oid: Option<String>,
}

/// Creates a node without contents: a folder. Files go through
/// [create_file_node] (the api and the git sync reconciler alike),
/// so they never exist without data.
pub async fn create_node(
  body: CreateNodeQuery,
) -> mogh_error::Result<NodeRecord> {
  insert_node(body, None).await
}

/// Creates a file with its contents: the row (holding the data
/// envelope and its size) and the checkpoint recording the
/// contents are inserted in one transaction, so no reader ever
/// sees the file without its data (a strict read, eg. an env file
/// render or a device mount, would refuse it).
pub async fn create_file_node(
  body: CreateNodeQuery,
  data: CreateNodeData,
) -> mogh_error::Result<NodeRecord> {
  insert_node(body, Some(data)).await
}

/// [create_node] / [create_file_node], the contents optional.
async fn insert_node(
  body: CreateNodeQuery,
  data: Option<CreateNodeData>,
) -> mogh_error::Result<NodeRecord> {
  if data.is_some() && !matches!(body.kind, NodeKind::File) {
    return Err(
      mogh_error::Error::from(anyhow!(
        "Node is a folder: only files hold data"
      ))
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  let filesystem = id_uuid(&body.filesystem)?;
  // The destination gets the same validation as a reparent, in the
  // insert's own transaction: a node created on an archived
  // filesystem, or under a missing inode, a file or an archived
  // folder, would be unreachable from every root walk.
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;
  ensure_active_folder_destination(
    &mut tx,
    filesystem,
    body.parent as i64,
  )
  .await?;
  let inode = allocate_inode(filesystem, &mut *tx).await?;
  let mut insert = match &data {
    Some(data) => InsertBuilder::with_id("nodes", id_uuid(&data.id)?),
    None => InsertBuilder::new("nodes"),
  };
  set_fields!(insert, body: {
    filesystem => filesystem,
    inode => inode,
    parent => body.parent as i64,
    name,
    perm => body.perm.map(|p| p as i32),
    kind => body.kind.as_ref().to_string(),
    // Nodes inherit from the filesystem unless told otherwise
    // (the enum defaults are the filesystem level defaults).
    checkpointing => body
      .checkpointing
      .unwrap_or(CheckpointingMode::Inherit)
      .as_ref()
      .to_string(),
    interpolation => body
      .interpolation
      .unwrap_or(InterpolationMode::Inherit)
      .as_ref()
      .to_string(),
  });
  if let Some(data) = &data {
    insert
      .set("encryption_key", id_uuid(&data.encryption_key)?)
      .set("data_key", data.data.key.clone())
      .set("data_key_nonce", data.data.key_nonce.clone())
      .set("data_data", data.data.data.clone())
      .set("data_data_nonce", data.data.data_nonce.clone())
      .set("size", data.size as i64);
    if let Some(synced_oid) = &data.synced_oid {
      insert.set("synced_oid", synced_oid.clone());
    }
  }
  let created = insert
    .fetch_created(&mut *tx)
    .await
    .context("Failed to create Node on database")
    .map(|row| node_record(&row))??;
  if let Some(checkpoint) = data.and_then(|data| data.checkpoint) {
    super::checkpoint::create_checkpoint_on(&mut *tx, checkpoint)
      .await?;
  }
  tx.commit()
    .await
    .context("Failed to commit node create transaction")?;
  Ok(created)
}

/// `filesystem` is the one the caller authorized the update on
/// (its read of the node, see [lock_node_on]). The node is read
/// under its lock in the update's transaction; a reparent takes
/// the locks a move does, in the same order ([move_node], see
/// [lock_trees]): the cycle check and the "moving an archived
/// node" refusal decide on where the node is now, not where the
/// caller's earlier read saw it.
pub async fn update_node(
  body: UpdateNode,
  filesystem: &FilesystemId,
) -> mogh_error::Result<NodeRecord> {
  let id = id_uuid(&body.id)?;
  let filesystem = id_uuid(filesystem)?;
  // Reparenting through UpdateNode gets the same destination
  // validation as MoveNode, in the update's own transaction: an
  // unchecked parent write can cycle or orphan the subtree, making
  // it invisible to every root walk.
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;
  let destination = match body.parent {
    Some(parent) => {
      lock_trees(&mut tx, [filesystem]).await?;
      Some(
        lock_destination(&mut tx, filesystem, parent as i64).await?,
      )
    }
    None => None,
  };
  let node = lock_node_on(&mut tx, id, filesystem, false).await?;
  // A Cicada source owns its files' interpolation modes (mirrored
  // from the remote, or Disabled on rendered contents, whose
  // secrets must never interpolate again). Checked on the
  // filesystem row shared-locked in this transaction, so a source
  // change committing in between is seen (it updates that row).
  if body
    .interpolation
    .is_some_and(|mode| mode != node.interpolation)
  {
    let cicada_sourced: Option<bool> = sqlx::query_scalar(
      "SELECT p.kind = 'Cicada' FROM filesystems f \
      JOIN filesystem_providers p ON p.id = f.provider \
      WHERE f.id = $1 FOR SHARE OF f",
    )
    .bind(filesystem)
    .fetch_optional(&mut *tx)
    .await
    .context("Failed to read the filesystem's source")?;
    if cicada_sourced == Some(true) {
      return Err(
        mogh_error::Error::from(anyhow!(
          "The filesystem is sourced from another Cicada Core, which \
          sets its files' interpolation modes"
        ))
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
  }
  if let Some(parent) = body.parent
    && parent != node.parent
  {
    // Re-sending the node's own parent is no move (an archived
    // node's edit form may carry it, its folder archived along):
    // only a real move checks the destination.
    if let Some(destination) = destination {
      destination.ensure()?;
    }
    ensure_not_archived(&node)?;
    if matches!(node.kind, NodeKind::Folder) {
      ensure_no_reparent_cycle(
        &mut tx,
        filesystem,
        node.inode as i64,
        parent as i64,
      )
      .await?;
    }
  }
  let mut update = UpdateBuilder::new("nodes");
  set_opt_fields!(update, body: {
    parent => body.parent.map(|p| p as i64),
    name,
    perm => body.perm.map(|p| p as i32),
    checkpointing => body.checkpointing.map(|c| c.as_ref().to_string()),
    interpolation => body.interpolation.map(|i| i.as_ref().to_string()),
  });
  let updated = update
    .fetch_updated(id, &mut *tx)
    .await
    .context("Failed to update node")?
    .as_ref()
    .map(node_record)
    .context("Failed to find node with given parameters.")
    .status_code(StatusCode::NOT_FOUND)??;
  tx.commit()
    .await
    .context("Failed to commit node update transaction")?;
  Ok(updated)
}

/// Every active node of the filesystem, for the filesystem
/// provider reconciler.
pub async fn list_filesystem_nodes(
  filesystem: &FilesystemId,
) -> mogh_error::Result<Vec<NodeListItem>> {
  query_dyn(format!(
    "SELECT {NODE_LIST_COLS} FROM nodes \
    WHERE filesystem = $1 AND archived IS NULL"
  ))
  .bind(id_uuid(filesystem)?)
  .fetch_all(pool())
  .await
  .context("Failed to query filesystem nodes")?
  .iter()
  .map(node_list_item)
  .collect()
}

/// The named active file nodes of the filesystem, with their data
/// envelopes: the folder content read (GetFilesystemFiles) and the
/// folder sync's content diff fetch what they touch in one query
/// instead of one lookup per file — and never the envelopes of the
/// rest of the filesystem.
pub async fn list_file_records(
  filesystem: &FilesystemId,
  ids: &[NodeId],
) -> mogh_error::Result<Vec<NodeRecord>> {
  let ids = ids
    .iter()
    .map(id_uuid)
    .collect::<mogh_error::Result<Vec<_>>>()?;
  sqlx::query(
    "SELECT * FROM nodes \
    WHERE filesystem = $1 AND archived IS NULL AND kind = 'File' \
      AND id = ANY($2)",
  )
  .bind(id_uuid(filesystem)?)
  .bind(&ids)
  .fetch_all(pool())
  .await
  .context("Failed to query filesystem file nodes")?
  .iter()
  .map(node_record)
  .collect()
}

/// Every node of the filesystem (archived included) still holding
/// data under a key other than `key`: the remainder of a
/// filesystem-wide key rotation. Archived nodes are included so
/// nothing keeps pinning the old key (and restores come back on
/// the filesystem's key).
pub async fn list_unrotated_nodes(
  filesystem: &FilesystemId,
  key: &EncryptionKeyId,
) -> mogh_error::Result<Vec<NodeRecord>> {
  sqlx::query(
    "SELECT * FROM nodes
     WHERE filesystem = $1 AND encryption_key IS NOT NULL
       AND encryption_key IS DISTINCT FROM $2",
  )
  .bind(id_uuid(filesystem)?)
  .bind(id_uuid(key)?)
  .fetch_all(pool())
  .await
  .context("Failed to query nodes pending key rotation")?
  .iter()
  .map(node_record)
  .collect()
}

/// The nodes of a subtree (its root `root_inode` on `filesystem`,
/// archived descendants included) still holding data under a key
/// other than `key`: the remainder a cross filesystem
/// [move_node] leaves behind, which arrives under the source
/// filesystem's key. `key` is None for a filesystem that never
/// adopted one — then every data holding node counts, exactly as
/// the record's `unrotated_nodes` column does.
pub async fn list_unrotated_subtree_nodes(
  filesystem: &FilesystemId,
  root_inode: u64,
  key: Option<&EncryptionKeyId>,
) -> mogh_error::Result<Vec<NodeRecord>> {
  sqlx::query(
    "WITH RECURSIVE subtree AS (
       SELECT * FROM nodes WHERE filesystem = $1 AND inode = $2
       UNION ALL
       SELECT n.* FROM nodes n
       JOIN subtree s
         ON n.filesystem = $1 AND n.parent = s.inode
       WHERE s.inode <> s.parent
     )
     SELECT * FROM subtree
     WHERE encryption_key IS NOT NULL
       AND encryption_key IS DISTINCT FROM $3::uuid",
  )
  .bind(id_uuid(filesystem)?)
  .bind(root_inode as i64)
  .bind(key.map(id_uuid).transpose()?)
  .fetch_all(pool())
  .await
  .context("Failed to query moved nodes pending key rotation")?
  .iter()
  .map(node_record)
  .collect()
}

/// A data write from the filesystem provider reconciler: the
/// encrypted contents, the source version marker they came from
/// (see `nodes.synced_oid`), the perm, and the interpolation mode
/// when the source sets it (None leaves it). `size` is the
/// plaintext byte length of the contents.
pub async fn update_node_from_sync(
  id: NodeId,
  encryption_key: EncryptionKeyId,
  data: EncryptedData,
  size: u64,
  synced_oid: &str,
  perm: Option<u16>,
  interpolation: Option<InterpolationMode>,
) -> mogh_error::Result<()> {
  let mut update = node_data_update(
    &encryption_key,
    data,
    size,
    Some(synced_oid.to_string()),
  )?;
  update.set("perm", perm.map(|perm| perm as i32));
  if let Some(interpolation) = interpolation {
    update.set("interpolation", interpolation.as_ref().to_string());
  }
  update
    .fetch_updated(id_uuid(&id)?, pool())
    .await
    .context("Failed to write synced node data")?
    .context("Synced node disappeared")?;
  Ok(())
}

/// A metadata write from a reconciler (the filesystem provider
/// sync, or the folder sync): the content is unchanged, only the
/// perm and / or the interpolation mode (None leaves it) moved.
///
/// `filesystem` is the one the caller authorized the write on: the
/// update lands only while the node is still on it, like the data
/// writes — a node moved to another filesystem in between (never on
/// provider-managed filesystems, which refuse moves, but possible
/// under the folder sync) is a conflict (409, retry) rather than a
/// write its new filesystem's permissions never allowed.
pub async fn update_node_meta_from_sync(
  id: NodeId,
  filesystem: &FilesystemId,
  perm: Option<u16>,
  interpolation: Option<InterpolationMode>,
) -> mogh_error::Result<()> {
  let mut update = UpdateBuilder::new("nodes");
  update.set("perm", perm.map(|perm| perm as i32));
  if let Some(interpolation) = interpolation {
    update.set("interpolation", interpolation.as_ref().to_string());
  }
  update
    .fetch_updated_if(
      id_uuid(&id)?,
      "filesystem",
      id_uuid(filesystem)?,
      pool(),
    )
    .await
    .context("Failed to write synced node metadata")?
    .context(
      "Node moved to another filesystem (or was deleted) \
      concurrently, try again",
    )
    .status_code(StatusCode::CONFLICT)?;
  Ok(())
}

/// An [UpdateBuilder] with a new data envelope plus the `size`
/// column: the plaintext byte length of `data`, which every data
/// write must carry (the envelope alone cannot tell). Key
/// rotations, which re-wrap without changing the plaintext, use
/// [encrypted_data_update] directly and leave `size` alone.
fn node_data_update(
  encryption_key: &EncryptionKeyId,
  data: EncryptedData,
  size: u64,
  synced_oid: Option<String>,
) -> mogh_error::Result<UpdateBuilder> {
  let mut update =
    encrypted_data_update("nodes", id_uuid(encryption_key)?, data);
  update.set("size", size as i64);
  // A data write replaces the contents the marker describes: a
  // provider sync stamps its source marker, every other write
  // clears a leftover one so a re-attached source refetches
  // instead of trusting a marker for contents it no longer has.
  update.set("synced_oid", synced_oid);
  Ok(update)
}

/// Writes a re-wrapped data envelope (RotateNodeEnvelopeKey): the
/// plaintext is unchanged, so `size` (and `synced_oid`) stay as
/// they are. Compare-and-swap on the envelope it replaces, like
/// [update_node_data_if]: the write lands only while the row still
/// holds the wrapped DEK `expected_data_key` the caller read and
/// re-wrapped outside any transaction. A row written (or re-keyed,
/// or moved and re-keyed) in between is a conflict (409, retry):
/// written anyway, the rotation would revert the newer contents to
/// the re-wrapped old ones and leave `size` / `synced_oid`
/// describing contents the row no longer holds.
pub async fn update_node_envelope(
  id: NodeId,
  encryption_key: EncryptionKeyId,
  data: EncryptedData,
  expected_data_key: &str,
) -> mogh_error::Result<NodeRecord> {
  let row =
    encrypted_data_update("nodes", id_uuid(&encryption_key)?, data)
      .fetch_updated_if(
        id_uuid(&id)?,
        "data_key",
        expected_data_key.to_string(),
        pool(),
      )
      .await
      .context("Failed to update Node on database")?;
  match row {
    Some(row) => node_record(&row),
    None => Err(
      mogh_error::Error::from(anyhow!(
        "Node data changed concurrently, retry"
      ))
      .status_code(StatusCode::CONFLICT),
    ),
  }
}

/// [update_node_data_on] and the (optional) checkpoint insert in
/// one transaction: a failure between the two can't leave a value
/// change missing from the checkpoint version chain.
///
/// `filesystem` is the one the caller authorized the write on, and
/// `encryption_key` the key it encrypted `data` under, both decided
/// from its read of the node before this transaction (the data is
/// encrypted outside it). The node is locked first and the decision
/// checked against it as it is now: still on `filesystem` (else it
/// moved in between, onto a filesystem the caller never checked,
/// and under another filesystem's key), and `encryption_key` still
/// the key a write to it takes (the node's own, or the filesystem's
/// for a node without one). Either changed is a conflict (409,
/// retry); written anyway, the node kept the key it was just moved
/// or rotated off, left unrotated on its filesystem until the next
/// key rotation.
pub async fn update_node_data_checkpointed(
  id: NodeId,
  filesystem: &FilesystemId,
  encryption_key: EncryptionKeyId,
  data: EncryptedData,
  size: u64,
  checkpoint: Option<super::checkpoint::CreateCheckpointQuery>,
) -> mogh_error::Result<NodeRecord> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  // The node alone: locked in a join, a row that moved while the
  // lock waited would be re-checked against the filesystem row the
  // statement joined before the wait, and drop out (404).
  let (name, on, node_key): (String, Uuid, Option<Uuid>) =
    sqlx::query_as(
      "SELECT name, filesystem, encryption_key FROM nodes
       WHERE id = $1
       FOR NO KEY UPDATE",
    )
    .bind(id_uuid(&id)?)
    .fetch_optional(&mut *tx)
    .await
    .context("Failed to query database for node")?
    .context("No node found with given ID")
    .status_code(StatusCode::NOT_FOUND)?;
  let filesystem = id_uuid(filesystem)?;
  if on != filesystem {
    return Err(
      mogh_error::Error::from(anyhow!(
        "Node '{name}' moved to another filesystem concurrently, try again"
      ))
      .status_code(StatusCode::CONFLICT),
    );
  }
  let current = match node_key {
    Some(key) => Some(key),
    None => sqlx::query_scalar(
      "SELECT encryption_key FROM filesystems WHERE id = $1",
    )
    .bind(filesystem)
    .fetch_optional(&mut *tx)
    .await
    .context("Failed to query database for filesystem")?
    .flatten(),
  };
  if current != Some(id_uuid(&encryption_key)?) {
    return Err(
      mogh_error::Error::from(anyhow!(
        "Node '{name}' changed encryption key concurrently, try again"
      ))
      .status_code(StatusCode::CONFLICT),
    );
  }
  let node =
    update_node_data_on(&mut *tx, id, encryption_key, data, size)
      .await?;
  if let Some(checkpoint) = checkpoint {
    super::checkpoint::create_checkpoint_on(&mut *tx, checkpoint)
      .await?;
  }
  tx.commit()
    .await
    .context("Failed to commit node data update")?;
  Ok(node)
}

/// Writes a node's new data envelope, with `size` the byte length
/// of the plaintext it wraps (every caller encrypts the plaintext
/// itself, so it measures it there). Takes the executor so callers
/// can pair the update with the checkpoint insert in one
/// transaction ([update_node_data_checkpointed]).
pub async fn update_node_data_on<'e>(
  executor: impl sqlx::Executor<'e, Database = sqlx::Postgres>,
  id: NodeId,
  encryption_key: EncryptionKeyId,
  data: EncryptedData,
  size: u64,
) -> mogh_error::Result<NodeRecord> {
  node_data_update(&encryption_key, data, size, None)?
    .fetch_updated(id_uuid(&id)?, executor)
    .await
    .context("Failed to update Node on database")?
    .as_ref()
    .map(node_record)
    .context("Failed to update Node on database: No update result")
    .status_code(StatusCode::NOT_FOUND)?
}

/// [update_node_data_on] guarded on the envelope it replaces: the
/// write lands only while the row still holds the wrapped DEK
/// `expected_data_key` the caller read (the key rotations read,
/// re-encrypt and write back outside any transaction). Returns
/// whether it landed; false means the row was written (or
/// removed) in between and the caller's envelope is stale. The
/// re-wrapped plaintext is unchanged, so `size` is not touched.
pub async fn update_node_data_if(
  id: &NodeId,
  encryption_key: &EncryptionKeyId,
  data: EncryptedData,
  expected_data_key: &str,
) -> mogh_error::Result<bool> {
  Ok(
    encrypted_data_update("nodes", id_uuid(encryption_key)?, data)
      .fetch_updated_if(
        id_uuid(id)?,
        "data_key",
        expected_data_key.to_string(),
        pool(),
      )
      .await
      .context("Failed to update Node on database")?
      .is_some(),
  )
}

/// # Node tree lock order
///
/// Every node write takes its locks in this order, each step only
/// when the write needs it:
///
/// 1. The tree locks of the filesystems it changes the shape of
///    ([lock_trees]), ascending key, before any row lock.
/// 2. The destination filesystem row, then the destination folder
///    row, FOR SHARE ([lock_destination]). Creates start here.
/// 3. The node(s) it acts on: FOR UPDATE for a cross filesystem
///    move (which rewrites the key `(filesystem, inode)`), FOR NO
///    KEY UPDATE otherwise, several in id order ([lock_nodes]); a
///    restore takes its node FOR UPDATE.
/// 4. Their subtrees, top down, a layer at a time, each layer in id
///    order ([collect_subtree_layers]).
/// 5. The target filesystem's inode counter ([allocate_inode]).
///
/// The tree lock is a transaction scoped advisory lock per
/// filesystem, held until commit by every write that changes which
/// folder a node hangs under or removes nodes from the active tree:
/// a reparent (MoveNode, UpdateNode `parent`, DeleteNode
/// `move_children`), a cross filesystem move (on both
/// filesystems), and every archive / purge (DeleteNode,
/// BatchDeleteNodes, the source sync's archives). Creates, renames,
/// data writes and restores do not take it: they never make a
/// cycle (a restore only re-parents its root to the filesystem
/// root) and their row locks order them against the rest.
///
/// It is what makes a reparent's cycle check
/// ([ensure_no_reparent_cycle]) sound: no other write changes a
/// parent on the filesystem until commit, and the check (a fresh
/// snapshot under READ COMMITTED, taken after the lock) sees every
/// earlier holder's commit. Row locks on the destination's ancestry
/// could not do this: that chain is only known from a read taken
/// before its lock, so any write re-parenting a chain member in
/// between left the new ancestors unlocked (three or more
/// concurrent moves could commit a cycle), and a folder moving to
/// another filesystem still matched the chain (orphaning the moved
/// node under an inode that no longer exists there).
///
/// Archives take it for the order: on one filesystem they no
/// longer interleave with a reparent at all, so a batch archive
/// (roots in id order) cannot deadlock with a reparent (destination
/// before node), whichever rows the two share.
///
/// Its key is the (int4, int4) form: a class for node trees, then
/// the filesystem id folded to 32 bits. That key space is separate
/// from the single bigint one Core's other advisory locks use (the
/// super admin guard, the key chain trigger, sqlx's migration lock),
/// so it cannot collide with them; two filesystems folding to the
/// same key only share a lock.
pub(crate) async fn lock_trees(
  tx: &mut Transaction<'_, Postgres>,
  filesystems: impl IntoIterator<Item = Uuid>,
) -> mogh_error::Result<()> {
  let mut keys = filesystems
    .into_iter()
    .map(tree_lock_key)
    .collect::<Vec<_>>();
  keys.sort_unstable();
  keys.dedup();
  for key in keys {
    sqlx::query("SELECT pg_advisory_xact_lock($1, $2)")
      .bind(TREE_LOCK_CLASS)
      .bind(key)
      .execute(&mut **tx)
      .await
      .context("Failed to lock filesystem tree")?;
  }
  Ok(())
}

/// 'Node' in ASCII: the first key of every [lock_trees] lock.
const TREE_LOCK_CLASS: i32 = 0x4E6F_6465;

/// The filesystem id folded to the second key of its [lock_trees]
/// lock.
fn tree_lock_key(filesystem: Uuid) -> i32 {
  let id = filesystem.as_u128();
  ((id ^ (id >> 32) ^ (id >> 64) ^ (id >> 96)) as u32) as i32
}

/// The destination of a reparent (or the parent of a new node)
/// must be an active folder on an active target filesystem. Inode
/// 1 is the root, which has no row and is always valid — but even
/// then the filesystem itself must exist and not be archived, or
/// the write would land somewhere no listing serves.
///
/// Runs inside the caller's write transaction, with both rows
/// locked FOR SHARE: an archive running concurrently (a filesystem
/// delete, or `archive_subtrees` on the destination folder) waits
/// for the write instead of leaving an active node under an
/// archived parent. For a create; a reparent (holding the tree lock
/// first, see [lock_trees]) calls [lock_destination] itself.
async fn ensure_active_folder_destination(
  tx: &mut Transaction<'_, Postgres>,
  filesystem: Uuid,
  new_parent: i64,
) -> mogh_error::Result<()> {
  lock_destination(tx, filesystem, new_parent).await?.ensure()
}

/// A reparent / create destination as found under its locks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Destination {
  /// An active folder (or the root) on an active filesystem.
  Active,
  /// The filesystem is gone or archived (404).
  FilesystemMissing,
  /// No node with the inode on the filesystem (404).
  FolderMissing,
  /// The inode is a file (400).
  File,
  /// The folder is archived (400).
  Archived,
}

impl Destination {
  fn ensure(self) -> mogh_error::Result<()> {
    let (message, status) = match self {
      Destination::Active => return Ok(()),
      Destination::FilesystemMissing => (
        "Destination filesystem not found (or archived)",
        StatusCode::NOT_FOUND,
      ),
      Destination::FolderMissing => (
        "Move destination folder not found on filesystem",
        StatusCode::NOT_FOUND,
      ),
      Destination::File => (
        "Move destination is a file, not a folder",
        StatusCode::BAD_REQUEST,
      ),
      Destination::Archived => (
        "Move destination folder is archived",
        StatusCode::BAD_REQUEST,
      ),
    };
    Err(mogh_error::Error::from(anyhow!(message)).status_code(status))
  }
}

/// See [ensure_active_folder_destination]. The state is handed
/// back rather than checked, so a caller that branches on its node
/// first (a delete purging an archived folder ignores
/// `move_children`, an update re-sending the node's own parent is
/// no move) can take the locks in order and still skip the check:
/// see [Destination::ensure].
///
/// The folder is matched by `(filesystem, inode)` on the locked row
/// itself: when the lock waits on a write that moves the folder
/// (to another filesystem, onto a fresh inode), Postgres re-checks
/// those quals on the committed row, and the folder is then
/// missing (404) rather than a destination that no longer exists.
async fn lock_destination(
  tx: &mut Transaction<'_, Postgres>,
  filesystem: Uuid,
  new_parent: i64,
) -> mogh_error::Result<Destination> {
  let active: Option<Uuid> = sqlx::query_scalar(
    "SELECT id FROM filesystems
     WHERE id = $1 AND archived IS NULL
     FOR SHARE",
  )
  .bind(filesystem)
  .fetch_optional(&mut **tx)
  .await
  .context("Failed to query database for destination filesystem")?;
  if active.is_none() {
    return Ok(Destination::FilesystemMissing);
  }
  if new_parent == 1 {
    return Ok(Destination::Active);
  }
  let dest: Option<(String, bool)> = sqlx::query_as(
    "SELECT kind, archived IS NOT NULL FROM nodes
     WHERE filesystem = $1 AND inode = $2
     FOR SHARE",
  )
  .bind(filesystem)
  .bind(new_parent)
  .fetch_optional(&mut **tx)
  .await
  .context("Failed to query database for move destination")?;
  Ok(match dest {
    None => Destination::FolderMissing,
    Some((kind, _)) if kind != "Folder" => Destination::File,
    Some((_, true)) => Destination::Archived,
    Some((_, false)) => Destination::Active,
  })
}

/// A node the caller authorized a write on `filesystem` for (its
/// own read of the node, before the write's transaction) was found
/// on another one under its lock: it moved in between. A conflict
/// (409, retry), not a write on a filesystem the client may not
/// hold, or one the managed-filesystem rule was not checked on.
fn ensure_still_on(
  name: &str,
  on: &FilesystemId,
  filesystem: Uuid,
) -> mogh_error::Result<()> {
  if id_uuid(on)? != filesystem {
    return Err(
      mogh_error::Error::from(anyhow!(
        "Node '{name}' moved to another filesystem concurrently, try again"
      ))
      .status_code(StatusCode::CONFLICT),
    );
  }
  Ok(())
}

/// The node a reparent / update acts on, read under its lock in
/// the caller's transaction (after the destination's, see
/// [lock_trees]), never from a read taken before it: a concurrent
/// move is waited for, and the write then decides on where the
/// node is now. `filesystem` is the one the caller authorized the
/// write on (its own read of the node): a node moved to another
/// filesystem since is a conflict (409, retry, see
/// [ensure_still_on]), not a write on a filesystem the client may
/// not hold, with a destination inode that was meant for the other
/// one.
///
/// `key_update` takes FOR UPDATE, for a cross filesystem move
/// (which rewrites the key `(filesystem, inode)`); otherwise FOR
/// NO KEY UPDATE, like an archive ([lock_nodes]).
async fn lock_node_on(
  tx: &mut Transaction<'_, Postgres>,
  id: Uuid,
  filesystem: Uuid,
  key_update: bool,
) -> mogh_error::Result<NodeListItem> {
  let lock = if key_update {
    "FOR UPDATE"
  } else {
    "FOR NO KEY UPDATE"
  };
  let node = query_dyn(format!(
    "SELECT {NODE_LIST_COLS} FROM nodes WHERE id = $1 {lock}"
  ))
  .bind(id)
  .fetch_optional(&mut **tx)
  .await
  .context("Failed to query database for node")?
  .as_ref()
  .map(node_list_item)
  .context("No node found with given ID")
  .status_code(StatusCode::NOT_FOUND)??;
  ensure_still_on(&node.name, &node.filesystem, filesystem)?;
  Ok(node)
}

/// An archived node stays where it was archived until it is
/// restored (which re-validates its parent): moving it would park
/// it under a folder it was never in, or, raced against the
/// archive, silently apply the move to the node just archived.
fn ensure_not_archived(
  node: &NodeListItem,
) -> mogh_error::Result<()> {
  if node.archived.is_some() {
    return Err(
      mogh_error::Error::from(anyhow!(
        "Node '{}' is archived: restore it before moving it",
        node.name
      ))
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// Reparenting a folder under itself or one of its own descendants
/// would detach the subtree from the root as an unreachable cycle
/// (and send the cross filesystem re-home walk into a loop).
///
/// The caller holds the filesystem's tree lock ([lock_trees]): the
/// ancestry read here then stays the ancestry until commit.
async fn ensure_no_reparent_cycle(
  tx: &mut Transaction<'_, Postgres>,
  filesystem: sqlx::types::Uuid,
  folder_inode: i64,
  new_parent: i64,
) -> mogh_error::Result<()> {
  if new_parent == 1 {
    return Ok(());
  }
  let cycle: bool = sqlx::query_scalar(
    "WITH RECURSIVE ancestors AS (
       SELECT inode, parent FROM nodes
       WHERE filesystem = $1 AND inode = $2
       UNION ALL
       SELECT n.inode, n.parent FROM nodes n
       JOIN ancestors a
         ON n.filesystem = $1 AND n.inode = a.parent
       WHERE a.parent > 1 AND a.inode <> a.parent
     )
     SELECT EXISTS(SELECT 1 FROM ancestors WHERE inode = $3)",
  )
  .bind(filesystem)
  .bind(new_parent)
  .bind(folder_inode)
  .fetch_one(&mut **tx)
  .await
  .context("Failed to check move destination ancestry")?;
  if cycle {
    return Err(
      mogh_error::Error::from(anyhow!(
        "Cannot move a folder into itself or its own subtree"
      ))
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// Moves a node under `body.parent` (the root when unset) of
/// `body.filesystem` (the node's own when unset or equal: a plain
/// reparent keeping every inode in the subtree, and any links to
/// them, stable). `source` is the filesystem the caller authorized
/// the move on (see [lock_node_on]).
///
/// Everything the move decides on is read under its lock, in the
/// move's transaction, in the order the tree's other writers take
/// them (see [lock_trees]): the tree locks of both filesystems,
/// the destination, then the node, then (across filesystems) its
/// subtree top down. A concurrent archive of the node, its folder
/// or the destination, or another move of any of them, is waited
/// for and then seen: an archived node is refused (400), a node
/// moved to another filesystem meanwhile is a conflict (409), a
/// destination moved away is missing (404), a destination now
/// inside the node's subtree is a cycle (400), and a child moved
/// out of (or into) the subtree meanwhile is left behind (or taken
/// along). From the read taken before the transaction, a same
/// filesystem reparent of a node another move had just taken
/// across filesystems wrote the destination inode of the old
/// filesystem onto the node in the new one, orphaning it, and an
/// archived node was moved as if active.
pub async fn move_node(
  body: MoveNode,
  source: &FilesystemId,
) -> mogh_error::Result<NodeRecord> {
  let new_parent = body.parent.unwrap_or(1) as i64;
  let id = id_uuid(&body.id)?;
  let source = id_uuid(source)?;

  // Normalize: a target filesystem equal to the node's own is a
  // simple reparent.
  let cross_fs = body
    .filesystem
    .as_ref()
    .map(id_uuid)
    .transpose()?
    .filter(|target| *target != source);
  let dest_fs = cross_fs.unwrap_or(source);

  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;

  lock_trees(&mut tx, [source, dest_fs]).await?;
  ensure_active_folder_destination(&mut tx, dest_fs, new_parent)
    .await?;
  let node =
    lock_node_on(&mut tx, id, source, cross_fs.is_some()).await?;
  ensure_not_archived(&node)?;

  // Simple reparent within the same filesystem.
  let Some(filesystem) = cross_fs else {
    if matches!(node.kind, NodeKind::Folder) {
      ensure_no_reparent_cycle(
        &mut tx,
        source,
        node.inode as i64,
        new_parent,
      )
      .await?;
    }
    let moved = sqlx::query(
      "UPDATE nodes SET parent = $1 WHERE id = $2 RETURNING *",
    )
    .bind(new_parent)
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .context("Failed to move node")?;
    let moved = node_record(&moved)?;
    tx.commit()
      .await
      .context("Failed to commit node move transaction")?;
    return Ok(moved);
  };

  // Move into a different filesystem: the node and all of its
  // descendants (archived ones included) get fresh inodes in the
  // target filesystem, allocated within the same transaction.
  // The subtree is locked top down before anything is rewritten
  // (see [collect_subtree_layers]), each layer read under the
  // locks of the one above.
  let layers =
    collect_subtree_layers(&mut tx, vec![node], "FOR UPDATE").await?;

  // Source inode -> the inode it gets in the target filesystem.
  let mut rehomed = std::collections::HashMap::new();
  let mut moved = None;
  for layer in layers {
    for node in layer {
      let parent = match &moved {
        // The moved node itself.
        None => new_parent,
        Some(_) => *rehomed
          .get(&node.parent)
          .context("Move walk missed a parent folder")?,
      };
      // Allocating inside the transaction locks the target
      // filesystem's counter row, so concurrent creates cannot
      // race the move's inode allocations.
      let inode = allocate_inode(filesystem, &mut *tx).await?;
      let row = sqlx::query(
        "UPDATE nodes
         SET filesystem = $1, parent = $2, inode = $3
         WHERE id = $4 RETURNING *",
      )
      .bind(filesystem)
      .bind(parent)
      .bind(inode)
      .bind(id_uuid(&node.id)?)
      .fetch_one(&mut *tx)
      .await
      .context("Failed to move node")?;
      rehomed.insert(node.inode, inode);
      if moved.is_none() {
        moved = Some(node_record(&row)?);
      }
    }
  }

  tx.commit()
    .await
    .context("Failed to commit node move transaction")?;

  moved
    .context("No node found with given ID")
    .status_code(StatusCode::NOT_FOUND)
}

/// Archive-before-delete: an already archived node is deleted for
/// real (with its whole subtree), an active one is archived
/// (folders take their whole subtree along, unless `move_children`
/// relocates the children first).
///
/// `filesystem` is the one the caller authorized the delete on
/// (its read of the node, before this transaction): the delete
/// holds its tree lock ([lock_trees]), reads the node under its
/// lock, and refuses (409, retry) a node that moved to another
/// filesystem in between, whose permissions and managed-filesystem
/// rule the caller never checked.
pub async fn delete_node(
  id: NodeId,
  filesystem: &FilesystemId,
  move_children: Option<u64>,
) -> mogh_error::Result<Vec<NodeRecord>> {
  let id = id_uuid(&id)?;
  let filesystem = id_uuid(filesystem)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;
  lock_trees(&mut tx, [filesystem]).await?;
  // Relocating a folder's children is a reparent: its destination
  // is locked before the folder, in the order a move takes them.
  // Only checked below: an archived folder is purged, a file
  // archived, `move_children` ignored for both.
  let relocation = match move_children {
    Some(parent) => Some((
      parent as i64,
      lock_destination(&mut tx, filesystem, parent as i64).await?,
    )),
    None => None,
  };
  // Read under its lock, see [lock_nodes].
  let node = lock_nodes(&mut tx, vec![id])
    .await?
    .pop()
    .context("No node found with given ID")
    .status_code(StatusCode::NOT_FOUND)?;
  ensure_still_on(&node.name, &node.filesystem, filesystem)?;

  if node.archived.is_some() {
    // Second delete: remove the archived subtree for real.
    let mut deleted = Vec::new();
    delete_subtrees(&mut tx, vec![node], &mut deleted).await?;
    tx.commit()
      .await
      .context("Failed to commit node delete transaction")?;
    return Ok(deleted);
  }

  if matches!(node.kind, NodeKind::Folder) {
    if let Some((parent, destination)) = relocation {
      // The relocation target gets the same validation as a move:
      // an unchecked parent write can cycle or orphan the children.
      // The cycle check also rejects a destination inside the
      // subtree being archived (including the node itself).
      destination.ensure()?;
      ensure_no_reparent_cycle(
        &mut tx,
        filesystem,
        node.inode as i64,
        parent,
      )
      .await?;
      // Moves children of this node to the new parent
      sqlx::query(
        "UPDATE nodes SET parent = $1
         WHERE filesystem = $2 AND parent = $3",
      )
      .bind(parent)
      .bind(filesystem)
      .bind(node.inode as i64)
      .execute(&mut *tx)
      .await
      .context("Failed to move children nodes to new parent")?;
    } else {
      // Archive the whole subtree
      let mut archived = Vec::new();
      archive_subtrees(&mut tx, vec![node], &mut archived).await?;
      tx.commit()
        .await
        .context("Failed to commit node archive transaction")?;
      return Ok(archived);
    }
  }

  // Node is either file, or move_children is passed.
  // In either case, only one archived node.
  let archived = sqlx::query(
    "UPDATE nodes SET archived = now() WHERE id = $1 RETURNING *",
  )
  .bind(id_uuid(&node.id)?)
  .fetch_optional(&mut *tx)
  .await
  .context("Failed to archive node")?
  .as_ref()
  .map(node_record)
  .context("No node matching given ID")
  .status_code(StatusCode::NOT_FOUND)??;

  tx.commit()
    .await
    .context("Failed to commit node archive transaction")?;

  Ok(vec![archived])
}

/// See [delete_node]: already archived nodes are deleted for real,
/// active nodes are archived, each with their whole subtree. Each
/// node comes with the filesystem the caller authorized its delete
/// on: the tree locks of all of them are taken first, and a node
/// found on another one under its lock fails the batch (409,
/// retry).
pub async fn batch_delete_nodes(
  nodes: Vec<(NodeId, FilesystemId)>,
) -> mogh_error::Result<Vec<NodeRecord>> {
  if nodes.is_empty() {
    return Ok(Vec::new());
  }

  let authorized = nodes
    .iter()
    .map(|(id, filesystem)| Ok((id_uuid(id)?, id_uuid(filesystem)?)))
    .collect::<mogh_error::Result<std::collections::HashMap<_, _>>>(
    )?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;
  lock_trees(&mut tx, authorized.values().copied()).await?;

  // Read under their locks, see [lock_nodes].
  let nodes =
    lock_nodes(&mut tx, authorized.keys().copied().collect()).await?;
  for node in &nodes {
    let filesystem = authorized
      .get(&id_uuid(&node.id)?)
      .context("Locked a node the batch did not name")?;
    ensure_still_on(&node.name, &node.filesystem, *filesystem)?;
  }

  let (purge, archive): (Vec<_>, Vec<_>) =
    nodes.into_iter().partition(|node| node.archived.is_some());

  let mut affected = Vec::new();
  delete_subtrees(&mut tx, purge, &mut affected).await?;
  archive_subtrees(&mut tx, archive, &mut affected).await?;

  tx.commit()
    .await
    .context("Failed to commit node delete transaction")?;

  // A root inside another root's subtree (an overlapping
  // selection) is walked twice: listed once.
  let mut seen = std::collections::HashSet::new();
  affected.retain(|node| seen.insert(node.id.0.clone()));
  Ok(affected)
}

/// The nodes, locked FOR NO KEY UPDATE (in id order, so two
/// deletes over the same rows do not deadlock on their order) in
/// the caller's transaction, as they are under the lock. A delete
/// reads the roots it archives / purges here rather than before its
/// transaction: a write holding a root (a move, which rewrites a
/// cross-filesystem node's `(filesystem, inode)` and re-homes its
/// children) is waited for, and the delete then branches on the
/// root's archived state and walks its subtree from where it is
/// now. From a read taken before the lock, a root moved in between
/// was archived at its new place while the walk looked for its
/// children at the old one, leaving them active under the archived
/// folder (and a later purge of the folder deleted them). Missing
/// ids are left out.
async fn lock_nodes(
  tx: &mut Transaction<'_, Postgres>,
  ids: Vec<Uuid>,
) -> mogh_error::Result<Vec<NodeListItem>> {
  query_dyn(format!(
    "SELECT {NODE_LIST_COLS} FROM nodes WHERE id = ANY($1)
     ORDER BY id
     FOR NO KEY UPDATE"
  ))
  .bind(ids)
  .fetch_all(&mut **tx)
  .await
  .context("Failed to lock nodes")?
  .iter()
  .map(node_list_item)
  .collect()
}

/// The given nodes and all their descendants (archived or not),
/// collected top-down as layers, within the caller's transaction.
/// `nodes` must come from [lock_nodes] (or [lock_node_on]) in the
/// same transaction: they are layer 0 as they are, so their
/// `(filesystem, inode)` has to be the locked, current one.
///
/// Every collected row is locked with `lock`: FOR NO KEY UPDATE
/// for an archive / purge, FOR UPDATE for a cross filesystem move,
/// which rewrites their `(filesystem, inode)` (the roots by the
/// caller, then each layer before its children are read),
/// which conflicts with the FOR SHARE a create or move takes on its
/// destination folder ([ensure_active_folder_destination]). A child
/// write already holding its folder is waited for, and its node is
/// then seen by the next layer's read (a fresh snapshot under READ
/// COMMITTED); a later one waits for this transaction, and finds
/// the folder archived / gone. Without the locks a child created
/// mid-archive stayed active under an archived folder, and a later
/// purge deleted it with the folder. A child moved out of a
/// collected folder by a write holding it is left out once that
/// commits (the lock re-checks the row's parent), one moved in is
/// seen. Locked in id order, so two walks over the same rows do
/// not deadlock on their order.
async fn collect_subtree_layers(
  tx: &mut Transaction<'_, Postgres>,
  nodes: Vec<NodeListItem>,
  lock: &str,
) -> mogh_error::Result<Vec<Vec<NodeListItem>>> {
  let mut layers: Vec<Vec<NodeListItem>> = vec![nodes];

  loop {
    let folder_inodes = layers
      .last()
      .unwrap()
      .iter()
      .filter(|node| matches!(node.kind, NodeKind::Folder))
      .map(|node| Ok((id_uuid(&node.filesystem)?, node.inode as i64)))
      .collect::<mogh_error::Result<Vec<_>>>()?;
    if folder_inodes.is_empty() {
      break;
    }

    let mut query = QueryBuilder::<Postgres>::new(format!(
      "SELECT {NODE_LIST_COLS} FROM nodes WHERE (filesystem, parent) IN "
    ));
    query.push_tuples(folder_inodes, |mut b, (filesystem, inode)| {
      b.push_bind(filesystem).push_bind(inode);
    });
    query.push(" ORDER BY id ").push(lock);
    let children = query
      .build()
      .fetch_all(&mut **tx)
      .await
      .context("Failed to select children nodes")?
      .iter()
      .map(node_list_item)
      .collect::<mogh_error::Result<Vec<_>>>()?;

    if children.is_empty() {
      break;
    }
    layers.push(children);
  }

  Ok(layers)
}

/// Deletes the given nodes and all their descendants.
///
/// Layers are collected top-down, then deleted bottom-up so parents
/// are never deleted before their children (no dangling children at
/// any point), all within the caller's transaction.
async fn delete_subtrees(
  tx: &mut Transaction<'_, Postgres>,
  nodes: Vec<NodeListItem>,
  deleted: &mut Vec<NodeRecord>,
) -> mogh_error::Result<()> {
  if nodes.is_empty() {
    return Ok(());
  }

  let layers =
    collect_subtree_layers(tx, nodes, "FOR NO KEY UPDATE").await?;

  // Delete deepest layers first.
  for layer in layers.into_iter().rev() {
    let ids = layer
      .iter()
      .map(|node| id_uuid(&node.id))
      .collect::<mogh_error::Result<Vec<_>>>()?;
    let more =
      sqlx::query("DELETE FROM nodes WHERE id = ANY($1) RETURNING *")
        .bind(ids)
        .fetch_all(&mut **tx)
        .await
        .context("Failed to delete nodes")?
        .iter()
        .map(node_record)
        .collect::<mogh_error::Result<Vec<_>>>()?;
    deleted.extend(more);
  }

  Ok(())
}

/// Archives the given nodes and all their descendants (already
/// archived descendants get re-stamped, merging them into this
/// archive entry), within the caller's transaction.
async fn archive_subtrees(
  tx: &mut Transaction<'_, Postgres>,
  nodes: Vec<NodeListItem>,
  archived: &mut Vec<NodeRecord>,
) -> mogh_error::Result<()> {
  if nodes.is_empty() {
    return Ok(());
  }

  let layers =
    collect_subtree_layers(tx, nodes, "FOR NO KEY UPDATE").await?;
  let now = chrono::Utc::now();

  for layer in layers {
    let ids = layer
      .iter()
      .map(|node| id_uuid(&node.id))
      .collect::<mogh_error::Result<Vec<_>>>()?;
    let more = sqlx::query(
      "UPDATE nodes SET archived = $2
       WHERE id = ANY($1) RETURNING *",
    )
    .bind(ids)
    .bind(now)
    .fetch_all(&mut **tx)
    .await
    .context("Failed to archive nodes")?
    .iter()
    .map(node_record)
    .collect::<mogh_error::Result<Vec<_>>>()?;
    archived.extend(more);
  }

  Ok(())
}

/// The roots of archived subtrees (archived nodes whose parent is
/// not itself archived) across active filesystems, optionally only
/// the given filesystems (permission narrowing for non admin
/// clients). Nodes on archived filesystems are not listed; the
/// filesystem itself is in the filesystem archive.
pub async fn list_archived_nodes(
  filesystems: Option<Vec<FilesystemId>>,
  terms: &[String],
  page: Page,
) -> mogh_error::Result<Vec<ArchivedNodeListItem>> {
  let filesystems =
    filesystems.as_deref().map(ids_uuid).transpose()?;
  let (limit, offset) = page.binds();
  let terms_sql = terms_clause("r.name", 4, terms);
  let cols = NODE_LIST_COLS
    .split(", ")
    .map(|col| format!("r.{}", col.trim()))
    .collect::<Vec<_>>()
    .join(", ");
  // Each root comes with counts of the archived descendants that
  // would restore / delete along with it, walked with a recursive
  // CTE (roots and descendants are disjoint by construction: a
  // root's parent is not archived, a descendant's parent is).
  bind_terms(
    query_dyn(format!(
      "WITH RECURSIVE roots AS (
       SELECT n.*, f.name AS filesystem_name FROM nodes n
       JOIN filesystems f ON f.id = n.filesystem
       WHERE n.archived IS NOT NULL
         AND f.archived IS NULL
         AND ($1::uuid[] IS NULL OR n.filesystem = ANY($1))
         AND NOT EXISTS (
           SELECT 1 FROM nodes p
           WHERE p.filesystem = n.filesystem
             AND p.inode = n.parent
             AND p.archived IS NOT NULL)
     ),
     descendants AS (
       SELECT r.id AS root_id, c.filesystem, c.inode, c.kind
       FROM roots r
       JOIN nodes c
         ON c.filesystem = r.filesystem AND c.parent = r.inode
       WHERE c.archived IS NOT NULL
       UNION ALL
       SELECT d.root_id, c.filesystem, c.inode, c.kind
       FROM descendants d
       JOIN nodes c
         ON c.filesystem = d.filesystem AND c.parent = d.inode
       WHERE c.archived IS NOT NULL
     ),
     counts AS (
       SELECT root_id,
         COUNT(*) FILTER (WHERE kind = 'Folder') AS folders,
         COUNT(*) FILTER (WHERE kind = 'File') AS files
       FROM descendants
       GROUP BY root_id
     )
     SELECT {cols},
       r.filesystem_name,
       p.name AS parent_name,
       COALESCE(c.folders, 0) AS folders,
       COALESCE(c.files, 0) AS files
     FROM roots r
     LEFT JOIN counts c ON c.root_id = r.id
     LEFT JOIN nodes p
       ON p.filesystem = r.filesystem AND p.inode = r.parent
     WHERE TRUE{terms_sql}
     ORDER BY r.archived DESC, LOWER(r.name), r.name, r.id
     LIMIT NULLIF($2, 0) OFFSET $3"
    ))
    .bind(filesystems)
    .bind(limit)
    .bind(offset),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query database for archived nodes")?
  .iter()
  .map(archived_node_list_item)
  .collect()
}

/// Restore an archived node along with all its archived
/// descendants. If the parent folder no longer exists (or is itself
/// archived), the node is restored to the filesystem root. Restored
/// nodes colliding with an active sibling's name are renamed with a
/// ` (restored)` suffix (before the file extension).
///
/// `filesystem` is the one the caller authorized the restore on
/// (its read of the node): a node found on another one under its
/// lock moved in between (a cross filesystem move takes archived
/// descendants along), and is refused (409, retry).
pub async fn restore_node(
  id: NodeId,
  filesystem: &FilesystemId,
) -> mogh_error::Result<Vec<NodeRecord>> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin node restore transaction")?;
  let restored = restore_node_on(&mut tx, id, filesystem).await?;
  tx.commit()
    .await
    .context("Failed to commit node restore transaction")?;
  Ok(restored)
}

/// [restore_node] on a caller-owned transaction — nothing commits
/// here. Refused (409) before anything is written while the node,
/// an archived descendant or one of their checkpoints is on an
/// archived encryption key (see
/// [ensure_restored_keys_active](super::encryption_key::ensure_restored_keys_active)).
/// The batch restore runs every id on one transaction so a
/// failure rolls back the whole batch; an id inside an earlier
/// id's subtree sees that restore (same transaction), which the
/// batch handler tracks to skip it.
pub async fn restore_node_on(
  tx: &mut Transaction<'_, Postgres>,
  id: NodeId,
  filesystem: &FilesystemId,
) -> mogh_error::Result<Vec<NodeRecord>> {
  let node =
    sqlx::query("SELECT * FROM nodes WHERE id = $1 FOR UPDATE")
      .bind(id_uuid(&id)?)
      .fetch_optional(&mut **tx)
      .await
      .context("Failed to query database for node")?
      .as_ref()
      .map(node_record)
      .context("No node found with given ID")
      .status_code(StatusCode::NOT_FOUND)??;
  let filesystem = id_uuid(filesystem)?;
  ensure_still_on(&node.name, &node.filesystem, filesystem)?;
  if node.archived.is_none() {
    return Err(
      mogh_error::Error::from(anyhow!("Node is not archived"))
        .status_code(StatusCode::BAD_REQUEST),
    );
  }

  // The parent must still exist as an active node (or be the root
  // inode), else the node is restored to the filesystem root.
  let mut parent = node.parent as i64;
  if parent != 1 {
    let exists: bool = sqlx::query_scalar(
      "SELECT EXISTS(SELECT 1 FROM nodes
       WHERE filesystem = $1 AND inode = $2 AND archived IS NULL)",
    )
    .bind(filesystem)
    .bind(parent)
    .fetch_one(&mut **tx)
    .await
    .context("Failed to check for parent node")?;
    if !exists {
      parent = 1;
    }
  }

  // Everything this restore brings back (the node and its
  // archived descendants, the walk below) must be on active
  // encryption keys, checkpoints included: checked before
  // anything is written (409 otherwise).
  let subtree = sqlx::query_scalar::<_, Uuid>(
    "WITH RECURSIVE subtree AS (
       SELECT id, inode FROM nodes WHERE id = $1
       UNION
       SELECT n.id, n.inode FROM nodes n
       JOIN subtree s ON n.filesystem = $2 AND n.parent = s.inode
       WHERE n.archived IS NOT NULL
     )
     SELECT id FROM subtree",
  )
  .bind(id_uuid(&node.id)?)
  .bind(filesystem)
  .fetch_all(&mut **tx)
  .await
  .context("Failed to query the archived subtree to restore")?;
  super::encryption_key::ensure_restored_keys_active(
    tx,
    "nodes",
    &subtree,
    Some("node_id"),
  )
  .await?;

  let root =
    restore_one(tx, filesystem, parent, &node.id, &node.name).await?;

  // Restore all archived descendants, keeping their linkage.
  let mut restored = vec![root];
  let mut queue = vec![node.inode as i64];
  while let Some(parent_inode) = queue.pop() {
    let children = sqlx::query(
      "SELECT * FROM nodes
       WHERE filesystem = $1 AND parent = $2
         AND archived IS NOT NULL",
    )
    .bind(filesystem)
    .bind(parent_inode)
    .fetch_all(&mut **tx)
    .await
    .context("Failed to query database for children nodes")?
    .iter()
    .map(node_record)
    .collect::<mogh_error::Result<Vec<_>>>()?;
    for child in children {
      let child = restore_one(
        tx,
        filesystem,
        child.parent as i64,
        &child.id,
        &child.name,
      )
      .await?;
      queue.push(child.inode as i64);
      restored.push(child);
    }
  }

  Ok(restored)
}

/// Un-archives a single node under the given parent, renaming it if
/// an active sibling took the name in the meantime.
///
/// Only the restore's root is locked up front; a descendant the
/// walk listed can be purged (DeleteNode / BatchDeleteNodes on its
/// id) by a transaction committing before this UPDATE lands. The
/// UPDATE then matches no row, a lost race like the others here:
/// 409 (retry, the purged node is no longer walked), never a 500.
async fn restore_one(
  tx: &mut Transaction<'_, Postgres>,
  filesystem: Uuid,
  parent: i64,
  id: &NodeId,
  name: &str,
) -> mogh_error::Result<NodeRecord> {
  let free_name = free_restored_name(
    tx,
    "nodes",
    " AND filesystem = $2 AND parent = $3",
    |query| query.bind(filesystem).bind(parent),
    name,
  )
  .await?;

  sqlx::query(
    "UPDATE nodes SET archived = NULL, parent = $2, name = $3
     WHERE id = $1 RETURNING *",
  )
  .bind(id_uuid(id)?)
  .bind(parent)
  .bind(&free_name)
  .fetch_optional(&mut **tx)
  .await
  .context("Failed to restore node")?
  .as_ref()
  .map(node_record)
  .with_context(|| {
    format!("Node '{name}' was deleted concurrently, retry")
  })
  .status_code(StatusCode::CONFLICT)?
}
