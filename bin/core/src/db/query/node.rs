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

pub async fn update_node(
  body: UpdateNode,
  node: &NodeListItem,
) -> mogh_error::Result<NodeRecord> {
  // Reparenting through UpdateNode gets the same destination
  // validation as MoveNode, in the update's own transaction: an
  // unchecked parent write can cycle or orphan the subtree, making
  // it invisible to every root walk.
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;
  if let Some(parent) = body.parent {
    let filesystem = id_uuid(&node.filesystem)?;
    ensure_active_folder_destination(
      &mut tx,
      filesystem,
      parent as i64,
    )
    .await?;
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
    .fetch_updated(id_uuid(&body.id)?, &mut *tx)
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
     WHERE filesystem = $1 AND data_data IS NOT NULL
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
     WHERE data_data IS NOT NULL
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
/// encrypted blob contents, the git blob id it came from, and the
/// perm derived from the blob's executable bit. `size` is the
/// plaintext byte length of the contents.
pub async fn update_node_from_sync(
  id: NodeId,
  encryption_key: EncryptionKeyId,
  data: EncryptedData,
  size: u64,
  synced_oid: &str,
  perm: Option<u16>,
) -> mogh_error::Result<()> {
  let mut update = node_data_update(&encryption_key, data, size)?;
  update.set("synced_oid", synced_oid.to_string());
  update.set("perm", perm.map(|perm| perm as i32));
  update
    .fetch_updated(id_uuid(&id)?, pool())
    .await
    .context("Failed to write synced node data")?
    .context("Synced node disappeared")?;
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
) -> mogh_error::Result<UpdateBuilder> {
  let mut update =
    encrypted_data_update("nodes", id_uuid(encryption_key)?, data);
  update.set("size", size as i64);
  Ok(update)
}

/// Writes a re-wrapped data envelope (a key rotation): the
/// plaintext is unchanged, so `size` stays as it is.
pub async fn update_node_envelope(
  id: NodeId,
  encryption_key: EncryptionKeyId,
  data: EncryptedData,
) -> mogh_error::Result<NodeRecord> {
  encrypted_data_update("nodes", id_uuid(&encryption_key)?, data)
    .fetch_updated(id_uuid(&id)?, pool())
    .await
    .context("Failed to update Node on database")?
    .as_ref()
    .map(node_record)
    .context("Failed to update Node on database: No update result")
    .status_code(StatusCode::NOT_FOUND)?
}

/// [update_node_data_on] and the (optional) checkpoint insert in
/// one transaction: a failure between the two can't leave a value
/// change missing from the checkpoint version chain.
pub async fn update_node_data_checkpointed(
  id: NodeId,
  encryption_key: EncryptionKeyId,
  data: EncryptedData,
  size: u64,
  checkpoint: Option<super::checkpoint::CreateCheckpointQuery>,
) -> mogh_error::Result<NodeRecord> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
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
  node_data_update(&encryption_key, data, size)?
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
/// archived parent.
async fn ensure_active_folder_destination(
  tx: &mut Transaction<'_, Postgres>,
  filesystem: sqlx::types::Uuid,
  new_parent: i64,
) -> mogh_error::Result<()> {
  let active: Option<Uuid> = sqlx::query_scalar(
    "SELECT id FROM filesystems
     WHERE id = $1 AND archived IS NULL
     FOR SHARE",
  )
  .bind(filesystem)
  .fetch_optional(&mut **tx)
  .await
  .context("Failed to query database for destination filesystem")?;
  active
    .context("Destination filesystem not found (or archived)")
    .status_code(StatusCode::NOT_FOUND)?;
  if new_parent == 1 {
    return Ok(());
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
  let (kind, archived) = dest
    .context("Move destination folder not found on filesystem")
    .status_code(StatusCode::NOT_FOUND)?;
  if kind != "Folder" {
    return Err(
      mogh_error::Error::from(anyhow!(
        "Move destination is a file, not a folder"
      ))
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  if archived {
    return Err(
      mogh_error::Error::from(anyhow!(
        "Move destination folder is archived"
      ))
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// Reparenting a folder under itself or one of its own descendants
/// would detach the subtree from the root as an unreachable cycle
/// (and send the cross filesystem re-home walk into a loop).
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

pub async fn move_node(
  body: MoveNode,
) -> mogh_error::Result<NodeRecord> {
  let new_parent = body.parent.unwrap_or(1) as i64;

  let node = get_node_list_item(body.id.clone()).await?;
  let node_fs = id_uuid(&node.filesystem)?;

  // Normalize: a target filesystem equal to the node's own is a
  // simple reparent, keeping every inode in the subtree (and any
  // links to them) stable.
  let cross_fs = match &body.filesystem {
    Some(filesystem) => {
      let target = id_uuid(filesystem)?;
      (target != node_fs).then_some(target)
    }
    None => None,
  };
  let dest_fs = cross_fs.unwrap_or(node_fs);

  // Destination validation and the move itself share one
  // transaction, so a concurrent archive of the destination (or
  // its filesystem) cannot slip in between.
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;

  ensure_active_folder_destination(&mut tx, dest_fs, new_parent)
    .await?;

  if cross_fs.is_none() && matches!(node.kind, NodeKind::Folder) {
    ensure_no_reparent_cycle(
      &mut tx,
      node_fs,
      node.inode as i64,
      new_parent,
    )
    .await?;
  }

  // Simple reparent within the same filesystem.
  let Some(filesystem) = cross_fs else {
    let moved = sqlx::query(
      "UPDATE nodes SET parent = $1 WHERE id = $2 RETURNING *",
    )
    .bind(new_parent)
    .bind(id_uuid(&body.id)?)
    .fetch_optional(&mut *tx)
    .await
    .context("Failed to move node")?
    .as_ref()
    .map(node_record)
    .context("No node found at given id")
    .status_code(StatusCode::NOT_FOUND)??;
    tx.commit()
      .await
      .context("Failed to commit node move transaction")?;
    return Ok(moved);
  };

  // Move into a different filesystem: the node and all of its
  // descendants get fresh inodes in the target filesystem,
  // allocated within the same transaction.
  let id = id_uuid(&body.id)?;

  let orig = query_dyn(format!(
    "SELECT {NODE_LIST_COLS} FROM nodes WHERE id = $1 FOR UPDATE"
  ))
  .bind(id)
  .fetch_optional(&mut *tx)
  .await
  .context("Failed to query database for node")?
  .as_ref()
  .map(node_list_item)
  .context("No node found at given id")
  .status_code(StatusCode::NOT_FOUND)??;

  // Allocating inside the transaction locks the target
  // filesystem's counter row, so concurrent creates cannot race
  // the move's inode allocations.
  let root_inode = allocate_inode(filesystem, &mut *tx).await?;
  let root_row = sqlx::query(
    "UPDATE nodes
     SET filesystem = $1, parent = $2, inode = $3
     WHERE id = $4 RETURNING *",
  )
  .bind(filesystem)
  .bind(new_parent)
  .bind(root_inode)
  .bind(id)
  .fetch_one(&mut *tx)
  .await
  .context("Failed to move node")?;
  let moved = node_record(&root_row)?;

  // Breadth-first re-home of all descendants, keyed by their
  // pre-move (filesystem, parent inode).
  let mut queue =
    vec![(id_uuid(&orig.filesystem)?, orig.inode as i64, root_inode)];
  while let Some((old_fs, old_parent, new_parent_inode)) = queue.pop()
  {
    let children: Vec<(Uuid, i64)> = sqlx::query_as(
      "SELECT id, inode FROM nodes
       WHERE filesystem = $1 AND parent = $2",
    )
    .bind(old_fs)
    .bind(old_parent)
    .fetch_all(&mut *tx)
    .await
    .context("Failed to query database for child nodes")?;
    for (child_id, child_old_inode) in children {
      let child_inode = allocate_inode(filesystem, &mut *tx).await?;
      sqlx::query(
        "UPDATE nodes
         SET filesystem = $1, parent = $2, inode = $3
         WHERE id = $4",
      )
      .bind(filesystem)
      .bind(new_parent_inode)
      .bind(child_inode)
      .bind(child_id)
      .execute(&mut *tx)
      .await
      .context("Failed to move child node")?;
      queue.push((old_fs, child_old_inode, child_inode));
    }
  }

  tx.commit()
    .await
    .context("Failed to commit node move transaction")?;

  Ok(moved)
}

/// Archive-before-delete: an already archived node is deleted for
/// real (with its whole subtree), an active one is archived
/// (folders take their whole subtree along, unless `move_children`
/// relocates the children first).
pub async fn delete_node(
  id: NodeId,
  move_children: Option<u64>,
) -> mogh_error::Result<Vec<NodeRecord>> {
  let node = get_node_list_item(id).await?;

  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;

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
    if let Some(parent) = move_children {
      // The relocation target gets the same validation as a move:
      // an unchecked parent write can cycle or orphan the children.
      // The cycle check also rejects a destination inside the
      // subtree being archived (including the node itself).
      let filesystem = id_uuid(&node.filesystem)?;
      ensure_active_folder_destination(
        &mut tx,
        filesystem,
        parent as i64,
      )
      .await?;
      ensure_no_reparent_cycle(
        &mut tx,
        filesystem,
        node.inode as i64,
        parent as i64,
      )
      .await?;
      // Moves children of this node to the new parent
      sqlx::query(
        "UPDATE nodes SET parent = $1
         WHERE filesystem = $2 AND parent = $3",
      )
      .bind(parent as i64)
      .bind(id_uuid(&node.filesystem)?)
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
/// active nodes are archived, each with their whole subtree.
pub async fn batch_delete_nodes(
  ids: Vec<NodeId>,
) -> mogh_error::Result<Vec<NodeRecord>> {
  if ids.is_empty() {
    return Ok(Vec::new());
  }

  let ids = ids_uuid(&ids)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;

  let nodes = query_dyn(format!(
    "SELECT {NODE_LIST_COLS} FROM nodes WHERE id = ANY($1)"
  ))
  .bind(ids)
  .fetch_all(&mut *tx)
  .await
  .context("Failed to select nodes")?
  .iter()
  .map(node_list_item)
  .collect::<mogh_error::Result<Vec<_>>>()?;

  let (purge, archive): (Vec<_>, Vec<_>) =
    nodes.into_iter().partition(|node| node.archived.is_some());

  let mut affected = Vec::new();
  delete_subtrees(&mut tx, purge, &mut affected).await?;
  archive_subtrees(&mut tx, archive, &mut affected).await?;

  tx.commit()
    .await
    .context("Failed to commit node delete transaction")?;

  Ok(affected)
}

/// The given nodes and all their descendants (archived or not),
/// collected top-down as layers, within the caller's transaction.
async fn collect_subtree_layers(
  tx: &mut Transaction<'_, Postgres>,
  nodes: Vec<NodeListItem>,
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

  let layers = collect_subtree_layers(tx, nodes).await?;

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

  let layers = collect_subtree_layers(tx, nodes).await?;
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
pub async fn restore_node(
  id: NodeId,
) -> mogh_error::Result<Vec<NodeRecord>> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin node restore transaction")?;
  let restored = restore_node_on(&mut tx, id).await?;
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
  if node.archived.is_none() {
    return Err(
      mogh_error::Error::from(anyhow!("Node is not archived"))
        .status_code(StatusCode::BAD_REQUEST),
    );
  }

  let filesystem = id_uuid(&node.filesystem)?;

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
  .fetch_one(&mut **tx)
  .await
  .context("Failed to restore node")
  .map(|row| node_record(&row))?
}
