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
      NodeRecord,
    },
  },
};
use mogh_error::{
  AddStatusCode as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::{Postgres, QueryBuilder, Transaction};

use crate::db::sql::{
  id_uuid, ids_uuid, new_id, parse_id, restored_name,
};
use crate::db::{
  pool,
  row::{
    NODE_LIST_COLS, archived_node_list_item, node_list_item,
    node_record,
  },
  sql::{
    UpdateBuilder, encrypted_data_update, query_dyn, set_opt_fields,
    unique_violation,
  },
};
use uuid::Uuid;

pub async fn list_child_nodes(
  filesystem: FilesystemId,
  parent: u64,
) -> mogh_error::Result<Vec<NodeListItem>> {
  query_dyn(format!(
    "SELECT {NODE_LIST_COLS} FROM nodes
     WHERE filesystem = $1 AND parent = $2 AND archived IS NULL
     ORDER BY kind DESC, LOWER(name), name"
  ))
  .bind(id_uuid(&filesystem)?)
  .bind(parent as i64)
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

pub async fn create_node(
  body: CreateNodeQuery,
) -> mogh_error::Result<NodeRecord> {
  let now = chrono::Utc::now();
  // Handwritten instead of InsertBuilder: the inode value is a
  // subquery, allocated atomically in the insert statement
  // (per-filesystem max + 1, starting at 2 — the root inode 1 has
  // no row). Retry a few times in case a concurrent create for the
  // same filesystem wins the (filesystem, inode) unique race.
  let filesystem = id_uuid(&body.filesystem)?;
  for _ in 0..5 {
    let res = sqlx::query(
      "INSERT INTO nodes
        (id, filesystem, inode, parent, name, perm, kind, checkpointing, interpolation, created_at, updated_at)
       VALUES (
        $1, $2,
        (SELECT COALESCE(MAX(inode), 1) + 1 FROM nodes WHERE filesystem = $2),
        $3, $4, $5, $6, $7, $8, $9, $9
       )
       RETURNING *",
    )
    .bind(new_id())
    .bind(filesystem)
    .bind(body.parent as i64)
    .bind(&body.name)
    .bind(body.perm.map(|p| p as i32))
    .bind(body.kind.as_ref())
    // Nodes inherit from the filesystem unless told otherwise
    // (the enum defaults are the filesystem level defaults).
    .bind(
      body
        .checkpointing
        .unwrap_or(CheckpointingMode::Inherit)
        .as_ref(),
    )
    .bind(
      body
        .interpolation
        .unwrap_or(InterpolationMode::Inherit)
        .as_ref(),
    )
    .bind(now)
    .fetch_one(pool())
    .await;
    match res {
      Ok(row) => return node_record(&row),
      Err(e)
        if unique_violation(&e)
          .is_some_and(|constraint| constraint.contains("inode")) =>
      {
        // (filesystem, inode) race — re-derive the max inode.
        continue;
      }
      Err(e) => {
        return Err(e)
          .context("Failed to create Node on database")?;
      }
    }
  }
  Err(
    anyhow!("Failed to allocate inode for new Node after retries")
      .into(),
  )
}

pub async fn update_node(
  body: UpdateNode,
) -> mogh_error::Result<NodeRecord> {
  let mut update = UpdateBuilder::new("nodes");
  set_opt_fields!(update, body: {
    parent => body.parent.map(|p| p as i64),
    name,
    perm => body.perm.map(|p| p as i32),
    checkpointing => body.checkpointing.map(|c| c.as_ref().to_string()),
    interpolation => body.interpolation.map(|i| i.as_ref().to_string()),
  });
  update
    .fetch_updated(id_uuid(&body.id)?, pool())
    .await
    .context("Failed to update node")?
    .as_ref()
    .map(node_record)
    .context("Failed to find node with given parameters.")
    .status_code(StatusCode::NOT_FOUND)?
}

pub async fn update_node_data(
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

  // The destination must be an active folder on the target
  // filesystem. Inode 1 is the root, which has no row and is
  // always valid.
  if new_parent != 1 {
    let dest: Option<(String, bool)> = sqlx::query_as(
      "SELECT kind, archived IS NOT NULL FROM nodes
       WHERE filesystem = $1 AND inode = $2",
    )
    .bind(dest_fs)
    .bind(new_parent)
    .fetch_optional(pool())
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
  }

  // Reparenting a folder under itself or one of its own descendants
  // would detach the subtree from the root as an unreachable cycle
  // (and send the cross filesystem re-home walk into a loop).
  if cross_fs.is_none()
    && matches!(node.kind, NodeKind::Folder)
    && new_parent != 1
  {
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
    .bind(node_fs)
    .bind(new_parent)
    .bind(node.inode as i64)
    .fetch_one(pool())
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
  }

  // Simple reparent within the same filesystem.
  let Some(filesystem) = cross_fs else {
    return sqlx::query(
      "UPDATE nodes SET parent = $1 WHERE id = $2 RETURNING *",
    )
    .bind(new_parent)
    .bind(id_uuid(&body.id)?)
    .fetch_optional(pool())
    .await
    .context("Failed to move node")?
    .as_ref()
    .map(node_record)
    .context("No node found at given id")
    .status_code(StatusCode::NOT_FOUND)?;
  };

  // Move into a different filesystem: the node and all of its
  // descendants get fresh inodes in the target filesystem,
  // allocated within a single transaction.
  let id = id_uuid(&body.id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;

  let orig =
    sqlx::query("SELECT * FROM nodes WHERE id = $1 FOR UPDATE")
      .bind(id)
      .fetch_optional(&mut *tx)
      .await
      .context("Failed to query database for node")?
      .as_ref()
      .map(node_list_item)
      .context("No node found at given id")
      .status_code(StatusCode::NOT_FOUND)??;

  let mut next_inode: i64 = sqlx::query_scalar(
    "SELECT COALESCE(MAX(inode), 1) FROM nodes WHERE filesystem = $1",
  )
  .bind(filesystem)
  .fetch_one(&mut *tx)
  .await
  .context("Failed to query database for max inode")?;

  next_inode += 1;
  let root_row = sqlx::query(
    "UPDATE nodes
     SET filesystem = $1, parent = $2, inode = $3
     WHERE id = $4 RETURNING *",
  )
  .bind(filesystem)
  .bind(new_parent)
  .bind(next_inode)
  .bind(id)
  .fetch_one(&mut *tx)
  .await
  .context("Failed to move node")?;
  let moved = node_record(&root_row)?;

  // Breadth-first re-home of all descendants, keyed by their
  // pre-move (filesystem, parent inode).
  let mut queue =
    vec![(id_uuid(&orig.filesystem)?, orig.inode as i64, next_inode)];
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
      next_inode += 1;
      sqlx::query(
        "UPDATE nodes
         SET filesystem = $1, parent = $2, inode = $3
         WHERE id = $4",
      )
      .bind(filesystem)
      .bind(new_parent_inode)
      .bind(next_inode)
      .bind(child_id)
      .execute(&mut *tx)
      .await
      .context("Failed to move child node")?;
      queue.push((old_fs, child_old_inode, next_inode));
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
/// clients). Nodes on archived filesystems are not listed — the
/// filesystem itself is in the filesystem archive.
pub async fn list_archived_nodes(
  filesystems: Option<Vec<FilesystemId>>,
) -> mogh_error::Result<Vec<ArchivedNodeListItem>> {
  let filesystems =
    filesystems.as_deref().map(ids_uuid).transpose()?;
  let cols = NODE_LIST_COLS
    .split(", ")
    .map(|col| format!("r.{}", col.trim()))
    .collect::<Vec<_>>()
    .join(", ");
  // Each root comes with counts of the archived descendants that
  // would restore / delete along with it, walked with a recursive
  // CTE (roots and descendants are disjoint by construction: a
  // root's parent is not archived, a descendant's parent is).
  query_dyn(format!(
    "WITH RECURSIVE roots AS (
       SELECT n.* FROM nodes n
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
       p.name AS parent_name,
       COALESCE(c.folders, 0) AS folders,
       COALESCE(c.files, 0) AS files
     FROM roots r
     LEFT JOIN counts c ON c.root_id = r.id
     LEFT JOIN nodes p
       ON p.filesystem = r.filesystem AND p.inode = r.parent
     ORDER BY r.archived DESC, LOWER(r.name), r.name"
  ))
  .bind(filesystems)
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
    .context("Failed to begin database transaction")?;

  let node =
    sqlx::query("SELECT * FROM nodes WHERE id = $1 FOR UPDATE")
      .bind(id_uuid(&id)?)
      .fetch_optional(&mut *tx)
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
    .fetch_one(&mut *tx)
    .await
    .context("Failed to check for parent node")?;
    if !exists {
      parent = 1;
    }
  }

  let root =
    restore_one(&mut tx, filesystem, parent, &node.id, &node.name)
      .await?;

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
    .fetch_all(&mut *tx)
    .await
    .context("Failed to query database for children nodes")?
    .iter()
    .map(node_record)
    .collect::<mogh_error::Result<Vec<_>>>()?;
    for child in children {
      let child = restore_one(
        &mut tx,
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

  tx.commit()
    .await
    .context("Failed to commit node restore transaction")?;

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
  let mut free_name = name.to_string();
  for attempt in 1..=100 {
    let taken: bool = sqlx::query_scalar(
      "SELECT EXISTS(SELECT 1 FROM nodes
       WHERE filesystem = $1 AND parent = $2 AND name = $3
         AND archived IS NULL)",
    )
    .bind(filesystem)
    .bind(parent)
    .bind(&free_name)
    .fetch_one(&mut **tx)
    .await
    .context("Failed to check node name availability")?;
    if !taken {
      break;
    }
    free_name = restored_name(name, attempt);
  }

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
