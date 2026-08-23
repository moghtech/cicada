use cicada_client::{
  api::{
    read::{FindNode, FindNodeWithPath},
    write::{MoveNode, UpdateNode},
  },
  entities::{
    CheckpointingMode, EncryptedData, InterpolationMode,
    encryption_key::EncryptionKeyId,
    filesystem::FilesystemId,
    node::{NodeId, NodeKind, NodeListItem, NodeRecord},
  },
};
use mogh_error::{
  AddStatusCode as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::{Postgres, QueryBuilder, Transaction};

use crate::db::sql::{id_uuid, ids_uuid, new_id, parse_id};
use crate::db::{
  pool,
  row::{NODE_LIST_COLS, node_list_item, node_record},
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
     WHERE filesystem = $1 AND parent = $2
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

  // Simple reparent within the same filesystem.
  let Some(filesystem) = body.filesystem else {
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

  // Move into a (potentially different) filesystem: the node and all
  // of its descendants get fresh inodes in the target filesystem,
  // allocated within a single transaction.
  let id = id_uuid(&body.id)?;
  let filesystem = id_uuid(&filesystem)?;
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

pub async fn delete_node(
  id: NodeId,
  move_children: Option<u64>,
) -> mogh_error::Result<Vec<NodeRecord>> {
  let node = get_node_list_item(id).await?;

  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;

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
      // Do standard recursive batch delete
      let mut deleted = Vec::new();
      delete_subtrees(&mut tx, vec![node], &mut deleted).await?;
      tx.commit()
        .await
        .context("Failed to commit node delete transaction")?;
      return Ok(deleted);
    }
  }

  // Node is either file, or move_children is passed.
  // In either case, only one deleted node.
  let deleted =
    sqlx::query("DELETE FROM nodes WHERE id = $1 RETURNING *")
      .bind(id_uuid(&node.id)?)
      .fetch_optional(&mut *tx)
      .await
      .context("Failed to delete node")?
      .as_ref()
      .map(node_record)
      .context("No node matching given ID")
      .status_code(StatusCode::NOT_FOUND)??;

  tx.commit()
    .await
    .context("Failed to commit node delete transaction")?;

  Ok(vec![deleted])
}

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

  let mut deleted = Vec::new();
  delete_subtrees(&mut tx, nodes, &mut deleted).await?;

  tx.commit()
    .await
    .context("Failed to commit node delete transaction")?;

  Ok(deleted)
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
