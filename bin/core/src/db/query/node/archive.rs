//! Archive before delete for nodes: archiving and purging subtrees
//! (DeleteNode, BatchDeleteNodes, the reconcilers' removals), the
//! archive listing, and restores.

use cicada_client::entities::{
  filesystem::FilesystemId,
  node::{ArchivedNodeListItem, NodeId, NodeKind, NodeListItem},
};
use mogh_error::{
  AddStatusCode as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::crud::node_path_on;
use super::tree::{
  ROOT_INODE, collect_subtree_layers, ensure_no_reparent_cycle,
  ensure_still_on, lock_destination, lock_nodes, lock_trees,
};
use crate::db::{
  pool,
  records::NodeRecord,
  row::{
    NODE_BASE_COLS, NODE_LIST_COLS, NODE_RECORD_COLS,
    archived_node_list_item, node_list_item, node_record,
  },
  sql::{
    Page, Purge, bind_terms, free_restored_name, id_uuid, ids_uuid,
    query_dyn, terms_clause,
  },
};

/// Archive-before-delete: an already archived node is deleted for
/// real (with its whole subtree) as `purge` allows (see [Purge]:
/// an admin's delete purges, anyone else's is refused), an active
/// one is archived (folders take their whole subtree along, unless
/// `move_children` relocates the children first).
///
/// `filesystem` is the one the caller authorized the delete on
/// (its read of the node, before this transaction): the delete
/// holds its tree lock ([lock_trees]), reads the node under its
/// lock, and refuses (409, retry) a node that moved to another
/// filesystem in between, whose permissions and managed-filesystem
/// rule the caller never checked.
pub async fn delete_node_with(
  id: NodeId,
  filesystem: &FilesystemId,
  move_children: Option<u64>,
  purge: Purge,
) -> mogh_error::Result<Vec<NodeRecord>> {
  remove_node(id, filesystem, move_children, purge).await
}

/// [delete_node_with] as an admin's delete (purging an archived
/// node): the fixture for tests.
#[cfg(test)]
pub async fn delete_node(
  id: NodeId,
  filesystem: &FilesystemId,
  move_children: Option<u64>,
) -> mogh_error::Result<Vec<NodeRecord>> {
  delete_node_with(id, filesystem, move_children, Purge::ALLOWED)
    .await
}

/// [delete_node_with], purging an archived node, leaving it alone or refusing it, as `purge` says.
async fn remove_node(
  id: NodeId,
  filesystem: &FilesystemId,
  move_children: Option<u64>,
  purge: Purge,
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
  let node = match lock_nodes(&mut tx, vec![id]).await?.pop() {
    Some(node) => node,
    // Purged since: nothing left to archive.
    None if purge.skips() => return Ok(Vec::new()),
    None => {
      return Err(
        mogh_error::Error::from(anyhow!(
          "No node found with given ID"
        ))
        .status_code(StatusCode::NOT_FOUND),
      );
    }
  };
  ensure_still_on(&node.name, &node.filesystem, filesystem)?;

  if !purge.acts_on(
    node.archived.is_some(),
    &format!("Node '{}'", node.name),
  )? {
    return Ok(Vec::new());
  }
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
  let archived = query_dyn(format!(
    "UPDATE nodes SET archived = now() WHERE id = $1 \
    RETURNING {NODE_RECORD_COLS}"
  ))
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

/// The removal of the reconcilers (SyncFilesystemFiles, the
/// provider syncs), which plan it from a listing of the active
/// nodes: each node is archived with its subtree, never purged. A
/// node another request archived (or purged) since is left as it is,
/// where an admin's [delete_node_with] would purge it with its archived subtree.
///
/// One transaction for the batch, in the order of
/// [batch_delete_nodes_with]: the filesystem's tree lock, the nodes read
/// under their locks ([lock_nodes]), their subtrees archived as one
/// ([archive_subtrees]). A node found on another filesystem under
/// its lock fails the batch (409, retry). Returns the nodes it
/// archived (not their descendants).
pub async fn archive_nodes(
  ids: Vec<NodeId>,
  filesystem: &FilesystemId,
) -> mogh_error::Result<Vec<NodeId>> {
  if ids.is_empty() {
    return Ok(Vec::new());
  }
  let filesystem = id_uuid(filesystem)?;
  let ids = ids
    .iter()
    .map(id_uuid)
    .collect::<mogh_error::Result<Vec<_>>>()?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin database transaction")?;
  lock_trees(&mut tx, [filesystem]).await?;
  let mut active = Vec::new();
  for node in lock_nodes(&mut tx, ids).await? {
    ensure_still_on(&node.name, &node.filesystem, filesystem)?;
    if node.archived.is_none() {
      active.push(node);
    }
  }
  let roots = active.iter().map(|node| node.id.clone()).collect();
  let mut archived = Vec::new();
  archive_subtrees(&mut tx, active, &mut archived).await?;
  tx.commit()
    .await
    .context("Failed to commit node archive transaction")?;
  Ok(roots)
}

/// See [delete_node_with]: already archived nodes are deleted for
/// real as each one's `purge` allows (where the client may not
/// purge, a batch leaves them out), active nodes are archived, each
/// with their whole subtree. Each node comes with the filesystem the
/// caller authorized its delete on: the tree locks of all of them
/// are taken first, and a node found on another one under its lock
/// fails the batch (409, retry).
pub async fn batch_delete_nodes_with(
  nodes: Vec<(NodeId, FilesystemId, Purge)>,
) -> mogh_error::Result<Vec<NodeRecord>> {
  if nodes.is_empty() {
    return Ok(Vec::new());
  }

  let authorized = nodes
    .iter()
    .map(|(id, filesystem, _)| {
      Ok((id_uuid(id)?, id_uuid(filesystem)?))
    })
    .collect::<mogh_error::Result<std::collections::HashMap<_, _>>>(
    )?;
  let purges = nodes
    .iter()
    .map(|(id, _, purge)| Ok((id_uuid(id)?, *purge)))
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

  let mut kept = Vec::with_capacity(nodes.len());
  for node in nodes {
    let purge = purges
      .get(&id_uuid(&node.id)?)
      .copied()
      .unwrap_or(Purge::SKIPPED);
    if purge.acts_on(
      node.archived.is_some(),
      &format!("Node '{}'", node.name),
    )? {
      kept.push(node);
    } else {
      // A batch leaves it out (the client may not act on it in this
      // state): its record says why.
      crate::audit::refused_in_batch(&node.id);
    }
  }
  let (purge, archive): (Vec<_>, Vec<_>) =
    kept.into_iter().partition(|node| node.archived.is_some());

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

/// [batch_delete_nodes_with] as an admin's batch (purging the
/// archived nodes): the fixture for tests.
#[cfg(test)]
pub async fn batch_delete_nodes(
  nodes: Vec<(NodeId, FilesystemId)>,
) -> mogh_error::Result<Vec<NodeRecord>> {
  batch_delete_nodes_with(
    nodes
      .into_iter()
      .map(|(id, filesystem)| (id, filesystem, Purge::ALLOWED))
      .collect(),
  )
  .await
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
      query_dyn(format!(
        "DELETE FROM nodes WHERE id = ANY($1) RETURNING {NODE_RECORD_COLS}"
      ))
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
    let more = query_dyn(format!(
      "UPDATE nodes SET archived = $2
       WHERE id = ANY($1) RETURNING {NODE_RECORD_COLS}"
    ))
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
  nodes: Vec<Uuid>,
  terms: &[String],
  page: Page,
) -> mogh_error::Result<Vec<ArchivedNodeListItem>> {
  let mut items =
    list_archived_nodes_query("", filesystems, nodes, terms, page)?
      .fetch_all(pool())
      .await
      .context("Failed to query database for archived nodes")?
      .iter()
      .map(archived_node_list_item)
      .collect::<mogh_error::Result<Vec<_>>>()?;
  // The path each root had (and comes back to), for the page in one
  // query: what a path entry's holder decides a restore on.
  let ids = items
    .iter()
    .map(|item| id_uuid(&item.node.id))
    .collect::<mogh_error::Result<Vec<_>>>()?;
  let paths = super::node_paths(&ids).await?;
  for (item, id) in items.iter_mut().zip(ids) {
    item.path = paths.get(&id).cloned().unwrap_or_default();
  }
  Ok(items)
}

/// The plan of [list_archived_nodes]'s statement, one line per
/// row, for the archive suites' plan assertions.
#[cfg(test)]
pub async fn explain_list_archived_nodes(
  filesystems: Option<Vec<FilesystemId>>,
  terms: &[String],
  page: Page,
) -> mogh_error::Result<Vec<String>> {
  use sqlx::Row as _;
  list_archived_nodes_query(
    "EXPLAIN (COSTS OFF) ",
    filesystems,
    Vec::new(),
    terms,
    page,
  )?
  .fetch_all(pool())
  .await
  .context("Failed to explain the archived nodes query")?
  .iter()
  .map(|row| row.try_get(0).context("Invalid plan row"))
  .collect::<Result<_, _>>()
  .map_err(Into::into)
}

/// [list_archived_nodes]'s statement, after `prefix` (empty, or an
/// `EXPLAIN`): the archived nodes of `filesystems` (None for every
/// filesystem) and the archived `nodes` (those a path entry covers
/// in a filesystem not held whole).
fn list_archived_nodes_query(
  prefix: &str,
  filesystems: Option<Vec<FilesystemId>>,
  nodes: Vec<Uuid>,
  terms: &[String],
  page: Page,
) -> mogh_error::Result<
  sqlx::query::Query<'static, Postgres, sqlx::postgres::PgArguments>,
> {
  let filesystems =
    filesystems.as_deref().map(ids_uuid).transpose()?;
  let (limit, offset) = page.binds();
  let terms_sql = terms_clause("n.name", 5, terms);
  let prefixed = |table: &str| {
    NODE_BASE_COLS
      .split(", ")
      .map(|col| format!("{table}.{}", col.trim()))
      .collect::<Vec<_>>()
      .join(", ")
  };
  let (node_cols, root_cols) = (prefixed("n"), prefixed("r"));
  // The page of roots first (the listing's columns only, never the
  // data envelopes), then the counts of the archived descendants
  // that would restore / delete along with each of them, walked
  // with a recursive CTE from that page alone: the cost follows the
  // page's subtrees, not every archived node. Roots and descendants
  // are disjoint by construction (a root's parent is not archived,
  // a descendant's parent is), and only folders have children.
  Ok(bind_terms(
    query_dyn(format!(
      "{prefix}WITH RECURSIVE roots AS (
       SELECT {node_cols},
         (SELECT k.name FROM encryption_keys k
          WHERE k.id = n.encryption_key) AS encryption_key_name,
         f.name AS filesystem_name FROM nodes n
       JOIN filesystems f ON f.id = n.filesystem
       WHERE n.archived IS NOT NULL
         AND f.archived IS NULL
         AND ($1::uuid[] IS NULL OR n.filesystem = ANY($1)
           OR n.id = ANY($4))
         AND NOT EXISTS (
           SELECT 1 FROM nodes p
           WHERE p.filesystem = n.filesystem
             AND p.inode = n.parent
             AND p.archived IS NOT NULL){terms_sql}
       ORDER BY n.archived DESC, LOWER(n.name), n.name, n.id
       LIMIT NULLIF($2, 0) OFFSET $3
     ),
     descendants AS (
       SELECT r.id AS root_id, c.filesystem, c.inode, c.kind
       FROM roots r
       JOIN nodes c
         ON c.filesystem = r.filesystem AND c.parent = r.inode
       WHERE r.kind = 'Folder' AND c.archived IS NOT NULL
       UNION ALL
       SELECT d.root_id, c.filesystem, c.inode, c.kind
       FROM descendants d
       JOIN nodes c
         ON c.filesystem = d.filesystem AND c.parent = d.inode
       WHERE d.kind = 'Folder' AND c.archived IS NOT NULL
     ),
     counts AS (
       SELECT root_id,
         COUNT(*) FILTER (WHERE kind = 'Folder') AS folders,
         COUNT(*) FILTER (WHERE kind = 'File') AS files
       FROM descendants
       GROUP BY root_id
     )
     SELECT {root_cols},
       r.encryption_key_name,
       r.filesystem_name,
       p.name AS parent_name,
       COALESCE(c.folders, 0) AS folders,
       COALESCE(c.files, 0) AS files
     FROM roots r
     LEFT JOIN counts c ON c.root_id = r.id
     LEFT JOIN nodes p
       ON p.filesystem = r.filesystem AND p.inode = r.parent
     ORDER BY r.archived DESC, LOWER(r.name), r.name, r.id"
    ))
    .bind(filesystems)
    .bind(limit)
    .bind(offset)
    .bind(nodes),
    terms,
  ))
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
///
/// `authorize` decides on where the node comes back
/// ([RestoreLanding]), under the restore's lock and before anything
/// is written: its error refuses the restore.
pub async fn restore_node_with(
  id: NodeId,
  filesystem: &FilesystemId,
  authorize: impl FnOnce(&RestoreLanding) -> mogh_error::Result<()>,
) -> mogh_error::Result<Vec<NodeRecord>> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to begin node restore transaction")?;
  let landing = restore_landing(&mut tx, id, filesystem).await?;
  authorize(&landing)?;
  let restored = restore_node_at(&mut tx, landing).await?;
  tx.commit()
    .await
    .context("Failed to commit node restore transaction")?;
  Ok(restored)
}

/// [restore_node_with] as an admin's restore (anywhere the node
/// comes back): the fixture for tests.
#[cfg(test)]
pub async fn restore_node(
  id: NodeId,
  filesystem: &FilesystemId,
) -> mogh_error::Result<Vec<NodeRecord>> {
  restore_node_with(id, filesystem, |_| Ok(())).await
}

/// Where an archived node comes back, decided under the restore's
/// lock ([restore_landing]) and written by [restore_node_at] on the
/// same transaction: the caller authorizes [path](Self::path) in
/// between. Checked on the path the node had, a restore brought a
/// node whose folder is archived (or gone) back at the filesystem
/// root, or under a ` (restored)` name, where nothing was checked.
pub struct RestoreLanding {
  /// The node, as read under its lock.
  node: NodeRecord,
  filesystem: Uuid,
  /// The folder it comes back under: its own while that is an
  /// active node, else the root.
  parent: i64,
  /// Its name there: its own, or with ` (restored)` added when an
  /// active sibling holds that.
  name: String,
  /// The path it comes back to. A folder brings its archived
  /// subtree back below it.
  pub path: String,
}

impl RestoreLanding {
  /// The restored node's kind.
  pub fn kind(&self) -> NodeKind {
    self.node.kind
  }
}

/// The first step of a restore on a caller-owned transaction (see
/// [restore_node_with]): the node read under its lock (FOR UPDATE),
/// refused when it moved to another filesystem (409) or is not
/// archived (400), and where it comes back ([RestoreLanding]).
/// Nothing is written: [restore_node_at] writes it, or the caller
/// drops it. The batch restore runs every id on one transaction so
/// a failure rolls back the whole batch; an id inside an earlier
/// id's subtree sees that restore (same transaction), which the
/// batch handler tracks to skip it.
pub async fn restore_landing(
  tx: &mut Transaction<'_, Postgres>,
  id: NodeId,
  filesystem: &FilesystemId,
) -> mogh_error::Result<RestoreLanding> {
  let node = query_dyn(format!(
    "SELECT {NODE_RECORD_COLS} FROM nodes WHERE id = $1 FOR UPDATE"
  ))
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
  if parent != ROOT_INODE as i64 {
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
      parent = ROOT_INODE as i64;
    }
  }

  let name =
    free_node_name(tx, filesystem, parent, &node.name).await?;
  let folder =
    node_path_on(&mut **tx, filesystem, parent as u64).await?;
  let path = if folder.is_empty() {
    name.clone()
  } else {
    format!("{folder}/{name}")
  };
  Ok(RestoreLanding {
    node,
    filesystem,
    parent,
    name,
    path,
  })
}

/// Writes a restore decided by [restore_landing] on the same
/// transaction: nothing commits here. Refused (409) before anything
/// is written while the node, an archived descendant or one of their
/// checkpoints is on an archived encryption key (see
/// [ensure_restored_keys_active](crate::db::query::encryption_key::ensure_restored_keys_active)),
/// and (400) when a node it brings back lands beyond the path limit
/// (see [ensure_node_path_len](crate::names::ensure_node_path_len)):
/// checked on the names the nodes take back, a ` (restored)` one
/// included, so the caller rolls the transaction back.
pub async fn restore_node_at(
  tx: &mut Transaction<'_, Postgres>,
  landing: RestoreLanding,
) -> mogh_error::Result<Vec<NodeRecord>> {
  let RestoreLanding {
    node,
    filesystem,
    parent,
    name,
    path,
  } = landing;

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
  crate::db::query::encryption_key::ensure_restored_keys_active(
    tx,
    "nodes",
    &subtree,
    Some("node_id"),
  )
  .await?;

  let root =
    unarchive_node(tx, parent, &node.id, &node.name, &name).await?;

  // Restore all archived descendants, keeping their linkage.
  let mut restored = vec![root];
  let mut queue = vec![node.inode as i64];
  while let Some(parent_inode) = queue.pop() {
    let children = query_dyn(format!(
      "SELECT {NODE_LIST_COLS} FROM nodes
       WHERE filesystem = $1 AND parent = $2
         AND archived IS NOT NULL"
    ))
    .bind(filesystem)
    .bind(parent_inode)
    .fetch_all(&mut **tx)
    .await
    .context("Failed to query database for children nodes")?
    .iter()
    .map(node_list_item)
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
  ensure_restored_paths(&path, &restored)?;

  Ok(restored)
}

/// 400 unless every node of a restore (`restored`, its root first,
/// each folder before the nodes below it) lands within the path
/// limit, the root at `path`: their lengths added up from the root
/// down, no path built.
fn ensure_restored_paths(
  path: &str,
  restored: &[NodeRecord],
) -> mogh_error::Result<()> {
  let Some(root) = restored.first() else {
    return Ok(());
  };
  // The length of each node's path below the root, by inode.
  let mut below = std::collections::HashMap::from([(root.inode, 0)]);
  let mut deepest = 0;
  for node in &restored[1..] {
    let Some(&parent) = below.get(&node.parent) else {
      continue;
    };
    // `<parent>/<name>`, the name alone right below the root.
    let len = match parent {
      0 => node.name.len(),
      parent => parent + 1 + node.name.len(),
    };
    deepest = deepest.max(len);
    below.insert(node.inode, len);
  }
  crate::names::ensure_node_path_len(path, deepest)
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
  let free_name =
    free_node_name(tx, filesystem, parent, name).await?;
  unarchive_node(tx, parent, id, name, &free_name).await
}

/// `name`, or the first ` (restored)` variant of it no active node
/// under `parent` holds: the name a node restored there takes.
async fn free_node_name(
  tx: &mut Transaction<'_, Postgres>,
  filesystem: Uuid,
  parent: i64,
  name: &str,
) -> mogh_error::Result<String> {
  free_restored_name(
    tx,
    "nodes",
    " AND filesystem = $2 AND parent = $3",
    |query| query.bind(filesystem).bind(parent),
    name,
    Some(crate::names::MAX_NAME_BYTES),
  )
  .await
}

/// Un-archives the node `id` (named `name`) under `parent` as
/// `free_name` ([free_node_name]).
///
/// Only the restore's root is locked up front; a descendant the
/// walk listed can be purged (DeleteNode / BatchDeleteNodes on its
/// id) by a transaction committing before this UPDATE lands. The
/// UPDATE then matches no row, a lost race like the others here:
/// 409 (retry, the purged node is no longer walked), never a 500.
async fn unarchive_node(
  tx: &mut Transaction<'_, Postgres>,
  parent: i64,
  id: &NodeId,
  name: &str,
  free_name: &str,
) -> mogh_error::Result<NodeRecord> {
  query_dyn(format!(
    "UPDATE nodes SET archived = NULL, parent = $2, name = $3
     WHERE id = $1 RETURNING {NODE_RECORD_COLS}"
  ))
  .bind(id_uuid(id)?)
  .bind(parent)
  .bind(free_name)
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
