//! The node tree: the lock order every node write follows (see
//! [lock_trees]), the destination and cycle checks of a reparent,
//! moves, and the locked subtree walks moves and archives share.

use cicada_client::entities::{
  filesystem::FilesystemId,
  node::{NodeId, NodeKind, NodeListItem},
};
use mogh_error::{
  AddStatusCode as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::crud::allocate_inodes;
use crate::db::{
  pool,
  records::NodeRecord,
  row::{
    NODE_LIST_COLS, NODE_RECORD_COLS, node_list_item, node_record,
  },
  sql::{id_uuid, query_dyn},
};

/// The inode of every filesystem's root folder: the parent of its
/// top level nodes, which no row holds.
pub const ROOT_INODE: u64 = 1;

/// # Node tree lock order
///
/// Every node write takes its locks in this order, each step only
/// when the write needs it:
///
/// 1. The tree locks of the filesystems it changes the shape of
///    ([lock_trees]), ascending key, before any row lock.
/// 2. The destination filesystem row, then the destination folder
///    row(s), FOR SHARE ([lock_destination], [lock_destinations]).
///    Creates start here, but for the reconcilers' batches.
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
/// BatchDeleteNodes, the reconcilers' archives). Creates, renames,
/// data writes and restores do not take it: they never make a
/// cycle (a restore only re-parents its root to the filesystem
/// root) and their row locks order them against the rest. The
/// reconcilers' batched creates and data writes ([create_nodes],
/// [update_nodes_from_sync], [update_files_checkpointed]) take it
/// all the same: each locks several rows, which an archive locks
/// too, layer by layer, in another order.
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
/// admin guard, the key chain trigger, sqlx's migration lock),
/// so it cannot collide with them; two filesystems folding to the
/// same key only share a lock.
///
/// [allocate_inode]: super::crud::allocate_inode
/// [create_nodes]: super::reconciler::create_nodes
/// [update_nodes_from_sync]: super::reconciler::update_nodes_from_sync
/// [update_files_checkpointed]: super::reconciler::update_files_checkpointed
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
pub(super) async fn ensure_active_folder_destination(
  tx: &mut Transaction<'_, Postgres>,
  filesystem: Uuid,
  new_parent: i64,
) -> mogh_error::Result<()> {
  lock_destination(tx, filesystem, new_parent).await?.ensure()
}

/// A reparent / create destination as found under its locks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Destination {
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
  pub(super) fn ensure(self) -> mogh_error::Result<()> {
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
pub(super) async fn lock_destination(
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
  Ok(folder_destination(dest))
}

/// A destination folder's state from its locked row's kind and
/// archived flag (None: no row).
fn folder_destination(row: Option<(String, bool)>) -> Destination {
  match row {
    None => Destination::FolderMissing,
    Some((kind, _)) if kind != "Folder" => Destination::File,
    Some((_, true)) => Destination::Archived,
    Some((_, false)) => Destination::Active,
  }
}

/// [ensure_active_folder_destination] for several destinations on
/// one filesystem (a batched create, see [create_nodes]): the
/// filesystem row, then the folders (inode 1, the root, has no row)
/// in id order, FOR SHARE. The first one that is no active folder
/// refuses the batch, as [Destination::ensure] words it.
///
/// [create_nodes]: super::reconciler::create_nodes
pub(super) async fn lock_destinations(
  tx: &mut Transaction<'_, Postgres>,
  filesystem: Uuid,
  inodes: &[i64],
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
  if active.is_none() {
    return Destination::FilesystemMissing.ensure();
  }
  let folders = inodes
    .iter()
    .copied()
    .filter(|inode| *inode != 1)
    .collect::<Vec<_>>();
  if folders.is_empty() {
    return Ok(());
  }
  let mut found = sqlx::query_as::<_, (i64, String, bool)>(
    "SELECT inode, kind, archived IS NOT NULL FROM nodes
     WHERE filesystem = $1 AND inode = ANY($2)
     ORDER BY id
     FOR SHARE",
  )
  .bind(filesystem)
  .bind(&folders)
  .fetch_all(&mut **tx)
  .await
  .context("Failed to query database for destination folders")?
  .into_iter()
  .map(|(inode, kind, archived)| (inode, (kind, archived)))
  .collect::<std::collections::HashMap<_, _>>();
  for inode in folders {
    folder_destination(found.remove(&inode)).ensure()?;
  }
  Ok(())
}

/// A node the caller authorized a write on `filesystem` for (its
/// own read of the node, before the write's transaction) was found
/// on another one under its lock: it moved in between. A conflict
/// (409, retry), not a write on a filesystem the client may not
/// hold, or one the managed-filesystem rule was not checked on.
pub(super) fn ensure_still_on(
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
pub(super) async fn lock_node_on(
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
pub(super) async fn ensure_no_reparent_cycle(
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

/// Moves the node `id` under the folder `parent` (an inode,
/// [ROOT_INODE] for the root) of `destination`: across filesystems
/// when it differs from `source`, else a plain reparent keeping
/// every inode in the subtree, and any links to them, stable.
/// `source` is the filesystem the caller authorized the move on
/// (see [lock_node_on]). The caller resolves `parent` (MoveNode
/// takes the root when the request names none) and authorizes the
/// path it lands at with the same value: a default decided here
/// apart from the check let a move land where nothing was checked.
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
  id: &NodeId,
  source: &FilesystemId,
  destination: &FilesystemId,
  parent: u64,
) -> mogh_error::Result<NodeRecord> {
  let new_parent = parent as i64;
  let id = id_uuid(id)?;
  let source = id_uuid(source)?;

  // Normalize: a target filesystem equal to the node's own is a
  // simple reparent.
  let dest_fs = id_uuid(destination)?;
  let cross_fs = (dest_fs != source).then_some(dest_fs);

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
    let moved = query_dyn(format!(
      "UPDATE nodes SET parent = $1 WHERE id = $2 \
      RETURNING {NODE_RECORD_COLS}"
    ))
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
  // A layer at a time: one inode range and one UPDATE per layer,
  // not per node (the rows are locked already). Allocating inside
  // the transaction locks the target filesystem's counter row, so
  // concurrent creates cannot race the move's inode allocations.
  for (depth, layer) in layers.into_iter().enumerate() {
    let count = layer.len() as i64;
    let last = allocate_inodes(filesystem, count, &mut *tx).await?;
    let mut ids = Vec::with_capacity(layer.len());
    let mut parents = Vec::with_capacity(layer.len());
    let mut inodes = Vec::with_capacity(layer.len());
    for (node, inode) in layer.iter().zip(last - count + 1..) {
      ids.push(id_uuid(&node.id)?);
      // Layer 0 is the moved node itself.
      parents.push(if depth == 0 {
        new_parent
      } else {
        *rehomed
          .get(&node.parent)
          .context("Move walk missed a parent folder")?
      });
      inodes.push(inode);
    }
    for (node, inode) in layer.iter().zip(&inodes) {
      rehomed.insert(node.inode, *inode);
    }
    // Only layer 0 (the moved node itself) is read back: its
    // record is the response. The deeper layers return a count —
    // RETURNING their rows would ship every file's whole
    // ciphertext out of the database for a three-column rewrite.
    if depth == 0 {
      let rows = sqlx::query(
        "UPDATE nodes n
         SET filesystem = $1, parent = t.parent, inode = t.inode
         FROM unnest($2::uuid[], $3::bigint[], $4::bigint[])
           AS t(id, parent, inode)
         WHERE n.id = t.id
         RETURNING n.*, (SELECT k.name FROM encryption_keys k
           WHERE k.id = n.encryption_key) AS encryption_key_name",
      )
      .bind(filesystem)
      .bind(ids)
      .bind(parents)
      .bind(inodes)
      .fetch_all(&mut *tx)
      .await
      .context("Failed to move nodes")?;
      if rows.len() != layer.len() {
        return Err(anyhow!("Move walk lost a node").into());
      }
      moved = rows.first().map(node_record).transpose()?;
    } else {
      let result = sqlx::query(
        "UPDATE nodes n
         SET filesystem = $1, parent = t.parent, inode = t.inode
         FROM unnest($2::uuid[], $3::bigint[], $4::bigint[])
           AS t(id, parent, inode)
         WHERE n.id = t.id",
      )
      .bind(filesystem)
      .bind(ids)
      .bind(parents)
      .bind(inodes)
      .execute(&mut *tx)
      .await
      .context("Failed to move nodes")?;
      if result.rows_affected() != layer.len() as u64 {
        return Err(anyhow!("Move walk lost a node").into());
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
pub(super) async fn lock_nodes(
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
pub(super) async fn collect_subtree_layers(
  tx: &mut Transaction<'_, Postgres>,
  nodes: Vec<NodeListItem>,
  lock: &str,
) -> mogh_error::Result<Vec<Vec<NodeListItem>>> {
  let mut layers: Vec<Vec<NodeListItem>> = vec![nodes];

  loop {
    let (filesystems, folders): (Vec<Uuid>, Vec<i64>) = layers
      .last()
      .unwrap()
      .iter()
      .filter(|node| matches!(node.kind, NodeKind::Folder))
      .map(|node| Ok((id_uuid(&node.filesystem)?, node.inode as i64)))
      .collect::<mogh_error::Result<Vec<_>>>()?
      .into_iter()
      .unzip();
    if folders.is_empty() {
      break;
    }

    // The layer's folders as two arrays: one statement (and one
    // cached plan) whatever the layer's width. A bind per value
    // ran into the protocol's 65,535 parameter cap on a layer of
    // 32,768 folders, and made each width its own statement.
    let children = query_dyn(format!(
      "SELECT {NODE_LIST_COLS} FROM nodes \
      WHERE (filesystem, parent) IN \
        (SELECT * FROM unnest($1::uuid[], $2::bigint[])) \
      ORDER BY id {lock}"
    ))
    .bind(filesystems)
    .bind(folders)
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
