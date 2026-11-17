//! Node reads and lookups, the creates of single nodes, and their
//! metadata updates (UpdateNode, a reparent included), with the
//! checks that keep every write to active nodes.

use cicada_client::{
  api::{
    read::{FindNode, FindNodeWithPath},
    write::UpdateNode,
  },
  entities::{
    CheckpointingMode, EncryptedData, InterpolationMode,
    encryption_key::EncryptionKeyId,
    filesystem::FilesystemId,
    node::{NodeId, NodeKind, NodeListItem, NodeSortBy},
  },
};
use mogh_error::{
  AddStatusCode as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::{Postgres, Row as _, Transaction, postgres::PgRow};
use std::collections::HashMap;

use uuid::Uuid;

use super::tree::{
  ensure_active_folder_destination, ensure_no_reparent_cycle,
  lock_destination, lock_node_on, lock_trees,
};
use crate::db::query::container::Container;
use crate::db::{
  payload::payload_bytes,
  pool,
  records::NodeRecord,
  row::{
    NODE_LIST_COLS, NODE_RECORD_COLS, node_list_item, node_record,
  },
  sql::{
    InsertBuilder, Page, Sort, SortKeys, SortWhitelist,
    UpdateBuilder, bind_terms, id_uuid, parse_id, query_dyn,
    set_fields, set_opt_fields, terms_clause,
  },
};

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

/// The predicate keeping the nodes of archived filesystems out of
/// the node reads: archiving a filesystem leaves its nodes' own
/// `archived` as it was (a restore brings the tree back as it
/// was), so their filesystem must be checked — the same predicate
/// Search and GetCounts use. For queries on the unaliased `nodes`
/// table.
const ON_ACTIVE_FILESYSTEM: &str = "EXISTS (
  SELECT 1 FROM filesystems f
  WHERE f.id = nodes.filesystem AND f.archived IS NULL)";

pub async fn list_child_nodes(
  filesystem: FilesystemId,
  parent: u64,
  terms: &[String],
  page: Page,
  sort: Sort<NodeSortBy>,
) -> mogh_error::Result<Vec<NodeListItem>> {
  list_child_nodes_named(filesystem, parent, None, terms, page, sort)
    .await
}

/// [list_child_nodes] of the children named `names` alone (None for
/// every child): the listing of a client holding path entries in
/// the filesystem, which lists the children they cover and the way
/// down to them.
pub async fn list_child_nodes_named(
  filesystem: FilesystemId,
  parent: u64,
  names: Option<&[String]>,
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
  let terms_sql = terms_clause("name", 6, terms);
  bind_terms(
    query_dyn(format!(
      "SELECT {NODE_LIST_COLS} FROM nodes
       WHERE filesystem = $1 AND parent = $2
         AND archived IS NULL
         AND ($5::text[] IS NULL OR name = ANY($5)){terms_sql}
       ORDER BY {prefix}{order}
       LIMIT NULLIF($3, 0) OFFSET $4"
    ))
    .bind(id_uuid(&filesystem)?)
    .bind(parent as i64)
    .bind(limit)
    .bind(offset)
    .bind(names),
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
  query_dyn(format!(
    "SELECT {NODE_RECORD_COLS} FROM nodes WHERE id = $1"
  ))
  .bind(parse_id::<NodeId>(node_id)?)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for node")?
  .as_ref()
  .map(node_record)
  .context("No node found with given ID")
  .status_code(StatusCode::NOT_FOUND)?
}

/// [get_node] for the read path (GetNode): the node of an
/// archived filesystem is a 404 like a missing one, served by
/// nothing until the filesystem is restored. The node itself may
/// be archived.
pub async fn get_served_node(
  node_id: &str,
) -> mogh_error::Result<NodeRecord> {
  query_dyn(format!(
    "SELECT {NODE_RECORD_COLS} FROM nodes \
    WHERE id = $1 AND {ON_ACTIVE_FILESYSTEM}"
  ))
  .bind(parse_id::<NodeId>(node_id)?)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for node")?
  .as_ref()
  .map(node_record)
  .context("No node found with given ID")
  .status_code(StatusCode::NOT_FOUND)?
}

/// [get_served_node] without the contents (GetNodeInfo): the list
/// columns of a node on an active filesystem, the data envelope
/// never read.
pub async fn get_served_node_list_item(
  id: &NodeId,
) -> mogh_error::Result<NodeListItem> {
  query_dyn(format!(
    "SELECT {NODE_LIST_COLS} FROM nodes \
    WHERE id = $1 AND {ON_ACTIVE_FILESYSTEM}"
  ))
  .bind(id_uuid(id)?)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for node")?
  .as_ref()
  .map(node_list_item)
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

/// The list items of the nodes `ids` (archived ones included, on
/// any filesystem) which exist, in no particular order: the batch
/// writes read their nodes in one query rather than one lookup
/// each.
pub async fn list_node_list_items(
  ids: &[Uuid],
) -> mogh_error::Result<Vec<NodeListItem>> {
  query_dyn(format!(
    "SELECT {NODE_LIST_COLS} FROM nodes WHERE id = ANY($1)"
  ))
  .bind(ids)
  .fetch_all(pool())
  .await
  .context("Failed to query database for nodes")?
  .iter()
  .map(node_list_item)
  .collect()
}

/// The statement of the node lookups by inode / name, selecting
/// `cols`: the one [find_node] and [find_node_list_item] both run,
/// so the narrow lookup always finds the node the content lookup
/// would. It finds the active node on an active filesystem (see
/// [ON_ACTIVE_FILESYSTEM]) matching the lookup: by `inode`, or by
/// `name` under `parent` — the root (1) when no parent is given, as
/// documented. Whatever else is given must match too. A request
/// with neither an inode nor a name is a 400: it would match every
/// node (and a parent alone every child), served as whichever came
/// first.
fn find_node_statement(
  cols: &str,
  body: FindNode,
) -> mogh_error::Result<
  sqlx::query::Query<'static, Postgres, sqlx::postgres::PgArguments>,
> {
  if body.inode.is_none() && body.name.is_none() {
    return Err(
      mogh_error::Error::from(anyhow!(
        "Find a node by its 'inode', or by its 'name' (under \
        'parent', by default the root inode 1)"
      ))
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  let parent = match (body.inode, body.parent) {
    (None, None) => Some(1),
    (_, parent) => parent,
  };
  Ok(
    query_dyn(format!(
      "SELECT {cols} FROM nodes
       WHERE filesystem = $1
         AND archived IS NULL
         AND {ON_ACTIVE_FILESYSTEM}
         AND ($2::bigint IS NULL OR inode = $2)
         AND ($3::bigint IS NULL OR parent = $3)
         AND ($4::text IS NULL OR name = $4)
       ORDER BY inode
       LIMIT 1"
    ))
    .bind(id_uuid(&body.filesystem)?)
    .bind(body.inode.map(|i| i as i64))
    .bind(parent.map(|p| p as i64))
    .bind(body.name),
  )
}

/// The node a lookup by inode / name finds, whole: its data
/// envelope (the file's encrypted contents) included, for the
/// reads serving them. See [find_node_statement].
pub async fn find_node(
  body: FindNode,
) -> mogh_error::Result<NodeRecord> {
  find_node_statement(NODE_RECORD_COLS, body)?
    .fetch_optional(pool())
    .await
    .context("Failed to query database")?
    .as_ref()
    .map(node_record)
    .context("Failed to find Node with given parameters.")
    .status_code(StatusCode::NOT_FOUND)?
}

/// [find_node] without the contents: the [NODE_LIST_COLS] of the
/// same node, its stored plaintext `size` included, for the reads
/// that never decrypt (FindNodeMetadata without interpolation, the
/// audit record of a failed read). The data envelope never leaves
/// the database.
pub async fn find_node_list_item(
  body: FindNode,
) -> mogh_error::Result<NodeListItem> {
  find_node_statement(NODE_LIST_COLS, body)?
    .fetch_optional(pool())
    .await
    .context("Failed to query database")?
    .as_ref()
    .map(node_list_item)
    .context("Failed to find Node with given parameters.")
    .status_code(StatusCode::NOT_FOUND)?
}

/// The node at the path, whole (see [find_node]).
pub async fn find_node_with_path(
  body: FindNodeWithPath,
) -> mogh_error::Result<NodeRecord> {
  node_record(&find_node_row_with_path(body, NODE_RECORD_COLS).await?)
}

/// The node at the path without its contents (see
/// [find_node_list_item]).
pub async fn find_node_list_item_with_path(
  body: FindNodeWithPath,
) -> mogh_error::Result<NodeListItem> {
  node_list_item(
    &find_node_row_with_path(body, NODE_LIST_COLS).await?,
  )
}

/// The row of the active node at the path with `cols`, on an active
/// filesystem only (see [ON_ACTIVE_FILESYSTEM]): the path walked
/// from the root inode (1) one component at a time, each node on
/// the way read for its inode alone. A leading `/` and `.` mean
/// nothing here; a `..` (or a Windows drive prefix) is refused
/// (400) rather than dropped, which read `config/../app.env` as
/// `config/app.env`.
async fn find_node_row_with_path(
  body: FindNodeWithPath,
  cols: &str,
) -> mogh_error::Result<PgRow> {
  let mut components = Vec::new();
  for component in body.path.components() {
    match component {
      std::path::Component::Normal(name) => {
        let name = name.to_str().ok_or_else(|| {
          mogh_error::Error::from(anyhow!("Path is not valid UTF-8"))
            .status_code(StatusCode::BAD_REQUEST)
        })?;
        components.push(name.to_string());
      }
      std::path::Component::RootDir
      | std::path::Component::CurDir => {}
      std::path::Component::ParentDir
      | std::path::Component::Prefix(_) => {
        return Err(
          mogh_error::Error::from(anyhow!(
            "A node path walks down from the filesystem's root: \
            it may not hold '..' or a drive prefix"
          ))
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
    }
  }

  if components.is_empty() {
    return Err(
      mogh_error::Error::from(anyhow!("Path has no components"))
        .status_code(StatusCode::BAD_REQUEST),
    );
  }

  let filesystem = id_uuid(&body.filesystem)?;
  let mut parent: i64 = 1;
  let last = components.len() - 1;
  for (i, component) in components.into_iter().enumerate() {
    let cols = if i == last { cols } else { "inode" };
    let row = query_dyn(format!(
      "SELECT {cols} FROM nodes
       WHERE filesystem = $1 AND parent = $2 AND name = $3
         AND archived IS NULL AND {ON_ACTIVE_FILESYSTEM}
       LIMIT 1"
    ))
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
    if i == last {
      return Ok(row);
    }
    parent = row.try_get::<i64, _>("inode")?;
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
  /// The node's own checkpoint retention, None inherits (checked by
  /// the handler, see `api::write::checkpoint::checked_retention`).
  pub checkpoint_retention: Option<u32>,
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
  allocate_inodes(filesystem, 1, executor).await
}

/// [allocate_inode] for `count` (at least 1) nodes at once: returns
/// the last of the allocated range `last - count + 1 ..= last`.
pub(super) async fn allocate_inodes<'e, E>(
  filesystem: Uuid,
  count: i64,
  executor: E,
) -> mogh_error::Result<i64>
where
  E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
  Ok(
    sqlx::query_scalar::<_, i64>(
      "INSERT INTO inode_counters (filesystem, last_inode)
       VALUES ($1, 1 + $2)
       ON CONFLICT (filesystem)
       DO UPDATE SET last_inode = inode_counters.last_inode + $2
       RETURNING last_inode",
    )
    .bind(filesystem)
    .bind(count)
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
  pub checkpoint:
    Option<crate::db::query::checkpoint::CreateCheckpointQuery>,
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
///
/// Unlike a secret's create, the file's key is not compared with
/// its filesystem's: a copy (CopyNode) keeps the source file's key,
/// which is not the filesystem's while a rotation of it is under
/// way (the re-run of the rotation moves the copy with the rest).
/// A key archived since the caller chose it is refused all the same
/// (the `refuse_archived_encryption_key` trigger, a 409).
async fn insert_node(
  body: CreateNodeQuery,
  mut data: Option<CreateNodeData>,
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
  insert.returning(String::from(NODE_RECORD_COLS));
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
    checkpoint_retention => body
      .checkpoint_retention
      .map(|value| i32::try_from(value).unwrap_or(i32::MAX)),
  });
  if let Some(data) = &mut data {
    // The contents as the row stores them; the text form is not
    // needed past this point (the record is read back).
    let text = std::mem::take(&mut data.data.data);
    let bytes = payload_bytes(&text, &data.data.data_nonce)?;
    drop(text);
    insert
      .set("encryption_key", id_uuid(&data.encryption_key)?)
      .set("data_key", data.data.key.clone())
      .set("data_key_nonce", data.data.key_nonce.clone())
      .set("data_data", bytes)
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
    crate::db::query::checkpoint::create_checkpoint_on(
      &mut tx, checkpoint,
    )
    .await?;
  }
  tx.commit()
    .await
    .context("Failed to commit node create transaction")?;
  Ok(created)
}

/// Writes change active nodes only (400 otherwise), checked up
/// front from the caller's read of the node, so a refused write
/// does no work first (encrypting, pinning the filesystem's key).
/// The write checks again on the node row it locks
/// ([ensure_active_on]). See [Container::ensure_child_writable].
pub async fn ensure_writable(
  name: &str,
  archived: bool,
  filesystem: &FilesystemId,
) -> mogh_error::Result<()> {
  Container::Filesystem
    .ensure_child_writable(name, archived, id_uuid(filesystem)?)
    .await
}

/// [ensure_writable] in the write's transaction, `archived` read on
/// the node row it holds locked, see
/// [Container::ensure_child_active_on].
pub(super) async fn ensure_active_on(
  tx: &mut Transaction<'_, Postgres>,
  name: &str,
  archived: bool,
  filesystem: Uuid,
) -> mogh_error::Result<()> {
  Container::Filesystem
    .ensure_child_active_on(tx, name, archived, filesystem)
    .await
}

/// `filesystem` is the one the caller authorized the update on
/// (its read of the node, see [lock_node_on]). The node is read
/// under its lock in the update's transaction; a reparent takes
/// the locks a move does, in the same order ([move_node], see
/// [lock_trees]): the cycle check and the refusal of an archived
/// node (or one on an archived filesystem, see
/// [ensure_active_on]) decide on the node as it is now, not where
/// the caller's earlier read saw it.
///
/// [move_node]: super::tree::move_node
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
  ensure_active_on(
    &mut tx,
    &node.name,
    node.archived.is_some(),
    filesystem,
  )
  .await?;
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
      JOIN providers p ON p.id = f.provider \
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
    // Re-sending the node's own parent is no move: only a real
    // move checks the destination.
    if let Some(destination) = destination {
      destination.ensure()?;
    }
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
  update.returning(String::from(NODE_RECORD_COLS));
  set_opt_fields!(update, body: {
    parent => body.parent.map(|p| p as i64),
    name,
    perm => body.perm.map(|p| p as i32),
    checkpointing => body.checkpointing.map(|c| c.as_ref().to_string()),
    interpolation => body.interpolation.map(|i| i.as_ref().to_string()),
  });
  update.set_retention(
    body.checkpoint_retention,
    body.clear_checkpoint_retention,
  );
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

/// The path of the node `inode` of `filesystem` (`""` for the root
/// inode), from its parent chain in one query, archived ancestors
/// included: what the file capabilities' path entries are matched
/// against. An inode of no node reads as `""` too (see
/// [find_node_path] to tell it apart).
pub async fn node_path(
  filesystem: &FilesystemId,
  inode: u64,
) -> mogh_error::Result<String> {
  Ok(find_node_path(filesystem, inode).await?.unwrap_or_default())
}

/// [node_path], None for an inode of no node (archived nodes and
/// nodes of an archived filesystem have their path).
pub async fn find_node_path(
  filesystem: &FilesystemId,
  inode: u64,
) -> mogh_error::Result<Option<String>> {
  find_node_path_on(pool(), id_uuid(filesystem)?, inode).await
}

/// [node_path] on `executor`: a write deciding a path inside its
/// transaction reads it there (seeing its own changes).
pub(super) async fn node_path_on<'e, E>(
  executor: E,
  filesystem: Uuid,
  inode: u64,
) -> mogh_error::Result<String>
where
  E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
  Ok(
    find_node_path_on(executor, filesystem, inode)
      .await?
      .unwrap_or_default(),
  )
}

/// [find_node_path] on `executor`.
async fn find_node_path_on<'e, E>(
  executor: E,
  filesystem: Uuid,
  inode: u64,
) -> mogh_error::Result<Option<String>>
where
  E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
  if inode == super::ROOT_INODE {
    return Ok(Some(String::new()));
  }
  sqlx::query_scalar::<_, Option<String>>(
    "WITH RECURSIVE up AS (
       SELECT inode, parent, name, 0 AS depth FROM nodes
       WHERE filesystem = $1 AND inode = $2
       UNION ALL
       SELECT n.inode, n.parent, n.name, up.depth + 1 FROM nodes n
       JOIN up ON n.filesystem = $1 AND n.inode = up.parent
     )
     SELECT string_agg(name, '/' ORDER BY depth DESC) FROM up",
  )
  .bind(filesystem)
  .bind(inode as i64)
  .fetch_one(executor)
  .await
  .context("Failed to query the node's path")
  .map_err(Into::into)
}

/// The length in bytes of the longest path below the folder `inode`
/// of `filesystem`, relative to it (`a/b/c` for `<folder>/a/b/c`),
/// over its active nodes: 0 when it holds none. What a folder
/// landing at a new path brings below it (see
/// `names::ensure_node_path_len`). One recursive query adding up
/// the names' lengths: no path is built, whatever the depth.
/// Archived nodes below it are left out: they come back through a
/// restore, which checks its own landing.
pub async fn deepest_below(
  filesystem: &FilesystemId,
  inode: u64,
) -> mogh_error::Result<usize> {
  let deepest = sqlx::query_scalar::<_, i64>(
    "WITH RECURSIVE down AS (
       SELECT inode, octet_length(name)::bigint AS len FROM nodes
       WHERE filesystem = $1 AND parent = $2 AND archived IS NULL
       UNION ALL
       SELECT n.inode, down.len + 1 + octet_length(n.name)
       FROM nodes n
       JOIN down ON n.filesystem = $1 AND n.parent = down.inode
       WHERE n.archived IS NULL
     )
     SELECT COALESCE(MAX(len), 0) FROM down",
  )
  .bind(id_uuid(filesystem)?)
  .bind(inode as i64)
  .fetch_one(pool())
  .await
  .context("Failed to query the deepest path below the folder")?;
  Ok(deepest as usize)
}

/// Whether the node `inode` of `filesystem`, or an active node below
/// it, holds a retention of its own other than 0 (a finite one): what
/// a copy of it carries to where it lands, as CopyNode copies each
/// node's own settings. One recursive query, stopping at the first
/// such node.
pub async fn finite_retention_in_tree(
  filesystem: &FilesystemId,
  inode: u64,
) -> mogh_error::Result<bool> {
  sqlx::query_scalar::<_, bool>(
    "WITH RECURSIVE tree AS (
       SELECT inode, checkpoint_retention FROM nodes
       WHERE filesystem = $1 AND inode = $2
       UNION ALL
       SELECT n.inode, n.checkpoint_retention
       FROM nodes n
       JOIN tree ON n.filesystem = $1 AND n.parent = tree.inode
       WHERE n.archived IS NULL
     )
     SELECT EXISTS (
       SELECT 1 FROM tree WHERE checkpoint_retention <> 0
     )",
  )
  .bind(id_uuid(filesystem)?)
  .bind(inode as i64)
  .fetch_one(pool())
  .await
  .context("Failed to query the retentions of the copied tree")
  .map_err(Into::into)
}

/// [node_path] for the nodes `ids` (archived ones included, on any
/// filesystem), by id, in one query. An unknown id is absent.
pub async fn node_paths(
  ids: &[Uuid],
) -> mogh_error::Result<HashMap<Uuid, String>> {
  if ids.is_empty() {
    return Ok(HashMap::new());
  }
  Ok(
    sqlx::query_as::<_, (Uuid, String)>(
      "WITH RECURSIVE up AS (
         SELECT id AS node, filesystem, parent, name, 0 AS depth
         FROM nodes WHERE id = ANY($1)
         UNION ALL
         SELECT up.node, n.filesystem, n.parent, n.name, up.depth + 1
         FROM nodes n
         JOIN up ON n.filesystem = up.filesystem AND n.inode = up.parent
       )
       SELECT node, string_agg(name, '/' ORDER BY depth DESC)
       FROM up GROUP BY node",
    )
    .bind(ids)
    .fetch_all(pool())
    .await
    .context("Failed to query the nodes' paths")?
    .into_iter()
    .collect(),
  )
}

/// The walk below the path `entries` of a filesystem (`(path,
/// descendants)`, see `permission::FileScope`), as a query
/// selecting `select` from its rows `down (id, inode, path)`
/// (`$1` the filesystem, `$2` / `$3` the entries' paths and
/// descendants flags): the nodes the entries lead to, archived
/// ones included, those on the way down to an entry, at one, and
/// below a folder entry. The walk descends only where an entry
/// leads, so it reads what the entries cover and the siblings on
/// the way, never the rest of the filesystem.
fn entries_walk_sql(select: &str) -> String {
  // A node is walked into when an entry is at its path, below it
  // (it is on the way), or above it with descendants.
  const LEADS: &str = "EXISTS (SELECT 1 FROM entries e \
    WHERE e.path = {p} OR starts_with(e.path, {p} || '/') \
    OR (e.descendants AND starts_with({p}, e.path || '/')))";
  let leads = |path: &str| LEADS.replace("{p}", path);
  format!(
    "WITH RECURSIVE entries AS (
       SELECT * FROM unnest($2::text[], $3::bool[])
         AS e(path, descendants)
     ),
     down AS (
       SELECT id, inode, name::text AS path FROM nodes
       WHERE filesystem = $1 AND parent = 1 AND {root}
       UNION ALL
       SELECT n.id, n.inode, down.path || '/' || n.name FROM nodes n
       JOIN down ON n.filesystem = $1 AND n.parent = down.inode
       WHERE {child}
     )
     {select}",
    root = leads("name::text"),
    child = leads("(down.path || '/' || n.name)"),
  )
}

/// The ids of the nodes of `filesystem` the path `entries` cover
/// (see [entries_walk_sql]), archived ones included: a node at an
/// entry's path, or below a folder entry (`permission::FileScope`'s
/// rule), decided in Postgres. Only the ids leave it: the paths the
/// walk builds (at most `MAX_NODE_PATH_BYTES` each for a node
/// created since the limit) never reach Core's memory.
pub async fn covered_node_ids(
  filesystem: &FilesystemId,
  entries: &[(String, bool)],
) -> mogh_error::Result<Vec<Uuid>> {
  if entries.is_empty() {
    return Ok(Vec::new());
  }
  let (paths, descendants): (Vec<_>, Vec<_>) =
    entries.iter().cloned().unzip();
  sqlx::query_scalar::<_, Uuid>(sqlx::AssertSqlSafe(
    entries_walk_sql(
      "SELECT id FROM down WHERE EXISTS (SELECT 1 FROM entries e
         WHERE CASE WHEN e.descendants
           THEN starts_with(down.path, e.path || '/')
           ELSE down.path = e.path END)",
    ),
  ))
  .bind(id_uuid(filesystem)?)
  .bind(&paths)
  .bind(&descendants)
  .fetch_all(pool())
  .await
  .context("Failed to query the nodes path entries cover")
  .map_err(Into::into)
}

/// The walk of [entries_walk_sql] itself, every node with its path:
/// what the tests read to see where it descends.
#[cfg(test)]
pub async fn node_paths_under(
  filesystem: &FilesystemId,
  entries: &[(String, bool)],
) -> mogh_error::Result<Vec<(Uuid, String)>> {
  if entries.is_empty() {
    return Ok(Vec::new());
  }
  let (paths, descendants): (Vec<_>, Vec<_>) =
    entries.iter().cloned().unzip();
  sqlx::query_as::<_, (Uuid, String)>(sqlx::AssertSqlSafe(
    entries_walk_sql("SELECT id, path FROM down"),
  ))
  .bind(id_uuid(filesystem)?)
  .bind(&paths)
  .bind(&descendants)
  .fetch_all(pool())
  .await
  .context("Failed to query the node paths of path entries")
  .map_err(Into::into)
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
  query_dyn(format!(
    "SELECT {NODE_RECORD_COLS} FROM nodes \
    WHERE filesystem = $1 AND archived IS NULL AND kind = 'File' \
      AND id = ANY($2)"
  ))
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
///
/// Test fixtures only: the rotation walks the same set a page at a
/// time, reading the key half of the envelopes alone
/// ([crate::db::query::data_key]).
#[cfg(test)]
pub async fn list_unrotated_nodes(
  filesystem: &FilesystemId,
  key: &EncryptionKeyId,
) -> mogh_error::Result<Vec<NodeRecord>> {
  query_dyn(format!(
    "SELECT {NODE_RECORD_COLS} FROM nodes
     WHERE filesystem = $1 AND encryption_key IS NOT NULL
       AND encryption_key IS DISTINCT FROM $2"
  ))
  .bind(id_uuid(filesystem)?)
  .bind(id_uuid(key)?)
  .fetch_all(pool())
  .await
  .context("Failed to query nodes pending key rotation")?
  .iter()
  .map(node_record)
  .collect()
}

/// The distinct active filesystems owning the nodes (the nodes of
/// an archived filesystem serve nothing).
pub async fn active_filesystems_of(
  ids: &[Uuid],
) -> mogh_error::Result<Vec<Uuid>> {
  sqlx::query_scalar(
    "SELECT DISTINCT n.filesystem FROM nodes n
     JOIN filesystems f ON f.id = n.filesystem
     WHERE n.id = ANY($1) AND f.archived IS NULL",
  )
  .bind(ids)
  .fetch_all(pool())
  .await
  .context("Failed to resolve the filesystems of nodes")
  .map_err(Into::into)
}
