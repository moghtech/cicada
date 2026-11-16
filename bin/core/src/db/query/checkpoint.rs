use std::collections::HashMap;

use cicada_client::{
  api::write::UpdateCheckpoint,
  entities::{
    EncryptedData, Iso8601Timestamp,
    checkpoint::{
      CheckpointId, CheckpointListItem, CheckpointSortBy,
      CheckpointTarget,
    },
    encryption_key::EncryptionKeyId,
    environment::EnvironmentId,
    filesystem::FilesystemId,
    typeid::ResourceId as _,
  },
};
use mogh_error::{
  AddStatusCode, AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use sqlx::Row as _;
use uuid::Uuid;

use crate::db::sql::{id_uuid, ids_uuid, parse_id};
use crate::db::{
  payload::payload_bytes,
  pool,
  records::CheckpointRecord,
  row::{
    CHECKPOINT_LIST_COLS, CHECKPOINT_RECORD_COLS,
    checkpoint_list_item, checkpoint_record,
  },
  sql::{
    InsertBuilder, Page, Sort, SortKeys, SortWhitelist,
    UpdateBuilder, bind_terms, encrypted_data_update, query_dyn,
    set_fields, set_opt_fields, terms_clause,
  },
};

impl SortWhitelist for CheckpointSortBy {
  fn sort_keys(self) -> SortKeys {
    match self {
      // The insert trigger numbers a target's checkpoints in the
      // order they are written, so the version order is the
      // creation order. The target's version index carries it.
      CheckpointSortBy::CreatedAt => SortKeys {
        keys: &["version"],
        tiebreak: &[],
        natural_desc: true,
      },
      CheckpointSortBy::Name => SortKeys {
        keys: &["LOWER(name)", "name"],
        tiebreak: &["id"],
        natural_desc: false,
      },
      CheckpointSortBy::Description => SortKeys {
        keys: &["LOWER(description)", "description"],
        tiebreak: &["id"],
        natural_desc: false,
      },
      CheckpointSortBy::UpdatedAt => SortKeys {
        keys: &["updated_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
    }
  }
}

// The native reads, listings, updates and deletes below leave the
// tombstones of versions destroyed through the Vault compatible API
// out (`destroyed_at IS NULL`): a tombstone holds no data, and only
// the Vault version reads and metadata show it (see
// [checkpoint_at_version], [list_versions]).

pub async fn list_checkpoints(
  target: CheckpointTarget,
  terms: &[String],
  page: Page,
  sort: Sort<CheckpointSortBy>,
) -> mogh_error::Result<Vec<CheckpointListItem>> {
  let (target_column, id) = match &target {
    CheckpointTarget::Node(id) => ("node_id", id_uuid(id)?),
    CheckpointTarget::Secret(id) => ("secret_id", id_uuid(id)?),
  };
  let (limit, offset) = page.binds();
  let order = sort.order();
  let terms_sql = terms_clause("name", 4, terms);
  bind_terms(
    query_dyn(format!(
      "SELECT {CHECKPOINT_LIST_COLS} FROM checkpoints
       WHERE {target_column} = $1 AND destroyed_at IS NULL{terms_sql}
       ORDER BY {order}
       LIMIT NULLIF($2, 0) OFFSET $3"
    ))
    .bind(id)
    .bind(limit)
    .bind(offset),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query database for checkpoints")?
  .iter()
  .map(checkpoint_list_item)
  .collect()
}

/// List full checkpoint records (with encrypted data) for a target.
///
/// Test fixtures only: the rotations read the key half of the
/// envelopes alone ([super::data_key]).
#[cfg(test)]
pub async fn list_checkpoint_records(
  target: CheckpointTarget,
) -> mogh_error::Result<Vec<CheckpointRecord>> {
  let (target_column, id) = match &target {
    CheckpointTarget::Node(id) => ("node_id", id_uuid(id)?),
    CheckpointTarget::Secret(id) => ("secret_id", id_uuid(id)?),
  };
  query_dyn(format!(
    "SELECT {CHECKPOINT_RECORD_COLS} FROM checkpoints
     WHERE {target_column} = $1 AND destroyed_at IS NULL
     ORDER BY created_at DESC"
  ))
  .bind(id)
  .fetch_all(pool())
  .await
  .context("Failed to query database for checkpoints")?
  .iter()
  .map(checkpoint_record)
  .collect()
}

/// A checkpoint's list item (no data envelope) by id.
/// The container of a checkpoint: its node's filesystem, or its
/// secret's environment.
#[derive(Debug, Clone)]
pub enum CheckpointContainer {
  Filesystem(FilesystemId),
  Environment(EnvironmentId),
}

/// The containers of `ids`' checkpoints, in one statement: the
/// filesystem of a node's, the environment of a secret's, by
/// checkpoint id. Ids of no checkpoint (or of a destroyed version's
/// tombstone) are left out.
pub async fn checkpoint_containers(
  ids: &[CheckpointId],
) -> mogh_error::Result<HashMap<String, CheckpointContainer>> {
  let rows = sqlx::query(
    "SELECT c.id, n.filesystem, s.environment
     FROM checkpoints c
     LEFT JOIN nodes n ON n.id = c.node_id
     LEFT JOIN secrets s ON s.id = c.secret_id
     WHERE c.id = ANY($1) AND c.destroyed_at IS NULL",
  )
  .bind(ids_uuid(ids)?)
  .fetch_all(pool())
  .await
  .context("Failed to query the containers of checkpoints")?;
  let mut containers = HashMap::with_capacity(rows.len());
  for row in rows {
    let id = CheckpointId::from_u128(
      row.try_get::<Uuid, _>("id")?.as_u128(),
    );
    let container = match (
      row.try_get::<Option<Uuid>, _>("filesystem")?,
      row.try_get::<Option<Uuid>, _>("environment")?,
    ) {
      (Some(filesystem), _) => CheckpointContainer::Filesystem(
        FilesystemId::from_u128(filesystem.as_u128()),
      ),
      (None, Some(environment)) => CheckpointContainer::Environment(
        EnvironmentId::from_u128(environment.as_u128()),
      ),
      (None, None) => continue,
    };
    containers.insert(id.0, container);
  }
  Ok(containers)
}

/// The targets of `ids`' checkpoints, in one statement, by
/// checkpoint id: the node or secret each belongs to. Ids of no
/// checkpoint (or of a destroyed version's tombstone) are left out.
pub async fn checkpoint_targets(
  ids: &[CheckpointId],
) -> mogh_error::Result<HashMap<String, CheckpointTarget>> {
  use cicada_client::entities::{node::NodeId, secret::SecretId};
  let rows = sqlx::query(
    "SELECT id, node_id, secret_id FROM checkpoints
     WHERE id = ANY($1) AND destroyed_at IS NULL",
  )
  .bind(ids_uuid(ids)?)
  .fetch_all(pool())
  .await
  .context("Failed to query the targets of checkpoints")?;
  let mut targets = HashMap::with_capacity(rows.len());
  for row in rows {
    let id = CheckpointId::from_u128(
      row.try_get::<Uuid, _>("id")?.as_u128(),
    );
    let target = match (
      row.try_get::<Option<Uuid>, _>("node_id")?,
      row.try_get::<Option<Uuid>, _>("secret_id")?,
    ) {
      (Some(node), _) => {
        CheckpointTarget::Node(NodeId::from_u128(node.as_u128()))
      }
      (None, Some(secret)) => CheckpointTarget::Secret(
        SecretId::from_u128(secret.as_u128()),
      ),
      (None, None) => continue,
    };
    targets.insert(id.0, target);
  }
  Ok(targets)
}

pub async fn get_checkpoint_list_item(
  checkpoint_id: &str,
) -> mogh_error::Result<CheckpointListItem> {
  query_dyn(format!(
    "SELECT {CHECKPOINT_LIST_COLS} FROM checkpoints
     WHERE id = $1 AND destroyed_at IS NULL"
  ))
  .bind(parse_id::<CheckpointId>(checkpoint_id)?)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for checkpoint")?
  .as_ref()
  .map(checkpoint_list_item)
  .context("No checkpoint found with given ID")
  .status_code(StatusCode::NOT_FOUND)?
}

pub async fn get_checkpoint(
  checkpoint_id: &str,
) -> mogh_error::Result<CheckpointRecord> {
  query_dyn(format!(
    "SELECT {CHECKPOINT_RECORD_COLS} FROM checkpoints \
    WHERE id = $1 AND destroyed_at IS NULL"
  ))
  .bind(parse_id::<CheckpointId>(checkpoint_id)?)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for checkpoint")?
  .as_ref()
  .map(checkpoint_record)
  .context("No checkpoint found with given ID")
  .status_code(StatusCode::NOT_FOUND)?
}

/// A new checkpoint, built by
/// [encrypt_checkpoint](crate::encryption::encrypt_checkpoint):
/// `data` is encrypted on its own, with `id` (generated up front)
/// as associated data, never a copy of the target's envelope.
pub struct CreateCheckpointQuery {
  pub id: CheckpointId,
  pub target: CheckpointTarget,
  pub name: Option<String>,
  pub description: Option<String>,
  pub encryption_key: EncryptionKeyId,
  pub data: EncryptedData,
}

/// Insert a checkpoint, then remove what the target's retention no
/// longer keeps ([prune_checkpoints_on]). Takes the connection so
/// callers can pair the two with the entity's data update in one
/// transaction (the write's transaction).
pub async fn create_checkpoint_on(
  conn: &mut sqlx::PgConnection,
  mut body: CreateCheckpointQuery,
) -> mogh_error::Result<CheckpointRecord> {
  let target = body.target.clone();
  let (node_id, secret_id) = match &body.target {
    CheckpointTarget::Node(id) => (Some(id_uuid(id)?), None),
    CheckpointTarget::Secret(id) => (None, Some(id_uuid(id)?)),
  };
  let mut insert =
    InsertBuilder::with_id("checkpoints", id_uuid(&body.id)?);
  insert.returning(String::from(CHECKPOINT_RECORD_COLS));
  // A file's contents: the text form goes before the bytes are
  // bound.
  let text = std::mem::take(&mut body.data.data);
  let data_data = payload_bytes(&text, &body.data.data_nonce)?;
  drop(text);
  set_fields!(insert, body: {
    node_id => node_id,
    secret_id => secret_id,
    name => body.name.unwrap_or_default(),
    description => body.description.unwrap_or_default(),
    encryption_key => id_uuid(&body.encryption_key)?,
    data_key => body.data.key,
    data_key_nonce => body.data.key_nonce,
    data_data => data_data,
    data_data_nonce => body.data.data_nonce,
  });
  let created = insert
    .fetch_created(&mut *conn)
    .await
    .context("Failed to create Checkpoint on database")
    .map(|row| checkpoint_record(&row))??;
  prune_checkpoints_on(conn, std::slice::from_ref(&target)).await?;
  Ok(created)
}

/// [create_checkpoint_on] for several checkpoints (of distinct
/// targets) in one statement, for the reconcilers' batched writes:
/// each still gets its version from the insert trigger, and the
/// retention of each target is applied after the insert.
pub async fn create_checkpoints_on(
  conn: &mut sqlx::PgConnection,
  checkpoints: Vec<CreateCheckpointQuery>,
) -> mogh_error::Result<()> {
  if checkpoints.is_empty() {
    return Ok(());
  }
  let targets = checkpoints
    .iter()
    .map(|checkpoint| checkpoint.target.clone())
    .collect::<Vec<_>>();
  let len = checkpoints.len();
  let mut ids = Vec::with_capacity(len);
  let mut node_ids = Vec::with_capacity(len);
  let mut secret_ids = Vec::with_capacity(len);
  let mut names = Vec::with_capacity(len);
  let mut descriptions = Vec::with_capacity(len);
  let mut keys = Vec::with_capacity(len);
  let mut data_keys = Vec::with_capacity(len);
  let mut data_key_nonces = Vec::with_capacity(len);
  let mut data_datas = Vec::with_capacity(len);
  let mut data_data_nonces = Vec::with_capacity(len);
  for checkpoint in checkpoints {
    let (node_id, secret_id) = match &checkpoint.target {
      CheckpointTarget::Node(id) => (Some(id_uuid(id)?), None),
      CheckpointTarget::Secret(id) => (None, Some(id_uuid(id)?)),
    };
    ids.push(id_uuid(&checkpoint.id)?);
    node_ids.push(node_id);
    secret_ids.push(secret_id);
    names.push(checkpoint.name.unwrap_or_default());
    descriptions.push(checkpoint.description.unwrap_or_default());
    keys.push(id_uuid(&checkpoint.encryption_key)?);
    data_keys.push(checkpoint.data.key);
    data_key_nonces.push(checkpoint.data.key_nonce);
    data_datas.push(payload_bytes(
      &checkpoint.data.data,
      &checkpoint.data.data_nonce,
    )?);
    data_data_nonces.push(checkpoint.data.data_nonce);
  }
  sqlx::query(
    "INSERT INTO checkpoints (id, node_id, secret_id, name, \
      description, encryption_key, data_key, data_key_nonce, \
      data_data, data_data_nonce, created_at, updated_at) \
    SELECT c.*, $11, $11 \
    FROM UNNEST($1::uuid[], $2::uuid[], $3::uuid[], $4::text[], \
      $5::text[], $6::uuid[], $7::text[], $8::text[], $9::bytea[], \
      $10::text[]) \
      AS c(id, node_id, secret_id, name, description, \
        encryption_key, data_key, data_key_nonce, data_data, \
        data_data_nonce)",
  )
  .bind(ids)
  .bind(node_ids)
  .bind(secret_ids)
  .bind(names)
  .bind(descriptions)
  .bind(keys)
  .bind(data_keys)
  .bind(data_key_nonces)
  .bind(data_datas)
  .bind(data_data_nonces)
  .bind(chrono::Utc::now())
  .execute(&mut *conn)
  .await
  .context("Failed to create Checkpoints on database")?;
  prune_checkpoints_on(conn, &targets).await?;
  Ok(())
}

// ==== RETENTION ====
//
// A target keeps its newest N unnamed checkpoints, N its resolved
// retention: a secret's own, else its environment's, else Core's
// `default_checkpoint_retention`; a file's own, else the nearest
// folder's above it, else its filesystem's, else Core's. 0 keeps
// every checkpoint. Each checkpoint write applies it to its target
// in the same transaction, so a lowered value prunes a target at
// its next checkpoint. Named checkpoints are never removed by it
// and do not count.

tokio::task_local! {
  /// The checkpoints the retention removed while the future
  /// [collect_pruned] runs was running, for its audit records.
  static PRUNED: std::cell::RefCell<Vec<Uuid>>;
}

/// Runs `request`, and hands back with its output the checkpoints
/// the retention removed on the way: ids of rows a transaction
/// removed, which may have rolled back after (the caller's audit
/// record keeps the ones that are gone, see
/// [crate::audit::record_pruned_checkpoints]). Outside it, the
/// retention removes all the same and collects nothing.
pub async fn collect_pruned<F: std::future::Future>(
  request: F,
) -> (F::Output, Vec<CheckpointId>) {
  PRUNED
    .scope(std::cell::RefCell::new(Vec::new()), async move {
      let output = request.await;
      let pruned = PRUNED.with(|pruned| pruned.take());
      (
        output,
        pruned
          .into_iter()
          .map(|id| CheckpointId::from_u128(id.as_u128()))
          .collect(),
      )
    })
    .await
}

/// Of `ids`, those still in the table (tombstones included): what
/// the audit record of a retention leaves out, see
/// [crate::audit::record_pruned_checkpoints].
pub async fn existing_ids(
  ids: &[Uuid],
) -> mogh_error::Result<std::collections::HashSet<Uuid>> {
  Ok(
    sqlx::query_scalar::<_, Uuid>(
      "SELECT id FROM checkpoints WHERE id = ANY($1)",
    )
    .bind(ids)
    .fetch_all(pool())
    .await
    .context("Failed to query database for checkpoints")?
    .into_iter()
    .collect(),
  )
}

/// A DELETE of checkpoints for good, as DeleteCheckpoint and the
/// retention remove them: the rows `selection` (a predicate on the
/// row `c`, after the `with` clause) picks, but never a tombstone
/// nor a target's newest checkpoint (see [ensure_not_newest]), so
/// the version numbers of the others, and the version the Vault
/// compatible API serves, never change.
fn delete_checkpoints_sql(
  with: &str,
  selection: &str,
  returning: &str,
) -> String {
  format!(
    "{with} DELETE FROM checkpoints c
     WHERE {selection}
       AND c.destroyed_at IS NULL
       AND EXISTS(
         SELECT 1 FROM checkpoints n
         WHERE (n.secret_id = c.secret_id OR n.node_id = c.node_id)
           AND n.version > c.version
       )
     RETURNING {returning}"
  )
}

/// The resolved retention (`resolved(target, keep)`) of each secret
/// in `$1`, Core's default `$2`.
const SECRET_RETENTION: &str = "resolved AS (
  SELECT s.id AS target,
    COALESCE(s.checkpoint_retention, e.checkpoint_retention, $2)
      AS keep
  FROM secrets s JOIN environments e ON e.id = s.environment
  WHERE s.id = ANY($1)
)";

/// The resolved retention (`resolved(target, keep)`) of each node in
/// `$1`, Core's default `$2`: the walk up its folders stops at the
/// first with a value (the root, inode 1, has no row), and the
/// CYCLE clause ends it on a corrupt parent loop.
const NODE_RETENTION: &str = "up AS (
  SELECT n.id AS target, n.filesystem, n.parent,
    n.checkpoint_retention AS keep
  FROM nodes n WHERE n.id = ANY($1)
  UNION ALL
  SELECT up.target, up.filesystem, p.parent, p.checkpoint_retention
  FROM up JOIN nodes p
    ON p.filesystem = up.filesystem AND p.inode = up.parent
  WHERE up.keep IS NULL AND up.parent > 1
) CYCLE target, parent SET looped USING trail,
resolved AS (
  SELECT DISTINCT ON (up.target) up.target,
    COALESCE(up.keep, f.checkpoint_retention, $2) AS keep
  FROM up JOIN filesystems f ON f.id = up.filesystem
  ORDER BY up.target, up.keep IS NULL
)";

/// The target's resolved retention, as the prune of its next
/// checkpoint applies it (see the RETENTION notes): 0 keeps every
/// checkpoint. None for a target that does not exist.
pub async fn resolved_retention(
  target: &CheckpointTarget,
) -> mogh_error::Result<Option<u32>> {
  let (resolve, id) = match target {
    CheckpointTarget::Secret(id) => (SECRET_RETENTION, id_uuid(id)?),
    CheckpointTarget::Node(id) => (NODE_RETENTION, id_uuid(id)?),
  };
  let default = i32::try_from(
    crate::config::core_config().default_checkpoint_retention,
  )
  .unwrap_or(i32::MAX);
  let keep = sqlx::query_scalar::<_, i32>(sqlx::AssertSqlSafe(
    format!("WITH RECURSIVE {resolve} SELECT keep FROM resolved"),
  ))
  .bind(vec![id])
  .bind(default)
  .fetch_optional(pool())
  .await
  .context("Failed to resolve the checkpoint retention")?;
  Ok(keep.map(|keep| u32::try_from(keep).unwrap_or_default()))
}

/// Applies the retention of each target ([prune_checkpoints_with],
/// with Core's `default_checkpoint_retention`), on the connection
/// of the checkpoint write. Returns how many checkpoints it
/// removed.
pub async fn prune_checkpoints_on(
  conn: &mut sqlx::PgConnection,
  targets: &[CheckpointTarget],
) -> mogh_error::Result<u64> {
  prune_checkpoints_with(
    conn,
    targets,
    crate::config::core_config().default_checkpoint_retention,
  )
  .await
}

/// Removes, of each target, the unnamed checkpoints beyond its
/// newest N unnamed ones, N its resolved retention with `default`
/// as Core's (see the RETENTION notes above), the way
/// DeleteCheckpoint removes one ([delete_checkpoints_sql]). The
/// statement re-checks the name on each row it removes: a
/// checkpoint named meanwhile stays. Returns how many it removed,
/// and adds their ids to the request's [collect_pruned].
pub async fn prune_checkpoints_with(
  conn: &mut sqlx::PgConnection,
  targets: &[CheckpointTarget],
  default: u32,
) -> mogh_error::Result<u64> {
  let mut secrets = Vec::new();
  let mut nodes = Vec::new();
  for target in targets {
    match target {
      CheckpointTarget::Secret(id) => secrets.push(id_uuid(id)?),
      CheckpointTarget::Node(id) => nodes.push(id_uuid(id)?),
    }
  }
  let default = i32::try_from(default).unwrap_or(i32::MAX);
  let mut removed = Vec::new();
  for (column, ids, resolve) in [
    ("secret_id", secrets, SECRET_RETENTION),
    ("node_id", nodes, NODE_RETENTION),
  ] {
    if ids.is_empty() {
      continue;
    }
    let with = format!(
      "WITH RECURSIVE {resolve},
       ranked AS (
         SELECT c.id, r.keep, row_number() OVER (
           PARTITION BY c.{column} ORDER BY c.version DESC
         ) AS rank
         FROM checkpoints c JOIN resolved r ON c.{column} = r.target
         WHERE r.keep > 0 AND c.name = '' AND c.destroyed_at IS NULL
           AND c.{column} IS NOT NULL
       )"
    );
    let ids = sqlx::query_scalar::<_, Uuid>(sqlx::AssertSqlSafe(
      delete_checkpoints_sql(
        &with,
        "c.id IN (SELECT id FROM ranked WHERE rank > keep) \
        AND c.name = ''",
        "c.id",
      ),
    ))
    .bind(ids)
    .bind(default)
    .fetch_all(&mut *conn)
    .await
    .context("Failed to apply the checkpoint retention")?;
    removed.extend(ids);
  }
  let count = removed.len() as u64;
  let _ =
    PRUNED.try_with(|pruned| pruned.borrow_mut().extend(removed));
  Ok(count)
}

pub async fn update_checkpoint(
  body: UpdateCheckpoint,
) -> mogh_error::Result<CheckpointRecord> {
  let mut update = UpdateBuilder::new("checkpoints");
  update.returning(String::from(CHECKPOINT_RECORD_COLS));
  set_opt_fields!(update, body: { name, description });
  update.condition("destroyed_at IS NULL");
  update
    .fetch_updated(id_uuid(&body.id)?, pool())
    .await
    .context("Failed to update checkpoint")?
    .as_ref()
    .map(checkpoint_record)
    .context("Failed to find checkpoint with given parameters.")
    .status_code(StatusCode::NOT_FOUND)?
}

/// Writes a re-wrapped checkpoint envelope
/// (UpdateCheckpointEncryptionKey / RotateCheckpointEnvelopeKey),
/// compare-and-swap on the envelope it replaces like the key
/// rotations' [rewrap_data_key_if](super::data_key::rewrap_data_key_if):
/// lands only while the row still
/// holds the wrapped DEK `expected_data_key` the caller read and
/// re-wrapped outside any transaction. A checkpoint moved onto
/// another key in between (a key rotation, or a concurrent call)
/// is a conflict (409, retry): written anyway, it would be put
/// back under the key the other write moved it off, which may be
/// deleted next.
pub async fn update_checkpoint_data(
  id: CheckpointId,
  encryption_key: EncryptionKeyId,
  data: EncryptedData,
  expected_data_key: &str,
) -> mogh_error::Result<CheckpointRecord> {
  let mut update = encrypted_data_update(
    "checkpoints",
    id_uuid(&encryption_key)?,
    data,
  )?;
  update.returning(String::from(CHECKPOINT_RECORD_COLS));
  let row = update
    .fetch_updated_if(
      id_uuid(&id)?,
      "data_key",
      expected_data_key.to_string(),
      pool(),
    )
    .await
    .context("Failed to update Checkpoint on database")?;
  match row {
    Some(row) => checkpoint_record(&row),
    None => Err(
      anyhow!("Checkpoint changed concurrently, retry")
        .status_code(StatusCode::CONFLICT),
    ),
  }
}

/// Refuses (400) deleting a target's **newest** checkpoint, naming
/// the first such id among `ids` (unknown ids pass, the delete
/// skips them).
///
/// The newest checkpoint records the target's current value, and
/// its version is the current version the Vault compatible api
/// serves: versions are the MAX over the surviving chain
/// ([current_version]), so deleting it would rewind them and the
/// next write would reuse its number (`?version=N` answering with
/// a different value than a client cached, a `cas` naming the
/// rewound version passing). Vault destroy refuses the current
/// version for the same reason. Purging the target removes its
/// whole chain instead.
///
/// No lock is needed: the newest checkpoint is never deleted this
/// way, so a checkpoint with a newer one keeps it, and a
/// concurrent write only adds newer ones.
async fn ensure_not_newest(
  ids: &[uuid::Uuid],
) -> mogh_error::Result<()> {
  let newest = sqlx::query_as::<_, (uuid::Uuid, String, i32, bool)>(
    "SELECT c.id, c.name, c.version, c.secret_id IS NOT NULL
     FROM checkpoints c
     WHERE c.id = ANY($1)
       AND NOT EXISTS(
         SELECT 1 FROM checkpoints n
         WHERE (n.secret_id = c.secret_id OR n.node_id = c.node_id)
           AND n.version > c.version
       )
     ORDER BY c.id
     LIMIT 1",
  )
  .bind(ids)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for checkpoints")?;
  let Some((id, name, version, secret)) = newest else {
    return Ok(());
  };
  let label = if name.is_empty() {
    CheckpointId::from_u128(id.as_u128()).0
  } else {
    format!("'{name}'")
  };
  let target = if secret { "secret" } else { "file" };
  Err(
    anyhow!(
      "Refusing to delete checkpoint {label} (version {version}): it \
      is the newest checkpoint of its {target}, recording the current \
      value, and deleting it would rewind the version numbers. Delete \
      the {target} itself to remove its checkpoints."
    )
    .status_code(StatusCode::BAD_REQUEST),
  )
}

/// The delete of `$1`'s checkpoints ([delete_checkpoints_sql]): the
/// newest-checkpoint guard of [ensure_not_newest], repeated on the
/// statement itself. Tombstones are left alone, like by every
/// native write.
fn delete_not_newest() -> String {
  delete_checkpoints_sql(
    "",
    "c.id = ANY($1)",
    "c.*, (SELECT k.name FROM encryption_keys k \
    WHERE k.id = c.encryption_key) AS encryption_key_name",
  )
}

/// Deletes a checkpoint for good (checkpoints are not archived).
/// A target's newest checkpoint is refused (400, see
/// [ensure_not_newest]), an unknown id is a 404.
pub async fn delete_checkpoint(
  id: String,
) -> mogh_error::Result<CheckpointRecord> {
  let id = parse_id::<CheckpointId>(&id)?;
  ensure_not_newest(&[id]).await?;
  query_dyn(delete_not_newest())
    .bind(vec![id])
    .fetch_optional(pool())
    .await
    .context("Failed to delete checkpoint")?
    .as_ref()
    .map(checkpoint_record)
    .context("No Checkpoint matching given ID")
    .status_code(StatusCode::NOT_FOUND)?
}

/// [delete_checkpoint] for several ids: refused as a whole (400,
/// nothing deleted) when any of them is its target's newest
/// checkpoint; unknown ids are skipped.
pub async fn batch_delete_checkpoints(
  ids: Vec<CheckpointId>,
) -> mogh_error::Result<Vec<CheckpointRecord>> {
  let ids = ids_uuid(&ids)?;
  ensure_not_newest(&ids).await?;
  query_dyn(delete_not_newest())
    .bind(ids)
    .fetch_all(pool())
    .await
    .context("Failed to delete checkpoints")?
    .iter()
    .map(checkpoint_record)
    .collect()
}

// A target's checkpoint chain carries monotonic version numbers
// (allocated by the assign_checkpoint_version trigger, see the
// checkpoints table). The version queries below serve the Vault
// compatible API (`api/vault`), which presents a secret's chain as
// its KV v2 versions.

fn target_bind(
  target: &CheckpointTarget,
) -> mogh_error::Result<(&'static str, uuid::Uuid)> {
  Ok(match target {
    CheckpointTarget::Node(id) => ("node_id", id_uuid(id)?),
    CheckpointTarget::Secret(id) => ("secret_id", id_uuid(id)?),
  })
}

/// The target's current (highest) version and when it was written.
/// (0, None) when the chain is empty (every checkpoint destroyed).
pub async fn current_version(
  target: &CheckpointTarget,
) -> mogh_error::Result<(i32, Option<Iso8601Timestamp>)> {
  let (target_column, id) = target_bind(target)?;
  let sql = format!(
    "SELECT version, created_at FROM checkpoints
     WHERE {target_column} = $1
     ORDER BY version DESC
     LIMIT 1"
  );
  let latest = sqlx::query_as::<_, (i32, Iso8601Timestamp)>(
    sqlx::AssertSqlSafe(sql),
  )
  .bind(id)
  .fetch_optional(pool())
  .await
  .context("Failed to query database for checkpoint versions")?;
  Ok(match latest {
    Some((version, created_at)) => (version, Some(created_at)),
    None => (0, None),
  })
}

/// One version of the target's chain: (version, created_at,
/// destroyed), see [list_versions].
pub type ChainVersion = (i32, Iso8601Timestamp, bool);

/// The target's checkpoint chain, oldest first: each version with
/// its creation time and whether it was destroyed (a tombstone).
pub async fn list_versions(
  target: &CheckpointTarget,
) -> mogh_error::Result<Vec<ChainVersion>> {
  let (target_column, id) = target_bind(target)?;
  let sql = format!(
    "SELECT version, created_at, destroyed_at IS NOT NULL
     FROM checkpoints
     WHERE {target_column} = $1
     ORDER BY version"
  );
  sqlx::query_as::<_, ChainVersion>(sqlx::AssertSqlSafe(sql))
    .bind(id)
    .fetch_all(pool())
    .await
    .context("Failed to query database for checkpoint versions")
    .map_err(Into::into)
}

/// A version of a target's chain, see [checkpoint_at_version].
pub enum CheckpointVersion {
  /// The checkpoint holding the version.
  Live(Box<CheckpointRecord>),
  /// The version was destroyed: its tombstone keeps the number and
  /// creation time, the data is gone.
  Destroyed { created_at: Iso8601Timestamp },
}

/// The target's given version, if its chain holds it (a checkpoint
/// deleted through the native api leaves none).
pub async fn checkpoint_at_version(
  target: &CheckpointTarget,
  version: i32,
) -> mogh_error::Result<Option<CheckpointVersion>> {
  let (target_column, id) = target_bind(target)?;
  let sql = format!(
    "SELECT {CHECKPOINT_RECORD_COLS} FROM checkpoints
     WHERE {target_column} = $1 AND version = $2"
  );
  let Some(row) = query_dyn(sql)
    .bind(id)
    .bind(version)
    .fetch_optional(pool())
    .await
    .context("Failed to query database for checkpoint")?
  else {
    return Ok(None);
  };
  if row
    .try_get::<Option<Iso8601Timestamp>, _>("destroyed_at")
    .context("Failed to read checkpoint destroyed_at")?
    .is_some()
  {
    return Ok(Some(CheckpointVersion::Destroyed {
      created_at: row
        .try_get("created_at")
        .context("Failed to read checkpoint created_at")?,
    }));
  }
  checkpoint_record(&row)
    .map(|record| Some(CheckpointVersion::Live(Box::new(record))))
}

/// Destroys the given versions of the target's chain (Vault
/// destroy): each one's data and key are cleared for good, and the
/// row stays as a tombstone (`destroyed_at`), so the version keeps
/// its number and shows in the KV metadata as destroyed, like on
/// Vault. Versions already destroyed, or not in the chain, are
/// skipped. Returns the destroyed checkpoint ids for the audit
/// trail.
///
/// The target's newest checkpoint is never destroyed, like by
/// [delete_not_newest]: the caller refuses the current version
/// up front (a clear 400), and the statement repeats the guard,
/// so a destroy racing the write of a new version cannot destroy
/// that version, and the current version is always readable. A
/// version skipped this way is left out of the returned ids.
pub async fn destroy_versions(
  target: &CheckpointTarget,
  versions: &[i32],
) -> mogh_error::Result<Vec<CheckpointId>> {
  let (target_column, id) = target_bind(target)?;
  let sql = format!(
    "UPDATE checkpoints c
     SET destroyed_at = now(), encryption_key = NULL,
       data_key = NULL, data_key_nonce = NULL,
       data_data = NULL, data_data_nonce = NULL
     WHERE c.{target_column} = $1 AND c.version = ANY($2)
       AND c.destroyed_at IS NULL
       AND EXISTS(
         SELECT 1 FROM checkpoints n
         WHERE n.{target_column} = $1 AND n.version > c.version
       )
     RETURNING c.id"
  );
  Ok(
    sqlx::query_scalar::<_, uuid::Uuid>(sqlx::AssertSqlSafe(sql))
      .bind(id)
      .bind(versions)
      .fetch_all(pool())
      .await
      .context("Failed to destroy checkpoints")?
      .into_iter()
      .map(|id| CheckpointId::from_u128(id.as_u128()))
      .collect(),
  )
}
