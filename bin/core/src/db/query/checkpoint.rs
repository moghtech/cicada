use cicada_client::{
  api::write::UpdateCheckpoint,
  entities::{
    EncryptedData, Iso8601Timestamp,
    checkpoint::{
      CheckpointId, CheckpointListItem, CheckpointRecord,
      CheckpointSortBy, CheckpointTarget,
    },
    encryption_key::EncryptionKeyId,
    typeid::ResourceId as _,
  },
};
use mogh_error::{
  AddStatusCode, AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};

use crate::db::sql::{id_uuid, ids_uuid, parse_id};
use crate::db::{
  pool,
  row::{
    CHECKPOINT_LIST_COLS, checkpoint_list_item, checkpoint_record,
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
      CheckpointSortBy::CreatedAt => SortKeys {
        keys: &["created_at", "id"],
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
       WHERE {target_column} = $1{terms_sql}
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
pub async fn list_checkpoint_records(
  target: CheckpointTarget,
) -> mogh_error::Result<Vec<CheckpointRecord>> {
  let (target_column, id) = match &target {
    CheckpointTarget::Node(id) => ("node_id", id_uuid(id)?),
    CheckpointTarget::Secret(id) => ("secret_id", id_uuid(id)?),
  };
  query_dyn(format!(
    "SELECT * FROM checkpoints
     WHERE {target_column} = $1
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
pub async fn get_checkpoint_list_item(
  checkpoint_id: &str,
) -> mogh_error::Result<CheckpointListItem> {
  query_dyn(format!(
    "SELECT {CHECKPOINT_LIST_COLS} FROM checkpoints WHERE id = $1"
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
  sqlx::query("SELECT * FROM checkpoints WHERE id = $1")
    .bind(parse_id::<CheckpointId>(checkpoint_id)?)
    .fetch_optional(pool())
    .await
    .context("Failed to query database for checkpoint")?
    .as_ref()
    .map(checkpoint_record)
    .context("No checkpoint found with given ID")
    .status_code(StatusCode::NOT_FOUND)?
}

pub struct CreateCheckpointQuery {
  pub target: CheckpointTarget,
  pub name: Option<String>,
  pub description: Option<String>,
  pub encryption_key: EncryptionKeyId,
  pub data: EncryptedData,
}

/// Insert a checkpoint. Takes the executor so callers can pair the
/// insert with the entity's data update in one transaction.
pub async fn create_checkpoint_on<'e>(
  executor: impl sqlx::Executor<'e, Database = sqlx::Postgres>,
  body: CreateCheckpointQuery,
) -> mogh_error::Result<CheckpointRecord> {
  let (node_id, secret_id) = match &body.target {
    CheckpointTarget::Node(id) => (Some(id_uuid(id)?), None),
    CheckpointTarget::Secret(id) => (None, Some(id_uuid(id)?)),
  };
  let mut insert = InsertBuilder::new("checkpoints");
  set_fields!(insert, body: {
    node_id => node_id,
    secret_id => secret_id,
    name => body.name.unwrap_or_default(),
    description => body.description.unwrap_or_default(),
    encryption_key => id_uuid(&body.encryption_key)?,
    data_key => body.data.key,
    data_key_nonce => body.data.key_nonce,
    data_data => body.data.data,
    data_data_nonce => body.data.data_nonce,
  });
  insert
    .fetch_created(executor)
    .await
    .context("Failed to create Checkpoint on database")
    .map(|row| checkpoint_record(&row))?
}

pub async fn update_checkpoint(
  body: UpdateCheckpoint,
) -> mogh_error::Result<CheckpointRecord> {
  let mut update = UpdateBuilder::new("checkpoints");
  set_opt_fields!(update, body: { name, description });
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
/// compare-and-swap on the envelope it replaces like
/// [update_checkpoint_data_if]: lands only while the row still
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
  let row = encrypted_data_update(
    "checkpoints",
    id_uuid(&encryption_key)?,
    data,
  )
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

/// [update_checkpoint_data] guarded on the envelope it replaces
/// (the key rotations' compare-and-swap, see
/// `query::node::update_node_data_if`): lands only while the row
/// still holds the wrapped DEK `expected_data_key`. Returns
/// whether it landed.
pub async fn update_checkpoint_data_if(
  id: &CheckpointId,
  encryption_key: &EncryptionKeyId,
  data: EncryptedData,
  expected_data_key: &str,
) -> mogh_error::Result<bool> {
  Ok(
    encrypted_data_update(
      "checkpoints",
      id_uuid(encryption_key)?,
      data,
    )
    .fetch_updated_if(
      id_uuid(id)?,
      "data_key",
      expected_data_key.to_string(),
      pool(),
    )
    .await
    .context("Failed to update Checkpoint on database")?
    .is_some(),
  )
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

/// The newest-checkpoint guard of [ensure_not_newest], repeated on
/// the delete statement itself.
const DELETE_NOT_NEWEST: &str = "DELETE FROM checkpoints c
  WHERE c.id = ANY($1)
    AND EXISTS(
      SELECT 1 FROM checkpoints n
      WHERE (n.secret_id = c.secret_id OR n.node_id = c.node_id)
        AND n.version > c.version
    )
  RETURNING *";

/// Deletes a checkpoint for good (checkpoints are not archived).
/// A target's newest checkpoint is refused (400, see
/// [ensure_not_newest]), an unknown id is a 404.
pub async fn delete_checkpoint(
  id: String,
) -> mogh_error::Result<CheckpointRecord> {
  let id = parse_id::<CheckpointId>(&id)?;
  ensure_not_newest(&[id]).await?;
  sqlx::query(DELETE_NOT_NEWEST)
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
  sqlx::query(DELETE_NOT_NEWEST)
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

/// The target's checkpoint chain as (version, created_at), oldest
/// first.
pub async fn list_versions(
  target: &CheckpointTarget,
) -> mogh_error::Result<Vec<(i32, Iso8601Timestamp)>> {
  let (target_column, id) = target_bind(target)?;
  let sql = format!(
    "SELECT version, created_at FROM checkpoints
     WHERE {target_column} = $1
     ORDER BY version"
  );
  sqlx::query_as::<_, (i32, Iso8601Timestamp)>(sqlx::AssertSqlSafe(
    sql,
  ))
  .bind(id)
  .fetch_all(pool())
  .await
  .context("Failed to query database for checkpoint versions")
  .map_err(Into::into)
}

/// The checkpoint holding the target's given version, if it exists
/// (it may have been destroyed).
pub async fn checkpoint_at_version(
  target: &CheckpointTarget,
  version: i32,
) -> mogh_error::Result<Option<CheckpointRecord>> {
  let (target_column, id) = target_bind(target)?;
  let sql = format!(
    "SELECT * FROM checkpoints
     WHERE {target_column} = $1 AND version = $2"
  );
  query_dyn(sql)
    .bind(id)
    .bind(version)
    .fetch_optional(pool())
    .await
    .context("Failed to query database for checkpoint")?
    .as_ref()
    .map(checkpoint_record)
    .transpose()
}

/// Permanently removes the given versions of the target's chain
/// (Vault destroy). Returns the deleted checkpoint ids for the
/// audit trail.
///
/// The target's newest checkpoint is never removed, like
/// [DELETE_NOT_NEWEST]: the caller refuses the current version
/// up front (a clear 400), and the statement repeats the guard,
/// so a destroy racing the write of a new version cannot remove
/// that version and rewind the chain. A version skipped this way
/// is left out of the returned ids.
pub async fn destroy_versions(
  target: &CheckpointTarget,
  versions: &[i32],
) -> mogh_error::Result<Vec<CheckpointId>> {
  let (target_column, id) = target_bind(target)?;
  let sql = format!(
    "DELETE FROM checkpoints c
     WHERE c.{target_column} = $1 AND c.version = ANY($2)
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
      .context("Failed to delete checkpoints")?
      .into_iter()
      .map(|id| CheckpointId::from_u128(id.as_u128()))
      .collect(),
  )
}
