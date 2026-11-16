//! The writes of a node's contents (its data envelope): the
//! checkpointed writes and their compare-and-swap form, and the
//! envelope re-wraps.

use cicada_client::entities::{
  EncryptedData, encryption_key::EncryptionKeyId,
  filesystem::FilesystemId, node::NodeId,
};
use mogh_error::{
  AddStatusCode as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use uuid::Uuid;

use super::crud::ensure_active_on;
use crate::db::{
  pool,
  records::NodeRecord,
  row::{NODE_RECORD_COLS, node_record},
  sql::{UpdateBuilder, encrypted_data_update, id_uuid},
};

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
    encrypted_data_update("nodes", id_uuid(encryption_key)?, data)?;
  update.returning(String::from(NODE_RECORD_COLS));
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
/// they are. Compare-and-swap on the envelope it replaces, like the
/// key rotations' [rewrap_data_key_if](crate::db::query::data_key::rewrap_data_key_if):
/// the write lands only while the row still
/// holds the wrapped DEK `expected_data_key` the caller read and
/// re-wrapped outside any transaction. A row written (or re-keyed,
/// or moved and re-keyed) in between is a conflict (409, retry):
/// written anyway, the rotation would revert the newer contents to
/// the re-wrapped old ones and leave `size` / `synced_oid`
/// describing contents the row no longer holds.
///
/// The node is locked first, for the refusal of an archived node
/// (or one on an archived filesystem, see [ensure_active_on]).
pub async fn update_node_envelope(
  id: NodeId,
  encryption_key: EncryptionKeyId,
  data: EncryptedData,
  expected_data_key: &str,
) -> mogh_error::Result<NodeRecord> {
  let id = id_uuid(&id)?;
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  let (name, filesystem, archived): (String, Uuid, bool) =
    sqlx::query_as(
      "SELECT name, filesystem, archived IS NOT NULL FROM nodes
       WHERE id = $1
       FOR NO KEY UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .context("Failed to query database for node")?
    .context("No node found with given ID")
    .status_code(StatusCode::NOT_FOUND)?;
  ensure_active_on(&mut tx, &name, archived, filesystem).await?;
  let mut update =
    encrypted_data_update("nodes", id_uuid(&encryption_key)?, data)?;
  update.returning(String::from(NODE_RECORD_COLS));
  let row = update
    .fetch_updated_if(
      id,
      "data_key",
      expected_data_key.to_string(),
      &mut *tx,
    )
    .await
    .context("Failed to update Node on database")?;
  let node = match row {
    Some(row) => node_record(&row)?,
    None => {
      return Err(
        mogh_error::Error::from(anyhow!(
          "Node data changed concurrently, retry"
        ))
        .status_code(StatusCode::CONFLICT),
      );
    }
  };
  tx.commit()
    .await
    .context("Failed to commit node envelope update")?;
  Ok(node)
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
  checkpoint: Option<
    crate::db::query::checkpoint::CreateCheckpointQuery,
  >,
) -> mogh_error::Result<NodeRecord> {
  write_node_data_checkpointed(
    id,
    filesystem,
    encryption_key,
    data,
    size,
    checkpoint,
    None,
  )
  .await?
  .context("Failed to update Node on database: No update result")
  .map_err(Into::into)
}

/// [update_node_data_checkpointed] as a compare-and-swap on the
/// contents the caller read, for a read-modify-write (the byte
/// write, which splices into them): the write lands only while the
/// node still holds the envelope whose wrapped DEK is
/// `expected_data_key` (`None`: still no data). Every write and
/// re-wrap stores a fresh DEK, so any write committed since the
/// read shows. `Ok(None)` then, and nothing is written: the
/// caller's contents are stale, and writing them would drop that
/// write.
pub async fn update_node_data_checkpointed_if(
  id: NodeId,
  filesystem: &FilesystemId,
  encryption_key: EncryptionKeyId,
  data: EncryptedData,
  size: u64,
  checkpoint: Option<
    crate::db::query::checkpoint::CreateCheckpointQuery,
  >,
  expected_data_key: Option<&str>,
) -> mogh_error::Result<Option<NodeRecord>> {
  write_node_data_checkpointed(
    id,
    filesystem,
    encryption_key,
    data,
    size,
    checkpoint,
    Some(expected_data_key),
  )
  .await
}

/// The transaction behind [update_node_data_checkpointed] (no
/// `expected` envelope: whatever the node holds is replaced) and
/// [update_node_data_checkpointed_if] (`Some`: only the envelope
/// with that wrapped DEK, or no data, else `Ok(None)`).
async fn write_node_data_checkpointed(
  id: NodeId,
  filesystem: &FilesystemId,
  encryption_key: EncryptionKeyId,
  data: EncryptedData,
  size: u64,
  checkpoint: Option<
    crate::db::query::checkpoint::CreateCheckpointQuery,
  >,
  expected: Option<Option<&str>>,
) -> mogh_error::Result<Option<NodeRecord>> {
  let mut tx = pool()
    .begin()
    .await
    .context("Failed to start transaction")?;
  // The node alone: locked in a join, a row that moved while the
  // lock waited would be re-checked against the filesystem row the
  // statement joined before the wait, and drop out (404).
  let (name, on, node_key, data_key, archived): (
    String,
    Uuid,
    Option<Uuid>,
    Option<String>,
    bool,
  ) = sqlx::query_as(
    "SELECT name, filesystem, encryption_key, data_key,
       archived IS NOT NULL
     FROM nodes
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
  ensure_active_on(&mut tx, &name, archived, filesystem).await?;
  // Stale contents: nothing written, the transaction rolls back.
  if let Some(expected) = expected
    && data_key.as_deref() != expected
  {
    return Ok(None);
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
    crate::db::query::checkpoint::create_checkpoint_on(
      &mut tx, checkpoint,
    )
    .await?;
  }
  tx.commit()
    .await
    .context("Failed to commit node data update")?;
  Ok(Some(node))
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
