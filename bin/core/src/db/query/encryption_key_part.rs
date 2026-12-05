//! The shares of Split keys (`encryption_key_parts`): one row per
//! part, holding the part's share of the key's master key, envelope
//! encrypted under the part (the row's `encryption_key`). See
//! `crate::encryption::split` for what a share is.

use cicada_client::entities::{
  EncryptedData,
  encryption_key::{EncryptionKeyId, EncryptionKeyRecord},
};
use mogh_error::anyhow::Context as _;
use sqlx::{Postgres, Row as _, Transaction, postgres::PgRow};
use uuid::Uuid;

use crate::db::{
  pool,
  row::{ENCRYPTION_KEY_RECORD_COLS, encryption_key_record, get_id},
  sql::{id_uuid, query_dyn},
};

/// The associated data of the share stored at row `id`: the row id
/// behind a domain prefix. Row envelopes are bound to bare typed ids
/// and the kms api to `cicada-kms\0` + its context, so no api
/// decrypting under a part (UnwrapKey under a part holding the kms
/// flag included) can be pointed at a share.
pub fn share_associated_data(id: Uuid) -> String {
  format!("cicada-split\0{id}")
}

/// A share as the loads and rotations read it.
#[derive(Debug, Clone)]
pub struct ShareRow {
  /// The share's own id: its associated data.
  pub id: Uuid,
  /// The Split key the share belongs to.
  pub split_key: EncryptionKeyId,
  pub split_key_name: String,
  /// The part: the key the share rests under.
  pub encryption_key: EncryptionKeyId,
  pub part_name: String,
  pub envelope: EncryptedData,
}

/// A share to store: sealed under its part already.
#[derive(Debug, Clone)]
pub struct NewShare {
  pub id: Uuid,
  /// The part: the key the share is sealed under.
  pub encryption_key: EncryptionKeyId,
  pub envelope: EncryptedData,
}

/// The columns of [ShareRow], over `encryption_key_parts kp` joined
/// to its Split key `s` and its part `pk`.
const SHARE_SELECT: &str = "SELECT kp.id, kp.split_key, \
  s.name AS split_key_name, kp.encryption_key, \
  pk.name AS part_name, kp.share_key, kp.share_key_nonce, \
  kp.share_data, kp.share_data_nonce \
  FROM encryption_key_parts kp \
  JOIN encryption_keys s ON s.id = kp.split_key \
  JOIN encryption_keys pk ON pk.id = kp.encryption_key";

fn share_row(r: &PgRow) -> mogh_error::Result<ShareRow> {
  Ok(ShareRow {
    id: r.try_get("id")?,
    split_key: get_id::<EncryptionKeyId>(r, "split_key")?,
    split_key_name: r.try_get("split_key_name")?,
    encryption_key: get_id::<EncryptionKeyId>(r, "encryption_key")?,
    part_name: r.try_get("part_name")?,
    envelope: EncryptedData {
      key: r.try_get("share_key")?,
      key_nonce: r.try_get("share_key_nonce")?,
      data: r.try_get("share_data")?,
      data_nonce: r.try_get("share_data_nonce")?,
    },
  })
}

/// Every share of the Split key, in position order, read in one
/// statement: a re-split replaces them all in one transaction, so
/// the shares read here are always of one generation.
pub async fn list_shares(
  split_key: &EncryptionKeyId,
) -> mogh_error::Result<Vec<ShareRow>> {
  query_dyn(format!(
    "{SHARE_SELECT} WHERE kp.split_key = $1 ORDER BY kp.position"
  ))
  .bind(id_uuid(split_key)?)
  .fetch_all(pool())
  .await
  .context("Failed to query the shares of the Split key")?
  .iter()
  .map(share_row)
  .collect()
}

/// The shares resting under `part` (one per Split key it is a part
/// of), in id order: what a key-wide rotation off `part` moves.
pub async fn list_shares_under(
  part: &EncryptionKeyId,
) -> mogh_error::Result<Vec<ShareRow>> {
  query_dyn(format!(
    "{SHARE_SELECT} WHERE kp.encryption_key = $1 ORDER BY kp.id"
  ))
  .bind(id_uuid(part)?)
  .fetch_all(pool())
  .await
  .context("Failed to query the Split key shares under the key")?
  .iter()
  .map(share_row)
  .collect()
}

/// The share with its current part, None once it is gone (a
/// re-split replaced it).
pub async fn get_share(
  id: Uuid,
) -> mogh_error::Result<Option<ShareRow>> {
  query_dyn(format!("{SHARE_SELECT} WHERE kp.id = $1"))
    .bind(id)
    .fetch_optional(pool())
    .await
    .context("Failed to query the Split key share")?
    .as_ref()
    .map(share_row)
    .transpose()
}

/// Inserts the Split key's shares, in the order given, on the
/// caller's transaction. Each insert is checked by the schema: its
/// part active (`refuse_archived_encryption_key`), no loop
/// (`ensure_acyclic_key_chain`), one share per part.
pub async fn insert_shares(
  tx: &mut Transaction<'_, Postgres>,
  split_key: Uuid,
  shares: &[NewShare],
) -> mogh_error::Result<()> {
  for (position, share) in shares.iter().enumerate() {
    sqlx::query(
      "INSERT INTO encryption_key_parts (id, split_key, position, \
      encryption_key, share_key, share_key_nonce, share_data, \
      share_data_nonce) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(share.id)
    .bind(split_key)
    .bind(i16::try_from(position + 1).context("Too many shares")?)
    .bind(id_uuid(&share.encryption_key)?)
    .bind(&share.envelope.key)
    .bind(&share.envelope.key_nonce)
    .bind(&share.envelope.data)
    .bind(&share.envelope.data_nonce)
    .execute(&mut **tx)
    .await
    .context("Failed to store the Split key's shares")?;
  }
  Ok(())
}

/// Replaces every share of the Split key with `shares`, on the
/// caller's transaction (the re-split of a parts update).
pub async fn replace_shares(
  tx: &mut Transaction<'_, Postgres>,
  split_key: Uuid,
  shares: &[NewShare],
) -> mogh_error::Result<()> {
  sqlx::query(
    "DELETE FROM encryption_key_parts WHERE split_key = $1",
  )
  .bind(split_key)
  .execute(&mut **tx)
  .await
  .context("Failed to remove the Split key's previous shares")?;
  insert_shares(tx, split_key, shares).await
}

/// Moves the share onto `part`, guarded on the envelope it replaces
/// (the key rotations' compare-and-swap, see
/// [rewrap_data_key_if](super::data_key::rewrap_data_key_if)): it
/// lands only while the row still holds the wrapped share DEK
/// `expected_key`. Returns whether it landed (false for a share
/// replaced by a re-split since).
pub async fn write_share_if(
  id: Uuid,
  part: &EncryptionKeyId,
  envelope: EncryptedData,
  expected_key: &str,
) -> mogh_error::Result<bool> {
  Ok(
    sqlx::query(
      "UPDATE encryption_key_parts SET encryption_key = $2, \
      share_key = $3, share_key_nonce = $4, share_data = $5, \
      share_data_nonce = $6 WHERE id = $1 AND share_key = $7",
    )
    .bind(id)
    .bind(id_uuid(part)?)
    .bind(envelope.key)
    .bind(envelope.key_nonce)
    .bind(envelope.data)
    .bind(envelope.data_nonce)
    .bind(expected_key)
    .execute(pool())
    .await
    .context("Failed to move the Split key share")?
    .rows_affected()
      > 0,
  )
}

/// The Split keys holding a share under `part` (it is one of their
/// parts), archived ones included, by name.
pub async fn split_keys_using(
  part: &EncryptionKeyId,
) -> mogh_error::Result<Vec<EncryptionKeyRecord>> {
  query_dyn(format!(
    "SELECT {ENCRYPTION_KEY_RECORD_COLS} FROM encryption_keys \
    WHERE id IN (SELECT split_key FROM encryption_key_parts \
      WHERE encryption_key = $1) \
    ORDER BY LOWER(name), name"
  ))
  .bind(id_uuid(part)?)
  .fetch_all(pool())
  .await
  .context("Failed to query the Split keys using the key")?
  .iter()
  .map(encryption_key_record)
  .collect()
}

/// The part edges among `ids`: (Split key, part) for every share a
/// Split key among them holds under a key among them, archived keys
/// included (an archived Split key's shares still pin its parts), for
/// [split_layers]. Takes the executor: the batch archive reads them
/// inside its transaction, with the keys locked.
pub async fn part_edges_among<'e, E>(
  executor: E,
  ids: &[Uuid],
) -> mogh_error::Result<Vec<(Uuid, Uuid)>>
where
  E: sqlx::Executor<'e, Database = Postgres>,
{
  sqlx::query_as::<_, (Uuid, Uuid)>(
    "SELECT split_key, encryption_key FROM encryption_key_parts \
    WHERE split_key = ANY($1) AND encryption_key = ANY($1)",
  )
  .bind(ids)
  .fetch_all(executor)
  .await
  .context("Failed to query the parts among the keys")
  .map_err(Into::into)
}

/// The keys of a batch in layers by the part edges among them
/// (`edges`, from [part_edges_among]): every Split key in a layer
/// before the layers of its parts, at any depth of nesting, so no
/// layer holds a Split key and one of its parts. Keys without a
/// Split key among the batch are in the first layer, each layer in
/// the order given. `id` reads an item's key id (None for a
/// malformed one, which goes in the first layer).
///
/// A batch archive (or purge) goes through the layers in order: a
/// Split key archived (or purged) no longer holds its parts in use
/// (or pins them by its shares), whatever the nesting and the order
/// of the request. A batch restore goes in reverse: a Split key comes
/// back after its parts. The key chain is acyclic (the schema's
/// trigger refuses a loop); keys on a loop all the same would end up
/// in a last layer together, where the archive's in-use check
/// refuses them.
pub fn split_layers<T>(
  items: Vec<T>,
  id: impl Fn(&T) -> Option<Uuid>,
  edges: &[(Uuid, Uuid)],
) -> Vec<Vec<T>> {
  // How many Split keys of the batch not yet in a layer each key is
  // a part of.
  let mut users = std::collections::HashMap::<Uuid, usize>::new();
  for (_, part) in edges {
    *users.entry(*part).or_default() += 1;
  }
  let mut layers = Vec::new();
  let mut remaining = items;
  while !remaining.is_empty() {
    let (layer, rest): (Vec<_>, Vec<_>) =
      remaining.into_iter().partition(|item| {
        id(item).is_none_or(|id| {
          users.get(&id).is_none_or(|count| *count == 0)
        })
      });
    if layer.is_empty() {
      layers.push(rest);
      break;
    }
    for (split_key, part) in edges {
      if layer.iter().any(|item| id(item) == Some(*split_key))
        && let Some(count) = users.get_mut(part)
      {
        *count = count.saturating_sub(1);
      }
    }
    layers.push(layer);
    remaining = rest;
  }
  layers
}

/// An active key loading through another one, see
/// [dependent_keys].
#[derive(Debug, Clone)]
pub struct DependentKey {
  pub id: EncryptionKeyId,
  pub name: String,
  pub kms: bool,
}

/// The active keys whose load chain passes through `key`, not `key`
/// itself: the Split keys it is a part of, the External keys behind a
/// provider it bootstraps, and so on up. None of them loads while
/// `key` does not. One walk backward over `encryption_key_edges`
/// (the edges `encryption_key_chain` follows forward); `UNION`
/// visits a key once, so it ends on a loop as well.
pub async fn dependent_keys(
  key: &EncryptionKeyId,
) -> mogh_error::Result<Vec<DependentKey>> {
  let Ok(id) = id_uuid(key) else {
    return Ok(Vec::new());
  };
  sqlx::query(
    "WITH RECURSIVE up AS ( \
      SELECT $1::uuid AS id \
      UNION \
      SELECT e.from_key FROM up \
      JOIN encryption_key_edges e ON e.to_key = up.id \
    ) \
    SELECT k.id, k.name, k.is_kms FROM up \
    JOIN encryption_keys k ON k.id = up.id \
    WHERE k.id <> $1 AND k.archived IS NULL \
    ORDER BY LOWER(k.name), k.name",
  )
  .bind(id)
  .fetch_all(pool())
  .await
  .context("Failed to query the keys loading through the key")?
  .iter()
  .map(|r| {
    Ok(DependentKey {
      id: get_id::<EncryptionKeyId>(r, "id")?,
      name: r.try_get("name")?,
      kms: r.try_get("is_kms")?,
    })
  })
  .collect()
}

/// The name of the first of `keys` the load chain of `key` passes
/// through (`key` itself included). Making `key` a part of such a
/// key would close a loop. None when the chain reaches none of
/// them.
///
/// The read-only pre-check of the handlers doing work before the
/// write (sealing shares, a key-wide rotation), for a 400 before
/// anything moves; the `ensure_acyclic_key_chain` trigger is the
/// race-free guard.
pub async fn key_chain_reaches_key(
  key: &EncryptionKeyId,
  keys: &[Uuid],
) -> mogh_error::Result<Option<String>> {
  if keys.is_empty() {
    return Ok(None);
  }
  sqlx::query_scalar(
    "SELECT k.name FROM encryption_key_chain($1) c \
    JOIN encryption_keys k ON k.id = c.key_id \
    WHERE c.key_id = ANY($2) LIMIT 1",
  )
  .bind(id_uuid(key)?)
  .bind(keys)
  .fetch_optional(pool())
  .await
  .context("Failed to walk the encryption key's load chain")
  .map_err(Into::into)
}

/// Why moving the shares under `from` onto `to` is refused, see
/// [share_move_conflict].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShareMoveConflict {
  /// `to` is already another part of the (named) Split key: it would
  /// hold two of its shares.
  SharedPart(String),
  /// `to` loads through the (named) Split key: the share would rest
  /// under a key loading through it.
  Loop(String),
}

/// Whether a key-wide rotation from `from` onto `to` would move a
/// Split key's share onto another of its parts, or onto a key
/// loading through it. The first such Split key found, by name.
///
/// The read-only pre-check before anything moves; the
/// `encryption_key_parts_distinct` constraint and the
/// `ensure_acyclic_key_chain` trigger are the race-free guards.
pub async fn share_move_conflict(
  from: &EncryptionKeyId,
  to: &EncryptionKeyId,
) -> mogh_error::Result<Option<ShareMoveConflict>> {
  let found = sqlx::query_as::<_, (String, bool, bool)>(
    "SELECT s.name, \
      EXISTS (SELECT 1 FROM encryption_key_parts o \
        WHERE o.split_key = kp.split_key AND o.encryption_key = $2), \
      EXISTS (SELECT 1 FROM encryption_key_chain($2) c \
        WHERE c.key_id = kp.split_key) \
    FROM encryption_key_parts kp \
    JOIN encryption_keys s ON s.id = kp.split_key \
    WHERE kp.encryption_key = $1 \
    ORDER BY LOWER(s.name), s.name",
  )
  .bind(id_uuid(from)?)
  .bind(id_uuid(to)?)
  .fetch_all(pool())
  .await
  .context("Failed to check the Split key shares under the key")?;
  Ok(found.into_iter().find_map(|(name, shared, looped)| {
    if shared {
      Some(ShareMoveConflict::SharedPart(name))
    } else if looped {
      Some(ShareMoveConflict::Loop(name))
    } else {
      None
    }
  }))
}

#[cfg(test)]
mod tests {
  use super::*;

  /// The layers follow the part edges at any depth of nesting,
  /// whatever the order the keys come in: T = Split{S, X} and
  /// S = Split{P, Q}, with a key U outside the nesting and a
  /// malformed id (None).
  #[test]
  fn split_layers_follow_the_nesting() {
    let [t, s, p, q, x, u] =
      [1, 2, 3, 4, 5, 6].map(|n| Some(Uuid::from_u128(n)));
    let edge =
      |a: Option<Uuid>, b: Option<Uuid>| (a.unwrap(), b.unwrap());
    let edges = [edge(t, s), edge(t, x), edge(s, p), edge(s, q)];
    let layers = |items: Vec<Option<Uuid>>| {
      split_layers(items, |item| *item, &edges)
    };
    assert_eq!(
      layers(vec![t, s, p, q, x, u, None]),
      vec![vec![t, u, None], vec![s, x], vec![p, q]]
    );
    assert_eq!(
      layers(vec![None, u, x, q, p, s, t]),
      vec![vec![None, u, t], vec![x, s], vec![q, p]]
    );
    // Restored in reverse: every Split key after its parts.
    let restore = layers(vec![t, s, p, q, x])
      .into_iter()
      .rev()
      .flatten()
      .collect::<Vec<_>>();
    assert_eq!(restore, vec![p, q, s, x, t]);

    // A part shared across the levels (T = Split{S, P},
    // S = Split{P, Q}) waits for the deepest Split key using it.
    let edges = [edge(t, s), edge(t, p), edge(s, p), edge(s, q)];
    assert_eq!(
      split_layers(vec![p, q, s, t], |item| *item, &edges),
      vec![vec![t], vec![s], vec![p, q]]
    );

    // A flat batch: the Split key, then its parts.
    let edges = [edge(s, p), edge(s, q)];
    assert_eq!(
      split_layers(vec![p, s, q], |item| *item, &edges),
      vec![vec![s], vec![p, q]]
    );

    // A loop (which the schema refuses) ends up in a last layer.
    let edges = [edge(p, q), edge(q, p)];
    assert_eq!(
      split_layers(vec![p, q, u], |item| *item, &edges),
      vec![vec![u], vec![p, q]]
    );
  }
}
