//! Source-related queries on the filesystems table: which
//! repository or remote Cicada filesystem (on which filesystem
//! provider) populates a filesystem. Flat columns on filesystems;
//! `provider IS NOT NULL` means sourced, and the schema CHECK
//! keeps provider and repo set together.

use cicada_client::entities::{
  encryption_key::EncryptionKeyId, filesystem::FilesystemId,
  filesystem_provider::FilesystemProviderId, typeid::ResourceId as _,
};
use mogh_error::anyhow::Context as _;
use sqlx::{PgTransaction, Row as _, postgres::PgRow};

use crate::db::{
  pool,
  row::get_id,
  sql::{id_uuid, ids_uuid, query_dyn},
};

/// A sourced filesystem's source columns, as the sync engine and
/// the write handlers use them. `synced_commit` is read-only
/// (sync change detection); [set_source] ignores it.
pub struct Source {
  pub filesystem: FilesystemId,
  pub provider: FilesystemProviderId,
  pub repo: String,
  pub git_ref: Option<String>,
  pub subpath: String,
  /// Cicada sources: the remote environments the remote renders
  /// the files with (empty = raw contents).
  pub environments: Vec<String>,
  pub synced_commit: Option<String>,
}

impl Source {
  /// Whether two sources name the same mapping (ignoring the
  /// sync status).
  pub fn same_mapping(&self, other: &Source) -> bool {
    self.filesystem.0 == other.filesystem.0
      && self.provider.0 == other.provider.0
      && self.repo == other.repo
      && self.git_ref == other.git_ref
      && self.subpath == other.subpath
      && self.environments == other.environments
  }
}

fn source_row(r: &PgRow) -> mogh_error::Result<Source> {
  Ok(Source {
    filesystem: get_id::<FilesystemId>(r, "id")?,
    provider: get_id::<FilesystemProviderId>(r, "provider")?,
    repo: r.try_get("repo")?,
    git_ref: r.try_get("git_ref")?,
    subpath: r.try_get("subpath")?,
    environments: r.try_get("source_environments")?,
    synced_commit: r.try_get("synced_commit")?,
  })
}

const SOURCE_COLS: &str = "id, provider, repo, git_ref, subpath, \
  source_environments, synced_commit";

/// Write the filesystem's source columns from the (normalized)
/// config. A source kept with an unchanged provider / repo / ref
/// / subpath / environments keeps its sync status; a changed one
/// resets it, so the next sync reconciles. (The nodes' synced
/// markers stay either way: every marker identifies its content —
/// git blob ids and rendered `ci2:` markers are content addressed
/// (the latter keyed with the filesystem's key), `cicada:`
/// fallbacks name one remote node version — so equal markers mean
/// equal content under any source.)
///
/// `reset_modes`: a move from a Cicada provider to a git one
/// resets the synced nodes' interpolation modes to `Inherit` (the
/// Cicada source set them, git leaves per-node modes alone).
pub async fn set_source(
  tx: &mut PgTransaction<'_>,
  source: &Source,
  reset_modes: bool,
) -> mogh_error::Result<()> {
  // The "unchanged mapping" condition, repeated per status
  // column.
  const SAME: &str = "filesystems.provider \
      IS NOT DISTINCT FROM $2 \
    AND filesystems.repo IS NOT DISTINCT FROM $3 \
    AND filesystems.git_ref IS NOT DISTINCT FROM $4 \
    AND filesystems.subpath = $5 \
    AND filesystems.source_environments = $6";
  query_dyn(format!(
    "UPDATE filesystems SET \
      provider = $2, repo = $3, git_ref = $4, subpath = $5, \
      source_environments = $6, \
      synced_commit = CASE WHEN {SAME} \
        THEN synced_commit ELSE NULL END, \
      last_sync = CASE WHEN {SAME} \
        THEN last_sync ELSE NULL END, \
      last_error = CASE WHEN {SAME} \
        THEN last_error ELSE NULL END \
    WHERE id = $1",
  ))
  .bind(id_uuid(&source.filesystem)?)
  .bind(id_uuid(&source.provider)?)
  .bind(source.repo.clone())
  .bind(source.git_ref.clone())
  .bind(source.subpath.clone())
  .bind(source.environments.clone())
  .execute(&mut **tx)
  .await
  .context("Failed to set the filesystem's source")?;
  if reset_modes {
    sqlx::query(
      "UPDATE nodes SET interpolation = 'Inherit' \
      WHERE filesystem = $1 AND synced_oid IS NOT NULL \
        AND interpolation <> 'Inherit'",
    )
    .bind(id_uuid(&source.filesystem)?)
    .execute(&mut **tx)
    .await
    .context("Failed to reset the synced nodes' modes")?;
  }
  Ok(())
}

/// Clear the filesystem's source columns (no-op without a
/// source), releasing it back to a hand-managed filesystem: its
/// nodes' synced markers are cleared, so a later re-source
/// reconciles hand edits against git instead of trusting stale
/// oids. Only the rows holding one are written (a folder never
/// does), and the marker alone is no content change: their
/// `updated_at`, the devices' content cache key, stays (see
/// `envelope_bump_updated_at`).
pub async fn clear_source(
  tx: &mut PgTransaction<'_>,
  filesystem: &FilesystemId,
) -> mogh_error::Result<()> {
  let released = sqlx::query(
    "UPDATE filesystems SET provider = NULL, repo = NULL, \
    git_ref = NULL, subpath = '', source_environments = '{}', \
    synced_commit = NULL, last_sync = NULL, last_error = NULL \
    WHERE id = $1 AND provider IS NOT NULL",
  )
  .bind(id_uuid(filesystem)?)
  .execute(&mut **tx)
  .await
  .context("Failed to clear the filesystem's source")?
  .rows_affected();
  if released > 0 {
    sqlx::query(
      "UPDATE nodes SET synced_oid = NULL \
      WHERE filesystem = $1 AND synced_oid IS NOT NULL",
    )
    .bind(id_uuid(filesystem)?)
    .execute(&mut **tx)
    .await
    .context("Failed to clear synced markers")?;
  }
  Ok(())
}

/// The filesystem's source, if any (archived filesystems
/// included: sources survive the archive).
pub async fn get_source(
  filesystem: &FilesystemId,
) -> mogh_error::Result<Option<Source>> {
  query_dyn(format!(
    "SELECT {SOURCE_COLS} FROM filesystems \
    WHERE id = $1 AND provider IS NOT NULL",
  ))
  .bind(id_uuid(filesystem)?)
  .fetch_optional(pool())
  .await
  .context("Failed to query the filesystem's source")?
  .as_ref()
  .map(source_row)
  .transpose()
}

/// Every active filesystem sourced from the provider, ordered for
/// deterministic sync runs. Archived filesystems keep their source
/// (it resumes on restore) but are skipped: syncing them would only
/// fail on every poll.
pub async fn list_provider_sources(
  provider: &FilesystemProviderId,
) -> mogh_error::Result<Vec<Source>> {
  query_dyn(format!(
    "SELECT {SOURCE_COLS} FROM filesystems \
    WHERE provider = $1 AND archived IS NULL \
    ORDER BY repo, subpath, id",
  ))
  .bind(id_uuid(provider)?)
  .fetch_all(pool())
  .await
  .context("Failed to query the provider's filesystem sources")?
  .iter()
  .map(source_row)
  .collect()
}

/// The distinct repos the provider's filesystems source, archived
/// filesystems included (their source resumes on restore): the
/// repository caches still in use (`git::collect_caches`).
pub async fn list_provider_repos(
  provider: &FilesystemProviderId,
) -> mogh_error::Result<Vec<String>> {
  sqlx::query_scalar(
    "SELECT DISTINCT repo FROM filesystems \
    WHERE provider = $1 AND repo IS NOT NULL",
  )
  .bind(id_uuid(provider)?)
  .fetch_all(pool())
  .await
  .context("Failed to query the provider's sourced repos")
  .map_err(Into::into)
}

/// The provider sourcing the filesystem, if any: its id, name and
/// whether it is archived. Used by the node write guards and the
/// managed-filesystem errors.
pub async fn source_provider(
  filesystem: &FilesystemId,
) -> mogh_error::Result<Option<(FilesystemProviderId, String, bool)>>
{
  sqlx::query(
    "SELECT p.id, p.name, p.archived IS NOT NULL AS is_archived \
    FROM filesystems f \
    JOIN filesystem_providers p ON p.id = f.provider \
    WHERE f.id = $1",
  )
  .bind(id_uuid(filesystem)?)
  .fetch_optional(pool())
  .await
  .context("Failed to query the filesystem's source provider")?
  .map(|row| -> mogh_error::Result<_> {
    Ok((
      get_id::<FilesystemProviderId>(&row, "id")?,
      row.try_get("name")?,
      row.try_get("is_archived")?,
    ))
  })
  .transpose()
}

/// The full mapping a sync outcome is matched on, see
/// [update_source_status].
const MATCHES: &str = "id = $1 AND provider = $2 AND repo = $3 \
  AND git_ref IS NOT DISTINCT FROM $4 AND subpath = $5 \
  AND source_environments = $6";

/// Record the outcome of one filesystem's sync: the synced commit
/// (Cicada: the sync stamp) on success, or the error (keeping the
/// last synced commit, so an intermittent failure does not force a
/// full reconcile).
///
/// The row is matched on the full mapping that was synced, not
/// just the filesystem: if the source was replaced while the sync
/// ran, the stale outcome silently misses instead of stamping a
/// commit / error onto a mapping it never synced.
pub async fn update_source_status(
  source: &Source,
  outcome: Result<&str, &str>,
) -> mogh_error::Result<()> {
  let (set, value) = match outcome {
    Ok(commit) => (
      "synced_commit = $7, last_sync = now(), last_error = NULL",
      commit,
    ),
    Err(error) => ("last_error = $7", error),
  };
  query_dyn(format!("UPDATE filesystems SET {set} WHERE {MATCHES}"))
    .bind(id_uuid(&source.filesystem)?)
    .bind(id_uuid(&source.provider)?)
    .bind(source.repo.clone())
    .bind(source.git_ref.clone())
    .bind(source.subpath.clone())
    .bind(source.environments.clone())
    .bind(value.to_string())
    .execute(pool())
    .await
    .context("Failed to update filesystem source status")?;
  Ok(())
}

/// Replace the sync stamp (matched like [update_source_status]):
/// a sync about to write content it may not finish sets a
/// placeholder, so the previous stamp does not vouch for a tree the
/// sync may leave partly written.
pub async fn set_synced_commit(
  source: &Source,
  stamp: &str,
) -> mogh_error::Result<()> {
  query_dyn(format!(
    "UPDATE filesystems SET synced_commit = $7 WHERE {MATCHES}"
  ))
  .bind(id_uuid(&source.filesystem)?)
  .bind(id_uuid(&source.provider)?)
  .bind(source.repo.clone())
  .bind(source.git_ref.clone())
  .bind(source.subpath.clone())
  .bind(source.environments.clone())
  .bind(stamp.to_string())
  .execute(pool())
  .await
  .context("Failed to update the filesystem's sync stamp")?;
  Ok(())
}

/// Release the sources of filesystems pointing at providers about
/// to be purged, but only for providers that ARE archived (an
/// active provider in a batch is only archived, keeping its
/// sources): clear the source columns and the nodes' synced
/// markers (only the rows holding one, see [clear_source]), so the
/// filesystems become ordinary hand-managed ones.
pub async fn release_provider_sources(
  tx: &mut PgTransaction<'_>,
  provider_ids: &[uuid::Uuid],
) -> mogh_error::Result<()> {
  let released: Vec<uuid::Uuid> = sqlx::query_scalar(
    "UPDATE filesystems f SET provider = NULL, repo = NULL, \
    git_ref = NULL, subpath = '', source_environments = '{}', \
    synced_commit = NULL, last_sync = NULL, last_error = NULL \
    FROM filesystem_providers p \
    WHERE p.id = f.provider AND f.provider = ANY($1) \
      AND p.archived IS NOT NULL \
    RETURNING f.id",
  )
  .bind(provider_ids)
  .fetch_all(&mut **tx)
  .await
  .context("Failed to release filesystem sources")?;
  if !released.is_empty() {
    sqlx::query(
      "UPDATE nodes SET synced_oid = NULL \
      WHERE filesystem = ANY($1) AND synced_oid IS NOT NULL",
    )
    .bind(&released)
    .execute(&mut **tx)
    .await
    .context("Failed to clear synced markers")?;
  }
  Ok(())
}

/// The providers sourcing a filesystem whose key is one of `keys`,
/// or which holds nodes under one: the syncs a key-wide rotation off
/// a key, or its archive, must not run beside, since a sync writes
/// its files under the keys it read when it started (the node's own
/// on an update, the filesystem's on a create). Archived filesystems
/// count too: a rotation moves their nodes as well, and an archived
/// filesystem still names its key. One pass over the sourced
/// filesystems (`filesystems_provider`), each probed on
/// `nodes_fs_key`.
pub async fn source_providers_of_keys(
  keys: &[EncryptionKeyId],
) -> mogh_error::Result<Vec<FilesystemProviderId>> {
  let providers: Vec<uuid::Uuid> = sqlx::query_scalar(
    "SELECT DISTINCT f.provider FROM filesystems f \
    WHERE f.provider IS NOT NULL \
      AND (f.encryption_key = ANY($1) \
        OR EXISTS (SELECT 1 FROM nodes n \
          WHERE n.filesystem = f.id \
            AND n.encryption_key = ANY($1)))",
  )
  .bind(ids_uuid(keys)?)
  .fetch_all(pool())
  .await
  .context(
    "Failed to list the providers sourcing the key's filesystems",
  )?;
  Ok(
    providers
      .into_iter()
      .map(|id| FilesystemProviderId::from_u128(id.as_u128()))
      .collect(),
  )
}
