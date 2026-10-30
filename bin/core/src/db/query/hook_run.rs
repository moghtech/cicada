use cicada_client::{
  api::write::ReportHookRun,
  entities::hook_run::{HookRunRecord, HookRunSortBy},
};
use mogh_error::anyhow::Context as _;
use uuid::Uuid;

use crate::db::{
  pool,
  query::log::truncate_log_error,
  row::hook_run_record,
  sql::{
    InsertBuilder, Page, Sort, SortKeys, SortWhitelist, bind_terms,
    query_dyn, terms_clause,
  },
};

/// The longest `hook` and `action` a run row stores, in bytes: a
/// spec can be long, but never needs more than this to recognize.
/// Longer values are stored cut ([truncate_log_error]'s marker),
/// never refused: a run report must not bounce on its size.
pub const MAX_HOOK_RUN_TEXT_BYTES: usize = 2048;

/// The longest `error` a run row stores, like the audit rows'.
pub const MAX_HOOK_RUN_ERROR_BYTES: usize = 4096;

/// The longest `output` a run row stores: room for an exec's two
/// streams as the periphery bounds them (4 KiB each).
pub const MAX_HOOK_RUN_OUTPUT_BYTES: usize = 8192;

/// The most mount (mountpoint, environment) entries a run row
/// keeps, and the longest entry: a wave never names more mounts
/// than the device configures.
pub const MAX_HOOK_RUN_MOUNTS: usize = 64;
pub const MAX_HOOK_RUN_MOUNT_BYTES: usize = 1024;

impl SortWhitelist for HookRunSortBy {
  fn sort_keys(self) -> SortKeys {
    match self {
      HookRunSortBy::CreatedAt => SortKeys {
        keys: &["created_at", "id"],
        tiebreak: &[],
        natural_desc: true,
      },
      HookRunSortBy::Hook => SortKeys {
        keys: &["LOWER(hook)", "hook"],
        tiebreak: &["created_at DESC", "id DESC"],
        natural_desc: false,
      },
      HookRunSortBy::Duration => SortKeys {
        keys: &["duration_ms"],
        tiebreak: &["created_at DESC", "id DESC"],
        natural_desc: true,
      },
    }
  }
}

/// Records one hook run the device reported, every field cut to its
/// bound (see the constants above): telemetry is stored as it fits,
/// never refused on its size. The insert then cuts the device's log
/// to its `cap` newest rows (the `device_log_retention_cap` core
/// config; 0 caps nothing), one index probe on the device's own
/// rows, so the log never waits on the hourly pass. Not one
/// transaction on purpose: a prune that fails leaves an extra row
/// for [prune_hook_runs_over_cap] to take, never the report.
pub async fn create_hook_run(
  device_id: Uuid,
  cap: u32,
  body: ReportHookRun,
) -> mogh_error::Result<HookRunRecord> {
  let list = |entries: Vec<String>| {
    entries
      .into_iter()
      .take(MAX_HOOK_RUN_MOUNTS)
      .map(|entry| {
        truncate_log_error(entry, MAX_HOOK_RUN_MOUNT_BYTES)
      })
      .collect::<Vec<_>>()
  };
  // The wire counts clamp into the columns: attempts start at 1,
  // and a duration past i64 (a clock gone wrong) pins at the max.
  let count = |value: u32| value.clamp(1, i32::MAX as u32) as i32;
  let mut insert = InsertBuilder::new("hook_runs");
  insert
    .set("device_id", device_id)
    .set(
      "hook",
      truncate_log_error(body.hook, MAX_HOOK_RUN_TEXT_BYTES),
    )
    .set(
      "action",
      truncate_log_error(body.action, MAX_HOOK_RUN_TEXT_BYTES),
    )
    .set("trigger", body.trigger.as_ref().to_string())
    .set("mounts", list(body.mounts))
    .set("mountpoints", list(body.mountpoints))
    .set("environments", list(body.environments))
    .set("attempt", count(body.attempt))
    .set("max_attempts", count(body.max_attempts))
    .set(
      "duration_ms",
      i64::try_from(body.duration_ms).unwrap_or(i64::MAX),
    )
    .set(
      "error",
      body.error.map(|error| {
        truncate_log_error(error, MAX_HOOK_RUN_ERROR_BYTES)
      }),
    )
    .set(
      "output",
      body
        .output
        .map(|output| {
          truncate_log_error(output, MAX_HOOK_RUN_OUTPUT_BYTES)
        })
        .filter(|output| !output.is_empty()),
    );
  let record = insert
    .fetch_created(pool())
    .await
    .context("Failed to create Hook Run on database")
    .map(|row| hook_run_record(&row))??;
  if cap > 0 {
    sqlx::query(
      "DELETE FROM hook_runs \
      WHERE device_id = $1 AND id NOT IN (\
        SELECT id FROM hook_runs WHERE device_id = $1 \
        ORDER BY created_at DESC, id DESC LIMIT $2)",
    )
    .bind(device_id)
    .bind(i64::from(cap))
    .execute(pool())
    .await
    .context("Failed to prune Hook Runs to the device cap")?;
  }
  Ok(record)
}

/// One device's hook runs, filtered, sorted and paginated. The
/// terms match what a row shows: the hook, the action, the mounts,
/// and what the run reported or failed with. No index serves the
/// match, which the per-device cap keeps cheap.
pub async fn list_hook_runs(
  device_id: Uuid,
  failed: Option<bool>,
  terms: &[String],
  page: Page,
  sort: Sort<HookRunSortBy>,
) -> mogh_error::Result<Vec<HookRunRecord>> {
  let (limit, offset) = page.binds();
  let order = sort.order();
  let failed_clause = match failed {
    Some(true) => " AND error IS NOT NULL",
    Some(false) => " AND error IS NULL",
    None => "",
  };
  let searched = "(hook || ' ' || action || ' ' \
    || array_to_string(mounts, ' ') || ' ' \
    || coalesce(error, '') || ' ' || coalesce(output, ''))";
  let sql = format!(
    "SELECT * FROM hook_runs \
    WHERE device_id = $3{failed_clause}{} \
    ORDER BY {order} \
    LIMIT NULLIF($1, 0) OFFSET $2",
    terms_clause(searched, 4, terms)
  );
  let query = query_dyn(sql).bind(limit).bind(offset).bind(device_id);
  bind_terms(query, terms)
    .fetch_all(pool())
    .await
    .context("Failed to query for Hook Runs")?
    .iter()
    .map(hook_run_record)
    .collect()
}

/// Deletes up to `batch` of the oldest hook runs created before
/// `cutoff` (the `device_log_retention_days` window), returning how
/// many went. Batched like [prune_logs_before]: callers repeat
/// until a batch comes back empty.
///
/// [prune_logs_before]: crate::db::query::log::prune_logs_before
pub async fn prune_hook_runs_before(
  cutoff: chrono::DateTime<chrono::Utc>,
  batch: i64,
) -> mogh_error::Result<u64> {
  Ok(
    sqlx::query(
      "DELETE FROM hook_runs WHERE ctid IN (\
        SELECT ctid FROM hook_runs WHERE created_at < $1 \
        ORDER BY created_at LIMIT $2)",
    )
    .bind(cutoff)
    .bind(batch)
    .execute(pool())
    .await
    .context("Failed to prune Hook Runs")?
    .rows_affected(),
  )
}

/// Deletes every hook run past its device's `cap` newest rows (the
/// `device_log_retention_cap`), returning how many went: the
/// backstop behind [create_hook_run]'s own prune, for a cap lowered
/// in the config and for the rare insert whose prune failed. One
/// statement over the whole table, which the cap itself keeps small
/// (devices × cap rows plus whatever those two cases left).
pub async fn prune_hook_runs_over_cap(
  cap: i64,
) -> mogh_error::Result<u64> {
  Ok(
    sqlx::query(
      "DELETE FROM hook_runs WHERE id IN (\
        SELECT id FROM (\
          SELECT id, row_number() OVER (\
            PARTITION BY device_id \
            ORDER BY created_at DESC, id DESC) AS n \
          FROM hook_runs) ranked \
        WHERE n > $1)",
    )
    .bind(cap)
    .execute(pool())
    .await
    .context("Failed to prune Hook Runs over the device cap")?
    .rows_affected(),
  )
}
