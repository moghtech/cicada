//! The dashboard aggregates: resource counts beyond the per-entity
//! `count_*` queries, the health issues, and the audit log activity
//! summary.

use chrono::{DateTime, Utc};
use cicada_client::{
  api::read::{
    AccessCounts, ActivityBucket, ActorActivity, GetActivityResponse,
    MethodActivity, OperationActivity, ResourceActivity,
  },
  entities::{
    device::DeviceId,
    environment::EnvironmentId,
    filesystem::FilesystemId,
    log::actor_id_prefix,
    onboarding_key::OnboardingKeyId,
    typeid::{ResourceId as _, encode},
  },
};
use mogh_error::{StatusCode, anyhow::Context as _};
use sqlx::{Row as _, postgres::PgRow};
use uuid::Uuid;

use super::{
  container::Container,
  log::{
    LogVisibility, VisibilityBind, bind_visibility, visibility_clause,
  },
  search::Principals,
};
use crate::db::{
  pool,
  row::get_id,
  sql::{ids_uuid, query_dyn},
};

/// Active files (not folders) across the given filesystems
/// (None: all active filesystems).
pub async fn count_files(
  filesystems: Option<Vec<Uuid>>,
  nodes: Vec<Uuid>,
) -> mogh_error::Result<i64> {
  Ok(
    sqlx::query_scalar::<_, i64>(
      "SELECT COUNT(*) FROM nodes n
       WHERE n.archived IS NULL AND n.kind = 'File'
         AND ($1::uuid[] IS NULL OR n.filesystem = ANY($1)
           OR n.id = ANY($2))
         AND EXISTS(SELECT 1 FROM filesystems f
           WHERE f.id = n.filesystem AND f.archived IS NULL)",
    )
    .bind(filesystems)
    .bind(nodes)
    .fetch_one(pool())
    .await
    .context("Failed to count files")?,
  )
}

/// What the access control counts cover, each family as its
/// listing shows it to the client (None for a family it sees none
/// of, counted 0).
#[derive(Debug, Default)]
pub struct AccessCountScope {
  pub users: Option<Principals>,
  pub devices: Option<Principals>,
  pub onboarding_keys: Option<Principals>,
  /// The policies counted: those whose groups all fall within the
  /// groups `policy:read` reaches.
  pub policies: Option<Principals>,
  /// The users whose api keys and signing keys are counted
  /// (`user:credential`).
  pub credentials: Option<Principals>,
}

/// [access_counts_in] over every row: the fixture for tests.
#[cfg(test)]
pub async fn access_counts(
  connected: &[DeviceId],
) -> mogh_error::Result<AccessCounts> {
  let every = || {
    Some(Principals {
      groups: None,
      admins: true,
    })
  };
  access_counts_in(
    connected,
    AccessCountScope {
      users: every(),
      devices: every(),
      onboarding_keys: every(),
      policies: every(),
      credentials: every(),
    },
  )
  .await
}

/// The access control counts within `scope`, with the connected
/// device count taken from the given live connection ids (only
/// enabled devices hold a connection, but the intersection is
/// taken anyway).
pub async fn access_counts_in(
  connected: &[DeviceId],
  scope: AccessCountScope,
) -> mogh_error::Result<AccessCounts> {
  let connected = ids_uuid(connected)?;
  let shown = |principals: &Option<Principals>| {
    (
      principals.is_some(),
      principals.as_ref().and_then(|p| p.groups.clone()),
      principals.as_ref().is_some_and(|p| p.admins),
    )
  };
  let (users, user_groups, user_admins) = shown(&scope.users);
  let (devices, device_groups, _) = shown(&scope.devices);
  let (onboarding_keys, onboarding_key_groups, _) =
    shown(&scope.onboarding_keys);
  let (credentials, credential_groups, credential_admins) =
    shown(&scope.credentials);
  let (policies, policy_groups, _) = shown(&scope.policies);
  let row = sqlx::query(
    "WITH
      u AS (SELECT * FROM users
        WHERE $2 AND ($3::text[] IS NULL
         OR (groups <@ $3 AND cardinality(groups) > 0))
          AND ($4 OR NOT admin)),
      d AS (SELECT * FROM devices
        WHERE $5 AND ($6::text[] IS NULL
         OR (groups <@ $6 AND cardinality(groups) > 0))),
      owners AS (SELECT id FROM users
        WHERE $10 AND ($11::text[] IS NULL
         OR (groups <@ $11 AND cardinality(groups) > 0))
          AND ($12 OR NOT admin))
    SELECT
      (SELECT COUNT(*) FROM u) AS users,
      (SELECT COUNT(*) FROM u WHERE enabled) AS enabled_users,
      (SELECT COUNT(*) FROM d) AS devices,
      (SELECT COUNT(*) FROM d WHERE enabled) AS enabled_devices,
      (SELECT COUNT(*) FROM d WHERE id = ANY($1))
        AS connected_devices,
      (SELECT COUNT(*) FROM onboarding_keys
        WHERE $7 AND ($8::text[] IS NULL
         OR (groups <@ $8 AND cardinality(groups) > 0)))
        AS onboarding_keys,
      (SELECT COUNT(*) FROM policies
        WHERE $9 AND ($13::text[] IS NULL
         OR (groups <@ $13 AND cardinality(groups) > 0)))
        AS policies,
      (SELECT COUNT(*) FROM policies
        WHERE $9 AND ($13::text[] IS NULL
         OR (groups <@ $13 AND cardinality(groups) > 0))
          AND enabled)
        AS enabled_policies,
      (SELECT COUNT(*) FROM api_keys
        WHERE user_id IN (SELECT id FROM owners)) AS api_keys,
      (SELECT COUNT(*) FROM signing_keys
        WHERE user_id IN (SELECT id FROM owners)) AS signing_keys",
  )
  .bind(connected)
  .bind(users)
  .bind(user_groups)
  .bind(user_admins)
  .bind(devices)
  .bind(device_groups)
  .bind(onboarding_keys)
  .bind(onboarding_key_groups)
  .bind(policies)
  .bind(credentials)
  .bind(credential_groups)
  .bind(credential_admins)
  .bind(policy_groups)
  .fetch_one(pool())
  .await
  .context("Failed to count access resources")?;
  let count = |col: &str| -> mogh_error::Result<u32> {
    Ok(row.try_get::<i64, _>(col)? as u32)
  };
  Ok(AccessCounts {
    users: count("users")?,
    enabled_users: count("enabled_users")?,
    devices: count("devices")?,
    enabled_devices: count("enabled_devices")?,
    connected_devices: count("connected_devices")?,
    onboarding_keys: count("onboarding_keys")?,
    policies: count("policies")?,
    enabled_policies: count("enabled_policies")?,
    api_keys: count("api_keys")?,
    signing_keys: count("signing_keys")?,
  })
}

/// A filesystem needing attention ([unhealthy_filesystems]).
pub struct FilesystemHealth {
  pub id: FilesystemId,
  pub name: String,
  /// The error of the last sync from its source, if it failed.
  pub last_error: Option<String>,
  /// Its files still under another key than the filesystem's.
  pub unrotated_nodes: u64,
}

/// The active filesystems among `ids` (None: all) whose last sync
/// failed or which hold files under another key than their own, by
/// name. The rotation count is the records' own
/// ([Container::unrotated_col]).
pub async fn unhealthy_filesystems(
  ids: Option<Vec<Uuid>>,
) -> mogh_error::Result<Vec<FilesystemHealth>> {
  let unrotated = Container::Filesystem.unrotated_col("f");
  query_dyn(format!(
    "SELECT id, name, last_error, unrotated_nodes FROM (
       SELECT f.id, f.name, f.last_error, {unrotated}
       FROM filesystems f
       WHERE f.archived IS NULL
         AND ($1::uuid[] IS NULL OR f.id = ANY($1))
     ) h
     WHERE COALESCE(last_error, '') <> '' OR unrotated_nodes > 0
     ORDER BY LOWER(name), name"
  ))
  .bind(ids)
  .fetch_all(pool())
  .await
  .context("Failed to query the unhealthy filesystems")?
  .iter()
  .map(|row| {
    Ok(FilesystemHealth {
      id: get_id(row, "id")?,
      name: row.try_get("name")?,
      last_error: row
        .try_get::<Option<String>, _>("last_error")?
        .filter(|error| !error.is_empty()),
      unrotated_nodes: row.try_get::<i64, _>("unrotated_nodes")?
        as u64,
    })
  })
  .collect()
}

/// The active environments among `ids` (None: all) holding secrets
/// under another key than their own, as `(id, path, count)` by
/// path.
pub async fn unrotated_environments(
  ids: Option<Vec<Uuid>>,
) -> mogh_error::Result<Vec<(EnvironmentId, String, u64)>> {
  let unrotated = Container::Environment.unrotated_col("e");
  query_dyn(format!(
    "SELECT id, path, unrotated_secrets FROM (
       SELECT e.id, e.path, {unrotated}
       FROM environments e
       WHERE e.archived IS NULL
         AND ($1::uuid[] IS NULL OR e.id = ANY($1))
     ) h
     WHERE unrotated_secrets > 0
     ORDER BY LOWER(path), path"
  ))
  .bind(ids)
  .fetch_all(pool())
  .await
  .context("Failed to query the unrotated environments")?
  .iter()
  .map(|row| {
    Ok((
      get_id(row, "id")?,
      row.try_get("path")?,
      row.try_get::<i64, _>("unrotated_secrets")? as u64,
    ))
  })
  .collect()
}

/// An enabled onboarding key expiring soon, or expired
/// ([expiring_onboarding_keys]).
pub struct ExpiringOnboardingKey {
  pub id: OnboardingKeyId,
  pub name: String,
  pub expires_at: DateTime<Utc>,
  /// Already past its expiry, by the database's clock.
  pub expired: bool,
}

/// The enabled onboarding keys expiring within `within_secs`, or
/// expired, among those of `groups` (None: all), soonest first. A
/// key of no group is in no group list, like in the listing.
pub async fn expiring_onboarding_keys(
  groups: Option<Vec<String>>,
  within_secs: i64,
) -> mogh_error::Result<Vec<ExpiringOnboardingKey>> {
  sqlx::query(
    "SELECT id, name, expires_at, expires_at <= now() AS expired
     FROM onboarding_keys
     WHERE enabled AND expires_at IS NOT NULL
       AND expires_at < now() + make_interval(secs => $2)
       AND ($1::text[] IS NULL
         OR (groups <@ $1 AND cardinality(groups) > 0))
     ORDER BY expires_at, id",
  )
  .bind(groups)
  .bind(within_secs as f64)
  .fetch_all(pool())
  .await
  .context("Failed to query the expiring onboarding keys")?
  .iter()
  .map(|row| {
    Ok(ExpiringOnboardingKey {
      id: get_id(row, "id")?,
      name: row.try_get("name")?,
      expires_at: row.try_get("expires_at")?,
      expired: row.try_get("expired")?,
    })
  })
  .collect()
}

/// The bounds of an activity window, already validated: the
/// window starts at local midnight `days - 1` days ago in
/// `timezone`.
pub struct ActivityWindow {
  pub days: u32,
  pub timezone: String,
  pub start: DateTime<Utc>,
}

/// Resolve the window start for `days` days cut in `timezone`,
/// relative to `now` (the resolver passes [Utc::now]; tests pin it
/// to reach the DST cases). A time zone the server cannot resolve
/// is a bad request, not a server error: Postgres rejects an
/// unknown name with SQLSTATE 22023, and a numeric offset past its
/// range (`+25:00`, depending on the server version) with 22009.
///
/// On a day whose local midnight does not exist (a DST jump at
/// 00:00, as Chile has every September) Postgres resolves the
/// start to 01:00 local. Which is still the same local date, ie what
/// the buckets key on.
pub async fn activity_window(
  now: DateTime<Utc>,
  days: u32,
  timezone: String,
) -> mogh_error::Result<ActivityWindow> {
  let start = sqlx::query_scalar::<_, DateTime<Utc>>(
    "SELECT (date_trunc('day', $3::timestamptz AT TIME ZONE $1)
      - make_interval(days => $2::int - 1)) AT TIME ZONE $1",
  )
  .bind(&timezone)
  .bind(days as i32)
  .bind(now)
  .fetch_one(pool())
  .await
  .map_err(|e| {
    let unknown_zone = e.as_database_error().is_some_and(|db| {
      matches!(db.code().as_deref(), Some("22023" | "22009"))
    });
    let e = mogh_error::Error::from(
      mogh_error::anyhow::Error::from(e)
        .context(format!("Failed to resolve time zone '{timezone}'")),
    );
    if unknown_zone {
      e.status_code(StatusCode::BAD_REQUEST)
    } else {
      e
    }
  })?;
  Ok(ActivityWindow {
    days,
    timezone,
    start,
  })
}

/// Sum a count column, reading the NUMERIC `SUM(count)` cast to
/// BIGINT in the queries.
fn total(r: &PgRow, col: &str) -> sqlx::Result<u64> {
  Ok(r.try_get::<i64, _>(col)? as u64)
}

/// The per-day series (every day present), the operation mix and
/// the ranked actors, methods, filesystems and environments of the
/// window, `top` entries per ranked list.
pub async fn activity(
  window: ActivityWindow,
  top: u32,
  visibility: Option<&LogVisibility>,
) -> mogh_error::Result<GetActivityResponse> {
  let ActivityWindow {
    days,
    timezone,
    start,
  } = window;
  let top = top as i64;
  // Two batches of three. The dashboard polls this next to
  // GetCounts, and one page load must not hold every pool
  // connection while periphery requests wait.
  let (buckets, operations, methods) = tokio::try_join!(
    activity_buckets(start, &timezone, days, visibility),
    activity_operations(start, visibility),
    activity_methods(start, top, visibility),
  )?;
  let (actors, filesystems, environments) = tokio::try_join!(
    activity_actors(start, top, visibility),
    activity_filesystems(start, top, visibility),
    activity_environments(start, top, visibility),
  )?;
  Ok(GetActivityResponse {
    days,
    timezone,
    buckets,
    operations,
    methods,
    actors,
    filesystems,
    environments,
  })
}

/// The predicate narrowing an activity query to what a non-admin
/// client sees (see [visibility_clause]), its parameters numbered
/// from `next` on; nothing for an admin.
fn visible_from(
  visibility: Option<&LogVisibility>,
  mut next: usize,
) -> (String, Vec<VisibilityBind>) {
  match visibility {
    Some(visibility) => visibility_clause(visibility, &mut next),
    None => (String::new(), Vec::new()),
  }
}

async fn activity_buckets(
  start: DateTime<Utc>,
  timezone: &str,
  days: u32,
  visibility: Option<&LogVisibility>,
) -> mogh_error::Result<Vec<ActivityBucket>> {
  let (visible, binds) = visible_from(visibility, 4);
  // Both sides are keyed by the local calendar DATE, so a day
  // whose local midnight does not exist (a DST jump at 00:00) is
  // still one bucket the rows join onto (bucketing by local
  // timestamp puts the series at 01:00 and the hits at 00:00, and
  // nothing matches). The series itself steps in plain (zone-less)
  // timestamp arithmetic, so it is exactly `days` days whatever
  // the zone does in between. The window start bound keeps the
  // scan on the created_at index.
  let query = query_dyn(format!(
    "WITH days AS (
      SELECT generate_series(
        ($1 AT TIME ZONE $2)::date::timestamp,
        ($1 AT TIME ZONE $2)::date::timestamp
          + make_interval(days => $3::int - 1),
        interval '1 day'
      )::date AS day
    ), hits AS (
      SELECT (created_at AT TIME ZONE $2)::date AS day,
        operation, error, count
      FROM logs WHERE created_at >= $1{visible}
    )
    SELECT to_char(days.day, 'YYYY-MM-DD') AS date,
      COALESCE(SUM(hits.count) FILTER
        (WHERE hits.operation = 'Read' AND hits.error IS NULL), 0)
        ::BIGINT AS reads,
      COALESCE(SUM(hits.count) FILTER
        (WHERE hits.operation <> 'Read' AND hits.error IS NULL), 0)
        ::BIGINT AS writes,
      COALESCE(SUM(hits.count) FILTER
        (WHERE hits.error IS NOT NULL), 0)::BIGINT AS errors
    FROM days LEFT JOIN hits ON hits.day = days.day
    GROUP BY days.day ORDER BY days.day"
  ))
  .bind(start)
  .bind(timezone.to_string())
  .bind(days as i32);
  bind_visibility(query, binds)
    .fetch_all(pool())
    .await
    .context("Failed to query activity buckets")?
    .iter()
    .map(|r| {
      Ok(ActivityBucket {
        date: r.try_get("date")?,
        reads: total(r, "reads")?,
        writes: total(r, "writes")?,
        errors: total(r, "errors")?,
      })
    })
    .collect()
}

async fn activity_operations(
  start: DateTime<Utc>,
  visibility: Option<&LogVisibility>,
) -> mogh_error::Result<Vec<OperationActivity>> {
  let (visible, binds) = visible_from(visibility, 2);
  let query = query_dyn(format!(
    "SELECT operation, SUM(count)::BIGINT AS requests
    FROM logs WHERE created_at >= $1{visible}
    GROUP BY operation ORDER BY requests DESC, operation"
  ))
  .bind(start);
  bind_visibility(query, binds)
    .fetch_all(pool())
    .await
    .context("Failed to query activity operations")?
    .iter()
    .map(|r| {
      Ok(OperationActivity {
        operation: r
          .try_get::<String, _>("operation")?
          .parse()
          .context("Invalid LogOperation in database")?,
        requests: total(r, "requests")?,
      })
    })
    .collect()
}

async fn activity_methods(
  start: DateTime<Utc>,
  top: i64,
  visibility: Option<&LogVisibility>,
) -> mogh_error::Result<Vec<MethodActivity>> {
  let (visible, binds) = visible_from(visibility, 3);
  let query = query_dyn(format!(
    "SELECT method, SUM(count)::BIGINT AS requests,
      COALESCE(SUM(count) FILTER (WHERE error IS NOT NULL), 0)
        ::BIGINT AS errors
    FROM logs WHERE created_at >= $1{visible}
    GROUP BY method ORDER BY requests DESC, method LIMIT $2"
  ))
  .bind(start)
  .bind(top);
  bind_visibility(query, binds)
    .fetch_all(pool())
    .await
    .context("Failed to query activity methods")?
    .iter()
    .map(|r| {
      Ok(MethodActivity {
        method: r.try_get("method")?,
        requests: total(r, "requests")?,
        errors: total(r, "errors")?,
      })
    })
    .collect()
}

async fn activity_actors(
  start: DateTime<Utc>,
  top: i64,
  visibility: Option<&LogVisibility>,
) -> mogh_error::Result<Vec<ActorActivity>> {
  let (visible, binds) = visible_from(visibility, 3);
  // The name is the snapshot on the actor's latest record, so a
  // renamed user shows under its current name.
  let query = query_dyn(format!(
    "SELECT actor_type, actor_id,
      (array_agg(actor_name ORDER BY created_at DESC))[1] AS name,
      SUM(count)::BIGINT AS requests,
      COALESCE(SUM(count) FILTER (WHERE error IS NOT NULL), 0)
        ::BIGINT AS errors
    FROM logs WHERE created_at >= $1{visible}
    GROUP BY actor_type, actor_id
    ORDER BY requests DESC, name, actor_type, actor_id LIMIT $2"
  ))
  .bind(start)
  .bind(top);
  bind_visibility(query, binds)
    .fetch_all(pool())
    .await
    .context("Failed to query activity actors")?
    .iter()
    .map(|r| {
      let kind = r
        .try_get::<String, _>("actor_type")?
        .parse()
        .context("Invalid ClientType in database")?;
      Ok(ActorActivity {
        kind,
        id: encode(
          actor_id_prefix(kind),
          r.try_get::<Uuid, _>("actor_id")?.as_u128(),
        ),
        name: r.try_get("name")?,
        requests: total(r, "requests")?,
        errors: total(r, "errors")?,
      })
    })
    .collect()
}

fn resource_activity(
  r: &PgRow,
  prefix: &str,
) -> mogh_error::Result<ResourceActivity> {
  Ok(ResourceActivity {
    id: encode(prefix, r.try_get::<Uuid, _>("id")?.as_u128()),
    name: r.try_get("name")?,
    archived: r.try_get("archived")?,
    reads: total(r, "reads")?,
    writes: total(r, "writes")?,
    errors: total(r, "errors")?,
  })
}

/// The reads / writes / errors split shared by the resource
/// rankings, over a `hits(id, operation, error, count)` relation.
const RESOURCE_TOTALS: &str = "\
  COALESCE(SUM(hits.count) FILTER
    (WHERE hits.operation = 'Read' AND hits.error IS NULL), 0)
    ::BIGINT AS reads,
  COALESCE(SUM(hits.count) FILTER
    (WHERE hits.operation <> 'Read' AND hits.error IS NULL), 0)
    ::BIGINT AS writes,
  COALESCE(SUM(hits.count) FILTER
    (WHERE hits.error IS NOT NULL), 0)::BIGINT AS errors";

async fn activity_filesystems(
  start: DateTime<Utc>,
  top: i64,
  visibility: Option<&LogVisibility>,
) -> mogh_error::Result<Vec<ResourceActivity>> {
  let (visible, binds) = visible_from(visibility, 3);
  // A node record carries its owning filesystem; a filesystem
  // record carries the id when addressed by id, else its name is
  // matched against the active filesystems.
  let query = query_dyn(format!(
    "WITH hits AS (
      SELECT COALESCE(l.target_filesystem, l.target_id, f.id) AS id,
        l.operation, l.error, l.count
      FROM logs l
      LEFT JOIN filesystems f ON l.target_type = 'Filesystem'
        AND l.target_id IS NULL AND f.name = l.target_name
        AND f.archived IS NULL
      WHERE l.created_at >= $1
        AND (l.target_filesystem IS NOT NULL
          OR l.target_type = 'Filesystem'){visible}
    )
    SELECT hits.id, f.name, (f.archived IS NOT NULL) AS archived,
      {RESOURCE_TOTALS}
    FROM hits LEFT JOIN filesystems f ON f.id = hits.id
    WHERE hits.id IS NOT NULL
    GROUP BY hits.id, f.name, f.archived
    ORDER BY SUM(hits.count) DESC, f.name, hits.id LIMIT $2"
  ))
  .bind(start)
  .bind(top);
  bind_visibility(query, binds)
    .fetch_all(pool())
    .await
    .context("Failed to query activity filesystems")?
    .iter()
    .map(|r| resource_activity(r, FilesystemId::PREFIX))
    .collect()
}

async fn activity_environments(
  start: DateTime<Utc>,
  top: i64,
  visibility: Option<&LogVisibility>,
) -> mogh_error::Result<Vec<ResourceActivity>> {
  let (visible, binds) = visible_from(visibility, 3);
  // Environment records carry the id when addressed by id, else
  // their path is matched against the active environments; every
  // other environment a record concerns is in its
  // target_environments (a secret's environment, an interpolated
  // read's environments and their ancestors, an inheriting
  // export's ancestors; unresolved paths are NULL elements,
  // skipped).
  let query = query_dyn(format!(
    "WITH hits AS (
      SELECT COALESCE(l.target_id, e.id) AS id,
        l.operation, l.error, l.count
      FROM logs l
      LEFT JOIN environments e ON l.target_id IS NULL
        AND e.path = l.target_name AND e.archived IS NULL
      WHERE l.created_at >= $1 AND l.target_type = 'Environment'{visible}
      UNION ALL
      SELECT env.id, l.operation, l.error, l.count
      FROM logs l, LATERAL unnest(l.target_environments) AS env(id)
      WHERE l.created_at >= $1
        AND l.target_environments IS NOT NULL{visible}
    )
    SELECT hits.id, e.path AS name, (e.archived IS NOT NULL) AS archived,
      {RESOURCE_TOTALS}
    FROM hits LEFT JOIN environments e ON e.id = hits.id
    WHERE hits.id IS NOT NULL
    GROUP BY hits.id, e.path, e.archived
    ORDER BY SUM(hits.count) DESC, e.path, hits.id LIMIT $2"
  ))
  .bind(start)
  .bind(top);
  bind_visibility(query, binds)
    .fetch_all(pool())
    .await
    .context("Failed to query activity environments")?
    .iter()
    .map(|r| resource_activity(r, EnvironmentId::PREFIX))
    .collect()
}
