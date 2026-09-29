//! The in-process change-event bus: writes (and Core's own
//! reconciliation) publish [ChangeEvent]s, fanned out to connected
//! devices whose declared interest matches. Policy writes, which
//! change the interest itself, queue theirs for the devices they
//! change instead ([PolicyChange]). Events carry no
//! content — a device reacts by running its (change-gated) sync
//! over its socket — and delivery is best-effort: devices bound
//! staleness with a periodic reconcile, so a dropped or coalesced
//! event is never a correctness problem.
//!
//! If multi-core ever happens, [publish] is the seam where a
//! cross-instance channel (eg. Postgres LISTEN/NOTIFY) slots in.

use std::{collections::HashSet, sync::Arc};

use axum::http::StatusCode;
use cicada_client::{
  api::ws::{ChangeEvent, MountInfo},
  entities::{
    environment::EnvironmentId, filesystem::FilesystemId,
    policy::PolicyId, typeid::ResourceId as _,
  },
};
use futures_util::{StreamExt as _, stream};
use mogh_error::anyhow::Context as _;

use crate::api::write::WriteRequest;
use crate::auth::middleware::Client;
use crate::db::{pool, sql::ids_uuid};
use crate::ws::{
  registry::{self, DeviceConnection, Interest},
  resolve_interest_checked,
};

/// Fans one event out to every matching connection.
pub fn publish(event: ChangeEvent) {
  for conn in registry::connections() {
    if conn.is_cancelled() {
      continue;
    }
    let matches = registry::lock(&conn.interest).matches(&event);
    if matches {
      registry::lock(&conn.pending_events).push(&event);
      conn.event_notify.notify_one();
    }
  }
}

pub fn publish_many(events: Vec<ChangeEvent>) {
  for event in events {
    publish(event);
  }
}

/// How many connections a policy write resolves the interest of
/// at once.
const POLICY_RESOLVE_CONCURRENCY: usize = 8;

/// What a policy write changes for the connected devices. The
/// catch-all [ChangeEvent::AllChanged] goes only to the devices
/// whose mounts the write grants or revokes something for: sent to
/// every device, it would resync every mount and fire every FUSE
/// mount's change hooks on each policy save.
///
/// Taken [before](PolicyChange::before) the write, it resolves the
/// interest of every connected device sharing a group with the
/// policies (a policy grants nothing to any other device).
/// [Published](PolicyChange::publish) once the write succeeded, it
/// resolves them again and compares what their mounts are served
/// ([Interest::serves_same]). A device that connected, or declared
/// other mounts, after the first resolution is compared with the
/// interest it stores instead, which was resolved when it connected
/// (or declared them) and, like the sync it ran then, can predate
/// the write. A resolution failing either time
/// cannot tell, so that device gets the event anyway. The new
/// interest also replaces the connection's, so the write narrows
/// or widens the device's events right away instead of at its next
/// periodic recheck.
pub struct PolicyChange {
  /// The groups whose devices the write can affect, `None` for
  /// every device.
  affected: Option<HashSet<String>>,
  /// The connections the write can affect, each with the mounts
  /// its interest was resolved from and that interest (`None` when
  /// the resolution failed).
  before:
    Vec<(Arc<DeviceConnection>, Vec<MountInfo>, Option<Interest>)>,
}

impl PolicyChange {
  /// Resolves, before the write, the interest of the connections
  /// it can affect: the devices sharing a group with `groups` (the
  /// groups the write sets) or with the current groups of
  /// `policies` (the policies it updates or deletes).
  pub async fn before(
    policies: &[PolicyId],
    groups: &[String],
  ) -> PolicyChange {
    // Nothing to resolve, nor to look the groups up for: a device
    // connecting during the write is compared at the publish,
    // whatever its groups.
    if registry::is_empty() {
      return PolicyChange {
        affected: None,
        before: Vec::new(),
      };
    }
    let affected = affected_groups(policies, groups).await;
    let conns = registry::connections()
      .into_iter()
      .filter(|conn| {
        !conn.is_cancelled() && can_affect(affected.as_ref(), conn)
      })
      .collect::<Vec<_>>();
    let before = stream::iter(conns)
      .map(|conn| async move {
        let mounts = registry::lock(&conn.mounts).clone();
        let (interest, exact) = resolve_interest_checked(
          &Client::Device(conn.device.clone()),
          &mounts,
        )
        .await;
        (conn, mounts, exact.then_some(interest))
      })
      .buffer_unordered(POLICY_RESOLVE_CONCURRENCY)
      .collect()
      .await;
    PolicyChange { affected, before }
  }

  /// After the write succeeded: resolves again the interest of the
  /// connections it can affect (those resolved before it, and
  /// those that connected meanwhile), stores it, and queues
  /// [ChangeEvent::AllChanged] for the connections whose mounts are
  /// served something else now.
  pub async fn publish(self) {
    let PolicyChange { affected, before } = self;
    // The connections registered since (a device connecting or
    // reconnecting during the write), which [PolicyChange::before]
    // did not resolve.
    let joined = {
      let resolved = before
        .iter()
        .map(|(conn, ..)| Arc::as_ptr(conn))
        .collect::<HashSet<_>>();
      registry::connections()
        .into_iter()
        .filter(|conn| {
          !conn.is_cancelled()
            && can_affect(affected.as_ref(), conn)
            && !resolved.contains(&Arc::as_ptr(conn))
        })
        .map(|conn| (conn, None))
        .collect::<Vec<_>>()
    };
    let conns = before
      .into_iter()
      .map(|(conn, mounts, interest)| {
        (conn, Some((mounts, interest)))
      })
      .chain(joined);
    stream::iter(conns)
      .for_each_concurrent(
        POLICY_RESOLVE_CONCURRENCY,
        |(conn, before)| refresh_interest(conn, before),
      )
      .await;
  }
}

/// Whether a policy write affecting the devices of the `affected`
/// groups (`None`: every device) can change what the connection's
/// device is permitted.
fn can_affect(
  affected: Option<&HashSet<String>>,
  conn: &DeviceConnection,
) -> bool {
  affected.is_none_or(|affected| {
    conn.device.groups.iter().any(|g| affected.contains(g))
  })
}

/// Resolves a connection's interest after a policy write, stores
/// it, and queues [ChangeEvent::AllChanged] when its mounts are
/// served something else than before the write, or when that
/// cannot be told.
///
/// `before` holds the mounts [PolicyChange::before] resolved the
/// interest from, and that interest. Without it (the connection
/// registered since), or when the connection declared other mounts
/// since (a repeat Hello), the baseline is the interest the
/// connection stores: resolved from its current declaration when
/// it was made, possibly before the write.
async fn refresh_interest(
  conn: Arc<DeviceConnection>,
  before: Option<(Vec<MountInfo>, Option<Interest>)>,
) {
  if conn.is_cancelled() {
    return;
  }
  let (mounts, before) = {
    let current = registry::lock(&conn.mounts);
    match before {
      Some((mounts, before)) if *current == mounts => {
        (mounts, Some(before))
      }
      _ => (current.clone(), None),
    }
  };
  let (after, exact) = resolve_interest_checked(
    &Client::Device(conn.device.clone()),
    &mounts,
  )
  .await;
  // The mounts stay locked across the comparison and the store, as
  // a repeat Hello replaces the mounts before the interest.
  let changed = {
    let current = registry::lock(&conn.mounts);
    let declared = *current == mounts;
    let mut stored = registry::lock(&conn.interest);
    let changed = match (&before, exact) {
      (Some(Some(before)), true) => Some(!before.serves_same(&after)),
      // Unless yet another declaration replaced the one the stored
      // interest was resolved from meanwhile.
      (None, true) if declared => Some(!stored.serves_same(&after)),
      _ => None,
    };
    // Only an exact resolution, and only while the declaration it
    // was resolved from still stands: a repeat Hello meanwhile
    // stores its own.
    if exact && declared {
      *stored = after;
    }
    changed
  };
  let changed = changed.unwrap_or_else(|| {
    warn!(
      "DEVICE WS | {} ({}) | could not resolve whether a policy write changed what the device's mounts are served, sending it the catch-all event",
      conn.device.name, conn.device.id.0
    );
    true
  });
  if changed {
    registry::queue_event(&conn, &ChangeEvent::AllChanged);
  }
}

/// The groups whose devices a policy write can change the access
/// of: `groups` plus the current groups of `policies`. `None` when
/// those could not be read: every device counts then.
async fn affected_groups(
  policies: &[PolicyId],
  groups: &[String],
) -> Option<HashSet<String>> {
  let mut affected = groups.iter().cloned().collect::<HashSet<_>>();
  // Undecodable ids fail the write itself.
  let ids = policies
    .iter()
    .filter_map(|id| id.to_u128().ok())
    .map(uuid::Uuid::from_u128)
    .collect::<Vec<_>>();
  if ids.is_empty() {
    return Some(affected);
  }
  let current = sqlx::query_scalar::<_, Vec<String>>(
    "SELECT groups FROM policies WHERE id = ANY($1)",
  )
  .bind(ids.as_slice())
  .fetch_all(pool())
  .await;
  match current {
    Ok(current) => {
      affected.extend(current.into_iter().flatten());
      Some(affected)
    }
    Err(e) => {
      warn!(
        "Failed to look up the groups of the policies a write changes, resolving every connected device | {e:#}"
      );
      None
    }
  }
}

/// The [ChangeEvent]s a write request will produce if it succeeds.
///
/// Computed BEFORE the write resolves — deletes need the rows
/// (a node's owning filesystem, a secret's environment) still
/// present to narrow the event — and published only on success.
/// Lookups that fail fall back to a coarse event rather than
/// dropping the change (a spurious event only costs a gated sync).
///
/// Deliberately without events:
/// - Envelope / encryption key rotations and re-wraps: the served
///   plaintext is unchanged.
/// - Filesystem provider writes: the provider sync
///   (`crate::filesystem_providers`) publishes per-filesystem
///   events for the changes it actually reconciles.
/// - Device writes: the resolvers kick the device's connection
///   instead — the reconnect runs a full sync anyway.
/// - Checkpoint writes: historical versions, current content
///   unchanged.
/// - Test* requests, users, api keys / tokens, onboarding keys.
/// - Encryption key / key provider lifecycle (initialize,
///   uninitialize, delete, restore): served plaintext is either
///   unchanged or unavailable; a mount whose sync fails on an
///   unusable key retries on its error backoff, which also picks
///   an initialization up without an event.
/// - CreateFilesystem: a new filesystem is empty, and devices
///   resolve their mounts at startup; its first node writes emit.
/// - Policy writes: whether one changes what a device's mounts
///   serve takes resolving the device's interest again after the
///   write, so the policy resolvers publish their own events
///   ([PolicyChange]).
/// - Writes to an archived filesystem (its nodes included): it
///   serves nothing. Its restore alone announces it, reaching the
///   devices that mount it (their interest keeps the archived
///   filesystems they declare, see [registry::Interest]).
///
/// Exhaustive over [WriteRequest] on purpose: a new variant must
/// pick its events (or explicitly none) here.
pub async fn change_events(
  request: &WriteRequest,
) -> Vec<ChangeEvent> {
  use WriteRequest::*;
  match request {
    // ==== FILESYSTEM ====
    // An archived filesystem serves nothing: an update of one, or
    // its purge (the second delete), announces nothing.
    UpdateFilesystem(r) => {
      filesystem_events_in_state(std::slice::from_ref(&r.id), false)
        .await
    }
    DeleteFilesystem(r) => {
      filesystem_events_in_state(std::slice::from_ref(&r.id), false)
        .await
    }
    BatchDeleteFilesystems(r) => {
      filesystem_events_in_state(&r.ids, false).await
    }
    // A refresh refuses an archived filesystem: nothing to narrow.
    RefreshFilesystem(r) => filesystem_event(&r.id),
    // Only an archived filesystem restores: its devices subscribe
    // to it while archived.
    RestoreFilesystem(r) => {
      filesystem_events_in_state(std::slice::from_ref(&r.id), true)
        .await
    }
    BatchRestoreFilesystems(r) => {
      filesystem_events_in_state(&r.ids, true).await
    }

    // ==== NODE ====
    CreateNode(r) => {
      filesystem_ref_event(r.filesystem.to_string()).await
    }
    UpdateNodeDataBytes(r) => {
      filesystem_ref_event(r.filesystem.to_string()).await
    }
    SyncFilesystemFiles(r) => {
      filesystem_ref_event(r.filesystem.to_string()).await
    }
    UpdateNode(r) => node_events(std::slice::from_ref(&r.id)).await,
    UpdateNodeData(r) => {
      node_events(std::slice::from_ref(&r.id)).await
    }
    DeleteNode(r) => node_events(std::slice::from_ref(&r.id)).await,
    RestoreNode(r) => node_events(std::slice::from_ref(&r.id)).await,
    CopyNode(r) => node_events(std::slice::from_ref(&r.id)).await,
    BatchDeleteNodes(r) => node_events(&r.ids).await,
    BatchRestoreNodes(r) => node_events(&r.ids).await,
    MoveNode(r) => {
      // Source filesystem, plus the destination when the move
      // crosses filesystems.
      let mut events = node_events(std::slice::from_ref(&r.id)).await;
      if let Some(filesystem) = &r.filesystem {
        for event in filesystem_event(filesystem) {
          if !events.contains(&event) {
            events.push(event);
          }
        }
      }
      events
    }

    // ==== ENVIRONMENT ====
    // The created environment's id does not exist pre-resolve;
    // devices subscribed by (unresolved) name hold a wildcard
    // interest, so a coarse event reaches them.
    CreateEnvironment(_) => coarse_environments(),
    // A rename or reparent re-addresses the whole subtree, whose
    // mounts must resync (computed pre-resolve, so it is the
    // subtree as it was); anything else concerns the environment
    // alone.
    UpdateEnvironment(r)
      if r.name.is_some() || r.parent.is_some() =>
    {
      environment_subtree_events(&r.id).await
    }
    UpdateEnvironment(r) => environment_events(vec![r.id.clone()]),
    DeleteEnvironment(r) => environment_events(vec![r.id.clone()]),
    RestoreEnvironment(r) => environment_events(vec![r.id.clone()]),
    BatchDeleteEnvironments(r) => environment_events(r.ids.clone()),
    BatchRestoreEnvironments(r) => environment_events(r.ids.clone()),

    // ==== SECRET ====
    CreateSecret(r) => {
      environment_ref_event(r.environment.to_string()).await
    }
    UpdateEnvironmentEnvFile(r) => {
      environment_ref_event(r.environment.to_string()).await
    }
    UpdateSecret(r) => {
      // Source environment, plus the destination when the update
      // moves the secret (like MoveNode across filesystems).
      let mut events =
        secret_events(std::slice::from_ref(&r.id)).await;
      if let Some(environment) = &r.environment {
        for event in environment_events(vec![environment.clone()]) {
          if !events.contains(&event) {
            events.push(event);
          }
        }
      }
      events
    }
    UpdateSecretData(r) => {
      secret_events(std::slice::from_ref(&r.id)).await
    }
    DeleteSecret(r) => {
      secret_events(std::slice::from_ref(&r.id)).await
    }
    RestoreSecret(r) => {
      secret_events(std::slice::from_ref(&r.id)).await
    }
    BatchDeleteSecrets(r) => secret_events(&r.ids).await,
    BatchRestoreSecrets(r) => secret_events(&r.ids).await,

    // ==== SECRET MAPPING / PROVIDER ====
    // Mappings and provider connection / credential changes can
    // alter served values across environments that are expensive
    // to enumerate: coarse event.
    CreateSecretMapping(_)
    | UpdateSecretMapping(_)
    | DeleteSecretMapping(_)
    | BatchDeleteSecretMappings(_)
    | UpdateSecretProvider(_)
    | DeleteSecretProvider(_)
    | BatchDeleteSecretProviders(_)
    | BatchRestoreSecretProviders(_)
    | RestoreSecretProvider(_) => coarse_environments(),

    // Explicitly no event — see the doc comment for why each
    // class is skipped.
    CreatePolicy(_)
    | UpdatePolicy(_)
    | DeletePolicy(_)
    | BatchDeletePolicies(_)
    | CreateUser(_)
    | UpdateUser(_)
    | DeleteUser(_)
    | BatchDeleteUsers(_)
    | CreateDevice(_)
    | UpdateDevice(_)
    | AddDevicePublicKey(_)
    | RetireOtherDevicePublicKeys(_)
    | DeleteDevice(_)
    | BatchDeleteDevices(_)
    | SendDeviceCommand(_)
    | CreateOnboardingKey(_)
    | UpdateOnboardingKey(_)
    | DeleteOnboardingKey(_)
    | BatchDeleteOnboardingKeys(_)
    | CreateRecoveryKey(_)
    | DeleteRecoveryKey(_)
    | BatchDeleteRecoveryKeys(_)
    | RecoverDevice(_)
    | CreateFilesystem(_)
    | RotateNodeEnvelopeKey(_)
    | UpdateCheckpoint(_)
    | UpdateCheckpointEncryptionKey(_)
    | RotateCheckpointEnvelopeKey(_)
    | DeleteCheckpoint(_)
    | BatchDeleteCheckpoints(_)
    | RotateSecretEnvelopeKey(_)
    | CreateFilesystemProvider(_)
    | UpdateFilesystemProvider(_)
    | UpdateFilesystemProviderEncryptionKey(_)
    | RotateFilesystemProviderEnvelopeKey(_)
    | RefreshFilesystemProvider(_)
    | TestFilesystemProvider(_)
    | DeleteFilesystemProvider(_)
    | BatchDeleteFilesystemProviders(_)
    | RestoreFilesystemProvider(_)
    | BatchRestoreFilesystemProviders(_)
    | TestSecretMapping(_)
    | CreateSecretProvider(_)
    | UpdateSecretProviderEncryptionKey(_)
    | RotateSecretProviderEnvelopeKey(_)
    | TestSecretProvider(_)
    | CreateKeyProvider(_)
    | UpdateKeyProvider(_)
    | UpdateKeyProviderEncryptionKey(_)
    | RotateKeyProviderEnvelopeKey(_)
    | TestKeyProvider(_)
    | DeleteKeyProvider(_)
    | BatchDeleteKeyProviders(_)
    | RestoreKeyProvider(_)
    | BatchRestoreKeyProviders(_)
    | RotateLoginProviderEnvelopeKey(_)
    | CreateEncryptionKey(_)
    | UpdateEncryptionKey(_)
    | InitializeEncryptionKey(_)
    | UninitializeEncryptionKey(_)
    | RotateEncryptionKey(_)
    | DeleteEncryptionKey(_)
    | BatchDeleteEncryptionKeys(_)
    | RestoreEncryptionKey(_)
    | BatchRestoreEncryptionKeys(_)
    | UpdateApiKey(_)
    | BatchDeleteApiKeys(_)
    | UpdateSigningKey(_)
    | BatchDeleteSigningKeys(_)
    | CreateApiToken(_)
    | RenewApiToken(_)
    | RevokeApiToken(_) => Vec::new(),
  }
}

/// Interest filtering and event dedupe compare id strings, so
/// events must carry canonical ids: typeid decoding is
/// case-insensitive, meaning a request with a non-canonical (eg.
/// uppercase-suffix) id still performs the write — round-trip
/// through the 128-bit value so the event matches subscriptions.
/// Undecodable ids produce nothing (the write fails on them too).
fn filesystem_event(id: &FilesystemId) -> Vec<ChangeEvent> {
  id.to_u128()
    .ok()
    .map(|id| ChangeEvent::FilesystemChanged {
      id: FilesystemId::from_u128(id),
    })
    .into_iter()
    .collect()
}

/// The events of the filesystems among `ids` that are archived
/// (`archived`) or active (`!archived`) before the write, in
/// request order. See [filesystem_event] on canonicalization. A
/// failing lookup announces every id: a spurious event only costs
/// a gated sync.
async fn filesystem_events_in_state(
  ids: &[FilesystemId],
  archived: bool,
) -> Vec<ChangeEvent> {
  let ids = ids
    .iter()
    .filter_map(|id| id.to_u128().ok())
    .map(uuid::Uuid::from_u128)
    .collect::<Vec<_>>();
  if ids.is_empty() {
    return Vec::new();
  }
  let found = sqlx::query_scalar::<_, uuid::Uuid>(
    "SELECT id FROM filesystems
     WHERE id = ANY($1) AND (archived IS NOT NULL) = $2",
  )
  .bind(ids.as_slice())
  .bind(archived)
  .fetch_all(pool())
  .await
  .context("Failed to look up filesystems for change events");
  let found = match found {
    Ok(found) => found.into_iter().collect::<HashSet<_>>(),
    Err(e) => {
      narrowing_failed(&e);
      ids.iter().copied().collect()
    }
  };
  ids
    .into_iter()
    .filter(|id| found.contains(id))
    .map(|id| ChangeEvent::FilesystemChanged {
      id: FilesystemId::from_u128(id.as_u128()),
    })
    .collect()
}

/// See [filesystem_event] on canonicalization. All-undecodable
/// ids produce nothing — an empty id list would read as a coarse
/// "every environment" event.
fn environment_events(ids: Vec<EnvironmentId>) -> Vec<ChangeEvent> {
  let ids: Vec<EnvironmentId> = ids
    .iter()
    .filter_map(|id| id.to_u128().ok())
    .map(EnvironmentId::from_u128)
    .collect();
  if ids.is_empty() {
    Vec::new()
  } else {
    vec![ChangeEvent::EnvironmentsChanged { ids }]
  }
}

fn coarse_environments() -> Vec<ChangeEvent> {
  vec![ChangeEvent::EnvironmentsChanged { ids: Vec::new() }]
}

/// Logs a lookup failing to narrow a write's events down. The write
/// is announced more broadly instead (correctness over precision),
/// which costs every device reached a resync, and the catch-all
/// [ChangeEvent::AllChanged] fires every FUSE mount's change hooks.
fn narrowing_failed(error: &mogh_error::anyhow::Error) {
  warn!(
    "Failed to narrow down the change events of a write, announcing it more broadly | {error:#}"
  );
}

/// Resolves a filesystem reference (id or name) to its event.
/// An unknown reference produces nothing — the write itself will
/// fail on it too — while a transient lookup error falls back to
/// the coarse event: the write may still succeed.
async fn filesystem_ref_event(
  id_or_name: String,
) -> Vec<ChangeEvent> {
  match crate::db::query::filesystem::get_filesystem(id_or_name).await
  {
    Ok(filesystem) => filesystem_event(&filesystem.id),
    Err(e) if e.status == StatusCode::NOT_FOUND => Vec::new(),
    Err(e) => {
      narrowing_failed(&e.error);
      vec![ChangeEvent::AllChanged]
    }
  }
}

/// Resolves an environment reference (id or path) to its event.
/// Like [filesystem_ref_event]: an unknown reference produces
/// nothing (the write fails on it too), a transient lookup error
/// falls back to the coarse event.
async fn environment_ref_event(
  id_or_path: String,
) -> Vec<ChangeEvent> {
  match crate::db::query::environment::get_environment(&id_or_path)
    .await
  {
    Ok(environment) => environment_events(vec![environment.id]),
    Err(e) if e.status == StatusCode::NOT_FOUND => Vec::new(),
    Err(e) => {
      narrowing_failed(&e.error);
      coarse_environments()
    }
  }
}

/// The events of an environment and every environment below it
/// (a change of its name or parent moves them all). A lookup
/// error falls back to the coarse event.
async fn environment_subtree_events(
  id: &EnvironmentId,
) -> Vec<ChangeEvent> {
  use cicada_client::entities::typeid::ResourceId as _;
  let Ok(uuid) = crate::db::sql::id_uuid(id) else {
    return Vec::new();
  };
  match crate::db::query::environment::descendant_ids(pool(), uuid)
    .await
  {
    Ok(descendants) => environment_events(
      std::iter::once(id.clone())
        .chain(
          descendants
            .into_iter()
            .map(|id| EnvironmentId::from_u128(id.as_u128())),
        )
        .collect(),
    ),
    Err(e) => {
      narrowing_failed(&e.error);
      coarse_environments()
    }
  }
}

/// The distinct active filesystems owning the nodes (the nodes of
/// an archived filesystem serve nothing).
async fn node_events(
  ids: &[cicada_client::entities::node::NodeId],
) -> Vec<ChangeEvent> {
  let ids = match ids_uuid(ids) {
    Ok(ids) => ids,
    Err(_) => return Vec::new(),
  };
  let filesystems = sqlx::query_scalar::<_, uuid::Uuid>(
    "SELECT DISTINCT n.filesystem FROM nodes n
     JOIN filesystems f ON f.id = n.filesystem
     WHERE n.id = ANY($1) AND f.archived IS NULL",
  )
  .bind(ids)
  .fetch_all(pool())
  .await
  .context("Failed to resolve node filesystems for change events");
  match filesystems {
    Ok(filesystems) => filesystems
      .into_iter()
      .map(|fs| ChangeEvent::FilesystemChanged {
        id: FilesystemId::from_u128(fs.as_u128()),
      })
      .collect(),
    // Coarse on a query error: the writes these narrow may still
    // succeed, and a spurious full sync is cheaper than a device
    // missing the change until its next reconcile.
    Err(e) => {
      narrowing_failed(&e);
      vec![ChangeEvent::AllChanged]
    }
  }
}

/// The distinct environments owning the secrets: coarse on a
/// query error, nothing when no secret matched (the write itself
/// fails on unknown ids, so there is no change to announce).
async fn secret_events(
  ids: &[cicada_client::entities::secret::SecretId],
) -> Vec<ChangeEvent> {
  // Like node_events: unparseable ids fail the write itself, so
  // there is no change to announce.
  let ids = match ids_uuid(ids) {
    Ok(ids) => ids,
    Err(_) => return Vec::new(),
  };
  let environments = sqlx::query_scalar::<_, uuid::Uuid>(
    "SELECT DISTINCT environment FROM secrets WHERE id = ANY($1)",
  )
  .bind(ids)
  .fetch_all(pool())
  .await
  .context("Failed to resolve secret environments for change events");
  match environments {
    Ok(environments) if !environments.is_empty() => {
      environment_events(
        environments
          .into_iter()
          .map(|env| EnvironmentId::from_u128(env.as_u128()))
          .collect(),
      )
    }
    Ok(_) => Vec::new(),
    Err(e) => {
      narrowing_failed(&e);
      coarse_environments()
    }
  }
}
