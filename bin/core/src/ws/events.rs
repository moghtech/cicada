//! The in-process change-event bus: writes (and Core's own
//! reconciliation) publish [ChangeEvent]s, fanned out to connected
//! devices whose declared interest matches. Events carry no
//! content — a device reacts by running its (change-gated) sync
//! over its socket — and delivery is best-effort: devices bound
//! staleness with a periodic reconcile, so a dropped or coalesced
//! event is never a correctness problem.
//!
//! If multi-core ever happens, [publish] is the seam where a
//! cross-instance channel (eg. Postgres LISTEN/NOTIFY) slots in.

use axum::http::StatusCode;
use cicada_client::{
  api::ws::ChangeEvent,
  entities::{
    environment::EnvironmentId, filesystem::FilesystemId,
    typeid::ResourceId as _,
  },
};
use mogh_error::anyhow::Context as _;

use crate::api::write::WriteRequest;
use crate::db::{pool, sql::ids_uuid};
use crate::ws::registry;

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
///
/// Deliberately coarse:
/// - RestoreFilesystem / BatchRestoreFilesystems: a device's
///   interest resolves its declared mounts against active
///   filesystems, so a mount on an archived filesystem has dropped
///   out of its subscription by the time of the restore, and a
///   per-filesystem event would match nobody. A rare admin
///   operation, so the full sync it triggers is cheap.
///
/// Exhaustive over [WriteRequest] on purpose: a new variant must
/// pick its events (or explicitly none) here.
pub async fn change_events(
  request: &WriteRequest,
) -> Vec<ChangeEvent> {
  use WriteRequest::*;
  match request {
    // ==== FILESYSTEM ====
    UpdateFilesystem(r) => filesystem_event(&r.id),
    DeleteFilesystem(r) => filesystem_event(&r.id),
    RefreshFilesystem(r) => filesystem_event(&r.id),
    BatchDeleteFilesystems(r) => {
      r.ids.iter().flat_map(filesystem_event).collect()
    }
    // Coarse: no connection subscribes to an archived filesystem
    // (see the doc comment).
    // An empty batch restores nothing, so it invalidates nothing.
    BatchRestoreFilesystems(r) if r.ids.is_empty() => Vec::new(),
    RestoreFilesystem(_) | BatchRestoreFilesystems(_) => {
      vec![ChangeEvent::AllChanged]
    }

    // ==== NODE ====
    CreateNode(r) => {
      filesystem_ref_event(r.filesystem.to_string()).await
    }
    UpdateNodeDataBytes(r) => {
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

    // ==== POLICY ====
    // Permission changes can alter what a device sees anywhere.
    CreatePolicy(_)
    | UpdatePolicy(_)
    | DeletePolicy(_)
    | BatchDeletePolicies(_) => vec![ChangeEvent::AllChanged],

    // Explicitly no event — see the doc comment for why each
    // class is skipped.
    CreateUser(_)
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
    | UpdateLoginProviderEncryptionKey(_)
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
      debug!("{:#}", e.error);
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
      debug!("{:#}", e.error);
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
      debug!("{:#}", e.error);
      coarse_environments()
    }
  }
}

/// The distinct filesystems owning the nodes.
async fn node_events(
  ids: &[cicada_client::entities::node::NodeId],
) -> Vec<ChangeEvent> {
  let ids = match ids_uuid(ids) {
    Ok(ids) => ids,
    Err(_) => return Vec::new(),
  };
  let filesystems = sqlx::query_scalar::<_, uuid::Uuid>(
    "SELECT DISTINCT filesystem FROM nodes WHERE id = ANY($1)",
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
      debug!("{e:#}");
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
      debug!("{e:#}");
      coarse_environments()
    }
  }
}
