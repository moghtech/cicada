//! Which devices a write notifies: the [ChangeEvent]s of each
//! [WriteRequest], which the dispatcher publishes on the websocket
//! event bus ([crate::ws::events]) when the write succeeds, and a
//! write committing in parts after each part
//! ([super::committed]).

use std::collections::HashSet;

use axum::http::StatusCode;
use cicada_client::{
  api::ws::ChangeEvent,
  entities::{
    environment::EnvironmentId,
    filesystem::FilesystemId,
    provider::{ProviderId, ProviderResource},
    typeid::ResourceId as _,
  },
};

use super::WriteRequest;
use crate::db::{pool, query, sql::ids_uuid};

impl WriteRequest {
  /// The [ChangeEvent]s a write request will produce if it succeeds.
  ///
  /// Computed BEFORE the write resolves — deletes need the rows
  /// (a node's owning filesystem, a secret's environment) still
  /// present to narrow the event — and published on success, or
  /// after each part of a write committing in parts (see
  /// [super::committed]), so a failure after one still announces
  /// it.
  /// Lookups that fail fall back to a coarse event rather than
  /// dropping the change (a spurious event only costs a gated sync).
  ///
  /// Deliberately without events:
  /// - Envelope / encryption key rotations and re-wraps: the served
  ///   plaintext is unchanged.
  /// - Writes of a provider serving no secrets (a git host, an OVH
  ///   KMS): the provider sync (`crate::filesystem_providers`)
  ///   publishes per-filesystem events for the changes it actually
  ///   reconciles, and a key reload serves the same plaintext. A
  ///   provider serving secrets gets the coarse event below, since
  ///   its connection decides what every mapping on it resolves.
  /// - Device writes: the resolvers kick the device's connection
  ///   instead — the reconnect runs a full sync anyway.
  /// - Checkpoint writes: historical versions, current content
  ///   unchanged.
  /// - Test* requests, users, api keys / tokens, onboarding keys.
  /// - Encryption key lifecycle (initialize, uninitialize, delete,
  ///   restore) and a provider's bootstrap key moves: served
  ///   plaintext is either unchanged or unavailable; a mount whose sync fails on an
  ///   unusable key retries on its error backoff, which also picks
  ///   an initialization up without an event.
  /// - CreateFilesystem: a new filesystem is empty, and devices
  ///   resolve their mounts at startup; its first node writes emit.
  ///   The devices it gives implied access to (a group of its name)
  ///   hear from its resolver, below.
  /// - Policy writes: whether one changes what a device's mounts
  ///   serve takes resolving the device's interest again after the
  ///   write, so the policy resolvers publish their own events
  ///   ([crate::ws::events::AccessChange]). So do the environment /
  ///   filesystem creates, renames and restores, for the devices
  ///   whose implied access they move (a group named like the
  ///   environment's path, or the filesystem), on top of the
  ///   events below.
  /// - Writes to an archived filesystem (its nodes included): it
  ///   serves nothing. Its restore alone announces it, reaching the
  ///   devices that mount it (their interest keeps the archived
  ///   filesystems they declare, see [crate::ws::registry::Interest]).
  ///
  /// Exhaustive over [WriteRequest] on purpose: a new variant must
  /// pick its events (or explicitly none) here.
  pub(crate) async fn change_events(&self) -> Vec<ChangeEvent> {
    use WriteRequest::*;
    match self {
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
      RestoreNode(r) => {
        node_events(std::slice::from_ref(&r.id)).await
      }
      CopyNode(r) => node_events(std::slice::from_ref(&r.id)).await,
      BatchDeleteNodes(r) => node_events(&r.ids).await,
      BatchRestoreNodes(r) => node_events(&r.ids).await,
      MoveNode(r) => {
        // Source filesystem, plus the destination when the move
        // crosses filesystems.
        let mut events =
          node_events(std::slice::from_ref(&r.id)).await;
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
      BatchRestoreEnvironments(r) => {
        environment_events(r.ids.clone())
      }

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
      // to enumerate: coarse event. A provider serving no secrets
      // announces nothing (see the doc comment).
      CreateSecretMapping(_)
      | UpdateSecretMapping(_)
      | DeleteSecretMapping(_)
      | BatchDeleteSecretMappings(_) => coarse_environments(),
      UpdateProvider(r) => {
        provider_events(std::slice::from_ref(&r.id)).await
      }
      DeleteProvider(r) => {
        provider_events(std::slice::from_ref(&r.id)).await
      }
      RestoreProvider(r) => {
        provider_events(std::slice::from_ref(&r.id)).await
      }
      BatchDeleteProviders(r) => provider_events(&r.ids).await,
      BatchRestoreProviders(r) => provider_events(&r.ids).await,

      // Explicitly no event — see the doc comment for why each
      // class is skipped.
      CreatePolicy(_)
      | UpdatePolicy(_)
      | DeletePolicy(_)
      | BatchDeletePolicies(_)
      | CreateRole(_)
      | UpdateRole(_)
      | ResetRole(_)
      | DeleteRole(_)
      | BatchDeleteRoles(_)
      | CreateUser(_)
      | UpdateUser(_)
      | AssignUserGroups(_)
      | DeleteUser(_)
      | BatchDeleteUsers(_)
      | EndUserSessions(_)
      | CreateDevice(_)
      | UpdateDevice(_)
      | AddDevicePublicKey(_)
      | RetireOtherDevicePublicKeys(_)
      | DeleteDevice(_)
      | BatchDeleteDevices(_)
      | SendDeviceCommand(_)
      // A device's own telemetry: changes nothing any mount serves.
      | ReportHookRun(_)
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
      | CreateProvider(_)
      | UpdateProviderEncryptionKey(_)
      | RotateProviderEnvelopeKey(_)
      | RefreshProvider(_)
      | TestRepository(_)
      | TestSecretMapping(_)
      | TestProvider(_)
      | RotateLoginProviderEnvelopeKey(_)
      | RotateTrustedIssuerEnvelopeKey(_)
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
  let found =
    match query::filesystem::ids_in_state(&ids, archived).await {
      Ok(found) => found.into_iter().collect::<HashSet<_>>(),
      Err(e) => {
        narrowing_failed(&e.error);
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
  match query::node::active_filesystems_of(&ids).await {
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
      narrowing_failed(&e.error);
      vec![ChangeEvent::AllChanged]
    }
  }
}

/// The event of a provider write: the coarse one when any of the
/// providers serves secrets (its connection or credential decides
/// what every mapping on it resolves, across environments that are
/// expensive to enumerate), none when they serve only encryption
/// keys or filesystems (a key reload serves the same plaintext, and
/// the sync publishes per-filesystem events). The kinds come from
/// one query over the distinct ids, however many a batch names:
/// this runs before the write resolves, so before its gate. A lookup
/// that fails (an unknown or malformed id, a query error) falls
/// back to the coarse event.
async fn provider_events(ids: &[ProviderId]) -> Vec<ChangeEvent> {
  if ids.is_empty() {
    return Vec::new();
  }
  let Ok(ids) = ids_uuid(ids) else {
    return coarse_environments();
  };
  let ids = ids
    .into_iter()
    .collect::<HashSet<_>>()
    .into_iter()
    .collect::<Vec<_>>();
  match query::provider::kinds_of(&ids).await {
    Ok(kinds)
      if kinds.len() == ids.len()
        && kinds.iter().all(|(_, kind)| {
          !kind.serves_resource(ProviderResource::Secrets)
        }) =>
    {
      Vec::new()
    }
    Ok(_) => coarse_environments(),
    Err(e) => {
      narrowing_failed(&e.error);
      coarse_environments()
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
  match query::secret::environments_of(&ids).await {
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
      narrowing_failed(&e.error);
      coarse_environments()
    }
  }
}
