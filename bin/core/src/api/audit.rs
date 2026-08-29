//! Records the audit trail (the `logs` table): who made the
//! request, the method, and the resource(s) it addressed. Every
//! write request is recorded; reads only when they can return
//! sensitive content (see `ReadRequest::audit_targets`). Repeated
//! successful reads of the same resource by the same client within
//! a window collapse into one record with an incremented count
//! (see `db::query::log::create_log`). Recording runs on a spawned
//! task and never fails the request: a failure to record is logged
//! and dropped.

use cicada_client::entities::{
  ClientType,
  log::{LogOperation, LogTargetKind},
  typeid::ResourceId,
};
use uuid::Uuid;

use crate::{
  auth::middleware::Client,
  db::query::log::{
    CreateLogQuery, create_log, node_audit_info, target_archived,
    target_name,
  },
};

/// A resource a request addresses, extracted from the request
/// before it resolves.
pub struct AuditTarget {
  kind: LogTargetKind,
  id: Option<Uuid>,
  name: Option<String>,
  /// Overrides the request's operation class on this target's
  /// record: set to Archive when a delete turned out to archive.
  operation: Option<LogOperation>,
}

impl AuditTarget {
  /// A target referenced by typed id. A malformed id yields no
  /// target (the request fails with BAD_REQUEST anyway).
  pub fn id<T: ResourceId>(
    kind: LogTargetKind,
    id: &T,
  ) -> Option<AuditTarget> {
    Some(AuditTarget {
      kind,
      id: Some(Uuid::from_u128(id.to_u128().ok()?)),
      name: None,
      operation: None,
    })
  }

  /// The targets for a batch request's typed ids.
  pub fn ids<T: ResourceId>(
    kind: LogTargetKind,
    ids: &[T],
  ) -> Vec<AuditTarget> {
    ids.iter().filter_map(|id| Self::id(kind, id)).collect()
  }

  /// A target referenced by name.
  pub fn name(
    kind: LogTargetKind,
    name: impl Into<String>,
  ) -> Option<AuditTarget> {
    Some(AuditTarget {
      kind,
      id: None,
      name: Some(name.into()),
      operation: None,
    })
  }

}

/// Records one audit log per target (one target-less log for
/// requests that address no particular resource), on a spawned
/// task so the response is never delayed.
pub fn record(
  operation: LogOperation,
  method: impl std::fmt::Display,
  client: &Client,
  targets: Vec<AuditTarget>,
  error: Option<&mogh_error::Error>,
) {
  let (actor_type, actor_id, actor_name) = match client {
    Client::User(user) => {
      (ClientType::User, user.id.to_u128(), user.username.clone())
    }
    Client::Device(device) => (
      ClientType::Device,
      device.id.to_u128(),
      device.name.clone(),
    ),
    Client::OnboardingKey(key) => (
      ClientType::OnboardingKey,
      key.id.to_u128(),
      key.name.clone(),
    ),
  };
  let method = method.to_string();
  let actor_id = match actor_id {
    Ok(id) => Uuid::from_u128(id),
    // Authenticated clients always carry well formed ids.
    Err(e) => {
      error!("Invalid actor id recording audit log for {method}: {e}");
      return;
    }
  };
  let error = error.map(|e| format!("{:#}", e.error));

  tokio::spawn(async move {
    // Deletes of archivable kinds archive on the first pass and
    // only remove permanently when already archived, so which one
    // happened is only known now: a target still present in
    // archived state was archived by this request. Refined before
    // enrichment, so satellite targets it appends (a deleted
    // node's owning filesystem) keep the request's own class.
    let mut targets = targets;
    if operation == LogOperation::Delete && error.is_none() {
      for target in &mut targets {
        let Some(id) = target.id else {
          continue;
        };
        match target_archived(target.kind, id).await {
          Ok(true) => {
            target.operation = Some(LogOperation::Archive)
          }
          Ok(false) => {}
          Err(e) => error!(
            "Failed to refine audit delete operation: {:#}",
            e.error
          ),
        }
      }
    }
    let targets = enrich(targets).await;
    // A request addressing no particular resource still gets one
    // (target-less) record.
    let targets = if targets.is_empty() {
      vec![(operation, None, None, None)]
    } else {
      targets
        .into_iter()
        .map(|target| {
          (
            target.operation.unwrap_or(operation),
            Some(target.kind),
            target.id,
            target.name,
          )
        })
        .collect()
    };
    for (operation, target_type, target_id, target_name) in targets {
      let create = CreateLogQuery {
        operation,
        method: method.clone(),
        actor_type,
        actor_id,
        actor_name: actor_name.clone(),
        target_type,
        target_id,
        target_name,
        error: error.clone(),
      };
      if let Err(e) = create_log(create).await {
        error!(
          "Failed to record audit log for {method}: {:#}",
          e.error
        );
      }
    }
  });
}

/// Targets referenced by id alone get a name snapshot, so records
/// stay readable (and term searchable) after the resource is gone.
/// Node targets also add a target for the owning filesystem, so
/// filtering by a filesystem surfaces the operations on its nodes.
async fn enrich(mut targets: Vec<AuditTarget>) -> Vec<AuditTarget> {
  let mut filesystems = Vec::new();
  for target in &mut targets {
    if target.name.is_some() {
      continue;
    }
    let Some(id) = target.id else {
      continue;
    };
    if target.kind == LogTargetKind::Node {
      match node_audit_info(id).await {
        Ok(Some((name, filesystem))) => {
          target.name = Some(name);
          filesystems.push(filesystem);
        }
        // The node may legitimately be gone already.
        Ok(None) => {}
        Err(e) => {
          error!(
            "Failed to enrich audit log node target: {:#}",
            e.error
          );
        }
      }
      continue;
    }
    match target_name(target.kind, id).await {
      Ok(name) => target.name = name,
      Err(e) => {
        error!(
          "Failed to enrich audit log target name: {:#}",
          e.error
        );
      }
    }
  }
  for filesystem in filesystems {
    let already = targets.iter().any(|target| {
      target.kind == LogTargetKind::Filesystem
        && target.id == Some(filesystem)
    });
    if !already {
      targets.push(AuditTarget {
        kind: LogTargetKind::Filesystem,
        id: Some(filesystem),
        name: None,
        operation: None,
      });
    }
  }
  targets
}
