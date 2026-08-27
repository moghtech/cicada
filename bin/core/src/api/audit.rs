//! Records the audit trail (the `logs` table) for read / write
//! api requests: who made the request, the method, and the
//! resource(s) it addressed. Recording runs on a spawned task and
//! never fails the request — a failure to record is logged and
//! dropped.

use cicada_client::entities::{
  ClientType,
  log::{LogOperation, LogTargetKind},
  typeid::ResourceId,
};
use uuid::Uuid;

use crate::{
  auth::middleware::Client,
  db::query::log::{
    CreateLogQuery, create_log, node_audit_info, target_name,
  },
  db::sql::maybe_id,
};

/// A resource a request addresses, extracted from the request
/// before it resolves.
pub struct AuditTarget {
  kind: LogTargetKind,
  id: Option<Uuid>,
  name: Option<String>,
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
    })
  }

  /// A target from an id-or-name lookup: a well formed id of type
  /// `T` is recorded as the id, anything else as the name.
  pub fn id_or_name<T: ResourceId>(
    kind: LogTargetKind,
    id_or_name: &str,
  ) -> Option<AuditTarget> {
    Some(match maybe_id::<T>(id_or_name) {
      Some(id) => AuditTarget {
        kind,
        id: Some(id),
        name: None,
      },
      None => AuditTarget {
        kind,
        id: None,
        name: Some(id_or_name.to_string()),
      },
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
    let targets = enrich(targets).await;
    // A request addressing no particular resource still gets one
    // (target-less) record.
    let targets = if targets.is_empty() {
      vec![(None, None, None)]
    } else {
      targets
        .into_iter()
        .map(|target| (Some(target.kind), target.id, target.name))
        .collect()
    };
    for (target_type, target_id, target_name) in targets {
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
/// Node targets also add a target for the owning filesystem — so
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
      });
    }
  }
  targets
}
