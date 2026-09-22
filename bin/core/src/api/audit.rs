//! Records the audit trail (the `logs` table): who made the
//! request and from which ip, the method, and the resource(s) it
//! addressed. Every write request is recorded; reads only when
//! they can return sensitive content (see
//! `ReadRequest::audit_targets`). Repeated successful reads of the
//! same resource by the same client from the same ip within a
//! window collapse into one record with an incremented count
//! (see `db::query::log::create_log`). Recording runs on a spawned
//! task and never fails the request: a failure to record is logged
//! and dropped.

use std::{collections::HashMap, net::IpAddr};

use cicada_client::{
  api::read::{FindNode, FindNodeWithPath},
  entities::{
    ClientType,
    environment::EnvironmentId,
    log::{LogOperation, LogTargetKind},
    node::NodeKind,
    typeid::ResourceId,
  },
};
use uuid::Uuid;

use crate::{
  auth::middleware::Client,
  config::core_config,
  db::query::{
    environment::resolve_environment_names,
    log::{
      AuditEnvironment, CreateLogQuery, create_log, node_audit_info,
      prune_logs_before, secret_audit_info, target_archived,
      target_name,
    },
    node as node_query,
  },
};

/// How often the retention pass runs after the one at startup.
/// Hourly: rows cross the day-granular cutoff slowly, and a pass
/// on an already pruned table is one cheap index probe.
const PRUNE_INTERVAL: std::time::Duration =
  std::time::Duration::from_secs(60 * 60);

/// Rows deleted per statement by the retention pass. Small enough
/// that each delete is brief (never a long lock on the table every
/// request writes to), large enough that a backlog clears in a
/// handful of statements.
const PRUNE_BATCH: i64 = 10_000;

/// The audit log retention loop: deletes records older than
/// `retention_days` (the `audit_log_retention_days` core config,
/// non-zero) in batches of [PRUNE_BATCH], once at startup and then
/// every [PRUNE_INTERVAL]. Spawned once at Core startup. Failures
/// are logged and retried on the next pass.
pub async fn prune_loop(retention_days: u32) {
  loop {
    let cutoff = chrono::Utc::now()
      - chrono::TimeDelta::days(i64::from(retention_days));
    let mut pruned = 0;
    loop {
      match prune_logs_before(cutoff, PRUNE_BATCH).await {
        Ok(0) => break,
        Ok(count) => pruned += count,
        Err(e) => {
          warn!(
            "Failed to prune audit logs older than {cutoff} | {:#}",
            e.error
          );
          break;
        }
      }
    }
    if pruned > 0 {
      info!(
        "Pruned {pruned} audit log record(s) older than {cutoff} \
        ({retention_days} day retention)"
      );
    }
    tokio::time::sleep(PRUNE_INTERVAL).await;
  }
}

/// A node referenced indirectly by a read request, carrying the
/// request's own lookup parameters. Resolved to the node row in
/// the audit task, so the record targets the individual node
/// rather than just its filesystem.
pub enum NodeLocator {
  /// FindNode: filesystem + inode / parent + name.
  Find(FindNode),
  /// FindNodeWithPath: filesystem + path.
  Path(FindNodeWithPath),
}

/// A resource a request addresses, extracted from the request
/// before it resolves.
pub struct AuditTarget {
  kind: LogTargetKind,
  id: Option<Uuid>,
  name: Option<String>,
  /// Overrides the request's operation class on this target's
  /// record: set to Archive when a delete turned out to archive.
  operation: Option<LogOperation>,
  /// Set for node targets referenced indirectly, see
  /// [NodeLocator].
  locator: Option<NodeLocator>,
  /// The owning filesystem, recorded on node targeted rows so the
  /// filesystem target filter surfaces them. Filled by enrichment
  /// for id referenced nodes.
  filesystem: Option<Uuid>,
  /// The environments an interpolated file read applied, by name
  /// as the request gave them (in order). Resolved to ids by
  /// enrichment; see [AuditTarget::interpolating].
  environments: Vec<String>,
  /// The environment a secret target belongs to, by id, when the
  /// request names it (see [AuditTarget::in_environment]);
  /// resolved to a name by enrichment. Secret targets referenced by
  /// id learn theirs from the row instead.
  environment: Option<Uuid>,
  /// [environments](Self::environments) / [environment](Self::environment)
  /// resolved, set by enrichment.
  resolved_environments: Vec<AuditEnvironment>,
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
      locator: None,
      filesystem: None,
      environments: Vec::new(),
      environment: None,
      resolved_environments: Vec::new(),
    })
  }

  /// With the name snapshot known up front. A hard delete takes
  /// the row, and with it the name the record would otherwise look
  /// up once written, so callers deleting a row they hold name it
  /// here.
  pub fn named(mut self, name: impl Into<String>) -> AuditTarget {
    self.name = Some(name.into());
    self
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
      locator: None,
      filesystem: None,
      environments: Vec::new(),
      environment: None,
      resolved_environments: Vec::new(),
    })
  }

  /// A node target referenced by name (creates), carrying the
  /// owning filesystem for the filesystem target filter.
  pub fn node_name<T: ResourceId>(
    name: impl Into<String>,
    filesystem: &T,
  ) -> Option<AuditTarget> {
    Some(AuditTarget {
      kind: LogTargetKind::Node,
      id: None,
      name: Some(name.into()),
      operation: None,
      locator: None,
      filesystem: filesystem.to_u128().ok().map(Uuid::from_u128),
      environments: Vec::new(),
      environment: None,
      resolved_environments: Vec::new(),
    })
  }

  /// A node target referenced indirectly (FindNode /
  /// FindNodeWithPath), resolved to the node row when the record
  /// is written.
  pub fn node(locator: NodeLocator) -> Option<AuditTarget> {
    let (interpolated, environments) = match &locator {
      NodeLocator::Find(r) => {
        (r.interpolated, r.environments.clone())
      }
      NodeLocator::Path(r) => {
        (r.interpolated, r.environments.clone())
      }
    };
    Some(
      AuditTarget {
        kind: LogTargetKind::Node,
        id: None,
        name: None,
        operation: None,
        locator: Some(locator),
        filesystem: None,
        environments: Vec::new(),
        environment: None,
        resolved_environments: Vec::new(),
      }
      .interpolating(interpolated, &environments),
    )
  }

  /// Records the environments a file read interpolates into the
  /// contents (the node reads' `interpolated` + `environments`
  /// parameters), so the trail shows whose secrets a read
  /// revealed. Without `interpolated` the server ignores the
  /// list, and so does the record.
  pub fn interpolating(
    mut self,
    interpolated: bool,
    environments: &[String],
  ) -> AuditTarget {
    if interpolated {
      self.environments = environments.to_vec();
    }
    self
  }

  /// The environment a secret target belongs to when the request
  /// itself names it (a CreateSecret's `environment`). The record
  /// carries it, so the environment's trail shows the secret's
  /// requests, including the ones that failed before a row
  /// existed. Secret targets referenced by id learn theirs from the
  /// row in enrichment, so only name-referenced ones need this.
  pub fn in_environment(
    mut self,
    environment: &EnvironmentId,
  ) -> AuditTarget {
    self.environment =
      environment.to_u128().ok().map(Uuid::from_u128);
    self
  }

  /// [Self::in_environment] for a request referencing the
  /// environment by id or name (FindSecret's `environment`). An id
  /// resolves to its name, a name to its id, in enrichment.
  pub fn in_environment_ref(
    mut self,
    environment: &str,
  ) -> AuditTarget {
    match EnvironmentId(environment.to_string()).to_u128() {
      Ok(id) => self.environment = Some(Uuid::from_u128(id)),
      Err(_) => self.environments.push(environment.to_string()),
    }
    self
  }
}

/// Attaches a created resource's id — lifted out of the create
/// response by the write dispatch — to the created target: the
/// first id-less target. Skips targets that already carry an id
/// (a CopyNode's source), so the record links the created
/// resource.
pub fn attach_created_id(targets: &mut [AuditTarget], id: Uuid) {
  let created = targets.iter_mut().find(|target| {
    target.id.is_none()
      && target.locator.is_none()
      && target.kind.id_prefix().is_some()
  });
  if let Some(target) = created {
    target.id = Some(id);
  }
}

/// Whether a delete of the kind keeps the row (archives it), so
/// the record can still look its name up afterwards; the other
/// kinds are removed outright. Mirrors `target_archived`.
fn archives_on_delete(kind: LogTargetKind) -> bool {
  matches!(
    kind,
    LogTargetKind::Filesystem
      | LogTargetKind::Node
      | LogTargetKind::Environment
      | LogTargetKind::Secret
      | LogTargetKind::FilesystemProvider
      | LogTargetKind::SecretProvider
      | LogTargetKind::KeyProvider
      | LogTargetKind::EncryptionKey
  )
}

/// Names the id targets of a delete which have no name yet, from
/// their rows while they are there: a hard deleted row (a user, a
/// login provider) is gone by the time the record is written, and
/// its name with it. Archiving kinds keep the row and are left to
/// the enrichment, which leaves a name it finds in place. The
/// lookups run concurrently, so a batch delete pays one round
/// trip, not one per id.
pub async fn snapshot_names(targets: &mut [AuditTarget]) {
  let lookups = targets.iter().map(|target| async move {
    match target.id {
      Some(id)
        if target.name.is_none()
          && !archives_on_delete(target.kind) =>
      {
        target_name(target.kind, id)
          .await
          .inspect_err(|e| {
            error!(
              "Failed to snapshot the audit log target name: {:#}",
              e.error
            )
          })
          .ok()
          .flatten()
      }
      _ => None,
    }
  });
  let names = futures_util::future::join_all(lookups).await;
  for (target, name) in targets.iter_mut().zip(names) {
    if let Some(name) = name {
      target.name = Some(name);
    }
  }
}

/// The authenticated client an audited request came from.
pub struct AuditActor {
  pub kind: ClientType,
  pub id: Uuid,
  /// The name at request time. `None` when the caller only knows
  /// the id (the auth surface's hooks): looked up when the record
  /// is written, the id standing in for a user gone since.
  pub name: Option<String>,
}

/// Records one audit log per target (one target-less log for
/// requests that address no particular resource), on a spawned
/// task so the response is never delayed. `ip` is the client ip
/// the request came from (see `mogh_auth_server::request_ip`).
pub fn record(
  operation: LogOperation,
  method: impl std::fmt::Display,
  client: &Client,
  ip: IpAddr,
  targets: Vec<AuditTarget>,
  error: Option<&mogh_error::Error>,
) {
  let (kind, actor_id, name) = match client {
    Client::User(user) => {
      (ClientType::User, user.id.to_u128(), user.username.clone())
    }
    Client::Device(device) => {
      (ClientType::Device, device.id.to_u128(), device.name.clone())
    }
    Client::OnboardingKey(key) => (
      ClientType::OnboardingKey,
      key.id.to_u128(),
      key.name.clone(),
    ),
    // Named after the device it recovers (recovery keys have no
    // name of their own).
    Client::RecoveryKey(key, device) => (
      ClientType::RecoveryKey,
      key.id.to_u128(),
      device.name.clone(),
    ),
  };
  let id = match actor_id {
    Ok(id) => Uuid::from_u128(id),
    // Authenticated clients always carry well formed ids.
    Err(e) => {
      error!(
        "Invalid actor id recording audit log for {method}: {e}"
      );
      return;
    }
  };
  record_actor(
    operation,
    method,
    AuditActor {
      kind,
      id,
      name: Some(name),
    },
    ip,
    targets,
    error,
  )
}

/// [record] for a caller holding the actor rather than the request
/// client (the auth surface, see `auth::audit`).
pub fn record_actor(
  operation: LogOperation,
  method: impl std::fmt::Display,
  actor: AuditActor,
  ip: IpAddr,
  targets: Vec<AuditTarget>,
  error: Option<&mogh_error::Error>,
) {
  let AuditActor {
    kind: actor_type,
    id: actor_id,
    name: actor_name,
  } = actor;
  let method = method.to_string();
  let error = error.map(|e| format!("{:#}", e.error));

  tokio::spawn(async move {
    let actor_name = match actor_name {
      Some(name) => name,
      None => actor_name_of(actor_type, actor_id).await,
    };
    // Deletes of archivable kinds archive on the first pass and
    // only remove permanently when already archived, so which one
    // happened is only known now: a target still present in
    // archived state was archived by this request.
    let mut targets = targets;
    if operation == LogOperation::Delete && error.is_none() {
      for target in &mut targets {
        let Some(id) = target.id else {
          continue;
        };
        match target_archived(target.kind, id).await {
          Ok(true) => target.operation = Some(LogOperation::Archive),
          Ok(false) => {}
          Err(e) => error!(
            "Failed to refine audit delete operation: {:#}",
            e.error
          ),
        }
      }
    }
    // Folder reads carry no file contents and are not recorded.
    let Some(targets) = enrich(operation, targets).await else {
      return;
    };
    // A request addressing no particular resource still gets one
    // (target-less) record.
    let targets = if targets.is_empty() {
      vec![(operation, None, None, None, None, Vec::new())]
    } else {
      targets
        .into_iter()
        .map(|target| {
          (
            target.operation.unwrap_or(operation),
            Some(target.kind),
            target.id,
            target.name,
            target.filesystem,
            target.resolved_environments,
          )
        })
        .collect()
    };
    for (
      operation,
      target_type,
      target_id,
      target_name,
      target_filesystem,
      target_environments,
    ) in targets
    {
      let create = CreateLogQuery {
        operation,
        method: method.clone(),
        actor_type,
        actor_id,
        actor_name: actor_name.clone(),
        ip,
        target_type,
        target_id,
        target_name,
        target_filesystem,
        target_environments,
        error: error.clone(),
        read_dedupe_disabled: core_config()
          .audit_read_dedupe_disabled,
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

/// The actor's current name, for records whose caller only had
/// the id. A user gone since (or a kind the auth surface never
/// acts as) is named by its id, so the record still says who.
async fn actor_name_of(kind: ClientType, id: Uuid) -> String {
  let name = match kind {
    ClientType::User => crate::db::query::user::get_user(
      &cicada_client::entities::user::UserId::from_u128(id.as_u128())
        .0,
    )
    .await
    .ok()
    .map(|user| user.username),
    _ => None,
  };
  name.unwrap_or_else(|| {
    cicada_client::entities::user::UserId::from_u128(id.as_u128()).0
  })
}

/// Targets referenced by id alone get a name snapshot, so records
/// stay readable (and term searchable) after the resource is gone.
/// Node locators (FindNode / FindNodeWithPath) resolve to the node
/// row the request addressed, so the record carries the individual
/// node rather than just the filesystem. Node targets get their
/// owning filesystem filled in (`target_filesystem`) — even when
/// the request already named them, like the copy a CopyNode
/// creates — which the ListLogs target filter matches. So filtering
/// by a filesystem surfaces the operations on its nodes without
/// extra rows. The environments which an interpolated read applied
/// resolve from the request's names to ids (the same active-only
/// lookup the read itself used), keeping the names as snapshots. A
/// name which no active environment has stays name-only.
///
/// Returns None when the request read a folder. Folder reads carry
/// no file contents and are not recorded at all.
///
/// pub(crate) for `crate::db::tests`' audit_enrich_suite, which
/// exercises the suppression paths directly.
pub(crate) async fn enrich(
  operation: LogOperation,
  mut targets: Vec<AuditTarget>,
) -> Option<Vec<AuditTarget>> {
  for target in &mut targets {
    let Some(locator) = target.locator.take() else {
      continue;
    };
    let (fallback_name, filesystem) = match &locator {
      NodeLocator::Find(r) => (r.name.clone(), r.filesystem.clone()),
      NodeLocator::Path(r) => {
        (Some(r.path.display().to_string()), r.filesystem.clone())
      }
    };
    let found = match locator {
      NodeLocator::Find(r) => node_query::find_node(r).await,
      NodeLocator::Path(r) => {
        node_query::find_node_with_path(r).await
      }
    };
    match found {
      Ok(node) => {
        if node.kind == NodeKind::Folder
          && operation == LogOperation::Read
        {
          return None;
        }
        target.id = node.id.to_u128().ok().map(Uuid::from_u128);
        target.name = Some(node.name);
        target.filesystem =
          node.filesystem.to_u128().ok().map(Uuid::from_u128);
      }
      // Expected when the request itself failed: no node matches
      // the parameters. Keep what the request carried — the name
      // / path and the filesystem — so the attempt stays visible;
      // with not even a name to fall back on, target the
      // filesystem itself.
      Err(_) => {
        let filesystem =
          filesystem.to_u128().ok().map(Uuid::from_u128);
        match fallback_name {
          Some(name) => {
            target.name = Some(name);
            target.filesystem = filesystem;
          }
          None => {
            target.kind = LogTargetKind::Filesystem;
            target.id = filesystem;
          }
        }
      }
    }
  }
  // A locator that resolved to nothing on a malformed filesystem
  // id has nothing to record.
  targets.retain(|t| t.id.is_some() || t.name.is_some());
  for target in &mut targets {
    let Some(id) = target.id else {
      continue;
    };
    if target.kind == LogTargetKind::Node {
      // A node target needs both its name and its owning
      // filesystem: a create names the resource up front (a
      // CopyNode's copy) but only learns its filesystem here.
      if target.name.is_some() && target.filesystem.is_some() {
        continue;
      }
      match node_audit_info(id).await {
        Ok(Some((name, filesystem, folder))) => {
          if folder && operation == LogOperation::Read {
            return None;
          }
          target.name.get_or_insert(name);
          target.filesystem = Some(filesystem);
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
    if target.kind == LogTargetKind::Secret {
      // A secret target also carries its environment, so the
      // environment's trail shows its secrets' requests: name and
      // environment come from the row in one lookup, unless the
      // request already named both (a create).
      if target.name.is_some() && target.environment.is_some() {
        continue;
      }
      match secret_audit_info(id).await {
        Ok(Some((name, environment, environment_name))) => {
          target.name.get_or_insert(name);
          if target.environment.is_none() {
            target.resolved_environments.push(AuditEnvironment {
              id: Some(environment),
              name: environment_name,
            });
          }
        }
        // Purged already: keep what the request carried.
        Ok(None) => {}
        Err(e) => {
          error!(
            "Failed to enrich audit log secret target: {:#}",
            e.error
          );
        }
      }
      continue;
    }
    // Other kinds only need the name snapshot.
    if target.name.is_some() {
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
  for target in &mut targets {
    if target.environments.is_empty() {
      continue;
    }
    let by_name =
      match resolve_environment_names(&target.environments).await {
        Ok(environments) => environments
          .into_iter()
          .filter_map(|environment| {
            let id = environment.id.to_u128().ok()?;
            Some((environment.name, Uuid::from_u128(id)))
          })
          .collect::<HashMap<_, _>>(),
        // Still worth the record: the names alone say which
        // environments the read applied.
        Err(e) => {
          error!(
            "Failed to enrich audit log target environments: {:#}",
            e.error
          );
          HashMap::new()
        }
      };
    target.resolved_environments =
      std::mem::take(&mut target.environments)
        .into_iter()
        .map(|name| AuditEnvironment {
          id: by_name.get(&name).copied(),
          name,
        })
        .collect();
  }
  // An environment the request named by id (a secret create, or a
  // FindSecret by id) gets its name snapshot. One that does not
  // exist leaves the record without an environment: nothing to
  // snapshot, and the request failed on it anyway.
  for target in &mut targets {
    let Some(environment) = target.environment.take() else {
      continue;
    };
    match target_name(LogTargetKind::Environment, environment).await {
      Ok(Some(name)) => {
        target.resolved_environments.push(AuditEnvironment {
          id: Some(environment),
          name,
        })
      }
      Ok(None) => {}
      Err(e) => {
        error!(
          "Failed to enrich audit log target environment: {:#}",
          e.error
        );
      }
    }
  }
  Some(targets)
}
