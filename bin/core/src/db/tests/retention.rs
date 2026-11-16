//! Checkpoint retention (D-C10): each checkpoint write removes its
//! target's unnamed checkpoints beyond the newest N, N resolved
//! secret -> environment -> Core's default, and file -> folders ->
//! filesystem -> Core's default; named checkpoints stay and do not
//! count; a create's (and a copy's) checkpoint is named only when
//! the request names it, so by default it goes like any other; 0
//! keeps every checkpoint; a lowered value prunes at the next write
//! only; the version numbers never move; the removals get their
//! audit records.

use cicada_client::{
  api::write::{
    CopyNode, CreateNode, CreateSecret, UpdateEnvironment,
    UpdateFilesystem, UpdateNode, UpdateNodeData, UpdateSecret,
    UpdateSecretData,
  },
  entities::{
    checkpoint::MAX_CHECKPOINT_RETENTION,
    encryption_key::EncryptionKeyId,
    environment::EnvironmentId,
    filesystem::FilesystemId,
    log::{LogOperation, LogTargetKind},
    node::{NodeEntity, NodeId},
    secret::SecretId,
  },
};
use mogh_error::StatusCode;
use mogh_resolver::Resolve as _;

use super::*;
use crate::{
  api::{
    requirement::{
      environment_update, filesystem_update, node_update,
      secret_update,
    },
    write::WriteArgs,
  },
  db::query::log::LogFilters,
};

/// The target's live checkpoints, oldest first: version and name.
async fn chain(target: &CheckpointTarget) -> Vec<(i32, String)> {
  let (column, id) = match target {
    CheckpointTarget::Secret(id) => {
      ("secret_id", crate::db::sql::id_uuid(id).unwrap())
    }
    CheckpointTarget::Node(id) => {
      ("node_id", crate::db::sql::id_uuid(id).unwrap())
    }
  };
  sqlx::query_as(sqlx::AssertSqlSafe(format!(
    "SELECT version, name FROM checkpoints \
    WHERE {column} = $1 AND destroyed_at IS NULL ORDER BY version"
  )))
  .bind(id)
  .fetch_all(crate::db::pool())
  .await
  .unwrap()
}

/// The versions of [chain], for the unnamed ones only.
async fn versions(target: &CheckpointTarget) -> Vec<i32> {
  chain(target)
    .await
    .into_iter()
    .filter(|(_, name)| name.is_empty())
    .map(|(version, _)| version)
    .collect()
}

fn secret_target(id: &SecretId) -> CheckpointTarget {
  CheckpointTarget::Secret(id.clone())
}

fn node_target(id: &NodeId) -> CheckpointTarget {
  CheckpointTarget::Node(id.clone())
}

async fn new_environment(
  args: &WriteArgs,
  name: &str,
  key: &EncryptionKeyId,
  retention: Option<u32>,
) -> EnvironmentId {
  CreateEnvironment {
    name: String::from(name),
    parent: None,
    description: String::new(),
    encryption_key: Some(key.clone()),
    checkpoint_retention: retention,
  }
  .resolve(args)
  .await
  .unwrap()
  .id
}

async fn new_secret(
  args: &WriteArgs,
  environment: &EnvironmentId,
  name: &str,
  retention: Option<u32>,
) -> mogh_error::Result<SecretId> {
  CreateSecret {
    name: String::from(name),
    environment: environment.clone(),
    description: String::new(),
    data: Some(String::from("v1")),
    checkpoint_name: None,
    checkpoint_description: None,
    checkpoint_retention: retention,
  }
  .resolve(args)
  .await
  .map(|secret| secret.id)
}

/// `count` value writes of the secret, the checkpoint of the first
/// one named `name` when given.
async fn write_secret(
  args: &WriteArgs,
  id: &SecretId,
  count: usize,
  name: Option<&str>,
) {
  for i in 0..count {
    UpdateSecretData {
      id: id.clone(),
      data: format!("value {i}"),
      checkpoint_name: name.filter(|_| i == 0).map(String::from),
      checkpoint_description: None,
    }
    .resolve(args)
    .await
    .unwrap();
  }
}

fn update_secret(id: &SecretId) -> UpdateSecret {
  UpdateSecret {
    id: id.clone(),
    name: None,
    environment: None,
    description: None,
    checkpoint_retention: None,
    clear_checkpoint_retention: None,
  }
}

fn update_environment(id: &EnvironmentId) -> UpdateEnvironment {
  UpdateEnvironment {
    id: id.clone(),
    name: None,
    parent: None,
    description: None,
    encryption_key: None,
    checkpoint_retention: None,
    clear_checkpoint_retention: None,
  }
}

fn update_node(id: &NodeId) -> UpdateNode {
  UpdateNode {
    id: id.clone(),
    parent: None,
    name: None,
    perm: None,
    checkpointing: None,
    interpolation: None,
    interpolated: None,
    environments: Vec::new(),
    checkpoint_retention: None,
    clear_checkpoint_retention: None,
  }
}

fn update_filesystem(id: &FilesystemId) -> UpdateFilesystem {
  UpdateFilesystem {
    id: id.clone(),
    name: None,
    checkpointing: None,
    interpolation: None,
    encryption_key: None,
    provider: None,
    repo: None,
    git_ref: None,
    subpath: None,
    source_environments: None,
    clear_source: None,
    checkpoint_retention: None,
    clear_checkpoint_retention: None,
  }
}

async fn new_node(
  args: &WriteArgs,
  filesystem: &FilesystemId,
  parent: u64,
  name: &str,
  kind: NodeKind,
  retention: Option<u32>,
) -> NodeEntity {
  CreateNode {
    filesystem: filesystem.clone(),
    parent,
    name: String::from(name),
    perm: None,
    kind,
    checkpointing: None,
    interpolation: None,
    data: matches!(kind, NodeKind::File).then(|| String::from("v1")),
    checkpoint: None,
    checkpoint_name: None,
    checkpoint_description: None,
    interpolated: false,
    environments: Vec::new(),
    checkpoint_retention: retention,
  }
  .resolve(args)
  .await
  .unwrap()
}

async fn write_file(args: &WriteArgs, id: &NodeId, count: usize) {
  for i in 0..count {
    UpdateNodeData {
      id: id.clone(),
      data: format!("contents {i}"),
      checkpoint: None,
      checkpoint_name: None,
      checkpoint_description: None,
      interpolated: false,
      environments: Vec::new(),
    }
    .resolve(args)
    .await
    .unwrap();
  }
}

pub(super) async fn checkpoint_retention_suite() {
  let key = seeded_memory_key("ret-key", 71).await;
  let admin = admin_client("keep-operator").await;
  let args = write_args(admin.clone());
  let default =
    crate::config::core_config().default_checkpoint_retention;
  assert_eq!(default, 10, "the tests assume Cicada's default");
  // The last layer the UI shows an empty retention inheriting:
  // GetCoreInfo answers it (to any client, like the rest of it).
  let info = cicada_client::api::read::GetCoreInfo {}
    .resolve(&read_args(admin.clone()))
    .await
    .unwrap();
  assert_eq!(info.default_checkpoint_retention, default);

  // ==== THE REQUESTS ====
  // Each sets it with the capability of the resource's other
  // settings (the update requests open with it).
  let mut secret_request =
    update_secret(&SecretId(String::from("secret_x")));
  secret_request.checkpoint_retention = Some(1);
  assert_eq!(
    secret_update(&secret_request),
    [Capability::SecretUpdate]
  );
  secret_request.checkpoint_retention = None;
  secret_request.clear_checkpoint_retention = Some(true);
  assert_eq!(
    secret_update(&secret_request),
    [Capability::SecretUpdate]
  );
  let mut environment_request =
    update_environment(&EnvironmentId(String::from("env_x")));
  environment_request.checkpoint_retention = Some(1);
  assert_eq!(
    environment_update(&environment_request),
    [Capability::EnvironmentUpdate]
  );
  let mut node_request = update_node(&NodeId(String::from("node_x")));
  node_request.clear_checkpoint_retention = Some(true);
  assert_eq!(node_update(&node_request), [Capability::FileUpdate]);
  let mut filesystem_request =
    update_filesystem(&FilesystemId(String::from("fs_x")));
  filesystem_request.checkpoint_retention = Some(1);
  assert_eq!(
    filesystem_update(&filesystem_request),
    [Capability::FilesystemUpdate]
  );

  // ==== SECRETS ====
  let plain =
    new_environment(&args, "ret-plain", &key.id, None).await;
  let two = new_environment(&args, "ret-two", &key.id, Some(2)).await;
  let all = new_environment(&args, "ret-all", &key.id, Some(0)).await;

  // Out of range or set and cleared at once: 400, nothing written.
  let refused = new_secret(
    &args,
    &plain,
    "RET_REFUSED",
    Some(MAX_CHECKPOINT_RETENTION + 1),
  )
  .await
  .expect_err("a retention above the bound");
  assert_eq!(refused.status, StatusCode::BAD_REQUEST);
  let own =
    new_secret(&args, &plain, "RET_OWN", Some(3)).await.unwrap();
  let mut both = update_secret(&own);
  both.checkpoint_retention = Some(4);
  both.clear_checkpoint_retention = Some(true);
  let refused = both.resolve(&args).await.unwrap_err();
  assert_eq!(refused.status, StatusCode::BAD_REQUEST);
  let mut above = update_secret(&own);
  above.checkpoint_retention = Some(MAX_CHECKPOINT_RETENTION + 1);
  let refused = above.resolve(&args).await.unwrap_err();
  assert_eq!(refused.status, StatusCode::BAD_REQUEST);

  // The newest N kept, the rest removed on each write, the version
  // numbers of the kept ones unchanged. A create's checkpoint is
  // unnamed unless the request names it: it counts, and goes like
  // any other.
  write_secret(&args, &own, 5, None).await;
  assert_eq!(versions(&secret_target(&own)).await, [4, 5, 6]);
  assert_eq!(
    chain(&secret_target(&own)).await,
    [(4, String::new()), (5, String::new()), (6, String::new())]
  );
  assert_eq!(
    query::secret::get_secret(&own.0)
      .await
      .unwrap()
      .checkpoint_retention,
    Some(3)
  );
  // A pruned version answers as a deleted one: absent from the
  // chain (the Vault version reads and metadata).
  assert!(
    query::checkpoint::checkpoint_at_version(&secret_target(&own), 2)
      .await
      .unwrap()
      .is_none()
  );
  assert_eq!(
    query::checkpoint::current_version(&secret_target(&own))
      .await
      .unwrap()
      .0,
    6
  );

  // A named checkpoint stays and does not count.
  write_secret(&args, &own, 4, Some("release")).await;
  assert_eq!(
    chain(&secret_target(&own)).await,
    [
      (7, String::from("release")),
      (8, String::new()),
      (9, String::new()),
      (10, String::new()),
    ]
  );

  // A lowered value prunes nothing at once: at the next write.
  let mut lowered = update_secret(&own);
  lowered.checkpoint_retention = Some(1);
  lowered.resolve(&args).await.unwrap();
  assert_eq!(versions(&secret_target(&own)).await, [8, 9, 10]);
  write_secret(&args, &own, 1, None).await;
  assert_eq!(
    chain(&secret_target(&own)).await,
    [(7, String::from("release")), (11, String::new())],
    "the newest is the one kept at 1"
  );

  // A create the request names keeps its checkpoint, uncounted.
  let named = CreateSecret {
    name: String::from("RET_NAMED_CREATE"),
    environment: plain.clone(),
    description: String::new(),
    data: Some(String::from("v1")),
    checkpoint_name: Some(String::from("initial")),
    checkpoint_description: None,
    checkpoint_retention: Some(2),
  }
  .resolve(&args)
  .await
  .unwrap()
  .id;
  write_secret(&args, &named, 3, None).await;
  assert_eq!(
    chain(&secret_target(&named)).await,
    [
      (1, String::from("initial")),
      (3, String::new()),
      (4, String::new()),
    ]
  );

  // secret -> environment: no own value takes the environment's.
  let inheriting =
    new_secret(&args, &two, "RET_ENV", None).await.unwrap();
  write_secret(&args, &inheriting, 4, None).await;
  assert_eq!(versions(&secret_target(&inheriting)).await, [4, 5]);
  // The secret's own value wins over the environment's.
  let mut own_value = update_secret(&inheriting);
  own_value.checkpoint_retention = Some(3);
  own_value.resolve(&args).await.unwrap();
  write_secret(&args, &inheriting, 2, None).await;
  assert_eq!(versions(&secret_target(&inheriting)).await, [5, 6, 7]);
  // Cleared, the environment's again.
  let mut cleared = update_secret(&inheriting);
  cleared.clear_checkpoint_retention = Some(true);
  cleared.resolve(&args).await.unwrap();
  assert_eq!(
    query::secret::get_secret(&inheriting.0)
      .await
      .unwrap()
      .checkpoint_retention,
    None
  );
  write_secret(&args, &inheriting, 1, None).await;
  assert_eq!(versions(&secret_target(&inheriting)).await, [7, 8]);

  // environment -> Cicada's default (10): cleared on the
  // environment, the secret falls through to it.
  let mut environment_cleared = update_environment(&two);
  environment_cleared.clear_checkpoint_retention = Some(true);
  environment_cleared.resolve(&args).await.unwrap();
  assert_eq!(
    query::environment::get_environment(&two.0)
      .await
      .unwrap()
      .checkpoint_retention,
    None
  );
  write_secret(&args, &inheriting, 10, None).await;
  assert_eq!(
    versions(&secret_target(&inheriting)).await,
    (9..=18).collect::<Vec<_>>()
  );
  // Nothing set anywhere: Cicada's default, here passed as 4.
  let defaulted = new_secret(&args, &plain, "RET_DEFAULT", None)
    .await
    .unwrap();
  write_secret(&args, &defaulted, 6, None).await;
  assert_eq!(
    versions(&secret_target(&defaulted)).await,
    (1..=7).collect::<Vec<_>>(),
    "7 unnamed versions (the create's among them) are under the \
     default of 10"
  );
  let mut conn = crate::db::pool().acquire().await.unwrap();
  let removed = query::checkpoint::prune_checkpoints_with(
    &mut conn,
    &[secret_target(&defaulted)],
    4,
  )
  .await
  .unwrap();
  drop(conn);
  assert_eq!(removed, 3);
  assert_eq!(
    versions(&secret_target(&defaulted)).await,
    [4, 5, 6, 7]
  );

  // 0 keeps every checkpoint: on the environment (beyond the
  // default), and on the secret over an environment's value.
  let kept = new_secret(&args, &all, "RET_ALL", None).await.unwrap();
  write_secret(&args, &kept, 11, None).await;
  assert_eq!(
    versions(&secret_target(&kept)).await,
    (1..=12).collect::<Vec<_>>()
  );
  let zero = update_environment(&two);
  let mut zero = zero;
  zero.checkpoint_retention = Some(1);
  zero.resolve(&args).await.unwrap();
  let own_zero =
    new_secret(&args, &two, "RET_ZERO", Some(0)).await.unwrap();
  write_secret(&args, &own_zero, 3, None).await;
  assert_eq!(versions(&secret_target(&own_zero)).await, [1, 2, 3, 4]);

  // ==== FILES ====
  let fs = keyed_filesystem("ret-fs", &key.id).await;
  let outer =
    new_node(&args, &fs.id, 1, "outer", NodeKind::Folder, None).await;
  let inner = new_node(
    &args,
    &fs.id,
    outer.inode,
    "inner",
    NodeKind::Folder,
    None,
  )
  .await;
  let file = new_node(
    &args,
    &fs.id,
    inner.inode,
    "app.conf",
    NodeKind::File,
    None,
  )
  .await;
  let target = node_target(&file.id);
  // Nothing set: Cicada's default.
  write_file(&args, &file.id, 11).await;
  assert_eq!(versions(&target).await, (3..=12).collect::<Vec<_>>());
  // filesystem -> default.
  let mut on_fs = update_filesystem(&fs.id);
  on_fs.checkpoint_retention = Some(5);
  on_fs.resolve(&args).await.unwrap();
  // Lowered: nothing removed until the file's next checkpoint.
  assert_eq!(versions(&target).await.len(), 10);
  write_file(&args, &file.id, 1).await;
  assert_eq!(versions(&target).await, [9, 10, 11, 12, 13]);
  // folder -> filesystem: the outer folder's value.
  let mut on_outer = update_node(&outer.id);
  on_outer.checkpoint_retention = Some(4);
  on_outer.resolve(&args).await.unwrap();
  write_file(&args, &file.id, 1).await;
  assert_eq!(versions(&target).await, [11, 12, 13, 14]);
  // folder -> folder: the nearest folder's value wins.
  let mut on_inner = update_node(&inner.id);
  on_inner.checkpoint_retention = Some(3);
  on_inner.resolve(&args).await.unwrap();
  write_file(&args, &file.id, 1).await;
  assert_eq!(versions(&target).await, [13, 14, 15]);
  // file -> folder: the file's own value wins.
  let mut on_file = update_node(&file.id);
  on_file.checkpoint_retention = Some(2);
  on_file.resolve(&args).await.unwrap();
  write_file(&args, &file.id, 1).await;
  assert_eq!(versions(&target).await, [15, 16]);
  // Each cleared from the bottom up hands over to the next layer:
  // checked on a second file, kept at 1 at first, so each step
  // keeps more.
  let other = new_node(
    &args,
    &fs.id,
    inner.inode,
    "other.conf",
    NodeKind::File,
    Some(1),
  )
  .await;
  let other_target = node_target(&other.id);
  write_file(&args, &other.id, 6).await;
  assert_eq!(versions(&other_target).await, [7]);
  let mut cleared = update_node(&other.id);
  cleared.clear_checkpoint_retention = Some(true);
  cleared.resolve(&args).await.unwrap();
  write_file(&args, &other.id, 4).await;
  assert_eq!(versions(&other_target).await, [9, 10, 11], "inner: 3");
  let mut cleared = update_node(&inner.id);
  cleared.clear_checkpoint_retention = Some(true);
  cleared.resolve(&args).await.unwrap();
  write_file(&args, &other.id, 1).await;
  assert_eq!(versions(&other_target).await, [9, 10, 11, 12], "outer");
  let mut cleared = update_node(&outer.id);
  cleared.clear_checkpoint_retention = Some(true);
  cleared.resolve(&args).await.unwrap();
  write_file(&args, &other.id, 1).await;
  assert_eq!(
    versions(&other_target).await,
    [9, 10, 11, 12, 13],
    "filesystem: 5"
  );
  let mut cleared = update_filesystem(&fs.id);
  cleared.clear_checkpoint_retention = Some(true);
  cleared.resolve(&args).await.unwrap();
  assert_eq!(
    query::filesystem::get_filesystem(fs.id.0.clone())
      .await
      .unwrap()
      .checkpoint_retention,
    None
  );
  write_file(&args, &other.id, 6).await;
  assert_eq!(
    versions(&other_target).await,
    (10..=19).collect::<Vec<_>>(),
    "Cicada's default: 10"
  );
  // The resolved value, as the Vault metadata reports a secret's.
  assert_eq!(
    query::checkpoint::resolved_retention(&target)
      .await
      .unwrap(),
    Some(2)
  );
  assert_eq!(
    query::checkpoint::resolved_retention(&other_target)
      .await
      .unwrap(),
    Some(default)
  );

  // A copy keeps the file's own value, like its checkpointing mode.
  let copy = CopyNode {
    id: file.id.clone(),
    name: String::from("app.copy.conf"),
    parent: None,
  }
  .resolve(&args)
  .await
  .unwrap();
  assert_eq!(copy.checkpoint_retention, Some(2));
  // A folder created with a value holds it for the files below.
  let kept_folder =
    new_node(&args, &fs.id, 1, "kept", NodeKind::Folder, Some(0))
      .await;
  assert_eq!(kept_folder.checkpoint_retention, Some(0));
  let kept_file = new_node(
    &args,
    &fs.id,
    kept_folder.inode,
    "kept.conf",
    NodeKind::File,
    None,
  )
  .await;
  write_file(&args, &kept_file.id, 11).await;
  assert_eq!(
    versions(&node_target(&kept_file.id)).await.len(),
    12,
    "the create's and the 11 writes'"
  );

  // A file's create, and a copy's, checkpoint unnamed unless the
  // request names it: pruned at N like any other; a create the
  // request names keeps its checkpoint, uncounted.
  let create_file =
    |name: &str, checkpoint_name: Option<&str>| CreateNode {
      filesystem: fs.id.clone(),
      parent: 1,
      name: String::from(name),
      perm: None,
      kind: NodeKind::File,
      checkpointing: None,
      interpolation: None,
      data: Some(String::from("v1")),
      checkpoint: None,
      checkpoint_name: checkpoint_name.map(String::from),
      checkpoint_description: None,
      interpolated: false,
      environments: Vec::new(),
      checkpoint_retention: Some(1),
    };
  let unnamed = create_file("unnamed.conf", None)
    .resolve(&args)
    .await
    .unwrap();
  assert_eq!(
    chain(&node_target(&unnamed.id)).await,
    [(1, String::new())]
  );
  write_file(&args, &unnamed.id, 1).await;
  assert_eq!(
    chain(&node_target(&unnamed.id)).await,
    [(2, String::new())],
    "the create's checkpoint is pruned at 1"
  );
  let seeded = create_file("seeded.conf", Some("seed"))
    .resolve(&args)
    .await
    .unwrap();
  write_file(&args, &seeded.id, 3).await;
  assert_eq!(
    chain(&node_target(&seeded.id)).await,
    [(1, String::from("seed")), (4, String::new())]
  );
  let copied = CopyNode {
    id: seeded.id.clone(),
    name: String::from("seeded.copy.conf"),
    parent: None,
  }
  .resolve(&args)
  .await
  .unwrap();
  assert_eq!(
    chain(&node_target(&copied.id)).await,
    [(1, String::new())]
  );

  // ==== AUDIT ====
  // A write through the dispatcher records each checkpoint its
  // retention removed: a Delete record under the write's method.
  let before = versions(&secret_target(&own)).await;
  assert_eq!(before, [11]);
  let pruned_id = sqlx::query_scalar::<_, uuid::Uuid>(
    "SELECT id FROM checkpoints WHERE secret_id = $1 AND version = 11",
  )
  .bind(crate::db::sql::id_uuid(&own).unwrap())
  .fetch_one(crate::db::pool())
  .await
  .unwrap();
  crate::api::write::dispatch(
    crate::api::write::WriteRequest::UpdateSecretData(
      UpdateSecretData {
        id: own.clone(),
        data: String::from("audited"),
        checkpoint_name: None,
        checkpoint_description: None,
      },
    ),
    admin.clone(),
    TEST_IP,
    None,
    None,
    None,
    None,
  )
  .await
  .unwrap();
  assert_eq!(versions(&secret_target(&own)).await, [12]);
  let mut found = Vec::new();
  for _ in 0..250 {
    found = query::log::list_logs(
      LogFilters {
        targets: vec![pruned_id],
        ..Default::default()
      },
      &[],
      Page::ALL,
      Default::default(),
    )
    .await
    .unwrap();
    if !found.is_empty() {
      break;
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  assert_eq!(found.len(), 1, "one record for the one removed");
  assert_eq!(found[0].operation, LogOperation::Delete);
  assert_eq!(found[0].method, "UpdateSecretData");
  assert_eq!(
    found[0].target.as_ref().map(|target| target.kind),
    Some(LogTargetKind::Checkpoint)
  );
  // The logs suites expect only their own rows: the write's record
  // and the one above go, once both landed.
  for _ in 0..250 {
    let landed: i64 = sqlx::query_scalar(
      "SELECT COUNT(*) FROM logs WHERE actor_name = 'keep-operator'",
    )
    .fetch_one(crate::db::pool())
    .await
    .unwrap();
    if landed >= 2 {
      break;
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  sqlx::query("DELETE FROM logs WHERE actor_name = 'keep-operator'")
    .execute(crate::db::pool())
    .await
    .unwrap();
}
