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
  // settings (the update requests open with it); a value other than
  // 0, or a clear, takes `checkpoint:delete` as well, which the
  // handlers check (see retention_gate_cases).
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

  // A version destroyed through the Vault API leaves a tombstone in
  // the chain: the retention neither counts it nor removes it, so
  // the version keeps showing as destroyed (as on Vault), and the
  // newest version stays the current one.
  let tomb = new_secret(&args, &plain, "RET_TOMBSTONE", Some(3))
    .await
    .unwrap();
  let tomb_target = secret_target(&tomb);
  write_secret(&args, &tomb, 5, None).await;
  assert_eq!(versions(&tomb_target).await, [4, 5, 6]);
  let destroyed =
    query::checkpoint::destroy_versions(&tomb_target, &[5])
      .await
      .unwrap();
  assert_eq!(destroyed.len(), 1);
  assert_eq!(versions(&tomb_target).await, [4, 6]);
  // Three live unnamed checkpoints after the write: none goes, the
  // tombstone is not one of the three.
  write_secret(&args, &tomb, 1, None).await;
  assert_eq!(versions(&tomb_target).await, [4, 6, 7]);
  write_secret(&args, &tomb, 1, None).await;
  assert_eq!(versions(&tomb_target).await, [6, 7, 8]);
  let chain_versions = query::checkpoint::list_versions(&tomb_target)
    .await
    .unwrap()
    .into_iter()
    .map(|(version, _, destroyed)| (version, destroyed))
    .collect::<Vec<_>>();
  assert_eq!(
    chain_versions,
    [(5, true), (6, false), (7, false), (8, false)],
    "the tombstone stays, the pruned version is gone"
  );
  assert_eq!(
    query::checkpoint::current_version(&tomb_target)
      .await
      .unwrap()
      .0,
    8
  );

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

  // ==== A FOLDER SYNC ====
  // SyncFilesystemFiles writes the files of a chunk in one statement
  // and applies the retention of all of them in one more: each file
  // keeps its own resolved value (here from two folders), and no
  // file's history counts toward another's.
  let syncer =
    user_client("keep-sync-operator", true, Vec::new()).await;
  let sync_fs = keyed_filesystem("ret-sync-fs", &key.id).await;
  new_node(
    &args,
    &sync_fs.id,
    1,
    "sync-two",
    NodeKind::Folder,
    Some(2),
  )
  .await;
  new_node(
    &args,
    &sync_fs.id,
    1,
    "sync-three",
    NodeKind::Folder,
    Some(3),
  )
  .await;
  let sync = async |generation: u32| {
    cicada_client::api::write::SyncFilesystemFiles {
      filesystem: sync_fs.id.clone(),
      path: String::new(),
      files: ["sync-two/sync-a.conf", "sync-three/sync-b.conf"]
        .into_iter()
        .map(|path| cicada_client::api::write::SyncFilesystemFile {
          path: String::from(path),
          data: format!("{path} v{generation}"),
          perm: None,
          interpolation: None,
        })
        .collect(),
      delete_unlisted: false,
    }
    .resolve(&write_args(syncer.clone()))
    .await
    .unwrap()
  };
  // The unnamed versions of the synced file `name`.
  let synced = async |name: &str| -> Vec<i32> {
    sqlx::query_scalar(
      "SELECT c.version FROM checkpoints c \
      JOIN nodes n ON n.id = c.node_id \
      WHERE n.filesystem = $1 AND n.name = $2 \
        AND c.destroyed_at IS NULL AND c.name = '' \
      ORDER BY c.version",
    )
    .bind(crate::db::sql::id_uuid(&sync_fs.id).unwrap())
    .bind(name)
    .fetch_all(crate::db::pool())
    .await
    .unwrap()
  };
  // The creates (one batch) and four changes (one batch each).
  assert_eq!(sync(1).await.created.len(), 2);
  for generation in 2..=5 {
    assert_eq!(sync(generation).await.updated.len(), 2);
  }
  assert_eq!(synced("sync-a.conf").await, [4, 5], "the folder's 2");
  assert_eq!(
    synced("sync-b.conf").await,
    [3, 4, 5],
    "the folder's 3"
  );
  // The sync's own audit rows (one for each node it created or
  // changed), once landed: other suites count rows by method.
  for _ in 0..250 {
    let landed: i64 = sqlx::query_scalar(
      "SELECT COUNT(*) FROM logs \
      WHERE actor_name = 'keep-sync-operator'",
    )
    .fetch_one(crate::db::pool())
    .await
    .unwrap();
    if landed >= 10 {
      break;
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  sqlx::query(
    "DELETE FROM logs WHERE actor_name = 'keep-sync-operator'",
  )
  .execute(crate::db::pool())
  .await
  .unwrap();

  // ==== WHO MAY SET IT ====
  retention_gate_cases(&key.id).await;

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

/// Who may set a retention (decision on C-B-4): a value other than
/// 0, or a clear, removes checkpoints at the target's next write, so
/// it also takes `checkpoint:delete` where the target's checkpoints
/// are deleted; setting 0 (keep every checkpoint), or the value the
/// target holds already, takes the update capability alone. For
/// each target kind: a secret, an environment, a file, a folder, a
/// filesystem, the creates with a value, and a copy carrying one.
async fn retention_gate_cases(key: &EncryptionKeyId) {
  use cicada_client::{
    api::write::{CreateEnvironment, CreateFilesystem, CreatePolicy},
    entities::capability::Capability,
  };

  // Everything but `checkpoint:delete` on everything (`writer`, the
  // environment and filesystem managers), and the same with it
  // (`checkpoint-manager`).
  let admin = write_args(admin_client("keep-gate-admin").await);
  let parent =
    new_environment(&admin, "keep-gate-parent", key, None).await;
  for (name, roles, capabilities, environments) in [
    (
      "keep-gate-editor",
      vec!["writer", "environment-manager", "filesystem-manager"],
      None,
      scope_all(),
    ),
    (
      "keep-gate-deleter",
      vec![
        "writer",
        "environment-manager",
        "filesystem-manager",
        "checkpoint-manager",
      ],
      None,
      scope_all(),
    ),
    // `checkpoint:delete` below one environment only.
    (
      "keep-gate-subtree",
      Vec::new(),
      Some(vec![Capability::CheckpointDelete]),
      Some(vec![format!("{}/*", parent.0)]),
    ),
  ] {
    query::policy::create_policy(CreatePolicy {
      name: String::from(name),
      enabled: true,
      groups: Some(vec![String::from(name)]),
      roles: Some(roles.into_iter().map(String::from).collect()),
      capabilities,
      environments,
      filesystems: scope_all(),
      encryption_keys: scope_all(),
      providers: None,
      managed_groups: None,
    })
    .await
    .unwrap();
  }
  let editor = write_args(
    user_client(
      "keep-gate-editor",
      false,
      vec![String::from("keep-gate-editor")],
    )
    .await,
  );
  let deleter = write_args(
    user_client(
      "keep-gate-deleter",
      false,
      vec![String::from("keep-gate-deleter")],
    )
    .await,
  );
  let subtree = write_args(
    user_client(
      "keep-gate-subtree",
      false,
      vec![
        String::from("keep-gate-editor"),
        String::from("keep-gate-subtree"),
      ],
    )
    .await,
  );
  let refused = |result: mogh_error::Result<()>, case: &str| {
    let e = result.expect_err(case);
    assert_eq!(e.status, StatusCode::FORBIDDEN, "{case}");
    let message = format!("{:#}", e.error);
    assert!(
      message.contains("needs 'checkpoint:delete'"),
      "{case}: {message}"
    );
  };
  let allowed = |result: mogh_error::Result<()>, case: &str| {
    if let Err(e) = result {
      panic!("{case}: {:#}", e.error);
    }
  };
  let set = |mut request: UpdateSecret, value: Option<u32>| {
    request.checkpoint_retention = value;
    request.clear_checkpoint_retention = None;
    request
  };
  let clear = |mut request: UpdateSecret| {
    request.checkpoint_retention = None;
    request.clear_checkpoint_retention = Some(true);
    request
  };

  // ==== a secret ====
  let environment =
    new_environment(&admin, "keep-gate-env", key, None).await;
  let secret = new_secret(&admin, &environment, "KEEP_GATE", None)
    .await
    .unwrap();
  let update = || update_secret(&secret);
  refused(
    resolved(set(update(), Some(2)), &editor).await,
    "secret: 2",
  );
  allowed(
    resolved(set(update(), Some(0)), &editor).await,
    "secret: 0",
  );
  refused(resolved(clear(update()), &editor).await, "secret: clear");
  allowed(
    resolved(set(update(), Some(2)), &deleter).await,
    "secret: 2",
  );
  // The value it holds, sent again: no change.
  allowed(
    resolved(set(update(), Some(2)), &editor).await,
    "secret: same",
  );
  refused(
    resolved(clear(update()), &editor).await,
    "secret: clear of 2",
  );
  allowed(resolved(clear(update()), &deleter).await, "secret: clear");
  // Nothing to clear: no change either.
  allowed(
    resolved(clear(update()), &editor).await,
    "secret: clear none",
  );
  refused(
    new_secret(&editor, &environment, "KEEP_GATE_NEW", Some(3))
      .await
      .map(|_| ()),
    "secret create: 3",
  );
  allowed(
    new_secret(&editor, &environment, "KEEP_GATE_ZERO", Some(0))
      .await
      .map(|_| ()),
    "secret create: 0",
  );
  allowed(
    new_secret(&deleter, &environment, "KEEP_GATE_THREE", Some(3))
      .await
      .map(|_| ()),
    "secret create: 3",
  );

  // ==== an environment ====
  let env_update = |value: Option<u32>, clear: Option<bool>| {
    let mut request = update_environment(&environment);
    request.checkpoint_retention = value;
    request.clear_checkpoint_retention = clear;
    request
  };
  refused(
    resolved(env_update(Some(2), None), &editor).await,
    "env: 2",
  );
  allowed(
    resolved(env_update(Some(0), None), &editor).await,
    "env: 0",
  );
  refused(
    resolved(env_update(None, Some(true)), &editor).await,
    "env: clear",
  );
  allowed(
    resolved(env_update(Some(4), None), &deleter).await,
    "env: 4",
  );
  allowed(
    resolved(env_update(Some(4), None), &editor).await,
    "env: same",
  );
  allowed(
    resolved(env_update(None, Some(true)), &deleter).await,
    "env: clear",
  );
  let create_env =
    |name: &str,
     parent: Option<&EnvironmentId>,
     value: Option<u32>| CreateEnvironment {
      name: String::from(name),
      parent: parent.cloned(),
      description: String::new(),
      // The suite's key, not the instance default: the key usage
      // suite counts what rests under that one.
      encryption_key: Some(key.clone()),
      checkpoint_retention: value,
    };
  refused(
    resolved(create_env("keep-gate-e1", None, Some(3)), &editor)
      .await,
    "env create: 3",
  );
  allowed(
    resolved(create_env("keep-gate-e2", None, Some(0)), &editor)
      .await,
    "env create: 0",
  );
  allowed(
    resolved(create_env("keep-gate-e3", None, Some(3)), &deleter)
      .await,
    "env create: 3",
  );
  // A new environment is under `checkpoint:delete` through a subtree
  // entry above it: below the parent it holds, not at the top.
  allowed(
    resolved(
      create_env("keep-gate-e4", Some(&parent), Some(3)),
      &subtree,
    )
    .await,
    "env create below the subtree: 3",
  );
  refused(
    resolved(create_env("keep-gate-e5", None, Some(3)), &subtree)
      .await,
    "env create at the top: 3",
  );

  // ==== a filesystem ====
  let fs = keyed_filesystem("keep-gate-fs", key).await;
  let fs_update = |value: Option<u32>, clear: Option<bool>| {
    let mut request = update_filesystem(&fs.id);
    request.checkpoint_retention = value;
    request.clear_checkpoint_retention = clear;
    request
  };
  refused(resolved(fs_update(Some(2), None), &editor).await, "fs: 2");
  allowed(resolved(fs_update(Some(0), None), &editor).await, "fs: 0");
  refused(
    resolved(fs_update(None, Some(true)), &editor).await,
    "fs: clear",
  );
  allowed(
    resolved(fs_update(Some(6), None), &deleter).await,
    "fs: 6",
  );
  allowed(
    resolved(fs_update(Some(6), None), &editor).await,
    "fs: same",
  );
  allowed(
    resolved(fs_update(None, Some(true)), &deleter).await,
    "fs: clear",
  );
  let create_fs = |name: &str, value: Option<u32>| CreateFilesystem {
    checkpoint_retention: value,
    encryption_key: Some(key.clone()),
    ..filesystem_body(name)
  };
  refused(
    resolved(create_fs("keep-gate-fs1", Some(3)), &editor).await,
    "fs create: 3",
  );
  allowed(
    resolved(create_fs("keep-gate-fs2", Some(0)), &editor).await,
    "fs create: 0",
  );
  allowed(
    resolved(create_fs("keep-gate-fs3", Some(3)), &deleter).await,
    "fs create: 3",
  );

  // ==== a file and a folder ====
  let folder =
    new_node(&admin, &fs.id, 1, "gate-dir", NodeKind::Folder, None)
      .await;
  let file =
    new_node(&admin, &fs.id, 1, "gate.conf", NodeKind::File, None)
      .await;
  let node_update_with =
    |id: &NodeId, value: Option<u32>, clear: Option<bool>| {
      let mut request = update_node(id);
      request.checkpoint_retention = value;
      request.clear_checkpoint_retention = clear;
      request
    };
  for (node, what) in [(&file, "file"), (&folder, "folder")] {
    let id = &node.id;
    refused(
      resolved(node_update_with(id, Some(2), None), &editor).await,
      &format!("{what}: 2"),
    );
    allowed(
      resolved(node_update_with(id, Some(0), None), &editor).await,
      &format!("{what}: 0"),
    );
    refused(
      resolved(node_update_with(id, None, Some(true)), &editor).await,
      &format!("{what}: clear"),
    );
    allowed(
      resolved(node_update_with(id, Some(2), None), &deleter).await,
      &format!("{what}: 2"),
    );
    allowed(
      resolved(node_update_with(id, Some(2), None), &editor).await,
      &format!("{what}: same"),
    );
  }
  let create_node =
    |name: &str, kind: NodeKind, value: Option<u32>| CreateNode {
      filesystem: fs.id.clone(),
      parent: 1,
      name: String::from(name),
      perm: None,
      kind,
      checkpointing: None,
      interpolation: None,
      data: matches!(kind, NodeKind::File)
        .then(|| String::from("v1")),
      checkpoint: None,
      checkpoint_name: None,
      checkpoint_description: None,
      interpolated: false,
      environments: Vec::new(),
      checkpoint_retention: value,
    };
  for (kind, what) in
    [(NodeKind::File, "file"), (NodeKind::Folder, "folder")]
  {
    refused(
      resolved(
        create_node(&format!("gate-new-{what}"), kind, Some(3)),
        &editor,
      )
      .await,
      &format!("{what} create: 3"),
    );
    allowed(
      resolved(
        create_node(&format!("gate-zero-{what}"), kind, Some(0)),
        &editor,
      )
      .await,
      &format!("{what} create: 0"),
    );
    allowed(
      resolved(
        create_node(&format!("gate-three-{what}"), kind, Some(3)),
        &deleter,
      )
      .await,
      &format!("{what} create: 3"),
    );
  }
  // A copy keeps its source's own retention: one other than 0 put
  // where it lands takes the same capability; a source without one
  // copies with the update capabilities alone.
  let copy = |id: &NodeId, name: &str| CopyNode {
    id: id.clone(),
    name: String::from(name),
    parent: None,
  };
  refused(
    resolved(copy(&file.id, "gate-copy.conf"), &editor).await,
    "copy of a file holding 2",
  );
  refused(
    resolved(copy(&folder.id, "gate-dir-copy"), &editor).await,
    "copy of a folder holding 2",
  );
  allowed(
    resolved(copy(&file.id, "gate-copy.conf"), &deleter).await,
    "copy of a file holding 2",
  );
  let plain = new_node(
    &admin,
    &fs.id,
    1,
    "gate-plain.conf",
    NodeKind::File,
    None,
  )
  .await;
  allowed(
    resolved(copy(&plain.id, "gate-plain-copy.conf"), &editor).await,
    "copy of a file holding none",
  );
}

/// `request` resolved as `args`' client, its answer dropped: the
/// gate cases look at the refusals alone.
async fn resolved<R>(
  request: R,
  args: &WriteArgs,
) -> mogh_error::Result<()>
where
  R: mogh_resolver::Resolve<WriteArgs>,
  R::Error: Into<mogh_error::Error>,
{
  request.resolve(args).await.map(|_| ()).map_err(Into::into)
}
