use std::path::PathBuf;

use cicada_client::{
  api::{
    read::{
      FindNode, FindNodeMetadata, FindNodeWithPath, FindSecret,
      GetCheckpoint, GetCheckpointInfo, GetEnvironment,
      GetEnvironmentEnvFile, GetEnvironmentSecrets,
      GetEnvironmentsFingerprint, GetNode, GetSecret, GetSecretInfo,
      ListCheckpoints, ListSecrets,
    },
    write::{
      CreateFilesystem, CreateNode, CreateSecret, UpdateSecretData,
    },
  },
  entities::{
    checkpoint::CheckpointId,
    encryption_key::EncryptionKeyId,
    filesystem::FilesystemRecord,
    log::{LogOperation, LogRecord, LogTargetKind},
    node::NodeEntity,
    secret::SecretEntity,
    typeid::decode_any,
  },
};
use mogh_error::StatusCode;
use mogh_resolver::Resolve as _;

use super::*;
use crate::{
  api::read::ReadRequest, auth::middleware::Client,
  db::query::log::LogFilters,
};

/// Fixture helpers shared by the suites here, all through the
/// write resolvers as an admin (so data and checkpoints are real
/// envelopes under a seeded key).
struct Fixtures {
  admin: Client,
  key: EncryptionKeyId,
}

impl Fixtures {
  async fn environment(
    &self,
    name: &str,
    parent: Option<&EnvironmentId>,
  ) -> EnvironmentId {
    CreateEnvironment {
      name: String::from(name),
      parent: parent.cloned(),
      description: String::new(),
      encryption_key: Some(self.key.clone()),
    }
    .resolve(&write_args(self.admin.clone()))
    .await
    .unwrap()
    .id
  }

  /// A secret with data (its first checkpoint), updated once more
  /// so its checkpoint chain holds two versions: `{data}-v1`, then
  /// `data`.
  async fn secret(
    &self,
    name: &str,
    environment: &EnvironmentId,
    data: &str,
  ) -> SecretEntity {
    let secret = CreateSecret {
      name: String::from(name),
      environment: environment.clone(),
      description: String::new(),
      data: Some(format!("{data}-v1")),
      checkpoint_name: None,
      checkpoint_description: None,
    }
    .resolve(&write_args(self.admin.clone()))
    .await
    .unwrap();
    UpdateSecretData {
      id: secret.id.clone(),
      data: String::from(data),
      checkpoint_name: Some(format!("{name}-checkpoint")),
      checkpoint_description: None,
    }
    .resolve(&write_args(self.admin.clone()))
    .await
    .unwrap()
  }

  async fn filesystem(&self, name: &str) -> FilesystemRecord {
    CreateFilesystem {
      encryption_key: Some(self.key.clone()),
      ..filesystem_body(name)
    }
    .resolve(&write_args(self.admin.clone()))
    .await
    .unwrap()
  }

  /// A file at the filesystem root with a checkpoint of its
  /// contents.
  async fn file(
    &self,
    filesystem: &FilesystemRecord,
    name: &str,
    data: &str,
  ) -> NodeEntity {
    CreateNode {
      filesystem: filesystem.id.clone(),
      parent: 1,
      name: String::from(name),
      kind: cicada_client::entities::node::NodeKind::File,
      data: Some(String::from(data)),
      checkpoint: Some(true),
      ..Default::default()
    }
    .resolve(&write_args(self.admin.clone()))
    .await
    .unwrap()
  }
}

/// The ids of a target's checkpoints, newest first.
async fn checkpoint_ids(
  target: CheckpointTarget,
) -> Vec<CheckpointId> {
  query::checkpoint::list_checkpoint_records(target)
    .await
    .unwrap()
    .into_iter()
    .map(|checkpoint| checkpoint.id)
    .collect()
}

fn list_checkpoints(target: CheckpointTarget) -> ListCheckpoints {
  ListCheckpoints {
    target,
    terms: Vec::new(),
    limit: None,
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
  }
}

/// The content-revealing reads through their resolvers, as a
/// scoped member (and a device) of a policy granting one
/// environment and one filesystem, read-only: GetSecret, the three
/// checkpoint reads (for both target kinds), GetNode, FindNode and
/// FindNodeWithPath return contents on the grant and 403 off it.
/// By-id reads are not inheritance choke points: a grant on a
/// child environment does not reach its parent's secrets.
pub(super) async fn content_read_guard_suite() {
  let key = seeded_memory_key("cread-key", 97).await;
  let fixtures = Fixtures {
    admin: user_client("cread-admin", true, Vec::new()).await,
    key: key.id.clone(),
  };
  let member = user_client(
    "cread-member",
    false,
    vec![String::from("cread-group")],
  )
  .await;
  let device = Client::Device(
    query::device::create_device(
      cicada_client::api::write::CreateDevice {
        name: String::from("cread-device"),
        public_keys: vec![test_public_key("cread-device-pk")],
        enabled: true,
        groups: vec![String::from("cread-group")],
        cidr_whitelist: Vec::new(),
        key_max_age_secs: 0,
      },
    )
    .await
    .unwrap(),
  );
  let args = |client: &Client| read_args(client.clone());

  let env_granted = fixtures.environment("cread-granted", None).await;
  let env_other = fixtures.environment("cread-other", None).await;
  let env_child =
    fixtures.environment("cread-child", Some(&env_other)).await;
  let s_granted = fixtures
    .secret("cread-secret", &env_granted, "granted")
    .await;
  let s_other =
    fixtures.secret("cread-secret", &env_other, "other").await;
  let s_child =
    fixtures.secret("cread-secret", &env_child, "child").await;
  let fs_granted = fixtures.filesystem("cread-fs").await;
  let fs_other = fixtures.filesystem("cread-fs-other").await;
  let f_granted = fixtures
    .file(&fs_granted, "cread.txt", "granted-file")
    .await;
  let f_other = fixtures
    .file(&fs_other, "cread-other.txt", "other-file")
    .await;

  let policy = query::policy::create_policy(CreatePolicy {
    name: String::from("cread-policy"),
    enabled: true,
    groups: Some(vec![String::from("cread-group")]),
    filesystems: Some(vec![fs_granted.id.clone()]),
    all_filesystems: false,
    environments: Some(vec![env_granted.clone()]),
    all_environments: false,
    filesystem_write: false,
    secret_write: false,
  })
  .await
  .unwrap();
  let grant_environments = |environments: Vec<EnvironmentId>| {
    query::policy::update_policy(UpdatePolicy {
      id: policy.id.clone(),
      name: None,
      enabled: None,
      groups: None,
      filesystems: None,
      all_filesystems: None,
      environments: Some(environments),
      all_environments: None,
      filesystem_write: None,
      secret_write: None,
    })
  };
  let forbidden = |label: &str, result: mogh_error::Result<()>| {
    let err = result.expect_err(label);
    assert_eq!(err.status, StatusCode::FORBIDDEN, "{label}");
  };

  // ==== secrets and their checkpoints ====

  for client in [&member, &device] {
    let secret = GetSecret {
      id: s_granted.id.clone(),
    }
    .resolve(&args(client))
    .await
    .unwrap();
    assert_eq!(secret.data.as_deref(), Some("granted"));
    forbidden(
      "GetSecret off the grant",
      GetSecret {
        id: s_other.id.clone(),
      }
      .resolve(&args(client))
      .await
      .map(drop),
    );
  }

  let granted_checkpoints =
    checkpoint_ids(CheckpointTarget::Secret(s_granted.id.clone()))
      .await;
  assert_eq!(granted_checkpoints.len(), 2);
  let other_checkpoints =
    checkpoint_ids(CheckpointTarget::Secret(s_other.id.clone()))
      .await;
  assert_eq!(other_checkpoints.len(), 2);

  // On the grant: the listing, the info and the contents (every
  // version of the chain).
  let listed =
    list_checkpoints(CheckpointTarget::Secret(s_granted.id.clone()))
      .resolve(&args(&member))
      .await
      .unwrap();
  assert_eq!(listed.len(), 2);
  let mut versions = Vec::new();
  for id in &granted_checkpoints {
    let info = GetCheckpointInfo { id: id.clone() }
      .resolve(&args(&member))
      .await
      .unwrap();
    assert_eq!(info.id.0, id.0);
    let checkpoint = GetCheckpoint { id: id.clone() }
      .resolve(&args(&member))
      .await
      .unwrap();
    versions.push(checkpoint.data.unwrap());
  }
  versions.sort();
  assert_eq!(versions, ["granted", "granted-v1"]);

  // Off the grant: all three refuse, for every version.
  forbidden(
    "ListCheckpoints off the grant",
    list_checkpoints(CheckpointTarget::Secret(s_other.id.clone()))
      .resolve(&args(&member))
      .await
      .map(drop),
  );
  for id in &other_checkpoints {
    forbidden(
      "GetCheckpointInfo off the grant",
      GetCheckpointInfo { id: id.clone() }
        .resolve(&args(&member))
        .await
        .map(drop),
    );
    forbidden(
      "GetCheckpoint off the grant",
      GetCheckpoint { id: id.clone() }
        .resolve(&args(&member))
        .await
        .map(drop),
    );
  }

  // ==== a child grant does not reach the parent by id ====

  grant_environments(vec![env_granted.clone(), env_child.clone()])
    .await
    .unwrap();
  let child = GetSecret {
    id: s_child.id.clone(),
  }
  .resolve(&args(&member))
  .await
  .unwrap();
  assert_eq!(child.data.as_deref(), Some("child"));
  forbidden(
    "GetSecret on the parent of a granted child",
    GetSecret {
      id: s_other.id.clone(),
    }
    .resolve(&args(&member))
    .await
    .map(drop),
  );
  forbidden(
    "GetCheckpoint on the parent of a granted child",
    GetCheckpoint {
      id: other_checkpoints[0].clone(),
    }
    .resolve(&args(&member))
    .await
    .map(drop),
  );
  forbidden(
    "ListCheckpoints on the parent of a granted child",
    list_checkpoints(CheckpointTarget::Secret(s_other.id.clone()))
      .resolve(&args(&member))
      .await
      .map(drop),
  );
  // Nor does FindSecret by name in the parent (the by-name read
  // resolves the parent environment, not the child).
  forbidden(
    "FindSecret in the parent of a granted child",
    FindSecret {
      name: String::from("cread-secret"),
      environment: String::from("cread-other"),
    }
    .resolve(&args(&member))
    .await
    .map(drop),
  );
  grant_environments(vec![env_granted.clone()]).await.unwrap();

  // ==== nodes and their checkpoints ====

  let find_node = |filesystem: &FilesystemRecord, inode| FindNode {
    filesystem: filesystem.id.clone(),
    inode: Some(inode),
    parent: None,
    name: None,
    interpolated: false,
    environments: Vec::new(),
  };
  let find_path =
    |filesystem: &FilesystemRecord, path: &str| FindNodeWithPath {
      filesystem: filesystem.id.clone(),
      path: PathBuf::from(path),
      interpolated: false,
      environments: Vec::new(),
    };

  // On the grant: by inode, by parent + name, by path, by id.
  for client in [&member, &device] {
    let by_path = find_path(&fs_granted, "/cread.txt")
      .resolve(&args(client))
      .await
      .unwrap();
    assert_eq!(by_path.id.0, f_granted.id.0);
    assert_eq!(by_path.data.as_deref(), Some("granted-file"));
  }
  let by_inode = find_node(&fs_granted, f_granted.inode)
    .resolve(&args(&member))
    .await
    .unwrap();
  assert_eq!(by_inode.data.as_deref(), Some("granted-file"));
  let by_name = FindNode {
    inode: None,
    parent: Some(1),
    name: Some(String::from("cread.txt")),
    ..find_node(&fs_granted, 0)
  }
  .resolve(&args(&member))
  .await
  .unwrap();
  assert_eq!(by_name.id.0, f_granted.id.0);
  let by_id = GetNode {
    id: f_granted.id.clone(),
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&args(&member))
  .await
  .unwrap();
  assert_eq!(by_id.data.as_deref(), Some("granted-file"));
  let node_checkpoints =
    checkpoint_ids(CheckpointTarget::Node(f_granted.id.clone()))
      .await;
  assert_eq!(node_checkpoints.len(), 1);
  let info = GetCheckpointInfo {
    id: node_checkpoints[0].clone(),
  }
  .resolve(&args(&member))
  .await
  .unwrap();
  assert_eq!(info.id.0, node_checkpoints[0].0);
  let checkpoint = GetCheckpoint {
    id: node_checkpoints[0].clone(),
  }
  .resolve(&args(&member))
  .await
  .unwrap();
  assert_eq!(checkpoint.data.as_deref(), Some("granted-file"));
  assert_eq!(
    list_checkpoints(CheckpointTarget::Node(f_granted.id.clone()))
      .resolve(&args(&member))
      .await
      .unwrap()
      .len(),
    1
  );

  // Off the grant: every way of addressing the file refuses, and
  // so do its checkpoints.
  for client in [&member, &device] {
    forbidden(
      "FindNodeWithPath off the grant",
      find_path(&fs_other, "/cread-other.txt")
        .resolve(&args(client))
        .await
        .map(drop),
    );
  }
  forbidden(
    "FindNode (inode) off the grant",
    find_node(&fs_other, f_other.inode)
      .resolve(&args(&member))
      .await
      .map(drop),
  );
  forbidden(
    "FindNode (parent + name) off the grant",
    FindNode {
      inode: None,
      parent: Some(1),
      name: Some(String::from("cread-other.txt")),
      ..find_node(&fs_other, 0)
    }
    .resolve(&args(&member))
    .await
    .map(drop),
  );
  forbidden(
    "GetNode off the grant",
    GetNode {
      id: f_other.id.clone(),
      interpolated: false,
      environments: Vec::new(),
    }
    .resolve(&args(&member))
    .await
    .map(drop),
  );
  let other_node_checkpoints =
    checkpoint_ids(CheckpointTarget::Node(f_other.id.clone())).await;
  assert_eq!(other_node_checkpoints.len(), 1);
  forbidden(
    "GetCheckpoint (node) off the grant",
    GetCheckpoint {
      id: other_node_checkpoints[0].clone(),
    }
    .resolve(&args(&member))
    .await
    .map(drop),
  );
  forbidden(
    "GetCheckpointInfo (node) off the grant",
    GetCheckpointInfo {
      id: other_node_checkpoints[0].clone(),
    }
    .resolve(&args(&member))
    .await
    .map(drop),
  );
  forbidden(
    "ListCheckpoints (node) off the grant",
    list_checkpoints(CheckpointTarget::Node(f_other.id.clone()))
      .resolve(&args(&member))
      .await
      .map(drop),
  );

  query::policy::delete_policy(policy.id.clone())
    .await
    .unwrap();
  purge_fs(&fs_granted.id).await;
  purge_fs(&fs_other.id).await;
  // Children before their parent.
  for environment in [&env_child, &env_other, &env_granted] {
    purge_env(environment).await;
  }
  purge_key(&key.id).await;
}

/// The audit log rows the actor has for the method (exactly: the
/// method filter is a substring search), once at least `count`
/// arrived (recording runs on a spawned task).
async fn wait_logs(
  actor: &Client,
  method: &str,
  count: usize,
) -> Vec<LogRecord> {
  let actor = uuid::Uuid::from_u128(
    decode_any(&actor.as_user().unwrap().id.0).unwrap(),
  );
  for _ in 0..250 {
    let logs = query::log::list_logs(
      LogFilters {
        actors: vec![actor],
        ..Default::default()
      },
      &[String::from(method)],
      Page::ALL,
      Default::default(),
    )
    .await
    .unwrap()
    .into_iter()
    .filter(|log| log.method == method)
    .collect::<Vec<_>>();
    if logs.len() >= count {
      return logs;
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  panic!("timed out waiting for {count} audit log(s) for {method}");
}

/// The read dispatcher's audit decision end to end: content reads
/// sent through `api::read::dispatch` land in the audit log as
/// Read records targeting the resource they revealed (the secret,
/// every exported environment, the node however it was addressed,
/// the checkpoint), failures included; metadata reads leave no
/// record.
pub(super) async fn read_audit_suite() {
  let key = seeded_memory_key("raudit-key", 98).await;
  let admin = user_client("raudit-admin", true, Vec::new()).await;
  let outsider =
    user_client("raudit-outsider", false, Vec::new()).await;
  let fixtures = Fixtures {
    admin: admin.clone(),
    key: key.id.clone(),
  };
  let env_a = fixtures.environment("raudit-a", None).await;
  let env_b = fixtures.environment("raudit-b", None).await;
  let secret =
    fixtures.secret("raudit-secret", &env_a, "value").await;
  fixtures.secret("raudit-other", &env_b, "other").await;
  let fs = fixtures.filesystem("raudit-fs").await;
  let file = fixtures.file(&fs, "raudit.txt", "contents").await;
  let checkpoint =
    checkpoint_ids(CheckpointTarget::Secret(secret.id.clone())).await
      [0]
      .clone();

  let dispatch = async |request: ReadRequest, client: &Client| {
    crate::api::read::dispatch(
      request,
      client.clone(),
      TEST_IP,
      None,
      None,
    )
    .await
  };
  let uuid_of =
    |id: &str| uuid::Uuid::from_u128(decode_any(id).unwrap());

  // Metadata reads first: a record they (wrongly) spawned would be
  // written before the content reads' below.
  for request in [
    ReadRequest::GetSecretInfo(GetSecretInfo {
      id: secret.id.clone(),
    }),
    ReadRequest::ListSecrets(ListSecrets {
      environments: vec![env_a.clone()],
      terms: Vec::new(),
      limit: None,
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
    }),
    ReadRequest::GetCheckpointInfo(GetCheckpointInfo {
      id: checkpoint.clone(),
    }),
    ReadRequest::ListCheckpoints(list_checkpoints(
      CheckpointTarget::Secret(secret.id.clone()),
    )),
    ReadRequest::FindNodeMetadata(FindNodeMetadata {
      filesystem: fs.id.clone(),
      inode: Some(file.inode),
      parent: None,
      name: None,
      interpolated: false,
      environments: Vec::new(),
    }),
    ReadRequest::GetEnvironment(GetEnvironment {
      environment: String::from("raudit-a"),
    }),
    ReadRequest::GetEnvironmentsFingerprint(
      GetEnvironmentsFingerprint {
        environments: vec![String::from("raudit-a")],
      },
    ),
  ] {
    dispatch(request, &admin).await.unwrap();
  }

  // ==== content reads ====

  dispatch(
    ReadRequest::GetSecret(GetSecret {
      id: secret.id.clone(),
    }),
    &admin,
  )
  .await
  .unwrap();
  dispatch(
    ReadRequest::FindSecret(FindSecret {
      name: String::from("raudit-secret"),
      environment: String::from("raudit-a"),
    }),
    &admin,
  )
  .await
  .unwrap();
  // Two environments, one by id and one by name.
  let environments = vec![env_a.0.clone(), String::from("raudit-b")];
  dispatch(
    ReadRequest::GetEnvironmentEnvFile(GetEnvironmentEnvFile {
      environments: environments.clone(),
      local_only: false,
    }),
    &admin,
  )
  .await
  .unwrap();
  dispatch(
    ReadRequest::GetEnvironmentSecrets(GetEnvironmentSecrets {
      environments,
      local_only: false,
    }),
    &admin,
  )
  .await
  .unwrap();
  dispatch(
    ReadRequest::GetNode(GetNode {
      id: file.id.clone(),
      interpolated: false,
      environments: Vec::new(),
    }),
    &admin,
  )
  .await
  .unwrap();
  dispatch(
    ReadRequest::FindNode(FindNode {
      filesystem: fs.id.clone(),
      inode: Some(file.inode),
      parent: None,
      name: None,
      interpolated: false,
      environments: Vec::new(),
    }),
    &admin,
  )
  .await
  .unwrap();
  dispatch(
    ReadRequest::FindNodeWithPath(FindNodeWithPath {
      filesystem: fs.id.clone(),
      path: PathBuf::from("/raudit.txt"),
      interpolated: false,
      environments: Vec::new(),
    }),
    &admin,
  )
  .await
  .unwrap();
  dispatch(
    ReadRequest::GetCheckpoint(GetCheckpoint {
      id: checkpoint.clone(),
    }),
    &admin,
  )
  .await
  .unwrap();
  // A refused content read is recorded too, with its error.
  let err = dispatch(
    ReadRequest::GetSecret(GetSecret {
      id: secret.id.clone(),
    }),
    &outsider,
  )
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);

  // One Read record per target, the target as the request
  // addressed it (with the name snapshot enrichment adds).
  let single = async |method: &str, kind: LogTargetKind, id: &str| {
    let logs = wait_logs(&admin, method, 1).await;
    assert_eq!(logs.len(), 1, "{method}");
    let log = &logs[0];
    assert_eq!(log.operation, LogOperation::Read, "{method}");
    assert!(log.error.is_none(), "{method}: {:?}", log.error);
    let target = log.target.as_ref().expect(method);
    assert_eq!(target.kind, kind, "{method}");
    assert_eq!(
      target.id.as_deref().map(uuid_of),
      Some(uuid_of(id)),
      "{method}"
    );
    log.clone()
  };
  let log =
    single("GetSecret", LogTargetKind::Secret, &secret.id.0).await;
  assert_eq!(
    log.target.unwrap().name.as_deref(),
    Some("raudit-secret")
  );
  // By name: the secret resolves to its row, and the record
  // carries the environment the request named.
  let logs = wait_logs(&admin, "FindSecret", 1).await;
  assert_eq!(logs.len(), 1);
  assert_eq!(logs[0].operation, LogOperation::Read);
  let target = logs[0].target.as_ref().unwrap();
  assert_eq!(target.kind, LogTargetKind::Secret);
  assert_eq!(target.name.as_deref(), Some("raudit-secret"));
  assert!(
    target.environments.iter().any(|environment| {
      environment.name == "raudit-a"
        && environment.id.as_ref().map(|id| uuid_of(&id.0))
          == Some(uuid_of(&env_a.0))
    }),
    "{:?}",
    target.environments
  );
  for method in ["GetEnvironmentEnvFile", "GetEnvironmentSecrets"] {
    let logs = wait_logs(&admin, method, 2).await;
    assert_eq!(logs.len(), 2, "{method}");
    let mut names = logs
      .iter()
      .map(|log| {
        assert_eq!(log.operation, LogOperation::Read, "{method}");
        let target = log.target.as_ref().unwrap();
        assert_eq!(
          target.kind,
          LogTargetKind::Environment,
          "{method}"
        );
        target.name.clone().unwrap()
      })
      .collect::<Vec<_>>();
    names.sort();
    assert_eq!(names, ["raudit-a", "raudit-b"], "{method}");
    // The id-referenced one carries its id.
    assert!(
      logs.iter().any(|log| {
        log.target.as_ref().unwrap().id.as_deref().map(uuid_of)
          == Some(uuid_of(&env_a.0))
      }),
      "{method}"
    );
  }
  // Every node read targets the individual node (however it was
  // addressed), with its filesystem.
  for method in ["GetNode", "FindNode", "FindNodeWithPath"] {
    let log = single(method, LogTargetKind::Node, &file.id.0).await;
    let target = log.target.unwrap();
    assert_eq!(
      target.name.as_deref(),
      Some("raudit.txt"),
      "{method}"
    );
    assert_eq!(
      target.filesystem.map(|fs| uuid_of(&fs.0)),
      Some(uuid_of(&fs.id.0)),
      "{method}"
    );
  }
  single("GetCheckpoint", LogTargetKind::Checkpoint, &checkpoint.0)
    .await;
  let refused = wait_logs(&outsider, "GetSecret", 1).await;
  assert_eq!(refused.len(), 1);
  assert_eq!(refused[0].operation, LogOperation::Read);
  assert!(refused[0].error.is_some());

  // The metadata reads, dispatched before all of the above, left
  // nothing: every record of the actor is a content read's.
  let actor = uuid_of(&admin.as_user().unwrap().id.0);
  let mut methods = query::log::list_logs(
    LogFilters {
      actors: vec![actor],
      ..Default::default()
    },
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap()
  .into_iter()
  .filter(|log| log.operation == LogOperation::Read)
  .map(|log| log.method)
  .collect::<Vec<_>>();
  methods.sort();
  methods.dedup();
  assert_eq!(
    methods,
    [
      "FindNode",
      "FindNodeWithPath",
      "FindSecret",
      "GetCheckpoint",
      "GetEnvironmentEnvFile",
      "GetEnvironmentSecrets",
      "GetNode",
      "GetSecret",
    ]
  );

  purge_fs(&fs.id).await;
  purge_env(&env_a).await;
  purge_env(&env_b).await;
  purge_key(&key.id).await;
}
