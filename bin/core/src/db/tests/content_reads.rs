use std::path::PathBuf;

use cicada_client::{
  api::{
    read::{
      FindNode, FindNodeMetadata, FindNodeWithPath, FindSecret,
      GetCheckpoint, GetCheckpointInfo, GetEnvironment,
      GetEnvironmentEnvFile, GetEnvironmentSecrets,
      GetEnvironmentsFingerprint, GetFilesystem, GetNode, GetSecret,
      GetSecretInfo, ListCheckpoints, ListSecrets,
    },
    write::{
      CreateFilesystem, CreateNode, CreateSecret,
      UpdateNodeDataBytes, UpdateSecretData,
    },
  },
  entities::{
    checkpoint::CheckpointId,
    encryption_key::EncryptionKeyId,
    filesystem::{FilesystemId, FilesystemRecord},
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
      checkpoint_retention: None,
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
      checkpoint_retention: None,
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
/// The checkpoint reads are the member's only: a device gets 403
/// on the grant too.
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
        delete_after_disconnect_secs: 0,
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
    roles: None,
    capabilities: Some(vec![
      Capability::SecretList,
      Capability::SecretRead,
      Capability::EnvironmentList,
      Capability::MappingList,
      Capability::FileList,
      Capability::FileRead,
      Capability::FilesystemList,
    ]),
    environments: scope(Some(vec![env_granted.clone()])),
    filesystems: scope(Some(vec![fs_granted.id.clone()])),
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  let grant_environments = |environments: Vec<EnvironmentId>| {
    query::policy::update_policy(UpdatePolicy {
      id: policy.id.clone(),
      name: None,
      enabled: None,
      groups: None,
      roles: None,
      capabilities: None,
      environments: scope(Some(environments)),
      filesystems: None,
      encryption_keys: None,
      providers: Default::default(),
      managed_groups: Default::default(),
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
  // Checkpoint history is for users: a device granted the
  // environment reads the secret (above), never its history.
  forbidden(
    "ListCheckpoints by a device",
    list_checkpoints(CheckpointTarget::Secret(s_granted.id.clone()))
      .resolve(&args(&device))
      .await
      .map(drop),
  );
  for id in &granted_checkpoints {
    forbidden(
      "GetCheckpointInfo by a device",
      GetCheckpointInfo { id: id.clone() }
        .resolve(&args(&device))
        .await
        .map(drop),
    );
    forbidden(
      "GetCheckpoint by a device",
      GetCheckpoint { id: id.clone() }
        .resolve(&args(&device))
        .await
        .map(drop),
    );
  }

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

  // The documented lookup: an inode, or a name under `parent`,
  // which defaults to the root (1). A name alone never matches a
  // node in another folder, even with no node of that name at the
  // root, and a request naming neither inode nor name is a 400
  // rather than whichever node comes first.
  let folder = CreateNode {
    filesystem: fs_granted.id.clone(),
    parent: 1,
    name: String::from("cread-dir"),
    kind: cicada_client::entities::node::NodeKind::Folder,
    ..Default::default()
  }
  .resolve(&write_args(fixtures.admin.clone()))
  .await
  .unwrap();
  for name in ["cread.txt", "nested-only.txt"] {
    CreateNode {
      filesystem: fs_granted.id.clone(),
      parent: folder.inode,
      name: String::from(name),
      kind: cicada_client::entities::node::NodeKind::File,
      data: Some(String::from("nested")),
      ..Default::default()
    }
    .resolve(&write_args(fixtures.admin.clone()))
    .await
    .unwrap();
  }
  let by_name = |name: &str| FindNode {
    inode: None,
    parent: None,
    name: Some(String::from(name)),
    ..find_node(&fs_granted, 0)
  };
  for client in [&member, &fixtures.admin] {
    let found =
      by_name("cread.txt").resolve(&args(client)).await.unwrap();
    assert_eq!(found.id.0, f_granted.id.0);
    let metadata = FindNodeMetadata {
      filesystem: fs_granted.id.clone(),
      inode: None,
      parent: None,
      name: Some(String::from("cread.txt")),
      interpolated: false,
      environments: Vec::new(),
    }
    .resolve(&args(client))
    .await
    .unwrap();
    assert_eq!(metadata.id.0, f_granted.id.0);
    let err = by_name("nested-only.txt")
      .resolve(&args(client))
      .await
      .unwrap_err();
    assert_eq!(err.status, StatusCode::NOT_FOUND);
    for (label, inode, parent) in
      [("no selector", None, None), ("parent alone", None, Some(1))]
    {
      let err = FindNode {
        inode,
        parent,
        name: None,
        ..find_node(&fs_granted, 0)
      }
      .resolve(&args(client))
      .await
      .unwrap_err();
      assert_eq!(err.status, StatusCode::BAD_REQUEST, "{label}");
      let err = FindNodeMetadata {
        filesystem: fs_granted.id.clone(),
        inode,
        parent,
        name: None,
        interpolated: false,
        environments: Vec::new(),
      }
      .resolve(&args(client))
      .await
      .unwrap_err();
      assert_eq!(err.status, StatusCode::BAD_REQUEST, "{label}");
    }
  }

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
  // A device granted the filesystem reads the file, not its
  // history.
  forbidden(
    "GetCheckpoint (node) by a device",
    GetCheckpoint {
      id: node_checkpoints[0].clone(),
    }
    .resolve(&args(&device))
    .await
    .map(drop),
  );
  forbidden(
    "ListCheckpoints (node) by a device",
    list_checkpoints(CheckpointTarget::Node(f_granted.id.clone()))
      .resolve(&args(&device))
      .await
      .map(drop),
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

  // ==== filesystems by reference: no existence oracle ====

  // By id or name, a scoped client cannot tell a filesystem it is
  // not granted from one that does not exist: both are 403. Names
  // and ids of granted filesystems resolve.
  let nowhere =
    FilesystemId::from_u128(crate::db::sql::new_id().as_u128());
  for client in [&member, &device] {
    for reference in [&fs_granted.id.0, &fs_granted.name] {
      let filesystem = GetFilesystem {
        id: reference.clone(),
      }
      .resolve(&args(client))
      .await
      .unwrap();
      assert_eq!(filesystem.id.0, fs_granted.id.0, "{reference}");
    }
    for reference in [
      fs_other.id.0.as_str(),
      fs_other.name.as_str(),
      nowhere.0.as_str(),
      "cread-fs-nope",
    ] {
      forbidden(
        &format!("GetFilesystem {reference}"),
        GetFilesystem {
          id: reference.to_string(),
        }
        .resolve(&args(client))
        .await
        .map(drop),
      );
    }
  }
  // An admin sees every filesystem anyway: a missing one is a 404.
  for reference in [nowhere.0.as_str(), "cread-fs-nope"] {
    let err = GetFilesystem {
      id: reference.to_string(),
    }
    .resolve(&args(&fixtures.admin))
    .await
    .unwrap_err();
    assert_eq!(err.status, StatusCode::NOT_FOUND, "{reference}");
  }
  // A byte write addresses its file by filesystem id + inode: the
  // filesystem's grant is checked before the node is looked up, so
  // a filesystem that does not exist is the same 403 as one the
  // client may not write.
  for filesystem in [&fs_other.id, &fs_granted.id, &nowhere] {
    forbidden(
      &format!("UpdateNodeDataBytes on {}", filesystem.0),
      UpdateNodeDataBytes {
        filesystem: filesystem.clone(),
        inode: f_other.inode,
        data: b"x".to_vec(),
        offset: 0,
        ..Default::default()
      }
      .resolve(&write_args(member.clone()))
      .await
      .map(drop),
    );
  }

  // Archived (the grant stays), the granted filesystem's id is a
  // 404 to the member, which knows the id anyway, while its name is
  // the 403 of any reference to nothing.
  query::filesystem::delete_filesystem(fs_granted.id.clone())
    .await
    .unwrap();
  let err = GetFilesystem {
    id: fs_granted.id.0.clone(),
  }
  .resolve(&args(&member))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::NOT_FOUND);
  forbidden(
    "GetFilesystem by the name of an archived filesystem",
    GetFilesystem {
      id: fs_granted.name.clone(),
    }
    .resolve(&args(&member))
    .await
    .map(drop),
  );
  query::policy::delete_policy(policy.id.clone())
    .await
    .unwrap();

  // Already archived: one more delete purges it.
  query::filesystem::delete_filesystem(fs_granted.id.clone())
    .await
    .unwrap();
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
      local_only: false,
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
        keys: Vec::new(),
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
      keys: Vec::new(),
    }),
    &admin,
  )
  .await
  .unwrap();
  dispatch(
    ReadRequest::GetEnvironmentSecrets(GetEnvironmentSecrets {
      environments,
      local_only: false,
      keys: Vec::new(),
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

/// Archived rows are the archive's: a by-id read of one is served
/// to admins only, and answers everyone else (a member granted the
/// row, a non-admin granted everything, a granted device) the 404
/// of a missing row. That covers the rows an archived container
/// carries (a node on an archived filesystem, a secret or mapping
/// in an archived environment) and the checkpoint reads of all of
/// them. A client not granted the row keeps the 403 it gets for an
/// active one, and the active rows next to them stay readable.
pub(super) async fn archived_read_suite() {
  use cicada_client::{
    api::read::{
      GetCounts, GetEncryptionKey, GetProvider, GetSecretMapping,
      ListSecretMappings, Search,
    },
    entities::{
      provider::ProviderId,
      provider::ProviderKind,
      secret_mapping::{SecretMappingId, SecretMappingMode},
    },
  };

  use crate::db::{
    query::{
      provider as fp, provider as kp, provider as sp,
      secret_mapping as sm,
    },
    sql::new_id,
  };

  ensure_base_policy().await;
  let key = seeded_memory_key("aread-key", 96).await;
  let admin = user_client("aread-admin", true, Vec::new()).await;
  let fixtures = Fixtures {
    admin: admin.clone(),
    key: key.id.clone(),
  };
  let member = listing_user_client(
    "aread-member",
    vec![String::from("aread-group")],
  )
  .await;
  let unscoped = listing_user_client(
    "aread-unscoped",
    vec![String::from("aread-all-group")],
  )
  .await;
  let outsider =
    user_client("aread-outsider", false, Vec::new()).await;
  let device = Client::Device(
    query::device::create_device(
      cicada_client::api::write::CreateDevice {
        name: String::from("aread-device"),
        public_keys: vec![test_public_key("aread-device-pk")],
        enabled: true,
        groups: vec![String::from("aread-group")],
        cidr_whitelist: Vec::new(),
        key_max_age_secs: 0,
        delete_after_disconnect_secs: 0,
      },
    )
    .await
    .unwrap(),
  );

  let env = fixtures.environment("aread-env", None).await;
  let env_x = fixtures.environment("aread-env-archived", None).await;
  let s_live = fixtures.secret("aread-live", &env, "live").await;
  let s_arch =
    fixtures.secret("aread-archived", &env, "archived").await;
  let s_carried =
    fixtures.secret("aread-carried", &env_x, "carried").await;
  let fs = fixtures.filesystem("aread-fs").await;
  let fs_x = fixtures.filesystem("aread-fs-archived").await;
  let f_live = fixtures.file(&fs, "aread-live.txt", "live").await;
  let f_arch =
    fixtures.file(&fs, "aread-archived.txt", "archived").await;
  let f_carried =
    fixtures.file(&fs_x, "aread-carried.txt", "carried").await;

  let secret_provider = async |name: &str| {
    sp::create_provider(sp::CreateProviderQuery {
      kms_id: None,
      certificate_path: None,
      certificate_key_path: None,
      poll_interval_secs: 300,
      id: new_id(),
      name: String::from(name),
      kind: ProviderKind::Vault,
      endpoint: String::from("https://vault.example.com:8200"),
      auth_endpoint: None,
      credential_id: None,
      token_path: Some(String::from("/run/secrets/vault-token")),
      encryption_key: None,
      credential: None,
      cache_ttl_secs: 120,
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      jwt_path: None,
    })
    .await
    .unwrap()
  };
  let sp_live = secret_provider("aread-sp").await;
  let sp_x = secret_provider("aread-sp-archived").await;
  let mapping = async |name: &str,
                       environment: &EnvironmentId,
                       provider: &ProviderId| {
    sm::create_secret_mapping(sm::CreateSecretMappingQuery {
      id: new_id(),
      name: String::from(name),
      environment: crate::db::sql::id_uuid(environment).unwrap(),
      provider: crate::db::sql::id_uuid(provider).unwrap(),
      position: 0,
      mode: SecretMappingMode::Map,
      path: format!("secret/data/{name}"),
      field: None,
    })
    .await
    .unwrap()
    .id
  };
  // An archived provider leaves its mappings to their (active)
  // environment's readers; an archived environment takes its own.
  let m_live: SecretMappingId =
    mapping("aread-m-live", &env, &sp_x.id).await;
  let m_carried: SecretMappingId =
    mapping("aread-m-carried", &env_x, &sp_live.id).await;
  let fs_provider = fp::create_provider(fp::CreateProviderQuery {
    auth_endpoint: None,
    kms_id: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    certificate_path: None,
    certificate_key_path: None,
    cache_ttl_secs: 120,
    credential_id: None,
    id: new_id(),
    name: String::from("aread-fp"),
    kind: ProviderKind::Git,
    endpoint: String::from("https://git.example.com"),
    poll_interval_secs: 60,
    token_path: Some(String::from("/run/secrets/git-token")),
    encryption_key: None,
    credential: None,
    jwt_path: None,
  })
  .await
  .unwrap();
  let key_provider = kp::create_provider(kp::CreateProviderQuery {
    cache_ttl_secs: 120,
    poll_interval_secs: 300,
    id: new_id(),
    name: String::from("aread-kp"),
    kind: ProviderKind::Vault,
    endpoint: String::from("http://127.0.0.1:8200"),
    auth_endpoint: None,
    kms_id: None,
    credential_id: None,
    token_path: Some(String::from("/var/lib/cicada/vault-token")),
    certificate_path: None,
    certificate_key_path: None,
    encryption_key: None,
    credential: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    jwt_path: None,
  })
  .await
  .unwrap();
  let key_x = disk_key("aread-key-archived").await;

  let policies = [
    query::policy::create_policy(CreatePolicy {
      name: String::from("aread-policy"),
      enabled: true,
      groups: Some(vec![String::from("aread-group")]),
      roles: None,
      capabilities: Some(vec![
        Capability::SecretList,
        Capability::SecretRead,
        Capability::EnvironmentList,
        Capability::MappingList,
        Capability::FileList,
        Capability::FileRead,
        Capability::FilesystemList,
        Capability::CheckpointUpdate,
        Capability::CheckpointDelete,
      ]),
      environments: scope(Some(vec![env.clone(), env_x.clone()])),
      filesystems: scope(Some(vec![fs.id.clone(), fs_x.id.clone()])),
      encryption_keys: None,
      providers: Default::default(),
      managed_groups: Default::default(),
    })
    .await
    .unwrap(),
    query::policy::create_policy(CreatePolicy {
      name: String::from("aread-all-policy"),
      enabled: true,
      groups: Some(vec![String::from("aread-all-group")]),
      roles: None,
      capabilities: Some(vec![
        Capability::SecretList,
        Capability::SecretRead,
        Capability::EnvironmentList,
        Capability::MappingList,
        Capability::FileList,
        Capability::FileRead,
        Capability::FilesystemList,
        Capability::CheckpointUpdate,
        Capability::CheckpointDelete,
      ]),
      environments: scope_all(),
      filesystems: scope_all(),
      encryption_keys: None,
      providers: Default::default(),
      managed_groups: Default::default(),
    })
    .await
    .unwrap(),
  ];

  // Archive (first stage deletes).
  query::secret::delete_secret(s_arch.id.0.clone())
    .await
    .unwrap();
  query::node::delete_node(f_arch.id.clone(), &fs.id, None)
    .await
    .unwrap();
  query::environment::delete_environment(env_x.clone())
    .await
    .unwrap();
  query::filesystem::delete_filesystem(fs_x.id.clone())
    .await
    .unwrap();
  sp::delete_provider(sp_x.id.0.clone()).await.unwrap();
  fp::delete_provider(fs_provider.id.0.clone()).await.unwrap();
  kp::delete_provider(key_provider.id.0.clone())
    .await
    .unwrap();
  query::encryption_key::delete_encryption_key(key_x.id.0.clone())
    .await
    .unwrap();

  let checkpoint = async |target: CheckpointTarget| {
    checkpoint_ids(target).await.remove(0)
  };
  let checkpoint_reads = async |target: CheckpointTarget| {
    let id = checkpoint(target.clone()).await;
    vec![
      ReadRequest::ListCheckpoints(list_checkpoints(target)),
      ReadRequest::GetCheckpointInfo(GetCheckpointInfo {
        id: id.clone(),
      }),
      ReadRequest::GetCheckpoint(GetCheckpoint { id }),
    ]
  };
  let get_node = |id: &cicada_client::entities::node::NodeId| {
    ReadRequest::GetNode(GetNode {
      id: id.clone(),
      interpolated: false,
      environments: Vec::new(),
    })
  };

  // The by-id reads of archived rows, and of rows an archived
  // container carries.
  let mut archived = vec![
    ReadRequest::GetSecret(GetSecret {
      id: s_arch.id.clone(),
    }),
    ReadRequest::GetSecretInfo(GetSecretInfo {
      id: s_arch.id.clone(),
    }),
    ReadRequest::GetSecret(GetSecret {
      id: s_carried.id.clone(),
    }),
    ReadRequest::GetSecretInfo(GetSecretInfo {
      id: s_carried.id.clone(),
    }),
    ReadRequest::GetSecretMapping(GetSecretMapping {
      id: m_carried.clone(),
    }),
    ReadRequest::GetProvider(GetProvider {
      id: sp_x.id.clone(),
    }),
    ReadRequest::GetProvider(GetProvider {
      id: fs_provider.id.clone(),
    }),
    ReadRequest::GetProvider(GetProvider {
      id: key_provider.id.clone(),
    }),
    ReadRequest::GetEncryptionKey(GetEncryptionKey {
      id: key_x.id.clone(),
    }),
    get_node(&f_arch.id),
  ];
  for target in [
    CheckpointTarget::Node(f_arch.id.clone()),
    CheckpointTarget::Node(f_carried.id.clone()),
    CheckpointTarget::Secret(s_arch.id.clone()),
    CheckpointTarget::Secret(s_carried.id.clone()),
  ] {
    archived.extend(checkpoint_reads(target).await);
  }
  // Their active neighbours.
  let mut active = vec![
    ReadRequest::GetSecret(GetSecret {
      id: s_live.id.clone(),
    }),
    ReadRequest::GetSecretInfo(GetSecretInfo {
      id: s_live.id.clone(),
    }),
    ReadRequest::GetSecretMapping(GetSecretMapping {
      id: m_live.clone(),
    }),
    ReadRequest::GetProvider(GetProvider {
      id: sp_live.id.clone(),
    }),
    get_node(&f_live.id),
  ];
  for target in [
    CheckpointTarget::Node(f_live.id.clone()),
    CheckpointTarget::Secret(s_live.id.clone()),
  ] {
    active.extend(checkpoint_reads(target).await);
  }

  let status =
    async |request: &ReadRequest, client: &Client| match request
      .clone()
      .resolve(&read_args(client.clone()))
      .await
    {
      Ok(_) => StatusCode::OK,
      Err(e) => e.status,
    };
  for request in &archived {
    let method = crate::api::read::ReadRequestMethod::from(request);
    assert_eq!(
      status(request, &admin).await,
      StatusCode::OK,
      "admin {method}"
    );
    for (label, client) in
      [("member", &member), ("unscoped", &unscoped)]
    {
      assert_eq!(
        status(request, client).await,
        StatusCode::NOT_FOUND,
        "{label} {method}"
      );
    }
  }
  for request in &active {
    let method = crate::api::read::ReadRequestMethod::from(request);
    for (label, client) in [
      ("admin", &admin),
      ("member", &member),
      ("unscoped", &unscoped),
    ] {
      assert_eq!(
        status(request, client).await,
        StatusCode::OK,
        "{label} {method}"
      );
    }
  }
  // A granted device reads the active secret and file, not the
  // archived ones.
  for (request, expected) in [
    (&archived[0], StatusCode::NOT_FOUND),
    (&archived[2], StatusCode::NOT_FOUND),
    (&archived[9], StatusCode::NOT_FOUND),
    (&active[0], StatusCode::OK),
    (&active[4], StatusCode::OK),
  ] {
    let method = crate::api::read::ReadRequestMethod::from(request);
    assert_eq!(status(request, &device).await, expected, "{method}");
  }
  // Not granted: the 403 an active row gets, archived or not.
  for request in [
    &archived[0],
    &archived[1],
    &archived[2],
    &archived[4],
    &archived[9],
    &archived[10],
    &archived[12],
    &active[0],
    &active[4],
  ] {
    let method = crate::api::read::ReadRequestMethod::from(request);
    assert_eq!(
      status(request, &outsider).await,
      StatusCode::FORBIDDEN,
      "outsider {method}"
    );
  }

  // ==== the checkpoint writes follow the same archived rules ====

  // An archived target's checkpoints take no writes: a granted
  // non-admin gets the reads' 404, an admin the 400 a write on the
  // target itself gets (restore first), and the batch delete
  // leaves them out. An active neighbour's keep taking writes.
  {
    use cicada_client::api::write::{
      BatchDeleteCheckpoints, UpdateCheckpoint,
    };
    let rename = |id: &CheckpointId| UpdateCheckpoint {
      id: id.clone(),
      name: None,
      description: None,
    };
    for target in [
      CheckpointTarget::Node(f_arch.id.clone()),
      CheckpointTarget::Node(f_carried.id.clone()),
      CheckpointTarget::Secret(s_arch.id.clone()),
      CheckpointTarget::Secret(s_carried.id.clone()),
    ] {
      let id = checkpoint(target).await;
      let err = rename(&id)
        .resolve(&write_args(admin.clone()))
        .await
        .unwrap_err();
      assert_eq!(
        err.status,
        StatusCode::BAD_REQUEST,
        "admin update: {:#}",
        err.error
      );
      for (label, client) in
        [("member", &member), ("unscoped", &unscoped)]
      {
        let err = rename(&id)
          .resolve(&write_args(client.clone()))
          .await
          .unwrap_err();
        assert_eq!(
          err.status,
          StatusCode::NOT_FOUND,
          "{label} update: {:#}",
          err.error
        );
      }
      let deleted = BatchDeleteCheckpoints {
        ids: vec![id.clone()],
      }
      .resolve(&write_args(admin.clone()))
      .await
      .unwrap();
      assert!(
        deleted.is_empty(),
        "the batch delete must leave the archived target's out"
      );
    }
    let live =
      checkpoint(CheckpointTarget::Secret(s_live.id.clone())).await;
    rename(&live)
      .resolve(&write_args(member.clone()))
      .await
      .unwrap();
  }

  // The listings follow the by-id reads: the mapping of the
  // archived environment is listed to admins only, scoped or
  // unscoped members get the active environment's alone (also when
  // filtering on the archived environment), and their mapping
  // count matches what they are listed. Search shows it to nobody,
  // like the secrets of an archived environment.
  let listed =
    async |client: &Client, environment: Option<EnvironmentId>| {
      ListSecretMappings {
        terms: Vec::new(),
        limit: Some(0),
        page: None,
        sort_by: Default::default(),
        sort_desc: None,
        provider: None,
        environment,
      }
      .resolve(&read_args(client.clone()))
      .await
      .unwrap()
      .into_iter()
      .map(|mapping| mapping.id.0)
      .collect::<Vec<_>>()
    };
  for (label, client, archived_listed) in [
    ("admin", &admin, true),
    ("member", &member, false),
    ("unscoped", &unscoped, false),
  ] {
    let ids = listed(client, None).await;
    assert!(ids.contains(&m_live.0), "{label}: active environment");
    assert_eq!(
      ids.contains(&m_carried.0),
      archived_listed,
      "{label}: archived environment"
    );
    assert_eq!(
      listed(client, Some(env_x.clone()))
        .await
        .contains(&m_carried.0),
      archived_listed,
      "{label}: filtered on the archived environment"
    );
    let counts = GetCounts {}
      .resolve(&read_args(client.clone()))
      .await
      .unwrap();
    assert_eq!(
      counts.secret_mappings as usize,
      ids.len(),
      "{label}: count"
    );
    let found = Search {
      keyword: String::from("aread-m-"),
    }
    .resolve(&read_args(client.clone()))
    .await
    .unwrap()
    .secret_mappings
    .into_iter()
    .map(|mapping| mapping.id.0)
    .collect::<Vec<_>>();
    assert!(found.contains(&m_live.0), "{label}: search");
    assert!(!found.contains(&m_carried.0), "{label}: search");
  }

  // Cleanup: the environments take their secrets and mappings,
  // the filesystems their files; the archived rows go with one
  // more delete.
  for policy in policies {
    query::policy::delete_policy(policy.id).await.unwrap();
  }
  purge_env(&env).await;
  query::environment::delete_environment(env_x).await.unwrap();
  purge_fs(&fs.id).await;
  query::filesystem::delete_filesystem(fs_x.id).await.unwrap();
  // The active provider archives first.
  sp::delete_provider(sp_live.id.0.clone()).await.unwrap();
  for provider in [sp_live.id, sp_x.id] {
    sp::delete_provider(provider.0).await.unwrap();
  }
  fp::delete_provider(fs_provider.id.0).await.unwrap();
  kp::delete_provider(key_provider.id.0).await.unwrap();
  query::encryption_key::delete_encryption_key(key_x.id.0)
    .await
    .unwrap();
  purge_key(&key.id).await;
}
