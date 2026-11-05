//! The write api rules of the 2026-10-08 audit (FX-C-write): what a
//! workload user may mint, what the write responses carry, the
//! guards comparing ids, the records of refused key clients, the
//! node copy and byte write rules, the change events of partially
//! committed writes, and the batch gates.

use cicada_client::api::write::*;
use mogh_error::StatusCode;
use mogh_resolver::Resolve as _;

use super::*;
use crate::auth::middleware::Client;

/// A workload user of a rule granting `group` (its issuer stored
/// nowhere: the caller deletes it, or a later suite's prune takes
/// it).
async fn workload_user(
  issuer: &str,
  rule: &str,
  group: &str,
) -> Client {
  let (workload, _) = crate::db::tests::orphan_workload_user(
    issuer,
    rule,
    &format!("{rule} rule"),
    &[group],
    "repo:org/app",
  )
  .await;
  Client::User(
    query::user::get_user_entity(workload.id.0.clone())
      .await
      .unwrap(),
  )
}

/// Removes the workload users of `issuer`, see [workload_user].
async fn delete_workload_users(issuer: &str) {
  sqlx::query("DELETE FROM users WHERE workload_issuer = $1")
    .bind(issuer)
    .execute(crate::db::pool())
    .await
    .unwrap();
}

/// C1-3: an onboarding key's public key is a credential like the
/// key itself. A workload user (one whose rule's group a policy lets
/// manage onboarding keys) is refused setting one on an existing key
/// (403), so a leaked CI token can't make its holder the key's
/// holder; everything else of the key stays the workload user's.
pub(super) async fn onboarding_key_minting_suite() {
  let policy = query::policy::create_policy(CreatePolicy {
    name: String::from("obk-mint-workloads"),
    enabled: true,
    groups: Some(vec![String::from("obk-mint-workloads")]),
    roles: Some(vec![String::from("device-manager")]),
    capabilities: None,
    environments: Default::default(),
    filesystems: Default::default(),
    encryption_keys: Default::default(),
    providers: Default::default(),
    managed_groups: scope_all(),
  })
  .await
  .unwrap();
  let workload = write_args(
    workload_user(
      "wlObkIssuer00001",
      "wlObkMintRule001",
      "obk-mint-workloads",
    )
    .await,
  );
  let admin =
    write_args(user_client("obk-mint-admin", true, Vec::new()).await);
  let key = CreateOnboardingKey {
    name: String::from("obk-mint-key"),
    private_key: None,
    enabled: true,
    expires: 0,
    device_key_max_age_secs: 0,
    groups: Some(vec![String::from("prod")]),
    cidr_whitelist: None,
    device_delete_after_disconnect_secs: 0,
    issuer_id: None,
    rule_id: None,
  }
  .resolve(&admin)
  .await
  .unwrap()
  .created;
  let update = |public_key: Option<String>| UpdateOnboardingKey {
    id: key.id.clone(),
    name: Some(String::from("obk-mint-renamed")),
    public_key,
    enabled: None,
    groups: None,
    cidr_whitelist: None,
    device_key_max_age_secs: None,
    device_delete_after_disconnect_secs: None,
    issuer_id: None,
    rule_id: None,
  };
  let err = update(Some(test_public_key("obk-mint-own-key")))
    .resolve(&workload)
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  assert!(
    format!("{:#}", err.error).contains("can't create credentials"),
    "{:#}",
    err.error
  );
  // Nothing changed, the name included.
  let stored = query::onboarding_key::get_onboarding_key(&key.id.0)
    .await
    .unwrap();
  assert_eq!(stored.public_key, key.public_key);
  assert_eq!(stored.name, "obk-mint-key");
  // A rename stays the workload user's, and a new public key the
  // admin's.
  let renamed = update(None).resolve(&workload).await.unwrap();
  assert_eq!(renamed.name, "obk-mint-renamed");
  let rekeyed = update(Some(test_public_key("obk-mint-admin-key")))
    .resolve(&admin)
    .await
    .unwrap();
  assert_ne!(rekeyed.public_key, key.public_key);
  delete_workload_users("wlObkIssuer00001").await;
  query::policy::delete_policy(policy.id).await.unwrap();
}

/// C2-1: the write responses carrying an api key (UpdateApiKey,
/// BatchDeleteApiKeys) are the key's record without anything of its
/// secret: the bcrypt hash stays in Core, as in ListApiKeys.
pub(super) async fn api_key_responses_suite() {
  let owner =
    write_args(user_client("ak-resp-owner", false, Vec::new()).await);
  let user = owner.client.as_user().unwrap().id.clone();
  // Low cost keeps the bcrypt hashing fast in tests.
  let hash = bcrypt::hash("ak-resp-secret", 4).unwrap();
  let key = query::api_key::create_api_key(
    query::api_key::CreateApiKeyQuery {
      user,
      name: String::from("ak-resp-key"),
      key: String::from("K_akresp_K"),
      secret: hash.clone(),
      enabled: true,
      expires_at: None,
      cidr_whitelist: Vec::new(),
    },
  )
  .await
  .unwrap();
  let carries_nothing_of_the_secret = |json: serde_json::Value| {
    let text = json.to_string();
    assert!(!text.contains(&hash), "{text}");
    assert!(!text.contains("\"secret\""), "{text}");
  };
  let updated = UpdateApiKey {
    id: key.id.clone(),
    name: Some(String::from("ak-resp-renamed")),
    enabled: None,
    cidr_whitelist: None,
  }
  .resolve(&owner)
  .await
  .unwrap();
  assert_eq!(updated.name, "ak-resp-renamed");
  carries_nothing_of_the_secret(
    serde_json::to_value(&updated).unwrap(),
  );
  // The hash is still what the credential check reads.
  let stored = query::api_key::find_hashed_api_key(key.key.clone())
    .await
    .unwrap()
    .unwrap();
  assert_eq!(stored.hashed_secret, hash);
  let deleted = BatchDeleteApiKeys {
    ids: vec![key.id.clone()],
  }
  .resolve(&owner)
  .await
  .unwrap();
  assert_eq!(deleted.len(), 1);
  carries_nothing_of_the_secret(
    serde_json::to_value(&deleted).unwrap(),
  );
  assert!(
    query::api_key::find_hashed_api_key(key.key)
      .await
      .unwrap()
      .is_none()
  );
}

/// The id with its suffix upper-cased: the same resource to every
/// lookup (ids decode case insensitively), another string.
fn recased<T: cicada_client::entities::typeid::ResourceId>(
  id: &T,
) -> T {
  let suffix = &id.id_str()[T::PREFIX.len() + 1..];
  T::from_id_string(format!(
    "{}_{}",
    T::PREFIX,
    suffix.to_uppercase()
  ))
}

/// C2-9: the "not yourself" and "not onto itself" guards compare
/// decoded ids, so the caller's own id (or the rotation's source
/// key) re-cased still meets them.
pub(super) async fn canonical_id_guard_suite() {
  let admin_client = user_client("cig-admin", true, Vec::new()).await;
  let admin = write_args(admin_client.clone());
  let own = recased(&admin_client.as_user().unwrap().id);
  let stored = async || {
    query::user::get_user(&admin_client.as_user().unwrap().id.0)
      .await
      .unwrap()
  };
  let update = || UpdateUser {
    id: own.clone(),
    username: None,
    enabled: None,
    groups: None,
    admin: None,
    cidr_whitelist: None,
  };
  // The own flags are dropped from a self update, not applied.
  UpdateUser {
    enabled: Some(false),
    ..update()
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert!(stored().await.enabled, "the admin disabled itself");
  // No self-lockout through a whitelist leaving out the request ip.
  let err = UpdateUser {
    cidr_whitelist: Some(vec![String::from("10.9.9.9/32")]),
    ..update()
  }
  .resolve(&admin)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  assert!(stored().await.cidr_whitelist.is_empty());
  // Never deleting itself, alone or in a batch.
  let err = DeleteUser { id: own.clone() }
    .resolve(&admin)
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let deleted = BatchDeleteUsers {
    ids: vec![own.clone()],
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert!(deleted.is_empty());
  stored().await;
  // A user's own sessions are its to end, re-cased or not.
  let plain = user_client("cig-plain", false, Vec::new()).await;
  EndUserSessions {
    id: Some(recased(&plain.as_user().unwrap().id)),
  }
  .resolve(&write_args(plain))
  .await
  .unwrap();
  // Not onto itself.
  let key = seeded_memory_key("cig-key", 51).await;
  let err = RotateEncryptionKey {
    from: key.id.clone(),
    to: recased(&key.id),
  }
  .resolve(&admin)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  assert!(
    format!("{:#}", err.error).contains("onto itself"),
    "{:#}",
    err.error
  );
  purge_key(&key.id).await;
}

/// The audit rows recorded with `actor` as the actor, once at least
/// `count` landed (recording runs on a spawned task).
async fn actor_logs(
  actor: uuid::Uuid,
  count: usize,
) -> Vec<cicada_client::entities::log::LogRecord> {
  for _ in 0..250 {
    let logs = query::log::list_logs(
      query::log::LogFilters {
        actors: vec![actor],
        ..Default::default()
      },
      &[],
      Page::ALL,
      Default::default(),
    )
    .await
    .unwrap();
    if logs.len() >= count {
      return logs;
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  panic!("timed out waiting for {count} audit log(s) of {actor}");
}

/// C2-11: a write an onboarding key or a recovery key may not make
/// at all is refused (403) through the dispatcher and recorded,
/// with its error, against the key: the trail filtered by a leaked
/// key shows it probing.
pub(super) async fn refused_key_client_audit_suite() {
  use crate::api::write::{WriteRequest, dispatch};

  let admin =
    write_args(user_client("rkc-admin", true, Vec::new()).await);
  let refused = async |request: WriteRequest, client: &Client| {
    let err = dispatch(
      request,
      client.clone(),
      TEST_IP,
      None,
      None,
      None,
      None,
    )
    .await
    .unwrap_err();
    assert_eq!(err.status, StatusCode::FORBIDDEN);
  };

  // ==== onboarding key ====
  let onboarding = CreateOnboardingKey {
    name: String::from("rkc-onboarding"),
    private_key: None,
    enabled: true,
    expires: 0,
    device_key_max_age_secs: 0,
    groups: None,
    cidr_whitelist: None,
    device_delete_after_disconnect_secs: 0,
    issuer_id: None,
    rule_id: None,
  }
  .resolve(&admin)
  .await
  .unwrap()
  .created;
  let client = Client::OnboardingKey(onboarding.clone());
  refused(
    WriteRequest::BatchDeleteDevices(BatchDeleteDevices {
      ids: Vec::new(),
    }),
    &client,
  )
  .await;
  refused(
    WriteRequest::CreateOnboardingKey(CreateOnboardingKey {
      name: String::from("rkc-minted"),
      private_key: None,
      enabled: true,
      expires: 0,
      device_key_max_age_secs: 0,
      groups: Some(vec![String::from("prod")]),
      cidr_whitelist: None,
      device_delete_after_disconnect_secs: 0,
      issuer_id: None,
      rule_id: None,
    }),
    &client,
  )
  .await;
  let actor = crate::db::sql::id_uuid(&onboarding.id).unwrap();
  let logs = actor_logs(actor, 2).await;
  let mut methods = logs
    .iter()
    .map(|log| log.method.as_str())
    .collect::<Vec<_>>();
  methods.sort();
  assert_eq!(methods, ["BatchDeleteDevices", "CreateOnboardingKey"]);
  for log in &logs {
    assert_eq!(
      log.actor.kind,
      cicada_client::entities::ClientType::OnboardingKey
    );
    assert!(
      log.error.as_deref().is_some_and(
        |error| error.contains("onboarding type clients")
      ),
      "{:?}",
      log.error
    );
  }

  // ==== recovery key ====
  let device = query::device::create_device(CreateDevice {
    name: String::from("rkc-device"),
    public_keys: vec![test_public_key("rkc-device")],
    enabled: true,
    groups: Vec::new(),
    cidr_whitelist: Vec::new(),
    key_max_age_secs: 0,
    delete_after_disconnect_secs: 0,
  })
  .await
  .unwrap();
  let recovery = CreateRecoveryKey {
    device: device.id.clone(),
    expires: 0,
  }
  .resolve(&admin)
  .await
  .unwrap()
  .created;
  let client =
    Client::RecoveryKey(recovery.clone(), Box::new(device.clone()));
  refused(
    WriteRequest::BatchDeleteDevices(BatchDeleteDevices {
      ids: vec![device.id.clone()],
    }),
    &client,
  )
  .await;
  let actor = crate::db::sql::id_uuid(&recovery.id).unwrap();
  let logs = actor_logs(actor, 1).await;
  assert!(logs.iter().all(|log| {
    log.method == "BatchDeleteDevices"
      && log.error.as_deref().is_some_and(|error| {
        error.contains("recovery key type clients")
      })
  }));
  // The device it recovers is among the targets, as on its
  // RecoverDevice records.
  assert!(logs.iter().any(|log| {
    log.target.as_ref().and_then(|target| target.id.as_deref())
      == Some(device.id.0.as_str())
  }));
  assert!(
    query::device::find_device(&device.id)
      .await
      .unwrap()
      .is_some()
  );
}

/// C2-5: CopyNode follows the node write rules: an archived source
/// (or one inside an archived folder) is a 400 "restore it first",
/// and a source under a key awaiting initialization is a 409 before
/// anything is copied, like the byte write and the folder sync's
/// diff, which share the rule ([file_contents]).
///
/// [file_contents]: crate::api::write::node::file_contents
pub(super) async fn copy_node_rules_suite() {
  use cicada_client::entities::node::NodeKind;

  let admin =
    write_args(user_client("cnr-admin", true, Vec::new()).await);
  let key = seeded_memory_key("cnr-key", 53).await;
  let fs = keyed_filesystem("cnr-fs", &key.id).await;
  let create =
    async |parent: u64, name: &str, kind, data: Option<&str>| {
      CreateNode {
        filesystem: fs.id.clone(),
        parent,
        name: String::from(name),
        kind,
        data: data.map(String::from),
        ..Default::default()
      }
      .resolve(&admin)
      .await
      .unwrap()
    };
  let file = create(1, "a.txt", NodeKind::File, Some("hello")).await;
  let folder = create(1, "conf", NodeKind::Folder, None).await;
  create(folder.inode, "x.txt", NodeKind::File, Some("x")).await;
  let copy = |id: &cicada_client::entities::node::NodeId,
              name: &str| {
    CopyNode {
      id: id.clone(),
      name: String::from(name),
      parent: None,
    }
  };
  let names = async || {
    query::node::list_filesystem_nodes(&fs.id)
      .await
      .unwrap()
      .into_iter()
      .map(|node| node.name)
      .collect::<std::collections::HashSet<_>>()
  };
  let archive = async |id: &cicada_client::entities::node::NodeId| {
    DeleteNode {
      id: id.clone(),
      move_children: None,
      interpolated: false,
      environments: Vec::new(),
    }
    .resolve(&admin)
    .await
    .unwrap();
  };
  let restore = async |id: &cicada_client::entities::node::NodeId| {
    RestoreNode {
      id: id.clone(),
      interpolated: false,
      environments: Vec::new(),
    }
    .resolve(&admin)
    .await
    .unwrap();
  };

  // ==== archived sources ====
  archive(&file.id).await;
  archive(&folder.id).await;
  for (id, name) in
    [(&file.id, "a-copy.txt"), (&folder.id, "conf-copy")]
  {
    let err = copy(id, name).resolve(&admin).await.unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{name}");
    assert!(
      format!("{:#}", err.error).contains("restore it first"),
      "{name}: {:#}",
      err.error
    );
    assert!(!names().await.contains(name), "{name} was copied");
  }
  restore(&file.id).await;
  restore(&folder.id).await;
  // Restored, they copy (the folder with its file).
  copy(&folder.id, "conf-copy").resolve(&admin).await.unwrap();
  assert!(names().await.contains("conf-copy"));

  // ==== a key awaiting initialization ====
  assert!(crate::encryption::encryption_keys().remove(&key.id.0));
  for (id, name) in [(&file.id, "a-copy.txt"), (&folder.id, "conf-2")]
  {
    let err = copy(id, name).resolve(&admin).await.unwrap_err();
    assert_eq!(err.status, StatusCode::CONFLICT, "{name}");
    // Nothing half copied.
    assert!(!names().await.contains(name), "{name} was copied");
  }
  // The folder sync's diff of a file under it: 409 too, nothing
  // written.
  let err = SyncFilesystemFiles {
    filesystem: fs.id.clone(),
    path: String::new(),
    files: vec![SyncFilesystemFile {
      path: String::from("a.txt"),
      data: String::from("changed"),
      perm: None,
      interpolation: None,
    }],
    delete_unlisted: false,
  }
  .resolve(&admin)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT);
  assert!(
    format!("{:#}", err.error).contains("cannot be diffed"),
    "{:#}",
    err.error
  );
  // And a byte write's splice.
  let err = UpdateNodeDataBytes {
    filesystem: fs.id.clone(),
    inode: file.inode,
    data: b"J".to_vec(),
    offset: 0,
    checkpoint: None,
    checkpoint_name: None,
    checkpoint_description: None,
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&admin)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT);
  assert!(
    format!("{:#}", err.error).contains("written at an offset"),
    "{:#}",
    err.error
  );

  purge_fs(&fs.id).await;
  purge_key(&key.id).await;
}

/// C2-6: CreateUser's password is hashed through the auth server's
/// `hash_password` (off the runtime, within the budget logins share:
/// the lib's own tests); the stored hash is the password's, which
/// the login verifies. A username holding a control character is
/// refused at create and at rename (400), the auth server's username
/// rule, which CreateUser / UpdateUser apply with its new-name hook.
pub(super) async fn create_user_password_suite() {
  let admin =
    write_args(user_client("cup-admin", true, Vec::new()).await);
  let created = CreateUser {
    username: String::from("cup-user"),
    password: Some(String::from("cup-password-of-some-length")),
    avatar: None,
    enabled: true,
    groups: None,
    admin: None,
    cidr_whitelist: None,
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert!(created.password);
  let stored = query::user::get_user(&created.id.0).await.unwrap();
  assert!(
    bcrypt::verify("cup-password-of-some-length", &stored.password)
      .unwrap()
  );

  for username in ["cup-bell\u{7}", "cup\nline", "cup\u{1b}[2J"] {
    let err = CreateUser {
      username: String::from(username),
      password: None,
      avatar: None,
      enabled: true,
      groups: None,
      admin: None,
      cidr_whitelist: None,
    }
    .resolve(&admin)
    .await
    .unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{username:?}");
    let err = UpdateUser {
      id: created.id.clone(),
      username: Some(String::from(username)),
      enabled: None,
      groups: None,
      admin: None,
      cidr_whitelist: None,
    }
    .resolve(&admin)
    .await
    .unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{username:?}");
  }
}

/// A connection of a device declaring `filesystems` and
/// `environments` (its interest set directly), registered so the
/// dispatcher's events reach it. Nothing drains its events: they
/// stay pending for the test to read.
async fn event_listener(
  name: &str,
  filesystems: &[&cicada_client::entities::filesystem::FilesystemId],
  environments: &[&cicada_client::entities::environment::EnvironmentId],
) -> std::sync::Arc<crate::ws::registry::DeviceConnection> {
  use crate::ws::registry::{DeviceConnection, Interest, insert};
  let device = query::device::create_device(CreateDevice {
    name: String::from(name),
    public_keys: vec![test_public_key(name)],
    enabled: true,
    groups: Vec::new(),
    cidr_whitelist: Vec::new(),
    key_max_age_secs: 0,
    delete_after_disconnect_secs: 0,
  })
  .await
  .unwrap();
  let (outbound, _) = tokio::sync::mpsc::channel(8);
  let conn = DeviceConnection::new(
    device,
    test_public_key(name),
    None,
    TEST_IP,
    String::from("test"),
    None,
    Vec::new(),
    Interest {
      filesystems: filesystems
        .iter()
        .map(|id| id.0.clone())
        .collect(),
      environments: environments
        .iter()
        .map(|id| id.0.clone())
        .collect(),
      ..Default::default()
    },
    outbound,
  );
  insert(conn.clone());
  conn
}

/// C2-4: a write that commits part of its work and then fails still
/// announces what committed: a node moved across filesystems whose
/// rotation onto the destination's key fails, a secret moved across
/// environments the same way. Both answer an error with the move
/// committed; the devices of both filesystems / environments hear of
/// it (they heard nothing before).
pub(super) async fn partial_commit_events_suite() {
  use cicada_client::{
    api::ws::ChangeEvent, entities::node::NodeKind,
  };

  use crate::{
    api::write::{WriteRequest, dispatch},
    ws::registry,
  };

  let admin_client = user_client("pce-admin", true, Vec::new()).await;
  let admin = write_args(admin_client.clone());
  let source_key = seeded_memory_key("pce-source-key", 56).await;
  let cold_key = seeded_memory_key("pce-cold-key", 57).await;

  // ==== a node moved across filesystems ====
  let source = keyed_filesystem("pce-source", &source_key.id).await;
  let destination =
    keyed_filesystem("pce-destination", &cold_key.id).await;
  let file = CreateNode {
    filesystem: source.id.clone(),
    parent: 1,
    name: String::from("moved.txt"),
    kind: NodeKind::File,
    data: Some(String::from("contents")),
    ..Default::default()
  }
  .resolve(&admin)
  .await
  .unwrap();
  let listener = event_listener(
    "pce-node-device",
    &[&source.id, &destination.id],
    &[],
  )
  .await;
  // The destination's key awaits initialization: nothing can be
  // rotated onto it.
  assert!(
    crate::encryption::encryption_keys().remove(&cold_key.id.0)
  );
  let err = dispatch(
    WriteRequest::MoveNode(MoveNode {
      id: file.id.clone(),
      filesystem: Some(destination.id.clone()),
      parent: Some(1),
      ..Default::default()
    }),
    admin_client.clone(),
    TEST_IP,
    None,
    None,
    None,
    None,
  )
  .await
  .unwrap_err();
  assert!(
    format!("{:#}", err.error).contains("could not be rotated"),
    "{:#}",
    err.error
  );
  // The move committed...
  assert_eq!(
    query::node::get_node(&file.id.0)
      .await
      .unwrap()
      .filesystem
      .0,
    destination.id.0
  );
  // ...and both filesystems' devices hear of it.
  let mut events = registry::lock(&listener.pending_events).drain();
  events.sort_by_key(|event| format!("{event:?}"));
  let mut expected = vec![
    ChangeEvent::FilesystemChanged {
      id: source.id.clone(),
    },
    ChangeEvent::FilesystemChanged {
      id: destination.id.clone(),
    },
  ];
  expected.sort_by_key(|event| format!("{event:?}"));
  assert_eq!(events, expected);
  registry::remove(&listener);

  // ==== a secret moved across environments ====
  crate::encryption::encryption_keys().insert(
    cold_key.id.0.clone(),
    mogh_encryption::Key::from_bytes(&mut [57; 32]),
    Default::default(),
  );
  let env = async |name: &str, key: &cicada_client::entities::encryption_key::EncryptionKeyId| {
    query::environment::create_environment(CreateEnvironment {
      parent: None,
      name: String::from(name),
      description: String::new(),
      encryption_key: Some(key.clone()),
    })
    .await
    .unwrap()
    .id
  };
  let env_source = env("pce-env-source", &source_key.id).await;
  let env_destination =
    env("pce-env-destination", &cold_key.id).await;
  let secret = CreateSecret {
    name: String::from("PCE_SECRET"),
    environment: env_source.clone(),
    description: String::new(),
    data: Some(String::from("value")),
    checkpoint_name: None,
    checkpoint_description: None,
  }
  .resolve(&admin)
  .await
  .unwrap();
  let listener = event_listener(
    "pce-secret-device",
    &[],
    &[&env_source, &env_destination],
  )
  .await;
  assert!(
    crate::encryption::encryption_keys().remove(&cold_key.id.0)
  );
  dispatch(
    WriteRequest::UpdateSecret(UpdateSecret {
      id: secret.id.clone(),
      name: None,
      environment: Some(env_destination.clone()),
      description: None,
    }),
    admin_client.clone(),
    TEST_IP,
    None,
    None,
    None,
    None,
  )
  .await
  .unwrap_err();
  assert_eq!(
    query::secret::get_secret(&secret.id.0)
      .await
      .unwrap()
      .environment
      .0,
    env_destination.0
  );
  let events = registry::lock(&listener.pending_events).drain();
  let announced = events
    .iter()
    .flat_map(|event| match event {
      ChangeEvent::EnvironmentsChanged { ids } => ids.clone(),
      _ => Vec::new(),
    })
    .map(|id| id.0)
    .collect::<std::collections::HashSet<_>>();
  assert!(announced.contains(&env_source.0), "{events:?}");
  assert!(announced.contains(&env_destination.0), "{events:?}");
  registry::remove(&listener);

  // Fixtures: purge the nodes / secrets' containers, then the keys.
  purge_fs(&source.id).await;
  purge_fs(&destination.id).await;
  purge_env(&env_source).await;
  purge_env(&env_destination).await;
  purge_key(&source_key.id).await;
  purge_key(&cold_key.id).await;
}

/// Counts the statements sqlx runs whose SQL holds each needle (its
/// `sqlx::query` events), while set as this thread's default
/// subscriber: the db suite runs on a current thread runtime, so
/// every query of the code under test is seen.
struct StatementCounter {
  needles: Vec<&'static str>,
  counts: std::sync::Arc<Vec<std::sync::atomic::AtomicUsize>>,
}

impl tracing::Subscriber for StatementCounter {
  fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
    metadata.target() == "sqlx::query"
  }
  fn new_span(
    &self,
    _: &tracing::span::Attributes<'_>,
  ) -> tracing::span::Id {
    tracing::span::Id::from_u64(1)
  }
  fn record(
    &self,
    _: &tracing::span::Id,
    _: &tracing::span::Record<'_>,
  ) {
  }
  fn record_follows_from(
    &self,
    _: &tracing::span::Id,
    _: &tracing::span::Id,
  ) {
  }
  fn event(&self, event: &tracing::Event<'_>) {
    struct Text(String);
    impl tracing::field::Visit for Text {
      fn record_str(
        &mut self,
        _: &tracing::field::Field,
        value: &str,
      ) {
        self.0.push_str(value);
        self.0.push('\n');
      }
      fn record_debug(
        &mut self,
        _: &tracing::field::Field,
        value: &dyn std::fmt::Debug,
      ) {
        use std::fmt::Write as _;
        let _ = writeln!(self.0, "{value:?}");
      }
    }
    let mut text = Text(String::new());
    event.record(&mut text);
    for (needle, count) in self.needles.iter().zip(self.counts.iter())
    {
      if text.0.contains(needle) {
        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
      }
    }
  }
  fn enter(&self, _: &tracing::span::Id) {}
  fn exit(&self, _: &tracing::span::Id) {}
}

/// `f`'s output, with how many statements it ran holding each of
/// `needles` (see [StatementCounter]).
async fn statements<T>(
  needles: &[&'static str],
  f: impl Future<Output = T>,
) -> (T, Vec<usize>) {
  // Nothing of an earlier write still running beside it.
  crate::ws::events::published().await;
  let counts = std::sync::Arc::new(
    needles
      .iter()
      .map(|_| std::sync::atomic::AtomicUsize::new(0))
      .collect::<Vec<_>>(),
  );
  let guard = tracing::subscriber::set_default(StatementCounter {
    needles: needles.to_vec(),
    counts: counts.clone(),
  });
  let output = f.await;
  drop(guard);
  let counts = counts
    .iter()
    .map(|count| count.load(std::sync::atomic::Ordering::SeqCst))
    .collect();
  (output, counts)
}

/// The grants query of a non admin client (see
/// `query::policy::list_grants_for_groups`).
const GRANTS: &str = "FROM policies";
/// The managed filesystem lookup (see
/// `filesystem_providers::ensure_filesystem_not_managed`).
const MANAGED: &str = "JOIN providers p";
/// The owner lookups of the api / signing key gates.
const OWNERS: &str = "JOIN users u ON u.id = k.user_id";

/// C2-3: the batch write gates resolve the caller's grants once per
/// request, read the batch's rows in one query, and check the
/// managed guard once per filesystem, however many ids the batch
/// names (each was one to three queries per id). The batch rule
/// holds as before: ids the caller may not write are dropped, and
/// a re-cased id is the same row (a batch of secrets answered 404 for
/// one).
pub(super) async fn batch_gate_queries_suite() {
  use cicada_client::entities::node::NodeKind;

  let user_client_ =
    user_client("bgq-user", false, vec![String::from("bgq-group")])
      .await;
  let user = write_args(user_client_.clone());
  let other =
    write_args(user_client("bgq-other", false, Vec::new()).await);
  let admin =
    write_args(user_client("bgq-admin", true, Vec::new()).await);
  let granted = filesystem("bgq-granted").await;
  let denied = filesystem("bgq-denied").await;
  let key = seeded_memory_key("bgq-key", 58).await;
  let keyed_environment = async |name: &str| {
    query::environment::create_environment(CreateEnvironment {
      parent: None,
      name: String::from(name),
      description: String::new(),
      encryption_key: Some(key.id.clone()),
    })
    .await
    .unwrap()
    .id
  };
  let env_granted = keyed_environment("bgq-env-granted").await;
  let env_denied = keyed_environment("bgq-env-denied").await;
  query::policy::create_policy(CreatePolicy {
    name: String::from("bgq-policy"),
    enabled: true,
    groups: Some(vec![String::from("bgq-group")]),
    roles: None,
    capabilities: Some(vec![
      Capability::SecretRead,
      Capability::SecretCreate,
      Capability::SecretUpdate,
      Capability::SecretDelete,
      Capability::SecretRestore,
      Capability::FileRead,
      Capability::FileCreate,
      Capability::FileUpdate,
      Capability::FileMove,
      Capability::FileDelete,
      Capability::FileRestore,
    ]),
    environments: scope(Some(vec![env_granted.clone()])),
    filesystems: scope(Some(vec![granted.id.clone()])),
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();

  // ==== nodes ====
  let mut nodes = Vec::new();
  for (fs, count) in [(&granted, 10), (&denied, 5)] {
    for i in 0..count {
      nodes.push(
        node(
          &fs.id,
          1,
          &format!("bgq-{}-{i}", fs.name),
          NodeKind::File,
        )
        .await,
      );
    }
  }
  let ids =
    nodes.iter().map(|node| node.id.clone()).collect::<Vec<_>>();
  let (deleted, counts) = statements(
    &[GRANTS, MANAGED],
    BatchDeleteNodes {
      ids: ids.clone(),
      interpolated: false,
      environments: Vec::new(),
    }
    .resolve(&user),
  )
  .await;
  let deleted = deleted.unwrap();
  assert_eq!(counts, [1, 1], "grants, managed lookups");
  let mut deleted =
    deleted.iter().map(|node| &node.id.0).collect::<Vec<_>>();
  deleted.sort();
  let mut expected =
    ids[..10].iter().map(|id| &id.0).collect::<Vec<_>>();
  expected.sort();
  assert_eq!(deleted, expected);
  let (restored, counts) = statements(
    &[GRANTS, MANAGED],
    BatchRestoreNodes {
      ids: ids.clone(),
      interpolated: false,
      environments: Vec::new(),
    }
    .resolve(&user),
  )
  .await;
  assert_eq!(restored.unwrap().len(), 10);
  assert_eq!(counts, [1, 1], "grants, managed lookups");

  // ==== secrets ====
  let mut secrets = Vec::new();
  for (environment, count) in [(&env_granted, 10), (&env_denied, 5)] {
    for i in 0..count {
      secrets.push(
        CreateSecret {
          name: format!("BGQ_{}_{i}", environment.0.len() + i),
          environment: environment.clone(),
          description: String::new(),
          data: Some(String::from("value")),
          checkpoint_name: None,
          checkpoint_description: None,
        }
        .resolve(&admin)
        .await
        .unwrap()
        .id,
      );
    }
  }
  // The first one re-cased: the same secret.
  let mut ids = secrets.clone();
  ids[0] = recased(&ids[0]);
  let (deleted, counts) =
    statements(&[GRANTS], BatchDeleteSecrets { ids }.resolve(&user))
      .await;
  let deleted = deleted.unwrap();
  assert_eq!(counts, [1], "grants lookups");
  // The batch delete answers in database order.
  assert_eq!(
    deleted
      .iter()
      .map(|secret| &secret.id.0)
      .collect::<std::collections::BTreeSet<_>>(),
    secrets[..10].iter().map(|id| &id.0).collect()
  );

  // ==== filesystems ====
  let mut ids = vec![denied.id.clone(), granted.id.clone()];
  ids.extend((0..8).map(|_| {
    cicada_client::entities::filesystem::FilesystemId::from_u128(
      crate::db::sql::new_id().as_u128(),
    )
  }));
  let (deleted, counts) = statements(
    &[GRANTS],
    BatchRestoreFilesystems { ids: ids.clone() }.resolve(&user),
  )
  .await;
  // A filesystem's archive takes `filesystem:restore` /
  // `filesystem:delete`, which no policy grants: 403 after the one
  // grants lookup.
  assert_eq!(
    deleted.unwrap_err().status,
    mogh_error::StatusCode::FORBIDDEN
  );
  assert_eq!(counts, [1], "grants lookups");
  let (deleted, counts) = statements(
    &[GRANTS],
    BatchDeleteFilesystems { ids }.resolve(&user),
  )
  .await;
  assert_eq!(
    deleted.unwrap_err().status,
    mogh_error::StatusCode::FORBIDDEN
  );
  assert_eq!(counts, [1], "grants lookups");

  // ==== api keys ====
  let mut keys = Vec::new();
  for (owner, count) in [(&user, 10), (&other, 5)] {
    for i in 0..count {
      let user_id = owner.client.as_user().unwrap().id.clone();
      keys.push(
        query::api_key::create_api_key(
          query::api_key::CreateApiKeyQuery {
            key: format!("K_bgq{}{i}_K", user_id.0.len() + count),
            user: user_id,
            name: format!("bgq-key-{count}-{i}"),
            secret: String::from("not-a-hash"),
            enabled: true,
            expires_at: None,
            cidr_whitelist: Vec::new(),
          },
        )
        .await
        .unwrap()
        .id,
      );
    }
  }
  let (deleted, counts) = statements(
    &[OWNERS],
    BatchDeleteApiKeys { ids: keys.clone() }.resolve(&user),
  )
  .await;
  let deleted = deleted.unwrap();
  assert_eq!(counts, [1], "owner lookups");
  assert_eq!(
    deleted
      .iter()
      .map(|key| &key.id.0)
      .collect::<std::collections::BTreeSet<_>>(),
    keys[..10].iter().map(|id| &id.0).collect()
  );

  // The granted one is archived already: one delete purges it.
  query::filesystem::delete_filesystem(granted.id.clone())
    .await
    .unwrap();
  purge_fs(&denied.id).await;
  purge_env(&env_granted).await;
  purge_env(&env_denied).await;
  purge_key(&key.id).await;
}

/// BatchDeleteNodes answers in request order: the nodes the request
/// names as it names them, then the descendants they took along,
/// whatever order the delete's statements returned them in (it was
/// database order, which the batch filter suite's assertion relied
/// on by chance). The same for the purge of the archived ones.
pub(super) async fn batch_delete_order_suite() {
  use cicada_client::entities::node::NodeKind;

  let admin =
    write_args(user_client("bdo-admin", true, Vec::new()).await);
  let fs = filesystem("bdo-fs").await;
  let a = node(&fs.id, 1, "a", NodeKind::File).await;
  let b = node(&fs.id, 1, "b", NodeKind::File).await;
  let folder = node(&fs.id, 1, "folder", NodeKind::Folder).await;
  let child =
    node(&fs.id, folder.inode, "child", NodeKind::File).await;
  let delete = || BatchDeleteNodes {
    ids: vec![b.id.clone(), folder.id.clone(), a.id.clone()],
    interpolated: false,
    environments: Vec::new(),
  };
  let expected = [&b.id.0, &folder.id.0, &a.id.0, &child.id.0];
  // Archived, then purged.
  for _ in 0..2 {
    let deleted = delete().resolve(&admin).await.unwrap();
    assert_eq!(
      deleted.iter().map(|node| &node.id.0).collect::<Vec<_>>(),
      expected
    );
  }
  purge_fs(&fs.id).await;
}

/// C2-10: a resource pointed at a provider (a filesystem's source, a
/// secret mapping, an External encryption key) needs it to exist
/// and be active, one rule for the three kinds: an unknown provider
/// is a 400 like an archived one (the key provider answered 404).
pub(super) async fn referenced_provider_rules_suite() {
  use cicada_client::entities::{
    encryption_key::EncryptionKeyKind,
    provider::{ProviderId, ProviderKind},
  };

  use crate::db::sql::new_id;

  let admin =
    write_args(user_client("rpr-admin", true, Vec::new()).await);
  let env = environment("rpr-env").await;
  // A usable key for the filesystem: the create checks its key
  // before its source.
  let fs_key = seeded_memory_key("rpr-fs-key", 59).await;
  let refused = |res: mogh_error::Result<()>, expected: &str| {
    let err = res.unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{expected}");
    let message = format!("{:#}", err.error);
    assert!(message.contains(expected), "{expected}: {message}");
  };
  let filesystem = async |provider: &ProviderId| {
    CreateFilesystem {
      provider: Some(provider.clone()),
      repo: Some(String::from("org/repo")),
      encryption_key: Some(fs_key.id.clone()),
      ..filesystem_body("rpr-fs")
    }
    .resolve(&admin)
    .await
    .map(|_| ())
  };
  let mapping = async |provider: &ProviderId| {
    CreateSecretMapping {
      name: String::from("rpr-mapping"),
      environment: env.clone(),
      provider: provider.clone(),
      position: None,
      mode: None,
      path: Some(String::from("kv/rpr")),
      field: None,
    }
    .resolve(&admin)
    .await
    .map(|_| ())
  };
  let key = async |provider: &ProviderId| {
    CreateEncryptionKey {
      name: String::from("rpr-key"),
      kind: EncryptionKeyKind::External,
      key: None,
      path: Some(String::from("kv/rpr-key")),
      provider: Some(provider.clone()),
      key_id: None,
      kms: false,
      default: false,
      app: false,
      cipher: None,
      parts: Vec::new(),
    }
    .resolve(&admin)
    .await
    .map(|_| ())
  };

  // ==== unknown ====
  let unknown = || new_id().as_u128();
  refused(
    filesystem(&ProviderId::from_u128(unknown())).await,
    "Provider not found",
  );
  refused(
    mapping(&ProviderId::from_u128(unknown())).await,
    "Provider not found",
  );
  refused(
    key(&ProviderId::from_u128(unknown())).await,
    "Provider not found",
  );

  // ==== archived ====
  let fs_provider = query::provider::create_provider(
    query::provider::CreateProviderQuery {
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
      id: new_id(),
      name: String::from("rpr-fs-provider"),
      kind: ProviderKind::Git,
      endpoint: String::from("https://git.rpr.invalid"),
      credential_id: None,
      poll_interval_secs: 300,
      token_path: None,
      encryption_key: None,
      credential: None,
      jwt_path: None,
    },
  )
  .await
  .unwrap();
  query::provider::batch_delete_providers(vec![
    fs_provider.id.clone(),
  ])
  .await
  .unwrap();
  refused(
    filesystem(&fs_provider.id).await,
    "Provider 'rpr-fs-provider' is archived. Restore it \
    before sourcing filesystems from it.",
  );
  let secret_provider = query::provider::create_provider(
    query::provider::CreateProviderQuery {
      kms_id: None,
      certificate_path: None,
      certificate_key_path: None,
      poll_interval_secs: 300,
      id: new_id(),
      name: String::from("rpr-secret-provider"),
      kind: ProviderKind::Vault,
      endpoint: String::from("https://vault.rpr.invalid"),
      auth_endpoint: None,
      credential_id: None,
      token_path: Some(String::from("/run/secrets/rpr")),
      encryption_key: None,
      credential: None,
      cache_ttl_secs: 60,
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      jwt_path: None,
    },
  )
  .await
  .unwrap();
  query::provider::delete_provider(secret_provider.id.0.clone())
    .await
    .unwrap();
  refused(
    mapping(&secret_provider.id).await,
    "Provider 'rpr-secret-provider' is archived. Restore it \
    before pointing mappings at it.",
  );
  let key_provider = query::provider::create_provider(
    query::provider::CreateProviderQuery {
      cache_ttl_secs: 120,
      poll_interval_secs: 300,
      id: new_id(),
      name: String::from("rpr-key-provider"),
      kind: ProviderKind::Vault,
      endpoint: String::from("https://kms.rpr.invalid"),
      auth_endpoint: None,
      kms_id: None,
      credential_id: None,
      token_path: Some(String::from("/run/secrets/rpr-kms")),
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
    },
  )
  .await
  .unwrap();
  query::provider::delete_provider(key_provider.id.0.clone())
    .await
    .unwrap();
  refused(
    key(&key_provider.id).await,
    "Provider 'rpr-key-provider' is archived. Restore it before \
    creating keys on it.",
  );

  // Purged: nothing points at them.
  query::provider::batch_delete_providers(vec![fs_provider.id])
    .await
    .unwrap();
  query::provider::delete_provider(secret_provider.id.0)
    .await
    .unwrap();
  query::provider::delete_provider(key_provider.id.0)
    .await
    .unwrap();
  purge_env(&env).await;
  purge_key(&fs_key.id).await;
}

/// C5 pickup: RefreshFilesystem keeps the status of the sync's
/// refusal (it answered 500 for every one): a filesystem without a
/// source is the request's to fix.
pub(super) async fn refresh_status_suite() {
  let admin =
    write_args(user_client("rfs-admin", true, Vec::new()).await);
  let fs = filesystem("rfs-unsourced").await;
  let err = RefreshFilesystem { id: fs.id.clone() }
    .resolve(&admin)
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  let message = format!("{:#}", err.error);
  assert!(
    message.contains("refresh failed")
      && message.contains("no source to sync from"),
    "{message}"
  );
  purge_fs(&fs.id).await;
}

/// The Test actions (TestProvider, TestSecretMapping,
/// TestProvider, TestRepository) answer a failed
/// verification as the creates do, 400 (the remote refused, or
/// can't be reached), where every failure was a 500; a failure
/// carrying a status of its own keeps it: the stored credential
/// under a key awaiting initialization is a 409.
pub(super) async fn test_action_status_suite() {
  use cicada_client::entities::{
    encryption_key::EncryptionKeyRecord,
    provider::{ProviderId, ProviderKind},
    secret_mapping::SecretMappingMode,
  };

  use super::cicada_mock::MockCore;

  let admin =
    write_args(user_client("tas-admin", true, Vec::new()).await);
  let warm = seeded_memory_key("tas-warm", 171).await;
  let cold = seeded_memory_key("tas-cold", 172).await;
  let vault = MockCore::start().await;
  let refuse = |path: &str| {
    vault.script(
      path,
      StatusCode::FORBIDDEN,
      r#"{"errors": ["permission denied"]}"#,
    )
  };
  let seal = async |key: &EncryptionKeyRecord,
                    plain: &str,
                    aad: &str| {
    crate::encryption::encrypt_data(&key.id.0, plain.as_bytes(), &aad)
      .await
      .unwrap()
  };
  let key_uuid = |key: &EncryptionKeyRecord| {
    crate::db::sql::id_uuid(&key.id).unwrap()
  };

  let secret_provider =
    async |name: &str, key: &EncryptionKeyRecord| {
      let id = crate::db::sql::new_id();
      let typed = ProviderId::from_u128(id.as_u128());
      query::provider::create_provider(
        query::provider::CreateProviderQuery {
          kms_id: None,
          certificate_path: None,
          certificate_key_path: None,
          poll_interval_secs: 300,
          id,
          name: String::from(name),
          kind: ProviderKind::Vault,
          endpoint: vault.endpoint(),
          auth_endpoint: None,
          credential_id: None,
          token_path: None,
          encryption_key: Some(key_uuid(key)),
          credential: Some(
            seal(key, r#"{"token": "tas-token"}"#, &typed.0).await,
          ),
          cache_ttl_secs: 60,
          namespace: None,
          kv_mount: None,
          auth_mount: None,
          role: None,
          federation_idp: None,
          federation_protocol: None,
          project_id: None,
          jwt_path: None,
        },
      )
      .await
      .unwrap()
    };
  let key_provider = async |name: &str, key: &EncryptionKeyRecord| {
    let id = crate::db::sql::new_id();
    let typed = ProviderId::from_u128(id.as_u128());
    query::provider::create_provider(
      query::provider::CreateProviderQuery {
        cache_ttl_secs: 120,
        poll_interval_secs: 300,
        id,
        name: String::from(name),
        kind: ProviderKind::Vault,
        endpoint: vault.endpoint(),
        auth_endpoint: None,
        kms_id: None,
        credential_id: None,
        token_path: None,
        certificate_path: None,
        certificate_key_path: None,
        encryption_key: Some(key_uuid(key)),
        credential: Some(
          seal(key, r#"{"token": "tas-token"}"#, &typed.0).await,
        ),
        namespace: None,
        kv_mount: None,
        auth_mount: None,
        role: None,
        federation_idp: None,
        federation_protocol: None,
        project_id: None,
        jwt_path: None,
      },
    )
    .await
    .unwrap()
  };
  // Nothing listens on port 1: a remote that can't be reached.
  let filesystem_provider =
    async |name: &str, key: &EncryptionKeyRecord| {
      let id = crate::db::sql::new_id();
      let typed = ProviderId::from_u128(id.as_u128());
      query::provider::create_provider(
        query::provider::CreateProviderQuery {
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
          id,
          name: String::from(name),
          kind: ProviderKind::Git,
          endpoint: String::from("http://127.0.0.1:1"),
          credential_id: None,
          poll_interval_secs: 300,
          token_path: None,
          encryption_key: Some(key_uuid(key)),
          credential: Some(
            seal(key, r#"{"token": "tas-token"}"#, &typed.0).await,
          ),
          jwt_path: None,
        },
      )
      .await
      .unwrap()
    };
  let mapping = async |name: &str, provider: &ProviderId| {
    let env = environment(&format!("{name}-env")).await;
    let mapping = query::secret_mapping::create_secret_mapping(
      query::secret_mapping::CreateSecretMappingQuery {
        id: crate::db::sql::new_id(),
        name: String::from(name),
        environment: crate::db::sql::id_uuid(&env).unwrap(),
        provider: crate::db::sql::id_uuid(provider).unwrap(),
        position: 0,
        mode: SecretMappingMode::Map,
        path: String::from("kv/tas"),
        field: None,
      },
    )
    .await
    .unwrap();
    (env, mapping)
  };

  let warm_secret = secret_provider("tas-secret", &warm).await;
  let cold_secret = secret_provider("tas-secret-cold", &cold).await;
  let warm_key = key_provider("tas-key", &warm).await;
  let cold_key = key_provider("tas-key-cold", &cold).await;
  let warm_fs = filesystem_provider("tas-fs", &warm).await;
  let cold_fs = filesystem_provider("tas-fs-cold", &cold).await;
  let (warm_env, warm_mapping) =
    mapping("tas-mapping", &warm_secret.id).await;
  let (cold_env, cold_mapping) =
    mapping("tas-mapping-cold", &cold_secret.id).await;
  crate::encryption::encryption_keys().remove(&cold.id.0);

  let status_of = |result: mogh_error::Result<()>, what: &str| {
    let Err(err) = result else {
      panic!("{what} must fail");
    };
    let message = format!("{:#}", err.error);
    assert!(message.contains("verification failed"), "{message}");
    (err.status, message)
  };

  // ==== the remote refuses (or can't be reached): 400 ====
  refuse("/v1/auth/token/lookup-self");
  let (status, message) = status_of(
    TestProvider {
      id: warm_secret.id.clone(),
    }
    .resolve(&admin)
    .await
    .map(|_| ()),
    "TestProvider",
  );
  assert_eq!(status, StatusCode::BAD_REQUEST, "{message}");
  assert!(message.contains("permission denied"), "{message}");
  refuse("/v1/kv/data/tas");
  let (status, message) = status_of(
    TestSecretMapping {
      id: warm_mapping.id.clone(),
    }
    .resolve(&admin)
    .await
    .map(|_| ()),
    "TestSecretMapping",
  );
  assert_eq!(status, StatusCode::BAD_REQUEST, "{message}");
  refuse("/v1/auth/token/lookup-self");
  let (status, message) = status_of(
    TestProvider {
      id: warm_key.id.clone(),
    }
    .resolve(&admin)
    .await
    .map(|_| ()),
    "TestProvider",
  );
  assert_eq!(status, StatusCode::BAD_REQUEST, "{message}");
  let (status, message) = status_of(
    TestRepository {
      provider: warm_fs.id.clone(),
      repo: String::from("org/repo"),
    }
    .resolve(&admin)
    .await
    .map(|_| ()),
    "TestRepository",
  );
  assert_eq!(status, StatusCode::BAD_REQUEST, "{message}");

  // ==== the stored credential's key awaits initialization: 409 ====
  for (result, what) in [
    (
      TestProvider {
        id: cold_secret.id.clone(),
      }
      .resolve(&admin)
      .await
      .map(|_| ()),
      "TestProvider",
    ),
    (
      TestSecretMapping {
        id: cold_mapping.id.clone(),
      }
      .resolve(&admin)
      .await
      .map(|_| ()),
      "TestSecretMapping",
    ),
    (
      TestProvider {
        id: cold_key.id.clone(),
      }
      .resolve(&admin)
      .await
      .map(|_| ()),
      "TestProvider",
    ),
    (
      TestRepository {
        provider: cold_fs.id.clone(),
        repo: String::from("org/repo"),
      }
      .resolve(&admin)
      .await
      .map(|_| ()),
      "TestRepository",
    ),
  ] {
    let (status, message) = status_of(result, what);
    assert_eq!(status, StatusCode::CONFLICT, "{what}: {message}");
    assert!(message.contains("tas-cold"), "{what}: {message}");
  }

  // Purged again: the mappings, providers, then the keys.
  for mapping in [warm_mapping, cold_mapping] {
    query::secret_mapping::delete_secret_mapping(mapping.id.0)
      .await
      .unwrap();
  }
  for env in [warm_env, cold_env] {
    purge_env(&env).await;
  }
  for id in [warm_secret.id.0, cold_secret.id.0] {
    for _ in 0..2 {
      query::provider::delete_provider(id.clone()).await.unwrap();
    }
  }
  for id in [warm_key.id.0, cold_key.id.0] {
    for _ in 0..2 {
      query::provider::delete_provider(id.clone()).await.unwrap();
    }
  }
  for id in [warm_fs.id.0, cold_fs.id.0] {
    for _ in 0..2 {
      query::provider::delete_provider(id.clone()).await.unwrap();
    }
  }
  for key in [&warm.id, &cold.id] {
    purge_key(key).await;
  }
}

/// Every batch write answers in request order: the rows the request
/// names as it names them, then what came along unnamed (a restored
/// folder's descendants), whatever order the statements returned
/// them in (database order for the deletes: BatchDeleteNodes alone
/// answered in request order). Each family's rows are created a, b,
/// c and asked for in another order; the archivable ones through
/// both stages, one batch archiving some ids and purging another.
pub(super) async fn batch_answer_order_suite() {
  use cicada_client::entities::{
    checkpoint::CheckpointTarget, node::NodeKind,
    provider::ProviderKind, secret_mapping::SecretMappingMode,
    typeid::ResourceId,
  };

  use crate::db::sql::{id_uuid, new_id};

  // Before the macros, which use `admin` (macro hygiene).
  let admin_client = user_client("bao-admin", true, Vec::new()).await;
  let admin_id = admin_client.as_user().unwrap().id.clone();
  let admin = write_args(admin_client);
  let key = seeded_memory_key("bao-key", 191).await;

  /// c, a, b of three ids.
  fn cab<I: Clone>(ids: &[I]) -> Vec<I> {
    vec![ids[2].clone(), ids[0].clone(), ids[1].clone()]
  }
  /// b, c, a of three ids.
  fn bca<I: Clone>(ids: &[I]) -> Vec<I> {
    vec![ids[1].clone(), ids[2].clone(), ids[0].clone()]
  }
  /// The answer's ids are the request's, in its order.
  macro_rules! assert_order {
    ($rows:expr, $request:expr, $what:expr) => {
      assert_eq!(
        $rows.iter().map(|row| row.id.id_str()).collect::<Vec<_>>(),
        $request.iter().map(|id| id.id_str()).collect::<Vec<_>>(),
        "{}",
        $what
      )
    };
  }
  /// A delete outright: asked c, a, b.
  macro_rules! one_stage {
    ($delete:ident, $ids:expr) => {{
      let ids = $ids;
      let rows =
        $delete { ids: cab(&ids) }.resolve(&admin).await.unwrap();
      assert_order!(rows, cab(&ids), stringify!($delete));
    }};
  }
  /// An archivable family: archived (c, a, b), restored (b, c, a),
  /// a archived alone, then c and b archived with a purged in one
  /// batch (c, a, b), and c and b purged.
  macro_rules! two_stage {
    ($delete:ident, $restore:ident, $ids:expr) => {{
      let ids = $ids;
      let rows =
        $delete { ids: cab(&ids) }.resolve(&admin).await.unwrap();
      assert_order!(rows, cab(&ids), stringify!($delete));
      let rows =
        $restore { ids: bca(&ids) }.resolve(&admin).await.unwrap();
      assert_order!(rows, bca(&ids), stringify!($restore));
      $delete {
        ids: vec![ids[0].clone()],
      }
      .resolve(&admin)
      .await
      .unwrap();
      let rows =
        $delete { ids: cab(&ids) }.resolve(&admin).await.unwrap();
      assert_order!(rows, cab(&ids), stringify!($delete));
      let purge = vec![ids[2].clone(), ids[1].clone()];
      let rows = $delete { ids: purge.clone() }
        .resolve(&admin)
        .await
        .unwrap();
      assert_order!(rows, purge, stringify!($delete));
    }};
  }

  // ==== the archivable families ====
  let env = environment("bao-env").await;
  let mut secrets = Vec::new();
  for name in ["BAO_A", "BAO_B", "BAO_C"] {
    secrets.push(
      query::secret::create_secret_without_data(
        query::secret::CreateSecretQuery {
          name: String::from(name),
          environment: env.clone(),
          description: String::new(),
        },
      )
      .await
      .unwrap()
      .id,
    );
  }
  two_stage!(BatchDeleteSecrets, BatchRestoreSecrets, secrets);
  let mut environments = Vec::new();
  for name in ["bao-env-a", "bao-env-b", "bao-env-c"] {
    environments.push(environment(name).await);
  }
  two_stage!(
    BatchDeleteEnvironments,
    BatchRestoreEnvironments,
    environments
  );
  let mut filesystems = Vec::new();
  for name in ["bao-fs-a", "bao-fs-b", "bao-fs-c"] {
    filesystems.push(filesystem(name).await.id);
  }
  two_stage!(
    BatchDeleteFilesystems,
    BatchRestoreFilesystems,
    filesystems
  );
  let mut keys = Vec::new();
  for name in ["bao-key-a", "bao-key-b", "bao-key-c"] {
    keys.push(disk_key(name).await.id);
  }
  two_stage!(
    BatchDeleteEncryptionKeys,
    BatchRestoreEncryptionKeys,
    keys
  );
  let mut secret_providers = Vec::new();
  for name in ["bao-sp-a", "bao-sp-b", "bao-sp-c"] {
    secret_providers.push(
      query::provider::create_provider(
        query::provider::CreateProviderQuery {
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
        },
      )
      .await
      .unwrap()
      .id,
    );
  }
  two_stage!(
    BatchDeleteProviders,
    BatchRestoreProviders,
    secret_providers
  );
  let mut filesystem_providers = Vec::new();
  for name in ["bao-fp-a", "bao-fp-b", "bao-fp-c"] {
    filesystem_providers.push(
      query::provider::create_provider(
        query::provider::CreateProviderQuery {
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
          id: new_id(),
          name: String::from(name),
          kind: ProviderKind::Git,
          endpoint: String::from("https://git.example.com"),
          credential_id: None,
          poll_interval_secs: 60,
          token_path: Some(String::from("/run/secrets/git-token")),
          encryption_key: None,
          credential: None,
          jwt_path: None,
        },
      )
      .await
      .unwrap()
      .id,
    );
  }
  two_stage!(
    BatchDeleteProviders,
    BatchRestoreProviders,
    filesystem_providers
  );
  let mut key_providers = Vec::new();
  for name in ["bao-kp-a", "bao-kp-b", "bao-kp-c"] {
    key_providers.push(
      query::provider::create_provider(
        query::provider::CreateProviderQuery {
          cache_ttl_secs: 120,
          poll_interval_secs: 300,
          id: new_id(),
          name: String::from(name),
          kind: ProviderKind::Vault,
          endpoint: String::from("https://vault.example.com:8200"),
          auth_endpoint: None,
          kms_id: None,
          credential_id: None,
          token_path: Some(String::from("/run/secrets/vault-token")),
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
        },
      )
      .await
      .unwrap()
      .id,
    );
  }
  two_stage!(
    BatchDeleteProviders,
    BatchRestoreProviders,
    key_providers
  );

  // ==== nodes: a restored folder's descendants come last ====
  let fs = filesystem("bao-nodes").await;
  let folder = node(&fs.id, 1, "folder", NodeKind::Folder).await;
  let child =
    node(&fs.id, folder.inode, "child", NodeKind::File).await;
  let file = node(&fs.id, 1, "file", NodeKind::File).await;
  let named = vec![folder.id.clone(), file.id.clone()];
  BatchDeleteNodes {
    ids: named.clone(),
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  let restored = BatchRestoreNodes {
    ids: named,
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_order!(
    restored,
    [folder.id.clone(), file.id.clone(), child.id.clone()],
    "BatchRestoreNodes"
  );

  // ==== checkpoints (the file's newest, its value, stays) ====
  let mut checkpoints = Vec::new();
  for tag in ["bao-cp-a", "bao-cp-b", "bao-cp-c", "bao-cp-current"] {
    let checkpoint = crate::encryption::encrypt_checkpoint(
      CheckpointTarget::Node(file.id.clone()),
      Some(String::from(tag)),
      None,
      key.id.clone(),
      tag.as_bytes(),
    )
    .await
    .unwrap();
    checkpoints.push(
      query::checkpoint::create_checkpoint_on(
        crate::db::pool(),
        checkpoint,
      )
      .await
      .unwrap()
      .id,
    );
  }
  one_stage!(BatchDeleteCheckpoints, checkpoints[..3].to_vec());

  // ==== the families deleted outright ====
  let mut devices = Vec::new();
  for name in ["bao-device-a", "bao-device-b", "bao-device-c"] {
    devices.push(
      query::device::create_device(CreateDevice {
        name: String::from(name),
        public_keys: vec![test_public_key(&format!("{name}-pk"))],
        enabled: true,
        groups: Vec::new(),
        cidr_whitelist: Vec::new(),
        key_max_age_secs: 0,
        delete_after_disconnect_secs: 0,
      })
      .await
      .unwrap()
      .id,
    );
  }
  let mut recovery_keys = Vec::new();
  for _ in 0..3 {
    recovery_keys.push(
      CreateRecoveryKey {
        device: devices[0].clone(),
        expires: 0,
      }
      .resolve(&admin)
      .await
      .unwrap()
      .created
      .id,
    );
  }
  one_stage!(BatchDeleteRecoveryKeys, recovery_keys);
  one_stage!(BatchDeleteDevices, devices);
  let mut onboarding_keys = Vec::new();
  for name in ["bao-ok-a", "bao-ok-b", "bao-ok-c"] {
    onboarding_keys.push(
      query::onboarding_key::create_onboarding_key(
        query::onboarding_key::CreateOnboardingKeyQuery {
          name: String::from(name),
          public_key: Some(format!("{name}-pk")),
          enabled: true,
          expires_at: None,
          groups: None,
          cidr_whitelist: Vec::new(),
          device_key_max_age_secs: 0,
          device_delete_after_disconnect_secs: 0,
          issuer_id: None,
          rule_id: None,
        },
      )
      .await
      .unwrap()
      .id,
    );
  }
  one_stage!(BatchDeleteOnboardingKeys, onboarding_keys);
  let mut policies = Vec::new();
  for name in ["bao-policy-a", "bao-policy-b", "bao-policy-c"] {
    policies.push(
      query::policy::create_policy(CreatePolicy {
        name: String::from(name),
        enabled: true,
        groups: None,
        roles: None,
        capabilities: None,
        environments: None,
        filesystems: None,
        encryption_keys: None,
        providers: Default::default(),
        managed_groups: Default::default(),
      })
      .await
      .unwrap()
      .id,
    );
  }
  one_stage!(BatchDeletePolicies, policies);
  let mapped = query::provider::create_provider(
    query::provider::CreateProviderQuery {
      kms_id: None,
      certificate_path: None,
      certificate_key_path: None,
      poll_interval_secs: 300,
      id: new_id(),
      name: String::from("bao-mapped"),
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
    },
  )
  .await
  .unwrap();
  let mut mappings = Vec::new();
  for (position, name) in ["bao-map-a", "bao-map-b", "bao-map-c"]
    .into_iter()
    .enumerate()
  {
    mappings.push(
      query::secret_mapping::create_secret_mapping(
        query::secret_mapping::CreateSecretMappingQuery {
          id: new_id(),
          name: String::from(name),
          environment: id_uuid(&env).unwrap(),
          provider: id_uuid(&mapped.id).unwrap(),
          position: position as i64,
          mode: SecretMappingMode::Map,
          path: format!("kv/{name}"),
          field: None,
        },
      )
      .await
      .unwrap()
      .id,
    );
  }
  one_stage!(BatchDeleteSecretMappings, mappings);
  let mut users = Vec::new();
  for name in ["bao-user-a", "bao-user-b", "bao-user-c"] {
    users.push(
      query::user::create_user(CreateUser {
        username: String::from(name),
        password: None,
        avatar: None,
        enabled: true,
        groups: None,
        admin: None,
        cidr_whitelist: None,
      })
      .await
      .unwrap()
      .id,
    );
  }
  one_stage!(BatchDeleteUsers, users);
  let mut api_keys = Vec::new();
  for name in ["a", "b", "c"] {
    api_keys.push(
      query::api_key::create_api_key(
        query::api_key::CreateApiKeyQuery {
          key: format!("K_bao{name}_K"),
          user: admin_id.clone(),
          name: format!("bao-api-key-{name}"),
          secret: String::from("not-a-hash"),
          enabled: true,
          expires_at: None,
          cidr_whitelist: Vec::new(),
        },
      )
      .await
      .unwrap()
      .id,
    );
  }
  one_stage!(BatchDeleteApiKeys, api_keys);
  let mut signing_keys = Vec::new();
  for name in ["a", "b", "c"] {
    signing_keys.push(
      query::signing_key::create_signing_key(
        query::signing_key::CreateSigningKeyQuery {
          user: admin_id.clone(),
          name: format!("bao-signing-key-{name}"),
          public_key: test_public_key(&format!("bao-signing-{name}")),
          enabled: true,
          expires_at: None,
          cidr_whitelist: Vec::new(),
        },
      )
      .await
      .unwrap()
      .id,
    );
  }
  one_stage!(BatchDeleteSigningKeys, signing_keys);

  // Purged again: what the families left.
  for _ in 0..2 {
    query::provider::delete_provider(mapped.id.0.clone())
      .await
      .unwrap();
  }
  purge_fs(&fs.id).await;
  purge_env(&env).await;
  purge_key(&key.id).await;
}
