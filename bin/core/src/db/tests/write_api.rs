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
  crate::encryption::encryption_keys()
    .insert(
      &cold_key.id.0,
      mogh_encryption::Key::from_bytes(&mut [57; 32]),
      Default::default(),
    )
    .unwrap();
  let env = async |name: &str, key: &cicada_client::entities::encryption_key::EncryptionKeyId| {
    query::environment::create_environment(CreateEnvironment { checkpoint_retention: None,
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
    checkpoint_retention: None,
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
      checkpoint_retention: None,
      clear_checkpoint_retention: None,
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

/// A node write asked for an interpolated answer it cannot produce
/// (a placeholder naming a secret the environments do not hold)
/// still succeeds: the write committed, so the answer carries the
/// node without its contents (as for a key awaiting
/// initialization), the change events go out and the audit row
/// records a success. As a failure, devices kept the old contents,
/// and a retry wrote a second checkpoint, or for a create conflicted
/// with the node it had made.
pub(super) async fn interpolated_write_answer_suite() {
  use cicada_client::{
    api::{read::FindNode, ws::ChangeEvent},
    entities::{
      InterpolationMode,
      node::{NodeEntity, NodeKind},
    },
  };

  use crate::{
    api::write::{WriteRequest, dispatch},
    ws::registry,
  };

  let admin = user_client("iwa-admin", true, Vec::new()).await;
  let admin_id =
    crate::db::sql::id_uuid(&admin.as_user().unwrap().id).unwrap();
  let key = seeded_memory_key("iwa-key", 222).await;
  let fs = query::filesystem::create_filesystem(CreateFilesystem {
    interpolation: Some(InterpolationMode::Brackets),
    encryption_key: Some(key.id.clone()),
    ..filesystem_body("iwa-fs")
  })
  .await
  .unwrap();
  let env =
    query::environment::create_environment(CreateEnvironment {
      checkpoint_retention: None,
      parent: None,
      name: String::from("iwa-env"),
      description: String::new(),
      encryption_key: Some(key.id.clone()),
    })
    .await
    .unwrap()
    .id;
  let listener = event_listener("iwa-device", &[&fs.id], &[]).await;
  let write = async |request: WriteRequest| {
    let response = dispatch(
      request,
      admin.clone(),
      TEST_IP,
      None,
      None,
      None,
      None,
    )
    .await?;
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
      .await
      .unwrap();
    Ok::<_, mogh_error::Error>(
      serde_json::from_slice::<NodeEntity>(&body).unwrap(),
    )
  };
  let stored = async |inode: u64| {
    FindNode::with_inode(fs.id.clone(), inode, false, Vec::new())
      .resolve(&read_args(admin.clone()))
      .await
      .unwrap()
      .data
      .unwrap()
  };
  let announced = || {
    registry::lock(&listener.pending_events)
      .drain()
      .contains(&ChangeEvent::FilesystemChanged { id: fs.id.clone() })
  };
  let recorded = async |method: &str, failed: bool| {
    // The rows are recorded on a spawned task: give it the time.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    query::log::list_logs(
      query::log::LogFilters {
        actors: vec![admin_id],
        methods: vec![String::from(method)],
        failed: Some(failed),
        ..Default::default()
      },
      &[],
      Page::ALL,
      Default::default(),
    )
    .await
    .unwrap()
    .len()
  };
  let environments = || vec![String::from("iwa-env")];

  // A create: answered without the contents it cannot interpolate.
  let created = write(WriteRequest::CreateNode(CreateNode {
    filesystem: fs.id.clone(),
    parent: 1,
    name: String::from("iwa.env"),
    kind: NodeKind::File,
    data: Some(String::from("pw=[[IWA_MISSING]]")),
    interpolated: true,
    environments: environments(),
    ..Default::default()
  }))
  .await
  .unwrap();
  assert_eq!(created.name, "iwa.env");
  assert!(created.data.is_none(), "{:?}", created.data);
  assert_eq!(stored(created.inode).await, "pw=[[IWA_MISSING]]");
  assert!(announced(), "the create is announced");
  assert_eq!(recorded("CreateNode", false).await, 1);
  assert_eq!(recorded("CreateNode", true).await, 0);

  // A data write, likewise.
  let updated = write(WriteRequest::UpdateNodeData(UpdateNodeData {
    id: created.id.clone(),
    data: String::from("pw=[[IWA_MISSING]]\nport=[[IWA_PORT]]"),
    checkpoint: None,
    checkpoint_name: None,
    checkpoint_description: None,
    interpolated: true,
    environments: environments(),
  }))
  .await
  .unwrap();
  assert!(updated.data.is_none(), "{:?}", updated.data);
  assert_eq!(
    stored(created.inode).await,
    "pw=[[IWA_MISSING]]\nport=[[IWA_PORT]]"
  );
  assert!(announced(), "the data write is announced");
  assert_eq!(recorded("UpdateNodeData", false).await, 1);
  assert_eq!(recorded("UpdateNodeData", true).await, 0);

  // Once the secrets resolve, the answer interpolates.
  for (name, value) in [("IWA_MISSING", "pw"), ("IWA_PORT", "5432")] {
    CreateSecret {
      checkpoint_retention: None,
      name: String::from(name),
      environment: env.clone(),
      description: String::new(),
      data: Some(String::from(value)),
      checkpoint_name: None,
      checkpoint_description: None,
    }
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap();
  }
  let updated = write(WriteRequest::UpdateNodeData(UpdateNodeData {
    id: created.id.clone(),
    data: String::from("pw=[[IWA_MISSING]]\nport=[[IWA_PORT]]"),
    checkpoint: None,
    checkpoint_name: None,
    checkpoint_description: None,
    interpolated: true,
    environments: environments(),
  }))
  .await
  .unwrap();
  assert_eq!(updated.data.as_deref(), Some("pw=pw\nport=5432"));

  // A delete and a restore answer every node they touched: a file
  // whose contents do not interpolate is listed without them, like
  // the single node answers above (it was left out of the list).
  let write_list = async |request: WriteRequest| {
    let response = dispatch(
      request,
      admin.clone(),
      TEST_IP,
      None,
      None,
      None,
      None,
    )
    .await
    .unwrap();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
      .await
      .unwrap();
    let mut nodes =
      serde_json::from_slice::<Vec<NodeEntity>>(&body).unwrap();
    nodes.sort_by(|a, b| a.name.cmp(&b.name));
    nodes
      .into_iter()
      .map(|node| (node.name, node.data))
      .collect::<Vec<_>>()
  };
  let folder = write(WriteRequest::CreateNode(CreateNode {
    filesystem: fs.id.clone(),
    parent: 1,
    name: String::from("iwa-dir"),
    kind: NodeKind::Folder,
    ..Default::default()
  }))
  .await
  .unwrap();
  for (name, data) in [
    ("gone.env", "pw=[[IWA_GONE]]"),
    ("fine.env", "pw=[[IWA_MISSING]]"),
  ] {
    write(WriteRequest::CreateNode(CreateNode {
      filesystem: fs.id.clone(),
      parent: folder.inode,
      name: String::from(name),
      kind: NodeKind::File,
      data: Some(String::from(data)),
      ..Default::default()
    }))
    .await
    .unwrap();
  }
  let expected = vec![
    (String::from("fine.env"), Some(String::from("pw=pw"))),
    (String::from("gone.env"), None),
    (String::from("iwa-dir"), None),
  ];
  assert_eq!(
    write_list(WriteRequest::DeleteNode(DeleteNode {
      id: folder.id.clone(),
      move_children: None,
      interpolated: true,
      environments: environments(),
    }))
    .await,
    expected
  );
  assert_eq!(
    write_list(WriteRequest::RestoreNode(RestoreNode {
      id: folder.id.clone(),
      interpolated: true,
      environments: environments(),
    }))
    .await,
    expected
  );
  registry::remove(&listener);

  purge_fs(&fs.id).await;
  purge_env(&env).await;
  purge_key(&key.id).await;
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
      checkpoint_retention: None,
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
          checkpoint_retention: None,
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

/// The name snapshot's lookup of devices.
const DEVICE_NAMES: &str = "name FROM devices WHERE id";
/// An audit record.
const RECORDS: &str = "INSERT INTO logs";

/// C1-3: the dispatcher names a batch's targets before the request
/// resolves, so before its gate, in one query per kind of target
/// however many ids the batch names; a batch refused before it
/// changed anything is one audit record, its error saying how many
/// ids the batch named, not one per id. A caller holding no
/// capability at all sends 10,000 ids. A batch that ran keeps one
/// record per resource it names, named from the rows it removed.
pub(super) async fn batch_audit_suite() {
  use cicada_client::entities::{
    device::DeviceId, log::LogOperation,
  };

  use crate::api::write::{WriteRequest, dispatch};

  let mut devices = Vec::new();
  for i in 0..3 {
    let name = format!("bau-device-{i}");
    devices.push(
      query::device::create_device(CreateDevice {
        public_keys: vec![test_public_key(&name)],
        name,
        enabled: true,
        groups: Vec::new(),
        cidr_whitelist: Vec::new(),
        key_max_age_secs: 0,
        delete_after_disconnect_secs: 0,
      })
      .await
      .unwrap(),
    );
  }
  let recased = |id: &DeviceId| {
    DeviceId(format!("dev_{}", id.0["dev_".len()..].to_uppercase()))
  };
  let batch_delete = |ids: Vec<DeviceId>, client: Client| {
    dispatch(
      WriteRequest::BatchDeleteDevices(BatchDeleteDevices { ids }),
      client,
      TEST_IP,
      None,
      None,
      None,
      None,
    )
  };

  // ==== refused ====
  let nobody = user_client("bau-nobody", false, Vec::new()).await;
  let actor =
    crate::db::sql::id_uuid(&nobody.as_user().unwrap().id).unwrap();
  // The three devices and 4,997 ids naming none, each twice.
  let mut ids = devices
    .iter()
    .map(|device| device.id.clone())
    .chain((3..5_000).map(|_| {
      DeviceId::from_u128(crate::db::sql::new_id().as_u128())
    }))
    .collect::<Vec<_>>();
  ids.extend(ids.clone());
  assert_eq!(ids.len(), 10_000);
  let (logs, counts) = statements(&[DEVICE_NAMES, RECORDS], async {
    let err =
      batch_delete(ids.clone(), nobody.clone()).await.unwrap_err();
    assert_eq!(err.status, StatusCode::FORBIDDEN);
    actor_logs(actor, 1).await
  })
  .await;
  assert_eq!(counts, [1, 1], "name lookups, records");
  assert_eq!(logs.len(), 1);
  let log = &logs[0];
  assert_eq!(log.method, "BatchDeleteDevices");
  assert_eq!(log.operation, LogOperation::Delete);
  assert!(log.target.is_none(), "{:?}", log.target);
  assert!(
    log
      .error
      .as_deref()
      .is_some_and(|error| error.starts_with("Batch of 10000 ids: ")),
    "{:?}",
    log.error
  );
  // A refused batch naming one resource (in any spelling) keeps it
  // as the record's target.
  let first = &devices[0];
  batch_delete(
    vec![first.id.clone(), recased(&first.id), first.id.clone()],
    nobody.clone(),
  )
  .await
  .unwrap_err();
  let logs = actor_logs(actor, 2).await;
  let log = logs
    .iter()
    .find(|log| log.target.is_some())
    .expect("the one resource's record");
  let target = log.target.as_ref().unwrap();
  assert_eq!(target.id.as_deref(), Some(first.id.0.as_str()));
  assert_eq!(target.name.as_deref(), Some(first.name.as_str()));
  assert!(
    log
      .error
      .as_deref()
      .is_some_and(|error| error.starts_with("Batch of 3 ids: ")),
    "{:?}",
    log.error
  );
  for device in &devices {
    assert!(
      query::device::find_device(&device.id)
        .await
        .unwrap()
        .is_some()
    );
  }

  // ==== ran ====
  let admin = user_client("bau-admin", true, Vec::new()).await;
  let actor =
    crate::db::sql::id_uuid(&admin.as_user().unwrap().id).unwrap();
  let ids = vec![
    devices[0].id.clone(),
    devices[1].id.clone(),
    devices[0].id.clone(),
    devices[2].id.clone(),
    recased(&devices[1].id),
    recased(&devices[2].id),
  ];
  let (logs, counts) = statements(&[DEVICE_NAMES, RECORDS], async {
    batch_delete(ids, admin.clone()).await.unwrap();
    actor_logs(actor, 3).await
  })
  .await;
  assert_eq!(counts, [1, 3], "name lookups, records");
  let mut named = logs
    .iter()
    .map(|log| {
      assert_eq!(log.method, "BatchDeleteDevices");
      assert_eq!(log.operation, LogOperation::Delete);
      assert_eq!(log.error, None);
      let target = log.target.as_ref().unwrap();
      (
        target.id.clone().unwrap(),
        target.name.clone().unwrap_or_default(),
      )
    })
    .collect::<Vec<_>>();
  named.sort();
  let mut expected = devices
    .iter()
    .map(|device| (device.id.0.clone(), device.name.clone()))
    .collect::<Vec<_>>();
  expected.sort();
  assert_eq!(named, expected);
  for device in &devices {
    assert!(
      query::device::find_device(&device.id)
        .await
        .unwrap()
        .is_none()
    );
  }

  // ==== the record task of a batch that ran ====
  // Which deletes archived, and the environment of each secret, are
  // read in one query per kind however many ids the batch names.
  let key = seeded_memory_key("bau-key", 241).await;
  let environment = query::environment::create_environment(
    cicada_client::api::write::CreateEnvironment {
      checkpoint_retention: None,
      parent: None,
      name: String::from("bau-env"),
      description: String::new(),
      encryption_key: Some(key.id.clone()),
    },
  )
  .await
  .unwrap();
  let admin_args = write_args(admin.clone());
  let mut secrets = Vec::new();
  for i in 0..5 {
    secrets.push(
      CreateSecret {
        checkpoint_retention: None,
        name: format!("BAU_{i}"),
        environment: environment.id.clone(),
        description: String::new(),
        data: Some(String::from("value")),
        checkpoint_name: None,
        checkpoint_description: None,
      }
      .resolve(&admin_args)
      .await
      .unwrap()
      .id,
    );
  }
  let (logs, counts) = statements(
    &[ARCHIVED_ONE, ARCHIVED_BATCH, ENVIRONMENT_NAMES, RECORDS],
    async {
      dispatch(
        WriteRequest::BatchDeleteSecrets(BatchDeleteSecrets {
          ids: secrets.clone(),
        }),
        admin.clone(),
        TEST_IP,
        None,
        None,
        None,
        None,
      )
      .await
      .unwrap();
      actor_logs(actor, 8).await
    },
  )
  .await;
  assert_eq!(
    counts,
    [0, 1, 1, 5],
    "archived per id, archived per batch, environment names, records"
  );
  let records = logs
    .iter()
    .filter(|log| log.method == "BatchDeleteSecrets")
    .collect::<Vec<_>>();
  assert_eq!(records.len(), 5);
  for log in records {
    // The first delete archived them.
    assert_eq!(log.operation, LogOperation::Archive);
    let target = log.target.as_ref().unwrap();
    assert_eq!(
      target
        .environments
        .iter()
        .map(|environment| environment.name.as_str())
        .collect::<Vec<_>>(),
      ["bau-env"]
    );
  }

  // ==== partly permitted ====
  // The batch rule leaves out the ids the client may not act on and
  // answers with the rest. The records follow what the batch did:
  // one per resource it acted on, and ONE refused record for those
  // it left as they were (no record of a write that did not happen).
  partly_permitted_batch_audit(&key, &environment).await;

  purge_env(&environment.id).await;
  purge_key(&key.id).await;
}

/// The left out half of a batch: secrets (delete), nodes (delete and
/// restore) and encryption keys (restore), each named with one id
/// the client may act on and one it may not; and a batch whose ids
/// are all left out, and one whose ids are all acted on.
async fn partly_permitted_batch_audit(
  key: &cicada_client::entities::encryption_key::EncryptionKeyRecord,
  team_env: &cicada_client::entities::environment::EnvironmentRecord,
) {
  use cicada_client::entities::{
    log::{LogOperation, LogRecord},
    secret::SecretId,
  };

  use crate::api::write::{WriteRequest, dispatch};

  let admin = user_client("bau-left-admin", true, Vec::new()).await;
  let admin_args = write_args(admin.clone());
  let other_env = query::environment::create_environment(
    cicada_client::api::write::CreateEnvironment {
      checkpoint_retention: None,
      parent: None,
      name: String::from("bau-other-env"),
      description: String::new(),
      encryption_key: Some(key.id.clone()),
    },
  )
  .await
  .unwrap();
  let team_fs = keyed_filesystem("bau-team-fs", &key.id).await;
  let other_fs = keyed_filesystem("bau-other-fs", &key.id).await;
  let k1 = query::encryption_key::create_encryption_key(
    disk_key_query("bau-left-k1"),
  )
  .await
  .unwrap();
  let k2 = query::encryption_key::create_encryption_key(
    disk_key_query("bau-left-k2"),
  )
  .await
  .unwrap();
  let mut policies = Vec::new();
  for (name, roles, environments, filesystems, keys) in [
    (
      "bau-team",
      vec![String::from("writer")],
      scope(Some(vec![team_env.id.clone()])),
      scope(Some(vec![team_fs.id.clone()])),
      None,
    ),
    (
      "bau-keys",
      vec![String::from("key-manager")],
      None,
      None,
      scope(Some(vec![k1.id.clone()])),
    ),
  ] {
    let policy = query::policy::create_policy(CreatePolicy {
      name: String::from(name),
      enabled: true,
      groups: Some(vec![String::from(name)]),
      roles: Some(roles),
      capabilities: None,
      environments,
      filesystems,
      encryption_keys: keys,
      providers: None,
      managed_groups: None,
    })
    .await
    .unwrap();
    policies.push(policy.id);
  }
  let team = user_client(
    "bau-team-writer",
    false,
    vec![String::from("bau-team")],
  )
  .await;
  let keys = user_client(
    "bau-key-manager",
    false,
    vec![String::from("bau-keys")],
  )
  .await;
  let actor = |client: &Client| {
    crate::db::sql::id_uuid(&client.as_user().unwrap().id).unwrap()
  };
  let send = async |request: WriteRequest, client: &Client| {
    dispatch(request, client.clone(), TEST_IP, None, None, None, None)
      .await
      .unwrap()
  };
  // The actor's records of `method`, once `count` landed, and no
  // more a moment later (each record lands on a task of its own).
  let records = async |client: &Client,
                       method: &str,
                       count: usize|
         -> Vec<LogRecord> {
    let actor = actor(client);
    let of_method = async || {
      actor_logs(actor, 0)
        .await
        .into_iter()
        .filter(|log| log.method == method)
        .collect::<Vec<_>>()
    };
    for _ in 0..250 {
      if of_method().await.len() >= count {
        break;
      }
      tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let logs = of_method().await;
    assert_eq!(logs.len(), count, "{method}: {logs:#?}");
    logs
  };
  let target_id = |log: &LogRecord| {
    log.target.as_ref().and_then(|target| target.id.clone())
  };
  // The one refused record of a batch's left out resources: their
  // count, why, and the one resource when one was left out.
  let left_out = |logs: &[LogRecord],
                  ids: usize,
                  named: usize,
                  left: usize,
                  target: Option<&str>| {
    let refused = logs
      .iter()
      .filter(|log| log.error.is_some())
      .collect::<Vec<_>>();
    assert_eq!(refused.len(), 1, "{logs:#?}");
    let noun = if ids == 1 { "id" } else { "ids" };
    assert_eq!(
      refused[0].error.as_deref(),
      Some(
        format!(
          "Batch of {ids} {noun}: {left} of the {named} resources it \
          names left out unchanged: the client may not act on them"
        )
        .as_str()
      )
    );
    assert_eq!(target_id(refused[0]).as_deref(), target);
  };
  let acted = |logs: &[LogRecord]| {
    let mut acted = logs
      .iter()
      .filter(|log| log.error.is_none())
      .map(|log| target_id(log).unwrap())
      .collect::<Vec<_>>();
    acted.sort();
    acted
  };

  // ==== secrets: delete ====
  let secret = async |name: &str, environment: &EnvironmentId| {
    CreateSecret {
      checkpoint_retention: None,
      name: String::from(name),
      environment: environment.clone(),
      description: String::new(),
      data: Some(String::from("value")),
      checkpoint_name: None,
      checkpoint_description: None,
    }
    .resolve(&admin_args)
    .await
    .unwrap()
    .id
  };
  let team_secret = secret("BAU_TEAM", &team_env.id).await;
  let team_secret_2 = secret("BAU_TEAM_2", &team_env.id).await;
  let other_secret = secret("BAU_OTHER", &other_env.id).await;
  let delete_secrets = |ids: Vec<SecretId>| {
    WriteRequest::BatchDeleteSecrets(BatchDeleteSecrets { ids })
  };
  let deleted = send(
    delete_secrets(vec![team_secret.clone(), other_secret.clone()]),
    &team,
  )
  .await;
  assert_eq!(deleted.status(), axum::http::StatusCode::OK);
  let logs = records(&team, "BatchDeleteSecrets", 2).await;
  assert_eq!(acted(&logs), std::slice::from_ref(&team_secret.0));
  assert!(logs.iter().any(|log| {
    log.error.is_none() && log.operation == LogOperation::Archive
  }));
  left_out(&logs, 2, 2, 1, Some(&other_secret.0));
  assert!(
    query::secret::get_secret(&other_secret.0)
      .await
      .unwrap()
      .archived
      .is_none(),
    "left as it was"
  );
  // Every id acted on: its record alone, no refused one.
  send(delete_secrets(vec![team_secret_2.clone()]), &team).await;
  let logs = records(&team, "BatchDeleteSecrets", 3).await;
  assert_eq!(acted(&logs), {
    let mut acted =
      vec![team_secret.0.clone(), team_secret_2.0.clone()];
    acted.sort();
    acted
  });
  assert_eq!(
    logs.iter().filter(|log| log.error.is_some()).count(),
    1
  );
  // Every id left out (the capability held elsewhere, so no 403):
  // one refused record, where each id named had a record of its
  // own, with no error, before.
  send(delete_secrets(vec![other_secret.clone()]), &team).await;
  let logs = records(&team, "BatchDeleteSecrets", 4).await;
  let refused = logs
    .iter()
    .filter(|log| log.error.is_some())
    .collect::<Vec<_>>();
  assert_eq!(refused.len(), 2);
  assert!(refused.iter().any(|log| {
    log.error.as_deref()
      == Some(
        "Batch of 1 id: 1 of the 1 resources it names left out \
        unchanged: the client may not act on them",
      )
  }));
  assert_eq!(acted(&logs).len(), 2);

  // ==== nodes: delete, then restore ====
  let team_file =
    node(&team_fs.id, 1, "bau-team.txt", NodeKind::File)
      .await
      .id;
  let other_file =
    node(&other_fs.id, 1, "bau-other.txt", NodeKind::File)
      .await
      .id;
  send(
    WriteRequest::BatchDeleteNodes(BatchDeleteNodes {
      ids: vec![team_file.clone(), other_file.clone()],
      interpolated: false,
      environments: Vec::new(),
    }),
    &team,
  )
  .await;
  let logs = records(&team, "BatchDeleteNodes", 2).await;
  assert_eq!(acted(&logs), std::slice::from_ref(&team_file.0));
  left_out(&logs, 2, 2, 1, Some(&other_file.0));
  // The other file archived by an admin: the team restores both.
  query::node::batch_delete_nodes(vec![(
    other_file.clone(),
    other_fs.id.clone(),
  )])
  .await
  .unwrap();
  send(
    WriteRequest::BatchRestoreNodes(BatchRestoreNodes {
      ids: vec![other_file.clone(), team_file.clone()],
      interpolated: false,
      environments: Vec::new(),
    }),
    &team,
  )
  .await;
  let logs = records(&team, "BatchRestoreNodes", 2).await;
  assert_eq!(acted(&logs), std::slice::from_ref(&team_file.0));
  left_out(&logs, 2, 2, 1, Some(&other_file.0));
  assert!(
    query::node::get_node_list_item(other_file.clone())
      .await
      .unwrap()
      .archived
      .is_some(),
    "left archived"
  );

  // ==== encryption keys: restore ====
  for key in [&k1, &k2] {
    query::encryption_key::delete_encryption_key(key.id.0.clone())
      .await
      .unwrap();
  }
  send(
    WriteRequest::BatchRestoreEncryptionKeys(
      BatchRestoreEncryptionKeys {
        ids: vec![k1.id.clone(), k2.id.clone()],
      },
    ),
    &keys,
  )
  .await;
  let logs = records(&keys, "BatchRestoreEncryptionKeys", 2).await;
  assert_eq!(acted(&logs), std::slice::from_ref(&k1.id.0));
  left_out(&logs, 2, 2, 1, Some(&k2.id.0));

  // Cleanup: the fixtures, and the records (other suites count
  // records by method).
  query::encryption_key::delete_encryption_key(k2.id.0.clone())
    .await
    .unwrap();
  purge_key(&k1.id).await;
  purge_fs(&team_fs.id).await;
  purge_fs(&other_fs.id).await;
  purge_env(&other_env.id).await;
  for client in [&team, &keys] {
    sqlx::query("DELETE FROM logs WHERE actor_id = $1")
      .bind(actor(client))
      .execute(crate::db::pool())
      .await
      .unwrap();
  }
  for policy in policies {
    query::policy::delete_policy(policy).await.unwrap();
  }
}

/// The archived state lookup of a Delete record's target, one id.
const ARCHIVED_ONE: &str = "SELECT archived IS NOT NULL FROM";
/// The archived state lookup of a Delete record's targets, a batch.
const ARCHIVED_BATCH: &str =
  "SELECT id FROM secrets WHERE id = ANY($1) AND archived";
/// The environment name snapshot of the records.
const ENVIRONMENT_NAMES: &str = "path FROM environments WHERE id";

/// The provider lookups of the change events.
const PROVIDER_LOOKUPS: &str = "FROM providers WHERE id";
/// The change events' lookup of the provider kinds.
const PROVIDER_KINDS: &str = "kind FROM providers";

/// The change events of the provider writes, computed before the
/// write resolves (so before its gate) whenever a device is
/// connected, look the providers' kinds up in one query over the
/// distinct ids, however many a batch names (one lookup per id,
/// one after the other, before). The events stay as they were:
/// none for providers serving no secrets, the coarse one when one
/// does or an id names no provider.
pub(super) async fn provider_events_suite() {
  use cicada_client::{
    api::ws::ChangeEvent,
    entities::provider::{ProviderId, ProviderKind},
  };

  use crate::api::write::{WriteRequest, dispatch};

  let provider = async |name: &str, kind: ProviderKind| {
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
        credential_id: None,
        id: crate::db::sql::new_id(),
        name: String::from(name),
        kind,
        endpoint: String::from("https://pev.example.com"),
        poll_interval_secs: 60,
        token_path: Some(String::from("/run/secrets/pev-token")),
        encryption_key: None,
        credential: None,
        jwt_path: None,
      },
    )
    .await
    .unwrap()
    .id
  };
  let mut git = Vec::new();
  for i in 0..3 {
    git.push(
      provider(&format!("pev-git-{i}"), ProviderKind::Git).await,
    );
  }
  let vault = provider("pev-vault", ProviderKind::Vault).await;
  let batch = |ids: Vec<ProviderId>| {
    WriteRequest::BatchDeleteProviders(BatchDeleteProviders { ids })
  };
  let coarse =
    vec![ChangeEvent::EnvironmentsChanged { ids: Vec::new() }];

  // The events, from one lookup each.
  let many =
    git.iter().cycle().take(3_000).cloned().collect::<Vec<_>>();
  for (what, request, events) in [
    (
      "git providers, each named a thousand times",
      batch(many.clone()),
      Vec::new(),
    ),
    (
      "a secret provider among them",
      batch(vec![git[0].clone(), vault.clone(), git[1].clone()]),
      coarse.clone(),
    ),
    (
      "an id of no provider",
      batch(vec![git[0].clone(), ProviderId::from_u128(0xfeed)]),
      coarse.clone(),
    ),
    (
      "one git provider",
      WriteRequest::DeleteProvider(DeleteProvider {
        id: git[2].clone(),
      }),
      Vec::new(),
    ),
  ] {
    let (computed, counts) =
      statements(&[PROVIDER_KINDS], request.change_events()).await;
    assert_eq!(computed, events, "{what}");
    assert_eq!(counts, [1], "{what}");
  }

  // A refused batch of many ids with a device connected: the events,
  // computed before the gate, take one lookup, and the audit's name
  // snapshot another, however many ids it names.
  let watcher = connected_device("pev-watcher", &[]).await;
  let nobody = user_client("pev-nobody", false, Vec::new()).await;
  let (result, counts) = statements(&[PROVIDER_LOOKUPS], async {
    dispatch(batch(many), nobody, TEST_IP, None, None, None, None)
      .await
  })
  .await;
  assert_eq!(result.unwrap_err().status, StatusCode::FORBIDDEN);
  assert_eq!(counts, [2], "kinds, names");
  crate::ws::registry::remove(&watcher);
  query::device::delete_device(watcher.device.id.0.clone())
    .await
    .unwrap();
  for id in git.iter().chain([&vault]) {
    query::provider::batch_delete_providers(vec![id.clone()])
      .await
      .unwrap();
    query::provider::batch_delete_providers(vec![id.clone()])
      .await
      .unwrap();
  }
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
          checkpoint_retention: None,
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
        &mut crate::db::pool().acquire().await.unwrap(),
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
          post_quantum: None,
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
          post_quantum: None,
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

/// A span field: the span's name, the field's and its value.
type SpanField = (&'static str, String, String);

/// The fields of the spans opened while set as this thread's default
/// subscriber (see [span_fields]).
struct SpanFields(std::sync::Arc<std::sync::Mutex<Vec<SpanField>>>);

impl tracing::Subscriber for SpanFields {
  fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
    metadata.is_span()
  }
  fn new_span(
    &self,
    attributes: &tracing::span::Attributes<'_>,
  ) -> tracing::span::Id {
    struct Fields<'a>(&'static str, &'a mut Vec<SpanField>);
    impl tracing::field::Visit for Fields<'_> {
      fn record_debug(
        &mut self,
        field: &tracing::field::Field,
        value: &dyn std::fmt::Debug,
      ) {
        self.1.push((
          self.0,
          field.name().into(),
          format!("{value:?}"),
        ));
      }
    }
    let mut fields = self.0.lock().unwrap();
    attributes
      .record(&mut Fields(attributes.metadata().name(), &mut fields));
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
  fn event(&self, _: &tracing::Event<'_>) {}
  fn enter(&self, _: &tracing::span::Id) {}
  fn exit(&self, _: &tracing::span::Id) {}
}

/// The fields the spans `f` opens record, see [SpanFields].
async fn span_fields(f: impl Future) -> Vec<SpanField> {
  let fields = std::sync::Arc::default();
  let guard = tracing::subscriber::set_default(SpanFields(
    std::sync::Arc::clone(&fields),
  ));
  f.await;
  drop(guard);
  std::mem::take(&mut fields.lock().unwrap())
}

/// C4a-also-2: a handler span records what the client chose (an id,
/// a batch of them, a name, a list) bounded: a 2 MiB junk id makes a
/// field of under a hundred bytes, not a 2 MiB one in every log line
/// and trace export of the request.
pub(super) async fn span_bounds_suite() {
  use cicada_client::entities::{
    encryption_key::EncryptionKeyId, environment::EnvironmentId,
  };
  let admin =
    write_args(user_client("spb-admin", true, Vec::new()).await);
  let junk = "x".repeat(2 * 1024 * 1024);
  let shown = format!("{}… (2097152 bytes)", "x".repeat(64));
  let fields = span_fields(async {
    // Refused (onto itself, ids that do not exist): only the spans
    // matter here.
    let _ = RotateEncryptionKey {
      from: EncryptionKeyId(junk.clone()),
      to: EncryptionKeyId(junk.clone()),
    }
    .resolve(&admin)
    .await;
    let _ = BatchDeleteEnvironments {
      ids: vec![
        EnvironmentId(junk.clone()),
        EnvironmentId(junk.clone()),
      ],
    }
    .resolve(&admin)
    .await;
    let _ = AssignUserGroups {
      user: junk.clone(),
      add: vec![junk.clone()],
      remove: Vec::new(),
    }
    .resolve(&admin)
    .await;
  })
  .await;
  let field = |span: &str, name: &str| {
    fields
      .iter()
      .find(|(s, n, _)| *s == span && n == name)
      .map(|(_, _, value)| value.as_str())
      .unwrap_or_else(|| panic!("no {span} span field {name}"))
  };
  // Strings are recorded as `str`, shown quoted by `{:?}` here.
  let quoted = format!("{shown:?}");
  assert_eq!(field("RotateEncryptionKey", "from"), quoted);
  assert_eq!(field("RotateEncryptionKey", "to"), quoted);
  assert_eq!(
    field("BatchDeleteEnvironments", "ids"),
    format!("{:?}", format!("{}… (4194305 bytes)", "x".repeat(64)))
  );
  assert_eq!(field("AssignUserGroups", "user"), quoted);
  // A list keeps its debug form, cut the same way.
  assert_eq!(
    field("AssignUserGroups", "add"),
    format!("[\"{}… (2097156 bytes)", "x".repeat(62))
  );
  for (span, name, value) in &fields {
    assert!(value.len() < 200, "{span} records {name} unbounded");
  }
}
