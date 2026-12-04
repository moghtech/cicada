use super::*;

/// [crate::ws::session_stands], the predicate the websocket's
/// periodic recheck cancels live sessions on: the session stands
/// only while every input it was admitted with still holds. Pure
/// (no database), so it is a plain test rather than a suite —
/// it sits here with the rest of the ws coverage.
#[test]
fn ws_session_stands() {
  use std::net::{IpAddr, Ipv4Addr};

  use cicada_client::{
    api::ws::KICK_KEY_REMOVED,
    entities::device::{DeviceId, DevicePublicKey, DeviceRecord},
  };

  use crate::ws::session_still_valid;

  let now = chrono::Utc::now();
  fn key(public_key: &str) -> DevicePublicKey {
    DevicePublicKey {
      public_key: String::from(public_key),
      post_quantum: None,
      created_at: chrono::Utc::now(),
      expires_at: None,
    }
  }
  let session_key = "ws-session-device-pk";
  let session = DeviceRecord {
    id: DeviceId::from_u128(1),
    name: String::from("ws-session-device"),
    public_keys: vec![key(session_key)],
    enabled: true,
    groups: vec![String::from("ws-session-group")],
    connected: true,
    periphery_version: None,
    agent: None,
    mounts: Vec::new(),
    last_seen_at: None,
    cidr_whitelist: Vec::new(),
    created_at: now,
    updated_at: now,
    key_max_age_secs: 0,
    delete_after_disconnect_secs: 0,
  };
  // How a dual-stack socket reports TEST_IP.
  let mapped =
    IpAddr::V6(Ipv4Addr::new(10, 1, 2, 3).to_ipv6_mapped());

  // Nothing changed: the session stands, from the connection's ip
  // in either spelling (the empty whitelist allows every ip).
  for ip in [TEST_IP, mapped] {
    assert_eq!(
      session_still_valid(&session, &session, session_key, None, ip),
      Ok(())
    );
  }

  let changed = |change: fn(&mut DeviceRecord)| {
    let mut fresh = session.clone();
    change(&mut fresh);
    fresh
  };
  for (fresh, reason) in [
    (changed(|d| d.enabled = false), "device disabled"),
    // The key the session was signed with is gone (a rotation
    // retired it, or an admin replaced it): the reconnect signs
    // with a current key.
    (
      changed(|d| d.public_keys = vec![key("ws-session-new-pk")]),
      KICK_KEY_REMOVED,
    ),
    // The dispatch resolves permissions from the connect-time
    // groups, so this must re-authenticate, not just re-resolve
    // the event interest.
    (
      changed(|d| d.groups = vec![String::from("ws-session-other")]),
      "device groups changed",
    ),
    (
      changed(|d| {
        d.cidr_whitelist = vec![String::from("192.168.0.0/16")]
      }),
      "device outside its ip whitelist",
    ),
    // The session's key aged out (the periodic recheck ends it;
    // the reconnect is refused until the device recovers).
    (
      changed(|d| {
        d.public_keys[0].expires_at =
          Some(chrono::Utc::now() - chrono::TimeDelta::seconds(1))
      }),
      "device public key expired",
    ),
  ] {
    assert_eq!(
      session_still_valid(
        &fresh,
        &session,
        session_key,
        None,
        TEST_IP
      ),
      Err(reason)
    );
  }

  // A key expiring later changes nothing yet.
  let expiring = changed(|d| {
    d.public_keys[0].expires_at =
      Some(chrono::Utc::now() + chrono::TimeDelta::hours(1))
  });
  assert_eq!(
    session_still_valid(
      &expiring,
      &session,
      session_key,
      None,
      TEST_IP
    ),
    Ok(())
  );

  // A key added beside the session's (the first step of a
  // rotation) changes nothing for the session.
  let added =
    changed(|d| d.public_keys.push(key("ws-session-new-pk")));
  assert_eq!(
    session_still_valid(&added, &session, session_key, None, TEST_IP),
    Ok(())
  );

  // A whitelist the connection's ip is inside keeps it, IPv4
  // mapped connections included.
  let narrowed =
    changed(|d| d.cidr_whitelist = vec![String::from("10.1.2.0/24")]);
  for ip in [TEST_IP, mapped] {
    assert_eq!(
      session_still_valid(&narrowed, &session, session_key, None, ip),
      Ok(())
    );
  }

  // The post-quantum key: the session stands while the key's own
  // fingerprint (as it is now) takes what it was signed with.
  use crate::auth::post_quantum::{
    KICK_OTHER_POST_QUANTUM_KEY, KICK_POST_QUANTUM_REQUIRED,
    TEST_POLICY,
  };
  use mogh_auth_client::config::PostQuantumSignatures::{
    Enrolled, Optional, Required,
  };
  let enrolled = |fingerprint: &str| {
    let mut fresh = session.clone();
    fresh.public_keys[0].post_quantum = Some(fingerprint.to_string());
    fresh
  };
  for (policy, fresh, proved, expected) in [
    // Enrolled with the key the session was signed with.
    (Enrolled, enrolled("FP"), Some("FP"), Ok(())),
    (Required, enrolled("FP"), Some("FP"), Ok(())),
    // A session signed with both keys before the key was enrolled
    // (the enrollment lands after the admission).
    (Enrolled, session.clone(), Some("FP"), Ok(())),
    (Optional, session.clone(), None, Ok(())),
    (Enrolled, session.clone(), None, Ok(())),
    // Enrolled since by a request signed with another post-quantum
    // key: whichever holds the key, the session ends.
    (
      Enrolled,
      enrolled("OTHER"),
      Some("FP"),
      Err(KICK_OTHER_POST_QUANTUM_KEY),
    ),
    (
      Optional,
      enrolled("OTHER"),
      Some("FP"),
      Err(KICK_OTHER_POST_QUANTUM_KEY),
    ),
    // An Ed25519 session of a key enrolled since: no longer taken,
    // unless Core takes the Ed25519 signature alone.
    (
      Enrolled,
      enrolled("FP"),
      None,
      Err(KICK_POST_QUANTUM_REQUIRED),
    ),
    (Optional, enrolled("FP"), None, Ok(())),
    // Only enrolled keys taken.
    (
      Required,
      session.clone(),
      Some("FP"),
      Err(KICK_POST_QUANTUM_REQUIRED),
    ),
    (
      Required,
      session.clone(),
      None,
      Err(KICK_POST_QUANTUM_REQUIRED),
    ),
  ] {
    assert_eq!(
      TEST_POLICY.sync_scope(policy, || session_still_valid(
        &fresh,
        &session,
        session_key,
        proved,
        TEST_IP
      )),
      expected,
      "{policy:?} {proved:?} {:?}",
      fresh.public_keys[0].post_quantum
    );
  }
}

/// The device websocket's event interest
/// ([crate::ws::resolve_interest]): the declared mounts intersect
/// with the device's policies — an unpermitted or unknown
/// filesystem reference subscribes to nothing, an environment
/// reference that does not resolve turns on the wildcard (match
/// any permitted environment, so a later creation is not missed),
/// `all_filesystems` / `all_environments` policies subscribe to
/// every declared filesystem and environment (with no permitted
/// set for the wildcard to narrow), a disabled policy grants
/// nothing, and an onboarding key (which has no policies) gets
/// the empty interest.
pub(super) async fn ws_interest_suite() {
  use std::collections::HashSet;

  use cicada_client::api::{
    write::CreateDevice,
    ws::{MountInfo, MountKind},
  };

  use crate::{auth::middleware::Client, ws::resolve_interest};

  let device_record = query::device::create_device(CreateDevice {
    name: String::from("ws-interest-device"),
    public_keys: vec![test_public_key("ws-interest-device-pk")],
    enabled: true,
    groups: vec![String::from("ws-interest-group")],
    cidr_whitelist: Vec::new(),
    key_max_age_secs: 0,
    delete_after_disconnect_secs: 0,
  })
  .await
  .unwrap();
  let device = Client::Device(device_record.clone());
  let fs_a = filesystem("ws-interest-fs-a").await;
  let fs_b = filesystem("ws-interest-fs-b").await;
  let env_a = environment("ws-interest-env-a").await;
  let env_b = environment("ws-interest-env-b").await;
  let policy = query::policy::create_policy(CreatePolicy {
    name: String::from("ws-interest-policy"),
    enabled: true,
    groups: Some(vec![String::from("ws-interest-group")]),
    roles: None,
    capabilities: Some(vec![
      Capability::SecretRead,
      Capability::FileRead,
    ]),
    environments: scope(Some(vec![env_a.clone()])),
    filesystems: scope(Some(vec![fs_a.id.clone()])),
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();

  // Mounts reference filesystems / environments by id or name,
  // exactly as periphery declares them in its Hello.
  let mount = |filesystem: &str, environments: &[&str]| MountInfo {
    filesystem: Some(String::from(filesystem)),
    environments: environments
      .iter()
      .map(|e| e.to_string())
      .collect(),
    kind: MountKind::Tmpfs,
    mountpoint: format!("/run/cicada/{filesystem}"),
    rw: false,
  };
  let mounts = vec![
    mount(&fs_a.id.0, &["ws-interest-env-a", "ws-interest-no-such"]),
    mount("ws-interest-fs-b", &["ws-interest-env-b"]),
  ];
  let set = |ids: &[&str]| {
    ids.iter().map(|id| id.to_string()).collect::<HashSet<_>>()
  };

  // Only the granted filesystem subscribes (fs_b is declared but
  // not permitted), only the granted environment (env_b is
  // mounted but not permitted), the unresolvable environment name
  // sets the wildcard, and the permitted set is every granted
  // environment (mounted or not).
  let interest = resolve_interest(&device, &mounts).await;
  assert_eq!(interest.filesystems, set(&[&fs_a.id.0]));
  assert_eq!(interest.environments, set(&[&env_a.0]));
  assert!(interest.env_wildcard);
  assert_eq!(interest.permitted_environments, Some(set(&[&env_a.0])));

  // Every reference resolving and permitted: no wildcard.
  let interest = resolve_interest(
    &device,
    &[mount(&fs_a.id.0, &["ws-interest-env-a"])],
  )
  .await;
  assert!(!interest.env_wildcard);
  assert_eq!(interest.environments, set(&[&env_a.0]));

  // Widening the policy widens the interest on re-resolution:
  // `["*"]` scopes subscribe the same mounts to both filesystems
  // and both environments, and the permitted set becomes None —
  // the wildcard then matches any environment.
  let set_all = |enabled: Option<bool>, all: Option<bool>| {
    let (environments, filesystems) = match all {
      Some(true) => (scope_all(), scope_all()),
      Some(false) => (
        scope(Some(vec![env_a.clone()])),
        scope(Some(vec![fs_a.id.clone()])),
      ),
      None => (None, None),
    };
    query::policy::update_policy(UpdatePolicy {
      id: policy.id.clone(),
      name: None,
      enabled,
      groups: None,
      roles: None,
      capabilities: None,
      environments,
      filesystems,
      encryption_keys: None,
      providers: Default::default(),
      managed_groups: Default::default(),
    })
  };
  set_all(None, Some(true)).await.unwrap();
  let interest = resolve_interest(&device, &mounts).await;
  assert_eq!(interest.filesystems, set(&[&fs_a.id.0, &fs_b.id.0]));
  assert_eq!(interest.environments, set(&[&env_a.0, &env_b.0]));
  assert!(interest.env_wildcard);
  assert_eq!(interest.permitted_environments, None);
  // Back to the lists.
  set_all(None, Some(false)).await.unwrap();
  let interest = resolve_interest(&device, &mounts).await;
  assert_eq!(interest.filesystems, set(&[&fs_a.id.0]));
  assert_eq!(interest.environments, set(&[&env_a.0]));
  assert_eq!(interest.permitted_environments, Some(set(&[&env_a.0])));

  // A disabled policy grants nothing: the interest collapses to
  // the wildcard flag alone (the name still fails to resolve),
  // with an empty permitted set for it to match against.
  set_all(Some(false), None).await.unwrap();
  let interest = resolve_interest(&device, &mounts).await;
  assert!(interest.filesystems.is_empty());
  assert!(interest.environments.is_empty());
  assert_eq!(interest.permitted_environments, Some(HashSet::new()));
  assert!(interest.env_wildcard);

  // The environment tree: a mount of a child subscribes to its
  // ancestors too (their changes change its contents), while a
  // mount of the parent alone does not reach the child. Grants
  // flow up: the child's grant alone covers the ancestors'
  // changes (a device granted only its leaf still wakes when a
  // parent's secret changes).
  set_all(Some(true), None).await.unwrap();
  let child =
    query::environment::create_environment(CreateEnvironment {
      checkpoint_retention: None,
      parent: Some(env_a.clone()),
      name: String::from("child"),
      description: String::new(),
      encryption_key: None,
    })
    .await
    .unwrap();
  query::policy::update_policy(UpdatePolicy {
    id: policy.id.clone(),
    name: None,
    enabled: None,
    groups: None,
    roles: None,
    capabilities: None,
    environments: scope(Some(vec![child.id.clone()])),
    filesystems: None,
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  let interest = resolve_interest(
    &device,
    &[mount(&fs_a.id.0, &["ws-interest-env-a/child"])],
  )
  .await;
  assert_eq!(
    interest.permitted_environments,
    Some(set(&[&child.id.0]))
  );
  assert_eq!(interest.environments, set(&[&env_a.0, &child.id.0]));
  assert!(interest.matches(
    &cicada_client::api::ws::ChangeEvent::EnvironmentsChanged {
      ids: vec![env_a.clone()]
    }
  ));
  // ...never down: a mount of the parent under the child's grant
  // subscribes to nothing.
  let interest = resolve_interest(
    &device,
    &[mount(&fs_a.id.0, &["ws-interest-env-a"])],
  )
  .await;
  assert!(interest.environments.is_empty());
  query::policy::update_policy(UpdatePolicy {
    id: policy.id.clone(),
    name: None,
    enabled: None,
    groups: None,
    roles: None,
    capabilities: None,
    environments: scope(Some(vec![env_a.clone(), child.id.clone()])),
    filesystems: None,
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  let interest = resolve_interest(
    &device,
    &[mount(&fs_a.id.0, &["ws-interest-env-a/child"])],
  )
  .await;
  assert_eq!(interest.environments, set(&[&env_a.0, &child.id.0]));
  assert!(interest.matches(
    &cicada_client::api::ws::ChangeEvent::EnvironmentsChanged {
      ids: vec![env_a.clone()]
    }
  ));
  let interest = resolve_interest(
    &device,
    &[mount(&fs_a.id.0, &["ws-interest-env-a"])],
  )
  .await;
  assert_eq!(interest.environments, set(&[&env_a.0]));
  query::policy::update_policy(UpdatePolicy {
    id: policy.id.clone(),
    name: None,
    enabled: None,
    groups: None,
    roles: None,
    capabilities: None,
    environments: scope(Some(vec![env_a.clone()])),
    filesystems: None,
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  query::environment::delete_environment(child.id.clone())
    .await
    .unwrap();
  query::environment::delete_environment(child.id)
    .await
    .unwrap();

  // Onboarding keys have no grants (their access resolution is
  // FORBIDDEN): the resolution never fails, it yields the empty
  // interest.
  let onboarding_record =
    query::onboarding_key::create_onboarding_key(
      query::onboarding_key::CreateOnboardingKeyQuery {
        name: String::from("ws-interest-onboarding-key"),
        public_key: Some(String::from(
          "ws-interest-onboarding-key-pk",
        )),
        post_quantum: None,
        enabled: true,
        expires_at: None,
        groups: Some(vec![String::from("ws-interest-group")]),
        cidr_whitelist: Vec::new(),
        device_key_max_age_secs: 0,
        device_delete_after_disconnect_secs: 0,
        issuer_id: None,
        rule_id: None,
      },
    )
    .await
    .unwrap();
  let onboarding = Client::OnboardingKey(onboarding_record.clone());
  let interest = resolve_interest(&onboarding, &mounts).await;
  assert!(interest.filesystems.is_empty());
  assert!(interest.environments.is_empty());
  assert!(!interest.env_wildcard);
  // The failure fallback is Interest::none(): an explicit empty
  // permitted set, never the "unscoped" None spelling.
  assert_eq!(interest.permitted_environments, Some(HashSet::new()));
  assert!(!interest.matches(
    &cicada_client::api::ws::ChangeEvent::EnvironmentsChanged {
      ids: vec![env_a.clone()]
    }
  ));
  assert!(!interest.matches(
    &cicada_client::api::ws::ChangeEvent::EnvironmentsChanged {
      ids: Vec::new()
    }
  ));

  // Purge the fixtures so later suites see an unchanged db.
  query::policy::delete_policy(policy.id).await.unwrap();
  query::device::delete_device(device_record.id.0)
    .await
    .unwrap();
  query::onboarding_key::delete_onboarding_key(
    onboarding_record.id.0,
  )
  .await
  .unwrap();
  purge_fs(&fs_a.id).await;
  purge_fs(&fs_b.id).await;
  purge_env(&env_a).await;
  purge_env(&env_b).await;

  referenced_filesystems_resolve_each_reference().await;
  // What policy writes and filesystem restores send the devices
  // whose interest they change.
  ws_policy_change_suite().await;
  // What the writes moving a group's implied access send them.
  ws_implied_access_suite().await;
}

/// The filesystems a device's declared references name, all in one
/// query ([query::filesystem::referenced_filesystems]), as one
/// lookup per reference resolved them: an active filesystem by id
/// or by name, the id winning over a name spelling it; else the
/// archived filesystems the reference names, several sharing a name
/// or one by id; nothing for an unknown reference.
async fn referenced_filesystems_resolve_each_reference() {
  use cicada_client::entities::filesystem::FilesystemId;
  use query::filesystem::referenced_filesystems;

  let active = filesystem("ws-ref-active").await;
  // Named like another filesystem's id.
  let spelled = filesystem(&active.id.0).await;
  let archived_a = filesystem("ws-ref-archived").await;
  query::filesystem::delete_filesystem(archived_a.id.clone())
    .await
    .unwrap();
  let archived_b = filesystem("ws-ref-archived").await;
  query::filesystem::delete_filesystem(archived_b.id.clone())
    .await
    .unwrap();
  let by_id = filesystem("ws-ref-by-id").await;
  query::filesystem::delete_filesystem(by_id.id.clone())
    .await
    .unwrap();
  // An archived filesystem sharing the name of an active one.
  let shadowed = filesystem("ws-ref-shadow").await;
  query::filesystem::delete_filesystem(shadowed.id.clone())
    .await
    .unwrap();
  let shadowing = filesystem("ws-ref-shadow").await;

  let sorted = |mut ids: Vec<FilesystemId>| {
    ids.sort_by(|a, b| a.0.cmp(&b.0));
    ids
  };
  let resolved = referenced_filesystems(&[
    "ws-ref-active",
    &spelled.id.0,
    // The id of `active`, the name of `spelled`: the id wins.
    &active.id.0,
    "ws-ref-archived",
    &by_id.id.0,
    "ws-ref-shadow",
    "ws-ref-unknown",
  ])
  .await
  .unwrap();
  assert_eq!(
    sorted(resolved.active),
    sorted(vec![
      active.id.clone(),
      spelled.id.clone(),
      active.id.clone(),
      shadowing.id.clone(),
    ])
  );
  assert_eq!(
    sorted(resolved.archived),
    sorted(vec![
      archived_a.id.clone(),
      archived_b.id.clone(),
      by_id.id.clone(),
    ])
  );
  assert_eq!(
    referenced_filesystems(&[]).await.unwrap(),
    Default::default()
  );
  assert_eq!(
    referenced_filesystems(&["ws-ref-unknown"]).await.unwrap(),
    Default::default()
  );

  for id in [&active.id, &spelled.id, &shadowing.id] {
    purge_fs(id).await;
  }
  for id in [&archived_a.id, &archived_b.id, &by_id.id, &shadowed.id]
  {
    query::filesystem::delete_filesystem(id.clone())
      .await
      .unwrap();
  }
}

/// Which connected devices a write's events reach when it changes
/// what they are permitted rather than what they are served, over
/// the write dispatch (events computed, write resolved, events
/// published):
/// - A policy write ([crate::ws::events::AccessChange]) sends the
///   catch-all event only to the devices whose mounts it grants or
///   revokes a filesystem or environment for, and a filesystem's own
///   event to the devices it grants, moves or revokes a path entry
///   for inside a filesystem they stay subscribed to (one event for
///   each such filesystem, never the catch-all, which would run the
///   hooks of every FUSE mount of the device). Nothing goes to a
///   device outside the policy's groups (before or after the write),
///   nor to one whose mounts are served the same (a grant of
///   something it does not mount, a write toggle). Every resolution
///   also replaces the connection's interest.
/// - The restore of an archived filesystem reaches, as its own
///   event, the devices mounting it (they keep the archived
///   filesystem in their interest), while writes to it announce
///   nothing while archived.
async fn ws_policy_change_suite() {
  use cicada_client::api::{
    write::{
      BatchDeletePolicies, CreateDevice, DeleteFilesystem,
      DeletePolicy, RestoreFilesystem, UpdateFilesystem,
    },
    ws::{ChangeEvent, MountInfo, MountKind},
  };

  use crate::{
    api::write::WriteRequest,
    auth::middleware::Client,
    ws::{
      events,
      registry::{self, DeviceConnection},
      resolve_interest,
    },
  };

  let admin =
    user_client("ws-policy-change-admin", true, Vec::new()).await;
  let dispatch = async |request: WriteRequest| {
    crate::api::write::dispatch(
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
    // The write's events are queued off its request.
    crate::ws::events::published().await;
  };
  let device = |name: &str, group: &str| {
    query::device::create_device(CreateDevice {
      name: format!("ws-policy-change-{name}"),
      public_keys: vec![test_public_key(&format!(
        "ws-policy-change-{name}-pk"
      ))],
      enabled: true,
      groups: vec![String::from(group)],
      cidr_whitelist: Vec::new(),
      key_max_age_secs: 0,
      delete_after_disconnect_secs: 0,
    })
  };
  let device_a = device("a", "ws-pc-group-a").await.unwrap();
  let device_b = device("b", "ws-pc-group-b").await.unwrap();
  let fs_a = filesystem("ws-pc-fs-a").await;
  let fs_b = filesystem("ws-pc-fs-b").await;
  let env_a = environment("ws-pc-env-a").await;
  let env_other = environment("ws-pc-env-other").await;

  let fuse = |filesystem: &str, environments: &[&str]| MountInfo {
    filesystem: Some(String::from(filesystem)),
    environments: environments
      .iter()
      .map(|e| e.to_string())
      .collect(),
    kind: MountKind::Fuse,
    mountpoint: format!("/run/cicada/{filesystem}"),
    rw: false,
  };
  let connect =
    async |record: cicada_client::entities::device::DeviceRecord,
           mounts: Vec<MountInfo>| {
      let interest =
        resolve_interest(&Client::Device(record.clone()), &mounts)
          .await;
      // No writer task drains the events: they stay pending.
      let (outbound, _) = tokio::sync::mpsc::channel(8);
      let conn = DeviceConnection::new(
        record,
        String::from("ws-policy-change-pk"),
        None,
        TEST_IP,
        String::from("test"),
        None,
        mounts,
        interest,
        outbound,
      );
      registry::insert(conn.clone());
      conn
    };
  // Device a mounts both filesystems (the first interpolated),
  // device b the first one only.
  let conn_a = connect(
    device_a.clone(),
    vec![
      fuse("ws-pc-fs-a", &["ws-pc-env-a"]),
      fuse("ws-pc-fs-b", &[]),
    ],
  )
  .await;
  let conn_b =
    connect(device_b.clone(), vec![fuse("ws-pc-fs-a", &[])]).await;
  let pending = |conn: &DeviceConnection| {
    registry::lock(&conn.pending_events).drain()
  };
  let all = vec![ChangeEvent::AllChanged];
  // Nothing so far: the devices have no policy.
  assert!(pending(&conn_a).is_empty());
  assert!(pending(&conn_b).is_empty());

  // A policy granting device a's mounts (a mount lists its files
  // with `file:list`, and reads them with `file:read`): device a
  // only.
  dispatch(WriteRequest::CreatePolicy(CreatePolicy {
    name: String::from("ws-pc-policy"),
    enabled: true,
    groups: Some(vec![String::from("ws-pc-group-a")]),
    roles: None,
    capabilities: Some(vec![
      Capability::SecretRead,
      Capability::FileRead,
      Capability::FileList,
    ]),
    environments: scope(Some(vec![env_a.clone()])),
    filesystems: scope(Some(vec![fs_a.id.clone()])),
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  }))
  .await;
  assert_eq!(pending(&conn_a), all);
  assert!(pending(&conn_b).is_empty());
  // The write refreshed the stored interest.
  assert_eq!(
    registry::lock(&conn_a.interest).filesystems,
    [fs_a.id.0.clone()].into()
  );
  let policy =
    query::policy::get_policy(String::from("ws-pc-policy"))
      .await
      .unwrap();

  let update = |change: fn(&mut UpdatePolicy)| {
    let mut update = UpdatePolicy {
      id: policy.id.clone(),
      name: None,
      enabled: None,
      groups: None,
      roles: None,
      capabilities: None,
      environments: None,
      filesystems: None,
      encryption_keys: None,
      providers: Default::default(),
      managed_groups: Default::default(),
    };
    change(&mut update);
    WriteRequest::UpdatePolicy(update)
  };

  // Granting an environment device a does not mount, and write
  // access: its mounts are served the same, so nothing is sent
  // (the stored interest still picks the new grant up).
  let mut grant = UpdatePolicy {
    id: policy.id.clone(),
    name: None,
    enabled: None,
    groups: None,
    roles: Some(vec![String::from("writer")]),
    capabilities: None,
    environments: scope(Some(vec![env_a.clone(), env_other.clone()])),
    filesystems: None,
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  };
  dispatch(WriteRequest::UpdatePolicy(grant.clone())).await;
  assert!(pending(&conn_a).is_empty());
  assert!(pending(&conn_b).is_empty());
  assert!(
    registry::lock(&conn_a.interest)
      .permitted_environments
      .as_ref()
      .unwrap()
      .contains(&env_other.0)
  );

  // Granting the second filesystem device a mounts: device a.
  grant.filesystems =
    scope(Some(vec![fs_a.id.clone(), fs_b.id.clone()]));
  dispatch(WriteRequest::UpdatePolicy(grant)).await;
  assert_eq!(pending(&conn_a), all);
  assert!(pending(&conn_b).is_empty());

  // Adding device b's group: device b now reads its mount, device
  // a is served the same.
  dispatch(update(|u| {
    u.groups = Some(vec![
      String::from("ws-pc-group-a"),
      String::from("ws-pc-group-b"),
    ])
  }))
  .await;
  assert!(pending(&conn_a).is_empty());
  assert_eq!(pending(&conn_b), all);

  // A second policy for device b granting nothing it mounts, and
  // its delete: nothing.
  dispatch(WriteRequest::CreatePolicy(CreatePolicy {
    name: String::from("ws-pc-unrelated"),
    enabled: true,
    groups: Some(vec![String::from("ws-pc-group-b")]),
    roles: None,
    capabilities: Some(vec![Capability::SecretRead]),
    environments: scope(Some(vec![env_other.clone()])),
    filesystems: None,
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  }))
  .await;
  let unrelated =
    query::policy::get_policy(String::from("ws-pc-unrelated"))
      .await
      .unwrap();
  dispatch(WriteRequest::DeletePolicy(DeletePolicy {
    id: unrelated.id,
  }))
  .await;
  assert!(pending(&conn_a).is_empty());
  assert!(pending(&conn_b).is_empty());

  // Disabling the policy revokes both devices' mounts.
  dispatch(update(|u| u.enabled = Some(false))).await;
  assert_eq!(pending(&conn_a), all);
  assert_eq!(pending(&conn_b), all);
  dispatch(update(|u| u.enabled = Some(true))).await;
  assert_eq!(pending(&conn_a), all);
  assert_eq!(pending(&conn_b), all);

  // ==== path entries inside a filesystem the devices mount ====

  let entries = |filesystems: Vec<String>| {
    WriteRequest::UpdatePolicy(UpdatePolicy {
      id: policy.id.clone(),
      name: None,
      enabled: None,
      groups: None,
      roles: None,
      capabilities: None,
      environments: None,
      filesystems: Some(filesystems),
      encryption_keys: None,
      providers: Default::default(),
      managed_groups: Default::default(),
    })
  };
  let folder =
    |filesystem: &cicada_client::entities::filesystem::FilesystemRecord,
     name: &str| format!("{}/{name}/*", filesystem.id.0);
  // The filesystems of the events pending for a connection, sorted:
  // each event is a filesystem's own, never the catch-all, which
  // would run the hooks of every FUSE mount of the device.
  let filesystem_events = |conn: &DeviceConnection| {
    let mut ids = pending(conn)
      .into_iter()
      .map(|event| match event {
        ChangeEvent::FilesystemChanged { id } => id.0,
        other => panic!("a filesystem's own event, not {other:?}"),
      })
      .collect::<Vec<_>>();
    ids.sort();
    ids
  };
  let ids =
    |filesystems: &[&cicada_client::entities::filesystem::FilesystemRecord]| {
      let mut ids = filesystems
        .iter()
        .map(|filesystem| filesystem.id.0.clone())
        .collect::<Vec<_>>();
      ids.sort();
      ids
    };
  // One folder of the first filesystem in place of the whole of
  // it. Both devices mount it: it stays subscribed (a path entry
  // reaches into it), and its mounts are served that folder alone.
  // Each device hears of that filesystem alone: device a's mount of
  // the second one serves the same.
  dispatch(entries(vec![folder(&fs_a, "certs"), fs_b.id.0.clone()]))
    .await;
  assert_eq!(filesystem_events(&conn_a), ids(&[&fs_a]));
  assert_eq!(filesystem_events(&conn_b), ids(&[&fs_a]));
  assert!(
    registry::lock(&conn_b.interest)
      .filesystems
      .contains(&fs_a.id.0)
  );
  // The grant moves to another folder: a `remote=certs` mount holds
  // what its device reads no more, with nothing else to tell it.
  dispatch(entries(vec![folder(&fs_a, "creds"), fs_b.id.0.clone()]))
    .await;
  assert_eq!(filesystem_events(&conn_a), ids(&[&fs_a]));
  assert_eq!(filesystem_events(&conn_b), ids(&[&fs_a]));
  // The same entries written again: served the same.
  dispatch(entries(vec![folder(&fs_a, "creds"), fs_b.id.0.clone()]))
    .await;
  assert!(pending(&conn_a).is_empty());
  assert!(pending(&conn_b).is_empty());
  // A folder of the second filesystem, which device a alone mounts.
  dispatch(entries(vec![
    folder(&fs_a, "creds"),
    folder(&fs_b, "conf"),
  ]))
  .await;
  assert_eq!(filesystem_events(&conn_a), ids(&[&fs_b]));
  assert!(pending(&conn_b).is_empty());
  // Both whole again: device a hears of both filesystems.
  dispatch(entries(vec![fs_a.id.0.clone(), fs_b.id.0.clone()])).await;
  assert_eq!(filesystem_events(&conn_a), ids(&[&fs_a, &fs_b]));
  assert_eq!(filesystem_events(&conn_b), ids(&[&fs_a]));
  // A folder of the first filesystem and the second one revoked in
  // one write: device a's mounts lose a filesystem, which takes the
  // catch-all event; device b, mounting the first one alone, hears
  // of it alone. The same back.
  dispatch(entries(vec![folder(&fs_a, "certs")])).await;
  assert_eq!(pending(&conn_a), all);
  assert_eq!(filesystem_events(&conn_b), ids(&[&fs_a]));
  dispatch(entries(vec![fs_a.id.0.clone(), fs_b.id.0.clone()])).await;
  assert_eq!(pending(&conn_a), all);
  assert_eq!(filesystem_events(&conn_b), ids(&[&fs_a]));

  // ==== devices declaring their mounts during a policy write ====

  // The write interleaved by hand: the resolution before it, the
  // write, and its publish, with a connect or a repeat Hello in
  // between.
  let with_filesystems = |filesystems| UpdatePolicy {
    id: policy.id.clone(),
    name: None,
    enabled: None,
    groups: None,
    roles: None,
    capabilities: None,
    environments: None,
    filesystems: scope(Some(filesystems)),
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  };
  // A repeat Hello, as the reader handles it.
  let redeclare = async |conn: &DeviceConnection,
                         mounts: Vec<MountInfo>| {
    let interest =
      resolve_interest(&Client::Device(conn.device.clone()), &mounts)
        .await;
    *registry::lock(&conn.mounts) = mounts;
    *registry::lock(&conn.interest) = interest;
  };
  let device_c = device("c", "ws-pc-group-a").await.unwrap();

  // Device c (in device a's group) connects after the resolution,
  // before the write revoking its mount: its connect-time interest
  // (and its reconnect sync) predate the revoke, so it gets the
  // event with the devices resolved before the write.
  let change = events::AccessChange::before(
    std::slice::from_ref(&policy.id),
    &[],
  )
  .await;
  let conn_c =
    connect(device_c.clone(), vec![fuse("ws-pc-fs-a", &[])]).await;
  query::policy::update_policy(with_filesystems(vec![
    fs_b.id.clone(),
  ]))
  .await
  .unwrap();
  change.publish();
  events::published().await;
  assert_eq!(pending(&conn_a), all);
  assert_eq!(pending(&conn_b), all);
  assert_eq!(pending(&conn_c), all);
  assert!(registry::lock(&conn_c.interest).filesystems.is_empty());

  // Device c reconnects after the write granting its mount back
  // committed: its connect-time interest has the grant already.
  let change = events::AccessChange::before(
    std::slice::from_ref(&policy.id),
    &[],
  )
  .await;
  query::policy::update_policy(with_filesystems(vec![
    fs_a.id.clone(),
    fs_b.id.clone(),
  ]))
  .await
  .unwrap();
  let conn_c =
    connect(device_c.clone(), vec![fuse("ws-pc-fs-a", &[])]).await;
  change.publish();
  events::published().await;
  assert_eq!(pending(&conn_a), all);
  assert_eq!(pending(&conn_b), all);
  assert!(pending(&conn_c).is_empty());

  // Device b declares fs_b instead of fs_a after the resolution,
  // before the write revoking fs_b: served the same by the
  // declaration resolved before the write, but not by the one it
  // holds.
  let change = events::AccessChange::before(
    std::slice::from_ref(&policy.id),
    &[],
  )
  .await;
  redeclare(&conn_b, vec![fuse("ws-pc-fs-b", &[])]).await;
  query::policy::update_policy(with_filesystems(vec![
    fs_a.id.clone(),
  ]))
  .await
  .unwrap();
  change.publish();
  events::published().await;
  assert_eq!(pending(&conn_a), all);
  assert_eq!(pending(&conn_b), all);
  assert!(pending(&conn_c).is_empty());
  assert!(registry::lock(&conn_b.interest).filesystems.is_empty());

  // Back to the grants and declarations below.
  redeclare(&conn_b, vec![fuse("ws-pc-fs-a", &[])]).await;
  dispatch(WriteRequest::UpdatePolicy(with_filesystems(vec![
    fs_a.id.clone(),
    fs_b.id.clone(),
  ])))
  .await;
  assert_eq!(pending(&conn_a), all);
  assert!(pending(&conn_b).is_empty());
  assert!(pending(&conn_c).is_empty());
  registry::remove(&conn_c);
  query::device::delete_device(device_c.id.0).await.unwrap();

  // ==== an archived filesystem's restore ====

  // Archived, fs_b stays in the interest of device a (which mounts
  // it), as archived: it serves nothing.
  query::filesystem::delete_filesystem(fs_b.id.clone())
    .await
    .unwrap();
  let mounts = registry::lock(&conn_a.mounts).clone();
  let interest =
    resolve_interest(&Client::Device(device_a.clone()), &mounts)
      .await;
  assert_eq!(interest.filesystems, [fs_a.id.0.clone()].into());
  assert_eq!(
    interest.archived_filesystems,
    [fs_b.id.0.clone()].into()
  );
  *registry::lock(&conn_a.interest) = interest;
  // Writes to it announce nothing while it is archived (its purge
  // included)...
  for request in [
    WriteRequest::UpdateFilesystem(UpdateFilesystem {
      checkpoint_retention: None,
      clear_checkpoint_retention: None,
      source_environments: None,
      id: fs_b.id.clone(),
      name: None,
      checkpointing: None,
      interpolation: None,
      encryption_key: None,
      provider: None,
      repo: None,
      git_ref: None,
      subpath: None,
      clear_source: None,
    }),
    WriteRequest::DeleteFilesystem(DeleteFilesystem {
      id: fs_b.id.clone(),
    }),
  ] {
    assert!(request.change_events().await.is_empty());
  }
  // ...but its restore does, reaching device a alone.
  dispatch(WriteRequest::RestoreFilesystem(RestoreFilesystem {
    id: fs_b.id.clone(),
  }))
  .await;
  assert_eq!(
    pending(&conn_a),
    vec![ChangeEvent::FilesystemChanged {
      id: fs_b.id.clone()
    }]
  );
  assert!(pending(&conn_b).is_empty());

  // Deleting the policy revokes both devices' mounts again.
  dispatch(WriteRequest::BatchDeletePolicies(BatchDeletePolicies {
    ids: vec![policy.id.clone()],
  }))
  .await;
  assert_eq!(pending(&conn_a), all);
  assert_eq!(pending(&conn_b), all);

  registry::remove(&conn_a);
  registry::remove(&conn_b);
  query::device::delete_device(device_a.id.0).await.unwrap();
  query::device::delete_device(device_b.id.0).await.unwrap();
  purge_fs(&fs_a.id).await;
  purge_fs(&fs_b.id).await;
  purge_env(&env_a).await;
  purge_env(&env_other).await;
}

/// What the environment / filesystem writes moving a group's
/// implied access ([crate::ws::events::AccessChange]) send the
/// connected devices, over the write dispatch: the catch-all event
/// to the devices of a group named like the environment's path or
/// the filesystem (before the write, or after it) whose mounts it
/// changes, never to the devices of other groups, nor to one whose
/// mounts are served the same.
async fn ws_implied_access_suite() {
  use cicada_client::api::{
    write::{
      BatchRestoreEnvironments, CreateDevice, CreateFilesystem,
      DeleteEnvironment, DeleteFilesystem, RestoreFilesystem,
      UpdateEnvironment, UpdateFilesystem,
    },
    ws::{ChangeEvent, MountInfo, MountKind},
  };

  use crate::{
    api::write::WriteRequest,
    auth::middleware::Client,
    ws::{
      registry::{self, DeviceConnection},
      resolve_interest,
    },
  };

  let admin = user_client("ws-implied-admin", true, Vec::new()).await;
  let dispatch = async |request: WriteRequest| {
    crate::api::write::dispatch(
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
    // The write's events are queued off its request.
    crate::ws::events::published().await;
  };
  let device = |name: &str, group: &str| {
    query::device::create_device(CreateDevice {
      name: format!("ws-implied-{name}"),
      public_keys: vec![test_public_key(&format!(
        "ws-implied-{name}-pk"
      ))],
      enabled: true,
      groups: vec![String::from(group)],
      cidr_whitelist: Vec::new(),
      key_max_age_secs: 0,
      delete_after_disconnect_secs: 0,
    })
  };
  // The filesystem `ws-imp`, interpolating the environment
  // `ws-imp`.
  let mounts = || {
    vec![MountInfo {
      filesystem: Some(String::from("ws-imp")),
      environments: vec![String::from("ws-imp")],
      kind: MountKind::Fuse,
      mountpoint: String::from("/run/cicada/ws-imp"),
      rw: false,
    }]
  };
  let connect =
    async |record: cicada_client::entities::device::DeviceRecord,
           mounts: Vec<MountInfo>| {
      let interest =
        resolve_interest(&Client::Device(record.clone()), &mounts)
          .await;
      // No writer task drains the events: they stay pending.
      let (outbound, _) = tokio::sync::mpsc::channel(8);
      let conn = DeviceConnection::new(
        record,
        String::from("ws-implied-pk"),
        None,
        TEST_IP,
        String::from("test"),
        None,
        mounts,
        interest,
        outbound,
      );
      registry::insert(conn.clone());
      conn
    };
  let pending = |conn: &DeviceConnection| {
    registry::lock(&conn.pending_events).drain()
  };
  // What the periodic recheck does: the stored interest resolved
  // again, silently.
  let recheck = async |conn: &DeviceConnection| {
    let mounts = registry::lock(&conn.mounts).clone();
    let interest =
      resolve_interest(&Client::Device(conn.device.clone()), &mounts)
        .await;
    *registry::lock(&conn.interest) = interest;
  };
  let all = vec![ChangeEvent::AllChanged];
  // The creates go through their resolvers, which take a usable
  // key.
  let key = seeded_memory_key("ws-implied-key", 91).await;

  // Device a's group is named like its mounts, device b's is not
  // (it mounts the same, ungranted), device c's group is a name
  // the environment moves to below.
  let device_a = device("a", "ws-imp").await.unwrap();
  let device_b = device("b", "ws-imp-other").await.unwrap();
  let device_c = device("c", "ws-imp-moved").await.unwrap();
  let conn_a = connect(device_a.clone(), mounts()).await;
  let conn_b = connect(device_b.clone(), mounts()).await;
  let conn_c = connect(device_c.clone(), mounts()).await;

  // Creating the environment: device a reads its mount's
  // environment now, device b still does not.
  dispatch(WriteRequest::CreateEnvironment(CreateEnvironment {
    checkpoint_retention: None,
    parent: None,
    name: String::from("ws-imp"),
    description: String::new(),
    encryption_key: Some(key.id.clone()),
  }))
  .await;
  let env = find_environment_by_path("ws-imp")
    .await
    .unwrap()
    .unwrap()
    .id;
  assert_eq!(pending(&conn_a), all);
  assert!(!pending(&conn_b).contains(&ChangeEvent::AllChanged));
  assert!(!pending(&conn_c).contains(&ChangeEvent::AllChanged));
  assert_eq!(
    registry::lock(&conn_a.interest).environments,
    [env.0.clone()].into()
  );

  // Creating the filesystem: device a alone (no filesystem create
  // announces anything else).
  dispatch(WriteRequest::CreateFilesystem(CreateFilesystem {
    encryption_key: Some(key.id.clone()),
    ..filesystem_body("ws-imp")
  }))
  .await;
  let fs = query::filesystem::get_filesystem(String::from("ws-imp"))
    .await
    .unwrap();
  assert_eq!(pending(&conn_a), all);
  assert!(pending(&conn_b).is_empty());
  assert!(pending(&conn_c).is_empty());
  assert_eq!(
    registry::lock(&conn_a.interest).filesystems,
    [fs.id.0.clone()].into()
  );

  // Renaming the environment moves its implied access from device
  // a's group to device c's: device c, mounting `ws-imp`, is served
  // the same (nothing), device a loses the environment.
  let rename_env = |name: &str| {
    WriteRequest::UpdateEnvironment(UpdateEnvironment {
      checkpoint_retention: None,
      clear_checkpoint_retention: None,
      id: env.clone(),
      name: Some(String::from(name)),
      parent: None,
      description: None,
      encryption_key: None,
    })
  };
  dispatch(rename_env("ws-imp-moved")).await;
  assert_eq!(pending(&conn_a), all);
  assert!(pending(&conn_b).is_empty());
  assert!(!pending(&conn_c).contains(&ChangeEvent::AllChanged));
  assert!(registry::lock(&conn_a.interest).environments.is_empty());
  // Device c's group reads it now (resolved at the publish, by the
  // name the write moved the access to).
  assert!(
    registry::lock(&conn_c.interest)
      .permitted_environments
      .as_ref()
      .unwrap()
      .contains(&env.0)
  );
  // Renamed back: device a reads it again.
  dispatch(rename_env("ws-imp")).await;
  assert_eq!(pending(&conn_a), all);
  assert!(pending(&conn_b).is_empty());
  assert!(!pending(&conn_c).contains(&ChangeEvent::AllChanged));

  // Renaming the filesystem away and back: device a each time.
  let rename_fs = |name: &str| {
    WriteRequest::UpdateFilesystem(UpdateFilesystem {
      checkpoint_retention: None,
      clear_checkpoint_retention: None,
      source_environments: None,
      id: fs.id.clone(),
      name: Some(String::from(name)),
      checkpointing: None,
      interpolation: None,
      encryption_key: None,
      provider: None,
      repo: None,
      git_ref: None,
      subpath: None,
      clear_source: None,
    })
  };
  dispatch(rename_fs("ws-imp-renamed")).await;
  assert_eq!(pending(&conn_a), all);
  assert!(pending(&conn_b).is_empty());
  assert!(pending(&conn_c).is_empty());
  assert!(registry::lock(&conn_a.interest).filesystems.is_empty());
  dispatch(rename_fs("ws-imp")).await;
  assert_eq!(pending(&conn_a), all);
  assert!(pending(&conn_b).is_empty());
  assert!(pending(&conn_c).is_empty());

  // An archived filesystem is not implied: once the recheck drops
  // it from device a's interest, only the restore's own refresh
  // brings it back to the device.
  dispatch(WriteRequest::DeleteFilesystem(DeleteFilesystem {
    id: fs.id.clone(),
  }))
  .await;
  assert_eq!(
    pending(&conn_a),
    vec![ChangeEvent::FilesystemChanged { id: fs.id.clone() }]
  );
  recheck(&conn_a).await;
  {
    let interest = registry::lock(&conn_a.interest);
    assert!(interest.filesystems.is_empty());
    assert!(interest.archived_filesystems.is_empty());
  }
  dispatch(WriteRequest::RestoreFilesystem(RestoreFilesystem {
    id: fs.id.clone(),
  }))
  .await;
  assert_eq!(pending(&conn_a), all);
  assert!(pending(&conn_b).is_empty());
  assert!(pending(&conn_c).is_empty());

  // Likewise the environment, through the batch restore.
  dispatch(WriteRequest::DeleteEnvironment(DeleteEnvironment {
    id: env.clone(),
  }))
  .await;
  assert!(!pending(&conn_a).is_empty());
  recheck(&conn_a).await;
  assert!(registry::lock(&conn_a.interest).environments.is_empty());
  pending(&conn_b);
  pending(&conn_c);
  dispatch(WriteRequest::BatchRestoreEnvironments(
    BatchRestoreEnvironments {
      ids: vec![env.clone()],
    },
  ))
  .await;
  assert_eq!(pending(&conn_a), all);
  assert!(!pending(&conn_b).contains(&ChangeEvent::AllChanged));
  assert!(!pending(&conn_c).contains(&ChangeEvent::AllChanged));

  // Renaming a parent moves its subtree, and with it the implied
  // access of the groups named like any path in it: device d
  // (group `ws-imp/child`) mounts the child's env file.
  let device_d = device("d", "ws-imp/child").await.unwrap();
  let conn_d = connect(
    device_d.clone(),
    vec![MountInfo {
      filesystem: None,
      environments: vec![String::from("ws-imp/child")],
      kind: MountKind::EnvFile,
      mountpoint: String::from("/run/cicada/ws-imp/child/.env"),
      rw: false,
    }],
  )
  .await;
  dispatch(WriteRequest::CreateEnvironment(CreateEnvironment {
    checkpoint_retention: None,
    parent: Some(env.clone()),
    name: String::from("child"),
    description: String::new(),
    encryption_key: Some(key.id.clone()),
  }))
  .await;
  let child = find_environment_by_path("ws-imp/child")
    .await
    .unwrap()
    .unwrap()
    .id;
  assert_eq!(pending(&conn_d), all);
  // The child's create moves nothing for the parent's group.
  assert!(!pending(&conn_a).contains(&ChangeEvent::AllChanged));
  // The child reads what it inherits from its parent.
  assert_eq!(
    registry::lock(&conn_d.interest).environments,
    [env.0.clone(), child.0.clone()].into()
  );
  pending(&conn_b);
  pending(&conn_c);
  dispatch(rename_env("ws-imp-moved")).await;
  assert_eq!(pending(&conn_d), all);
  assert_eq!(pending(&conn_a), all);
  assert!(registry::lock(&conn_d.interest).environments.is_empty());
  dispatch(rename_env("ws-imp")).await;
  assert_eq!(pending(&conn_d), all);
  assert_eq!(pending(&conn_a), all);
  assert_eq!(
    registry::lock(&conn_d.interest).environments,
    [env.0.clone(), child.0.clone()].into()
  );

  for (conn, device) in [
    (&conn_a, &device_a),
    (&conn_b, &device_b),
    (&conn_c, &device_c),
    (&conn_d, &device_d),
  ] {
    registry::remove(conn);
    query::device::delete_device(device.id.0.clone())
      .await
      .unwrap();
  }
  purge_fs(&fs.id).await;
  purge_env(&child).await;
  purge_env(&env).await;
  purge_key(&key.id).await;
}

/// Core's shutdown ([registry::shutdown]) closes every device
/// connection: each is kicked saying Core is going away, and the
/// shutdown returns as soon as they have all closed (a connection
/// leaves the registry then), not at its bound. A connection which
/// never closes holds it up to the bound only.
pub(super) async fn ws_shutdown_suite() {
  use std::time::{Duration, Instant};

  use cicada_client::{
    api::ws::CoreWsFrame,
    entities::device::{DeviceId, DeviceRecord},
  };

  use crate::ws::registry::{
    self, DeviceConnection, Interest, KICK_SHUTDOWN,
  };

  let open = || {
    let now = chrono::Utc::now();
    let device = DeviceRecord {
      id: DeviceId::from_u128(crate::db::sql::new_id().as_u128()),
      name: String::from("ws-shutdown-device"),
      public_keys: Vec::new(),
      enabled: true,
      groups: Vec::new(),
      connected: true,
      periphery_version: None,
      agent: None,
      mounts: Vec::new(),
      last_seen_at: None,
      cidr_whitelist: Vec::new(),
      created_at: now,
      updated_at: now,
      key_max_age_secs: 0,
      delete_after_disconnect_secs: 0,
    };
    let (outbound, outbound_rx) = tokio::sync::mpsc::channel(8);
    let conn = DeviceConnection::new(
      device,
      String::from("ws-shutdown-public-key"),
      None,
      TEST_IP,
      String::from("test"),
      None,
      Vec::new(),
      Interest::none(),
      outbound,
    );
    registry::insert(conn.clone());
    (conn, outbound_rx)
  };

  // Connections whose tasks close them once cancelled, as a live
  // connection's do (after its close handshake).
  let closing = (0..3)
    .map(|_| {
      let (conn, outbound_rx) = open();
      let task = tokio::spawn({
        let conn = conn.clone();
        async move {
          conn.cancelled().await;
          tokio::time::sleep(Duration::from_millis(50)).await;
          registry::remove(&conn);
        }
      });
      (conn, outbound_rx, task)
    })
    .collect::<Vec<_>>();
  let started = Instant::now();
  registry::shutdown(
    closing.iter().map(|(conn, ..)| conn.clone()).collect(),
    Duration::from_secs(30),
  )
  .await;
  assert!(
    started.elapsed() < Duration::from_secs(10),
    "waited {:?}, not for the connections to close",
    started.elapsed()
  );
  for (conn, mut outbound_rx, task) in closing {
    task.await.unwrap();
    assert!(conn.is_cancelled());
    match outbound_rx.try_recv() {
      Ok(CoreWsFrame::Kick(kick)) => {
        assert_eq!(kick.reason, KICK_SHUTDOWN)
      }
      frame => panic!("expected the shutdown kick, got {frame:?}"),
    }
    assert!(registry::get(&conn.device.id.0).is_none());
  }

  // One which never closes: waited for up to the bound.
  let (stuck, _outbound_rx) = open();
  let started = Instant::now();
  registry::shutdown(vec![stuck.clone()], Duration::from_millis(300))
    .await;
  let waited = started.elapsed();
  assert!(
    waited >= Duration::from_millis(300)
      && waited < Duration::from_secs(10),
    "{waited:?}"
  );
  assert!(stuck.is_cancelled());
  registry::remove(&stuck);
}
