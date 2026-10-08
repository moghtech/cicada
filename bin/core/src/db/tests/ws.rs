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
  };
  // How a dual-stack socket reports TEST_IP.
  let mapped =
    IpAddr::V6(Ipv4Addr::new(10, 1, 2, 3).to_ipv6_mapped());

  // Nothing changed: the session stands, from the connection's ip
  // in either spelling (the empty whitelist allows every ip).
  for ip in [TEST_IP, mapped] {
    assert_eq!(
      session_still_valid(&session, &session, session_key, ip),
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
      session_still_valid(&fresh, &session, session_key, TEST_IP),
      Err(reason)
    );
  }

  // A key expiring later changes nothing yet.
  let expiring = changed(|d| {
    d.public_keys[0].expires_at =
      Some(chrono::Utc::now() + chrono::TimeDelta::hours(1))
  });
  assert_eq!(
    session_still_valid(&expiring, &session, session_key, TEST_IP),
    Ok(())
  );

  // A key added beside the session's (the first step of a
  // rotation) changes nothing for the session.
  let added =
    changed(|d| d.public_keys.push(key("ws-session-new-pk")));
  assert_eq!(
    session_still_valid(&added, &session, session_key, TEST_IP),
    Ok(())
  );

  // A whitelist the connection's ip is inside keeps it, IPv4
  // mapped connections included.
  let narrowed =
    changed(|d| d.cidr_whitelist = vec![String::from("10.1.2.0/24")]);
  for ip in [TEST_IP, mapped] {
    assert_eq!(
      session_still_valid(&narrowed, &session, session_key, ip),
      Ok(())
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
    filesystems: Some(vec![fs_a.id.clone()]),
    all_filesystems: false,
    environments: Some(vec![env_a.clone()]),
    all_environments: false,
    filesystem_write: false,
    secret_write: false,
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
  // all_filesystems / all_environments subscribe the same mounts
  // to both filesystems and both environments (the lists are
  // bypassed, not consulted), and the permitted set becomes None
  // — the wildcard then matches any environment.
  let set_all = |enabled: Option<bool>, all: Option<bool>| {
    query::policy::update_policy(UpdatePolicy {
      id: policy.id.clone(),
      name: None,
      enabled,
      groups: None,
      filesystems: None,
      all_filesystems: all,
      environments: None,
      all_environments: all,
      filesystem_write: None,
      secret_write: None,
    })
  };
  set_all(None, Some(true)).await.unwrap();
  let interest = resolve_interest(&device, &mounts).await;
  assert_eq!(interest.filesystems, set(&[&fs_a.id.0, &fs_b.id.0]));
  assert_eq!(interest.environments, set(&[&env_a.0, &env_b.0]));
  assert!(interest.env_wildcard);
  assert_eq!(interest.permitted_environments, None);
  // Back to the lists: the previous scope returns.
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
    filesystems: None,
    all_filesystems: None,
    environments: Some(vec![child.id.clone()]),
    all_environments: None,
    filesystem_write: None,
    secret_write: None,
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
    filesystems: None,
    all_filesystems: None,
    environments: Some(vec![env_a.clone(), child.id.clone()]),
    all_environments: None,
    filesystem_write: None,
    secret_write: None,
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
    filesystems: None,
    all_filesystems: None,
    environments: Some(vec![env_a.clone()]),
    all_environments: None,
    filesystem_write: None,
    secret_write: None,
  })
  .await
  .unwrap();
  query::environment::delete_environment(child.id.clone())
    .await
    .unwrap();
  query::environment::delete_environment(child.id)
    .await
    .unwrap();

  // Onboarding keys have no policies (list_policies_for_client is
  // FORBIDDEN for them): the resolution never fails, it yields
  // the empty interest.
  let onboarding_record =
    query::onboarding_key::create_onboarding_key(
      query::onboarding_key::CreateOnboardingKeyQuery {
        name: String::from("ws-interest-onboarding-key"),
        public_key: String::from("ws-interest-onboarding-key-pk"),
        enabled: true,
        expires_at: None,
        groups: Some(vec![String::from("ws-interest-group")]),
        cidr_whitelist: Vec::new(),
        device_key_max_age_secs: 0,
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

  // What policy writes and filesystem restores send the devices
  // whose interest they change.
  ws_policy_change_suite().await;
}

/// Which connected devices a write's events reach when it changes
/// what they are permitted rather than what they are served, over
/// the write dispatch (events computed, write resolved, events
/// published):
/// - A policy write ([crate::ws::events::PolicyChange]) sends the
///   catch-all event only to the devices whose mounts it grants or
///   revokes a filesystem or environment for, never to a device
///   outside the policy's groups (before or after the write), nor
///   to one whose mounts are served the same (a grant of something
///   it does not mount, a write toggle). Every resolution also
///   replaces the connection's interest.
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
    )
    .await
    .unwrap();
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

  // A policy granting device a's mounts: device a only.
  dispatch(WriteRequest::CreatePolicy(CreatePolicy {
    name: String::from("ws-pc-policy"),
    enabled: true,
    groups: Some(vec![String::from("ws-pc-group-a")]),
    filesystems: Some(vec![fs_a.id.clone()]),
    all_filesystems: false,
    environments: Some(vec![env_a.clone()]),
    all_environments: false,
    filesystem_write: false,
    secret_write: false,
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
      filesystems: None,
      all_filesystems: None,
      environments: None,
      all_environments: None,
      filesystem_write: None,
      secret_write: None,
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
    filesystems: None,
    all_filesystems: None,
    environments: Some(vec![env_a.clone(), env_other.clone()]),
    all_environments: None,
    filesystem_write: Some(true),
    secret_write: Some(true),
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
  grant.filesystems = Some(vec![fs_a.id.clone(), fs_b.id.clone()]);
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
    filesystems: None,
    all_filesystems: false,
    environments: Some(vec![env_other.clone()]),
    all_environments: false,
    filesystem_write: false,
    secret_write: false,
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

  // ==== devices declaring their mounts during a policy write ====

  // The write interleaved by hand: the resolution before it, the
  // write, and its publish, with a connect or a repeat Hello in
  // between.
  let with_filesystems = |filesystems| UpdatePolicy {
    id: policy.id.clone(),
    name: None,
    enabled: None,
    groups: None,
    filesystems: Some(filesystems),
    all_filesystems: None,
    environments: None,
    all_environments: None,
    filesystem_write: None,
    secret_write: None,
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
  let change = events::PolicyChange::before(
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
  change.publish().await;
  assert_eq!(pending(&conn_a), all);
  assert_eq!(pending(&conn_b), all);
  assert_eq!(pending(&conn_c), all);
  assert!(registry::lock(&conn_c.interest).filesystems.is_empty());

  // Device c reconnects after the write granting its mount back
  // committed: its connect-time interest has the grant already.
  let change = events::PolicyChange::before(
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
  change.publish().await;
  assert_eq!(pending(&conn_a), all);
  assert_eq!(pending(&conn_b), all);
  assert!(pending(&conn_c).is_empty());

  // Device b declares fs_b instead of fs_a after the resolution,
  // before the write revoking fs_b: served the same by the
  // declaration resolved before the write, but not by the one it
  // holds.
  let change = events::PolicyChange::before(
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
  change.publish().await;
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
