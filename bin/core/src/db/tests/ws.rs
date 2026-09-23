use super::*;

/// [crate::ws::session_stands], the predicate the websocket's
/// periodic recheck cancels live sessions on: the session stands
/// only while every input it was admitted with still holds. Pure
/// (no database), so it is a plain test rather than a suite —
/// it sits here with the rest of the ws coverage.
#[test]
fn ws_session_stands() {
  use std::net::{IpAddr, Ipv4Addr};

  use cicada_client::entities::device::{
    DeviceId, DevicePublicKey, DeviceRecord,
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
      "device public key removed",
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
    public_keys: vec![String::from("ws-interest-device-pk")],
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
  // mount of the parent alone does not reach the child.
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
}
