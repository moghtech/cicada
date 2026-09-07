use super::*;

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
    public_key: String::from("ws-interest-device-pk"),
    enabled: true,
    groups: vec![String::from("ws-interest-group")],
    cidr_whitelist: Vec::new(),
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
