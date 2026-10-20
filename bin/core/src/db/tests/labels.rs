use super::*;

/// The names of devices, onboarding keys and policies: labels,
/// stored trimmed, refused (400) when empty or over 255 bytes,
/// whoever writes them (an admin, or for a device the onboarding
/// periphery itself). And the group tags of users, devices,
/// policies and onboarding keys: stored trimmed, without empty or
/// repeated ones.
pub(super) async fn labels_suite() {
  use cicada_client::api::write::{
    CreateDevice, CreateOnboardingKey, UpdateDevice,
    UpdateOnboardingKey,
  };
  use mogh_error::StatusCode;
  use mogh_resolver::Resolve as _;

  use crate::auth::middleware::Client;

  let admin =
    write_args(user_client("labels-admin", true, Vec::new()).await);

  // ==== names ====

  let device_body = |name: &str, key: &str| CreateDevice {
    name: String::from(name),
    public_keys: vec![test_public_key(key)],
    enabled: true,
    groups: Vec::new(),
    cidr_whitelist: Vec::new(),
    key_max_age_secs: 0,
    delete_after_disconnect_secs: 0,
  };
  let onboarding_body = |name: &str| CreateOnboardingKey {
    name: String::from(name),
    private_key: None,
    enabled: true,
    expires: 0,
    device_key_max_age_secs: 0,
    groups: None,
    cidr_whitelist: None,
    device_delete_after_disconnect_secs: 0,
    issuer_id: None,
    rule_id: None,
  };
  let policy_body = |name: &str| CreatePolicy {
    encryption_keys: None,
    all_encryption_keys: false,
    name: String::from(name),
    enabled: true,
    groups: None,
    filesystems: None,
    all_filesystems: false,
    environments: None,
    all_environments: false,
    filesystem_write: false,
    secret_write: false,
  };
  let refused =
    [String::new(), String::from(" \t "), "n".repeat(256)];
  for name in &refused {
    let err = device_body(name, "labels-refused-pk")
      .resolve(&admin)
      .await
      .unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{name:?}");
    let err =
      onboarding_body(name).resolve(&admin).await.unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{name:?}");
    let err = policy_body(name).resolve(&admin).await.unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{name:?}");
  }
  // At most 255 bytes, trimmed first.
  let longest = "n".repeat(255);
  let device =
    device_body(&format!(" {longest} "), "labels-device-pk")
      .resolve(&admin)
      .await
      .unwrap();
  assert_eq!(device.name, longest);
  let onboarding = onboarding_body(" labels-onboarding ")
    .resolve(&admin)
    .await
    .unwrap()
    .created;
  assert_eq!(onboarding.name, "labels-onboarding");
  let policy = policy_body(" labels-policy ")
    .resolve(&admin)
    .await
    .unwrap();
  assert_eq!(policy.name, "labels-policy");
  // Renames follow the same rule.
  let rename_device = |name: &str| UpdateDevice {
    id: device.id.clone(),
    name: Some(String::from(name)),
    public_keys: None,
    enabled: None,
    groups: None,
    cidr_whitelist: None,
    key_max_age_secs: None,
    delete_after_disconnect_secs: None,
  };
  let rename_onboarding = |name: &str| UpdateOnboardingKey {
    id: onboarding.id.clone(),
    name: Some(String::from(name)),
    public_key: None,
    enabled: None,
    groups: None,
    cidr_whitelist: None,
    device_key_max_age_secs: None,
    device_delete_after_disconnect_secs: None,
    issuer_id: None,
    rule_id: None,
  };
  let rename_policy = |name: &str| UpdatePolicy {
    encryption_keys: None,
    all_encryption_keys: None,
    id: policy.id.clone(),
    name: Some(String::from(name)),
    enabled: None,
    groups: None,
    filesystems: None,
    all_filesystems: None,
    environments: None,
    all_environments: None,
    filesystem_write: None,
    secret_write: None,
  };
  for name in &refused {
    let err = rename_device(name).resolve(&admin).await.unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{name:?}");
    let err =
      rename_onboarding(name).resolve(&admin).await.unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{name:?}");
    let err = rename_policy(name).resolve(&admin).await.unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{name:?}");
  }
  assert_eq!(
    rename_device(" labels-device ")
      .resolve(&admin)
      .await
      .unwrap()
      .name,
    "labels-device"
  );
  assert_eq!(
    rename_onboarding(" labels-onboarding-2 ")
      .resolve(&admin)
      .await
      .unwrap()
      .name,
    "labels-onboarding-2"
  );
  assert_eq!(
    rename_policy(" labels-policy-2 ")
      .resolve(&admin)
      .await
      .unwrap()
      .name,
    "labels-policy-2"
  );
  // A periphery onboarding names its device itself
  // (CICADA_DEVICE_NAME): the same rule.
  let onboarding_client =
    write_args(Client::OnboardingKey(onboarding.clone()));
  let err = device_body(" ", "labels-onboarded-pk")
    .resolve(&onboarding_client)
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  let onboarded =
    device_body(" labels-onboarded\n", "labels-onboarded-pk")
      .resolve(&onboarding_client)
      .await
      .unwrap();
  assert_eq!(onboarded.name, "labels-onboarded");

  // ==== groups ====

  // Policies apply by exact group overlap, so a group is stored
  // trimmed (`ops ` would silently miss the `ops` policy), empty
  // ones are dropped (`""` would match every other `""`), and so
  // are repeats, the first kept.
  let messy = || {
    vec![
      String::from(" labels-ops"),
      String::from("labels-ops"),
      String::new(),
      String::from("  "),
      String::from("labels-dev "),
      String::from("labels-ops "),
    ]
  };
  let clean =
    [String::from("labels-ops"), String::from("labels-dev")];
  let user = CreateUser {
    username: String::from("labels-user"),
    password: None,
    avatar: None,
    enabled: true,
    groups: Some(messy()),
    admin: None,
    super_admin: None,
    cidr_whitelist: None,
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(user.groups, clean);
  let user = UpdateUser {
    id: user.id.clone(),
    username: None,
    enabled: None,
    groups: Some(messy()),
    admin: None,
    super_admin: None,
    cidr_whitelist: None,
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(user.groups, clean);
  let grouped = CreateDevice {
    groups: messy(),
    ..device_body("labels-grouped", "labels-grouped-pk")
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(grouped.groups, clean);
  let regrouped = UpdateDevice {
    id: grouped.id.clone(),
    name: None,
    public_keys: None,
    enabled: None,
    groups: Some(messy()),
    cidr_whitelist: None,
    key_max_age_secs: None,
    delete_after_disconnect_secs: None,
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(regrouped.groups, clean);
  let grouped_policy = CreatePolicy {
    encryption_keys: None,
    all_encryption_keys: false,
    groups: Some(messy()),
    ..policy_body("labels-grouped-policy")
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(grouped_policy.groups, clean);
  let regrouped = UpdatePolicy {
    encryption_keys: None,
    all_encryption_keys: None,
    id: grouped_policy.id.clone(),
    name: None,
    enabled: None,
    groups: Some(messy()),
    filesystems: None,
    all_filesystems: None,
    environments: None,
    all_environments: None,
    filesystem_write: None,
    secret_write: None,
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(regrouped.groups, clean);
  let grouped_onboarding = CreateOnboardingKey {
    groups: Some(messy()),
    ..onboarding_body("labels-grouped-onboarding")
  }
  .resolve(&admin)
  .await
  .unwrap()
  .created;
  assert_eq!(grouped_onboarding.groups, clean);
  let grouped_onboarding = UpdateOnboardingKey {
    id: grouped_onboarding.id.clone(),
    name: None,
    public_key: None,
    enabled: None,
    groups: Some(messy()),
    cidr_whitelist: None,
    device_key_max_age_secs: None,
    device_delete_after_disconnect_secs: None,
    issuer_id: None,
    rule_id: None,
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(grouped_onboarding.groups, clean);
  // Which the devices it onboards get.
  let onboarded_grouped = device_body(
    "labels-onboarded-grouped",
    "labels-onboarded-grouped-pk",
  )
  .resolve(&write_args(Client::OnboardingKey(
    grouped_onboarding.clone(),
  )))
  .await
  .unwrap();
  assert_eq!(onboarded_grouped.groups, clean);

  // Cleanup (users stay, as everywhere).
  for device in
    [device.id, onboarded.id, grouped.id, onboarded_grouped.id]
  {
    query::device::delete_device(device.0).await.unwrap();
  }
  for key in [onboarding.id, grouped_onboarding.id] {
    query::onboarding_key::delete_onboarding_key(key.0)
      .await
      .unwrap();
  }
  for policy in [policy.id, grouped_policy.id] {
    query::policy::delete_policy(policy).await.unwrap();
  }
}
