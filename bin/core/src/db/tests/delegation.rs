use super::*;

/// The base policy of a new install
/// ([create_base_policy](crate::base_policy::create_base_policy)):
/// created only while no policy exists, applying the `base` role to
/// everyone (a device holds nothing from it). Runs early, on the
/// empty policies table, and leaves the policy in place: the other
/// suites' users hold it, as every user of a new install does.
pub(super) async fn base_policy_suite() {
  use cicada_client::entities::{
    capability::Capability, policy::SCOPE_ALL,
  };

  use crate::base_policy::{BASE_POLICY_NAME, create_base_policy};

  assert!(!query::policy::any_policy().await.unwrap());
  let policy = create_base_policy()
    .await
    .unwrap()
    .expect("a new install gets the base policy");
  let all = [String::from(SCOPE_ALL)];
  assert_eq!(policy.name, BASE_POLICY_NAME);
  assert_eq!(policy.groups, all);
  assert_eq!(policy.roles, [BASE_POLICY_NAME]);
  assert!(policy.encryption_keys.is_empty());
  assert!(policy.providers.is_empty());
  assert!(policy.managed_groups.is_empty());
  // Once: a policy exists now.
  assert!(create_base_policy().await.unwrap().is_none());
  // Deleted once a user exists, it stays deleted: only a new install
  // gets it.
  let user = user_client("base-policy-user", false, Vec::new()).await;
  query::policy::delete_policy(policy.id.clone())
    .await
    .unwrap();
  assert!(create_base_policy().await.unwrap().is_none());
  query::user::delete_user(user.as_user().unwrap().id.clone())
    .await
    .unwrap();
  // No policy and no user again is a new install: back for the
  // other suites' users.
  create_base_policy()
    .await
    .unwrap()
    .expect("a new install gets the base policy");
  // Recorded as Core's own work, then dropped for the log suites,
  // which count every row.
  let recorded = wait_logs("CreateBasePolicy", 2).await;
  assert_eq!(recorded.len(), 2, "{recorded:?}");
  assert_eq!(
    recorded[0].actor.kind,
    cicada_client::entities::ClientType::System
  );
  sqlx::query("DELETE FROM logs WHERE method = 'CreateBasePolicy'")
    .execute(crate::db::pool())
    .await
    .unwrap();

  // Every user holds the base role, a groupless one included, and
  // the base role alone: names and listings, nothing to manage.
  // (No user is created: the users suites start from none.)
  let access = crate::permission::grants_of(&[], true, true)
    .await
    .unwrap()
    .access();
  for capability in [
    Capability::SearchRead,
    Capability::CountRead,
    Capability::HealthRead,
    Capability::ArchiveList,
  ] {
    assert!(access.everywhere(capability), "{capability}");
  }
  for capability in [
    Capability::ProviderList,
    Capability::EncryptionKeyList,
    Capability::UserList,
    Capability::UserRead,
    Capability::ProviderRead,
    Capability::EncryptionKeyRead,
    Capability::PolicyRead,
    Capability::SecretList,
  ] {
    assert!(!access.holds(capability), "{capability}");
  }
  assert_eq!(access.managed_groups(), None);
  // A device is reached too, and holds none of it: no secret or
  // file capability among it.
  let device = crate::permission::grants_of(&[], true, false)
    .await
    .unwrap()
    .access();
  assert!(!device.holds(Capability::SearchRead));
  // ListGroups names no group `*`.
  let groups = query::group::list_groups(&[], Page::ALL, false)
    .await
    .unwrap();
  assert!(!groups.iter().any(|group| group.name == SCOPE_ALL));
}

/// A policy for the delegation suite: `groups` hold `roles` and
/// `capabilities` on the scopes (`None` for none of a kind).
#[allow(clippy::too_many_arguments)]
pub(super) async fn grant(
  name: &str,
  groups: &[&str],
  roles: &[&str],
  capabilities: &[cicada_client::entities::capability::Capability],
  environments: &[&EnvironmentId],
  filesystems: &[&cicada_client::entities::filesystem::FilesystemId],
  encryption_keys: &[&cicada_client::entities::encryption_key::EncryptionKeyId],
  managed_groups: &[&str],
) -> cicada_client::entities::policy::PolicyRecord {
  let strings = |list: &[&str]| {
    Some(
      list
        .iter()
        .map(|entry| entry.to_string())
        .collect::<Vec<_>>(),
    )
  };
  query::policy::create_policy(CreatePolicy {
    name: String::from(name),
    enabled: true,
    groups: strings(groups),
    roles: strings(roles),
    capabilities: Some(capabilities.to_vec()),
    environments: scope(Some(
      environments.iter().map(|id| (*id).clone()).collect(),
    )),
    filesystems: scope(Some(
      filesystems.iter().map(|id| (*id).clone()).collect(),
    )),
    encryption_keys: scope(Some(
      encryption_keys.iter().map(|id| (*id).clone()).collect(),
    )),
    providers: None,
    managed_groups: strings(managed_groups),
  })
  .await
  .unwrap()
}

/// Holds a row lock (`lock`, a `SELECT ... FOR UPDATE` on the row a
/// guarded write locks), waits until `write` (spawned) queues behind
/// it, then runs `change` (binding `id`) in the same transaction and
/// lets the write go: the write's checks see the changed row, not
/// the one its early read did. Like guards' `promoted_meanwhile`, on
/// a row lock.
pub(super) async fn changed_meanwhile<T: Send + 'static>(
  lock: &str,
  change: &str,
  id: uuid::Uuid,
  write: impl std::future::Future<Output = T> + Send + 'static,
) -> T {
  let mut tx = crate::db::pool().begin().await.unwrap();
  sqlx::query(sqlx::AssertSqlSafe(lock.to_string()))
    .bind(id)
    .execute(&mut *tx)
    .await
    .unwrap();
  let write = tokio::spawn(write);
  assert_blocked(&write, &[backend_pid(&mut tx).await], "the write")
    .await;
  sqlx::query(sqlx::AssertSqlSafe(change.to_string()))
    .bind(id)
    .execute(&mut *tx)
    .await
    .unwrap();
  tx.commit().await.unwrap();
  write.await.unwrap()
}

/// The delegation rules turned into tests, one escalation each:
/// whoever manages part of Core grants nothing beyond what they
/// hold, reaches no principal outside their managed groups, and
/// references no key or provider they may not attach. Checked
/// again on the locked rows, shown with deterministic
/// interleavings.
pub(super) async fn delegation_suite() {
  use axum::http::StatusCode;
  use cicada_client::{
    api::{
      read::{GetDevice, ListDevices, ListRecoveryKeys},
      write::{
        BatchDeletePolicies, BatchRestoreEnvironments,
        BatchRestoreFilesystems, CreateDevice, CreateRecoveryKey,
        CreateSecretMapping, DeleteDevice, DeletePolicy, MoveNode,
        RestoreEnvironment, RestoreFilesystem, TestSecretMapping,
        UpdateDevice, UpdateEnvironment, UpdateFilesystem,
        UpdateOnboardingKey, UpdatePolicy, UpdateSecret,
        UpdateSecretMapping, UpdateUser,
      },
    },
    entities::{
      capability::Capability, node::NodeKind, policy::PolicyId,
    },
  };
  use mogh_resolver::Resolve as _;
  use strum::IntoEnumIterator as _;

  use crate::permission::Access;

  ensure_base_policy().await;
  let list_devices = || ListDevices {
    terms: Vec::new(),
    groups: Vec::new(),
    limit: None,
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
  };

  fn forbidden<T>(result: mogh_error::Result<T>, what: &str) {
    match result {
      Ok(_) => panic!("{what} must be refused"),
      Err(e) => assert_eq!(
        e.status,
        StatusCode::FORBIDDEN,
        "{what}: {:#}",
        e.error
      ),
    }
  }

  /// [forbidden], for the reason naming `missing`.
  fn forbidden_for<T>(
    result: mogh_error::Result<T>,
    what: &str,
    missing: &str,
  ) {
    match result {
      Ok(_) => panic!("{what} must be refused"),
      Err(e) => {
        let message = format!("{:#}", e.error);
        assert_eq!(
          e.status,
          StatusCode::FORBIDDEN,
          "{what}: {message}"
        );
        assert!(message.contains(missing), "{what}: {message}");
      }
    }
  }

  // ==== identity scope ====

  // A manager of devices, onboarding keys and users within `dlg-ops`
  // (and `dlg-readers`, whose policy grants what the manager lacks).
  let ops_env = environment("dlg-ops-env").await;
  let readers_env = environment("dlg-readers-env").await;
  grant(
    "dlg-managers",
    &["dlg-manager"],
    &["device-manager", "user-manager"],
    &[],
    &[],
    &[],
    &[],
    &["dlg-ops", "dlg-readers"],
  )
  .await;
  grant(
    "dlg-readers",
    &["dlg-readers"],
    &["reader"],
    &[],
    &[&readers_env],
    &[],
    &[],
    &[],
  )
  .await;
  let manager = user_client(
    "dlg-manager",
    false,
    vec![String::from("dlg-manager")],
  )
  .await;
  let margs = || write_args(manager.clone());
  let device_body = |name: &str, groups: &[&str]| CreateDevice {
    name: String::from(name),
    public_keys: vec![test_public_key(name)],
    enabled: true,
    groups: groups.iter().map(|group| group.to_string()).collect(),
    cidr_whitelist: Vec::new(),
    key_max_age_secs: 0,
    delete_after_disconnect_secs: 0,
  };
  let update_device =
    |id: &cicada_client::entities::device::DeviceId| UpdateDevice {
      id: id.clone(),
      name: None,
      public_keys: None,
      enabled: None,
      groups: None,
      cidr_whitelist: None,
      key_max_age_secs: None,
      delete_after_disconnect_secs: None,
    };

  // Putting a device in a group the manager does not cover.
  forbidden(
    device_body("dlg-device-dev", &["dlg-dev"])
      .resolve(&margs())
      .await,
    "a device created outside the managed groups",
  );
  let ops_device = device_body("dlg-device-ops", &["dlg-ops"])
    .resolve(&margs())
    .await
    .unwrap();
  forbidden(
    UpdateDevice {
      groups: Some(vec![
        String::from("dlg-ops"),
        String::from("dlg-dev"),
      ]),
      ..update_device(&ops_device.id)
    }
    .resolve(&margs())
    .await,
    "a device moved into an unmanaged group",
  );
  // A managed group granting what the manager lacks: the subset
  // rule.
  forbidden(
    UpdateDevice {
      groups: Some(vec![String::from("dlg-readers")]),
      ..update_device(&ops_device.id)
    }
    .resolve(&margs())
    .await,
    "a device given a group granting more than the manager holds",
  );
  // A device outside the managed groups is neither listed nor
  // reached.
  let dev_device = query::device::create_device(device_body(
    "dlg-device-dev",
    &["dlg-dev"],
  ))
  .await
  .unwrap();
  forbidden(
    UpdateDevice {
      enabled: Some(false),
      ..update_device(&dev_device.id)
    }
    .resolve(&margs())
    .await,
    "a device outside the managed groups updated",
  );
  forbidden(
    DeleteDevice {
      id: dev_device.id.clone(),
    }
    .resolve(&margs())
    .await,
    "a device outside the managed groups deleted",
  );
  let listed = list_devices()
    .resolve(&read_args(manager.clone()))
    .await
    .unwrap();
  assert!(listed.iter().any(|device| device.id.0 == ops_device.id.0));
  assert!(
    !listed.iter().any(|device| device.id.0 == dev_device.id.0)
  );
  // A refusal about a device out of reach names neither its groups
  // nor what they grant: one fixed text, the reach checked before
  // the subset rule a new key runs over the device's groups (here
  // `dlg-readers` grants what the manager lacks).
  let mixed_device = query::device::create_device(device_body(
    "dlg-device-mixed",
    &["dlg-dev", "dlg-readers"],
  ))
  .await
  .unwrap();
  let refusal = |result: mogh_error::Result<_>, what: &str| {
    let e = result
      .map(|_: cicada_client::entities::device::DeviceRecord| ())
      .unwrap_err();
    assert_eq!(e.status, StatusCode::FORBIDDEN, "{what}");
    format!("{:#}", e.error)
  };
  let outside = "Permission denied: outside your managed groups";
  assert_eq!(
    refusal(
      UpdateDevice {
        public_keys: Some(vec![test_public_key(
          "dlg-device-mixed-2"
        )]),
        ..update_device(&mixed_device.id)
      }
      .resolve(&margs())
      .await,
      "new keys on a device out of reach",
    ),
    outside
  );
  for device in [&mixed_device, &dev_device] {
    assert_eq!(
      refusal(
        UpdateDevice {
          enabled: Some(false),
          ..update_device(&device.id)
        }
        .resolve(&margs())
        .await,
        "a device out of reach updated",
      ),
      outside
    );
    assert_eq!(
      refusal(
        GetDevice {
          id: device.id.clone(),
        }
        .resolve(&read_args(manager.clone()))
        .await,
        "a device out of reach read",
      ),
      outside
    );
  }
  query::device::delete_device(mixed_device.id.0.clone())
    .await
    .unwrap();

  // ==== credential takeovers ====

  // New public keys, a recovery key or a re-keyed onboarding key
  // hand the caller everything the principal's groups grant: all of
  // them must grant nothing the caller lacks, not only the groups
  // a write adds. The settings of the same principals stay the
  // manager's.
  let readers_device = query::device::create_device(device_body(
    "dlg-device-readers",
    &["dlg-readers"],
  ))
  .await
  .unwrap();
  forbidden(
    UpdateDevice {
      public_keys: Some(vec![test_public_key(
        "dlg-device-readers-2",
      )]),
      ..update_device(&readers_device.id)
    }
    .resolve(&margs())
    .await,
    "new public keys on a device whose groups grant more than the \
    manager holds",
  );
  forbidden(
    CreateRecoveryKey {
      device: readers_device.id.clone(),
      expires: 0,
    }
    .resolve(&margs())
    .await,
    "a recovery key for a device whose groups grant more than the \
    manager holds",
  );
  UpdateDevice {
    enabled: Some(false),
    ..update_device(&readers_device.id)
  }
  .resolve(&margs())
  .await
  .unwrap();
  UpdateDevice {
    public_keys: Some(vec![test_public_key("dlg-device-ops-2")]),
    ..update_device(&ops_device.id)
  }
  .resolve(&margs())
  .await
  .unwrap();
  CreateRecoveryKey {
    device: ops_device.id.clone(),
    expires: 0,
  }
  .resolve(&margs())
  .await
  .unwrap();
  let onboarding_key = |name: &str, groups: &[&str]| {
    query::onboarding_key::create_onboarding_key(
      query::onboarding_key::CreateOnboardingKeyQuery {
        name: String::from(name),
        public_key: Some(test_public_key(name)),
        post_quantum: None,
        issuer_id: None,
        rule_id: None,
        enabled: true,
        expires_at: None,
        groups: Some(
          groups.iter().map(|group| group.to_string()).collect(),
        ),
        cidr_whitelist: Vec::new(),
        device_key_max_age_secs: 0,
        device_delete_after_disconnect_secs: 0,
      },
    )
  };
  let update_onboarding_key =
    |id: &cicada_client::entities::onboarding_key::OnboardingKeyId| {
      UpdateOnboardingKey {
        id: id.clone(),
        name: None,
        public_key: None,
        enabled: None,
        groups: None,
        cidr_whitelist: None,
        device_key_max_age_secs: None,
        device_delete_after_disconnect_secs: None,
        issuer_id: None,
        rule_id: None,
      }
    };
  let readers_key =
    onboarding_key("dlg-onboarding-readers", &["dlg-readers"])
      .await
      .unwrap();
  forbidden(
    UpdateOnboardingKey {
      public_key: Some(test_public_key("dlg-onboarding-readers-2")),
      ..update_onboarding_key(&readers_key.id)
    }
    .resolve(&margs())
    .await,
    "a new public key on an onboarding key whose groups grant more \
    than the manager holds",
  );
  UpdateOnboardingKey {
    enabled: Some(false),
    ..update_onboarding_key(&readers_key.id)
  }
  .resolve(&margs())
  .await
  .unwrap();
  // A key out of reach is a 403 before anything else answers about
  // it: rebinding a key pair to a rule would be a 400.
  let dev_key = onboarding_key("dlg-onboarding-dev", &["dlg-dev"])
    .await
    .unwrap();
  forbidden(
    UpdateOnboardingKey {
      rule_id: Some(String::from("dlg-no-such-rule")),
      ..update_onboarding_key(&dev_key.id)
    }
    .resolve(&margs())
    .await,
    "an onboarding key out of reach rebound",
  );

  // `device:credential` stands alone: it re-keys the devices it
  // reaches without `device:update`, which their settings take.
  grant(
    "dlg-credentials",
    &["dlg-credential-holder"],
    &[],
    &[Capability::DeviceCredential],
    &[],
    &[],
    &[],
    &["dlg-ops"],
  )
  .await;
  let credentials = write_args(
    user_client(
      "dlg-credential-user",
      false,
      vec![String::from("dlg-credential-holder")],
    )
    .await,
  );
  UpdateDevice {
    public_keys: Some(vec![test_public_key("dlg-device-ops-3")]),
    ..update_device(&ops_device.id)
  }
  .resolve(&credentials)
  .await
  .unwrap();
  CreateRecoveryKey {
    device: ops_device.id.clone(),
    expires: 0,
  }
  .resolve(&credentials)
  .await
  .unwrap();
  forbidden(
    UpdateDevice {
      enabled: Some(true),
      ..update_device(&ops_device.id)
    }
    .resolve(&credentials)
    .await,
    "a device's settings with device:credential alone",
  );
  for device in [&readers_device, &dev_device] {
    query::device::delete_device(device.id.0.clone())
      .await
      .unwrap();
  }
  for key in [&readers_key, &dev_key] {
    query::onboarding_key::delete_onboarding_key(key.id.0.clone())
      .await
      .unwrap();
  }

  // ==== archived grants ====

  // A group's grants on archived resources count when it is
  // assigned: a restore would bring them back, so the manager must
  // hold them too.
  let shelved_env = environment("dlg-shelved-env").await;
  let shelf_managers = grant(
    "dlg-shelf-managers",
    &["dlg-manager"],
    &["device-manager"],
    &[],
    &[],
    &[],
    &[],
    &["dlg-shelved"],
  )
  .await;
  let shelved_grants = grant(
    "dlg-shelved-grants",
    &["dlg-shelved"],
    &["reader"],
    &[],
    &[&shelved_env],
    &[],
    &[],
    &[],
  )
  .await;
  query::environment::delete_environment(shelved_env.clone())
    .await
    .unwrap();
  forbidden(
    device_body("dlg-device-shelved", &["dlg-shelved"])
      .resolve(&margs())
      .await,
    "a device given a group granting on an archived environment",
  );
  query::policy::delete_policy(shelved_grants.id)
    .await
    .unwrap();
  let shelved_device =
    device_body("dlg-device-shelved", &["dlg-shelved"])
      .resolve(&margs())
      .await
      .unwrap();
  query::device::delete_device(shelved_device.id.0.clone())
    .await
    .unwrap();
  query::environment::delete_environment(shelved_env.clone())
    .await
    .unwrap();
  query::policy::delete_policy(shelf_managers.id)
    .await
    .unwrap();

  // GetMyAccess serves the manager the same access: its managed
  // groups, and what every user holds.
  let mine = cicada_client::api::read::GetMyAccess {}
    .resolve(&read_args(manager.clone()))
    .await
    .unwrap();
  assert!(!mine.admin);
  let device_update = mine
    .grants
    .iter()
    .find(|grant| grant.capability == Capability::DeviceUpdate)
    .expect("the manager updates devices");
  assert!(!device_update.all);
  assert_eq!(device_update.ids, ["dlg-ops", "dlg-readers"]);
  assert!(mine.grants.iter().any(|grant| {
    grant.capability == Capability::SearchRead && grant.all
  }));
  assert!(
    !mine
      .grants
      .iter()
      .any(|grant| grant.capability == Capability::SecretRead)
  );

  // Assigning yourself a group: the manager's own groups are not
  // managed, so it cannot reach itself at all.
  let manager_id = match &manager {
    crate::auth::middleware::Client::User(user) => user.id.clone(),
    _ => unreachable!(),
  };
  let update_user =
    |id: &cicada_client::entities::user::UserId| UpdateUser {
      id: id.clone(),
      username: None,
      enabled: None,
      groups: None,
      admin: None,
      cidr_whitelist: None,
    };
  forbidden(
    UpdateUser {
      groups: Some(vec![
        String::from("dlg-manager"),
        String::from("dlg-readers"),
      ]),
      ..update_user(&manager_id)
    }
    .resolve(&margs())
    .await,
    "a manager assigning itself a group",
  );
  // A managed user given the readers' group: more than the
  // manager holds.
  let ops_user =
    user_client("dlg-ops-user", false, vec![String::from("dlg-ops")])
      .await;
  let ops_user_id = match &ops_user {
    crate::auth::middleware::Client::User(user) => user.id.clone(),
    _ => unreachable!(),
  };
  forbidden(
    UpdateUser {
      groups: Some(vec![
        String::from("dlg-ops"),
        String::from("dlg-readers"),
      ]),
      ..update_user(&ops_user_id)
    }
    .resolve(&margs())
    .await,
    "a user given a group granting more than the manager holds",
  );
  // A group named like an environment reads it (implied access):
  // the subset rule counts it.
  let implied_env = environment("dlg-ops-implied").await;
  forbidden(
    UpdateUser {
      groups: Some(vec![
        String::from("dlg-ops"),
        String::from("dlg-ops-implied"),
      ]),
      ..update_user(&ops_user_id)
    }
    .resolve(&margs())
    .await,
    "a user given a group of an environment's path",
  );
  // `*` is no group name.
  let err = UpdateUser {
    groups: Some(vec![String::from("*")]),
    ..update_user(&ops_user_id)
  }
  .resolve(&margs())
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  // Within the managed groups and granting nothing new: fine.
  UpdateUser {
    enabled: Some(false),
    ..update_user(&ops_user_id)
  }
  .resolve(&margs())
  .await
  .unwrap();

  // A device holding a capability beyond the secrets and files:
  // never, whatever its policies say.
  grant(
    "dlg-device-managers",
    &["dlg-device-group"],
    &["device-manager", "reader"],
    &[],
    &[&ops_env],
    &[],
    &[],
    &["*"],
  )
  .await;
  let device_client = crate::auth::middleware::Client::Device(
    query::device::create_device(device_body(
      "dlg-device-client",
      &["dlg-device-group"],
    ))
    .await
    .unwrap(),
  );
  let device_access = Access::of(&device_client).await.unwrap();
  assert!(device_access.allows(Capability::SecretRead, &ops_env));
  for capability in Capability::iter()
    .filter(|capability| capability.area() == "device")
  {
    assert!(!device_access.holds(capability), "{capability}");
  }
  forbidden(
    list_devices().resolve(&read_args(device_client)).await,
    "a device listing devices",
  );
  // A policy for everyone (`groups = ["*"]`) reaches every device
  // as well, one of no group included: its secret and file
  // capabilities, like any policy's, and nothing else.
  let everyone_env = environment("dlg-everyone-env").await;
  let everyone = grant(
    "dlg-everyone-reads",
    &["*"],
    &["reader"],
    &[],
    &[&everyone_env],
    &[],
    &[],
    &[],
  )
  .await;
  let groupless_device = query::device::create_device(device_body(
    "dlg-groupless-device",
    &[],
  ))
  .await
  .unwrap();
  let groupless_id = groupless_device.id.0.clone();
  let groupless_access = Access::of(
    &crate::auth::middleware::Client::Device(groupless_device),
  )
  .await
  .unwrap();
  assert!(
    groupless_access.allows(Capability::SecretRead, &everyone_env)
  );
  assert!(!groupless_access.holds(Capability::SearchRead));
  // Dropped: a policy for everyone reaches the other suites too.
  query::policy::delete_policy(everyone.id).await.unwrap();
  query::device::delete_device(groupless_id).await.unwrap();

  // Public keys count as values: `device:list` lists a device
  // without them, and the recovery keys are refused. `device:read`
  // reaching the device serves both.
  let commanders = grant(
    "dlg-device-commanders",
    &["dlg-commanders"],
    &[],
    &[Capability::DeviceList, Capability::DeviceCommand],
    &[],
    &[],
    &[],
    &["dlg-device-group"],
  )
  .await;
  let commander = user_client(
    "dlg-commander",
    false,
    vec![String::from("dlg-commanders")],
  )
  .await;
  let commanded_device = query::device::create_device(device_body(
    "dlg-commanded-device",
    &["dlg-device-group"],
  ))
  .await
  .unwrap();
  let listed_device =
    |devices: Vec<cicada_client::entities::device::DeviceRecord>| {
      devices
        .into_iter()
        .find(|device| device.id.0 == commanded_device.id.0)
        .expect("the commanded device is listed")
    };
  let listed = listed_device(
    list_devices()
      .resolve(&read_args(commander.clone()))
      .await
      .unwrap(),
  );
  assert!(listed.public_keys.is_empty(), "keys without device:read");
  let fetched = GetDevice {
    id: commanded_device.id.clone(),
  }
  .resolve(&read_args(commander.clone()))
  .await
  .unwrap();
  assert!(fetched.public_keys.is_empty());
  forbidden(
    ListRecoveryKeys {
      device: commanded_device.id.clone(),
    }
    .resolve(&read_args(commander.clone()))
    .await,
    "the recovery keys without device:read",
  );
  let readers = grant(
    "dlg-device-readers",
    &["dlg-commanders"],
    &[],
    &[Capability::DeviceRead],
    &[],
    &[],
    &[],
    &["dlg-device-group"],
  )
  .await;
  let listed = listed_device(
    list_devices()
      .resolve(&read_args(commander.clone()))
      .await
      .unwrap(),
  );
  assert_eq!(listed.public_keys.len(), 1, "keys with device:read");
  let fetched = GetDevice {
    id: commanded_device.id.clone(),
  }
  .resolve(&read_args(commander.clone()))
  .await
  .unwrap();
  assert_eq!(fetched.public_keys.len(), 1);
  ListRecoveryKeys {
    device: commanded_device.id.clone(),
  }
  .resolve(&read_args(commander.clone()))
  .await
  .unwrap();
  for policy in [commanders, readers] {
    query::policy::delete_policy(policy.id).await.unwrap();
  }
  query::device::delete_device(commanded_device.id.0.clone())
    .await
    .unwrap();
  query::user::delete_user(commander.as_user().unwrap().id.clone())
    .await
    .unwrap();

  // ==== membership: `user:assign` reaches groups, not users ====
  // Two leads share a user: each adds and removes its own group,
  // sees the user among its members, and touches nothing else.
  {
    use cicada_client::{
      api::{
        read::{ExplainAccess, ListGroupMembers},
        write::AssignUserGroups,
      },
      entities::access::{AccessPrincipal, AccessTarget},
    };
    let payments_lead = grant(
      "dlg-payments-lead",
      &["dlg-payments-leads"],
      &[],
      &[Capability::UserAssign],
      &[],
      &[],
      &[],
      &["dlg-payments"],
    )
    .await;
    let billing_lead = grant(
      "dlg-billing-lead",
      &["dlg-billing-leads"],
      &[],
      &[Capability::UserAssign],
      &[],
      &[],
      &[],
      &["dlg-billing"],
    )
    .await;
    let pay = user_client(
      "dlg-pay-lead",
      false,
      vec![String::from("dlg-payments-leads")],
    )
    .await;
    let bill = user_client(
      "dlg-bill-lead",
      false,
      vec![String::from("dlg-billing-leads")],
    )
    .await;
    let shared = user_client(
      "dlg-shared",
      false,
      vec![String::from("dlg-billing")],
    )
    .await;
    let shared_id = shared.as_user().unwrap().id.clone();
    let root = user_client("dlg-assign-root", true, Vec::new()).await;
    let assign =
      |user: &str, add: &[&str], remove: &[&str]| AssignUserGroups {
        user: String::from(user),
        add: add.iter().map(|group| group.to_string()).collect(),
        remove: remove
          .iter()
          .map(|group| group.to_string())
          .collect(),
      };
    let groups_of =
      async |id: &cicada_client::entities::user::UserId| {
        query::user::get_user(&id.0).await.unwrap().groups
      };
    // The payments lead adds its group to a user it cannot read, by
    // username: the answer shows its own group alone.
    let membership = assign("dlg-shared", &["dlg-payments"], &[])
      .resolve(&write_args(pay.clone()))
      .await
      .unwrap();
    assert_eq!(membership.groups, ["dlg-payments"]);
    assert_eq!(
      groups_of(&shared_id).await,
      ["dlg-billing", "dlg-payments"]
    );
    // Inspection agrees: the lead's grant matches the user though
    // the user's groups exceed the lead's reach.
    let answer = ExplainAccess {
      principal: AccessPrincipal::User(
        pay.as_user().unwrap().id.0.clone(),
      ),
      capability: Capability::UserAssign,
      target: Some(AccessTarget::User(shared_id.0.clone())),
    }
    .resolve(&read_args(root.clone()))
    .await
    .unwrap();
    assert!(answer.allowed && answer.denial.is_none());
    assert_eq!(answer.matched.len(), 1);
    assert!(
      answer.elsewhere.is_empty() && answer.outside_groups.is_empty()
    );
    // Not another's group, added or removed, nor a lead's own user
    // through a group it does not manage.
    for (add, remove) in [
      (&["dlg-billing"][..], &[][..]),
      (&[], &["dlg-billing"]),
      (&["dlg-payments", "dlg-billing"], &[]),
    ] {
      forbidden(
        assign("dlg-shared", add, remove)
          .resolve(&write_args(pay.clone()))
          .await,
        "assigning a group outside the managed groups",
      );
    }
    // Naming no group, or one in both lists, is a 400.
    for (add, remove) in
      [(&[][..], &[][..]), (&["dlg-payments"], &["dlg-payments"])]
    {
      let err = assign("dlg-shared", add, remove)
        .resolve(&write_args(pay.clone()))
        .await
        .unwrap_err();
      assert_eq!(err.status, StatusCode::BAD_REQUEST);
    }
    // The billing lead removes its group; the other one stays.
    let membership = assign(&shared_id.0, &[], &["dlg-billing"])
      .resolve(&write_args(bill.clone()))
      .await
      .unwrap();
    assert!(membership.groups.is_empty());
    assert_eq!(groups_of(&shared_id).await, ["dlg-payments"]);
    // Members: the payments lead lists the user by name alone, the
    // billing lead manages no such group.
    let members = ListGroupMembers {
      group: String::from("dlg-payments"),
    }
    .resolve(&read_args(pay.clone()))
    .await
    .unwrap();
    let member = members
      .iter()
      .find(|member| member.id.0 == shared_id.0)
      .expect("the shared user is a member");
    assert_eq!(member.username, "dlg-shared");
    assert_eq!(member.groups, ["dlg-payments"]);
    forbidden(
      ListGroupMembers {
        group: String::from("dlg-payments"),
      }
      .resolve(&read_args(bill.clone()))
      .await,
      "listing the members of an unmanaged group",
    );
    // An admin user is never reached.
    forbidden(
      assign("dlg-assign-root", &["dlg-payments"], &[])
        .resolve(&write_args(pay.clone()))
        .await,
      "assigning a group to an admin",
    );
    // A gained group grants nothing the lead lacks: `dlg-wide` reads
    // an environment the payments lead holds nothing on.
    let wide_env = environment("dlg-wide-env").await;
    let wide = grant(
      "dlg-wide",
      &["dlg-wide"],
      &["reader"],
      &[],
      &[&wide_env],
      &[],
      &[],
      &[],
    )
    .await;
    let wide_lead = grant(
      "dlg-wide-lead",
      &["dlg-payments-leads"],
      &[],
      &[Capability::UserAssign],
      &[],
      &[],
      &[],
      &["dlg-wide"],
    )
    .await;
    forbidden(
      assign("dlg-shared", &["dlg-wide"], &[])
        .resolve(&write_args(pay.clone()))
        .await,
      "assigning a group granting more than the lead holds",
    );
    for policy in [payments_lead, billing_lead, wide, wide_lead] {
      query::policy::delete_policy(policy.id).await.unwrap();
    }
    for client in [pay, bill, shared, root] {
      query::user::delete_user(client.as_user().unwrap().id.clone())
        .await
        .unwrap();
    }
    purge_env(&wide_env).await;
  }

  // ==== group prefix entries: `<prefix>/*` reaches the groups below ====
  // A lead managing `dlg-team` and `dlg-team/*` creates a tier below
  // the prefix and reaches its users and policies, hands a prefix
  // entry on, and reaches neither a name sharing the text nor, by
  // the prefix alone, the prefix's own group.
  {
    use cicada_client::{
      api::{
        read::{
          ExplainAccess, ListGroupMembers, ListGroups, ListPolicies,
        },
        write::{AssignUserGroups, CreatePolicy},
      },
      entities::access::{AccessPrincipal, AccessTarget},
    };
    let team_env = environment("dlg-team-env").await;
    let lead_policy = grant(
      "dlg-team-lead",
      &["dlg-team-leads"],
      &["reader"],
      &[
        Capability::UserRead,
        Capability::UserUpdate,
        Capability::UserAssign,
        Capability::PolicyRead,
        Capability::PolicyCreate,
        Capability::PolicyUpdate,
        Capability::PolicyDelete,
      ],
      &[&team_env],
      &[],
      &[],
      &["dlg-team", "dlg-team/*"],
    )
    .await;
    let lead = user_client(
      "dlg-team-lead-user",
      false,
      vec![String::from("dlg-team-leads")],
    )
    .await;
    let root = user_client("dlg-team-root", true, Vec::new()).await;
    let member = user_client(
      "dlg-team-member",
      false,
      vec![String::from("dlg-team/editors")],
    )
    .await;
    let member_id = member.as_user().unwrap().id.clone();
    let stranger = user_client(
      "dlg-team-stranger",
      false,
      vec![String::from("dlg-teams")],
    )
    .await;
    let stranger_id = stranger.as_user().unwrap().id.clone();
    let plain = user_client(
      "dlg-team-plain",
      false,
      vec![String::from("dlg-team")],
    )
    .await;
    let plain_id = plain.as_user().unwrap().id.clone();
    let user_update =
      |id: &cicada_client::entities::user::UserId| UpdateUser {
        id: id.clone(),
        username: None,
        enabled: Some(true),
        groups: None,
        admin: None,
        cidr_whitelist: None,
      };
    // The identity writes reach a user below the prefix and the
    // prefix's own group by its name, not a name sharing the text.
    for id in [&member_id, &plain_id] {
      user_update(id)
        .resolve(&write_args(lead.clone()))
        .await
        .unwrap();
    }
    forbidden(
      user_update(&stranger_id)
        .resolve(&write_args(lead.clone()))
        .await,
      "updating a user of a group sharing the prefix's text",
    );
    // The listings' filters agree: the members of the tier, and the
    // groups below the prefix.
    let members = ListGroupMembers {
      group: String::from("dlg-team/editors"),
    }
    .resolve(&read_args(lead.clone()))
    .await
    .unwrap();
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].id.0, member_id.0);
    assert_eq!(members[0].groups, ["dlg-team/editors"]);
    let groups = ListGroups {
      terms: vec![String::from("dlg-team")],
      names: Vec::new(),
      limit: Some(0),
      page: None,
    }
    .resolve(&read_args(lead.clone()))
    .await
    .unwrap()
    .into_iter()
    .map(|group| group.name)
    .collect::<Vec<_>>();
    assert!(groups.contains(&String::from("dlg-team")), "{groups:?}");
    assert!(
      groups.contains(&String::from("dlg-team/editors")),
      "{groups:?}"
    );
    assert!(
      !groups.contains(&String::from("dlg-teams")),
      "{groups:?}"
    );
    assert!(
      !groups.contains(&String::from("dlg-team-leads")),
      "{groups:?}"
    );
    // The lead creates the tier's policy and hands a prefix entry
    // below its own on; not a policy of a group outside, nor a
    // prefix entry it does not hold.
    let create =
      |name: &str, groups: &[&str], managed: &[&str]| CreatePolicy {
        name: String::from(name),
        enabled: true,
        groups: Some(
          groups.iter().map(|group| group.to_string()).collect(),
        ),
        roles: Some(vec![String::from("reader")]),
        capabilities: (!managed.is_empty())
          .then(|| vec![Capability::UserAssign]),
        environments: Some(vec![team_env.0.clone()]),
        filesystems: None,
        encryption_keys: None,
        providers: None,
        managed_groups: (!managed.is_empty()).then(|| {
          managed.iter().map(|entry| entry.to_string()).collect()
        }),
      };
    let editors =
      create("dlg-team-editors", &["dlg-team/editors"], &[])
        .resolve(&write_args(lead.clone()))
        .await
        .unwrap();
    let sub_lead = create(
      "dlg-team-sub-lead",
      &["dlg-team/editors"],
      &["dlg-team/eu/*", "dlg-team/eu"],
    )
    .resolve(&write_args(lead.clone()))
    .await
    .unwrap();
    forbidden(
      create("dlg-teams-readers", &["dlg-teams"], &[])
        .resolve(&write_args(lead.clone()))
        .await,
      "a policy of a group sharing the prefix's text",
    );
    forbidden(
      create(
        "dlg-team-over",
        &["dlg-team/editors"],
        &["dlg-other/*"],
      )
      .resolve(&write_args(lead.clone()))
      .await,
      "handing on a prefix entry the lead does not hold",
    );
    forbidden(
      create(
        "dlg-team-over",
        &["dlg-team/editors"],
        &["dlg-team-leads"],
      )
      .resolve(&write_args(lead.clone()))
      .await,
      "handing on a group outside the prefix",
    );
    // The spellings: no prefix entry among a policy's groups, and
    // a prefix entry names a prefix.
    for (groups, managed) in [
      (&["dlg-team/*"][..], &[][..]),
      (&["dlg-team/editors"], &["/*"]),
    ] {
      let err = create("dlg-team-bad", groups, managed)
        .resolve(&write_args(lead.clone()))
        .await
        .unwrap_err();
      assert_eq!(err.status, StatusCode::BAD_REQUEST, "{groups:?}");
    }
    let listed = ListPolicies {
      terms: vec![String::from("dlg-team")],
      groups: Vec::new(),
      limit: Some(0),
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
    }
    .resolve(&read_args(lead.clone()))
    .await
    .unwrap()
    .into_iter()
    .map(|policy| policy.name)
    .collect::<Vec<_>>();
    assert!(
      listed.contains(&String::from("dlg-team-editors")),
      "{listed:?}"
    );
    assert!(
      !listed.contains(&String::from("dlg-team-lead")),
      "{listed:?}"
    );
    // A new group below the prefix on any user, named on the spot.
    let membership = AssignUserGroups {
      user: String::from("dlg-team-stranger"),
      add: vec![String::from("dlg-team/eu")],
      remove: Vec::new(),
    }
    .resolve(&write_args(lead.clone()))
    .await
    .unwrap();
    assert_eq!(membership.groups, ["dlg-team/eu"]);
    forbidden(
      AssignUserGroups {
        user: String::from("dlg-team-stranger"),
        add: vec![String::from("dlg-teams")],
        remove: Vec::new(),
      }
      .resolve(&write_args(lead.clone()))
      .await,
      "assigning a group outside the prefix",
    );
    // No principal is named like a prefix entry.
    let err = UpdateUser {
      id: member_id.clone(),
      username: None,
      enabled: None,
      groups: Some(vec![String::from("dlg-team/*")]),
      admin: None,
      cidr_whitelist: None,
    }
    .resolve(&write_args(root.clone()))
    .await
    .unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST);
    // Inspection reads the prefix the same way.
    let explain = async |target: &str| {
      ExplainAccess {
        principal: AccessPrincipal::User(
          lead.as_user().unwrap().id.0.clone(),
        ),
        capability: Capability::UserUpdate,
        target: Some(AccessTarget::User(String::from(target))),
      }
      .resolve(&read_args(root.clone()))
      .await
      .unwrap()
    };
    assert!(explain(&member_id.0).await.allowed);
    let outside = explain(&stranger_id.0).await;
    assert!(!outside.allowed);
    assert_eq!(outside.outside_groups, ["dlg-teams"]);
    for policy in [lead_policy, editors, sub_lead] {
      query::policy::delete_policy(policy.id).await.unwrap();
    }
    for client in [lead, root, member, stranger, plain] {
      query::user::delete_user(client.as_user().unwrap().id.clone())
        .await
        .unwrap();
    }
    purge_env(&team_env).await;
  }

  // ==== naming, parent and attach rules ====

  let key = seeded_memory_key("dlg-key", 71).await;
  let other_key = seeded_memory_key("dlg-other-key", 72).await;
  let renamed = environment("dlg-renamed").await;
  let parent = environment("dlg-parent").await;
  let fs = filesystem("dlg-fs").await;
  grant(
    "dlg-renamers",
    &["dlg-renamer"],
    &[],
    &[
      Capability::EnvironmentUpdate,
      Capability::EnvironmentRename,
      Capability::EnvironmentMove,
      Capability::EnvironmentCreate,
      Capability::FilesystemUpdate,
      Capability::FilesystemRename,
      Capability::EncryptionKeyAttach,
    ],
    &[&renamed],
    &[&fs.id],
    &[&key.id],
    &[],
  )
  .await;
  let renamer = user_client(
    "dlg-renamer-user",
    false,
    vec![String::from("dlg-renamer")],
  )
  .await;
  let rargs = || write_args(renamer.clone());
  let update_env = |id: &EnvironmentId| UpdateEnvironment {
    checkpoint_retention: None,
    clear_checkpoint_retention: None,
    id: id.clone(),
    name: None,
    parent: None,
    description: None,
    encryption_key: None,
  };
  let rename_fs = |name: &str| UpdateFilesystem {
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
  };
  let rename_env = |name: &str| UpdateEnvironment {
    name: Some(String::from(name)),
    ..update_env(&renamed)
  };
  // Renaming something into your own group's name: implied access
  // would hand the renamer its secrets.
  forbidden(
    rename_env("dlg-renamer").resolve(&rargs()).await,
    "an environment renamed into a group's name",
  );
  forbidden(
    rename_fs("dlg-renamer").resolve(&rargs()).await,
    "a filesystem renamed into a group's name",
  );
  // The value read alone is not enough: implied access hands a
  // group of the new name the whole reader role there (the lists,
  // the mappings), so the name takes every capability of it.
  let value_readers = grant(
    "dlg-value-readers",
    &["dlg-renamer"],
    &[],
    &[Capability::SecretRead, Capability::FileRead],
    &[&renamed],
    &[&fs.id],
    &[],
    &[],
  )
  .await;
  forbidden_for(
    rename_env("dlg-renamer").resolve(&rargs()).await,
    "an environment renamed with secret:read alone on it",
    "You lack 'secret:list', 'environment:list', 'mapping:list'",
  );
  forbidden_for(
    rename_fs("dlg-renamer").resolve(&rargs()).await,
    "a filesystem renamed with file:read alone on it",
    "You lack 'file:list', 'filesystem:list'",
  );
  let reader_role = grant(
    "dlg-reader-role",
    &["dlg-renamer"],
    &["reader"],
    &[],
    &[&renamed],
    &[&fs.id],
    &[],
    &[],
  )
  .await;
  for name in ["dlg-renamed-twice", "dlg-renamed"] {
    rename_env(name).resolve(&rargs()).await.unwrap();
  }
  for name in ["dlg-fs-twice", "dlg-fs"] {
    rename_fs(name).resolve(&rargs()).await.unwrap();
  }
  for policy in [value_readers, reader_role] {
    query::policy::delete_policy(policy.id).await.unwrap();
  }
  // A new root environment holds nothing a name could grant: its
  // create needs `environment:create` alone, even named like the
  // creator's own group.
  let named_root = CreateEnvironment {
    checkpoint_retention: None,
    parent: None,
    name: String::from("dlg-renamer"),
    description: String::new(),
    encryption_key: None,
  }
  .resolve(&rargs())
  .await
  .unwrap();
  // Attaching a key you don't hold.
  forbidden(
    UpdateEnvironment {
      encryption_key: Some(other_key.id.clone()),
      ..update_env(&renamed)
    }
    .resolve(&rargs())
    .await,
    "an environment put on a key without attach",
  );
  UpdateEnvironment {
    encryption_key: Some(key.id.clone()),
    description: Some(String::from("attached")),
    ..update_env(&renamed)
  }
  .resolve(&rargs())
  .await
  .unwrap();
  // A child serves its parent's secrets. Nesting one takes
  // `environment:attach` on the parent, and reading it too: on a
  // create while implied access is on, the reader role (a group
  // named like the new path reads the child), on a move
  // `secret:read` always (the moved environment's readers read the
  // parent).
  let child = |name: &str| CreateEnvironment {
    checkpoint_retention: None,
    parent: Some(parent.clone()),
    name: String::from(name),
    description: String::new(),
    encryption_key: None,
  };
  let move_under_parent = || UpdateEnvironment {
    parent: Some(parent.clone()),
    ..update_env(&renamed)
  };
  forbidden_for(
    child("dlg-child").resolve(&rargs()).await,
    "a child created under a parent without environment:attach",
    "'environment:attach'",
  );
  forbidden_for(
    move_under_parent().resolve(&rargs()).await,
    "an environment moved under a parent without environment:attach",
    "'environment:attach'",
  );
  let attachers = grant(
    "dlg-attachers",
    &["dlg-renamer"],
    &[],
    &[Capability::EnvironmentAttach],
    &[&parent],
    &[],
    &[],
    &[],
  )
  .await;
  forbidden_for(
    child("dlg-child").resolve(&rargs()).await,
    "a child created under a parent it does not read",
    "'secret:read'",
  );
  // A parent the renamer may not attach to answers the same 403
  // whether it exists or not: the parent path tells nothing.
  for path in ["dlg-ops-env", "dlg-no-such-parent/below"] {
    let unseen = || Some(EnvironmentId(String::from(path)));
    forbidden_for(
      CreateEnvironment {
        parent: unseen(),
        ..child("dlg-probe")
      }
      .resolve(&rargs())
      .await,
      "a child created under an unseen parent",
      "'environment:attach'",
    );
    forbidden_for(
      UpdateEnvironment {
        parent: unseen(),
        ..update_env(&renamed)
      }
      .resolve(&rargs())
      .await,
      "an environment moved under an unseen parent",
      "'environment:attach'",
    );
  }
  forbidden_for(
    move_under_parent().resolve(&rargs()).await,
    "an environment moved under a parent it does not read",
    "'secret:read'",
  );
  let parent_value_readers = grant(
    "dlg-parent-value-readers",
    &["dlg-renamer"],
    &[],
    &[Capability::SecretRead],
    &[&parent],
    &[],
    &[],
    &[],
  )
  .await;
  // A group named like the child's path gets the reader role on the
  // child through implied access, and with it the parent's secrets:
  // the value read on the parent is not enough.
  forbidden_for(
    child("dlg-child").resolve(&rargs()).await,
    "a child created under a parent it reads the values of alone",
    "You lack 'secret:list', 'environment:list', 'mapping:list'",
  );
  let parent_readers = grant(
    "dlg-parent-readers",
    &["dlg-renamer"],
    &["reader"],
    &[],
    &[&parent],
    &[],
    &[],
    &[],
  )
  .await;
  let nested = child("dlg-child").resolve(&rargs()).await.unwrap();
  assert_eq!(nested.path, "dlg-parent/dlg-child");
  // A move hands the moved environment to the holders of the
  // subtrees above its new parent: it takes `secret:read` on it,
  // whatever the implied access (its new path is a name too).
  forbidden_for(
    move_under_parent().resolve(&rargs()).await,
    "an environment moved without secret:read on it",
    "this needs the 'secret:read' capability",
  );
  // A moved path is a name as much as a renamed one: with the value
  // read alone on what moves, the naming rule refuses the move.
  let moved_value_readers = grant(
    "dlg-moved-value-readers",
    &["dlg-renamer"],
    &[],
    &[Capability::SecretRead],
    &[&renamed],
    &[],
    &[],
    &[],
  )
  .await;
  forbidden_for(
    move_under_parent().resolve(&rargs()).await,
    "an environment moved with secret:read alone on it",
    "You lack 'secret:list', 'environment:list', 'mapping:list'",
  );
  let moved_readers = grant(
    "dlg-moved-readers",
    &["dlg-renamer"],
    &["reader"],
    &[],
    &[&renamed],
    &[],
    &[],
    &[],
  )
  .await;
  let moved = move_under_parent().resolve(&rargs()).await.unwrap();
  assert_eq!(moved.path, "dlg-parent/dlg-renamed");
  UpdateEnvironment {
    parent: Some(EnvironmentId(String::new())),
    ..update_env(&renamed)
  }
  .resolve(&rargs())
  .await
  .unwrap();
  for policy in [
    attachers,
    parent_value_readers,
    parent_readers,
    moved_value_readers,
    moved_readers,
  ] {
    query::policy::delete_policy(policy.id).await.unwrap();
  }
  for id in [nested.id, named_root.id] {
    purge_env(&id).await;
  }

  // A restore gives a name back, which a group could have joined
  // while the resource sat in the archive: while implied access is
  // on, it takes what that name grants (the reader role).
  let archived_env = environment("dlg-archived").await;
  query::environment::delete_environment(archived_env.clone())
    .await
    .unwrap();
  let archived_fs = filesystem("dlg-archived-fs").await;
  query::filesystem::delete_filesystem(archived_fs.id.clone())
    .await
    .unwrap();
  let restorers = grant(
    "dlg-restorers",
    &["dlg-restorer"],
    &[],
    &[
      Capability::EnvironmentRestore,
      Capability::FilesystemRestore,
    ],
    &[&archived_env],
    &[&archived_fs.id],
    &[],
    &[],
  )
  .await;
  let restorer = user_client(
    "dlg-restorer-user",
    false,
    vec![String::from("dlg-restorer")],
  )
  .await;
  let stargs = || write_args(restorer.clone());
  forbidden_for(
    RestoreEnvironment {
      id: archived_env.clone(),
    }
    .resolve(&stargs())
    .await,
    "an environment restored without secret:read on it",
    "a group of this name",
  );
  forbidden_for(
    RestoreFilesystem {
      id: archived_fs.id.clone(),
    }
    .resolve(&stargs())
    .await,
    "a filesystem restored without file:read on it",
    "a group of this name",
  );
  // The batches leave them out.
  assert!(
    BatchRestoreEnvironments {
      ids: vec![archived_env.clone()],
    }
    .resolve(&stargs())
    .await
    .unwrap()
    .is_empty()
  );
  assert!(
    BatchRestoreFilesystems {
      ids: vec![archived_fs.id.clone()],
    }
    .resolve(&stargs())
    .await
    .unwrap()
    .is_empty()
  );
  // The value reads alone are not enough: the name hands a group of
  // it the whole reader role there.
  let restore_value_readers = grant(
    "dlg-restore-value-readers",
    &["dlg-restorer"],
    &[],
    &[Capability::SecretRead, Capability::FileRead],
    &[&archived_env],
    &[&archived_fs.id],
    &[],
    &[],
  )
  .await;
  forbidden_for(
    RestoreEnvironment {
      id: archived_env.clone(),
    }
    .resolve(&stargs())
    .await,
    "an environment restored with secret:read alone on it",
    "You lack 'secret:list', 'environment:list', 'mapping:list'",
  );
  assert!(
    BatchRestoreFilesystems {
      ids: vec![archived_fs.id.clone()],
    }
    .resolve(&stargs())
    .await
    .unwrap()
    .is_empty()
  );
  let restore_readers = grant(
    "dlg-restore-readers",
    &["dlg-restorer"],
    &["reader"],
    &[],
    &[&archived_env],
    &[&archived_fs.id],
    &[],
    &[],
  )
  .await;
  RestoreEnvironment {
    id: archived_env.clone(),
  }
  .resolve(&stargs())
  .await
  .unwrap();
  let restored = BatchRestoreFilesystems {
    ids: vec![archived_fs.id.clone()],
  }
  .resolve(&stargs())
  .await
  .unwrap();
  assert_eq!(restored.len(), 1);
  for policy in [restorers, restore_value_readers, restore_readers] {
    query::policy::delete_policy(policy.id).await.unwrap();
  }
  purge_env(&archived_env).await;
  purge_fs(&archived_fs.id).await;

  // A mapping on a provider you can't attach.
  let provider = crate::db::query::provider::create_provider(
    crate::db::query::provider::CreateProviderQuery {
      cache_ttl_secs: 120,
      poll_interval_secs: 300,
      id: crate::db::sql::new_id(),
      name: String::from("dlg-provider"),
      kind: cicada_client::entities::provider::ProviderKind::Vault,
      endpoint: String::from("http://127.0.0.1:1"),
      auth_endpoint: None,
      kms_id: None,
      credential_id: None,
      token_path: Some(String::from("/nonexistent/dlg-token")),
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
  grant(
    "dlg-mappers",
    &["dlg-mapper"],
    &[],
    &[Capability::MappingCreate],
    &[&ops_env],
    &[],
    &[],
    &[],
  )
  .await;
  let mapper = user_client(
    "dlg-mapper-user",
    false,
    vec![String::from("dlg-mapper")],
  )
  .await;
  forbidden(
    CreateSecretMapping {
      name: String::from("dlg-mapping"),
      environment: ops_env.clone(),
      provider: provider.id.clone(),
      position: None,
      mode: None,
      path: Some(String::from("dlg")),
      field: None,
    }
    .resolve(&write_args(mapper.clone()))
    .await,
    "a mapping on a provider without attach",
  );
  // A mapping someone else attached: updating it without
  // `provider:attach` may rename or reorder it, but not change what
  // it fetches or where it serves it, which references the provider
  // anew.
  let mapping = query::secret_mapping::create_secret_mapping(
    query::secret_mapping::CreateSecretMappingQuery {
      id: crate::db::sql::new_id(),
      name: String::from("dlg-attached-mapping"),
      environment: crate::db::sql::id_uuid(&ops_env).unwrap(),
      provider: crate::db::sql::id_uuid(&provider.id).unwrap(),
      position: 0,
      mode: cicada_client::entities::secret_mapping::SecretMappingMode::Map,
      path: String::from("secret/dlg"),
      field: None,
    },
  )
  .await
  .unwrap();
  let mapping_updaters = grant(
    "dlg-mapping-updaters",
    &["dlg-mapper"],
    &[],
    // A move also takes `mapping:move` (granted below) and
    // `mapping:create` at the destination.
    &[Capability::MappingUpdate, Capability::MappingCreate],
    &[&ops_env, &readers_env],
    &[],
    &[],
    &[],
  )
  .await;
  let update_mapping = || UpdateSecretMapping {
    id: mapping.id.clone(),
    name: None,
    environment: None,
    provider: None,
    position: None,
    mode: None,
    path: None,
    field: None,
  };
  let margs_mapper = || write_args(mapper.clone());
  UpdateSecretMapping {
    name: Some(String::from("dlg-renamed-mapping")),
    position: Some(1),
    path: Some(String::from("secret/dlg")),
    ..update_mapping()
  }
  .resolve(&margs_mapper())
  .await
  .unwrap();
  for (what, update) in [
    (
      "a mapping path changed without provider:attach",
      UpdateSecretMapping {
        path: Some(String::from("secret/other-team")),
        ..update_mapping()
      },
    ),
    (
      "a mapping field changed without provider:attach",
      UpdateSecretMapping {
        field: Some(String::from("password")),
        ..update_mapping()
      },
    ),
  ] {
    forbidden_for(
      update.resolve(&margs_mapper()).await,
      what,
      "'provider:attach'",
    );
  }
  // A test answers the names the provider serves under the mapping:
  // it takes the attach too.
  let test_mapping = || TestSecretMapping {
    id: mapping.id.clone(),
  };
  forbidden_for(
    test_mapping().resolve(&margs_mapper()).await,
    "a mapping tested without provider:attach",
    "'provider:attach'",
  );
  // Moving it out takes `mapping:move`, apart from its updates, and
  // the provider's attach as well.
  let move_mapping = || UpdateSecretMapping {
    environment: Some(readers_env.clone()),
    ..update_mapping()
  };
  forbidden_for(
    move_mapping().resolve(&margs_mapper()).await,
    "a mapping moved with mapping:update alone",
    "'mapping:move'",
  );
  crate::db::query::policy::update_policy(UpdatePolicy {
    id: mapping_updaters.id.clone(),
    name: None,
    enabled: None,
    groups: None,
    roles: None,
    capabilities: Some(vec![
      Capability::MappingUpdate,
      Capability::MappingMove,
      Capability::MappingCreate,
    ]),
    environments: None,
    filesystems: None,
    encryption_keys: None,
    providers: None,
    managed_groups: None,
  })
  .await
  .unwrap();
  forbidden_for(
    move_mapping().resolve(&margs_mapper()).await,
    "a mapping moved to another environment without provider:attach",
    "'provider:attach'",
  );
  // With the attach, the change goes on to the remote: this one is
  // unreachable, so the verification fails instead (400).
  let attachers = query::policy::create_policy(CreatePolicy {
    name: String::from("dlg-provider-attachers"),
    enabled: true,
    groups: Some(vec![String::from("dlg-mapper")]),
    roles: None,
    capabilities: Some(vec![Capability::ProviderAttach]),
    environments: None,
    filesystems: None,
    encryption_keys: None,
    providers: scope(Some(vec![provider.id.clone()])),
    managed_groups: None,
  })
  .await
  .unwrap();
  let err = UpdateSecretMapping {
    path: Some(String::from("secret/other-team")),
    ..update_mapping()
  }
  .resolve(&margs_mapper())
  .await
  .unwrap_err();
  assert_ne!(err.status, StatusCode::FORBIDDEN, "{:#}", err.error);
  if let Err(err) = test_mapping().resolve(&margs_mapper()).await {
    assert_ne!(err.status, StatusCode::FORBIDDEN, "{:#}", err.error);
  }
  // Each count follows its own listing: listing the mappings of
  // `ops_env` and the secrets of `readers_env`, the counter counts
  // the mapping and the secret there, not the secret of `ops_env`.
  // Both environments count, through `environment:list` on each.
  let mut counted = Vec::new();
  for (env, name) in [
    (&ops_env, "DLG_COUNT_OPS"),
    (&readers_env, "DLG_COUNT_READERS"),
  ] {
    counted.push(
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
  let counters = [
    grant(
      "dlg-mapping-counters",
      &["dlg-counter"],
      &[],
      &[
        Capability::CountRead,
        Capability::EnvironmentList,
        Capability::MappingList,
      ],
      &[&ops_env],
      &[],
      &[],
      &[],
    )
    .await,
    grant(
      "dlg-secret-counters",
      &["dlg-counter"],
      &[],
      &[Capability::SecretList, Capability::EnvironmentList],
      &[&readers_env],
      &[],
      &[],
      &[],
    )
    .await,
  ];
  let counter = user_client(
    "dlg-counter-user",
    false,
    vec![String::from("dlg-counter")],
  )
  .await;
  let counts = cicada_client::api::read::GetCounts {}
    .resolve(&read_args(counter))
    .await
    .unwrap();
  assert_eq!(
    (counts.environments, counts.secrets, counts.secret_mappings),
    (2, 1, 1)
  );
  for policy in counters {
    query::policy::delete_policy(policy.id).await.unwrap();
  }
  for id in counted {
    for _ in 0..2 {
      query::secret::delete_secret(id.0.clone()).await.unwrap();
    }
  }
  for policy in [mapping_updaters, attachers] {
    query::policy::delete_policy(policy.id).await.unwrap();
  }
  query::secret_mapping::delete_secret_mapping(mapping.id.0.clone())
    .await
    .unwrap();

  // Moving a secret into an environment without `secret:create`.
  let secret = query::secret::create_secret_without_data(
    query::secret::CreateSecretQuery {
      checkpoint_retention: None,
      name: String::from("dlg-secret"),
      environment: ops_env.clone(),
      description: String::new(),
    },
  )
  .await
  .unwrap();
  grant(
    "dlg-movers",
    &["dlg-mover"],
    &[],
    &[
      Capability::SecretUpdate,
      Capability::SecretMove,
      Capability::FileMove,
      Capability::FileDelete,
    ],
    &[&ops_env],
    &[&fs.id],
    &[],
    &[],
  )
  .await;
  let mover = user_client(
    "dlg-mover-user",
    false,
    vec![String::from("dlg-mover")],
  )
  .await;
  forbidden(
    UpdateSecret {
      checkpoint_retention: None,
      clear_checkpoint_retention: None,
      id: secret.id.clone(),
      name: None,
      environment: Some(readers_env.clone()),
      description: None,
    }
    .resolve(&write_args(mover.clone()))
    .await,
    "a secret moved into an environment without secret:create",
  );
  // Moving a file to another filesystem without `file:create` there.
  let other_fs = filesystem("dlg-other-fs").await;
  let file = node(&fs.id, 1, "dlg-file", NodeKind::File).await;
  forbidden(
    MoveNode {
      id: file.id.clone(),
      filesystem: Some(other_fs.id.clone()),
      ..Default::default()
    }
    .resolve(&write_args(mover.clone()))
    .await,
    "a file moved to a filesystem without file:create",
  );
  // A move hands the value to the destination's readers: it takes
  // the read of the source, even with create (and read) at the
  // destination.
  grant(
    "dlg-mover-destinations",
    &["dlg-mover"],
    &[],
    &[
      Capability::SecretCreate,
      Capability::SecretRead,
      Capability::FileCreate,
      Capability::FileRead,
    ],
    &[&readers_env],
    &[&other_fs.id],
    &[],
    &[],
  )
  .await;
  let mover = user_client(
    "dlg-mover-user-2",
    false,
    vec![String::from("dlg-mover")],
  )
  .await;
  let err = UpdateSecret {
    checkpoint_retention: None,
    clear_checkpoint_retention: None,
    id: secret.id.clone(),
    name: None,
    environment: Some(readers_env.clone()),
    description: None,
  }
  .resolve(&write_args(mover.clone()))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  assert!(
    format!("{:#}", err.error).contains("'secret:read'"),
    "{:#}",
    err.error
  );
  let err = MoveNode {
    id: file.id.clone(),
    filesystem: Some(other_fs.id.clone()),
    ..Default::default()
  }
  .resolve(&write_args(mover))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  assert!(
    format!("{:#}", err.error).contains("'file:read'"),
    "{:#}",
    err.error
  );

  // ==== renames and moves ====

  // A name or a parent is an address (mounts, paths, interpolation,
  // the Vault API find things by it): changing one takes its own
  // capability, apart from the other fields.
  let tree = environment("dlg-tree").await;
  let tree_child = query::environment::create_environment(
    cicada_client::api::write::CreateEnvironment {
      checkpoint_retention: None,
      parent: Some(tree.clone()),
      name: String::from("child"),
      description: String::new(),
      encryption_key: None,
    },
  )
  .await
  .unwrap();
  let tree_fs = filesystem("dlg-tree-fs").await;
  let tree_file =
    node(&tree_fs.id, 1, "file.txt", NodeKind::File).await;
  let tree_folder =
    node(&tree_fs.id, 1, "folder", NodeKind::Folder).await;
  let tree_secret = query::secret::create_secret_without_data(
    query::secret::CreateSecretQuery {
      checkpoint_retention: None,
      name: String::from("DLG_TREE"),
      environment: tree.clone(),
      description: String::new(),
    },
  )
  .await
  .unwrap();
  let tree_key = seeded_memory_key("dlg-tree-key", 74).await;
  // The reader role too: the naming rule of the renames below takes
  // it on what they name.
  let tree_editors = grant(
    "dlg-tree-editors",
    &["dlg-tree-editor"],
    &["reader"],
    &[
      Capability::EnvironmentUpdate,
      Capability::FilesystemUpdate,
      Capability::EncryptionKeyUpdate,
      Capability::SecretRead,
      Capability::SecretUpdate,
      Capability::FileRead,
      Capability::FileUpdate,
    ],
    &[&tree, &tree_child.id],
    &[&tree_fs.id],
    &[&tree_key.id],
    &[],
  )
  .await;
  let tree_editor = user_client(
    "dlg-tree-editor-user",
    false,
    vec![String::from("dlg-tree-editor")],
  )
  .await;
  let targs = || write_args(tree_editor.clone());
  let rename_env = |name: &str| UpdateEnvironment {
    name: Some(String::from(name)),
    ..update_env(&tree)
  };
  let rename_fs = || UpdateFilesystem {
    checkpoint_retention: None,
    clear_checkpoint_retention: None,
    source_environments: None,
    id: tree_fs.id.clone(),
    name: Some(String::from("dlg-tree-fs-renamed")),
    checkpointing: None,
    interpolation: None,
    encryption_key: None,
    provider: None,
    repo: None,
    git_ref: None,
    subpath: None,
    clear_source: None,
  };
  let update_node = |parent: Option<u64>, name: Option<&str>| {
    cicada_client::api::write::UpdateNode {
      checkpoint_retention: None,
      clear_checkpoint_retention: None,
      id: tree_file.id.clone(),
      parent,
      name: name.map(String::from),
      perm: None,
      checkpointing: None,
      interpolation: None,
      interpolated: None,
      environments: Vec::new(),
    }
  };
  let update_secret =
    |name: Option<&str>, environment: Option<&EnvironmentId>| {
      UpdateSecret {
        checkpoint_retention: None,
        clear_checkpoint_retention: None,
        id: tree_secret.id.clone(),
        name: name.map(String::from),
        environment: environment.cloned(),
        description: None,
      }
    };
  let rename_key =
    || cicada_client::api::write::UpdateEncryptionKey {
      kms: None,
      cipher: None,
      id: tree_key.id.clone(),
      name: Some(String::from("dlg-tree-key-renamed")),
      path: None,
      provider: None,
      default: None,
      app: None,
      parts: None,
    };
  // `:update` covers the other fields, never a rename or a move.
  UpdateEnvironment {
    description: Some(String::from("edited")),
    ..update_env(&tree)
  }
  .resolve(&targs())
  .await
  .unwrap();
  forbidden_for(
    rename_env("dlg-tree-renamed").resolve(&targs()).await,
    "an environment renamed with environment:update alone",
    "'environment:rename'",
  );
  forbidden_for(
    rename_fs().resolve(&targs()).await,
    "a filesystem renamed with filesystem:update alone",
    "'filesystem:rename'",
  );
  forbidden_for(
    update_node(None, Some("renamed.txt"))
      .resolve(&targs())
      .await,
    "a file renamed with file:update alone",
    "'file:rename'",
  );
  forbidden_for(
    update_secret(Some("DLG_TREE_RENAMED"), None)
      .resolve(&targs())
      .await,
    "a secret renamed with secret:update alone",
    "'secret:rename'",
  );
  forbidden_for(
    rename_key().resolve(&targs()).await,
    "a key renamed with encryption_key:update alone",
    "'encryption_key:rename'",
  );
  // A name sent unchanged is no rename: the other fields go through
  // on `:update`.
  UpdateSecret {
    description: Some(String::from("edited")),
    ..update_secret(Some("DLG_TREE"), None)
  }
  .resolve(&targs())
  .await
  .unwrap();
  cicada_client::api::write::UpdateNode {
    perm: Some(0o640),
    ..update_node(None, Some("file.txt"))
  }
  .resolve(&targs())
  .await
  .unwrap();
  // `:rename` renames in place. A file's rename also lands it at a
  // new path: `file:create` covering it, on top of the read.
  let tree_renamers = grant(
    "dlg-tree-renamers",
    &["dlg-tree-editor"],
    &[],
    &[
      Capability::EnvironmentRename,
      Capability::FilesystemRename,
      Capability::FileRename,
      Capability::SecretRename,
      Capability::EncryptionKeyRename,
    ],
    &[&tree],
    &[&tree_fs.id],
    &[&tree_key.id],
    &[],
  )
  .await;
  rename_fs().resolve(&targs()).await.unwrap();
  forbidden_for(
    update_node(None, Some("renamed.txt"))
      .resolve(&targs())
      .await,
    "a file renamed without file:create at the new path",
    "'file:create'",
  );
  let tree_creators = grant(
    "dlg-tree-creators",
    &["dlg-tree-editor"],
    &[],
    &[Capability::FileCreate],
    &[],
    &[&tree_fs.id],
    &[],
    &[],
  )
  .await;
  update_node(None, Some("renamed.txt"))
    .resolve(&targs())
    .await
    .unwrap();
  update_secret(Some("DLG_TREE_RENAMED"), None)
    .resolve(&targs())
    .await
    .unwrap();
  rename_key().resolve(&targs()).await.unwrap();
  // A move takes `:move`, which a rename does not give.
  forbidden_for(
    update_node(Some(tree_folder.inode), None)
      .resolve(&targs())
      .await,
    "a file moved with file:rename alone",
    "'file:move'",
  );
  forbidden_for(
    update_secret(None, Some(&tree_child.id))
      .resolve(&targs())
      .await,
    "a secret moved with secret:rename alone",
    "'secret:move'",
  );
  // `file:move` moves within the filesystem, even with the request
  // naming it: only another filesystem takes `file:create`.
  let tree_movers = grant(
    "dlg-tree-movers",
    &["dlg-tree-editor"],
    &[],
    &[Capability::FileMove],
    &[],
    &[&tree_fs.id],
    &[],
    &[],
  )
  .await;
  let moved = cicada_client::api::write::MoveNode {
    id: tree_file.id.clone(),
    filesystem: Some(tree_fs.id.clone()),
    parent: Some(tree_folder.inode),
    interpolated: None,
    environments: Vec::new(),
  }
  .resolve(&targs())
  .await
  .unwrap();
  assert_eq!(moved.parent, tree_folder.inode);
  query::policy::delete_policy(tree_movers.id).await.unwrap();
  // An environment's rename changes its descendants' paths too: it
  // takes the rename on each of them.
  forbidden_for(
    rename_env("dlg-tree-renamed").resolve(&targs()).await,
    "an environment renamed without environment:rename on its child",
    "'environment:rename'",
  );
  crate::db::query::policy::update_policy(UpdatePolicy {
    id: tree_renamers.id.clone(),
    name: None,
    enabled: None,
    groups: None,
    roles: None,
    capabilities: None,
    environments: scope(Some(vec![
      tree.clone(),
      tree_child.id.clone(),
    ])),
    filesystems: None,
    encryption_keys: None,
    providers: None,
    managed_groups: None,
  })
  .await
  .unwrap();
  let renamed_tree = rename_env("dlg-tree-renamed")
    .resolve(&targs())
    .await
    .unwrap();
  assert_eq!(renamed_tree.path, "dlg-tree-renamed");
  // A parent sent unchanged, by id or by path, is no move: the
  // rename takes neither `environment:move` nor the parent's
  // attach.
  for (name, parent) in [
    ("child-2", tree.clone()),
    ("child-3", EnvironmentId(String::from("dlg-tree-renamed"))),
  ] {
    let child = UpdateEnvironment {
      name: Some(String::from(name)),
      parent: Some(parent),
      ..update_env(&tree_child.id)
    }
    .resolve(&targs())
    .await
    .unwrap();
    assert_eq!(child.path, format!("dlg-tree-renamed/{name}"));
  }
  for policy in [tree_editors, tree_renamers, tree_creators] {
    query::policy::delete_policy(policy.id).await.unwrap();
  }
  purge_fs(&tree_fs.id).await;
  for id in [tree_child.id, tree] {
    purge_env(&id).await;
  }
  purge_key(&tree_key.id).await;

  // ==== the subset rule on policies ====

  grant(
    "dlg-policy-writers",
    &["dlg-policy-writer"],
    &["editor"],
    &[Capability::PolicyCreate, Capability::PolicyUpdate],
    &[&ops_env],
    &[],
    &[],
    &["dlg-granted"],
  )
  .await;
  let writer = user_client(
    "dlg-policy-writer-user",
    false,
    vec![String::from("dlg-policy-writer")],
  )
  .await;
  let policy_body =
    |name: &str, roles: &[&str], env: &EnvironmentId| CreatePolicy {
      name: String::from(name),
      enabled: true,
      groups: Some(vec![String::from("dlg-granted")]),
      roles: Some(
        roles.iter().map(|role| role.to_string()).collect(),
      ),
      capabilities: None,
      environments: scope(Some(vec![env.clone()])),
      filesystems: None,
      encryption_keys: None,
      providers: None,
      managed_groups: None,
    };
  // A grant you don't hold: another environment, or more than the
  // editor role holds.
  forbidden(
    policy_body("dlg-grant-elsewhere", &["reader"], &readers_env)
      .resolve(&write_args(writer.clone()))
      .await,
    "a policy granting on an environment the writer lacks",
  );
  forbidden(
    policy_body("dlg-grant-more", &["data-manager"], &ops_env)
      .resolve(&write_args(writer.clone()))
      .await,
    "a policy granting a role beyond the writer's",
  );
  let within = policy_body("dlg-grant-within", &["reader"], &ops_env)
    .resolve(&write_args(writer.clone()))
    .await
    .unwrap();
  // An update widening the grant: checked on what it adds (roles
  // stand in for a role edit until roles are entities).
  forbidden(
    UpdatePolicy {
      id: within.id.clone(),
      name: None,
      enabled: None,
      groups: None,
      roles: Some(vec![String::from("data-manager")]),
      capabilities: None,
      environments: None,
      filesystems: None,
      encryption_keys: None,
      providers: None,
      managed_groups: None,
    }
    .resolve(&write_args(writer.clone()))
    .await,
    "a policy update adding a role beyond the writer's",
  );
  // Everyone's policy (`groups = ["*"]`) is out of reach of a
  // writer managing some groups, and would be checked whole.
  forbidden(
    UpdatePolicy {
      id: within.id.clone(),
      name: None,
      enabled: None,
      groups: Some(vec![String::from("*")]),
      roles: None,
      capabilities: None,
      environments: Some(vec![readers_env.0.clone()]),
      filesystems: None,
      encryption_keys: None,
      providers: None,
      managed_groups: None,
    }
    .resolve(&write_args(writer))
    .await,
    "a policy given to every user on an environment the writer lacks",
  );
  query::policy::delete_policy(within.id).await.unwrap();

  // ==== policy scope ====

  // A team lead writes the policies of its managed groups alone,
  // granting what it holds: the subset rule still applies.
  let leads = grant(
    "dlg-leads",
    &["dlg-lead"],
    &["reader"],
    &[
      Capability::PolicyCreate,
      Capability::PolicyUpdate,
      Capability::PolicyDelete,
    ],
    &[&ops_env],
    &[],
    &[],
    &["dlg-team"],
  )
  .await;
  let lead = user_client(
    "dlg-lead-user",
    false,
    vec![String::from("dlg-lead")],
  )
  .await;
  let largs = || write_args(lead.clone());
  let team_policy = |name: &str, groups: &[&str]| CreatePolicy {
    name: String::from(name),
    enabled: true,
    groups: Some(
      groups.iter().map(|group| group.to_string()).collect(),
    ),
    roles: Some(vec![String::from("reader")]),
    capabilities: None,
    environments: scope(Some(vec![ops_env.clone()])),
    filesystems: None,
    encryption_keys: None,
    providers: None,
    managed_groups: None,
  };
  let policy_update = |id: &PolicyId| UpdatePolicy {
    id: id.clone(),
    name: None,
    enabled: None,
    groups: None,
    roles: None,
    capabilities: None,
    environments: None,
    filesystems: None,
    encryption_keys: None,
    providers: None,
    managed_groups: None,
  };
  let own = team_policy("dlg-team-policy", &["dlg-team"])
    .resolve(&largs())
    .await
    .unwrap();
  forbidden_for(
    team_policy("dlg-other-policy", &["dlg-other"])
      .resolve(&largs())
      .await,
    "a policy for a group outside the managed groups",
    "your managed groups",
  );
  forbidden_for(
    team_policy("dlg-everyone-policy", &["*"])
      .resolve(&largs())
      .await,
    "a policy for everyone",
    "everyone",
  );
  forbidden_for(
    team_policy("dlg-nobody-policy", &[])
      .resolve(&largs())
      .await,
    "a policy of no group",
    "no group",
  );
  forbidden_for(
    UpdatePolicy {
      groups: Some(vec![
        String::from("dlg-team"),
        String::from("dlg-other"),
      ]),
      ..policy_update(&own.id)
    }
    .resolve(&largs())
    .await,
    "a policy given a group outside the managed groups",
    "your managed groups",
  );
  // Another team's policy: neither disabled nor deleted.
  let other_team = grant(
    "dlg-other-team",
    &["dlg-other"],
    &["reader"],
    &[],
    &[&ops_env],
    &[],
    &[],
    &[],
  )
  .await;
  forbidden_for(
    UpdatePolicy {
      enabled: Some(false),
      ..policy_update(&other_team.id)
    }
    .resolve(&largs())
    .await,
    "another team's policy disabled",
    "your managed groups",
  );
  forbidden_for(
    DeletePolicy {
      id: other_team.id.clone(),
    }
    .resolve(&largs())
    .await,
    "another team's policy deleted",
    "your managed groups",
  );
  // The reach comes before the access change resolves the connected
  // devices a policy write concerns (every device, for a policy for
  // everyone): a refused write resolves the caller's grants alone.
  let watcher =
    connected_device("dlg-policy-watcher", &["dlg-other"]).await;
  let (result, resolutions) = counting_grant_resolutions(
    team_policy("dlg-everyone-policy", &["*"]).resolve(&largs()),
  )
  .await;
  assert_eq!(result.unwrap_err().status, StatusCode::FORBIDDEN);
  assert_eq!(resolutions, 1, "a policy for everyone refused");
  let (result, resolutions) = counting_grant_resolutions(
    team_policy("dlg-other-policy", &["dlg-other"]).resolve(&largs()),
  )
  .await;
  assert_eq!(result.unwrap_err().status, StatusCode::FORBIDDEN);
  assert_eq!(resolutions, 1, "a policy for another team refused");
  let (result, resolutions) = counting_grant_resolutions(
    UpdatePolicy {
      enabled: Some(false),
      ..policy_update(&other_team.id)
    }
    .resolve(&largs()),
  )
  .await;
  assert_eq!(result.unwrap_err().status, StatusCode::FORBIDDEN);
  assert_eq!(resolutions, 1, "another team's policy updated");
  let (result, resolutions) = counting_grant_resolutions(
    UpdatePolicy {
      groups: Some(vec![String::from("*")]),
      ..policy_update(&own.id)
    }
    .resolve(&largs()),
  )
  .await;
  assert_eq!(result.unwrap_err().status, StatusCode::FORBIDDEN);
  assert_eq!(resolutions, 1, "a policy given to everyone");
  let (result, resolutions) = counting_grant_resolutions(
    DeletePolicy {
      id: other_team.id.clone(),
    }
    .resolve(&largs()),
  )
  .await;
  assert_eq!(result.unwrap_err().status, StatusCode::FORBIDDEN);
  assert_eq!(resolutions, 1, "another team's policy deleted");
  let (result, resolutions) = counting_grant_resolutions(
    BatchDeletePolicies {
      ids: vec![other_team.id.clone()],
    }
    .resolve(&largs()),
  )
  .await;
  assert!(result.unwrap().is_empty());
  assert_eq!(resolutions, 1, "another team's policy batch deleted");
  // A write that may pass still resolves the device (the counter
  // sees it): an admin's policy for its group.
  let admin = admin_client("dlg-policy-admin").await;
  let (result, resolutions) = counting_grant_resolutions(
    team_policy("dlg-watched-policy", &["dlg-other"])
      .resolve(&write_args(admin.clone())),
  )
  .await;
  let watched = result.unwrap();
  assert!(resolutions >= 1, "the watcher resolved");
  query::policy::delete_policy(watched.id).await.unwrap();
  crate::ws::registry::remove(&watcher);
  query::device::delete_device(watcher.device.id.0.clone())
    .await
    .unwrap();
  // Moved out of reach between the early read and the write:
  // refused on the locked row.
  let raced = team_policy("dlg-raced-policy", &["dlg-team"])
    .resolve(&largs())
    .await
    .unwrap();
  let result = changed_meanwhile(
    "SELECT 1 FROM policies WHERE id = $1 FOR UPDATE",
    "UPDATE policies SET groups = ARRAY['dlg-other'] WHERE id = $1",
    crate::db::sql::id_uuid(&raced.id).unwrap(),
    {
      let (update, args) = (
        UpdatePolicy {
          enabled: Some(false),
          ..policy_update(&raced.id)
        },
        largs(),
      );
      async move { update.resolve(&args).await }
    },
  )
  .await;
  assert_eq!(result.unwrap_err().status, StatusCode::FORBIDDEN);
  // A batch delete leaves out what is out of reach.
  let deleted = BatchDeletePolicies {
    ids: vec![
      own.id.clone(),
      other_team.id.clone(),
      raced.id.clone(),
    ],
  }
  .resolve(&largs())
  .await
  .unwrap();
  assert_eq!(
    deleted
      .iter()
      .map(|policy| policy.id.0.as_str())
      .collect::<Vec<_>>(),
    [own.id.0.as_str()]
  );
  for policy in [other_team, raced, leads] {
    query::policy::delete_policy(policy.id).await.unwrap();
  }

  // ==== races on the locked rows ====

  // The device moved out of the managed groups between the early
  // read and the write: refused on the locked row, left unchanged.
  let raced_device = device_body("dlg-device-raced", &["dlg-ops"])
    .resolve(&margs())
    .await
    .unwrap();
  let result = changed_meanwhile(
    "SELECT 1 FROM devices WHERE id = $1 FOR UPDATE",
    "UPDATE devices SET groups = ARRAY['dlg-dev'] WHERE id = $1",
    crate::db::sql::id_uuid(&raced_device.id).unwrap(),
    {
      let (update, args) = (
        UpdateDevice {
          enabled: Some(false),
          ..update_device(&raced_device.id)
        },
        margs(),
      );
      async move { update.resolve(&args).await }
    },
  )
  .await;
  let err = result.unwrap_err();
  assert!(
    matches!(
      err.status,
      StatusCode::FORBIDDEN | StatusCode::CONFLICT
    ),
    "{:#}",
    err.error
  );
  assert!(
    query::device::get_device(&raced_device.id.0)
      .await
      .unwrap()
      .enabled
  );
  // Likewise a user.
  let raced_user = user_client(
    "dlg-raced-user",
    false,
    vec![String::from("dlg-ops")],
  )
  .await;
  let raced_user_id = match &raced_user {
    crate::auth::middleware::Client::User(user) => user.id.clone(),
    _ => unreachable!(),
  };
  let result = changed_meanwhile(
    "SELECT 1 FROM users WHERE id = $1 FOR UPDATE",
    "UPDATE users SET groups = ARRAY['dlg-dev'] WHERE id = $1",
    crate::db::sql::id_uuid(&raced_user_id).unwrap(),
    {
      let (update, args) = (
        UpdateUser {
          enabled: Some(false),
          ..update_user(&raced_user_id)
        },
        margs(),
      );
      async move { update.resolve(&args).await }
    },
  )
  .await;
  let err = result.unwrap_err();
  assert!(
    matches!(
      err.status,
      StatusCode::FORBIDDEN | StatusCode::CONFLICT
    ),
    "{:#}",
    err.error
  );
  assert!(
    query::user::get_user(&raced_user_id.0)
      .await
      .unwrap()
      .enabled
  );

  // Clean up what the other suites may count.
  for name in [
    "dlg-managers",
    "dlg-readers",
    "dlg-credentials",
    "dlg-device-managers",
    "dlg-renamers",
    "dlg-mappers",
    "dlg-movers",
    "dlg-policy-writers",
  ] {
    let policy =
      query::policy::get_policy(String::from(name)).await.unwrap();
    query::policy::delete_policy(policy.id).await.unwrap();
  }
  let _ = implied_env;
}
