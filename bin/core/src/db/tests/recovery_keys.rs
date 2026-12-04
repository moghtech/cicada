use super::*;

/// Device key expiry: `key_max_age_secs` is 0 or an hour..100
/// years (400 otherwise); each key expires `created_at` plus it,
/// reported on the record and by [GetDevicePublicKeyInfo]; an
/// expired key is refused with 403 "public key expired" (after the
/// disabled check, since a disabled device cannot recover); a
/// changed max age applies to the keys already on the device; and
/// an onboarding key hands its `device_key_max_age_secs` to the
/// devices it registers, whatever they ask for.
///
/// [GetDevicePublicKeyInfo]: cicada_client::api::read::GetDevicePublicKeyInfo
pub(super) async fn device_key_expiry_suite() {
  use axum::http::{HeaderMap, HeaderValue, StatusCode};
  use chrono::TimeDelta;
  use cicada_client::api::{
    read::GetDevicePublicKeyInfo,
    write::{
      CreateDevice, CreateOnboardingKey, UpdateDevice,
      UpdateOnboardingKey,
    },
  };
  use cicada_client::entities::device::DEVICE_KEY_EXPIRED;
  use mogh_auth_server::RequestAuthentication;
  use mogh_resolver::Resolve as _;

  use crate::api::ReadArgs;
  use crate::auth::middleware::{
    Client, DeviceSession, get_client_from_auth,
  };

  let admin = user_client("expiry-admin", true, Vec::new()).await;
  let create = |name: &str, key: &str, max_age: u64| CreateDevice {
    name: String::from(name),
    public_keys: vec![String::from(key)],
    enabled: true,
    groups: Vec::new(),
    cidr_whitelist: Vec::new(),
    key_max_age_secs: max_age,
    delete_after_disconnect_secs: 0,
  };
  let update =
    |device: &cicada_client::entities::device::DeviceRecord| {
      UpdateDevice {
        id: device.id.clone(),
        name: None,
        public_keys: None,
        enabled: None,
        groups: None,
        cidr_whitelist: None,
        key_max_age_secs: None,
        delete_after_disconnect_secs: None,
      }
    };

  // ==== validation ====

  for bad in [1, 3599, 100 * 365 * 24 * 60 * 60 + 1] {
    let err = query::device::create_device(create(
      "expiry-bad",
      &test_public_key("expiry-bad-pk"),
      bad,
    ))
    .await
    .unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{bad}");
  }
  let forever = query::device::create_device(create(
    "expiry-forever",
    &test_public_key("expiry-forever-pk"),
    0,
  ))
  .await
  .unwrap();
  assert_eq!(forever.key_max_age_secs, 0);
  assert!(forever.public_keys[0].expires_at.is_none());

  // ==== an hour's keys ====

  let expiry_key = test_public_key("expiry-pk");
  let device = query::device::create_device(create(
    "expiry-device",
    &expiry_key,
    3600,
  ))
  .await
  .unwrap();
  assert_eq!(device.key_max_age_secs, 3600);
  let key = &device.public_keys[0];
  assert_eq!(
    key.expires_at,
    Some(key.created_at + TimeDelta::hours(1))
  );

  let mut headers = HeaderMap::new();
  headers.insert("x-api-type", HeaderValue::from_static("Device"));
  let resolve = |public_key: &str| {
    get_client_from_auth(
      RequestAuthentication::PublicKey(
        mogh_auth_server::SignedBy::ed25519(String::from(public_key)),
      ),
      TEST_IP,
      true,
      &headers,
    )
  };
  resolve(&expiry_key).await.unwrap();

  let device_client = Client::Device(device.clone());
  let info = GetDevicePublicKeyInfo {}
    .resolve(&ReadArgs {
      client: device_client.clone(),
      token: None,
      device_key: Some(DeviceSession {
        public_key: expiry_key.clone(),
        post_quantum: None,
      }),
      found_node: Default::default(),
    })
    .await
    .unwrap();
  assert_eq!(info.max_age_seconds, 3600);
  assert_eq!(info.expires_at, key.expires_at);
  assert!((0..60).contains(&info.age_seconds));
  assert!(
    (3540..=3600).contains(&info.expires_in_seconds.unwrap()),
    "{:?}",
    info.expires_in_seconds
  );

  // Aged past it: refused as expired. The lifetime counts from the
  // later of the key's creation and the last max age change, so
  // both are backdated.
  sqlx::query(
    "UPDATE device_public_keys
     SET created_at = now() - interval '2 hours' WHERE public_key = $1",
  )
  .bind(&expiry_key)
  .execute(crate::db::pool())
  .await
  .unwrap();
  sqlx::query(
    "UPDATE devices SET key_max_age_set_at = now() - interval '2 hours'
     WHERE id = $1",
  )
  .bind(crate::db::sql::id_uuid(&device.id).unwrap())
  .execute(crate::db::pool())
  .await
  .unwrap();
  let err = resolve(&expiry_key).await.err().unwrap();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  assert!(
    format!("{:#}", err.error).contains(DEVICE_KEY_EXPIRED),
    "{:#}",
    err.error
  );
  // Disabled wins: recovery could not help that one.
  query::device::update_device(UpdateDevice {
    enabled: Some(false),
    ..update(&device)
  })
  .await
  .unwrap();
  let err = resolve(&expiry_key).await.err().unwrap();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  assert!(format!("{:#}", err.error).contains("disabled"));
  query::device::update_device(UpdateDevice {
    enabled: Some(true),
    ..update(&device)
  })
  .await
  .unwrap();

  // A changed max age counts from the change for the keys already
  // there: raising it gives the expired key a fresh lifetime, and
  // shortening it never expires a key at once.
  let err = query::device::update_device(UpdateDevice {
    key_max_age_secs: Some(10),
    ..update(&device)
  })
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  let before = chrono::Utc::now();
  let raised = query::device::update_device(UpdateDevice {
    key_max_age_secs: Some(3 * 3600),
    ..update(&device)
  })
  .await
  .unwrap();
  let expires = raised.public_keys[0].expires_at.unwrap();
  assert!(
    expires >= before + TimeDelta::hours(3)
      && expires <= chrono::Utc::now() + TimeDelta::hours(3),
    "{expires}"
  );
  resolve(&expiry_key).await.unwrap();
  let shortened = query::device::update_device(UpdateDevice {
    key_max_age_secs: Some(3600),
    ..update(&device)
  })
  .await
  .unwrap();
  let expires = shortened.public_keys[0].expires_at.unwrap();
  assert!(expires >= before + TimeDelta::hours(1), "{expires}");
  resolve(&expiry_key).await.unwrap();
  // The same value sent again (Terraform re-sends every field on an
  // update) leaves the lifetime where it was.
  tokio::time::sleep(std::time::Duration::from_millis(10)).await;
  let resent = query::device::update_device(UpdateDevice {
    key_max_age_secs: Some(3600),
    ..update(&device)
  })
  .await
  .unwrap();
  assert_eq!(
    resent.public_keys[0].expires_at,
    shortened.public_keys[0].expires_at
  );
  let cleared = query::device::update_device(UpdateDevice {
    key_max_age_secs: Some(0),
    ..update(&device)
  })
  .await
  .unwrap();
  assert!(cleared.public_keys[0].expires_at.is_none());

  // ==== onboarding keys hand theirs down ====

  let create_key = |max_age: u64| CreateOnboardingKey {
    name: String::from("expiry-onboarding"),
    private_key: None,
    enabled: true,
    expires: 0,
    device_key_max_age_secs: max_age,
    groups: None,
    cidr_whitelist: None,
    device_delete_after_disconnect_secs: 0,
    issuer_id: None,
    rule_id: None,
  };
  let err = create_key(59)
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  let onboarding = create_key(7200)
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap()
    .created;
  assert_eq!(onboarding.device_key_max_age_secs, 7200);
  // The device asks for keys that never expire, and gets the key's.
  let onboarded = create(
    "expiry-onboarded",
    &test_public_key("expiry-onboarded-pk"),
    0,
  )
  .resolve(&write_args(Client::OnboardingKey(onboarding.clone())))
  .await
  .unwrap();
  assert_eq!(onboarded.key_max_age_secs, 7200);
  assert!(onboarded.public_keys[0].expires_at.is_some());
  let updated = UpdateOnboardingKey {
    id: onboarding.id.clone(),
    name: None,
    public_key: None,
    enabled: None,
    groups: None,
    cidr_whitelist: None,
    device_key_max_age_secs: Some(0),
    device_delete_after_disconnect_secs: None,
    issuer_id: None,
    rule_id: None,
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();
  assert_eq!(updated.device_key_max_age_secs, 0);
  // Devices onboarded before keep theirs.
  assert_eq!(
    query::device::get_device(&onboarded.id.0)
      .await
      .unwrap()
      .key_max_age_secs,
    7200
  );

  for device in [forever, device, onboarded] {
    query::device::delete_device(device.id.0).await.unwrap();
  }
  query::onboarding_key::delete_onboarding_key(onboarding.id.0)
    .await
    .unwrap();
}

/// Recovery keys: admin-only create / list / delete; a
/// `R_..._R` private key whose public half authenticates as
/// `X-API-TYPE: RecoveryKey` while unused, unexpired and the device
/// enabled (401 / 403 otherwise); good for [RecoverDevice] alone;
/// which replaces every key of the device with the new one and
/// consumes the recovery key atomically (a disabled device or a
/// key held elsewhere rolls back, and a new key that is no Ed25519
/// public key is refused before anything is touched: the recovery
/// key stays unused), closes the sessions on the old keys, and
/// works once. A scoped delete of a key whose device is out of the
/// caller's reach is refused (403, also when the device moves out
/// of reach during the delete), never the 404 of a missing key.
/// Deleting the device deletes its recovery keys.
///
/// [RecoverDevice]: cicada_client::api::write::RecoverDevice
pub(super) async fn recovery_keys_suite() {
  use axum::http::{HeaderMap, HeaderValue, StatusCode};
  use cicada_client::{
    api::{
      read::ListRecoveryKeys,
      write::{
        BatchDeleteRecoveryKeys, CreateDevice, CreateRecoveryKey,
        DeleteRecoveryKey, RecoverDevice, UpdateDevice,
      },
    },
    entities::{
      ClientType,
      device::{DeviceId, DeviceRecord},
      log::{LogOperation, LogTargetKind},
      typeid::ResourceId as _,
    },
  };
  use mogh_auth_server::RequestAuthentication;
  use mogh_resolver::Resolve as _;

  use crate::api::{read::ReadRequest, write::WriteRequest};
  use crate::auth::middleware::{Client, get_client_from_auth};
  use crate::db::sql::conflict_on_unique_violation;
  use crate::ws::registry::{self, DeviceConnection, Interest};

  let admin = user_client("recovery-admin", true, Vec::new()).await;
  let user = user_client("recovery-user", false, Vec::new()).await;
  let create_device = |name: &str, keys: &[&str]| {
    query::device::create_device(CreateDevice {
      name: String::from(name),
      public_keys: keys.iter().map(|k| String::from(*k)).collect(),
      enabled: true,
      groups: Vec::new(),
      cidr_whitelist: Vec::new(),
      key_max_age_secs: 0,
      delete_after_disconnect_secs: 0,
    })
  };
  let key_list = |device: &DeviceRecord| {
    device
      .public_keys
      .iter()
      .map(|k| k.public_key.clone())
      .collect::<Vec<_>>()
  };
  let set_enabled = |device: &DeviceRecord, enabled: bool| {
    query::device::update_device(UpdateDevice {
      id: device.id.clone(),
      name: None,
      public_keys: None,
      enabled: Some(enabled),
      groups: None,
      cidr_whitelist: None,
      key_max_age_secs: None,
      delete_after_disconnect_secs: None,
    })
  };
  let mut headers = HeaderMap::new();
  headers
    .insert("x-api-type", HeaderValue::from_static("RecoveryKey"));
  // Signed as its holder signs: with the post-quantum key Core
  // generated with it too, whose fingerprint it is stored with.
  let resolve_recovery =
    |key: &cicada_client::entities::recovery_key::RecoveryKeyRecord| {
      assert!(key.post_quantum.is_some());
      get_client_from_auth(
        RequestAuthentication::PublicKey(
          mogh_auth_server::SignedBy::new(
            key.public_key.clone(),
            key.post_quantum.clone(),
          ),
        ),
        TEST_IP,
        true,
        &headers,
      )
    };
  let mut device_headers = HeaderMap::new();
  device_headers
    .insert("x-api-type", HeaderValue::from_static("Device"));
  let resolve_device = |public_key: &str| {
    get_client_from_auth(
      RequestAuthentication::PublicKey(
        mogh_auth_server::SignedBy::ed25519(String::from(public_key)),
      ),
      TEST_IP,
      true,
      &device_headers,
    )
  };
  let list = async |device: &DeviceRecord| {
    query::recovery_key::list_recovery_keys(&device.id).await
  };

  // The device's keys before the recovery, the other device's, and
  // the one it recovers with.
  let old_a = test_public_key("recovery-old-a");
  let old_b = test_public_key("recovery-old-b");
  let other_key = test_public_key("recovery-other-pk");
  let new_key = test_public_key("recovery-new");
  let device = create_device("recovery-device", &[&old_a, &old_b])
    .await
    .unwrap();
  // Stamped alike, the two list by key string, in the database's
  // order.
  let old_keys = key_list(&device);
  assert!(
    old_keys.len() == 2
      && old_keys.contains(&old_a)
      && old_keys.contains(&old_b),
    "{old_keys:?}"
  );
  let other = create_device("recovery-other", &[&other_key])
    .await
    .unwrap();
  let create_key = |expires: u64| CreateRecoveryKey {
    device: device.id.clone(),
    expires,
  };

  // ==== admin only ====

  let err = create_key(0)
    .resolve(&write_args(user.clone()))
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = ListRecoveryKeys {
    device: device.id.clone(),
  }
  .resolve(&read_args(user.clone()))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = CreateRecoveryKey {
    device: DeviceId::from_u128(42),
    expires: 0,
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::NOT_FOUND);
  let err = ListRecoveryKeys {
    device: DeviceId::from_u128(42),
  }
  .resolve(&read_args(admin.clone()))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::NOT_FOUND);

  // ==== create, and authenticate with it ====

  let created = create_key(0)
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap();
  assert!(
    created.private_key.starts_with("R_")
      && created.private_key.ends_with("_R")
  );
  let recovery = created.created;
  assert_eq!(recovery.device.0, device.id.0);
  assert!(
    recovery.consumed_at.is_none() && recovery.expires_at.is_none()
  );
  let listed = ListRecoveryKeys {
    device: device.id.clone(),
  }
  .resolve(&read_args(admin.clone()))
  .await
  .unwrap();
  assert_eq!(listed.len(), 1);
  let recovery_client =
    resolve_recovery(&recovery).await.unwrap().client;
  assert!(matches!(
    &recovery_client,
    Client::RecoveryKey(key, d)
      if key.id.0 == recovery.id.0 && d.id.0 == device.id.0
  ));

  // ==== good for RecoverDevice alone ====

  let err = crate::api::write::dispatch(
    WriteRequest::CreateRecoveryKey(create_key(0)),
    recovery_client.clone(),
    TEST_IP,
    None,
    None,
    None,
    None,
  )
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  // Recorded against the recovery key with its error, like every
  // refused write (a record per target: the request's device and
  // the one the key recovers, the same here). Removed again: the
  // trail checks below count the rows they plant.
  let recorded = wait_logs("CreateRecoveryKey", 2).await;
  assert!(recorded.iter().all(|log| {
    log.actor.kind == ClientType::RecoveryKey && log.error.is_some()
  }));
  sqlx::query("DELETE FROM logs WHERE actor_type = 'RecoveryKey'")
    .execute(crate::db::pool())
    .await
    .unwrap();
  let err = crate::api::read::dispatch(
    ReadRequest::ListRecoveryKeys(ListRecoveryKeys {
      device: device.id.clone(),
    }),
    recovery_client.clone(),
    TEST_IP,
    None,
    None,
  )
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  // And nobody else can recover a device.
  for client in [admin.clone(), Client::Device(device.clone())] {
    let err = RecoverDevice {
      public_key: new_key.clone(),
    }
    .resolve(&write_args(client))
    .await
    .unwrap_err();
    assert_eq!(err.status, StatusCode::FORBIDDEN);
  }

  // ==== failed recoveries leave the key unused ====

  // A disabled device: refused at authentication, and by the
  // transaction for a client admitted before the disable.
  set_enabled(&device, false).await.unwrap();
  let err = resolve_recovery(&recovery).await.err().unwrap();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  // In the device's own text, which its client tells it by.
  assert!(
    format!("{:#}", err.error)
      .contains(cicada_client::entities::device::DEVICE_DISABLED),
    "{:#}",
    err.error
  );
  let err = RecoverDevice {
    public_key: new_key.clone(),
  }
  .resolve(&write_args(recovery_client.clone()))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  set_enabled(&device, true).await.unwrap();
  // A key another device holds.
  let err = RecoverDevice {
    public_key: other_key.clone(),
  }
  .resolve(&write_args(recovery_client.clone()))
  .await
  .unwrap_err();
  assert_eq!(
    conflict_on_unique_violation(err).status,
    StatusCode::CONFLICT
  );
  // A new key no request could be signed with, which would use up
  // the recovery key and leave the device with nothing else: an
  // X25519 key, no key at all, nothing.
  let x25519 = test_x25519_public_key();
  for (key, says) in [
    (
      x25519.as_str(),
      "Invalid public key: device keys are Ed25519 keys",
    ),
    ("not a key", "Invalid public key"),
    (" ", "A device public key cannot be empty"),
  ] {
    let err = RecoverDevice {
      public_key: String::from(key),
    }
    .resolve(&write_args(recovery_client.clone()))
    .await
    .unwrap_err();
    assert_eq!(
      err.status,
      StatusCode::BAD_REQUEST,
      "{:#}",
      err.error
    );
    assert_eq!(err.error.to_string(), says);
  }
  // Each left the recovery key unused (it authenticates, and
  // recovers below) and the keys where they were.
  assert!(list(&device).await.unwrap()[0].consumed_at.is_none());
  resolve_recovery(&recovery).await.unwrap();
  assert_eq!(
    key_list(&query::device::get_device(&device.id.0).await.unwrap()),
    old_keys
  );
  assert_eq!(
    key_list(&query::device::get_device(&other.id.0).await.unwrap()),
    [other_key.as_str()]
  );

  // ==== recover ====

  let (outbound, _rx) = tokio::sync::mpsc::channel(8);
  let session = DeviceConnection::new(
    device.clone(),
    old_a.clone(),
    None,
    TEST_IP,
    String::from("9.9.9"),
    None,
    Vec::new(),
    Interest::default(),
    outbound,
  );
  registry::insert(session.clone());
  let recovered = RecoverDevice {
    public_key: format!(" {new_key} "),
  }
  .resolve(&write_args(recovery_client.clone()))
  .await
  .unwrap();
  assert_eq!(key_list(&recovered), [new_key.as_str()]);
  assert!(session.is_cancelled());
  registry::remove(&session);
  for old in [old_a.as_str(), old_b.as_str()] {
    assert_eq!(
      resolve_device(old).await.err().unwrap().status,
      StatusCode::UNAUTHORIZED
    );
  }
  resolve_device(&new_key).await.unwrap();
  assert!(list(&device).await.unwrap()[0].consumed_at.is_some());

  // ==== once ====

  assert_eq!(
    resolve_recovery(&recovery).await.err().unwrap().status,
    StatusCode::UNAUTHORIZED
  );
  // Even for a client admitted before the first use (a race).
  let err = RecoverDevice {
    public_key: test_public_key("recovery-newer"),
  }
  .resolve(&write_args(recovery_client.clone()))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::UNAUTHORIZED);
  assert_eq!(
    key_list(&query::device::get_device(&device.id.0).await.unwrap()),
    [new_key.as_str()]
  );

  // ==== a device created without a key gets its first from one ====

  // A user prepares the device: its name, groups and settings, and
  // no key (blanks are none). Nothing authenticates as it.
  let prepare = |name: &str, public_keys: Vec<String>| CreateDevice {
    name: String::from(name),
    public_keys,
    enabled: true,
    groups: Vec::new(),
    cidr_whitelist: Vec::new(),
    key_max_age_secs: 0,
    delete_after_disconnect_secs: 0,
  };
  let prepared =
    prepare("recovery-prepared", vec![String::from(" ")])
      .resolve(&write_args(admin.clone()))
      .await
      .unwrap();
  assert!(prepared.public_keys.is_empty());
  // An onboarding device registers the key it signs with: without
  // one it is refused.
  let onboarding_key = query::onboarding_key::create_onboarding_key(
    query::onboarding_key::CreateOnboardingKeyQuery {
      name: String::from("recovery-onboarding-key"),
      public_key: Some(String::from("recovery-onboarding-key-pk")),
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
  .unwrap();
  let err = prepare("recovery-onboarded", Vec::new())
    .resolve(&write_args(Client::OnboardingKey(
      onboarding_key.clone(),
    )))
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  assert_eq!(
    err.error.to_string(),
    "A device needs at least one public key"
  );
  // And no update leaves a device without a key: an empty list is
  // refused for this one too.
  let err = query::device::update_device(UpdateDevice {
    id: prepared.id.clone(),
    name: None,
    public_keys: Some(Vec::new()),
    enabled: None,
    groups: None,
    cidr_whitelist: None,
    key_max_age_secs: None,
    delete_after_disconnect_secs: None,
  })
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  // Its recovery key hands it the first key, which authenticates
  // as the device from then on.
  let first = CreateRecoveryKey {
    device: prepared.id.clone(),
    expires: 0,
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap()
  .created;
  let first_key = test_public_key("recovery-first");
  let first_client = resolve_recovery(&first).await.unwrap().client;
  let enrolled = RecoverDevice {
    public_key: first_key.clone(),
  }
  .resolve(&write_args(first_client))
  .await
  .unwrap();
  assert_eq!(enrolled.id.0, prepared.id.0);
  assert_eq!(key_list(&enrolled), [first_key.as_str()]);
  let authenticated = resolve_device(&first_key).await.unwrap();
  assert!(matches!(
    &authenticated.client,
    Client::Device(d) if d.id.0 == prepared.id.0
  ));
  query::device::delete_device(prepared.id.0.clone())
    .await
    .unwrap();
  query::onboarding_key::delete_onboarding_key(
    onboarding_key.id.0.clone(),
  )
  .await
  .unwrap();

  // ==== expired keys are unusable ====

  let expired = create_key(
    (chrono::Utc::now() - chrono::TimeDelta::minutes(1))
      .timestamp_millis() as u64,
  )
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap()
  .created;
  assert_eq!(
    resolve_recovery(&expired).await.err().unwrap().status,
    StatusCode::UNAUTHORIZED
  );

  // ==== the audit trail takes the RecoveryKey actor ====

  query::log::create_log(query::log::CreateLogQuery {
    operation: LogOperation::Update,
    method: String::from("RecoverDevice"),
    actor_type: ClientType::RecoveryKey,
    actor_id: uuid::Uuid::from_u128(recovery.id.to_u128().unwrap()),
    actor_name: device.name.clone(),
    ip: TEST_IP,
    target_type: Some(LogTargetKind::Device),
    target_id: Some(uuid::Uuid::from_u128(
      device.id.to_u128().unwrap(),
    )),
    target_name: Some(device.name.clone()),
    target_filesystem: None,
    target_environments: Vec::new(),
    error: None,
    login_expires_at: None,
    read_dedupe_disabled: false,
  })
  .await
  .unwrap();
  // A read by the device itself, next to the recovery that
  // targeted it: the `involving` filter (the device page) lists
  // both, where `actors` and `targets` list one each.
  let device_uuid =
    uuid::Uuid::from_u128(device.id.to_u128().unwrap());
  query::log::create_log(query::log::CreateLogQuery {
    operation: LogOperation::Read,
    method: String::from("GetVersion"),
    actor_type: ClientType::Device,
    actor_id: device_uuid,
    actor_name: device.name.clone(),
    ip: TEST_IP,
    target_type: None,
    target_id: None,
    target_name: None,
    target_filesystem: None,
    target_environments: Vec::new(),
    error: None,
    login_expires_at: None,
    read_dedupe_disabled: false,
  })
  .await
  .unwrap();
  let logs = async |filters: query::log::LogFilters| {
    query::log::list_logs(
      filters,
      &[],
      crate::db::sql::Page::ALL,
      Default::default(),
    )
    .await
    .unwrap()
    .into_iter()
    .map(|log| log.method)
    .collect::<Vec<_>>()
  };
  assert_eq!(
    logs(query::log::LogFilters {
      involving: vec![device_uuid],
      ..Default::default()
    })
    .await,
    ["GetVersion", "RecoverDevice"]
  );
  assert_eq!(
    logs(query::log::LogFilters {
      actors: vec![device_uuid],
      ..Default::default()
    })
    .await,
    ["GetVersion"]
  );
  assert_eq!(
    logs(query::log::LogFilters {
      targets: vec![device_uuid],
      ..Default::default()
    })
    .await,
    ["RecoverDevice"]
  );
  // The logs suite counts rows: leave none behind.
  sqlx::query(
    "DELETE FROM logs WHERE actor_id = $1 OR target_id = $1",
  )
  .bind(device_uuid)
  .execute(crate::db::pool())
  .await
  .unwrap();
  sqlx::query("DELETE FROM logs WHERE actor_type = 'RecoveryKey'")
    .execute(crate::db::pool())
    .await
    .unwrap();
  assert_eq!(
    query::log::target_name(
      LogTargetKind::RecoveryKey,
      uuid::Uuid::from_u128(expired.id.to_u128().unwrap()),
    )
    .await
    .unwrap()
    .as_deref(),
    Some("recovery-device")
  );

  // ==== delete ====

  let deleted = DeleteRecoveryKey {
    id: recovery.id.clone(),
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();
  assert_eq!(deleted.id.0, recovery.id.0);
  let err = DeleteRecoveryKey {
    id: recovery.id.clone(),
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::NOT_FOUND);
  let spare = create_key(0)
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap()
    .created;
  let err = BatchDeleteRecoveryKeys {
    ids: vec![spare.id.clone()],
  }
  .resolve(&write_args(user.clone()))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let deleted = BatchDeleteRecoveryKeys {
    ids: vec![spare.id.clone(), expired.id.clone()],
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();
  assert_eq!(deleted.len(), 2);
  assert!(list(&device).await.unwrap().is_empty());

  // ==== a scoped delete: refused out of reach, never "gone" ====

  // A manager of the devices of `recovery-ops`. The key of a device
  // outside them is refused (403) and stays: a 404 would tell the
  // caller (the Terraform provider's destroy) that the key is gone
  // while it still recovers its device.
  let scoped_policy = super::delegation::grant(
    "recovery-scoped-managers",
    &["recovery-scoped-manager"],
    &["device-manager"],
    &[],
    &[],
    &[],
    &[],
    &["recovery-ops"],
  )
  .await;
  let manager = user_client(
    "recovery-scoped-manager",
    false,
    vec![String::from("recovery-scoped-manager")],
  )
  .await;
  let device_in = |name: &str, group: &str| {
    query::device::create_device(CreateDevice {
      name: String::from(name),
      public_keys: Vec::new(),
      enabled: true,
      groups: vec![String::from(group)],
      cidr_whitelist: Vec::new(),
      key_max_age_secs: 0,
      delete_after_disconnect_secs: 0,
    })
  };
  let ops_device = device_in("recovery-ops-device", "recovery-ops")
    .await
    .unwrap();
  let outside_device =
    device_in("recovery-outside-device", "recovery-outside")
      .await
      .unwrap();
  let key_of = async |device: &DeviceRecord| {
    CreateRecoveryKey {
      device: device.id.clone(),
      expires: 0,
    }
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap()
    .created
  };
  let outside_key = key_of(&outside_device).await;
  let err = DeleteRecoveryKey {
    id: outside_key.id.clone(),
  }
  .resolve(&write_args(manager.clone()))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN, "{:#}", err.error);
  assert_eq!(list(&outside_device).await.unwrap().len(), 1);
  // Within reach the key goes, and then it is the 404 of an
  // unknown key.
  let ops_key = key_of(&ops_device).await;
  let deleted = DeleteRecoveryKey {
    id: ops_key.id.clone(),
  }
  .resolve(&write_args(manager.clone()))
  .await
  .unwrap();
  assert_eq!(deleted.id.0, ops_key.id.0);
  let err = DeleteRecoveryKey {
    id: ops_key.id.clone(),
  }
  .resolve(&write_args(manager.clone()))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::NOT_FOUND);
  // The device moved out of reach between the early read and the
  // delete: refused on the locked row, and the key stays.
  let raced_key = key_of(&ops_device).await;
  let result = super::delegation::changed_meanwhile(
    "SELECT 1 FROM devices WHERE id = $1 FOR UPDATE",
    "UPDATE devices SET groups = ARRAY['recovery-outside']
     WHERE id = $1",
    crate::db::sql::id_uuid(&ops_device.id).unwrap(),
    {
      let (delete, args) = (
        DeleteRecoveryKey {
          id: raced_key.id.clone(),
        },
        write_args(manager.clone()),
      );
      async move { delete.resolve(&args).await }
    },
  )
  .await;
  assert_eq!(result.unwrap_err().status, StatusCode::FORBIDDEN);
  assert_eq!(list(&ops_device).await.unwrap().len(), 1);
  for scoped in [ops_device, outside_device] {
    query::device::delete_device(scoped.id.0).await.unwrap();
  }
  query::policy::delete_policy(scoped_policy.id)
    .await
    .unwrap();

  // ==== deleted with the device ====

  let last = create_key(0)
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap()
    .created;
  query::device::delete_device(device.id.0.clone())
    .await
    .unwrap();
  assert!(
    query::recovery_key::find_recovery_key_with_public_key(
      last.public_key
    )
    .await
    .unwrap()
    .is_none()
  );
  query::device::delete_device(other.id.0).await.unwrap();
}
