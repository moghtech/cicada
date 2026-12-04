use super::*;

/// Device liveness + websocket surfaces: the devices trigger (only
/// config changes bump updated_at), last_seen monotonicity, the
/// live-connection overlay on the read api, and SendDeviceCommand
/// delivery semantics.
pub(super) async fn devices_suite() {
  use cicada_client::api::write::{
    CreateDevice, CreateSecret, DeleteNode, RevokeApiToken,
    SendDeviceCommand,
  };
  use cicada_client::api::ws::{
    ChangeEvent, CoreWsFrame, DeviceCommand, MountInfo, MountKind,
  };
  use cicada_client::entities::device::DeviceId;
  use mogh_resolver::Resolve as _;

  use crate::api::write::WriteRequest;
  use crate::ws::registry::{self, DeviceConnection, Interest};

  let admin = user_client("devices-admin", true, Vec::new()).await;
  let user = user_client("devices-user", false, Vec::new()).await;

  let device = query::device::create_device(CreateDevice {
    name: String::from("suite-device"),
    public_keys: vec![test_public_key("suite-device-public-key")],
    enabled: true,
    groups: Vec::new(),
    cidr_whitelist: Vec::new(),
    key_max_age_secs: 0,
    delete_after_disconnect_secs: 0,
  })
  .await
  .unwrap();

  // ==== devices trigger: last_seen writes stay invisible ====

  // Fixed second-precision stamps round-trip TIMESTAMPTZ exactly.
  let t0 =
    chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap();
  let t1 =
    chrono::DateTime::from_timestamp(1_700_000_100, 0).unwrap();
  let created_updated_at = device.updated_at;

  query::device::set_device_last_seen(&device.id, t1)
    .await
    .unwrap();
  let fetched =
    query::device::get_device(&device.id.0).await.unwrap();
  assert_eq!(fetched.last_seen_at, Some(t1));
  // Liveness telemetry must not read as a config change.
  assert_eq!(fetched.updated_at, created_updated_at);

  // Monotonic: a stale flush never moves last_seen backwards.
  query::device::set_device_last_seen(&device.id, t0)
    .await
    .unwrap();
  let fetched =
    query::device::get_device(&device.id.0).await.unwrap();
  assert_eq!(fetched.last_seen_at, Some(t1));

  // The periodic flush writes every connected device in one
  // statement (chunked), as monotonic: each device moves to its
  // own stamp, never backwards, a repeated id to its latest, and
  // none of it reads as a config change.
  let t2 = t1 + chrono::Duration::seconds(50);
  let other = query::device::create_device(CreateDevice {
    name: String::from("suite-device-flushed"),
    public_keys: vec![test_public_key("suite-device-flushed-key")],
    enabled: true,
    groups: Vec::new(),
    cidr_whitelist: Vec::new(),
    key_max_age_secs: 0,
    delete_after_disconnect_secs: 0,
  })
  .await
  .unwrap();
  query::device::set_devices_last_seen(&[
    (device.id.clone(), t0),
    (other.id.clone(), t2),
    (other.id.clone(), t0),
  ])
  .await
  .unwrap();
  let fetched =
    query::device::get_device(&device.id.0).await.unwrap();
  assert_eq!(fetched.last_seen_at, Some(t1));
  assert_eq!(fetched.updated_at, created_updated_at);
  let fetched_other =
    query::device::get_device(&other.id.0).await.unwrap();
  assert_eq!(fetched_other.last_seen_at, Some(t2));
  assert_eq!(fetched_other.updated_at, other.updated_at);
  query::device::set_devices_last_seen(&[]).await.unwrap();
  // The registry's flush of live connections goes through it.
  let flushed =
    |device: &cicada_client::entities::device::DeviceRecord,
     key: &str| {
      DeviceConnection::new(
        device.clone(),
        test_public_key(key),
        None,
        TEST_IP,
        String::from("9.9.9"),
        None,
        Vec::new(),
        Interest::default(),
        tokio::sync::mpsc::channel(1).0,
      )
    };
  let before = chrono::Utc::now() - chrono::Duration::seconds(1);
  registry::persist_last_seen_all(&[flushed(
    &fetched_other,
    "suite-device-flushed-key",
  )])
  .await;
  let fetched_other =
    query::device::get_device(&other.id.0).await.unwrap();
  assert!(fetched_other.last_seen_at > Some(before));
  query::device::delete_device(other.id.0).await.unwrap();

  // A raw config-column change still bumps updated_at through the
  // trigger (no explicit updated_at in the statement).
  tokio::time::sleep(std::time::Duration::from_millis(10)).await;
  sqlx::query("UPDATE devices SET name = $2 WHERE id = $1")
    .bind(crate::db::sql::parse_id::<DeviceId>(&device.id.0).unwrap())
    .bind("suite-device-renamed")
    .execute(crate::db::pool())
    .await
    .unwrap();
  let fetched =
    query::device::get_device(&device.id.0).await.unwrap();
  assert!(fetched.updated_at > created_updated_at);

  // ==== SendDeviceCommand ====

  let send = |client: crate::auth::middleware::Client,
              device: DeviceId| async move {
    SendDeviceCommand {
      device,
      command: DeviceCommand::ForceSync {},
    }
    .resolve(&write_args(client))
    .await
  };

  // Admin only.
  let err = send(user.clone(), device.id.clone()).await.unwrap_err();
  assert_eq!(err.status, axum::http::StatusCode::FORBIDDEN);
  // Unknown device id: an error, distinct from not-connected.
  let err = send(
    admin.clone(),
    DeviceId::from_u128(crate::db::sql::new_id().as_u128()),
  )
  .await
  .unwrap_err();
  assert_eq!(err.status, axum::http::StatusCode::NOT_FOUND);
  // Known but not connected: dropped, not queued.
  let res = send(admin.clone(), device.id.clone()).await.unwrap();
  assert!(!res.delivered);

  // ==== live-connection overlay + delivery ====

  let (outbound, mut outbound_rx) = tokio::sync::mpsc::channel(8);
  let conn = DeviceConnection::new(
    fetched.clone(),
    test_public_key("suite-device-public-key"),
    None,
    TEST_IP,
    String::from("9.9.9"),
    Some(String::from("cicada_loader")),
    vec![MountInfo {
      filesystem: Some(String::from("fs_x")),
      environments: Vec::new(),
      kind: MountKind::Tmpfs,
      mountpoint: String::from("/run/cicada/x"),
      rw: false,
    }],
    Interest::default(),
    outbound,
  );
  registry::insert(conn.clone());

  let res = send(admin.clone(), device.id.clone()).await.unwrap();
  assert!(res.delivered);
  match outbound_rx.try_recv().unwrap() {
    CoreWsFrame::Command(command) => {
      assert_eq!(command.command, DeviceCommand::ForceSync {});
    }
    frame => panic!("expected a command frame, got {frame:?}"),
  }

  let overlaid = cicada_client::api::read::GetDevice {
    id: device.id.clone(),
  }
  .resolve(&read_args(admin.clone()))
  .await
  .unwrap();
  assert!(overlaid.connected);
  assert_eq!(overlaid.periphery_version.as_deref(), Some("9.9.9"));
  assert_eq!(overlaid.agent.as_deref(), Some("cicada_loader"));
  assert_eq!(overlaid.mounts.len(), 1);
  assert!(overlaid.last_seen_at.is_some());

  // A live websocket already feeds last_seen: plain-http
  // sightings are skipped while connected.
  assert!(!registry::note_device_seen(&fetched));

  // Disconnected: overlay gone, persisted last_seen still served.
  registry::remove(&conn);
  let plain = cicada_client::api::read::GetDevice {
    id: device.id.clone(),
  }
  .resolve(&read_args(admin.clone()))
  .await
  .unwrap();
  assert!(!plain.connected);
  assert_eq!(plain.periphery_version, None);
  assert_eq!(plain.agent, None);
  assert!(plain.mounts.is_empty());
  assert_eq!(plain.last_seen_at, Some(t1));

  // ==== http liveness ====

  // Without a websocket, the first authenticated http sighting
  // persists last_seen; repeats within the flush interval are
  // throttled in memory.
  assert!(registry::note_device_seen(&plain));
  assert!(!registry::note_device_seen(&plain));
  // The persist is spawned off the request path: poll briefly.
  let mut moved = false;
  for _ in 0..100 {
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    let fetched =
      query::device::get_device(&device.id.0).await.unwrap();
    if fetched.last_seen_at > Some(t1) {
      moved = true;
      break;
    }
  }
  assert!(moved, "http last_seen persist did not land");

  // ==== change-event routing (crate::ws::events) ====

  let fs = filesystem("device-events-fs").await;
  let node = query::node::create_node(query::node::CreateNodeQuery {
    checkpoint_retention: None,
    filesystem: fs.id.clone(),
    parent: 1,
    name: String::from("config.yaml"),
    kind: NodeKind::File,
    perm: None,
    checkpointing: None,
    interpolation: None,
  })
  .await
  .unwrap();
  let env = environment("device-events-env").await;

  // Node writes resolve the owning filesystem.
  let events = WriteRequest::change_events(
    &WriteRequest::DeleteNode(DeleteNode {
      id: node.id.clone(),
      move_children: None,
      interpolated: false,
      environments: Vec::new(),
    }),
  )
  .await;
  assert_eq!(
    events,
    vec![ChangeEvent::FilesystemChanged { id: fs.id.clone() }]
  );

  // Secret creation resolves its environment reference — narrow
  // for a known environment, nothing for an unknown one (the
  // write fails on it too), like filesystem references.
  let create_secret = |environment| {
    WriteRequest::CreateSecret(CreateSecret {
      checkpoint_retention: None,
      name: String::from("device-events-secret"),
      environment,
      description: String::new(),
      data: None,
      checkpoint_name: None,
      checkpoint_description: None,
    })
  };
  assert_eq!(
    WriteRequest::change_events(&create_secret(env.clone())).await,
    vec![ChangeEvent::EnvironmentsChanged {
      ids: vec![env.clone()]
    }]
  );
  assert_eq!(
    WriteRequest::change_events(&create_secret(EnvironmentId(
      String::from("no-such-environment")
    )))
    .await,
    Vec::new()
  );

  // A cross filesystem move announces the source (via the node)
  // AND the destination filesystem.
  let fs2 = filesystem("device-events-fs2").await;
  let events = WriteRequest::change_events(&WriteRequest::MoveNode(
    cicada_client::api::write::MoveNode {
      id: node.id.clone(),
      filesystem: Some(fs2.id.clone()),
      ..Default::default()
    },
  ))
  .await;
  assert_eq!(
    events,
    vec![
      ChangeEvent::FilesystemChanged { id: fs.id.clone() },
      ChangeEvent::FilesystemChanged { id: fs2.id.clone() },
    ]
  );

  // Events carry canonical ids: a request spelled with a
  // non-canonical (uppercased-suffix) typeid still decodes, and
  // the event must match string-compared subscriptions.
  let (prefix, suffix) = fs.id.0.split_once('_').unwrap();
  let sloppy = cicada_client::entities::filesystem::FilesystemId(
    format!("{prefix}_{}", suffix.to_uppercase()),
  );
  assert_eq!(
    WriteRequest::change_events(&WriteRequest::DeleteFilesystem(
      cicada_client::api::write::DeleteFilesystem {
        id: sloppy.clone()
      }
    ))
    .await,
    vec![ChangeEvent::FilesystemChanged { id: fs.id.clone() }],
  );

  // Filesystem references resolve names too; an unknown reference
  // emits nothing (the write itself fails on it).
  assert_eq!(
    WriteRequest::change_events(&WriteRequest::CreateNode(
      cicada_client::api::write::CreateNode {
        filesystem: cicada_client::entities::filesystem::FilesystemId(
          String::from("device-events-fs")
        ),
        ..Default::default()
      }
    ))
    .await,
    vec![ChangeEvent::FilesystemChanged { id: fs.id.clone() }],
  );
  assert!(
    WriteRequest::change_events(&WriteRequest::CreateNode(
      cicada_client::api::write::CreateNode {
        filesystem: cicada_client::entities::filesystem::FilesystemId(
          String::from("no-such-filesystem")
        ),
        ..Default::default()
      }
    ))
    .await
    .is_empty()
  );

  // Deletes narrow while the row still exists (events are
  // computed pre-resolve).
  let secret = query::secret::create_secret_without_data(
    query::secret::CreateSecretQuery {
      checkpoint_retention: None,
      name: String::from("device-events-delete-secret"),
      environment: env.clone(),
      description: String::new(),
    },
  )
  .await
  .unwrap();
  assert_eq!(
    WriteRequest::change_events(&WriteRequest::DeleteSecret(
      cicada_client::api::write::DeleteSecret {
        id: secret.id.clone()
      }
    ))
    .await,
    vec![ChangeEvent::EnvironmentsChanged {
      ids: vec![env.clone()]
    }],
  );

  // Batch restores narrow like their single counterparts: nodes
  // to their owning filesystem (deduped across ids), secrets to
  // their environment, secret providers to the coarse environment
  // event, key providers to nothing. Filesystem restores are
  // coarse: nothing subscribes to an archived filesystem.
  let node2 =
    query::node::create_node(query::node::CreateNodeQuery {
      checkpoint_retention: None,
      filesystem: fs.id.clone(),
      parent: 1,
      name: String::from("config2.yaml"),
      kind: NodeKind::File,
      perm: None,
      checkpointing: None,
      interpolation: None,
    })
    .await
    .unwrap();
  assert_eq!(
    WriteRequest::change_events(&WriteRequest::BatchRestoreNodes(
      cicada_client::api::write::BatchRestoreNodes {
        ids: vec![node.id.clone(), node2.id.clone()],
        interpolated: false,
        environments: Vec::new(),
      }
    ))
    .await,
    vec![ChangeEvent::FilesystemChanged { id: fs.id.clone() }],
  );
  assert_eq!(
    WriteRequest::change_events(&WriteRequest::BatchRestoreSecrets(
      cicada_client::api::write::BatchRestoreSecrets {
        ids: vec![secret.id.clone()],
      }
    ))
    .await,
    vec![ChangeEvent::EnvironmentsChanged {
      ids: vec![env.clone()]
    }],
  );
  assert_eq!(
    WriteRequest::change_events(
      &WriteRequest::BatchRestoreProviders(
        cicada_client::api::write::BatchRestoreProviders {
          ids: vec![
            cicada_client::entities::provider::ProviderId::from_u128(
              crate::db::sql::new_id().as_u128()
            )
          ],
        }
      )
    )
    .await,
    vec![ChangeEvent::EnvironmentsChanged { ids: Vec::new() }],
  );
  // A provider's events follow what it serves: one serving secrets
  // can alter what every mapping on it resolves (coarse), a git
  // host announces nothing (its sync publishes per-filesystem
  // events, and nothing it serves is interpolated).
  let git = query::provider::create_provider(provider_row_query(
    "devices-git",
    cicada_client::entities::provider::ProviderKind::Git,
    "https://git.devices.invalid",
  ))
  .await
  .unwrap();
  let vault = query::provider::create_provider(provider_row_query(
    "devices-vault",
    cicada_client::entities::provider::ProviderKind::Vault,
    "https://vault.devices.invalid",
  ))
  .await
  .unwrap();
  assert!(
    WriteRequest::change_events(&WriteRequest::RestoreProvider(
      cicada_client::api::write::RestoreProvider {
        id: git.id.clone()
      }
    ))
    .await
    .is_empty()
  );
  assert_eq!(
    WriteRequest::change_events(&WriteRequest::DeleteProvider(
      cicada_client::api::write::DeleteProvider {
        id: vault.id.clone()
      }
    ))
    .await,
    vec![ChangeEvent::EnvironmentsChanged { ids: Vec::new() }],
  );
  assert_eq!(
    WriteRequest::change_events(&WriteRequest::BatchDeleteProviders(
      cicada_client::api::write::BatchDeleteProviders {
        ids: vec![git.id.clone(), vault.id.clone()],
      }
    ))
    .await,
    vec![ChangeEvent::EnvironmentsChanged { ids: Vec::new() }],
  );
  for id in [git.id, vault.id] {
    for _ in 0..2 {
      query::provider::delete_provider(id.0.clone())
        .await
        .unwrap();
    }
  }
  // Only an archived filesystem restores, so an active one's
  // restore announces nothing (the archived case is in
  // ws_policy_change_suite).
  for request in [
    WriteRequest::RestoreFilesystem(
      cicada_client::api::write::RestoreFilesystem {
        id: fs.id.clone(),
      },
    ),
    WriteRequest::BatchRestoreFilesystems(
      cicada_client::api::write::BatchRestoreFilesystems {
        ids: vec![fs.id.clone(), fs2.id.clone()],
      },
    ),
  ] {
    assert_eq!(
      WriteRequest::change_events(&request).await,
      Vec::new(),
    );
  }
  // An env file write resolves its environment reference like a
  // secret create: nothing for an unknown environment.
  let env_file = |environment| {
    WriteRequest::UpdateEnvironmentEnvFile(
      cicada_client::api::write::UpdateEnvironmentEnvFile {
        environment,
        env_file: String::from("A=1\n"),
        delete_unlisted: false,
      },
    )
  };
  assert_eq!(
    WriteRequest::change_events(&env_file(env.clone())).await,
    vec![ChangeEvent::EnvironmentsChanged {
      ids: vec![env.clone()]
    }],
  );
  assert!(
    WriteRequest::change_events(&env_file(EnvironmentId(
      String::from("no-such-environment")
    )))
    .await
    .is_empty()
  );

  // Policy writes target their events in the resolvers instead
  // (ws_policy_change_suite).
  assert_eq!(
    WriteRequest::change_events(&WriteRequest::CreatePolicy(
      CreatePolicy {
        name: String::from("device-events-policy"),
        enabled: true,
        groups: None,
        roles: None,
        capabilities: None,
        environments: None,
        filesystems: None,
        encryption_keys: None,
        providers: Default::default(),
        managed_groups: Default::default(),
      }
    ))
    .await,
    Vec::new()
  );

  // A request with nothing device-served attached emits nothing.
  assert!(
    WriteRequest::change_events(&WriteRequest::RevokeApiToken(
      RevokeApiToken { id: None }
    ))
    .await
    .is_empty()
  );
}

/// Device public key lists and the rotation self-ops: keys are
/// validated and normalized on write (an Ed25519 public key, as pem
/// or base64 spki, stored in the canonical form; anything else is
/// refused, 400) and any of them authenticates the device; a key
/// belongs to one device (409 elsewhere, in either form);
/// [AddDevicePublicKey] / [RetireOtherDevicePublicKeys] act on the
/// calling device only, the retirement keeps only the key that
/// signed it (404 when that key is already gone) and kicks only
/// sessions admitted under a retired key; [UpdateDevice] replaces
/// the list keeping the kept keys' stamps. The public key given to
/// [UpdateOnboardingKey] follows the same rule.
///
/// [AddDevicePublicKey]: cicada_client::api::write::AddDevicePublicKey
/// [RetireOtherDevicePublicKeys]: cicada_client::api::write::RetireOtherDevicePublicKeys
/// [UpdateDevice]: cicada_client::api::write::UpdateDevice
/// [UpdateOnboardingKey]: cicada_client::api::write::UpdateOnboardingKey
pub(super) async fn device_keys_suite() {
  use axum::http::{HeaderMap, HeaderValue, StatusCode};
  use cicada_client::api::{
    read::GetDevicePublicKeyInfo,
    write::{
      AddDevicePublicKey, CreateDevice, CreateOnboardingKey,
      RetireOtherDevicePublicKeys, UpdateDevice, UpdateOnboardingKey,
    },
    ws::{CoreWsFrame, KICK_KEY_REMOVED, KICK_SUPERSEDED},
  };
  use mogh_auth_server::RequestAuthentication;
  use mogh_resolver::Resolve as _;

  use crate::api::{ReadArgs, WriteArgs};
  use crate::auth::middleware::{
    Client, DeviceSession, get_client_from_auth,
  };
  use crate::db::sql::conflict_on_unique_violation;
  use crate::ws::registry::{self, DeviceConnection, Interest};

  let admin = user_client("keys-admin", true, Vec::new()).await;
  let create = |name: &str, keys: &[&str]| CreateDevice {
    name: String::from(name),
    public_keys: keys.iter().map(|k| String::from(*k)).collect(),
    enabled: true,
    groups: Vec::new(),
    cidr_whitelist: Vec::new(),
    key_max_age_secs: 0,
    delete_after_disconnect_secs: 0,
  };
  let key_list =
    |device: &cicada_client::entities::device::DeviceRecord| {
      device
        .public_keys
        .iter()
        .map(|k| k.public_key.clone())
        .collect::<Vec<_>>()
    };
  // Keys with the same stamp list in the order of their strings,
  // the database's (its collation) or, for the retired keys,
  // Rust's: where stamps tie, the lists compare sorted.
  let sorted = |keys: &[String]| {
    let mut keys = keys.to_vec();
    keys.sort();
    keys
  };

  // The keys the device holds over the suite, and the other
  // device's.
  let [key_a, key_b, key_c, key_d, key_e] =
    ["keys-a", "keys-b", "keys-c", "keys-d", "keys-e"]
      .map(test_public_key);
  let other_key = test_public_key("keys-other-pk");
  let pem = test_public_key_pem;
  // What is no device key, with what the 400 says: an X25519 key,
  // and no key at all.
  let x25519 = test_x25519_public_key();
  let invalid = [
    (
      x25519.as_str(),
      "Invalid public key: device keys are Ed25519 keys",
    ),
    ("not a key", "Invalid public key"),
  ];
  let refused = |err: mogh_error::Error, says: &str| {
    assert_eq!(
      err.status,
      StatusCode::BAD_REQUEST,
      "{:#}",
      err.error
    );
    assert_eq!(err.error.to_string(), says);
  };

  // ==== create: validated, normalized ====

  // No key (blanks are none) makes a device without one: it awaits
  // a recovery key (the recovery keys suite).
  let keyless =
    query::device::create_device(create("keys-none", &[" "]))
      .await
      .unwrap();
  assert!(keyless.public_keys.is_empty());
  query::device::delete_device(keyless.id.0).await.unwrap();
  // One entry that is no key refuses the device.
  for (key, says) in invalid {
    let err = query::device::create_device(create(
      "keys-invalid",
      &[&key_a, key],
    ))
    .await
    .unwrap_err();
    refused(err, says);
  }
  assert!(
    query::device::list_all_devices(
      &[String::from("keys-invalid")],
      &[],
      &[],
      crate::db::sql::Page::default(),
      crate::db::sql::Sort::default(),
      None,
    )
    .await
    .unwrap()
    .is_empty()
  );
  // One key however often it is given, and in whichever form: its
  // pem is stored as the canonical string too.
  let device = query::device::create_device(create(
    "keys-device",
    &[&format!(" {key_a} "), &key_a, &pem(&key_a), "", &key_b],
  ))
  .await
  .unwrap();
  let created_keys = key_list(&device);
  assert_eq!(
    sorted(&created_keys),
    sorted(&[key_a.clone(), key_b.clone()])
  );
  // Stamped with the device's creation.
  assert!(
    device
      .public_keys
      .iter()
      .all(|k| k.created_at == device.created_at)
  );

  // ==== any key authenticates, and the signing key is recorded ====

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
  for key in [key_a.as_str(), key_b.as_str()] {
    let authenticated = resolve(key).await.unwrap();
    assert!(
      matches!(&authenticated.client, Client::Device(d) if d.id.0 == device.id.0)
    );
    assert_eq!(
      authenticated.device_key.map(|s| s.public_key).as_deref(),
      Some(key)
    );
  }

  // ==== a key belongs to one device ====

  // In either form: the pem of a registered key is that key.
  for taken in [key_a.clone(), pem(&key_a)] {
    let err =
      query::device::create_device(create("keys-other", &[&taken]))
        .await
        .unwrap_err();
    let err = conflict_on_unique_violation(err);
    assert_eq!(err.status, StatusCode::CONFLICT);
    assert!(
      format!("{:#}", err.error).contains("already registered"),
      "{:#}",
      err.error
    );
  }
  // Registered as its pem, the other device's key is stored as the
  // canonical string.
  let other = query::device::create_device(create(
    "keys-other",
    &[&pem(&other_key)],
  ))
  .await
  .unwrap();
  assert_eq!(key_list(&other), [other_key.as_str()]);

  // ==== the self-ops ====

  let device_client = Client::Device(device.clone());
  let args = |client: Client, signed_with: &str| WriteArgs {
    client,
    ip: TEST_IP,
    api_key: None,
    token: None,
    device_key: Some(DeviceSession {
      public_key: String::from(signed_with),
      post_quantum: None,
    }),
    authenticated_at: None,
  };

  // Not for users: admins set the list with UpdateDevice.
  let err = AddDevicePublicKey {
    public_key: key_c.clone(),
  }
  .resolve(&args(admin.clone(), &key_a))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);

  // Add: normalized, idempotent, a config change (updated_at).
  tokio::time::sleep(std::time::Duration::from_millis(10)).await;
  let updated = AddDevicePublicKey {
    public_key: format!(" {key_c} "),
  }
  .resolve(&args(device_client.clone(), &key_a))
  .await
  .unwrap();
  // The new key is the newest: listed last.
  let mut with_c = created_keys.clone();
  with_c.push(key_c.clone());
  assert_eq!(key_list(&updated), with_c);
  assert!(updated.updated_at > device.updated_at);
  assert!(updated.public_keys[2].created_at > device.created_at);
  // As its pem, it still is the key the device already has.
  let again = AddDevicePublicKey {
    public_key: pem(&key_c),
  }
  .resolve(&args(device_client.clone(), &key_a))
  .await
  .unwrap();
  assert_eq!(key_list(&again), with_c);
  // No key: 400.
  for (key, says) in invalid {
    let err = AddDevicePublicKey {
      public_key: String::from(key),
    }
    .resolve(&args(device_client.clone(), &key_a))
    .await
    .unwrap_err();
    refused(err, says);
  }
  // Another device's key (registered there as its pem): 409.
  let err = AddDevicePublicKey {
    public_key: other_key.clone(),
  }
  .resolve(&args(device_client.clone(), &key_a))
  .await
  .unwrap_err();
  assert_eq!(
    conflict_on_unique_violation(err).status,
    StatusCode::CONFLICT
  );
  assert_eq!(
    key_list(&query::device::get_device(&other.id.0).await.unwrap()),
    [other_key.as_str()]
  );
  // None of the refused keys landed.
  assert_eq!(
    key_list(&query::device::get_device(&device.id.0).await.unwrap()),
    with_c
  );

  // Key info: the signing key's own created_at (what a periphery's
  // key_rotation_interval counts from), aged by Core's clock.
  let read_args = |client: Client, signed_with: &str| ReadArgs {
    client,
    token: None,
    device_key: Some(DeviceSession {
      public_key: String::from(signed_with),
      post_quantum: None,
    }),
    found_node: Default::default(),
  };
  let err = GetDevicePublicKeyInfo {}
    .resolve(&read_args(admin.clone(), &key_a))
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let info = GetDevicePublicKeyInfo {}
    .resolve(&read_args(device_client.clone(), &key_a))
    .await
    .unwrap();
  assert_eq!(info.public_key, key_a);
  assert_eq!(info.created_at, device.created_at);
  assert!(
    (0..60).contains(&info.age_seconds),
    "{}",
    info.age_seconds
  );
  let info = GetDevicePublicKeyInfo {}
    .resolve(&read_args(device_client.clone(), &key_c))
    .await
    .unwrap();
  assert_eq!(info.public_key, key_c);
  assert_eq!(info.created_at, again.public_keys[2].created_at);

  // Retire: every key but the signing one, so a key added
  // meanwhile (key b stands in for one a key holder slipped in)
  // does not outlive the rotation along with the old key.
  let err = RetireOtherDevicePublicKeys {}
    .resolve(&args(admin.clone(), &key_c))
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let before = query::device::get_device(&device.id.0).await.unwrap();
  tokio::time::sleep(std::time::Duration::from_millis(10)).await;
  let retired = RetireOtherDevicePublicKeys {}
    .resolve(&args(device_client.clone(), &key_c))
    .await
    .unwrap()
    .retired;
  assert_eq!(
    retired
      .iter()
      .map(|k| k.public_key.clone())
      .collect::<Vec<_>>(),
    sorted(&[key_a.clone(), key_b.clone()])
  );
  assert!(retired.iter().all(|k| k.created_at == device.created_at));
  let after = query::device::get_device(&device.id.0).await.unwrap();
  assert_eq!(key_list(&after), [key_c.as_str()]);
  assert!(after.updated_at > before.updated_at);
  // The retired keys no longer authenticate.
  for key in [key_a.as_str(), key_b.as_str()] {
    assert_eq!(
      resolve(key).await.err().unwrap().status,
      StatusCode::UNAUTHORIZED
    );
    assert!(
      query::device::find_device_with_public_key(String::from(key))
        .await
        .unwrap()
        .is_none()
    );
  }
  // A session still signing with a retired key gets no age for it
  // (the kick is on its way), and cannot strip the device of the
  // key it has left.
  let err = GetDevicePublicKeyInfo {}
    .resolve(&read_args(device_client.clone(), &key_a))
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::NOT_FOUND);
  let err = RetireOtherDevicePublicKeys {}
    .resolve(&args(device_client.clone(), &key_a))
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::NOT_FOUND);
  // Only the signing key left: a no-op.
  let retired = RetireOtherDevicePublicKeys {}
    .resolve(&args(device_client.clone(), &key_c))
    .await
    .unwrap()
    .retired;
  assert!(retired.is_empty());
  let unchanged =
    query::device::get_device(&device.id.0).await.unwrap();
  assert_eq!(key_list(&unchanged), [key_c.as_str()]);
  assert_eq!(unchanged.updated_at, after.updated_at);

  // ==== the kick follows the retired keys ====

  let connect = |public_key: &str| {
    let (outbound, rx) = tokio::sync::mpsc::channel(8);
    let conn = DeviceConnection::new(
      device.clone(),
      String::from(public_key),
      None,
      TEST_IP,
      String::from("9.9.9"),
      None,
      Vec::new(),
      Interest::default(),
      outbound,
    );
    registry::insert(conn.clone());
    (conn, rx)
  };
  // The device runtime matches the kick reasons (link.rs): Core
  // must send the shared texts.
  let kicked_with =
    |rx: &mut tokio::sync::mpsc::Receiver<CoreWsFrame>| loop {
      match rx.try_recv() {
        Ok(CoreWsFrame::Kick(kick)) => break kick.reason,
        // Events queued before the kick.
        Ok(_) => continue,
        Err(e) => panic!("expected a kick frame: {e}"),
      }
    };
  AddDevicePublicKey {
    public_key: key_d.clone(),
  }
  .resolve(&args(device_client.clone(), &key_c))
  .await
  .unwrap();
  // A session on the kept key survives the others' retirement...
  let (current, mut current_rx) = connect(&key_c);
  RetireOtherDevicePublicKeys {}
    .resolve(&args(device_client.clone(), &key_c))
    .await
    .unwrap();
  assert!(!current.is_cancelled());
  // ...while a session on a retired key is closed.
  AddDevicePublicKey {
    public_key: key_d.clone(),
  }
  .resolve(&args(device_client.clone(), &key_c))
  .await
  .unwrap();
  // (Newest wins: the earlier session is superseded.)
  let (retiring, mut retiring_rx) = connect(&key_d);
  assert!(current.is_cancelled());
  assert_eq!(kicked_with(&mut current_rx), KICK_SUPERSEDED);
  RetireOtherDevicePublicKeys {}
    .resolve(&args(device_client.clone(), &key_c))
    .await
    .unwrap();
  assert!(retiring.is_cancelled());
  assert_eq!(kicked_with(&mut retiring_rx), KICK_KEY_REMOVED);
  registry::remove(&retiring);

  // ==== UpdateDevice replaces the list ====

  let before = query::device::get_device(&device.id.0).await.unwrap();
  let kept_stamp = before.public_keys[0].created_at;
  let err = query::device::update_device(UpdateDevice {
    id: device.id.clone(),
    name: None,
    public_keys: Some(vec![String::from(" ")]),
    enabled: None,
    groups: None,
    cidr_whitelist: None,
    key_max_age_secs: None,
    delete_after_disconnect_secs: None,
  })
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  // One entry that is no key refuses the list, which stays as it
  // was.
  for (key, says) in invalid {
    let err = query::device::update_device(UpdateDevice {
      id: device.id.clone(),
      name: None,
      public_keys: Some(vec![key_e.clone(), String::from(key)]),
      enabled: None,
      groups: None,
      cidr_whitelist: None,
      key_max_age_secs: None,
      delete_after_disconnect_secs: None,
    })
    .await
    .unwrap_err();
    refused(err, says);
  }
  assert_eq!(
    key_list(&query::device::get_device(&device.id.0).await.unwrap()),
    [key_c.as_str()]
  );
  // The kept key is given as its pem: the key the device has.
  let updated = query::device::update_device(UpdateDevice {
    id: device.id.clone(),
    name: None,
    public_keys: Some(vec![key_e.clone(), pem(&key_c)]),
    enabled: None,
    groups: None,
    cidr_whitelist: None,
    key_max_age_secs: None,
    delete_after_disconnect_secs: None,
  })
  .await
  .unwrap();
  // Oldest first: the kept key keeps its stamp and leads.
  assert_eq!(key_list(&updated), [key_c.as_str(), key_e.as_str()]);
  assert_eq!(updated.public_keys[0].created_at, kept_stamp);
  assert!(updated.public_keys[1].created_at > kept_stamp);
  // Other fields untouched by a keys-only update.
  assert_eq!(updated.name, before.name);
  assert_eq!(updated.enabled, before.enabled);
  // Listing carries the keys too.
  let listed = query::device::list_all_devices(
    &[String::from("keys-device")],
    &[],
    &[],
    crate::db::sql::Page::default(),
    crate::db::sql::Sort::default(),
    None,
  )
  .await
  .unwrap();
  assert_eq!(listed.len(), 1);
  assert_eq!(key_list(&listed[0]), [key_c.as_str(), key_e.as_str()]);

  // ==== delete returns the keys, and frees them ====

  let deleted = query::device::delete_device(device.id.0.clone())
    .await
    .unwrap();
  assert_eq!(key_list(&deleted), [key_c.as_str(), key_e.as_str()]);
  assert!(
    query::device::find_device_with_public_key(key_c.clone())
      .await
      .unwrap()
      .is_none()
  );
  let reused =
    query::device::create_device(create("keys-reused", &[&key_c]))
      .await
      .unwrap();
  assert_eq!(key_list(&reused), [key_c.as_str()]);
  let deleted = query::device::batch_delete_devices(
    vec![reused.id.clone(), other.id.clone()],
    None,
  )
  .await
  .unwrap();
  assert_eq!(deleted.len(), 2);
  assert!(deleted.iter().all(|d| d.public_keys.len() == 1));

  // ==== an onboarding key's public key: the same rule ====

  let onboarding = CreateOnboardingKey {
    name: String::from("keys-onboarding"),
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
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap()
  .created;
  let set_public_key = |public_key: &str| UpdateOnboardingKey {
    id: onboarding.id.clone(),
    name: None,
    public_key: Some(String::from(public_key)),
    enabled: None,
    groups: None,
    cidr_whitelist: None,
    device_key_max_age_secs: None,
    device_delete_after_disconnect_secs: None,
    issuer_id: None,
    rule_id: None,
  };
  for (key, says) in [
    (
      x25519.as_str(),
      "Invalid public key: onboarding keys are Ed25519 keys",
    ),
    ("not a key", "Invalid public key"),
    (" ", "An onboarding key's public key cannot be empty"),
  ] {
    let err = set_public_key(key)
      .resolve(&write_args(admin.clone()))
      .await
      .unwrap_err();
    refused(err, says);
  }
  // Refused: the key keeps the public key it had.
  assert_eq!(
    query::onboarding_key::get_onboarding_key(&onboarding.id.0)
      .await
      .unwrap()
      .public_key,
    onboarding.public_key
  );
  // Given as pem, stored as the canonical string, the one a request
  // signed with the key names it by.
  let onboarding_key = test_public_key("keys-onboarding");
  let updated = set_public_key(&pem(&onboarding_key))
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap();
  assert_eq!(updated.public_key, onboarding_key);
  query::onboarding_key::delete_onboarding_key(onboarding.id.0)
    .await
    .unwrap();
}
