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
    public_keys: vec![String::from("suite-device-public-key")],
    enabled: true,
    groups: Vec::new(),
    cidr_whitelist: Vec::new(),
    key_max_age_secs: 0,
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
    String::from("suite-device-public-key"),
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
  let events = crate::ws::events::change_events(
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
      name: String::from("device-events-secret"),
      environment,
      description: String::new(),
      data: None,
      checkpoint_name: None,
      checkpoint_description: None,
    })
  };
  assert_eq!(
    crate::ws::events::change_events(&create_secret(env.clone()))
      .await,
    vec![ChangeEvent::EnvironmentsChanged {
      ids: vec![env.clone()]
    }]
  );
  assert_eq!(
    crate::ws::events::change_events(&create_secret(EnvironmentId(
      String::from("no-such-environment")
    )))
    .await,
    Vec::new()
  );

  // A cross filesystem move announces the source (via the node)
  // AND the destination filesystem.
  let fs2 = filesystem("device-events-fs2").await;
  let events = crate::ws::events::change_events(
    &WriteRequest::MoveNode(cicada_client::api::write::MoveNode {
      id: node.id.clone(),
      filesystem: Some(fs2.id.clone()),
      ..Default::default()
    }),
  )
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
    crate::ws::events::change_events(
      &WriteRequest::DeleteFilesystem(
        cicada_client::api::write::DeleteFilesystem {
          id: sloppy.clone()
        }
      )
    )
    .await,
    vec![ChangeEvent::FilesystemChanged { id: fs.id.clone() }],
  );

  // Filesystem references resolve names too; an unknown reference
  // emits nothing (the write itself fails on it).
  assert_eq!(
    crate::ws::events::change_events(&WriteRequest::CreateNode(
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
    crate::ws::events::change_events(&WriteRequest::CreateNode(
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
      name: String::from("device-events-delete-secret"),
      environment: env.clone(),
      description: String::new(),
    },
  )
  .await
  .unwrap();
  assert_eq!(
    crate::ws::events::change_events(&WriteRequest::DeleteSecret(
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
    crate::ws::events::change_events(
      &WriteRequest::BatchRestoreNodes(
        cicada_client::api::write::BatchRestoreNodes {
          ids: vec![node.id.clone(), node2.id.clone()],
          interpolated: false,
          environments: Vec::new(),
        }
      )
    )
    .await,
    vec![ChangeEvent::FilesystemChanged { id: fs.id.clone() }],
  );
  assert_eq!(
    crate::ws::events::change_events(
      &WriteRequest::BatchRestoreSecrets(
        cicada_client::api::write::BatchRestoreSecrets {
          ids: vec![secret.id.clone()],
        }
      )
    )
    .await,
    vec![ChangeEvent::EnvironmentsChanged {
      ids: vec![env.clone()]
    }],
  );
  assert_eq!(
    crate::ws::events::change_events(
      &WriteRequest::BatchRestoreSecretProviders(
        cicada_client::api::write::BatchRestoreSecretProviders {
          ids: vec![
            cicada_client::entities::secret_provider::SecretProviderId::from_u128(
              crate::db::sql::new_id().as_u128()
            )
          ],
        }
      )
    )
    .await,
    vec![ChangeEvent::EnvironmentsChanged { ids: Vec::new() }],
  );
  assert!(
    crate::ws::events::change_events(
      &WriteRequest::BatchRestoreKeyProviders(
        cicada_client::api::write::BatchRestoreKeyProviders {
          ids: vec![
            cicada_client::entities::key_provider::KeyProviderId::from_u128(
              crate::db::sql::new_id().as_u128()
            )
          ],
        }
      )
    )
    .await
    .is_empty()
  );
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
      crate::ws::events::change_events(&request).await,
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
    crate::ws::events::change_events(&env_file(env.clone())).await,
    vec![ChangeEvent::EnvironmentsChanged {
      ids: vec![env.clone()]
    }],
  );
  assert!(
    crate::ws::events::change_events(&env_file(EnvironmentId(
      String::from("no-such-environment")
    )))
    .await
    .is_empty()
  );

  // Policy writes target their events in the resolvers instead
  // (ws_policy_change_suite).
  assert_eq!(
    crate::ws::events::change_events(&WriteRequest::CreatePolicy(
      CreatePolicy {
        all_filesystems: false,
        all_environments: false,
        name: String::from("device-events-policy"),
        enabled: true,
        groups: None,
        filesystems: None,
        environments: None,
        filesystem_write: false,
        secret_write: false,
      }
    ))
    .await,
    Vec::new()
  );

  // A request with nothing device-served attached emits nothing.
  assert!(
    crate::ws::events::change_events(&WriteRequest::RevokeApiToken(
      RevokeApiToken { id: None }
    ))
    .await
    .is_empty()
  );
}

/// Device public key lists and the rotation self-ops: keys are
/// normalized on write and any of them authenticates the device; a
/// key belongs to one device (409 elsewhere); [AddDevicePublicKey]
/// / [RetireOtherDevicePublicKeys] act on the calling device only,
/// the retirement keeps only the key that signed it (404 when that
/// key is already gone) and kicks only sessions admitted under a
/// retired key; [UpdateDevice] replaces the list keeping the kept
/// keys' stamps.
///
/// [AddDevicePublicKey]: cicada_client::api::write::AddDevicePublicKey
/// [RetireOtherDevicePublicKeys]: cicada_client::api::write::RetireOtherDevicePublicKeys
/// [UpdateDevice]: cicada_client::api::write::UpdateDevice
pub(super) async fn device_keys_suite() {
  use axum::http::{HeaderMap, HeaderValue, StatusCode};
  use cicada_client::api::{
    read::GetDevicePublicKeyInfo,
    write::{
      AddDevicePublicKey, CreateDevice, RetireOtherDevicePublicKeys,
      UpdateDevice,
    },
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
  };
  let key_list =
    |device: &cicada_client::entities::device::DeviceRecord| {
      device
        .public_keys
        .iter()
        .map(|k| k.public_key.clone())
        .collect::<Vec<_>>()
    };

  // ==== create: normalized, at least one ====

  let err = query::device::create_device(create("keys-none", &[" "]))
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  let device = query::device::create_device(create(
    "keys-device",
    &[" keys-a ", "keys-a", "", "keys-b"],
  ))
  .await
  .unwrap();
  assert_eq!(key_list(&device), ["keys-a", "keys-b"]);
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
      RequestAuthentication::PublicKey(String::from(public_key)),
      TEST_IP,
      true,
      &headers,
    )
  };
  for key in ["keys-a", "keys-b"] {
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

  let err =
    query::device::create_device(create("keys-other", &["keys-a"]))
      .await
      .unwrap_err();
  let err = conflict_on_unique_violation(err);
  assert_eq!(err.status, StatusCode::CONFLICT);
  assert!(
    format!("{:#}", err.error).contains("already registered"),
    "{:#}",
    err.error
  );
  let other = query::device::create_device(create(
    "keys-other",
    &["keys-other-pk"],
  ))
  .await
  .unwrap();

  // ==== the self-ops ====

  let device_client = Client::Device(device.clone());
  let args = |client: Client, signed_with: &str| WriteArgs {
    client,
    ip: TEST_IP,
    api_key: None,
    token: None,
    device_key: Some(DeviceSession {
      public_key: String::from(signed_with),
    }),
  };

  // Not for users: admins set the list with UpdateDevice.
  let err = AddDevicePublicKey {
    public_key: String::from("keys-c"),
  }
  .resolve(&args(admin.clone(), "keys-a"))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);

  // Add: normalized, idempotent, a config change (updated_at).
  tokio::time::sleep(std::time::Duration::from_millis(10)).await;
  let updated = AddDevicePublicKey {
    public_key: String::from(" keys-c "),
  }
  .resolve(&args(device_client.clone(), "keys-a"))
  .await
  .unwrap();
  assert_eq!(key_list(&updated), ["keys-a", "keys-b", "keys-c"]);
  assert!(updated.updated_at > device.updated_at);
  assert!(updated.public_keys[2].created_at > device.created_at);
  let again = AddDevicePublicKey {
    public_key: String::from("keys-c"),
  }
  .resolve(&args(device_client.clone(), "keys-a"))
  .await
  .unwrap();
  assert_eq!(key_list(&again), ["keys-a", "keys-b", "keys-c"]);
  // Another device's key: 409.
  let err = AddDevicePublicKey {
    public_key: String::from("keys-other-pk"),
  }
  .resolve(&args(device_client.clone(), "keys-a"))
  .await
  .unwrap_err();
  assert_eq!(
    conflict_on_unique_violation(err).status,
    StatusCode::CONFLICT
  );
  assert_eq!(
    key_list(&query::device::get_device(&other.id.0).await.unwrap()),
    ["keys-other-pk"]
  );

  // Key info: the signing key's own created_at (what a periphery's
  // key_rotation_interval counts from), aged by Core's clock.
  let read_args = |client: Client, signed_with: &str| ReadArgs {
    client,
    token: None,
    device_key: Some(DeviceSession {
      public_key: String::from(signed_with),
    }),
  };
  let err = GetDevicePublicKeyInfo {}
    .resolve(&read_args(admin.clone(), "keys-a"))
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let info = GetDevicePublicKeyInfo {}
    .resolve(&read_args(device_client.clone(), "keys-a"))
    .await
    .unwrap();
  assert_eq!(info.public_key, "keys-a");
  assert_eq!(info.created_at, device.created_at);
  assert!(
    (0..60).contains(&info.age_seconds),
    "{}",
    info.age_seconds
  );
  let info = GetDevicePublicKeyInfo {}
    .resolve(&read_args(device_client.clone(), "keys-c"))
    .await
    .unwrap();
  assert_eq!(info.public_key, "keys-c");
  assert_eq!(info.created_at, again.public_keys[2].created_at);

  // Retire: every key but the signing one, so a key added
  // meanwhile (keys-b stands in for one a key holder slipped in)
  // does not outlive the rotation along with the old key.
  let err = RetireOtherDevicePublicKeys {}
    .resolve(&args(admin.clone(), "keys-c"))
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let before = query::device::get_device(&device.id.0).await.unwrap();
  tokio::time::sleep(std::time::Duration::from_millis(10)).await;
  let retired = RetireOtherDevicePublicKeys {}
    .resolve(&args(device_client.clone(), "keys-c"))
    .await
    .unwrap()
    .retired;
  assert_eq!(
    retired
      .iter()
      .map(|k| k.public_key.as_str())
      .collect::<Vec<_>>(),
    ["keys-a", "keys-b"]
  );
  assert!(retired.iter().all(|k| k.created_at == device.created_at));
  let after = query::device::get_device(&device.id.0).await.unwrap();
  assert_eq!(key_list(&after), ["keys-c"]);
  assert!(after.updated_at > before.updated_at);
  // The retired keys no longer authenticate.
  for key in ["keys-a", "keys-b"] {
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
    .resolve(&read_args(device_client.clone(), "keys-a"))
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::NOT_FOUND);
  let err = RetireOtherDevicePublicKeys {}
    .resolve(&args(device_client.clone(), "keys-a"))
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::NOT_FOUND);
  // Only the signing key left: a no-op.
  let retired = RetireOtherDevicePublicKeys {}
    .resolve(&args(device_client.clone(), "keys-c"))
    .await
    .unwrap()
    .retired;
  assert!(retired.is_empty());
  let unchanged =
    query::device::get_device(&device.id.0).await.unwrap();
  assert_eq!(key_list(&unchanged), ["keys-c"]);
  assert_eq!(unchanged.updated_at, after.updated_at);

  // ==== the kick follows the retired keys ====

  let connect = |public_key: &str| {
    let (outbound, _rx) = tokio::sync::mpsc::channel(8);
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
    conn
  };
  AddDevicePublicKey {
    public_key: String::from("keys-d"),
  }
  .resolve(&args(device_client.clone(), "keys-c"))
  .await
  .unwrap();
  // A session on the kept key survives the others' retirement...
  let current = connect("keys-c");
  RetireOtherDevicePublicKeys {}
    .resolve(&args(device_client.clone(), "keys-c"))
    .await
    .unwrap();
  assert!(!current.is_cancelled());
  // ...while a session on a retired key is closed.
  AddDevicePublicKey {
    public_key: String::from("keys-d"),
  }
  .resolve(&args(device_client.clone(), "keys-c"))
  .await
  .unwrap();
  let retiring = connect("keys-d");
  RetireOtherDevicePublicKeys {}
    .resolve(&args(device_client.clone(), "keys-c"))
    .await
    .unwrap();
  assert!(retiring.is_cancelled());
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
  })
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  let updated = query::device::update_device(UpdateDevice {
    id: device.id.clone(),
    name: None,
    public_keys: Some(vec![
      String::from("keys-e"),
      String::from("keys-c"),
    ]),
    enabled: None,
    groups: None,
    cidr_whitelist: None,
    key_max_age_secs: None,
  })
  .await
  .unwrap();
  // Oldest first: the kept key keeps its stamp and leads.
  assert_eq!(key_list(&updated), ["keys-c", "keys-e"]);
  assert_eq!(updated.public_keys[0].created_at, kept_stamp);
  assert!(updated.public_keys[1].created_at > kept_stamp);
  // Other fields untouched by a keys-only update.
  assert_eq!(updated.name, before.name);
  assert_eq!(updated.enabled, before.enabled);
  // Listing carries the keys too.
  let listed = query::device::list_all_devices(
    &[String::from("keys-device")],
    &[],
    crate::db::sql::Page::default(),
    crate::db::sql::Sort::default(),
  )
  .await
  .unwrap();
  assert_eq!(listed.len(), 1);
  assert_eq!(key_list(&listed[0]), ["keys-c", "keys-e"]);

  // ==== delete returns the keys, and frees them ====

  let deleted = query::device::delete_device(device.id.0.clone())
    .await
    .unwrap();
  assert_eq!(key_list(&deleted), ["keys-c", "keys-e"]);
  assert!(
    query::device::find_device_with_public_key(String::from(
      "keys-c"
    ))
    .await
    .unwrap()
    .is_none()
  );
  let reused =
    query::device::create_device(create("keys-reused", &["keys-c"]))
      .await
      .unwrap();
  assert_eq!(key_list(&reused), ["keys-c"]);
  let deleted = query::device::batch_delete_devices(vec![
    reused.id.clone(),
    other.id.clone(),
  ])
  .await
  .unwrap();
  assert_eq!(deleted.len(), 2);
  assert!(deleted.iter().all(|d| d.public_keys.len() == 1));
}
