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

  use crate::api::WriteArgs;
  use crate::api::write::WriteRequest;
  use crate::ws::registry::{self, DeviceConnection, Interest};

  let admin = user_client("devices-admin", true, Vec::new()).await;
  let user = user_client("devices-user", false, Vec::new()).await;

  let device = query::device::create_device(CreateDevice {
    name: String::from("suite-device"),
    public_key: String::from("suite-device-public-key"),
    enabled: true,
    groups: Vec::new(),
    cidr_whitelist: Vec::new(),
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
    .resolve(&WriteArgs {
      client,
      api_key: None,
      token: None,
      ip: TEST_IP,
    })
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
    None,
    TEST_IP,
    String::from("9.9.9"),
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
  let secret =
    query::secret::create_secret(query::secret::CreateSecretQuery {
      name: String::from("device-events-delete-secret"),
      environment: env.clone(),
      description: String::new(),
    })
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
      vec![ChangeEvent::AllChanged],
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

  // Policy changes invalidate everything a device may see.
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
    vec![ChangeEvent::AllChanged]
  );

  // A request with nothing device-served attached emits nothing.
  assert!(
    crate::ws::events::change_events(&WriteRequest::RevokeApiToken(
      RevokeApiToken {}
    ))
    .await
    .is_empty()
  );
}
