//! Database integration tests.
//!
//! Run with a Postgres server available:
//! `DATABASE_URL=postgres://user:pass@localhost:5432/postgres cargo test -p cicada_core`
//!
//! `#[sqlx::test]` creates an isolated database per test. The query
//! layer uses a process-global pool, so all scenarios run
//! sequentially inside a single test.

use cicada_client::{
  api::write::{
    CreateEnvironment, CreatePolicy, CreateUser, UpdatePolicy,
    UpdateUser,
  },
  entities::{
    EncryptedData,
    checkpoint::CheckpointTarget,
    environment::EnvironmentId,
    external_login::ExternalLoginKind,
    node::{NodeId, NodeKind},
    typeid::ResourceId as _,
    user::UserId,
  },
};
use sqlx::PgPool;

use crate::db::{
  query,
  sql::{Page, Sort},
};

fn encrypted_data(tag: &str) -> EncryptedData {
  EncryptedData {
    key: format!("{tag}-key"),
    key_nonce: format!("{tag}-key-nonce"),
    data: format!("{tag}-data"),
    data_nonce: format!("{tag}-data-nonce"),
  }
}

/// The active environment with the name, created on first use —
/// secrets and mappings reference environments by id.
async fn environment(name: &str) -> EnvironmentId {
  match query::environment::find_environment_by_name(name)
    .await
    .unwrap()
  {
    Some(environment) => environment.id,
    None => {
      query::environment::create_environment(CreateEnvironment {
        name: String::from(name),
        description: String::new(),
        encryption_key: None,
      })
      .await
      .unwrap()
      .id
    }
  }
}

/// Device liveness + websocket surfaces: the devices trigger (only
/// config changes bump updated_at), last_seen monotonicity, the
/// live-connection overlay on the read api, and SendDeviceCommand
/// delivery semantics.
async fn devices_suite() {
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
  use crate::api::{ReadArgs, WriteArgs};
  use crate::ws::registry::{self, DeviceConnection, Interest};

  let admin = user_client("devices-admin", true, Vec::new()).await;
  let user = user_client("devices-user", false, Vec::new()).await;

  let device = query::device::create_device(CreateDevice {
    name: String::from("suite-device"),
    public_key: String::from("suite-device-public-key"),
    enabled: true,
    groups: Vec::new(),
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
    })
    .await
  };

  // Admin only.
  assert!(send(user.clone(), device.id.clone()).await.is_err());
  // Unknown device id: an error, distinct from not-connected.
  assert!(
    send(
      admin.clone(),
      DeviceId::from_u128(crate::db::sql::new_id().as_u128()),
    )
    .await
    .is_err()
  );
  // Known but not connected: dropped, not queued.
  let res = send(admin.clone(), device.id.clone()).await.unwrap();
  assert!(!res.delivered);

  // ==== live-connection overlay + delivery ====

  let (outbound, mut outbound_rx) = tokio::sync::mpsc::channel(8);
  let conn = DeviceConnection::new(
    fetched.clone(),
    None,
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
  .resolve(&ReadArgs {
    client: admin.clone(),
    token: None,
  })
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
  .resolve(&ReadArgs {
    client: admin.clone(),
    token: None,
  })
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

  let fs = query::filesystem::create_filesystem(
    cicada_client::api::write::CreateFilesystem {
      name: String::from("device-events-fs"),
      checkpointing: None,
      interpolation: None,
      encryption_key: None,
      provider: None,
      repo: None,
      git_ref: None,
      subpath: None,
    },
  )
  .await
  .unwrap();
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
  // for a known environment, coarse for an unknown one.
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
    vec![ChangeEvent::EnvironmentsChanged { ids: Vec::new() }]
  );

  // A cross filesystem move announces the source (via the node)
  // AND the destination filesystem.
  let fs2 = query::filesystem::create_filesystem(
    cicada_client::api::write::CreateFilesystem {
      name: String::from("device-events-fs2"),
      checkpointing: None,
      interpolation: None,
      encryption_key: None,
      provider: None,
      repo: None,
      git_ref: None,
      subpath: None,
    },
  )
  .await
  .unwrap();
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

  // Policy changes invalidate everything a device may see.
  assert_eq!(
    crate::ws::events::change_events(&WriteRequest::CreatePolicy(
      CreatePolicy {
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

#[sqlx::test(migrator = "crate::db::MIGRATOR")]
async fn full_db_suite(pool: PgPool) {
  crate::db::set_pool(pool);

  users_suite().await;
  let encryption_key = encryption_keys_suite().await;
  default_encryption_key_suite(&encryption_key).await;
  let filesystem = nodes_suite().await;
  checkpoints_suite(&encryption_key).await;
  checkpoint_versions_suite(&encryption_key).await;
  api_tokens_suite().await;
  pagination_suite().await;
  search_suite().await;
  secret_providers_suite().await;
  key_providers_suite().await;
  filesystem_providers_suite().await;
  managed_archive_purge_suite().await;
  batch_restore_suite().await;
  inode_allocation_suite().await;
  encryption_key_usage_suite(&encryption_key).await;
  filesystem_key_rotation_suite(&encryption_key).await;
  environments_suite(&encryption_key).await;
  devices_suite().await;
  archive_suite().await;
  policies_suite(&filesystem).await;
  groups_suite().await;
  logs_suite().await;
  audit_enrich_suite().await;
  permissions_suite().await;
  token_auth_suite().await;
  auth_client_suite().await;
  metadata_read_suite().await;
  encryption_suite().await;
  secret_move_rotation_suite().await;
  fingerprint_suite(&encryption_key).await;
  crate::api::vault_kv_suite().await;
}

/// A user client for the permission / resolver suites: a freshly
/// created user (usernames must be unique across suites), wrapped
/// as the request [Client](crate::auth::middleware::Client).
async fn user_client(
  username: &str,
  admin: bool,
  groups: Vec<String>,
) -> crate::auth::middleware::Client {
  let user = query::user::create_user(CreateUser {
    username: String::from(username),
    password: None,
    avatar: None,
    enabled: true,
    groups: Some(groups),
    admin: Some(admin),
    super_admin: None,
  })
  .await
  .unwrap();
  crate::auth::middleware::Client::User(
    query::user::get_user_entity(user.id.0).await.unwrap(),
  )
}

/// A Memory-kind encryption key seeded straight into the process
/// key map (the initialization API's job in production), so
/// encrypt / decrypt paths work against it.
async fn seeded_memory_key(
  name: &str,
  byte: u8,
) -> cicada_client::entities::encryption_key::EncryptionKeyRecord {
  let key = query::encryption_key::create_encryption_key(
    query::encryption_key::CreateEncryptionKeyQuery {
      name: String::from(name),
      kind:
        cicada_client::entities::encryption_key::EncryptionKeyKind::Memory,
      key: None,
      path: None,
      provider: None,
      key_id: None,
      verification: String::from("verification"),
      verification_encrypted: String::from("verification-encrypted"),
      verification_nonce: String::from("verification-nonce"),
      default: false,
    },
  )
  .await
  .unwrap();
  crate::encryption::encryption_keys()
    .insert(key.id.0.clone(), [byte; 32]);
  key
}

async fn users_suite() {
  assert!(query::user::no_users_exist().await.unwrap());

  let user = query::user::create_user(CreateUser {
    username: String::from("alice"),
    password: Some(String::from("hashed-password")),
    avatar: None,
    enabled: true,
    groups: Some(vec![String::from("admins")]),
    admin: Some(true),
    super_admin: None,
  })
  .await
  .unwrap();
  assert_eq!(user.username, "alice");
  assert_eq!(user.groups, vec![String::from("admins")]);
  assert!(user.admin);
  assert!(!user.super_admin);
  assert!(!query::user::no_users_exist().await.unwrap());

  // Rename actually renames (regression: old code updated a
  // non-existent `name` field).
  let renamed = query::user::update_user_fields(
    user.id.0.clone(),
    query::user::UpdateUserFields {
      name: Some(String::from("alice2")),
      ..Default::default()
    },
  )
  .await
  .unwrap();
  assert_eq!(renamed.username, "alice2");
  assert!(renamed.updated_at > user.updated_at);

  let update = query::user::update_user(UpdateUser {
    id: user.id.clone(),
    username: Some(String::from("alice")),
    enabled: None,
    groups: None,
    admin: None,
    super_admin: None,
  })
  .await
  .unwrap();
  // None fields left untouched
  assert!(update.enabled);
  assert_eq!(update.groups, vec![String::from("admins")]);

  // External login sign up is transactional and linkable
  let external_user_id = query::user::sign_up_external_user(
    CreateUser {
      username: String::from("bob"),
      password: None,
      avatar: None,
      enabled: true,
      groups: None,
      admin: None,
      super_admin: None,
    },
    ExternalLoginKind::Github,
    String::from("github-id-1"),
  )
  .await
  .unwrap();
  let found = query::user::find_user_with_external_login(
    ExternalLoginKind::Github,
    String::from("github-id-1"),
  )
  .await
  .unwrap()
  .expect("external user should be findable");
  assert_eq!(found.id.0, external_user_id);
  let entity = query::user::get_user_entity(external_user_id.clone())
    .await
    .unwrap();
  assert_eq!(entity.external_logins.len(), 1);
  assert!(!entity.password);

  // Duplicate external id must fail without leaving an orphan user
  let count_before: i64 =
    sqlx::query_scalar("SELECT COUNT(*) FROM users")
      .fetch_one(crate::db::pool())
      .await
      .unwrap();
  query::user::sign_up_external_user(
    CreateUser {
      username: String::from("mallory"),
      password: None,
      avatar: None,
      enabled: true,
      groups: None,
      admin: None,
      super_admin: None,
    },
    ExternalLoginKind::Github,
    String::from("github-id-1"),
  )
  .await
  .expect_err("duplicate external id should fail");
  let count_after: i64 =
    sqlx::query_scalar("SELECT COUNT(*) FROM users")
      .fetch_one(crate::db::pool())
      .await
      .unwrap();
  assert_eq!(count_before, count_after, "no orphan user left behind");

  // Deleting the user cascades its external logins
  query::user::delete_user(UserId(external_user_id))
    .await
    .unwrap();
  let logins: i64 =
    sqlx::query_scalar("SELECT COUNT(*) FROM external_logins")
      .fetch_one(crate::db::pool())
      .await
      .unwrap();
  assert_eq!(logins, 0);
}

async fn encryption_keys_suite()
-> cicada_client::entities::encryption_key::EncryptionKeyRecord {
  use cicada_client::entities::{
    encryption_key::EncryptionKeyKind, key_provider::KeyProviderKind,
  };
  use query::{encryption_key as ek, key_provider as kp};

  fn provider_query(
    name: &str,
    kind: KeyProviderKind,
    endpoint: &str,
  ) -> kp::CreateKeyProviderQuery {
    kp::CreateKeyProviderQuery {
      id: crate::db::sql::new_id(),
      name: String::from(name),
      kind,
      endpoint: String::from(endpoint),
      auth_endpoint: None,
      kms_id: None,
      credential_id: None,
      token_path: Some(format!("/var/lib/cicada/{name}-token")),
      certificate_path: None,
      certificate_key_path: None,
      encryption_key: None,
      credential: None,
    }
  }
  fn key_query(
    name: &str,
    kind: EncryptionKeyKind,
    key: Option<&str>,
    provider: Option<
      &cicada_client::entities::key_provider::KeyProviderId,
    >,
  ) -> ek::CreateEncryptionKeyQuery {
    ek::CreateEncryptionKeyQuery {
      name: String::from(name),
      kind,
      key: key.map(String::from),
      path: None,
      provider: provider.map(|p| crate::db::sql::id_uuid(p).unwrap()),
      key_id: None,
      verification: String::from("verification"),
      verification_encrypted: String::from("verification-encrypted"),
      verification_nonce: String::from("verification-nonce"),
      default: false,
    }
  }

  // Remote keys live on a key provider of their kind, which holds
  // the connection config; the key row keeps only its location
  // on the provider.
  let mut okms = provider_query(
    "okms",
    KeyProviderKind::OvhKms,
    "https://eu-west-rbx.okms.ovh.net",
  );
  okms.kms_id = Some(String::from("kms-uuid"));
  let okms = kp::create_key_provider(okms).await.unwrap();
  let okms = kp::get_key_provider(&okms.id.0).await.unwrap();
  assert_eq!(okms.endpoint, "https://eu-west-rbx.okms.ovh.net");
  assert_eq!(okms.kms_id.as_deref(), Some("kms-uuid"));
  assert_eq!(
    okms.token_path.as_deref(),
    Some("/var/lib/cicada/okms-token")
  );
  assert!(!okms.credential_set);
  assert!(okms.encryption_key.is_none());

  let mut kms = key_query(
    "kms-key",
    EncryptionKeyKind::OvhKms,
    Some("wrapped-jwe"),
    Some(&okms.id),
  );
  kms.key_id = Some(String::from("service-key-uuid"));
  let kms = ek::create_encryption_key(kms).await.unwrap();
  let kms = ek::get_encryption_key(&kms.id.0).await.unwrap();
  assert_eq!(kms.key.as_deref(), Some("wrapped-jwe"));
  assert_eq!(kms.provider.as_ref().unwrap().0, okms.id.0);
  assert_eq!(kms.key_id.as_deref(), Some("service-key-uuid"));

  // Vault keys store the KV location, on a Vault provider.
  let vault_provider = kp::create_key_provider(provider_query(
    "vault",
    KeyProviderKind::Vault,
    "http://127.0.0.1:8200",
  ))
  .await
  .unwrap();
  let vault = ek::create_encryption_key(key_query(
    "vault-key",
    EncryptionKeyKind::Vault,
    Some("secret/cicada/master-key"),
    Some(&vault_provider.id),
  ))
  .await
  .unwrap();
  let vault = ek::get_encryption_key(&vault.id.0).await.unwrap();
  assert_eq!(vault.key.as_deref(), Some("secret/cicada/master-key"));
  assert_eq!(vault.provider.as_ref().unwrap().0, vault_provider.id.0);
  assert!(vault.kind.tracks_initialization());
  assert_eq!(
    vault.kind.provider_kind(),
    Some(KeyProviderKind::Vault)
  );

  // Exactly the remote kinds carry a provider (database CHECK).
  ek::create_encryption_key(key_query(
    "vault-no-provider",
    EncryptionKeyKind::Vault,
    Some("secret/x"),
    None,
  ))
  .await
  .expect_err("remote key without a provider should fail");
  ek::create_encryption_key(key_query(
    "memory-with-provider",
    EncryptionKeyKind::Memory,
    None,
    Some(&vault_provider.id),
  ))
  .await
  .expect_err("local key with a provider should fail");

  // The provider filter on the listing.
  let on_vault = ek::list_all_encryption_keys(
    &[],
    Page::ALL,
    Default::default(),
    Some(&vault_provider.id),
  )
  .await
  .unwrap();
  assert_eq!(on_vault.len(), 1);
  assert_eq!(on_vault[0].id.0, vault.id.0);
  assert!(
    kp::key_provider_in_use(&vault_provider.id, false)
      .await
      .unwrap()
  );

  ek::create_encryption_key(key_query(
    "main-key",
    EncryptionKeyKind::Memory,
    None,
    None,
  ))
  .await
  .unwrap()
}

/// The default flag: only one key can hold it, creates / updates
/// move it, archiving clears it, and selection falls back to the
/// most recently created active key when no key holds it.
async fn default_encryption_key_suite(
  latest: &cicada_client::entities::encryption_key::EncryptionKeyRecord,
) {
  use cicada_client::{
    api::write::UpdateEncryptionKey,
    entities::encryption_key::{EncryptionKeyId, EncryptionKeyKind},
  };
  use query::encryption_key as ek;

  fn key_query(
    name: &str,
    default: bool,
  ) -> ek::CreateEncryptionKeyQuery {
    ek::CreateEncryptionKeyQuery {
      name: name.to_string(),
      kind: EncryptionKeyKind::Disk,
      key: None,
      path: Some(format!("/var/lib/cicada/{name}.key")),
      provider: None,
      key_id: None,
      verification: String::from("verification"),
      verification_encrypted: String::from("verification-encrypted"),
      verification_nonce: String::from("verification-nonce"),
      default,
    }
  }
  fn set_default(
    id: &EncryptionKeyId,
    default: bool,
  ) -> UpdateEncryptionKey {
    UpdateEncryptionKey {
      id: id.clone(),
      name: None,
      path: None,
      provider: None,
      default: Some(default),
    }
  }

  // No explicit default: the most recently created active key.
  assert_eq!(
    ek::default_encryption_key().await.unwrap().id.0,
    latest.id.0
  );

  // Creating a key as default makes it win over later creates.
  let a = ek::create_encryption_key(key_query("default-a", true))
    .await
    .unwrap();
  assert!(a.default);
  let b = ek::create_encryption_key(key_query("default-b", false))
    .await
    .unwrap();
  assert!(!b.default);
  assert_eq!(
    ek::default_encryption_key().await.unwrap().id.0,
    a.id.0
  );

  // Making another key the default takes the flag off the holder.
  let b = ek::update_encryption_key(set_default(&b.id, true))
    .await
    .unwrap();
  assert!(b.default);
  assert!(!ek::get_encryption_key(&a.id.0).await.unwrap().default);
  assert_eq!(
    ek::default_encryption_key().await.unwrap().id.0,
    b.id.0
  );

  // So does creating a new key as default.
  let c = ek::create_encryption_key(key_query("default-c", true))
    .await
    .unwrap();
  assert!(c.default);
  assert!(!ek::get_encryption_key(&b.id.0).await.unwrap().default);

  // Archiving the default clears the flag, falling back to the
  // most recently created active key (c was it; now b).
  let archived =
    ek::delete_encryption_key(c.id.0.clone()).await.unwrap();
  assert!(archived.archived.is_some());
  assert!(!archived.default);
  assert_eq!(
    ek::default_encryption_key().await.unwrap().id.0,
    b.id.0
  );

  // A restored key comes back non-default — but as the most
  // recently created active key it wins the fallback again.
  let c = ek::restore_encryption_key(c.id.clone()).await.unwrap();
  assert!(!c.default);
  assert_eq!(
    ek::default_encryption_key().await.unwrap().id.0,
    c.id.0
  );

  // Unsetting the flag falls back to the most recently created.
  let b = ek::update_encryption_key(set_default(&b.id, true))
    .await
    .unwrap();
  assert!(b.default);
  assert_eq!(
    ek::default_encryption_key().await.unwrap().id.0,
    b.id.0
  );
  let b = ek::update_encryption_key(set_default(&b.id, false))
    .await
    .unwrap();
  assert!(!b.default);
  assert_eq!(
    ek::default_encryption_key().await.unwrap().id.0,
    c.id.0
  );

  // Purge the suite's keys, restoring the pre-suite selection.
  for id in [a.id, b.id, c.id] {
    ek::delete_encryption_key(id.0.clone()).await.unwrap();
    ek::delete_encryption_key(id.0).await.unwrap();
  }
  assert_eq!(
    ek::default_encryption_key().await.unwrap().id.0,
    latest.id.0
  );
}

async fn encryption_key_usage_suite(
  encryption_key: &cicada_client::entities::encryption_key::EncryptionKeyRecord,
) {
  use cicada_client::api::write::CreateFilesystem;
  use query::encryption_key as ek;

  let other =
    ek::create_encryption_key(ek::CreateEncryptionKeyQuery {
      name: String::from("other-key"),
      kind:
        cicada_client::entities::encryption_key::EncryptionKeyKind::Disk,
      key: None,
      path: Some(String::from("/var/lib/cicada/other-key")),
      provider: None,
      key_id: None,
      verification: String::from("verification"),
      verification_encrypted: String::from("verification-encrypted"),
      verification_nonce: String::from("verification-nonce"),
      default: false,
    })
    .await
    .unwrap();
  assert_eq!(
    other.path.as_deref(),
    Some("/var/lib/cicada/other-key")
  );

  // A filesystem defaulting to the key, a secret holding data
  // under it, and a checkpoint encrypted with it.
  let fs = query::filesystem::create_filesystem(CreateFilesystem {
    name: String::from("usage-fs"),
    checkpointing: None,
    interpolation: None,
    encryption_key: Some(encryption_key.id.clone()),
    provider: None,
    repo: None,
    git_ref: None,
    subpath: None,
  })
  .await
  .unwrap();
  let secret =
    query::secret::create_secret(query::secret::CreateSecretQuery {
      name: String::from("usage-secret"),
      environment: environment("base").await,
      description: String::new(),
    })
    .await
    .unwrap();
  query::secret::update_secret_data(
    secret.id.clone(),
    encryption_key.id.clone(),
    encrypted_data("usage"),
  )
  .await
  .unwrap();
  query::checkpoint::create_checkpoint_on(
    crate::db::pool(),
    query::checkpoint::CreateCheckpointQuery {
      target: CheckpointTarget::Secret(secret.id.clone()),
      name: None,
      description: None,
      encryption_key: encryption_key.id.clone(),
      data: encrypted_data("usage-checkpoint"),
    },
  )
  .await
  .unwrap();

  // The usage queries see them all, and only on the right key
  assert!(
    ek::encryption_key_in_use(&encryption_key.id).await.unwrap()
  );
  assert_eq!(
    ek::list_filesystems_by_encryption_key(&encryption_key.id)
      .await
      .unwrap()
      .len(),
    1
  );
  assert_eq!(
    ek::list_secrets_by_encryption_key(&encryption_key.id)
      .await
      .unwrap()
      .len(),
    1
  );
  assert_eq!(
    ek::list_checkpoints_by_encryption_key(&encryption_key.id)
      .await
      .unwrap()
      .len(),
    1
  );
  let secret_records =
    ek::list_secret_records_by_encryption_key(&encryption_key.id)
      .await
      .unwrap();
  assert_eq!(secret_records.len(), 1);
  assert!(secret_records[0].data.is_some());
  assert!(
    ek::list_filesystems_by_encryption_key(&other.id)
      .await
      .unwrap()
      .is_empty()
  );

  // Repoint moves only rows without a data envelope
  let repointed =
    ek::repoint_encryption_key(&encryption_key.id, &other.id)
      .await
      .unwrap();
  assert_eq!(
    (
      repointed.filesystems,
      repointed.environments,
      repointed.nodes,
      repointed.secrets,
      repointed.secret_providers,
      repointed.filesystem_providers,
      repointed.key_providers,
    ),
    (1, 0, 0, 0, 0, 0, 0)
  );
  assert_eq!(
    ek::list_filesystems_by_encryption_key(&other.id)
      .await
      .unwrap()
      .len(),
    1
  );
  // The data-holding secret stays on the original key
  assert_eq!(
    ek::list_secrets_by_encryption_key(&encryption_key.id)
      .await
      .unwrap()
      .len(),
    1
  );

  // Purge everything so later suites start clean
  query::secret::delete_secret(secret.id.0.clone())
    .await
    .unwrap();
  query::secret::delete_secret(secret.id.0.clone())
    .await
    .unwrap();
  query::filesystem::delete_filesystem(fs.id.clone())
    .await
    .unwrap();
  query::filesystem::delete_filesystem(fs.id).await.unwrap();
  ek::delete_encryption_key(other.id.0.clone()).await.unwrap();
  ek::delete_encryption_key(other.id.0.clone()).await.unwrap();
}

async fn nodes_suite()
-> cicada_client::entities::filesystem::FilesystemRecord {
  use cicada_client::api::write::CreateFilesystem;

  let fs = query::filesystem::create_filesystem(CreateFilesystem {
    name: String::from("main"),
    checkpointing: None,
    interpolation: None,
    encryption_key: None,
    provider: None,
    repo: None,
    git_ref: None,
    subpath: None,
  })
  .await
  .unwrap();
  let fs2 = query::filesystem::create_filesystem(CreateFilesystem {
    name: String::from("other"),
    checkpointing: None,
    interpolation: None,
    encryption_key: None,
    provider: None,
    repo: None,
    git_ref: None,
    subpath: None,
  })
  .await
  .unwrap();

  // Inode allocation starts at 2 under the root inode 1
  let folder =
    query::node::create_node(query::node::CreateNodeQuery {
      filesystem: fs.id.clone(),
      parent: 1,
      name: String::from("folder"),
      kind: NodeKind::Folder,
      perm: None,
      checkpointing: None,
      interpolation: None,
    })
    .await
    .unwrap();
  assert_eq!(folder.inode, 2);

  let file = query::node::create_node(query::node::CreateNodeQuery {
    filesystem: fs.id.clone(),
    parent: folder.inode,
    name: String::from("file.txt"),
    kind: NodeKind::File,
    perm: Some(0o644),
    checkpointing: None,
    interpolation: None,
  })
  .await
  .unwrap();
  assert_eq!(file.inode, 3);
  assert_eq!(file.parent, folder.inode);

  // Duplicate name under the same parent is rejected
  query::node::create_node(query::node::CreateNodeQuery {
    filesystem: fs.id.clone(),
    parent: folder.inode,
    name: String::from("file.txt"),
    kind: NodeKind::File,
    perm: None,
    checkpointing: None,
    interpolation: None,
  })
  .await
  .expect_err("duplicate (filesystem, parent, name) should fail");

  // Path walk
  let by_path = query::node::find_node_with_path(
    cicada_client::api::read::FindNodeWithPath {
      filesystem: fs.id.clone(),
      path: std::path::PathBuf::from("/folder/file.txt"),
      interpolated: false,
      environments: Vec::new(),
    },
  )
  .await
  .unwrap();
  assert_eq!(by_path.id.0, file.id.0);

  // Children listing: folders before files, then by name
  let sub = query::node::create_node(query::node::CreateNodeQuery {
    filesystem: fs.id.clone(),
    parent: folder.inode,
    name: String::from("a-sub"),
    kind: NodeKind::Folder,
    perm: None,
    checkpointing: None,
    interpolation: None,
  })
  .await
  .unwrap();
  let children = query::node::list_child_nodes(
    fs.id.clone(),
    folder.inode,
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(
    children.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(),
    vec!["a-sub", "file.txt"],
  );

  // Sorts keep the folders-before-files grouping: a name
  // descending sort still lists the a-sub folder first.
  use cicada_client::entities::node::NodeSortBy;
  let name_desc = query::node::list_child_nodes(
    fs.id.clone(),
    folder.inode,
    &[],
    Page::ALL,
    Sort::api(NodeSortBy::Name, Some(true)),
  )
  .await
  .unwrap();
  assert_eq!(
    name_desc
      .iter()
      .map(|n| n.name.as_str())
      .collect::<Vec<_>>(),
    vec!["a-sub", "file.txt"],
  );
  // Except an explicit Kind sort, which controls the grouping:
  // ascending puts files first.
  let files_first = query::node::list_child_nodes(
    fs.id.clone(),
    folder.inode,
    &[],
    Page::ALL,
    Sort::api(NodeSortBy::Kind, Some(false)),
  )
  .await
  .unwrap();
  assert_eq!(
    files_first
      .iter()
      .map(|n| n.name.as_str())
      .collect::<Vec<_>>(),
    vec!["file.txt", "a-sub"],
  );

  // Cross-filesystem move re-homes the whole subtree with new inodes
  let moved =
    query::node::move_node(cicada_client::api::write::MoveNode {
      id: folder.id.clone(),
      filesystem: Some(fs2.id.clone()),
      parent: None,
      interpolated: None,
      environments: Vec::new(),
    })
    .await
    .unwrap();
  assert_eq!(moved.filesystem.0, fs2.id.0);
  assert_eq!(moved.parent, 1);
  // The move UPDATE sets no updated_at itself; the database
  // trigger must bump it (periphery surfaces it as mtime).
  assert!(moved.updated_at > folder.updated_at);
  let remaining: i64 = sqlx::query_scalar(
    "SELECT COUNT(*) FROM nodes WHERE filesystem = $1",
  )
  .bind(crate::db::sql::id_uuid(&fs.id).unwrap())
  .fetch_one(crate::db::pool())
  .await
  .unwrap();
  assert_eq!(remaining, 0, "all nodes moved out of source fs");
  let moved_children = query::node::list_child_nodes(
    fs2.id.clone(),
    moved.inode,
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(moved_children.len(), 2);
  for child in &moved_children {
    assert_eq!(child.parent, moved.inode);
  }
  // The moved sub-folder keeps its own child linkage intact
  let moved_sub =
    moved_children.iter().find(|c| c.name == "a-sub").unwrap();
  assert!(matches!(moved_sub.kind, NodeKind::Folder));
  let moved_file = moved_children
    .iter()
    .find(|c| c.name == "file.txt")
    .unwrap();

  // Move validation: a folder cannot move into its own subtree
  // (would detach it from the root as an unreachable cycle).
  let err =
    query::node::move_node(cicada_client::api::write::MoveNode {
      id: moved.id.clone(),
      filesystem: Some(fs2.id.clone()),
      parent: Some(moved_sub.inode),
      interpolated: None,
      environments: Vec::new(),
    })
    .await
    .unwrap_err();
  assert!(format!("{err:?}").contains("own subtree"), "{err:?}");

  // The destination must be a folder...
  let err =
    query::node::move_node(cicada_client::api::write::MoveNode {
      id: moved_sub.id.clone(),
      filesystem: None,
      parent: Some(moved_file.inode),
      interpolated: None,
      environments: Vec::new(),
    })
    .await
    .unwrap_err();
  assert!(format!("{err:?}").contains("not a folder"), "{err:?}");

  // ...and must exist.
  let err =
    query::node::move_node(cicada_client::api::write::MoveNode {
      id: moved_sub.id.clone(),
      filesystem: None,
      parent: Some(999_999),
      interpolated: None,
      environments: Vec::new(),
    })
    .await
    .unwrap_err();
  assert!(format!("{err:?}").contains("not found"), "{err:?}");

  // Passing the node's own filesystem is normalized to a simple
  // reparent: the subtree keeps its inodes.
  let refiled =
    query::node::move_node(cicada_client::api::write::MoveNode {
      id: moved_file.id.clone(),
      filesystem: Some(fs2.id.clone()),
      parent: Some(moved_sub.inode),
      interpolated: None,
      environments: Vec::new(),
    })
    .await
    .unwrap();
  assert_eq!(refiled.inode, moved_file.inode, "inode preserved");
  assert_eq!(refiled.parent, moved_sub.inode);

  // A first recursive delete archives the subtree (rows stay,
  // hidden from listings)
  let archived =
    query::node::delete_node(NodeId(moved.id.0.clone()), None)
      .await
      .unwrap();
  assert_eq!(archived.len(), 3);
  assert!(archived.iter().all(|n| n.archived.is_some()));
  assert_eq!(
    query::node::list_child_nodes(
      fs2.id.clone(),
      1,
      &[],
      Page::ALL,
      Default::default()
    )
    .await
    .unwrap()
    .len(),
    0,
  );
  // Only the root of the archived subtree shows in the archive
  let roots = query::node::list_archived_nodes(None, &[], Page::ALL)
    .await
    .unwrap();
  assert_eq!(roots.len(), 1);
  assert_eq!(roots[0].node.id.0, moved.id.0);
  // The root reports what restores / deletes along with it
  assert_eq!(roots[0].folders, 1);
  assert_eq!(roots[0].files, 1);
  // A second delete removes the subtree for real, with no orphans
  let deleted =
    query::node::delete_node(NodeId(moved.id.0.clone()), None)
      .await
      .unwrap();
  assert_eq!(deleted.len(), 3);
  let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM nodes")
    .fetch_one(crate::db::pool())
    .await
    .unwrap();
  assert_eq!(left, 0, "no orphan nodes left");
  assert!(
    query::node::list_archived_nodes(None, &[], Page::ALL)
      .await
      .unwrap()
      .is_empty()
  );
  let _ = sub;

  fs
}

async fn checkpoints_suite(
  encryption_key: &cicada_client::entities::encryption_key::EncryptionKeyRecord,
) {
  let base_env = environment("base").await;
  let prod_env = environment("prod").await;
  let secret =
    query::secret::create_secret(query::secret::CreateSecretQuery {
      name: String::from("db-password"),
      environment: base_env.clone(),
      description: String::new(),
    })
    .await
    .unwrap();

  // Same name in another environment is fine...
  let prod =
    query::secret::create_secret(query::secret::CreateSecretQuery {
      name: String::from("db-password"),
      environment: prod_env.clone(),
      description: String::new(),
    })
    .await
    .unwrap();
  // ...but not twice in the same environment
  query::secret::create_secret(query::secret::CreateSecretQuery {
    name: String::from("db-password"),
    environment: prod_env.clone(),
    description: String::new(),
  })
  .await
  .expect_err("duplicate (name, environment) should fail");

  let matching = query::secret::list_secrets_matching(
    &[String::from("db-password")],
    &[base_env.clone(), prod_env.clone()],
  )
  .await
  .unwrap();
  assert_eq!(matching.len(), 2);
  let only_prod = query::secret::list_secrets_matching(
    &[String::from("db-password")],
    std::slice::from_ref(&prod_env),
  )
  .await
  .unwrap();
  assert_eq!(only_prod.len(), 1);
  assert_eq!(only_prod[0].id.0, prod.id.0);

  let environments = query::environment::list_all_environments(
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  let names = environments
    .iter()
    .map(|e| e.name.as_str())
    .collect::<Vec<_>>();
  assert!(names.contains(&"base") && names.contains(&"prod"));
  assert_eq!(
    query::secret::list_secrets(
      std::slice::from_ref(&prod_env),
      &[],
      Page::ALL,
      Default::default()
    )
    .await
    .unwrap()
    .len(),
    1
  );
  assert_eq!(
    query::secret::list_secrets(
      &[],
      &[],
      Page::ALL,
      Default::default()
    )
    .await
    .unwrap()
    .len(),
    2
  );

  query::secret::delete_secret(prod.id.0.clone())
    .await
    .unwrap();

  // Data updates go through the shared encrypted_data_update helper
  let with_data = query::secret::update_secret_data(
    secret.id.clone(),
    encryption_key.id.clone(),
    encrypted_data("secret"),
  )
  .await
  .unwrap();
  let envelope = with_data.data.expect("secret data should be set");
  assert_eq!(envelope.key, "secret-key");
  assert_eq!(envelope.data_nonce, "secret-data-nonce");
  assert_eq!(
    with_data.encryption_key.as_ref().map(|k| k.0.as_str()),
    Some(encryption_key.id.0.as_str()),
  );
  assert!(with_data.updated_at > secret.updated_at);

  let checkpoint = query::checkpoint::create_checkpoint_on(
    crate::db::pool(),
    query::checkpoint::CreateCheckpointQuery {
      target: CheckpointTarget::Secret(secret.id.clone()),
      name: Some(String::from("v1")),
      description: None,
      encryption_key: encryption_key.id.clone(),
      data: encrypted_data("checkpoint"),
    },
  )
  .await
  .unwrap();
  assert!(matches!(
    checkpoint.target,
    CheckpointTarget::Secret(ref id) if id.0 == secret.id.0
  ));

  let listed = query::checkpoint::list_checkpoints(
    CheckpointTarget::Secret(secret.id.clone()),
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(listed.len(), 1);

  // delete_checkpoint takes the TypeID string and binds the
  // decoded uuid (regression: it once bound the string itself
  // against the uuid column and always errored).
  let doomed = query::checkpoint::create_checkpoint_on(
    crate::db::pool(),
    query::checkpoint::CreateCheckpointQuery {
      target: CheckpointTarget::Secret(secret.id.clone()),
      name: Some(String::from("doomed")),
      description: None,
      encryption_key: encryption_key.id.clone(),
      data: encrypted_data("doomed"),
    },
  )
  .await
  .unwrap();
  let deleted =
    query::checkpoint::delete_checkpoint(doomed.id.0.clone())
      .await
      .unwrap();
  assert_eq!(deleted.id.0, doomed.id.0);
  query::checkpoint::get_checkpoint(&doomed.id.0)
    .await
    .expect_err("deleted checkpoint should be gone");
  // An unknown (but well formed) id is NOT_FOUND, not a bind error.
  let bogus =
    cicada_client::entities::checkpoint::CheckpointId::from_u128(
      crate::db::sql::new_id().as_u128(),
    );
  let err = query::checkpoint::delete_checkpoint(bogus.0)
    .await
    .unwrap_err();
  assert_eq!(err.status, mogh_error::StatusCode::NOT_FOUND);

  // Point lookups return the same list items without the data
  // envelopes.
  let info =
    query::checkpoint::get_checkpoint_list_item(&checkpoint.id.0)
      .await
      .unwrap();
  assert_eq!(info.name, "v1");
  assert!(matches!(
    info.target,
    CheckpointTarget::Secret(ref id) if id.0 == secret.id.0
  ));
  let secret_info = query::secret::get_secret_list_item(&secret.id.0)
    .await
    .unwrap();
  assert_eq!(secret_info.name, "db-password");
  assert_eq!(secret_info.environment.0, base_env.0);
  assert_eq!(secret_info.environment_name, "base");
  // Environments resolve by id or name.
  let by_name =
    query::environment::get_environment("base").await.unwrap();
  assert_eq!(by_name.id.0, base_env.0);
  let by_id = query::environment::get_environment(&base_env.0)
    .await
    .unwrap();
  assert_eq!(by_id.name, "base");
  query::environment::get_environment("not-an-environment")
    .await
    .expect_err("unknown environment should 404");

  // Archiving the secret (first delete) keeps its checkpoints
  let archived_secret =
    query::secret::delete_secret(secret.id.0.clone())
      .await
      .unwrap();
  assert!(archived_secret.archived.is_some());
  let count: i64 =
    sqlx::query_scalar("SELECT COUNT(*) FROM checkpoints")
      .fetch_one(crate::db::pool())
      .await
      .unwrap();
  assert_eq!(count, 1);

  // Purging the secret (second delete) cascades its checkpoints
  query::secret::delete_secret(secret.id.0.clone())
    .await
    .unwrap();
  let count: i64 =
    sqlx::query_scalar("SELECT COUNT(*) FROM checkpoints")
      .fetch_one(crate::db::pool())
      .await
      .unwrap();
  assert_eq!(count, 0);

  // Purge the prod secret archived above, so later suites see a
  // clean archive.
  query::secret::delete_secret(prod.id.0.clone())
    .await
    .unwrap();
}

/// Pagination and term search through SQL LIMIT/OFFSET and ILIKE,
/// for secrets and environments.
async fn pagination_suite() {
  let page_env_a = environment("page-env-a").await;
  let page_env_b = environment("page-env-b").await;
  let mut created = Vec::new();
  for (name, environment) in [
    ("pa", &page_env_a),
    ("pb", &page_env_a),
    ("pc", &page_env_a),
    ("pd", &page_env_b),
    ("50%_off", &page_env_b),
  ] {
    created.push(
      query::secret::create_secret(
        query::secret::CreateSecretQuery {
          name: String::from(name),
          environment: environment.clone(),
          description: String::new(),
        },
      )
      .await
      .unwrap(),
    );
  }

  let env_a = [page_env_a.clone()];
  let names = |secrets: Vec<
    cicada_client::entities::secret::SecretListItem,
  >| {
    secrets.into_iter().map(|s| s.name).collect::<Vec<_>>()
  };

  let first = query::secret::list_secrets(
    &env_a,
    &[],
    Page { limit: 2, page: 0 },
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(names(first), vec!["pa", "pb"]);
  let second = query::secret::list_secrets(
    &env_a,
    &[],
    Page { limit: 2, page: 1 },
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(names(second), vec!["pc"]);
  let past_end = query::secret::list_secrets(
    &env_a,
    &[],
    Page { limit: 2, page: 5 },
    Default::default(),
  )
  .await
  .unwrap();
  assert!(past_end.is_empty());
  // limit 0 disables pagination, whatever the page
  let all = query::secret::list_secrets(
    &env_a,
    &[],
    Page { limit: 0, page: 3 },
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(all.len(), 3);

  let envs = query::environment::list_all_environments(
    &[String::from("page-env")],
    Page { limit: 1, page: 1 },
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(
    envs.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
    vec!["page-env-b"],
  );

  // Term search: every term a case insensitive substring of name.
  let searched = query::secret::list_secrets(
    &env_a,
    &[String::from("P"), String::from("c")],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(names(searched), vec!["pc"]);
  // ILIKE wildcards in terms are escaped: "5%o" matches nothing
  // (would match "50%_off" if % passed through as a wildcard),
  // while a literal "%_of" substring matches.
  let env_b = [page_env_b.clone()];
  let wildcard = query::secret::list_secrets(
    &env_b,
    &[String::from("5%o")],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert!(wildcard.is_empty());
  let literal = query::secret::list_secrets(
    &env_b,
    &[String::from("%_of")],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(names(literal), vec!["50%_off"]);

  // The environment term filter matches the same way.
  let searched_envs = query::environment::list_all_environments(
    &[String::from("ENV-B")],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(
    searched_envs
      .iter()
      .map(|e| e.name.as_str())
      .collect::<Vec<_>>(),
    vec!["page-env-b"],
  );

  // Counts match the unpaginated lists.
  assert_eq!(
    query::secret::count_secrets().await.unwrap() as usize,
    query::secret::list_secrets(
      &[],
      &[],
      Page::ALL,
      Default::default()
    )
    .await
    .unwrap()
    .len(),
  );
  assert_eq!(
    query::filesystem::count_filesystems(None).await.unwrap()
      as usize,
    query::filesystem::list_all_filesystems(
      &[],
      Page::ALL,
      Default::default(),
      None
    )
    .await
    .unwrap()
    .len(),
  );
  assert_eq!(
    query::encryption_key::count_encryption_keys()
      .await
      .unwrap() as usize,
    query::encryption_key::list_all_encryption_keys(
      &[],
      Page::ALL,
      Default::default(),
      None
    )
    .await
    .unwrap()
    .len(),
  );

  // Server side sorts hold across pages, so paged tables sort
  // accurately. Descending applies to the name tiebreak too: the
  // full reverse of the ascending order.
  use cicada_client::entities::secret::SecretSortBy;
  let desc = query::secret::list_secrets(
    &env_a,
    &[],
    Page { limit: 2, page: 0 },
    Sort::api(SecretSortBy::Name, Some(true)),
  )
  .await
  .unwrap();
  assert_eq!(names(desc), vec!["pc", "pb"]);
  let desc_rest = query::secret::list_secrets(
    &env_a,
    &[],
    Page { limit: 2, page: 1 },
    Sort::api(SecretSortBy::Name, Some(true)),
  )
  .await
  .unwrap();
  assert_eq!(names(desc_rest), vec!["pa"]);

  // A timestamp sort's natural direction (sort_desc: None) is
  // newest first; an explicit sort_desc overrides it.
  let newest = query::secret::list_secrets(
    &env_a,
    &[],
    Page { limit: 2, page: 0 },
    Sort::api(SecretSortBy::CreatedAt, None),
  )
  .await
  .unwrap();
  assert_eq!(names(newest), vec!["pc", "pb"]);
  let oldest = query::secret::list_secrets(
    &env_a,
    &[],
    Page { limit: 2, page: 0 },
    Sort::api(SecretSortBy::CreatedAt, Some(false)),
  )
  .await
  .unwrap();
  assert_eq!(names(oldest), vec!["pa", "pb"]);

  // The environment sort orders by the joined environment name
  // (a select alias), name within an environment.
  let both = [page_env_a.clone(), page_env_b.clone()];
  let by_env = query::secret::list_secrets(
    &both,
    &[],
    Page::ALL,
    Sort::api(SecretSortBy::Environment, None),
  )
  .await
  .unwrap();
  assert_eq!(names(by_env), vec!["pa", "pb", "pc", "50%_off", "pd"]);
  // Descending flips only the sorted column; the name tiebreak
  // stays A to Z within each group.
  let by_env_desc = query::secret::list_secrets(
    &both,
    &[],
    Page::ALL,
    Sort::api(SecretSortBy::Environment, Some(true)),
  )
  .await
  .unwrap();
  assert_eq!(
    names(by_env_desc),
    vec!["50%_off", "pd", "pa", "pb", "pc"]
  );

  // Purge (archive + delete) so later suites see an unchanged db.
  for secret in created {
    query::secret::delete_secret(secret.id.0.clone())
      .await
      .unwrap();
    query::secret::delete_secret(secret.id.0.clone())
      .await
      .unwrap();
  }
}

/// The Search endpoint's pg_trgm matching: substring and
/// typo-tolerant similarity matches, archived exclusion, and the
/// filesystem narrowing applied before the per category limit.
async fn search_suite() {
  use cicada_client::api::write::CreateFilesystem;
  use cicada_client::entities::node::NodeKind;

  let create_fs = async |name: &str| {
    query::filesystem::create_filesystem(CreateFilesystem {
      name: String::from(name),
      checkpointing: None,
      interpolation: None,
      encryption_key: None,
      provider: None,
      repo: None,
      git_ref: None,
      subpath: None,
    })
    .await
    .unwrap()
  };
  let fs_a = create_fs("srch-fs-alpha").await;
  let fs_b = create_fs("srch-fs-beta").await;
  let create_node = async |fs: &str, name: String| {
    query::node::create_node(query::node::CreateNodeQuery {
      filesystem: cicada_client::entities::filesystem::FilesystemId(
        String::from(fs),
      ),
      parent: 1,
      name,
      kind: NodeKind::File,
      perm: None,
      checkpointing: None,
      interpolation: None,
    })
    .await
    .unwrap()
  };
  // One matching node on the permitted filesystem, six on the
  // other: with post-hoc filtering the permitted node could be
  // crowded out of the top 5; narrowing in SQL must find it.
  create_node(&fs_a.id.0, String::from("srch-node-mine")).await;
  for i in 0..6 {
    create_node(&fs_b.id.0, format!("srch-node-other-{i}")).await;
  }

  let secret =
    query::secret::create_secret(query::secret::CreateSecretQuery {
      name: String::from("alpha-config"),
      environment: environment("srch-env").await,
      description: String::new(),
    })
    .await
    .unwrap();

  // Substring match, case insensitive.
  let res = query::search::search(String::from("ALPHA"), None, true)
    .await
    .unwrap();
  assert_eq!(res.filesystems.len(), 1);
  assert_eq!(res.filesystems[0].name, "srch-fs-alpha");
  assert_eq!(res.secrets.len(), 1);
  assert_eq!(res.secrets[0].name, "alpha-config");

  // Typo tolerance via trigram similarity (no substring match).
  let res =
    query::search::search(String::from("alpha-cofnig"), None, true)
      .await
      .unwrap();
  assert_eq!(
    res.secrets.iter().map(|s| &s.name).collect::<Vec<_>>(),
    vec!["alpha-config"],
  );

  // Filesystem narrowing applies before the limit: the permitted
  // node surfaces even with more matches on other filesystems.
  let res = query::search::search(
    String::from("srch-node"),
    Some(vec![fs_a.id.clone()]),
    false,
  )
  .await
  .unwrap();
  assert_eq!(
    res.nodes.iter().map(|n| &n.name).collect::<Vec<_>>(),
    vec!["srch-node-mine"],
  );
  assert!(res.policies.is_empty());
  let unrestricted =
    query::search::search(String::from("srch-node"), None, true)
      .await
      .unwrap();
  assert_eq!(unrestricted.nodes.len(), 5);

  // Archived rows never match; empty keywords match nothing.
  query::secret::delete_secret(secret.id.0.clone())
    .await
    .unwrap();
  let res = query::search::search(String::from("alpha"), None, true)
    .await
    .unwrap();
  assert!(res.secrets.is_empty());
  let res = query::search::search(String::from("  "), None, true)
    .await
    .unwrap();
  assert!(res.filesystems.is_empty() && res.nodes.is_empty());

  // Purge everything so later suites see an unchanged db.
  query::secret::delete_secret(secret.id.0).await.unwrap();
  for fs in [fs_a, fs_b] {
    query::filesystem::delete_filesystem(fs.id.clone())
      .await
      .unwrap();
    query::filesystem::delete_filesystem(fs.id).await.unwrap();
  }
}

/// Inode allocation from the per-filesystem counter row:
/// concurrent creates into one filesystem never collide or exhaust
/// retries (the old MAX(inode) + 1 scheme did at ~8 writers), and
/// purging the node holding the highest inode never frees it for
/// reuse.
async fn secret_providers_suite() {
  use cicada_client::{
    api::write::{UpdateSecretMapping, UpdateSecretProvider},
    entities::{
      secret_mapping::{SecretMappingId, SecretMappingMode},
      secret_provider::SecretProviderKind,
    },
  };

  use crate::db::query::secret_mapping as sm;
  use crate::db::query::secret_provider as sp;
  use crate::db::sql::new_id;

  fn vault_query(
    id: uuid::Uuid,
    name: &str,
  ) -> sp::CreateSecretProviderQuery {
    sp::CreateSecretProviderQuery {
      id,
      name: String::from(name),
      kind: SecretProviderKind::Vault,
      endpoint: String::from("https://vault.example.com:8200"),
      auth_endpoint: None,
      credential_id: None,
      token_path: Some(String::from("/run/secrets/vault-token")),
      encryption_key: None,
      credential: None,
      cache_ttl_secs: 120,
    }
  }
  fn mapping_query(
    id: uuid::Uuid,
    name: &str,
    environment: &EnvironmentId,
    provider: uuid::Uuid,
    position: i64,
    path: &str,
  ) -> sm::CreateSecretMappingQuery {
    sm::CreateSecretMappingQuery {
      id,
      name: String::from(name),
      environment: crate::db::sql::id_uuid(environment).unwrap(),
      provider,
      position,
      mode: SecretMappingMode::Map,
      path: String::from(path),
      field: None,
    }
  }

  let sp_prod = environment("sp-prod").await;
  let sp_dev = environment("sp-dev").await;
  let sp_staging = environment("sp-staging").await;
  let sp_unclaimed = environment("sp-unclaimed").await;

  // The provider is just the connection: endpoint + credential.
  let vault_id = new_id();
  let vault =
    sp::create_secret_provider(vault_query(vault_id, "vault"))
      .await
      .unwrap();
  assert_eq!(sp::count_secret_providers().await.unwrap(), 1);

  // Barbican providers store the Keystone connection config.
  let barbican =
    sp::create_secret_provider(sp::CreateSecretProviderQuery {
      id: new_id(),
      name: String::from("barbican"),
      kind: SecretProviderKind::Barbican,
      endpoint: String::from("https://keymanager.example.com:9311"),
      auth_endpoint: Some(String::from(
        "https://keystone.example.com:5000",
      )),
      credential_id: Some(String::from("app-cred-id")),
      token_path: Some(String::from("/run/secrets/keystone")),
      encryption_key: None,
      credential: None,
      cache_ttl_secs: 60,
    })
    .await
    .unwrap();
  assert_eq!(
    sp::get_secret_provider(&barbican.id.0)
      .await
      .unwrap()
      .auth_endpoint
      .as_deref(),
    Some("https://keystone.example.com:5000")
  );

  // Two mappings on the same provider: different paths, one
  // credential — the whole point of the split.
  let prod = sm::create_secret_mapping(mapping_query(
    new_id(),
    "vault-prod",
    &sp_prod,
    vault_id,
    0,
    "kv/prod",
  ))
  .await
  .unwrap();
  assert_eq!(prod.environment.0, sp_prod.0);
  assert_eq!(prod.environment_name, "sp-prod");
  let dev = sm::create_secret_mapping(mapping_query(
    new_id(),
    "vault-dev",
    &sp_dev,
    vault_id,
    0,
    "kv/dev",
  ))
  .await
  .unwrap();
  assert_eq!(sm::count_secret_mappings(None).await.unwrap(), 2);

  // Mapping names are scoped to their environment: a duplicate in
  // the same environment fails, the same name elsewhere is fine.
  sm::create_secret_mapping(mapping_query(
    new_id(),
    "vault-prod",
    &sp_prod,
    vault_id,
    1,
    "kv/other",
  ))
  .await
  .expect_err("duplicate (environment, name) should fail");
  let namesake = sm::create_secret_mapping(mapping_query(
    new_id(),
    "vault-prod",
    &sp_staging,
    vault_id,
    0,
    "kv/staging",
  ))
  .await
  .unwrap();
  sm::delete_secret_mapping(namesake.id.0.clone())
    .await
    .unwrap();
  assert_eq!(sm::count_secret_mappings(None).await.unwrap(), 2);

  // Listing, provider / environment filters.
  assert_eq!(
    sm::list_all_secret_mappings(
      &[],
      Page::ALL,
      Default::default(),
      None,
      None,
      None
    )
    .await
    .unwrap()
    .len(),
    2
  );
  assert_eq!(
    sm::list_all_secret_mappings(
      &[],
      Page::ALL,
      Default::default(),
      Some(&barbican.id),
      None,
      None
    )
    .await
    .unwrap()
    .len(),
    0
  );
  assert_eq!(
    sm::list_all_secret_mappings(
      &[],
      Page::ALL,
      Default::default(),
      None,
      Some(&sp_dev),
      None
    )
    .await
    .unwrap()
    .len(),
    1
  );

  // An environment can hold several mappings: they resolve as a
  // fallback chain in position order (created_at breaks ties).
  let fallback = sm::create_secret_mapping(mapping_query(
    new_id(),
    "vault-prod-fallback",
    &sp_prod,
    vault_id,
    1,
    "kv/prod-fallback",
  ))
  .await
  .unwrap();
  let resolved = sm::mappings_for_environments(&[
    sp_prod.clone(),
    sp_dev.clone(),
    sp_unclaimed.clone(),
  ])
  .await
  .unwrap();
  assert_eq!(resolved.len(), 2);
  let prod_chain = &resolved[&sp_prod.0];
  assert_eq!(
    prod_chain
      .iter()
      .map(|(mapping, _)| mapping.id.0.as_str())
      .collect::<Vec<_>>(),
    vec![prod.id.0.as_str(), fallback.id.0.as_str()],
  );
  assert_eq!(prod_chain[0].1.id.0, vault.id.0);
  assert_eq!(resolved[&sp_dev.0][0].0.path, "kv/dev");

  // Repositioning reorders the chain.
  sm::update_secret_mapping(&UpdateSecretMapping {
    id: prod.id.clone(),
    name: None,
    environment: None,
    provider: None,
    position: Some(5),
    mode: None,
    path: None,
    field: None,
  })
  .await
  .unwrap();
  let resolved =
    sm::mappings_for_environments(std::slice::from_ref(&sp_prod))
      .await
      .unwrap();
  assert_eq!(
    resolved[&sp_prod.0]
      .iter()
      .map(|(mapping, _)| mapping.id.0.as_str())
      .collect::<Vec<_>>(),
    vec![fallback.id.0.as_str(), prod.id.0.as_str()],
  );

  // Updating config, and moving between environments.
  let updated = sm::update_secret_mapping(&UpdateSecretMapping {
    id: dev.id.clone(),
    name: None,
    environment: Some(sp_staging.clone()),
    provider: None,
    position: None,
    mode: None,
    path: Some(String::from("kv/dev2")),
    field: None,
  })
  .await
  .unwrap();
  assert_eq!(updated.path, "kv/dev2");
  assert_eq!(updated.environment.0, sp_staging.0);
  assert!(
    sm::mappings_for_environments(std::slice::from_ref(&sp_dev))
      .await
      .unwrap()
      .is_empty()
  );
  sm::update_secret_mapping(&UpdateSecretMapping {
    id: dev.id.clone(),
    name: None,
    environment: Some(sp_dev.clone()),
    provider: None,
    position: None,
    mode: None,
    path: None,
    field: None,
  })
  .await
  .unwrap();

  // Moving a mapping onto another provider.
  let moved = sm::update_secret_mapping(&UpdateSecretMapping {
    id: dev.id.clone(),
    name: None,
    environment: None,
    provider: Some(barbican.id.clone()),
    position: None,
    mode: None,
    path: None,
    field: None,
  })
  .await
  .unwrap();
  assert_eq!(moved.provider.0, barbican.id.0);
  assert_eq!(
    sm::mapping_ids_for_provider(&barbican.id)
      .await
      .unwrap()
      .len(),
    1
  );
  sm::update_secret_mapping(&UpdateSecretMapping {
    id: dev.id.clone(),
    name: None,
    environment: None,
    provider: Some(vault.id.clone()),
    position: None,
    mode: None,
    path: None,
    field: None,
  })
  .await
  .unwrap();

  // Inline credential storage on the provider.
  let key = query::encryption_key::create_encryption_key(
    query::encryption_key::CreateEncryptionKeyQuery {
      name: String::from("sp-cred-key"),
      default: false,
      kind:
        cicada_client::entities::encryption_key::EncryptionKeyKind::Database,
      key: Some(String::from("k")),
      path: None,
      provider: None,
      key_id: None,
      verification: String::from("v"),
      verification_encrypted: String::from("ve"),
      verification_nonce: String::from("vn"),
    },
  )
  .await
  .unwrap();
  let stored = sp::update_secret_provider(
    UpdateSecretProvider {
      id: vault.id.clone(),
      name: None,
      endpoint: None,
      auth_endpoint: None,
      credential_id: None,
      credential: None,
      encryption_key: None,
      token_path: None,
      cache_ttl_secs: Some(300),
    },
    sp::UpdateCredential::Inline(
      key.id.clone(),
      encrypted_data("sp"),
    ),
    false,
  )
  .await
  .unwrap();
  assert!(stored.credential_set);
  assert!(stored.token_path.is_none());
  assert_eq!(stored.cache_ttl_secs, 300);
  assert_eq!(
    sp::get_secret_provider_credential(&vault.id)
      .await
      .unwrap()
      .unwrap()
      .data,
    "sp-data"
  );
  assert!(
    query::encryption_key::encryption_key_in_use(&key.id)
      .await
      .unwrap()
  );
  // Switching back to a token file clears the stored credential.
  let filed = sp::update_secret_provider(
    UpdateSecretProvider {
      id: vault.id.clone(),
      name: None,
      endpoint: None,
      auth_endpoint: None,
      credential_id: None,
      credential: None,
      encryption_key: None,
      token_path: Some(String::from("/run/secrets/vault-token")),
      cache_ttl_secs: None,
    },
    sp::UpdateCredential::File,
    false,
  )
  .await
  .unwrap();
  assert!(!filed.credential_set);
  assert!(
    sp::get_secret_provider_credential(&vault.id)
      .await
      .unwrap()
      .is_none()
  );

  // The credential id sets like any optional field, and the clear
  // flag NULLs it (an absent field leaves it unchanged).
  let with_role = sp::update_secret_provider(
    UpdateSecretProvider {
      id: vault.id.clone(),
      name: None,
      endpoint: None,
      auth_endpoint: None,
      credential_id: Some(String::from("approle-role-id")),
      credential: None,
      encryption_key: None,
      token_path: None,
      cache_ttl_secs: None,
    },
    sp::UpdateCredential::Keep,
    false,
  )
  .await
  .unwrap();
  assert_eq!(
    with_role.credential_id.as_deref(),
    Some("approle-role-id")
  );
  let kept = sp::update_secret_provider(
    UpdateSecretProvider {
      id: vault.id.clone(),
      name: None,
      endpoint: None,
      auth_endpoint: None,
      credential_id: None,
      credential: None,
      encryption_key: None,
      token_path: None,
      cache_ttl_secs: None,
    },
    sp::UpdateCredential::Keep,
    false,
  )
  .await
  .unwrap();
  assert_eq!(kept.credential_id.as_deref(), Some("approle-role-id"));
  let cleared = sp::update_secret_provider(
    UpdateSecretProvider {
      id: vault.id.clone(),
      name: None,
      endpoint: None,
      auth_endpoint: None,
      credential_id: None,
      credential: None,
      encryption_key: None,
      token_path: None,
      cache_ttl_secs: None,
    },
    sp::UpdateCredential::Keep,
    true,
  )
  .await
  .unwrap();
  assert!(cleared.credential_id.is_none());

  // Archiving the provider suspends resolution but KEEPS the
  // mappings.
  let archived = sp::delete_secret_provider(vault.id.0.clone())
    .await
    .unwrap();
  assert!(archived.archived.is_some());
  assert_eq!(
    sm::mapping_ids_for_provider(&vault.id).await.unwrap().len(),
    3
  );
  assert!(
    sm::mappings_for_environments(std::slice::from_ref(&sp_prod))
      .await
      .unwrap()
      .is_empty()
  );

  // Restore: the mappings resolve again.
  let restored =
    sp::restore_secret_provider(vault.id.clone()).await.unwrap();
  assert!(restored.archived.is_none());
  assert_eq!(
    sm::mappings_for_environments(std::slice::from_ref(&sp_prod))
      .await
      .unwrap()[&sp_prod.0]
      .len(),
    2
  );

  // Deleting a mapping shortens the chain immediately.
  sm::delete_secret_mapping(prod.id.0.clone()).await.unwrap();
  assert_eq!(
    sm::mappings_for_environments(std::slice::from_ref(&sp_prod))
      .await
      .unwrap()[&sp_prod.0]
      .len(),
    1
  );

  // Purging the provider cascades its mappings.
  sp::delete_secret_provider(vault.id.0.clone())
    .await
    .unwrap();
  sp::delete_secret_provider(vault.id.0.clone())
    .await
    .unwrap();
  assert!(sp::get_secret_provider(&vault.id.0).await.is_err());
  assert!(sm::get_secret_mapping(&fallback.id.0).await.is_err());
  assert!(
    sm::mappings_for_environments(std::slice::from_ref(&sp_prod))
      .await
      .unwrap()
      .is_empty()
  );

  // Batch delete of mappings, then provider cleanup.
  let sp_batch = environment("sp-batch").await;
  let extra = sm::create_secret_mapping(mapping_query(
    new_id(),
    "barbican-map",
    &sp_batch,
    id_uuid_of(&barbican.id),
    0,
    "map-secret",
  ))
  .await
  .unwrap();
  let deleted = sm::batch_delete_secret_mappings(vec![
    extra.id.clone(),
    // Already gone (cascaded with the vault purge): absent from
    // the result, like any unknown id.
    dev.id.clone(),
    SecretMappingId(cicada_client::entities::typeid::encode(
      "secmap",
      new_id().as_u128(),
    )),
  ])
  .await
  .unwrap();
  assert_eq!(deleted.len(), 1);
  assert_eq!(deleted[0].id.0, extra.id.0);
  assert_eq!(sm::count_secret_mappings(None).await.unwrap(), 0);

  sp::delete_secret_provider(barbican.id.0.clone())
    .await
    .unwrap();
  sp::delete_secret_provider(barbican.id.0.clone())
    .await
    .unwrap();
  query::encryption_key::delete_encryption_key(key.id.0.clone())
    .await
    .unwrap();
  query::encryption_key::delete_encryption_key(key.id.0)
    .await
    .unwrap();
}

/// Helper: the raw uuid of a typed provider id (mapping create
/// queries take uuids).
fn id_uuid_of(
  id: &cicada_client::entities::secret_provider::SecretProviderId,
) -> uuid::Uuid {
  crate::db::sql::id_uuid(id).unwrap()
}

/// Key providers at the query layer: inline KMS credentials are
/// stored atomically with the row, read back as the envelope,
/// moved between bootstrap keys, cleared on the switch back to
/// files, and counted by the bootstrap key's usage; keys pin
/// their provider (archived included) and the database restricts
/// purging a referenced provider or bootstrap key.
async fn key_providers_suite() {
  use cicada_client::{
    api::write::UpdateKeyProvider,
    entities::{
      EncryptedData,
      encryption_key::EncryptionKeyKind,
      key_provider::{KeyProviderId, KeyProviderKind},
    },
  };

  use crate::db::query::{encryption_key as ek, key_provider as kp};
  use crate::db::sql::{id_uuid, new_id};

  fn disk_key_query(name: &str) -> ek::CreateEncryptionKeyQuery {
    ek::CreateEncryptionKeyQuery {
      name: name.to_string(),
      kind: EncryptionKeyKind::Disk,
      key: None,
      path: Some(format!("/var/lib/cicada/{name}.key")),
      provider: None,
      key_id: None,
      verification: String::from("verification"),
      verification_encrypted: String::from("verification-encrypted"),
      verification_nonce: String::from("verification-nonce"),
      default: false,
    }
  }

  fn provider_query(
    name: &str,
    encryption_key: Option<uuid::Uuid>,
    credential: Option<EncryptedData>,
  ) -> kp::CreateKeyProviderQuery {
    kp::CreateKeyProviderQuery {
      id: new_id(),
      name: name.to_string(),
      kind: KeyProviderKind::Vault,
      endpoint: String::from("http://127.0.0.1:8200"),
      auth_endpoint: None,
      kms_id: None,
      credential_id: None,
      token_path: credential
        .is_none()
        .then(|| String::from("/var/lib/cicada/vault-token")),
      certificate_path: None,
      certificate_key_path: None,
      encryption_key,
      credential,
    }
  }

  fn update_body(
    id: &KeyProviderId,
    token_path: Option<String>,
  ) -> UpdateKeyProvider {
    UpdateKeyProvider {
      id: id.clone(),
      name: None,
      endpoint: None,
      auth_endpoint: None,
      credential_id: None,
      credential: None,
      certificate: None,
      certificate_key: None,
      encryption_key: None,
      token_path,
      certificate_path: None,
      certificate_key_path: None,
    }
  }

  let bootstrap = ek::create_encryption_key(disk_key_query("boot-a"))
    .await
    .unwrap();
  let bootstrap2 =
    ek::create_encryption_key(disk_key_query("boot-b"))
      .await
      .unwrap();

  // A provider created with an inline credential.
  let provider = kp::create_key_provider(provider_query(
    "vault-prov",
    Some(id_uuid(&bootstrap.id).unwrap()),
    Some(encrypted_data("kms")),
  ))
  .await
  .unwrap();
  assert!(provider.credential_set);
  assert_eq!(
    provider.encryption_key.as_ref().unwrap().0,
    bootstrap.id.0
  );
  assert!(provider.token_path.is_none());
  let stored = kp::get_key_provider_credential(&provider.id)
    .await
    .unwrap()
    .unwrap();
  assert_eq!(stored.key, "kms-key");
  assert_eq!(stored.data, "kms-data");

  // The bootstrap key is pinned by the wrapped credential.
  assert!(ek::encryption_key_in_use(&bootstrap.id).await.unwrap());
  assert_eq!(
    kp::list_key_providers_by_encryption_key(&bootstrap.id)
      .await
      .unwrap()
      .len(),
    1
  );

  // Moving the credential onto another bootstrap key releases
  // the old one.
  kp::update_key_provider_credential(
    &provider.id,
    &bootstrap2.id,
    encrypted_data("moved"),
  )
  .await
  .unwrap();
  assert!(!ek::encryption_key_in_use(&bootstrap.id).await.unwrap());
  assert!(ek::encryption_key_in_use(&bootstrap2.id).await.unwrap());
  let stored = kp::get_key_provider_credential(&provider.id)
    .await
    .unwrap()
    .unwrap();
  assert_eq!(stored.data, "moved-data");

  // Switching back to a credential file clears the envelope...
  let cleared = kp::update_key_provider(
    update_body(
      &provider.id,
      Some(String::from("/var/lib/cicada/vault-token")),
    ),
    kp::UpdateCredential::Clear,
    false,
  )
  .await
  .unwrap();
  assert!(!cleared.credential_set);
  assert!(cleared.encryption_key.is_none());
  assert_eq!(
    cleared.token_path.as_deref(),
    Some("/var/lib/cicada/vault-token")
  );
  assert!(
    kp::get_key_provider_credential(&provider.id)
      .await
      .unwrap()
      .is_none()
  );
  assert!(!ek::encryption_key_in_use(&bootstrap2.id).await.unwrap());

  // ...and switching back to inline clears the file path.
  let inlined = kp::update_key_provider(
    update_body(&provider.id, None),
    kp::UpdateCredential::Inline(
      bootstrap.id.clone(),
      encrypted_data("switched"),
    ),
    false,
  )
  .await
  .unwrap();
  assert!(inlined.credential_set);
  assert!(inlined.token_path.is_none());
  assert_eq!(
    inlined.encryption_key.as_ref().unwrap().0,
    bootstrap.id.0
  );

  // A remote key on the provider pins it: an active key blocks the
  // archive (handler, in_use), an archived one only the purge
  // (handler + database FK).
  assert!(
    !kp::key_provider_in_use(&provider.id, true).await.unwrap()
  );
  let mut remote_query = disk_key_query("remote-vault");
  remote_query.kind = EncryptionKeyKind::Vault;
  remote_query.path = None;
  remote_query.key = Some(String::from("secret/cicada/master"));
  remote_query.provider = Some(id_uuid(&provider.id).unwrap());
  let remote = ek::create_encryption_key(remote_query).await.unwrap();
  assert_eq!(remote.provider.as_ref().unwrap().0, provider.id.0);
  assert!(
    kp::key_provider_in_use(&provider.id, false).await.unwrap()
  );
  kp::delete_key_provider(provider.id.0.clone())
    .await
    .unwrap();
  assert!(
    kp::delete_key_provider(provider.id.0.clone())
      .await
      .is_err()
  );
  let restored =
    kp::restore_key_provider(provider.id.clone()).await.unwrap();
  assert!(restored.archived.is_none());
  ek::delete_encryption_key(remote.id.0.clone())
    .await
    .unwrap();
  assert!(
    !kp::key_provider_in_use(&provider.id, false).await.unwrap()
  );
  assert!(kp::key_provider_in_use(&provider.id, true).await.unwrap());
  ek::delete_encryption_key(remote.id.0.clone())
    .await
    .unwrap();
  assert!(
    !kp::key_provider_in_use(&provider.id, true).await.unwrap()
  );

  // A key moves between providers of its kind (the KMS location
  // stays); the listing filter follows it.
  let before = kp::count_key_providers().await.unwrap();
  let provider2 = kp::create_key_provider(provider_query(
    "vault-prov-2",
    None,
    None,
  ))
  .await
  .unwrap();
  assert_eq!(kp::count_key_providers().await.unwrap(), before + 1);
  let mut remote_query = disk_key_query("remote-vault-2");
  remote_query.kind = EncryptionKeyKind::Vault;
  remote_query.path = None;
  remote_query.key = Some(String::from("secret/cicada/master-2"));
  remote_query.provider = Some(id_uuid(&provider.id).unwrap());
  let remote = ek::create_encryption_key(remote_query).await.unwrap();
  let moved = ek::update_encryption_key(
    cicada_client::api::write::UpdateEncryptionKey {
      id: remote.id.clone(),
      name: None,
      path: None,
      provider: Some(provider2.id.clone()),
      default: None,
    },
  )
  .await
  .unwrap();
  assert_eq!(moved.provider.as_ref().unwrap().0, provider2.id.0);
  assert_eq!(moved.key.as_deref(), Some("secret/cicada/master-2"));
  assert!(
    ek::list_all_encryption_keys(
      &[],
      Page::ALL,
      Default::default(),
      Some(&provider.id)
    )
    .await
    .unwrap()
    .is_empty()
  );
  assert_eq!(
    ek::list_all_encryption_keys(
      &[],
      Page::ALL,
      Default::default(),
      Some(&provider2.id)
    )
    .await
    .unwrap()
    .len(),
    1
  );
  assert!(
    !kp::key_provider_in_use(&provider.id, true).await.unwrap()
  );
  assert!(
    kp::key_provider_in_use(&provider2.id, true).await.unwrap()
  );

  // Providers turn up in search by name; archived ones do not.
  let found =
    query::search::search(String::from("vault-prov"), None, true)
      .await
      .unwrap()
      .key_providers;
  assert!(found.iter().any(|p| p.id.0 == provider.id.0));
  assert!(found.iter().any(|p| p.id.0 == provider2.id.0));

  // Batch delete: archive, then purge, once the key is gone.
  ek::delete_encryption_key(remote.id.0.clone())
    .await
    .unwrap();
  ek::delete_encryption_key(remote.id.0.clone())
    .await
    .unwrap();
  let archived =
    kp::batch_delete_key_providers(vec![provider2.id.clone()])
      .await
      .unwrap();
  assert!(archived[0].archived.is_some());
  assert!(
    !query::search::search(String::from("vault-prov-2"), None, true)
      .await
      .unwrap()
      .key_providers
      .iter()
      .any(|p| p.id.0 == provider2.id.0)
  );
  assert_eq!(
    kp::list_archived_key_providers(&[], Page::ALL)
      .await
      .unwrap()
      .len(),
    1
  );
  kp::batch_delete_key_providers(vec![provider2.id.clone()])
    .await
    .unwrap();
  kp::get_key_provider(&provider2.id.0)
    .await
    .expect_err("purged key provider should be gone");
  assert_eq!(kp::count_key_providers().await.unwrap(), before);

  // Purging a bootstrap key is database-restricted (FK) while a
  // provider's credential still references it.
  ek::delete_encryption_key(bootstrap.id.0.clone())
    .await
    .unwrap();
  assert!(
    ek::delete_encryption_key(bootstrap.id.0.clone())
      .await
      .is_err()
  );
  ek::restore_encryption_key(bootstrap.id.clone())
    .await
    .unwrap();

  // Cleanup: the provider goes first (a bootstrap key purge is
  // blocked by the database while referenced).
  kp::delete_key_provider(provider.id.0.clone())
    .await
    .unwrap();
  kp::delete_key_provider(provider.id.0).await.unwrap();
  for key in [bootstrap.id, bootstrap2.id] {
    ek::delete_encryption_key(key.0.clone()).await.unwrap();
    ek::delete_encryption_key(key.0).await.unwrap();
  }
}

/// Filesystem providers at the query layer: claims hydrate onto
/// records, exclusivity is a database constraint with friendly
/// conflict errors, claim replacement keeps / resets sync status
/// by whether the mapping changed, archive keeps claims while
/// purge releases them (clearing the synced markers), and the
/// poll query respects intervals.
async fn filesystem_providers_suite() {
  use cicada_client::{
    api::write::{CreateFilesystem, UpdateFilesystem},
    entities::{
      filesystem::FilesystemId,
      filesystem_provider::{
        FilesystemProviderId, FilesystemProviderKind,
      },
      node::NodeKind,
    },
  };

  use crate::db::query::filesystem::SourceChange;
  use crate::db::query::filesystem_provider as fp;
  use crate::db::query::filesystem_source as fs_source;
  use crate::db::sql::new_id;

  let fs_a = query::filesystem::create_filesystem(CreateFilesystem {
    name: String::from("fp-a"),
    checkpointing: None,
    interpolation: None,
    encryption_key: None,
    provider: None,
    repo: None,
    git_ref: None,
    subpath: None,
  })
  .await
  .unwrap();
  let fs_b = query::filesystem::create_filesystem(CreateFilesystem {
    name: String::from("fp-b"),
    checkpointing: None,
    interpolation: None,
    encryption_key: None,
    provider: None,
    repo: None,
    git_ref: None,
    subpath: None,
  })
  .await
  .unwrap();

  let source = |filesystem: &FilesystemId,
                provider: &FilesystemProviderId,
                repo: &str,
                subpath: &str,
                git_ref: Option<&str>| {
    fs_source::Source {
      filesystem: filesystem.clone(),
      provider: provider.clone(),
      repo: repo.to_string(),
      git_ref: git_ref.map(String::from),
      subpath: subpath.to_string(),
      synced_commit: None,
    }
  };
  let empty_update = |filesystem: &FilesystemId| UpdateFilesystem {
    id: filesystem.clone(),
    name: None,
    checkpointing: None,
    interpolation: None,
    encryption_key: None,
    provider: None,
    repo: None,
    git_ref: None,
    subpath: None,
    clear_source: None,
  };
  let set_source = |source: fs_source::Source| async move {
    query::filesystem::update_filesystem(
      &empty_update(&source.filesystem),
      SourceChange::Set(source),
    )
    .await
  };

  // The provider is just the host: endpoint + credential.
  let provider = fp::create_filesystem_provider(
    fp::CreateFilesystemProviderQuery {
      id: new_id(),
      name: String::from("host"),
      kind: FilesystemProviderKind::Git,
      endpoint: String::from("https://example.com"),
      poll_interval_secs: 300,
      token_path: None,
      encryption_key: None,
      credential: None,
    },
  )
  .await
  .unwrap();
  assert_eq!(fp::count_filesystem_providers().await.unwrap(), 1);

  // Filesystems name their repository themselves: two sources on
  // the same provider, different repos.
  let fs_a_record = set_source(source(
    &fs_a.id,
    &provider.id,
    "org/configs",
    "apps/a",
    None,
  ))
  .await
  .unwrap();
  assert_eq!(fs_a_record.provider.as_ref().unwrap().0, provider.id.0);
  assert_eq!(fs_a_record.repo.as_deref(), Some("org/configs"));
  // The derived link joins the provider endpoint with the repo.
  assert_eq!(
    fs_a_record.link.as_deref(),
    Some("https://example.com/org/configs")
  );
  assert_eq!(fs_a_record.subpath, "apps/a");
  set_source(source(
    &fs_b.id,
    &provider.id,
    "org/other",
    "",
    Some("dev"),
  ))
  .await
  .unwrap();

  // The source is visible from the guard query, and the provider
  // lists both sources.
  let (holder, holder_name, holder_archived) =
    fs_source::source_provider(&fs_a.id).await.unwrap().unwrap();
  assert_eq!(holder.0, provider.id.0);
  assert_eq!(holder_name, "host");
  assert!(!holder_archived);
  let sources = fs_source::list_provider_sources(&provider.id)
    .await
    .unwrap();
  assert_eq!(sources.len(), 2);
  assert_eq!(sources[0].repo, "org/configs");
  assert_eq!(sources[1].repo, "org/other");

  // Sync status round trips: provider last_sync, per-source
  // commit / error.
  fp::mark_synced(&provider.id).await.unwrap();
  fs_source::update_source_status(
    &source(&fs_a.id, &provider.id, "org/configs", "apps/a", None),
    Ok("commit-1"),
  )
  .await
  .unwrap();
  fs_source::update_source_status(
    &source(&fs_b.id, &provider.id, "org/other", "", Some("dev")),
    Err("boom"),
  )
  .await
  .unwrap();
  // A stamp for a mapping the row no longer (or never) matched
  // silently misses: a stale sync must not mark a replaced
  // source as synced.
  fs_source::update_source_status(
    &source(&fs_a.id, &provider.id, "org/stale", "apps/a", None),
    Ok("stale-commit"),
  )
  .await
  .unwrap();
  assert!(
    fp::get_filesystem_provider(&provider.id.0)
      .await
      .unwrap()
      .last_sync
      .is_some()
  );
  let a_record = query::filesystem::get_filesystem(fs_a.id.0.clone())
    .await
    .unwrap();
  assert_eq!(a_record.synced_commit.as_deref(), Some("commit-1"));
  assert!(a_record.last_sync.is_some());
  assert!(a_record.last_error.is_none());
  let b_record = query::filesystem::get_filesystem(fs_b.id.0.clone())
    .await
    .unwrap();
  assert_eq!(b_record.last_error.as_deref(), Some("boom"));

  // An unchanged mapping keeps the sync status; a changed one
  // resets it (including a stale error).
  let kept = set_source(source(
    &fs_a.id,
    &provider.id,
    "org/configs",
    "apps/a",
    None,
  ))
  .await
  .unwrap();
  assert_eq!(kept.synced_commit.as_deref(), Some("commit-1"));
  let changed = set_source(source(
    &fs_b.id,
    &provider.id,
    "org/other",
    "apps/b2",
    Some("dev"),
  ))
  .await
  .unwrap();
  assert_eq!(changed.subpath, "apps/b2");
  assert!(changed.synced_commit.is_none());
  assert!(changed.last_error.is_none());

  // Moving a source onto another provider resets its status too,
  // and the old provider no longer lists it.
  let provider2 = fp::create_filesystem_provider(
    fp::CreateFilesystemProviderQuery {
      id: new_id(),
      name: String::from("host2"),
      kind: FilesystemProviderKind::Git,
      endpoint: String::from("https://example.org"),
      poll_interval_secs: 300,
      token_path: None,
      encryption_key: None,
      credential: None,
    },
  )
  .await
  .unwrap();
  fs_source::update_source_status(
    &source(
      &fs_b.id,
      &provider.id,
      "org/other",
      "apps/b2",
      Some("dev"),
    ),
    Ok("commit-2"),
  )
  .await
  .unwrap();
  let moved = set_source(source(
    &fs_b.id,
    &provider2.id,
    "org/other",
    "apps/b2",
    Some("dev"),
  ))
  .await
  .unwrap();
  assert!(moved.synced_commit.is_none());
  assert_eq!(
    fs_source::list_provider_sources(&provider.id)
      .await
      .unwrap()
      .len(),
    1
  );
  // Move it back for the archive / purge flow below.
  set_source(source(
    &fs_b.id,
    &provider.id,
    "org/other",
    "apps/b2",
    Some("dev"),
  ))
  .await
  .unwrap();
  fp::delete_filesystem_provider(provider2.id.0.clone())
    .await
    .unwrap();
  fp::delete_filesystem_provider(provider2.id.0.clone())
    .await
    .unwrap();

  // Poll query: interval 0 is never due; 300 with a stale sync
  // is. (provider2 is gone; only `provider` can be due.)
  fp::update_filesystem_provider(
    fp::UpdateFilesystemProviderQuery {
      id: provider.id.clone(),
      name: None,
      endpoint: None,
      poll_interval_secs: Some(0),
      token_path: None,
    },
    fp::UpdateCredential::Keep,
  )
  .await
  .unwrap();
  assert!(
    fp::list_filesystem_providers_to_sync()
      .await
      .unwrap()
      .is_empty()
  );
  fp::update_filesystem_provider(
    fp::UpdateFilesystemProviderQuery {
      id: provider.id.clone(),
      name: None,
      endpoint: None,
      poll_interval_secs: Some(300),
      token_path: None,
    },
    fp::UpdateCredential::Keep,
  )
  .await
  .unwrap();
  // last_sync was just now: not due yet.
  assert!(
    fp::list_filesystem_providers_to_sync()
      .await
      .unwrap()
      .is_empty()
  );
  sqlx::query(
    "UPDATE filesystem_providers \
    SET last_sync = now() - interval '1 hour' WHERE id = $1",
  )
  .bind(crate::db::sql::id_uuid(&provider.id).unwrap())
  .execute(crate::db::pool())
  .await
  .unwrap();
  assert_eq!(
    fp::list_filesystem_providers_to_sync().await.unwrap().len(),
    1
  );

  // Inline credential storage, sharing the secret provider shape.
  let key_id = {
    let key = query::encryption_key::create_encryption_key(
      query::encryption_key::CreateEncryptionKeyQuery {
        name: String::from("fp-cred-key"),
        kind:
          cicada_client::entities::encryption_key::EncryptionKeyKind::Database,
        key: Some(String::from("k")),
        path: None,
        provider: None,
        key_id: None,
        verification: String::from("v"),
        verification_encrypted: String::from("ve"),
        verification_nonce: String::from("vn"),
        default: false,
      },
    )
    .await
    .unwrap();
    key.id
  };
  fp::update_filesystem_provider(
    fp::UpdateFilesystemProviderQuery {
      id: provider.id.clone(),
      name: None,
      endpoint: None,
      poll_interval_secs: None,
      token_path: None,
    },
    fp::UpdateCredential::Inline(
      key_id.clone(),
      encrypted_data("fp"),
    ),
  )
  .await
  .unwrap();
  let stored = fp::get_filesystem_provider_credential(&provider.id)
    .await
    .unwrap()
    .unwrap();
  assert_eq!(stored.data, "fp-data");
  assert!(
    query::encryption_key::encryption_key_in_use(&key_id)
      .await
      .unwrap()
  );
  // Clear drops the credential (public repositories).
  fp::update_filesystem_provider(
    fp::UpdateFilesystemProviderQuery {
      id: provider.id.clone(),
      name: None,
      endpoint: None,
      poll_interval_secs: None,
      token_path: None,
    },
    fp::UpdateCredential::Clear,
  )
  .await
  .unwrap();
  assert!(
    fp::get_filesystem_provider_credential(&provider.id)
      .await
      .unwrap()
      .is_none()
  );

  // A node with a synced marker, to verify releases clear it.
  let node = query::node::create_node(
    crate::db::query::node::CreateNodeQuery {
      filesystem: fs_a.id.clone(),
      parent: 1,
      name: String::from("synced.txt"),
      kind: NodeKind::File,
      perm: None,
      checkpointing: None,
      interpolation: None,
    },
  )
  .await
  .unwrap();
  query::node::update_node_from_sync(
    node.id.clone(),
    key_id.clone(),
    encrypted_data("blob"),
    "oid-1",
    None,
  )
  .await
  .unwrap();

  // Clearing the source releases the filesystem: it is
  // hand-managed again, and its synced markers are cleared so a
  // later re-source must not trust the stale oids.
  let released = query::filesystem::update_filesystem(
    &empty_update(&fs_a.id),
    SourceChange::Clear,
  )
  .await
  .unwrap();
  assert!(released.provider.is_none());
  assert!(
    fs_source::source_provider(&fs_a.id)
      .await
      .unwrap()
      .is_none()
  );
  let released = query::node::get_node(&node.id.0).await.unwrap();
  assert!(released.synced_oid.is_none());

  // Re-source and re-mark for the archive / purge flow below.
  set_source(source(
    &fs_a.id,
    &provider.id,
    "org/configs",
    "apps/a",
    None,
  ))
  .await
  .unwrap();
  query::node::update_node_from_sync(
    node.id.clone(),
    key_id.clone(),
    encrypted_data("blob"),
    "oid-1",
    None,
  )
  .await
  .unwrap();

  // Archiving the provider keeps the sources (the guard still
  // names the archived holder).
  let archived =
    fp::delete_filesystem_provider(provider.id.0.clone())
      .await
      .unwrap();
  assert!(archived.archived.is_some());
  let (_, _, holder_archived) =
    fs_source::source_provider(&fs_a.id).await.unwrap().unwrap();
  assert!(holder_archived);
  assert_eq!(
    fs_source::list_provider_sources(&provider.id)
      .await
      .unwrap()
      .len(),
    2
  );
  assert_eq!(
    fp::list_archived_filesystem_providers(&[], Page::ALL)
      .await
      .unwrap()
      .len(),
    1
  );

  // Restore resumes with the sources intact.
  let restored = fp::restore_filesystem_provider(provider.id.clone())
    .await
    .unwrap();
  assert!(restored.archived.is_none());
  assert_eq!(
    fs_source::list_provider_sources(&provider.id)
      .await
      .unwrap()
      .len(),
    2
  );

  // Purge releases the sources and clears the synced markers.
  fp::delete_filesystem_provider(provider.id.0.clone())
    .await
    .unwrap();
  fp::delete_filesystem_provider(provider.id.0.clone())
    .await
    .unwrap();
  assert!(
    fs_source::source_provider(&fs_a.id)
      .await
      .unwrap()
      .is_none()
  );
  assert!(
    query::filesystem::get_filesystem(fs_a.id.0.clone())
      .await
      .unwrap()
      .provider
      .is_none()
  );
  let node = query::node::get_node(&node.id.0).await.unwrap();
  assert!(node.synced_oid.is_none());

  // Cleanup: the filesystems go first (their nodes pin the key).
  for fs in [fs_a.id, fs_b.id] {
    query::filesystem::delete_filesystem(fs.clone())
      .await
      .unwrap();
    query::filesystem::delete_filesystem(fs).await.unwrap();
  }
  query::encryption_key::delete_encryption_key(key_id.0.clone())
    .await
    .unwrap();
  query::encryption_key::delete_encryption_key(key_id.0)
    .await
    .unwrap();
}

/// Converting a hand-managed filesystem to a provider source
/// archives its local nodes (the reconciler frees anything not in
/// git). Purging those nodes from the archive must stay possible
/// while the filesystem is managed — the not-managed guard only
/// locks the active tree. Restores and first-stage deletes stay
/// blocked: they mutate the synced tree.
async fn managed_archive_purge_suite() {
  use cicada_client::{
    api::write::{
      BatchDeleteNodes, CreateFilesystem, CreateNode, DeleteNode,
      RestoreNode,
    },
    entities::node::{NodeId, NodeKind},
  };
  use mogh_resolver::Resolve as _;

  use crate::api::write::WriteArgs;
  use crate::db::query::filesystem::SourceChange;
  use crate::db::query::filesystem_provider as fp;
  use crate::db::query::filesystem_source as fs_source;
  use crate::db::sql::new_id;

  let args = WriteArgs {
    client: user_client("managed-archive-admin", true, Vec::new())
      .await,
    api_key: None,
    token: None,
  };

  let fs = query::filesystem::create_filesystem(CreateFilesystem {
    name: String::from("managed-archive-fs"),
    checkpointing: None,
    interpolation: None,
    encryption_key: None,
    provider: None,
    repo: None,
    git_ref: None,
    subpath: None,
  })
  .await
  .unwrap();

  // Local nodes from before the conversion: a folder holding a
  // file, plus two loose files.
  let create = |parent: u64, name: &str, kind: NodeKind| {
    query::node::create_node(query::node::CreateNodeQuery {
      filesystem: fs.id.clone(),
      parent,
      name: String::from(name),
      kind,
      perm: None,
      checkpointing: None,
      interpolation: None,
    })
  };
  let folder = create(1, "local", NodeKind::Folder).await.unwrap();
  let file = create(folder.inode, "config.txt", NodeKind::File)
    .await
    .unwrap();
  let stray = create(1, "stray.txt", NodeKind::File).await.unwrap();
  let stray2 = create(1, "stray2.txt", NodeKind::File).await.unwrap();

  // The conversion's reconcile archives them (query layer, as the
  // reconciler writes underneath the guard).
  query::node::delete_node(NodeId(folder.id.0.clone()), None)
    .await
    .unwrap();
  query::node::delete_node(NodeId(stray.id.0.clone()), None)
    .await
    .unwrap();
  query::node::delete_node(NodeId(stray2.id.0.clone()), None)
    .await
    .unwrap();

  // Convert to a provider source: the filesystem is now managed.
  let provider = fp::create_filesystem_provider(
    fp::CreateFilesystemProviderQuery {
      id: new_id(),
      name: String::from("managed-archive-host"),
      kind: cicada_client::entities::filesystem_provider::FilesystemProviderKind::Git,
      endpoint: String::from("https://example.com"),
      poll_interval_secs: 300,
      token_path: None,
      encryption_key: None,
      credential: None,
    },
  )
  .await
  .unwrap();
  query::filesystem::update_filesystem(
    &cicada_client::api::write::UpdateFilesystem {
      id: fs.id.clone(),
      name: None,
      checkpointing: None,
      interpolation: None,
      encryption_key: None,
      provider: None,
      repo: None,
      git_ref: None,
      subpath: None,
      clear_source: None,
    },
    SourceChange::Set(fs_source::Source {
      filesystem: fs.id.clone(),
      provider: provider.id.clone(),
      repo: String::from("org/managed"),
      git_ref: None,
      subpath: String::new(),
      synced_commit: None,
    }),
  )
  .await
  .unwrap();

  // Active-tree mutations are locked.
  let err = CreateNode {
    filesystem: fs.id.clone(),
    parent: 1,
    name: String::from("new-folder"),
    perm: None,
    kind: NodeKind::Folder,
    checkpointing: None,
    interpolation: None,
    data: None,
    checkpoint: None,
    checkpoint_name: None,
    checkpoint_description: None,
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&args)
  .await
  .unwrap_err();
  assert!(
    format!("{err:?}").contains("sourced from filesystem provider"),
    "{err:?}"
  );

  // A restore would push a node back into the synced tree: blocked,
  // single and batch.
  let err = RestoreNode {
    id: NodeId(stray.id.0.clone()),
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&args)
  .await
  .unwrap_err();
  assert!(
    format!("{err:?}").contains("sourced from filesystem provider"),
    "{err:?}"
  );
  let err = cicada_client::api::write::BatchRestoreNodes {
    ids: vec![NodeId(stray.id.0.clone())],
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&args)
  .await
  .unwrap_err();
  assert!(
    format!("{err:?}").contains("sourced from filesystem provider"),
    "{err:?}"
  );

  // Purging the archived subtree never touches the synced tree:
  // it must work on the managed filesystem.
  let deleted = DeleteNode {
    id: NodeId(folder.id.0.clone()),
    move_children: None,
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&args)
  .await
  .unwrap();
  assert_eq!(deleted.len(), 2);
  assert!(query::node::get_node(&folder.id.0).await.is_err());
  assert!(query::node::get_node(&file.id.0).await.is_err());

  // Batch purge of archived nodes works the same way.
  let deleted = BatchDeleteNodes {
    ids: vec![
      NodeId(stray.id.0.clone()),
      NodeId(stray2.id.0.clone()),
    ],
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&args)
  .await
  .unwrap();
  assert_eq!(deleted.len(), 2);

  // A first-stage delete (archiving an active node) still counts
  // as a tree mutation: blocked, single and batch.
  let active = create(1, "active.txt", NodeKind::File).await.unwrap();
  let err = DeleteNode {
    id: NodeId(active.id.0.clone()),
    move_children: None,
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&args)
  .await
  .unwrap_err();
  assert!(
    format!("{err:?}").contains("sourced from filesystem provider"),
    "{err:?}"
  );
  let err = BatchDeleteNodes {
    ids: vec![NodeId(active.id.0.clone())],
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&args)
  .await
  .unwrap_err();
  assert!(
    format!("{err:?}").contains("sourced from filesystem provider"),
    "{err:?}"
  );

  // Cleanup: purge the provider (releases the source), then the
  // filesystem.
  fp::delete_filesystem_provider(provider.id.0.clone())
    .await
    .unwrap();
  fp::delete_filesystem_provider(provider.id.0.clone())
    .await
    .unwrap();
  query::filesystem::delete_filesystem(fs.id.clone())
    .await
    .unwrap();
  query::filesystem::delete_filesystem(fs.id).await.unwrap();
}

/// The batch restore APIs: per-id restores under the batch
/// permission conventions, and overlap tolerance for node
/// subtrees (a child restored along with its folder is skipped
/// when its own id comes up).
async fn batch_restore_suite() {
  use cicada_client::{
    api::write::{
      BatchRestoreEnvironments, BatchRestoreFilesystems,
      BatchRestoreNodes, CreateEnvironment, CreateFilesystem,
    },
    entities::node::{NodeId, NodeKind},
  };
  use mogh_resolver::Resolve as _;

  use crate::api::write::WriteArgs;

  let admin_args = WriteArgs {
    client: user_client("batch-restore-admin", true, Vec::new())
      .await,
    api_key: None,
    token: None,
  };
  let user_args = WriteArgs {
    client: user_client("batch-restore-user", false, Vec::new())
      .await,
    api_key: None,
    token: None,
  };

  let fs = query::filesystem::create_filesystem(CreateFilesystem {
    name: String::from("batch-restore-fs"),
    checkpointing: None,
    interpolation: None,
    encryption_key: None,
    provider: None,
    repo: None,
    git_ref: None,
    subpath: None,
  })
  .await
  .unwrap();
  let create = |parent: u64, name: &str, kind: NodeKind| {
    query::node::create_node(query::node::CreateNodeQuery {
      filesystem: fs.id.clone(),
      parent,
      name: String::from(name),
      kind,
      perm: None,
      checkpointing: None,
      interpolation: None,
    })
  };
  let folder = create(1, "folder", NodeKind::Folder).await.unwrap();
  let file = create(folder.inode, "file.txt", NodeKind::File)
    .await
    .unwrap();
  let stray = create(1, "stray.txt", NodeKind::File).await.unwrap();
  query::node::delete_node(NodeId(folder.id.0.clone()), None)
    .await
    .unwrap();
  query::node::delete_node(NodeId(stray.id.0.clone()), None)
    .await
    .unwrap();

  // The unified archive listing: one request, sorted most
  // recently archived first, per-kind permissions intact.
  {
    use cicada_client::api::read::{ArchiveItem, ListArchive};

    use crate::api::ReadArgs;

    let read = |client: crate::auth::middleware::Client| async {
      ListArchive {}
        .resolve(&ReadArgs {
          client,
          token: None,
        })
        .await
        .unwrap()
    };
    let items = read(admin_args.client.clone()).await;
    // The archived folder is a subtree root; the file inside it
    // is a descendant, not its own row. The owning filesystem's
    // name resolves server side.
    let root = items
      .iter()
      .find_map(|item| match item {
        ArchiveItem::Node(node) if node.node.id.0 == folder.id.0 => {
          Some(node)
        }
        _ => None,
      })
      .expect("archived folder listed");
    assert_eq!(root.filesystem_name, "batch-restore-fs");
    assert!(items.iter().all(|item| !matches!(
      item,
      ArchiveItem::Node(node) if node.node.id.0 == file.id.0
    )));
    let stamps = items
      .iter()
      .map(crate::api::read::archive::archived)
      .collect::<Vec<_>>();
    assert!(stamps.windows(2).all(|pair| pair[0] >= pair[1]));
    // A non-admin without policies sees none of these nodes.
    let items = read(user_args.client.clone()).await;
    assert!(items.iter().all(|item| !matches!(
      item,
      ArchiveItem::Node(node) if node.node.filesystem.0 == fs.id.0
    )));
    // Devices are rejected outright, like Search / GetCounts.
    let device = crate::auth::middleware::Client::Device(
      query::device::create_device(
        cicada_client::api::write::CreateDevice {
          name: String::from("batch-restore-device"),
          public_key: String::from("batch-restore-device-pk"),
          enabled: true,
          groups: Vec::new(),
        },
      )
      .await
      .unwrap(),
    );
    let err = ListArchive {}
      .resolve(&ReadArgs {
        client: device,
        token: None,
      })
      .await
      .unwrap_err();
    assert_eq!(err.status, axum::http::StatusCode::FORBIDDEN);
  }

  // Overlapping selection: the file comes back with its folder's
  // subtree and its own id is then skipped, not an error.
  let restored = BatchRestoreNodes {
    ids: vec![
      NodeId(folder.id.0.clone()),
      NodeId(file.id.0.clone()),
      NodeId(stray.id.0.clone()),
    ],
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&admin_args)
  .await
  .unwrap();
  assert_eq!(restored.len(), 3);
  for id in [&folder.id.0, &file.id.0, &stray.id.0] {
    assert!(
      query::node::get_node(id).await.unwrap().archived.is_none()
    );
  }

  // Filesystems: a non-admin's unauthorized ids are filtered out
  // (no restore, no error); the admin restores.
  query::filesystem::delete_filesystem(fs.id.clone())
    .await
    .unwrap();
  let restored = BatchRestoreFilesystems {
    ids: vec![fs.id.clone()],
  }
  .resolve(&user_args)
  .await
  .unwrap();
  assert!(restored.is_empty());
  let restored = BatchRestoreFilesystems {
    ids: vec![fs.id.clone()],
  }
  .resolve(&admin_args)
  .await
  .unwrap();
  assert_eq!(restored.len(), 1);
  assert!(restored[0].archived.is_none());

  // Environments: admin only.
  let env =
    query::environment::create_environment(CreateEnvironment {
      name: String::from("batch-restore-env"),
      description: String::new(),
      encryption_key: None,
    })
    .await
    .unwrap();
  query::environment::delete_environment(env.id.clone())
    .await
    .unwrap();
  BatchRestoreEnvironments {
    ids: vec![env.id.clone()],
  }
  .resolve(&user_args)
  .await
  .unwrap_err();
  let restored = BatchRestoreEnvironments {
    ids: vec![env.id.clone()],
  }
  .resolve(&admin_args)
  .await
  .unwrap();
  assert_eq!(restored.len(), 1);
  assert!(restored[0].archived.is_none());

  // Cleanup.
  query::environment::delete_environment(env.id.clone())
    .await
    .unwrap();
  query::environment::delete_environment(env.id)
    .await
    .unwrap();
  query::filesystem::delete_filesystem(fs.id.clone())
    .await
    .unwrap();
  query::filesystem::delete_filesystem(fs.id).await.unwrap();
}

async fn inode_allocation_suite() {
  use cicada_client::api::write::CreateFilesystem;
  use cicada_client::entities::node::NodeKind;

  let fs = query::filesystem::create_filesystem(CreateFilesystem {
    name: String::from("inode-fs"),
    checkpointing: None,
    interpolation: None,
    encryption_key: None,
    provider: None,
    repo: None,
    git_ref: None,
    subpath: None,
  })
  .await
  .unwrap();

  let created = futures_util::future::join_all((0..24).map(|i| {
    let filesystem = fs.id.clone();
    async move {
      query::node::create_node(query::node::CreateNodeQuery {
        filesystem,
        parent: 1,
        name: format!("inode-{i}"),
        kind: NodeKind::File,
        perm: None,
        checkpointing: None,
        interpolation: None,
      })
      .await
      .unwrap()
    }
  }))
  .await;
  let inodes = created
    .iter()
    .map(|node| node.inode)
    .collect::<std::collections::HashSet<_>>();
  assert_eq!(inodes.len(), 24, "all inodes distinct");
  assert!(inodes.iter().all(|inode| *inode >= 2));

  // Purge (archive + delete) the highest inode: it stays allocated.
  let highest = created.iter().max_by_key(|node| node.inode).unwrap();
  query::node::delete_node(highest.id.clone(), None)
    .await
    .unwrap();
  query::node::delete_node(highest.id.clone(), None)
    .await
    .unwrap();
  let next = query::node::create_node(query::node::CreateNodeQuery {
    filesystem: fs.id.clone(),
    parent: 1,
    name: String::from("inode-after-purge"),
    kind: NodeKind::File,
    perm: None,
    checkpointing: None,
    interpolation: None,
  })
  .await
  .unwrap();
  assert!(
    next.inode > highest.inode,
    "purged inode must not be reused"
  );

  // Purge the filesystem so later suites see an unchanged db.
  query::filesystem::delete_filesystem(fs.id.clone())
    .await
    .unwrap();
  query::filesystem::delete_filesystem(fs.id).await.unwrap();
}

/// The filesystem-wide key model: pinning a keyless filesystem,
/// the derived `unrotated_nodes` count, and the rotation-remainder
/// listing (archived nodes included).
async fn filesystem_key_rotation_suite(
  encryption_key: &cicada_client::entities::encryption_key::EncryptionKeyRecord,
) {
  use cicada_client::api::write::CreateFilesystem;
  use query::encryption_key as ek;

  let other =
    ek::create_encryption_key(ek::CreateEncryptionKeyQuery {
      name: String::from("rotation-other-key"),
      kind:
        cicada_client::entities::encryption_key::EncryptionKeyKind::Disk,
      key: None,
      path: Some(String::from("/var/lib/cicada/rotation-other-key")),
      provider: None,
      key_id: None,
      verification: String::from("verification"),
      verification_encrypted: String::from("verification-encrypted"),
      verification_nonce: String::from("verification-nonce"),
      default: false,
    })
    .await
    .unwrap();

  // A keyless filesystem pins the first key offered, and only the
  // first: pinning is create-if-absent, not an update.
  let fs = query::filesystem::create_filesystem(CreateFilesystem {
    name: String::from("rotation-fs"),
    checkpointing: None,
    interpolation: None,
    encryption_key: None,
    provider: None,
    repo: None,
    git_ref: None,
    subpath: None,
  })
  .await
  .unwrap();
  assert!(fs.encryption_key.is_none());
  query::filesystem::pin_encryption_key(&fs.id, &encryption_key.id)
    .await
    .unwrap();
  query::filesystem::pin_encryption_key(&fs.id, &other.id)
    .await
    .unwrap();
  let fs = query::filesystem::get_filesystem(fs.id.0.clone())
    .await
    .unwrap();
  assert_eq!(
    fs.encryption_key.as_ref().map(|key| key.0.as_str()),
    Some(encryption_key.id.0.as_str())
  );
  assert_eq!(fs.unrotated_nodes, 0);

  // Data under the filesystem key is healthy; data under another
  // key counts as unrotated. Folders / empty files never count.
  let on_key =
    query::node::create_node(query::node::CreateNodeQuery {
      filesystem: fs.id.clone(),
      parent: 1,
      name: String::from("on-key.txt"),
      kind: NodeKind::File,
      perm: None,
      checkpointing: None,
      interpolation: None,
    })
    .await
    .unwrap();
  query::node::update_node_data(
    on_key.id.clone(),
    encryption_key.id.clone(),
    encrypted_data("rotation-on-key"),
  )
  .await
  .unwrap();
  let stray =
    query::node::create_node(query::node::CreateNodeQuery {
      filesystem: fs.id.clone(),
      parent: 1,
      name: String::from("stray.txt"),
      kind: NodeKind::File,
      perm: None,
      checkpointing: None,
      interpolation: None,
    })
    .await
    .unwrap();
  query::node::update_node_data(
    stray.id.clone(),
    other.id.clone(),
    encrypted_data("rotation-stray"),
  )
  .await
  .unwrap();
  query::node::create_node(query::node::CreateNodeQuery {
    filesystem: fs.id.clone(),
    parent: 1,
    name: String::from("empty-folder"),
    kind: NodeKind::Folder,
    perm: None,
    checkpointing: None,
    interpolation: None,
  })
  .await
  .unwrap();

  let fs = query::filesystem::get_filesystem(fs.id.0.clone())
    .await
    .unwrap();
  assert_eq!(fs.unrotated_nodes, 1);
  let remainder =
    query::node::list_unrotated_nodes(&fs.id, &encryption_key.id)
      .await
      .unwrap();
  assert_eq!(remainder.len(), 1);
  assert_eq!(remainder[0].id.0, stray.id.0);

  // Archived nodes still count (and still list): nothing may keep
  // pinning the old key invisibly.
  query::node::delete_node(NodeId(stray.id.0.clone()), None)
    .await
    .unwrap();
  let fs = query::filesystem::get_filesystem(fs.id.0.clone())
    .await
    .unwrap();
  assert_eq!(fs.unrotated_nodes, 1);
  let remainder =
    query::node::list_unrotated_nodes(&fs.id, &encryption_key.id)
      .await
      .unwrap();
  assert_eq!(remainder.len(), 1);

  // Moving the straggler onto the filesystem key clears the flag.
  query::node::update_node_data(
    remainder[0].id.clone(),
    encryption_key.id.clone(),
    encrypted_data("rotation-stray-rotated"),
  )
  .await
  .unwrap();
  let fs = query::filesystem::get_filesystem(fs.id.0.clone())
    .await
    .unwrap();
  assert_eq!(fs.unrotated_nodes, 0);
  assert!(
    query::node::list_unrotated_nodes(&fs.id, &encryption_key.id)
      .await
      .unwrap()
      .is_empty()
  );

  // Leave the archive empty for the suites that follow.
  query::node::restore_node(NodeId(stray.id.0.clone()))
    .await
    .unwrap();
}

async fn archive_suite() {
  use cicada_client::api::write::CreateFilesystem;

  let create_node = |filesystem, parent, name: &str, kind| {
    query::node::create_node(query::node::CreateNodeQuery {
      filesystem,
      parent,
      name: name.to_string(),
      kind,
      perm: None,
      checkpointing: None,
      interpolation: None,
    })
  };

  let fs = query::filesystem::create_filesystem(CreateFilesystem {
    name: String::from("archival"),
    checkpointing: None,
    interpolation: None,
    encryption_key: None,
    provider: None,
    repo: None,
    git_ref: None,
    subpath: None,
  })
  .await
  .unwrap();

  let docs = create_node(fs.id.clone(), 1, "docs", NodeKind::Folder)
    .await
    .unwrap();
  let notes = create_node(
    fs.id.clone(),
    docs.inode,
    "notes.txt",
    NodeKind::File,
  )
  .await
  .unwrap();
  let root_file =
    create_node(fs.id.clone(), 1, "root.txt", NodeKind::File)
      .await
      .unwrap();

  // Archiving a folder takes its subtree along, hiding it from
  // listings and path walks
  let archived =
    query::node::delete_node(NodeId(docs.id.0.clone()), None)
      .await
      .unwrap();
  assert_eq!(archived.len(), 2);
  let children = query::node::list_child_nodes(
    fs.id.clone(),
    1,
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(
    children.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(),
    vec!["root.txt"],
  );
  query::node::find_node_with_path(
    cicada_client::api::read::FindNodeWithPath {
      filesystem: fs.id.clone(),
      path: std::path::PathBuf::from("/docs/notes.txt"),
      interpolated: false,
      environments: Vec::new(),
    },
  )
  .await
  .expect_err("archived nodes should not resolve by path");
  let roots = query::node::list_archived_nodes(
    Some(vec![fs.id.clone()]),
    &[],
    Page::ALL,
  )
  .await
  .unwrap();
  assert_eq!(roots.len(), 1);
  assert_eq!(roots[0].node.id.0, docs.id.0);
  assert_eq!(roots[0].folders, 0);
  assert_eq!(roots[0].files, 1);

  // The name is free again for a new active folder...
  create_node(fs.id.clone(), 1, "docs", NodeKind::Folder)
    .await
    .unwrap();
  // ...so the restored folder gets the ` (restored)` suffix, with
  // its subtree intact under the new name
  let restored = query::node::restore_node(NodeId(docs.id.0.clone()))
    .await
    .unwrap();
  assert_eq!(restored.len(), 2);
  assert!(restored.iter().all(|n| n.archived.is_none()));
  let restored_root =
    restored.iter().find(|n| n.id.0 == docs.id.0).unwrap();
  assert_eq!(restored_root.name, "docs (restored)");
  let by_path = query::node::find_node_with_path(
    cicada_client::api::read::FindNodeWithPath {
      filesystem: fs.id.clone(),
      path: std::path::PathBuf::from("/docs (restored)/notes.txt"),
      interpolated: false,
      environments: Vec::new(),
    },
  )
  .await
  .unwrap();
  assert_eq!(by_path.id.0, notes.id.0);

  // For files the ` (restored)` marker goes before the extension
  query::node::delete_node(NodeId(root_file.id.0.clone()), None)
    .await
    .unwrap();
  create_node(fs.id.clone(), 1, "root.txt", NodeKind::File)
    .await
    .unwrap();
  let restored =
    query::node::restore_node(NodeId(root_file.id.0.clone()))
      .await
      .unwrap();
  assert_eq!(restored.len(), 1);
  assert_eq!(restored[0].name, "root (restored).txt");
  assert_eq!(restored[0].parent, 1);

  // A node archived on its own merges into the archive entry of a
  // folder archived later; restoring just the node reparents it to
  // the filesystem root (its parent is not active)
  let sub = create_node(fs.id.clone(), 1, "sub", NodeKind::Folder)
    .await
    .unwrap();
  let inner = create_node(
    fs.id.clone(),
    sub.inode,
    "inner.txt",
    NodeKind::File,
  )
  .await
  .unwrap();
  query::node::delete_node(NodeId(inner.id.0.clone()), None)
    .await
    .unwrap();
  let archived =
    query::node::delete_node(NodeId(sub.id.0.clone()), None)
      .await
      .unwrap();
  assert_eq!(archived.len(), 2, "re-stamps the archived file");
  let roots = query::node::list_archived_nodes(
    Some(vec![fs.id.clone()]),
    &[],
    Page::ALL,
  )
  .await
  .unwrap();
  assert_eq!(roots.len(), 1);
  assert_eq!(roots[0].node.id.0, sub.id.0);
  assert_eq!(roots[0].folders, 0);
  assert_eq!(roots[0].files, 1);
  let restored =
    query::node::restore_node(NodeId(inner.id.0.clone()))
      .await
      .unwrap();
  assert_eq!(restored.len(), 1);
  assert_eq!(restored[0].parent, 1, "restored to filesystem root");
  // Restoring the folder does not touch the already restored file
  let restored = query::node::restore_node(NodeId(sub.id.0.clone()))
    .await
    .unwrap();
  assert_eq!(restored.len(), 1);

  // Batch delete: first call archives, second call purges
  let ids =
    vec![NodeId(sub.id.0.clone()), NodeId(inner.id.0.clone())];
  let affected =
    query::node::batch_delete_nodes(ids.clone()).await.unwrap();
  assert_eq!(affected.len(), 2);
  assert!(affected.iter().all(|n| n.archived.is_some()));
  let affected = query::node::batch_delete_nodes(ids).await.unwrap();
  assert_eq!(affected.len(), 2);
  query::node::get_node(&sub.id.0)
    .await
    .expect_err("purged node should be gone");

  // ==== SECRETS ====

  let archive_env = environment("archive-env").await;
  let unrelated_env = environment("unrelated-env").await;
  let secret =
    query::secret::create_secret(query::secret::CreateSecretQuery {
      name: String::from("api-key"),
      environment: archive_env.clone(),
      description: String::new(),
    })
    .await
    .unwrap();
  let archived_secret =
    query::secret::delete_secret(secret.id.0.clone())
      .await
      .unwrap();
  assert!(archived_secret.archived.is_some());
  assert!(
    query::secret::list_secrets(
      std::slice::from_ref(&archive_env),
      &[],
      Page::ALL,
      Default::default()
    )
    .await
    .unwrap()
    .is_empty()
  );
  query::secret::find_secret(&cicada_client::api::read::FindSecret {
    name: String::from("api-key"),
    environment: String::from("archive-env"),
  })
  .await
  .expect_err("archived secrets should not be findable");
  assert_eq!(
    query::secret::list_archived_secrets(None, &[], Page::ALL)
      .await
      .unwrap()
      .len(),
    1,
  );
  assert!(
    query::secret::list_archived_secrets(
      Some(vec![crate::db::sql::id_uuid(&unrelated_env).unwrap()]),
      &[],
      Page::ALL,
    )
    .await
    .unwrap()
    .is_empty()
  );

  // The (name, environment) is free again, so restore renames
  query::secret::create_secret(query::secret::CreateSecretQuery {
    name: String::from("api-key"),
    environment: archive_env.clone(),
    description: String::new(),
  })
  .await
  .unwrap();
  let restored_secret =
    query::secret::restore_secret(secret.id.clone())
      .await
      .unwrap();
  assert_eq!(restored_secret.name, "api-key (restored)");
  assert!(restored_secret.archived.is_none());
  query::secret::restore_secret(secret.id.clone())
    .await
    .expect_err("restoring an active secret should fail");

  // ==== ENCRYPTION KEYS ====

  let create_key = |name: &str| {
    query::encryption_key::create_encryption_key(
      query::encryption_key::CreateEncryptionKeyQuery {
        name: String::from(name),
        kind: cicada_client::entities::encryption_key::EncryptionKeyKind::Memory,
        key: None,
        path: None,
        provider: None,
        key_id: None,
        verification: String::from("verification"),
        verification_encrypted: String::from("verification-encrypted"),
        verification_nonce: String::from("verification-nonce"),
      default: false,
      },
    )
  };

  let key = create_key("archive-key").await.unwrap();
  assert!(
    !query::encryption_key::encryption_key_in_use(&key.id)
      .await
      .unwrap()
  );
  let archived_key =
    query::encryption_key::delete_encryption_key(key.id.0.clone())
      .await
      .unwrap();
  assert!(archived_key.archived.is_some());
  assert!(
    query::encryption_key::list_all_encryption_keys(
      &[],
      Page::ALL,
      Default::default(),
      None
    )
    .await
    .unwrap()
    .iter()
    .all(|k| k.id.0 != key.id.0)
  );
  assert_eq!(
    query::encryption_key::list_archived_encryption_keys(
      &[],
      Page::ALL
    )
    .await
    .unwrap()
    .len(),
    1,
  );

  // The name is free again, so restore renames
  create_key("archive-key").await.unwrap();
  let restored_key =
    query::encryption_key::restore_encryption_key(key.id.clone())
      .await
      .unwrap();
  assert_eq!(restored_key.name, "archive-key (restored)");
  assert!(restored_key.archived.is_none());
  query::encryption_key::restore_encryption_key(key.id.clone())
    .await
    .expect_err("restoring an active encryption key should fail");

  // A second delete of an archived key purges it for real
  query::encryption_key::delete_encryption_key(key.id.0.clone())
    .await
    .unwrap();
  query::encryption_key::delete_encryption_key(key.id.0.clone())
    .await
    .unwrap();
  query::encryption_key::get_encryption_key(&key.id.0)
    .await
    .expect_err("purged encryption key should be gone");

  // ==== FILESYSTEMS ====

  // Leave an archived subtree on the filesystem to check archived
  // node listings track the filesystem's state.
  query::node::delete_node(NodeId(docs.id.0.clone()), None)
    .await
    .unwrap();

  let archived_fs =
    query::filesystem::delete_filesystem(fs.id.clone())
      .await
      .unwrap();
  assert!(archived_fs.archived.is_some());
  assert!(
    !query::filesystem::list_all_filesystems(
      &[],
      Page::ALL,
      Default::default(),
      None
    )
    .await
    .unwrap()
    .iter()
    .any(|f| f.id.0 == fs.id.0)
  );
  query::filesystem::get_filesystem(String::from("archival"))
    .await
    .expect_err("archived filesystems should not resolve by name");
  let archived_entry = query::filesystem::list_archived_filesystems(
    None,
    &[],
    Page::ALL,
  )
  .await
  .unwrap()
  .into_iter()
  .find(|f| f.filesystem.id.0 == fs.id.0)
  .expect("archived filesystem should be listed");
  // Counts cover all nodes on the filesystem, archived or not:
  // "docs (restored)" + new "docs" folders, and notes.txt,
  // root.txt, "root (restored).txt" files.
  assert_eq!(archived_entry.folders, 2);
  assert_eq!(archived_entry.files, 3);
  // Nodes on an archived filesystem leave the node archive (the
  // filesystem itself is the archive entry)
  assert!(
    query::node::list_archived_nodes(None, &[], Page::ALL)
      .await
      .unwrap()
      .is_empty()
  );

  // The name is free again, so restore renames
  let fs_new =
    query::filesystem::create_filesystem(CreateFilesystem {
      name: String::from("archival"),
      checkpointing: None,
      interpolation: None,
      encryption_key: None,
      provider: None,
      repo: None,
      git_ref: None,
      subpath: None,
    })
    .await
    .unwrap();
  let restored_fs =
    query::filesystem::restore_filesystem(fs.id.clone())
      .await
      .unwrap();
  assert_eq!(restored_fs.name, "archival (restored)");
  assert!(restored_fs.archived.is_none());
  // Its archived nodes are back in the node archive
  assert_eq!(
    query::node::list_archived_nodes(None, &[], Page::ALL)
      .await
      .unwrap()
      .len(),
    1,
  );

  // Purging a filesystem (delete twice) cascades all its nodes,
  // archived ones included
  query::filesystem::delete_filesystem(fs.id.clone())
    .await
    .unwrap();
  query::filesystem::delete_filesystem(fs.id.clone())
    .await
    .unwrap();
  let left: i64 = sqlx::query_scalar(
    "SELECT COUNT(*) FROM nodes WHERE filesystem = $1",
  )
  .bind(crate::db::sql::id_uuid(&fs.id).unwrap())
  .fetch_one(crate::db::pool())
  .await
  .unwrap();
  assert_eq!(left, 0);

  // Batch delete: first call archives, second call purges
  let batch = query::filesystem::batch_delete_filesystems(vec![
    fs_new.id.clone(),
  ])
  .await
  .unwrap();
  assert!(batch[0].archived.is_some());
  query::filesystem::batch_delete_filesystems(vec![
    fs_new.id.clone(),
  ])
  .await
  .unwrap();
  assert!(
    query::filesystem::list_archived_filesystems(
      None,
      &[],
      Page::ALL
    )
    .await
    .unwrap()
    .is_empty()
  );

  // Clean up the archived secrets for later suites
  query::secret::batch_delete_secrets(vec![secret.id.clone()])
    .await
    .unwrap();
  query::secret::batch_delete_secrets(vec![secret.id.clone()])
    .await
    .unwrap();
}

/// Environments: name uniqueness among the living, the
/// archive-before-delete cycle (archived rows stop resolving by
/// name and hide their secrets), restore renaming, the purge
/// cascade onto secrets, and the derived unrotated_secrets count.
async fn environments_suite(
  encryption_key: &cicada_client::entities::encryption_key::EncryptionKeyRecord,
) {
  use cicada_client::api::write::UpdateEnvironment;

  let env =
    query::environment::create_environment(CreateEnvironment {
      name: String::from("env-suite"),
      description: String::from("environment suite"),
      encryption_key: None,
    })
    .await
    .unwrap();
  let duplicate =
    query::environment::create_environment(CreateEnvironment {
      name: String::from("env-suite"),
      description: String::new(),
      encryption_key: None,
    })
    .await
    .expect_err("duplicate active environment name should fail");
  // The dispatcher maps unique violations to 409 CONFLICT.
  assert_eq!(
    crate::db::sql::conflict_on_unique_violation(duplicate).status,
    mogh_error::StatusCode::CONFLICT
  );
  // Unrelated errors pass through unchanged.
  let unrelated = query::environment::get_environment(
    "env_01K3W3PBM6XVN9V9NKFPYVJH5H",
  )
  .await
  .expect_err("missing environment should fail");
  assert_eq!(
    crate::db::sql::conflict_on_unique_violation(unrelated).status,
    mogh_error::StatusCode::NOT_FOUND
  );

  // A secret holding data under a key the environment does not
  // carry counts as unrotated.
  let secret =
    query::secret::create_secret(query::secret::CreateSecretQuery {
      name: String::from("env-suite-secret"),
      environment: env.id.clone(),
      description: String::new(),
    })
    .await
    .unwrap();
  query::secret::update_secret_data(
    secret.id.clone(),
    encryption_key.id.clone(),
    encrypted_data("env-suite"),
  )
  .await
  .unwrap();
  assert_eq!(
    query::environment::get_environment(&env.id.0)
      .await
      .unwrap()
      .unrotated_secrets,
    1
  );
  assert_eq!(
    query::secret::list_unrotated_secrets(
      &env.id,
      &encryption_key.id
    )
    .await
    .unwrap()
    .len(),
    0,
    "secrets already on the target key are not in the rotation set",
  );
  // Adopting the key clears the count.
  query::environment::update_environment(&UpdateEnvironment {
    id: env.id.clone(),
    name: None,
    description: None,
    encryption_key: Some(encryption_key.id.clone()),
  })
  .await
  .unwrap();
  assert_eq!(
    query::environment::get_environment(&env.id.0)
      .await
      .unwrap()
      .unrotated_secrets,
    0
  );

  // Archiving stops name resolution and hides the secrets from
  // the active listings; the rows stay for restore.
  let archived =
    query::environment::delete_environment(env.id.clone())
      .await
      .unwrap();
  assert!(archived.archived.is_some());
  assert!(
    query::environment::find_environment_by_name("env-suite")
      .await
      .unwrap()
      .is_none()
  );
  assert!(
    query::secret::list_secrets(
      &[],
      &[],
      Page::ALL,
      Default::default()
    )
    .await
    .unwrap()
    .iter()
    .all(|s| s.id.0 != secret.id.0)
  );
  let archive = query::environment::list_archived_environments(
    None,
    &[],
    Page::ALL,
  )
  .await
  .unwrap();
  assert_eq!(archive.len(), 1);
  assert_eq!(archive[0].secrets, 1);

  // An archived name never blocks a new environment; restore then
  // renames.
  let usurper =
    query::environment::create_environment(CreateEnvironment {
      name: String::from("env-suite"),
      description: String::new(),
      encryption_key: None,
    })
    .await
    .unwrap();
  let restored =
    query::environment::restore_environment(env.id.clone())
      .await
      .unwrap();
  assert_eq!(restored.name, "env-suite (restored)");
  assert!(
    query::secret::list_secrets(
      &[],
      &[],
      Page::ALL,
      Default::default()
    )
    .await
    .unwrap()
    .iter()
    .any(|s| s.id.0 == secret.id.0),
    "restoring the environment brings its secrets back",
  );

  // Purging cascades the environment's secrets.
  query::environment::delete_environment(env.id.clone())
    .await
    .unwrap();
  query::environment::delete_environment(env.id.clone())
    .await
    .unwrap();
  assert!(query::secret::get_secret(&secret.id.0).await.is_err());
  query::environment::delete_environment(usurper.id.clone())
    .await
    .unwrap();
  query::environment::delete_environment(usurper.id.clone())
    .await
    .unwrap();
}

async fn policies_suite(
  filesystem: &cicada_client::entities::filesystem::FilesystemRecord,
) {
  let base_env = environment("base").await;
  let prod_env = environment("prod").await;
  let policy = query::policy::create_policy(CreatePolicy {
    name: String::from("dev-access"),
    enabled: true,
    groups: Some(vec![String::from("devs")]),
    filesystems: Some(vec![filesystem.id.clone()]),
    environments: Some(vec![base_env.clone()]),
    filesystem_write: true,
    secret_write: true,
  })
  .await
  .unwrap();
  assert_eq!(policy.groups.len(), 1);
  assert_eq!(policy.filesystems.len(), 1);
  assert_eq!(
    policy.environments.iter().map(|e| &e.0).collect::<Vec<_>>(),
    vec![&base_env.0]
  );

  let fetched = query::policy::get_policy(String::from("dev-access"))
    .await
    .unwrap();
  assert_eq!(fetched.filesystems.len(), 1);

  // A None filesystem list leaves the join table untouched
  let updated = query::policy::update_policy(UpdatePolicy {
    id: policy.id.clone(),
    name: None,
    enabled: None,
    groups: None,
    filesystems: None,
    environments: Some(vec![base_env.clone(), prod_env.clone()]),
    filesystem_write: Some(false),
    secret_write: None,
  })
  .await
  .unwrap();
  assert!(updated.secret_write);
  assert_eq!(updated.filesystems.len(), 1);
  assert_eq!(updated.environments.len(), 2);
  assert!(!updated.filesystem_write);

  let deleted = query::policy::delete_policy(policy.id.clone())
    .await
    .unwrap();
  assert_eq!(deleted.id.0, policy.id.0);
}

async fn groups_suite() {
  // alice (admins) exists from users_suite; the dev-access
  // policy (devs) was deleted in policies_suite.
  let groups =
    query::group::list_groups(&[], Page::ALL).await.unwrap();
  let admins = groups
    .iter()
    .find(|g| g.name == "admins")
    .expect("admins group should exist");
  assert_eq!(admins.users.len(), 1);
  assert!(!groups.iter().any(|g| g.name == "devs"));
}

async fn logs_suite() {
  use cicada_client::entities::{
    ClientType,
    log::{LogOperation, LogTargetKind},
    typeid::decode_any,
  };

  use crate::db::query::log::{CreateLogQuery, LogFilters};
  use crate::db::sql::new_id;

  let alice = new_id();
  let laptop = new_id();
  let filesystem = new_id();
  let secret = new_id();

  // A read addressing no particular resource.
  query::log::create_log(CreateLogQuery {
    operation: LogOperation::Read,
    method: String::from("ListSecrets"),
    actor_type: ClientType::User,
    actor_id: alice,
    actor_name: String::from("alice"),
    target_type: None,
    target_id: None,
    target_name: None,
    target_filesystem: None,
    read_dedupe_disabled: false,
    error: None,
  })
  .await
  .unwrap();
  // A create, targeting the created secret by name.
  query::log::create_log(CreateLogQuery {
    operation: LogOperation::Create,
    method: String::from("CreateSecret"),
    actor_type: ClientType::User,
    actor_id: alice,
    actor_name: String::from("alice"),
    target_type: Some(LogTargetKind::Secret),
    target_id: None,
    target_name: Some(String::from("db-password")),
    target_filesystem: None,
    read_dedupe_disabled: false,
    error: None,
  })
  .await
  .unwrap();
  // A device read targeting a filesystem by id.
  query::log::create_log(CreateLogQuery {
    operation: LogOperation::Read,
    method: String::from("GetFilesystem"),
    actor_type: ClientType::Device,
    actor_id: laptop,
    actor_name: String::from("laptop"),
    target_type: Some(LogTargetKind::Filesystem),
    target_id: Some(filesystem),
    target_name: None,
    target_filesystem: None,
    read_dedupe_disabled: false,
    error: None,
  })
  .await
  .unwrap();
  // A failed delete targeting a secret by id.
  query::log::create_log(CreateLogQuery {
    operation: LogOperation::Delete,
    method: String::from("DeleteSecret"),
    actor_type: ClientType::User,
    actor_id: alice,
    actor_name: String::from("alice"),
    target_type: Some(LogTargetKind::Secret),
    target_id: Some(secret),
    target_name: None,
    target_filesystem: None,
    read_dedupe_disabled: false,
    error: Some(String::from("secret is in use")),
  })
  .await
  .unwrap();

  // The full list comes back newest first with round tripped
  // typeid encodings.
  let all = query::log::list_logs(
    LogFilters::default(),
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(all.len(), 4);
  assert!(all.windows(2).all(|w| w[0].created_at >= w[1].created_at));
  let delete = &all[0];
  assert_eq!(delete.method, "DeleteSecret");
  assert_eq!(delete.operation, LogOperation::Delete);
  assert_eq!(delete.actor.kind, ClientType::User);
  assert!(
    delete.actor.id.starts_with("user_"),
    "{}",
    delete.actor.id
  );
  assert_eq!(decode_any(&delete.actor.id).unwrap(), alice.as_u128());
  let target = delete.target.as_ref().unwrap();
  assert_eq!(target.kind, LogTargetKind::Secret);
  assert_eq!(
    decode_any(target.id.as_ref().unwrap()).unwrap(),
    secret.as_u128()
  );
  assert_eq!(target.name, None);
  assert_eq!(delete.error.as_deref(), Some("secret is in use"));

  let create =
    all.iter().find(|log| log.method == "CreateSecret").unwrap();
  let target = create.target.as_ref().unwrap();
  assert_eq!(target.id, None);
  assert_eq!(target.name.as_deref(), Some("db-password"));
  assert_eq!(create.error, None);
  let get_fs = all
    .iter()
    .find(|log| log.method == "GetFilesystem")
    .unwrap();
  assert!(get_fs.actor.id.starts_with("dev_"), "{}", get_fs.actor.id);
  assert!(
    get_fs
      .target
      .as_ref()
      .unwrap()
      .id
      .as_ref()
      .unwrap()
      .starts_with("fs_")
  );
  assert!(
    all
      .iter()
      .find(|log| log.method == "ListSecrets")
      .unwrap()
      .target
      .is_none()
  );

  // Each filter narrows independently; empty means no filter.
  let reads = query::log::list_logs(
    LogFilters {
      operations: vec![LogOperation::Read],
      ..Default::default()
    },
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(reads.len(), 2);
  assert!(
    reads.iter().all(|log| log.operation == LogOperation::Read)
  );
  let by_alice = query::log::list_logs(
    LogFilters {
      actors: vec![alice],
      ..Default::default()
    },
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(by_alice.len(), 3);
  let on_filesystem = query::log::list_logs(
    LogFilters {
      targets: vec![filesystem],
      ..Default::default()
    },
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(on_filesystem.len(), 1);
  assert_eq!(on_filesystem[0].method, "GetFilesystem");
  let on_secrets = query::log::list_logs(
    LogFilters {
      target_kinds: vec![LogTargetKind::Secret],
      ..Default::default()
    },
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(on_secrets.len(), 2);
  // Filters compose: alice's failed secret deletes.
  let combined = query::log::list_logs(
    LogFilters {
      operations: vec![LogOperation::Delete],
      actors: vec![alice],
      targets: vec![secret],
      target_kinds: vec![LogTargetKind::Secret],
    },
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(combined.len(), 1);
  assert_eq!(combined[0].method, "DeleteSecret");

  // Terms match method, actor name and target name, all case
  // insensitive substrings, ANDed together.
  let by_method = query::log::list_logs(
    LogFilters::default(),
    &[String::from("getfiles")],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(by_method.len(), 1);
  let by_actor_and_target = query::log::list_logs(
    LogFilters::default(),
    &[String::from("alice"), String::from("db-pass")],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(by_actor_and_target.len(), 1);
  assert_eq!(by_actor_and_target[0].method, "CreateSecret");

  // Pagination.
  let page = query::log::list_logs(
    LogFilters::default(),
    &[],
    Page { limit: 3, page: 0 },
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(page.len(), 3);
  let page = query::log::list_logs(
    LogFilters::default(),
    &[],
    Page { limit: 3, page: 1 },
    Default::default(),
  )
  .await
  .unwrap();
  assert_eq!(page.len(), 1);

  // Audit enrichment lookups tolerate missing nodes.
  assert_eq!(
    query::log::node_audit_info(new_id()).await.unwrap(),
    None
  );

  // Repeated successful reads of the same resource by the same
  // client within the dedupe window collapse into one row with an
  // incremented count; updated_at tracks the latest read while
  // created_at stays at the first.
  let node = new_id();
  let read_file =
    |actor_id, actor_name: &str, error: Option<&str>| {
      query::log::create_log(CreateLogQuery {
        operation: LogOperation::Read,
        method: String::from("ReadFile"),
        actor_type: ClientType::User,
        actor_id,
        actor_name: String::from(actor_name),
        target_type: Some(LogTargetKind::Node),
        target_id: Some(node),
        target_name: Some(String::from("notes.txt")),
        target_filesystem: Some(filesystem),
        read_dedupe_disabled: false,
        error: error.map(String::from),
      })
    };
  let first = read_file(alice, "alice", None).await.unwrap();
  assert_eq!(first.count, 1);
  let second = read_file(alice, "alice", None).await.unwrap();
  assert_eq!(second.id.0, first.id.0);
  assert_eq!(second.count, 2);
  assert_eq!(second.created_at, first.created_at);
  assert!(second.updated_at >= first.updated_at);
  // A different client reading the same file gets its own row.
  let other = read_file(laptop, "laptop", None).await.unwrap();
  assert_ne!(other.id.0, first.id.0);
  assert_eq!(other.count, 1);
  // Failed reads never dedupe: every failure gets its own row.
  let failed =
    read_file(alice, "alice", Some("denied")).await.unwrap();
  let failed_again =
    read_file(alice, "alice", Some("denied")).await.unwrap();
  assert_ne!(failed_again.id.0, failed.id.0);
  assert_eq!(failed_again.count, 1);
  // With the dedupe disabled (the audit_read_dedupe_disabled core
  // config), identical successful reads insert their own rows —
  // and never merge into an existing windowed row either.
  let no_dedupe = || {
    query::log::create_log(CreateLogQuery {
      operation: LogOperation::Read,
      method: String::from("ReadFile"),
      actor_type: ClientType::User,
      actor_id: alice,
      actor_name: String::from("alice"),
      target_type: Some(LogTargetKind::Node),
      target_id: Some(node),
      target_name: Some(String::from("notes.txt")),
      target_filesystem: Some(filesystem),
      read_dedupe_disabled: true,
      error: None,
    })
  };
  let raw = no_dedupe().await.unwrap();
  let raw_again = no_dedupe().await.unwrap();
  assert_ne!(raw.id.0, first.id.0);
  assert_ne!(raw_again.id.0, raw.id.0);
  assert_eq!(raw_again.count, 1);
  // Identical writes never dedupe either.
  let write_file = || {
    query::log::create_log(CreateLogQuery {
      operation: LogOperation::Update,
      method: String::from("UpdateNodeData"),
      actor_type: ClientType::User,
      actor_id: alice,
      actor_name: String::from("alice"),
      target_type: Some(LogTargetKind::Node),
      target_id: Some(node),
      target_name: Some(String::from("notes.txt")),
      target_filesystem: Some(filesystem),
      read_dedupe_disabled: false,
      error: None,
    })
  };
  let write = write_file().await.unwrap();
  let write_again = write_file().await.unwrap();
  assert_ne!(write_again.id.0, write.id.0);
  assert_eq!(write_again.count, 1);

  // Node rows carry their owning filesystem in target_filesystem:
  // the targets filter matches it, so filtering by a filesystem
  // surfaces node activity without satellite rows, and the target
  // surfaces the encoded filesystem id.
  let on_filesystem = query::log::list_logs(
    LogFilters {
      targets: vec![filesystem],
      ..Default::default()
    },
    &[],
    Page::ALL,
    Default::default(),
  )
  .await
  .unwrap();
  assert!(
    on_filesystem
      .iter()
      .any(|log| log.method == "GetFilesystem")
  );
  let read = on_filesystem
    .iter()
    .find(|log| log.method == "ReadFile")
    .expect("node read should match the filesystem filter");
  let fs_ref =
    read.target.as_ref().unwrap().filesystem.as_ref().unwrap();
  assert!(fs_ref.0.starts_with("fs_"), "{}", fs_ref.0);
  assert_eq!(decode_any(&fs_ref.0).unwrap(), filesystem.as_u128());

  // target_archived drives the Delete → Archive refinement in
  // api/audit: true only between the archiving delete and the
  // permanent one.
  {
    use cicada_client::api::write::CreateFilesystem;
    let fs = query::filesystem::create_filesystem(CreateFilesystem {
      name: String::from("logs-archive-fs"),
      checkpointing: None,
      interpolation: None,
      encryption_key: None,
      provider: None,
      repo: None,
      git_ref: None,
      subpath: None,
    })
    .await
    .unwrap();
    let fs_uuid =
      uuid::Uuid::from_u128(decode_any(&fs.id.0).unwrap());
    assert!(
      !query::log::target_archived(
        LogTargetKind::Filesystem,
        fs_uuid
      )
      .await
      .unwrap()
    );
    // First delete archives.
    query::filesystem::delete_filesystem(fs.id.clone())
      .await
      .unwrap();
    assert!(
      query::log::target_archived(LogTargetKind::Filesystem, fs_uuid)
        .await
        .unwrap()
    );
    // Second delete removes for real; a gone row is not archived.
    query::filesystem::delete_filesystem(fs.id).await.unwrap();
    assert!(
      !query::log::target_archived(
        LogTargetKind::Filesystem,
        fs_uuid
      )
      .await
      .unwrap()
    );
    // Kinds without an archive stage are never archived.
    assert!(
      !query::log::target_archived(LogTargetKind::User, alice)
        .await
        .unwrap()
    );
  }

  // node_audit_info carries the name, owning filesystem and the
  // folder flag that drops folder reads from the trail.
  {
    use cicada_client::api::write::CreateFilesystem;

    use crate::db::query::node::CreateNodeQuery;

    let fs = query::filesystem::create_filesystem(CreateFilesystem {
      name: String::from("logs-node-fs"),
      checkpointing: None,
      interpolation: None,
      encryption_key: None,
      provider: None,
      repo: None,
      git_ref: None,
      subpath: None,
    })
    .await
    .unwrap();
    let folder = query::node::create_node(CreateNodeQuery {
      filesystem: fs.id.clone(),
      parent: 1,
      name: String::from("docs"),
      kind: NodeKind::Folder,
      perm: None,
      checkpointing: None,
      interpolation: None,
    })
    .await
    .unwrap();
    let file = query::node::create_node(CreateNodeQuery {
      filesystem: fs.id.clone(),
      parent: folder.inode,
      name: String::from("readme.md"),
      kind: NodeKind::File,
      perm: None,
      checkpointing: None,
      interpolation: None,
    })
    .await
    .unwrap();
    let fs_uuid =
      uuid::Uuid::from_u128(decode_any(&fs.id.0).unwrap());
    let folder_uuid =
      uuid::Uuid::from_u128(decode_any(&folder.id.0).unwrap());
    let file_uuid =
      uuid::Uuid::from_u128(decode_any(&file.id.0).unwrap());
    assert_eq!(
      query::log::node_audit_info(folder_uuid).await.unwrap(),
      Some((String::from("docs"), fs_uuid, true))
    );
    assert_eq!(
      query::log::node_audit_info(file_uuid).await.unwrap(),
      Some((String::from("readme.md"), fs_uuid, false))
    );
    // Clean up: archive then purge (cascades the nodes), so later
    // suites see an unchanged db.
    query::filesystem::delete_filesystem(fs.id.clone())
      .await
      .unwrap();
    query::filesystem::delete_filesystem(fs.id).await.unwrap();
  }

  // Purge so later suites see an unchanged db.
  sqlx::query("DELETE FROM logs")
    .execute(crate::db::pool())
    .await
    .unwrap();
}

/// The `api::audit` record / enrich glue over the query layer:
/// the record-time Delete → Archive refinement, folder read
/// suppression, node locator resolution and its fallbacks, and
/// created-id attachment. `audit::record` spawns its writes, so
/// assertions poll the logs table (by suite-unique method names)
/// for the rows to land.
async fn audit_enrich_suite() {
  use cicada_client::{
    api::{
      read::{FindNode, FindNodeWithPath},
      write::CreateFilesystem,
    },
    entities::{
      filesystem::FilesystemId,
      log::{LogOperation, LogRecord, LogTargetKind},
      typeid::decode_any,
    },
  };

  use crate::{
    api::audit::{self, AuditTarget, NodeLocator},
    db::query::{log::LogFilters, node::CreateNodeQuery},
    db::sql::new_id,
  };

  /// The logs whose method matches the term, once at least
  /// `count` landed (the record task is spawned).
  async fn wait_logs(method: &str, count: usize) -> Vec<LogRecord> {
    for _ in 0..250 {
      let logs = query::log::list_logs(
        crate::db::query::log::LogFilters::default(),
        &[String::from(method)],
        Page::ALL,
        Default::default(),
      )
      .await
      .unwrap();
      if logs.len() >= count {
        return logs;
      }
      tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for {count} audit log(s) for {method}");
  }

  fn create_filesystem_body(name: &str) -> CreateFilesystem {
    CreateFilesystem {
      name: String::from(name),
      checkpointing: None,
      interpolation: None,
      encryption_key: None,
      provider: None,
      repo: None,
      git_ref: None,
      subpath: None,
    }
  }

  let client = user_client("audit-enrich-user", true, vec![]).await;

  // Which kind a delete was is only known at record time: the
  // first delete of an archivable resource leaves the row
  // archived, so the record refines to Archive; the second
  // removes it for real and the record stays Delete.
  let fs = query::filesystem::create_filesystem(
    create_filesystem_body("audit-enrich-archive-fs"),
  )
  .await
  .unwrap();
  let fs_uuid = uuid::Uuid::from_u128(decode_any(&fs.id.0).unwrap());
  let fs_target = || {
    vec![AuditTarget::id(LogTargetKind::Filesystem, &fs.id).unwrap()]
  };
  query::filesystem::delete_filesystem(fs.id.clone())
    .await
    .unwrap();
  audit::record(
    LogOperation::Delete,
    "AuditEnrichDeleteArchives",
    &client,
    fs_target(),
    None,
  );
  let logs = wait_logs("AuditEnrichDeleteArchives", 1).await;
  assert_eq!(logs[0].operation, LogOperation::Archive);
  let target = logs[0].target.as_ref().unwrap();
  assert_eq!(target.kind, LogTargetKind::Filesystem);
  assert_eq!(
    decode_any(target.id.as_ref().unwrap()).unwrap(),
    fs_uuid.as_u128()
  );
  // The surviving archived row still resolves a name snapshot.
  assert_eq!(target.name.as_deref(), Some("audit-enrich-archive-fs"));
  // A failed delete records the attempt unrefined, even though
  // the target sits archived: nothing happened to it.
  audit::record(
    LogOperation::Delete,
    "AuditEnrichDeleteFailed",
    &client,
    fs_target(),
    Some(&mogh_error::Error::msg("filesystem is busy")),
  );
  let logs = wait_logs("AuditEnrichDeleteFailed", 1).await;
  assert_eq!(logs[0].operation, LogOperation::Delete);
  assert_eq!(logs[0].error.as_deref(), Some("filesystem is busy"));
  // Deleting the already archived row removes it permanently.
  query::filesystem::delete_filesystem(fs.id.clone())
    .await
    .unwrap();
  audit::record(
    LogOperation::Delete,
    "AuditEnrichDeleteRemoves",
    &client,
    fs_target(),
    None,
  );
  let logs = wait_logs("AuditEnrichDeleteRemoves", 1).await;
  assert_eq!(logs[0].operation, LogOperation::Delete);

  // Fixtures for the node paths: a folder and a file inside it.
  let fs = query::filesystem::create_filesystem(
    create_filesystem_body("audit-enrich-node-fs"),
  )
  .await
  .unwrap();
  let fs_uuid = uuid::Uuid::from_u128(decode_any(&fs.id.0).unwrap());
  let folder = query::node::create_node(CreateNodeQuery {
    filesystem: fs.id.clone(),
    parent: 1,
    name: String::from("audit-enrich-docs"),
    kind: NodeKind::Folder,
    perm: None,
    checkpointing: None,
    interpolation: None,
  })
  .await
  .unwrap();
  let file = query::node::create_node(CreateNodeQuery {
    filesystem: fs.id.clone(),
    parent: folder.inode,
    name: String::from("audit-enrich-readme.md"),
    kind: NodeKind::File,
    perm: None,
    checkpointing: None,
    interpolation: None,
  })
  .await
  .unwrap();
  let file_uuid =
    uuid::Uuid::from_u128(decode_any(&file.id.0).unwrap());

  // Folder reads carry no file contents: enrich drops the whole
  // record (None) on both the id path and the locator path.
  assert!(
    audit::enrich(
      LogOperation::Read,
      vec![AuditTarget::id(LogTargetKind::Node, &folder.id).unwrap()],
    )
    .await
    .is_none()
  );
  assert!(
    audit::enrich(
      LogOperation::Read,
      vec![
        AuditTarget::node(NodeLocator::Path(FindNodeWithPath {
          filesystem: fs.id.clone(),
          path: "/audit-enrich-docs".into(),
          interpolated: false,
          environments: Vec::new(),
        }))
        .unwrap(),
      ],
    )
    .await
    .is_none()
  );
  // Only reads: a folder targeting write still records.
  assert!(
    audit::enrich(
      LogOperation::Update,
      vec![AuditTarget::id(LogTargetKind::Node, &folder.id).unwrap()],
    )
    .await
    .is_some()
  );
  // End to end through record: the folder read writes no row,
  // the file read writes one carrying the node's name and owning
  // filesystem (the filesystem target filter matches node rows).
  audit::record(
    LogOperation::Read,
    "AuditEnrichFolderRead",
    &client,
    vec![AuditTarget::id(LogTargetKind::Node, &folder.id).unwrap()],
    None,
  );
  audit::record(
    LogOperation::Read,
    "AuditEnrichFileRead",
    &client,
    vec![AuditTarget::id(LogTargetKind::Node, &file.id).unwrap()],
    None,
  );
  let logs = wait_logs("AuditEnrichFileRead", 1).await;
  let target = logs[0].target.as_ref().unwrap();
  assert_eq!(target.kind, LogTargetKind::Node);
  assert_eq!(target.name.as_deref(), Some("audit-enrich-readme.md"));
  assert_eq!(
    decode_any(&target.filesystem.as_ref().unwrap().0).unwrap(),
    fs_uuid.as_u128()
  );
  // Both records were spawned in order; give the folder read's
  // task time past the file read's before asserting the absence.
  tokio::time::sleep(std::time::Duration::from_millis(250)).await;
  assert!(
    query::log::list_logs(
      LogFilters::default(),
      &[String::from("AuditEnrichFolderRead")],
      Page::ALL,
      Default::default(),
    )
    .await
    .unwrap()
    .is_empty()
  );

  // A locator resolves to the node row the request addressed:
  // the record carries the individual node's id and name plus
  // the owning filesystem, not just the request parameters.
  audit::record(
    LogOperation::Read,
    "AuditEnrichLocatorFind",
    &client,
    vec![
      AuditTarget::node(NodeLocator::Find(
        FindNode::with_parent_name(
          fs.id.clone(),
          folder.inode,
          "audit-enrich-readme.md",
          false,
          Vec::new(),
        ),
      ))
      .unwrap(),
    ],
    None,
  );
  let logs = wait_logs("AuditEnrichLocatorFind", 1).await;
  let target = logs[0].target.as_ref().unwrap();
  assert_eq!(target.kind, LogTargetKind::Node);
  assert_eq!(
    decode_any(target.id.as_ref().unwrap()).unwrap(),
    file_uuid.as_u128()
  );
  assert_eq!(target.name.as_deref(), Some("audit-enrich-readme.md"));
  assert_eq!(
    decode_any(&target.filesystem.as_ref().unwrap().0).unwrap(),
    fs_uuid.as_u128()
  );

  // A failed lookup (the request itself failed the same way)
  // falls back to what the request carried instead of erroring:
  // the name / path plus the filesystem keep the attempt visible.
  let ghost_fs = FilesystemId::from_u128(new_id().as_u128());
  let ghost_uuid =
    uuid::Uuid::from_u128(decode_any(&ghost_fs.0).unwrap());
  audit::record(
    LogOperation::Read,
    "AuditEnrichLocatorGhost",
    &client,
    vec![
      AuditTarget::node(NodeLocator::Find(
        FindNode::with_parent_name(
          ghost_fs.clone(),
          1,
          "audit-enrich-ghost.txt",
          false,
          Vec::new(),
        ),
      ))
      .unwrap(),
    ],
    None,
  );
  let logs = wait_logs("AuditEnrichLocatorGhost", 1).await;
  let target = logs[0].target.as_ref().unwrap();
  assert_eq!(target.kind, LogTargetKind::Node);
  assert_eq!(target.id, None);
  assert_eq!(target.name.as_deref(), Some("audit-enrich-ghost.txt"));
  assert_eq!(
    decode_any(&target.filesystem.as_ref().unwrap().0).unwrap(),
    ghost_uuid.as_u128()
  );
  // Path locators fall back to the path string.
  audit::record(
    LogOperation::Read,
    "AuditEnrichLocatorGhostPath",
    &client,
    vec![
      AuditTarget::node(NodeLocator::Path(FindNodeWithPath {
        filesystem: ghost_fs.clone(),
        path: "/audit-enrich/ghost.env".into(),
        interpolated: false,
        environments: Vec::new(),
      }))
      .unwrap(),
    ],
    None,
  );
  let logs = wait_logs("AuditEnrichLocatorGhostPath", 1).await;
  let target = logs[0].target.as_ref().unwrap();
  assert_eq!(target.kind, LogTargetKind::Node);
  assert_eq!(target.name.as_deref(), Some("/audit-enrich/ghost.env"));
  // With not even a name to fall back on (an inode lookup), the
  // record targets the filesystem itself — and picks up its name
  // snapshot like any id referenced target.
  audit::record(
    LogOperation::Read,
    "AuditEnrichLocatorFsFallback",
    &client,
    vec![
      AuditTarget::node(NodeLocator::Find(FindNode::with_inode(
        fs.id.clone(),
        424_242,
        false,
        Vec::new(),
      )))
      .unwrap(),
    ],
    None,
  );
  let logs = wait_logs("AuditEnrichLocatorFsFallback", 1).await;
  let target = logs[0].target.as_ref().unwrap();
  assert_eq!(target.kind, LogTargetKind::Filesystem);
  assert_eq!(
    decode_any(target.id.as_ref().unwrap()).unwrap(),
    fs_uuid.as_u128()
  );
  assert_eq!(target.name.as_deref(), Some("audit-enrich-node-fs"));

  // attach_created_id links the created resource: the id lifted
  // from the create response lands on the first id-less target,
  // skipping targets that already carry one (a copy's source).
  let created = new_id();
  let mut targets = vec![
    AuditTarget::id(LogTargetKind::Node, &file.id).unwrap(),
    AuditTarget::node_name("audit-enrich-copy.md", &fs.id).unwrap(),
  ];
  audit::attach_created_id(&mut targets, created);
  audit::record(
    LogOperation::Create,
    "AuditEnrichCopyCreate",
    &client,
    targets,
    None,
  );
  let logs = wait_logs("AuditEnrichCopyCreate", 2).await;
  let copy = logs
    .iter()
    .find(|log| {
      log.target.as_ref().unwrap().name.as_deref()
        == Some("audit-enrich-copy.md")
    })
    .expect("created target should carry the request name");
  let target = copy.target.as_ref().unwrap();
  assert_eq!(
    decode_any(target.id.as_ref().unwrap()).unwrap(),
    created.as_u128()
  );
  assert_eq!(
    decode_any(&target.filesystem.as_ref().unwrap().0).unwrap(),
    fs_uuid.as_u128()
  );
  // The source kept its own id (and got its name enriched).
  let source = logs
    .iter()
    .find(|log| {
      log.target.as_ref().unwrap().name.as_deref()
        == Some("audit-enrich-readme.md")
    })
    .expect("source target should enrich to the node name");
  assert_eq!(
    decode_any(source.target.as_ref().unwrap().id.as_ref().unwrap())
      .unwrap(),
    file_uuid.as_u128()
  );

  // Purge the fixtures (archive + permanent delete cascades the
  // nodes) and the trail, so later suites see an unchanged db.
  query::filesystem::delete_filesystem(fs.id.clone())
    .await
    .unwrap();
  query::filesystem::delete_filesystem(fs.id).await.unwrap();
  sqlx::query("DELETE FROM logs")
    .execute(crate::db::pool())
    .await
    .unwrap();
}

/// Checkpoint version numbers: allocated monotonically per target
/// by the insert trigger, and stable — destroying a checkpoint
/// never renumbers the rest of the chain.
async fn checkpoint_versions_suite(
  encryption_key: &cicada_client::entities::encryption_key::EncryptionKeyRecord,
) {
  let secret =
    query::secret::create_secret(query::secret::CreateSecretQuery {
      name: String::from("versioned"),
      environment: environment("base").await,
      description: String::new(),
    })
    .await
    .unwrap();
  let secret_uuid = crate::db::sql::id_uuid(&secret.id).unwrap();

  for tag in ["one", "two", "three"] {
    query::checkpoint::create_checkpoint_on(
      crate::db::pool(),
      query::checkpoint::CreateCheckpointQuery {
        target: CheckpointTarget::Secret(secret.id.clone()),
        name: Some(tag.to_string()),
        description: None,
        encryption_key: encryption_key.id.clone(),
        data: encrypted_data(tag),
      },
    )
    .await
    .unwrap();
  }

  let versions = |secret_uuid: uuid::Uuid| async move {
    sqlx::query_scalar::<_, i32>(
      "SELECT version FROM checkpoints
       WHERE secret_id = $1 ORDER BY version",
    )
    .bind(secret_uuid)
    .fetch_all(crate::db::pool())
    .await
    .unwrap()
  };
  assert_eq!(versions(secret_uuid).await, vec![1, 2, 3]);

  // Destroying a middle version leaves a gap...
  sqlx::query(
    "DELETE FROM checkpoints WHERE secret_id = $1 AND version = 2",
  )
  .bind(secret_uuid)
  .execute(crate::db::pool())
  .await
  .unwrap();
  assert_eq!(versions(secret_uuid).await, vec![1, 3]);

  // ...and the next checkpoint keeps counting up from the MAX,
  // never reusing the gap.
  query::checkpoint::create_checkpoint_on(
    crate::db::pool(),
    query::checkpoint::CreateCheckpointQuery {
      target: CheckpointTarget::Secret(secret.id.clone()),
      name: Some(String::from("four")),
      description: None,
      encryption_key: encryption_key.id.clone(),
      data: encrypted_data("four"),
    },
  )
  .await
  .unwrap();
  assert_eq!(versions(secret_uuid).await, vec![1, 3, 4]);

  // Purge so later suites see an unchanged db (cascades the
  // checkpoints). Archive first: two stage delete.
  query::secret::delete_secret(secret.id.0.clone())
    .await
    .unwrap();
  query::secret::delete_secret(secret.id.0.clone())
    .await
    .unwrap();
}

/// Short lived api tokens: hash lookup carries the parent key
/// status, renew updates expiry, revoke and the parent key cascade
/// both cut the token off, and the mint-time purge drops expired
/// rows.
async fn api_tokens_suite() {
  let user = query::user::create_user(CreateUser {
    username: String::from("token-user"),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: Some(false),
    super_admin: None,
  })
  .await
  .unwrap();
  let key = query::api_key::create_api_key(
    query::api_key::CreateApiKeyQuery {
      user: user.id.clone(),
      name: String::from("token-key"),
      key: String::from("K_test_token_key_K"),
      secret: String::from("bcrypt-hash"),
      enabled: true,
      expires_at: None,
    },
  )
  .await
  .unwrap();

  let now = chrono::Utc::now();
  let expires = now + chrono::Duration::hours(1);
  let max_expires = now + chrono::Duration::hours(24);
  query::api_token::create_api_token(
    query::api_token::CreateApiTokenQuery {
      api_key: key.id.clone(),
      user: user.id.clone(),
      name: String::from("test"),
      token_hash: String::from("hash-1"),
      expires_at: expires,
      max_expires_at: max_expires,
    },
  )
  .await
  .unwrap();

  let found = query::api_token::find_api_token("hash-1")
    .await
    .unwrap()
    .expect("token should be found by hash");
  assert_eq!(found.user.0, user.id.0);
  assert!(found.key_enabled);
  // Postgres stores microseconds, Utc::now() nanoseconds.
  use chrono::SubsecRound as _;
  assert_eq!(found.expires_at, expires.trunc_subsecs(6));
  assert!(
    query::api_token::find_api_token("hash-other")
      .await
      .unwrap()
      .is_none()
  );

  // Renew moves the expiry.
  let renewed = now + chrono::Duration::hours(2);
  query::api_token::renew_api_token(found.id, renewed)
    .await
    .unwrap();
  let found = query::api_token::find_api_token("hash-1")
    .await
    .unwrap()
    .unwrap();
  assert_eq!(found.expires_at, renewed.trunc_subsecs(6));

  // An expired row is dropped by the mint-time purge.
  query::api_token::create_api_token(
    query::api_token::CreateApiTokenQuery {
      api_key: key.id.clone(),
      user: user.id.clone(),
      name: String::new(),
      token_hash: String::from("hash-expired"),
      expires_at: now - chrono::Duration::hours(1),
      max_expires_at: max_expires,
    },
  )
  .await
  .unwrap();
  assert_eq!(
    query::api_token::delete_expired_api_tokens().await.unwrap(),
    1
  );
  assert!(
    query::api_token::find_api_token("hash-expired")
      .await
      .unwrap()
      .is_none()
  );

  // Revoke deletes the row.
  query::api_token::delete_api_token(found.id).await.unwrap();
  assert!(
    query::api_token::find_api_token("hash-1")
      .await
      .unwrap()
      .is_none()
  );

  // Deleting the parent key cascades its tokens away.
  query::api_token::create_api_token(
    query::api_token::CreateApiTokenQuery {
      api_key: key.id.clone(),
      user: user.id.clone(),
      name: String::new(),
      token_hash: String::from("hash-2"),
      expires_at: expires,
      max_expires_at: max_expires,
    },
  )
  .await
  .unwrap();
  query::api_key::batch_delete_api_keys(vec![key.id])
    .await
    .unwrap();
  assert!(
    query::api_token::find_api_token("hash-2")
      .await
      .unwrap()
      .is_none()
  );

  // Clean up so later suites see an unchanged db.
  query::user::delete_user(user.id).await.unwrap();
}

/// Policy-driven permission checks (`crate::permission`):
/// filesystem grants (read / write), per-environment secret
/// grants, the disabled-policy and admin-bypass paths,
/// interpolation environment resolution, and the policy-scoped
/// filesystem listing.
async fn permissions_suite() {
  use cicada_client::{
    api::write::CreateFilesystem, entities::device::DeviceRecord,
  };
  use mogh_error::StatusCode;

  use crate::{
    auth::middleware::Client,
    encryption::Interpolation,
    permission::{
      client_interpolation, ensure_client_filesystem_permission,
      ensure_client_secret_permission, list_filesystems_for_client,
    },
  };

  let admin = user_client("perm-admin", true, Vec::new()).await;
  let user =
    user_client("perm-user", false, vec![String::from("perm-devs")])
      .await;
  // Devices carry policies through their groups exactly like
  // users; the record itself need not exist in the database for
  // the permission checks.
  let device = Client::Device(DeviceRecord {
    id: cicada_client::entities::device::DeviceId::from_u128(
      crate::db::sql::new_id().as_u128(),
    ),
    name: String::from("perm-device"),
    public_key: String::new(),
    enabled: true,
    groups: vec![String::from("perm-devs")],
    connected: false,
    periphery_version: None,
    mounts: Vec::new(),
    last_seen_at: None,
    created_at: chrono::Utc::now(),
    updated_at: chrono::Utc::now(),
  });

  let create_fs = async |name: &str| {
    query::filesystem::create_filesystem(CreateFilesystem {
      name: String::from(name),
      checkpointing: None,
      interpolation: None,
      encryption_key: None,
      provider: None,
      repo: None,
      git_ref: None,
      subpath: None,
    })
    .await
    .unwrap()
  };
  let fs_a = create_fs("perm-fs-a").await;
  let fs_b = create_fs("perm-fs-b").await;
  let env_a = environment("perm-env-a").await;
  let env_b = environment("perm-env-b").await;

  let policy = query::policy::create_policy(CreatePolicy {
    name: String::from("perm-policy"),
    enabled: true,
    groups: Some(vec![String::from("perm-devs")]),
    filesystems: Some(vec![fs_a.id.clone()]),
    environments: Some(vec![env_a.clone()]),
    filesystem_write: true,
    secret_write: false,
  })
  .await
  .unwrap();
  let set_policy = |enabled: Option<bool>,
                    secret_write: Option<bool>| {
    UpdatePolicy {
      id: policy.id.clone(),
      name: None,
      enabled,
      groups: None,
      filesystems: None,
      environments: None,
      filesystem_write: None,
      secret_write,
    }
  };

  // The granted filesystem: read and (filesystem_write) write,
  // for the user and the device sharing the group alike.
  ensure_client_filesystem_permission(&user, fs_a.id.clone(), false)
    .await
    .unwrap();
  ensure_client_filesystem_permission(&user, fs_a.id.clone(), true)
    .await
    .unwrap();
  ensure_client_filesystem_permission(&device, fs_a.id.clone(), true)
    .await
    .unwrap();
  // An ungranted filesystem is FORBIDDEN; admins bypass policies.
  let err = ensure_client_filesystem_permission(
    &user,
    fs_b.id.clone(),
    false,
  )
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  ensure_client_filesystem_permission(&admin, fs_b.id.clone(), true)
    .await
    .unwrap();

  // Secret reads need the environment granted; writes also need
  // secret_write on a granting policy.
  ensure_client_secret_permission(&user, &env_a, false)
    .await
    .unwrap();
  let err = ensure_client_secret_permission(&user, &env_a, true)
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = ensure_client_secret_permission(&user, &env_b, false)
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  ensure_client_secret_permission(&admin, &env_b, true)
    .await
    .unwrap();
  // Granting secret_write turns writes on.
  query::policy::update_policy(set_policy(None, Some(true)))
    .await
    .unwrap();
  ensure_client_secret_permission(&user, &env_a, true)
    .await
    .unwrap();

  // A disabled policy grants nothing at all.
  query::policy::update_policy(set_policy(Some(false), None))
    .await
    .unwrap();
  assert!(
    ensure_client_filesystem_permission(
      &user,
      fs_a.id.clone(),
      false
    )
    .await
    .is_err()
  );
  assert!(
    ensure_client_secret_permission(&user, &env_a, false)
      .await
      .is_err()
  );
  query::policy::update_policy(set_policy(Some(true), None))
    .await
    .unwrap();

  // Interpolation: disabled requests skip resolution entirely.
  assert!(matches!(
    client_interpolation(
      &user,
      false,
      vec![String::from("perm-env-b")]
    )
    .await
    .unwrap(),
    Interpolation::Disabled,
  ));
  // For admins, names with no active environment resolve to
  // nothing rather than erroring.
  match client_interpolation(
    &admin,
    true,
    vec![String::from("perm-no-such-env")],
  )
  .await
  .unwrap()
  {
    Interpolation::Enabled { environments } => {
      assert!(environments.is_empty())
    }
    other => panic!("expected enabled interpolation, got {other:?}"),
  }
  // Non-admins resolve granted environments (request order kept)...
  match client_interpolation(
    &user,
    true,
    vec![String::from("perm-env-a")],
  )
  .await
  .unwrap()
  {
    Interpolation::Enabled { environments } => {
      assert_eq!(
        environments.iter().map(|e| &e.0).collect::<Vec<_>>(),
        vec![&env_a.0],
      );
    }
    other => panic!("expected enabled interpolation, got {other:?}"),
  }
  // ...and are denied ungranted or unknown ones, named in the
  // error (no policy can grant an unknown name).
  let err = client_interpolation(
    &user,
    true,
    vec![String::from("perm-env-a"), String::from("perm-env-b")],
  )
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let message = format!("{:#}", err.error);
  assert!(message.contains("perm-env-b"), "{message}");
  assert!(!message.contains("perm-env-a"), "{message}");
  let err = client_interpolation(
    &user,
    true,
    vec![String::from("perm-no-such-env")],
  )
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  assert!(
    format!("{:#}", err.error).contains("perm-no-such-env"),
    "{:#}",
    err.error
  );

  // The policy-scoped listing returns only granted filesystems;
  // admins get them all.
  let mine = list_filesystems_for_client(
    &user,
    &[],
    Page::ALL,
    Default::default(),
    None,
  )
  .await
  .unwrap();
  assert_eq!(
    mine.iter().map(|f| f.id.0.as_str()).collect::<Vec<_>>(),
    vec![fs_a.id.0.as_str()],
  );
  let all = list_filesystems_for_client(
    &admin,
    &[],
    Page::ALL,
    Default::default(),
    None,
  )
  .await
  .unwrap();
  assert!(all.iter().any(|f| f.id.0 == fs_a.id.0));
  assert!(all.iter().any(|f| f.id.0 == fs_b.id.0));

  // Purge the fixtures so later suites see an unchanged db.
  query::policy::delete_policy(policy.id.clone())
    .await
    .unwrap();
  for fs in [fs_a.id, fs_b.id] {
    query::filesystem::delete_filesystem(fs.clone())
      .await
      .unwrap();
    query::filesystem::delete_filesystem(fs).await.unwrap();
  }
  for env in [env_a, env_b] {
    query::environment::delete_environment(env.clone())
      .await
      .unwrap();
    query::environment::delete_environment(env).await.unwrap();
  }
}

/// The short lived api token flow over real credentials
/// (`crate::auth::token`): bcrypt-verified minting, hashed
/// storage, the resolution guards (token expiry, parent key
/// disabled / expired, user disabled), the renewal cap, and
/// revocation.
async fn token_auth_suite() {
  use mogh_error::StatusCode;
  use sha2::Digest as _;

  use crate::auth::{
    middleware::Client,
    token::{
      DEFAULT_TOKEN_TTL_SECONDS, MAX_TOKEN_TTL_SECONDS,
      mint_api_token, renew_api_token, resolve_api_token,
      revoke_api_token,
    },
  };

  // The Ok arm carries no Debug: unwrap the failure by hand.
  async fn resolve_failure(token: &str) -> mogh_error::Error {
    match crate::auth::token::resolve_api_token(token, true).await {
      Ok(_) => panic!("expected token resolution to fail"),
      Err(e) => e,
    }
  }

  let user = query::user::create_user(CreateUser {
    username: String::from("token-auth-user"),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: Some(false),
    super_admin: None,
  })
  .await
  .unwrap();
  let key_string = String::from("K_token_auth_K");
  let secret = "token-auth-secret";
  let key = query::api_key::create_api_key(
    query::api_key::CreateApiKeyQuery {
      user: user.id.clone(),
      name: String::from("token-auth-key"),
      key: key_string.clone(),
      // Low cost keeps the bcrypt verifications fast in tests.
      secret: bcrypt::hash(secret, 4).unwrap(),
      enabled: true,
      expires_at: None,
    },
  )
  .await
  .unwrap();
  let key_uuid = crate::db::sql::id_uuid(&key.id).unwrap();

  // A wrong secret never mints.
  assert!(
    mint_api_token(
      key_string.clone(),
      String::from("wrong"),
      String::new(),
      None,
    )
    .await
    .is_err(),
    "wrong api key secret must not mint a token",
  );

  let minted = mint_api_token(
    key_string.clone(),
    String::from(secret),
    String::from("cli"),
    None,
  )
  .await
  .unwrap();
  assert!(
    minted.token.starts_with("T_") && minted.token.ends_with("_T"),
    "{}",
    minted.token
  );
  assert_eq!(minted.user.id.0, user.id.0);
  // Default ttl and the hard cap.
  let now = chrono::Utc::now();
  let ttl = (minted.expires - now).num_seconds();
  assert!(
    (DEFAULT_TOKEN_TTL_SECONDS - 5..=DEFAULT_TOKEN_TTL_SECONDS)
      .contains(&ttl),
    "{ttl}"
  );
  let max_ttl = (minted.max_expires - now).num_seconds();
  assert!(
    (MAX_TOKEN_TTL_SECONDS - 5..=MAX_TOKEN_TTL_SECONDS)
      .contains(&max_ttl),
    "{max_ttl}"
  );

  // The store holds sha256(token), never the token itself.
  let hash = data_encoding::HEXLOWER
    .encode(&sha2::Sha256::digest(&minted.token));
  assert!(
    query::api_token::find_api_token(&hash)
      .await
      .unwrap()
      .is_some(),
    "row should be found by the token hash"
  );
  assert!(
    query::api_token::find_api_token(&minted.token)
      .await
      .unwrap()
      .is_none(),
    "the plaintext token must not be stored"
  );

  // Resolution returns the key holder.
  let (client, session) =
    resolve_api_token(&minted.token, true).await.unwrap();
  match &client {
    Client::User(resolved) => assert_eq!(resolved.id.0, user.id.0),
    _ => panic!("expected a user client"),
  }

  // Disabling the parent key cuts the token off immediately...
  sqlx::query("UPDATE api_keys SET enabled = FALSE WHERE id = $1")
    .bind(key_uuid)
    .execute(crate::db::pool())
    .await
    .unwrap();
  let err = resolve_failure(&minted.token).await;
  assert_eq!(err.status, StatusCode::UNAUTHORIZED);
  sqlx::query("UPDATE api_keys SET enabled = TRUE WHERE id = $1")
    .bind(key_uuid)
    .execute(crate::db::pool())
    .await
    .unwrap();

  // ...so does an expired parent key...
  sqlx::query(
    "UPDATE api_keys SET expires_at = now() - interval '1 hour' \
     WHERE id = $1",
  )
  .bind(key_uuid)
  .execute(crate::db::pool())
  .await
  .unwrap();
  let err = resolve_failure(&minted.token).await;
  assert_eq!(err.status, StatusCode::UNAUTHORIZED);
  sqlx::query("UPDATE api_keys SET expires_at = NULL WHERE id = $1")
    .bind(key_uuid)
    .execute(crate::db::pool())
    .await
    .unwrap();

  // ...and a disabled user, when the route requires enablement.
  query::user::update_user(UpdateUser {
    id: user.id.clone(),
    username: None,
    enabled: Some(false),
    groups: None,
    admin: None,
    super_admin: None,
  })
  .await
  .unwrap();
  let err = resolve_failure(&minted.token).await;
  assert_eq!(err.status, StatusCode::UNAUTHORIZED);
  resolve_api_token(&minted.token, false).await.unwrap();
  query::user::update_user(UpdateUser {
    id: user.id.clone(),
    username: None,
    enabled: Some(true),
    groups: None,
    admin: None,
    super_admin: None,
  })
  .await
  .unwrap();

  // Renewal: a huge increment is capped at the mint-time hard max.
  let expires =
    renew_api_token(&session, Some(MAX_TOKEN_TTL_SECONDS * 10))
      .await
      .unwrap();
  assert_eq!(expires, session.max_expires);
  // A tiny increment clamps up to the 60 second floor.
  let expires = renew_api_token(&session, Some(1)).await.unwrap();
  let ttl = (expires - chrono::Utc::now()).num_seconds();
  assert!((50..=60).contains(&ttl), "{ttl}");

  // Revocation stops authentication immediately.
  revoke_api_token(&session).await.unwrap();
  assert!(
    resolve_api_token(&minted.token, true).await.is_err(),
    "revoked token must not resolve",
  );

  // The read / write api requests carry the same semantics:
  // minting requires the api key session the middleware records,
  // and the self-ops act on the token session.
  {
    use cicada_client::api::{
      read::GetApiTokenInfo,
      write::{CreateApiToken, RenewApiToken, RevokeApiToken},
    };
    use mogh_resolver::Resolve as _;

    use crate::{
      api::{ReadArgs, WriteArgs},
      auth::middleware::ApiKeySession,
    };

    let key_args = WriteArgs {
      client: client.clone(),
      api_key: Some(ApiKeySession { id: key.id.clone() }),
      token: None,
    };
    // Any other auth kind cannot mint.
    let err = CreateApiToken::default()
      .resolve(&WriteArgs {
        client: client.clone(),
        api_key: None,
        token: None,
      })
      .await
      .expect_err("minting without an api key session must fail");
    assert_eq!(err.status, StatusCode::BAD_REQUEST);
    let created = CreateApiToken {
      ttl_seconds: None,
      name: String::from("resolver"),
    }
    .resolve(&key_args)
    .await
    .unwrap();
    assert!(created.renewable);
    let (_, session) =
      resolve_api_token(&created.token, true).await.unwrap();

    let token_write_args = WriteArgs {
      client: client.clone(),
      api_key: None,
      token: Some(session.clone()),
    };
    let info = GetApiTokenInfo {}
      .resolve(&ReadArgs {
        client: client.clone(),
        token: Some(session.clone()),
      })
      .await
      .unwrap();
    assert!(
      (0..=DEFAULT_TOKEN_TTL_SECONDS).contains(&info.ttl_seconds)
    );
    let renewed = RenewApiToken {
      increment_seconds: Some(MAX_TOKEN_TTL_SECONDS * 10),
    }
    .resolve(&token_write_args)
    .await
    .unwrap();
    assert_eq!(renewed.expires, session.max_expires);
    RevokeApiToken {}.resolve(&token_write_args).await.unwrap();
    assert!(
      resolve_api_token(&created.token, true).await.is_err(),
      "revoked token must not resolve",
    );
    // The self-ops without a token session are refused.
    let err = RevokeApiToken {}
      .resolve(&key_args)
      .await
      .expect_err("revoke without a token session must fail");
    assert_eq!(err.status, StatusCode::BAD_REQUEST);
  }

  // Purge the fixtures so later suites see an unchanged db.
  query::api_key::batch_delete_api_keys(vec![key.id])
    .await
    .unwrap();
  query::user::delete_user(user.id).await.unwrap();
}

/// Encrypt / decrypt round trips over seeded Memory keys, envelope
/// re-wrapping under master key rotation, full envelope key
/// rotation, and the uninitialized-key posture (absent data, never
/// an error — and never a silent write).
async fn encryption_suite() {
  use crate::encryption::{
    decrypt_data, encrypt_data, encryption_keys,
    rotate_encryption_key, rotate_envelope_key,
  };

  let k1 = seeded_memory_key("enc-suite-k1", 11).await;
  let k2 = seeded_memory_key("enc-suite-k2", 22).await;
  let ad = String::from("enc-suite-ad");

  let data = encrypt_data(&k1.id.0, b"enc-suite-plaintext", &ad)
    .await
    .unwrap();
  assert_ne!(data.data.as_bytes(), b"enc-suite-plaintext");
  let round: Option<String> =
    decrypt_data(&k1.id.0, data.clone(), &ad).await.unwrap();
  assert_eq!(round.as_deref(), Some("enc-suite-plaintext"));

  // The wrong master key or associated data fails loudly: silent
  // misdecryption would look like data corruption.
  assert!(
    decrypt_data::<_, Vec<u8>>(&k2.id.0, data.clone(), &ad)
      .await
      .is_err()
  );
  assert!(
    decrypt_data::<_, Vec<u8>>(
      &k1.id.0,
      data.clone(),
      &String::from("enc-suite-other-ad"),
    )
    .await
    .is_err()
  );

  // Master rotation re-wraps only the envelope: the inner
  // ciphertext is untouched, and the result decrypts under the new
  // key but no longer under the old.
  let rotated =
    rotate_encryption_key(&k1.id.0, data.clone(), &ad, &k2.id.0)
      .await
      .unwrap();
  assert_eq!(rotated.data, data.data);
  assert_eq!(rotated.data_nonce, data.data_nonce);
  assert_ne!(rotated.key, data.key);
  let round: Option<String> =
    decrypt_data(&k2.id.0, rotated.clone(), &ad).await.unwrap();
  assert_eq!(round.as_deref(), Some("enc-suite-plaintext"));
  assert!(
    decrypt_data::<_, Vec<u8>>(&k1.id.0, rotated, &ad)
      .await
      .is_err()
  );

  // Envelope key rotation re-encrypts the data itself under a
  // fresh envelope key on the same master.
  let refreshed = rotate_envelope_key(&k1.id.0, data.clone(), &ad)
    .await
    .unwrap();
  assert_ne!(refreshed.data, data.data);
  let round: Option<String> =
    decrypt_data(&k1.id.0, refreshed, &ad).await.unwrap();
  assert_eq!(round.as_deref(), Some("enc-suite-plaintext"));

  // An uninitialized Memory key reads as absent data (Ok(None),
  // not Err), and refuses to encrypt anything.
  let cold = query::encryption_key::create_encryption_key(
    query::encryption_key::CreateEncryptionKeyQuery {
      name: String::from("enc-suite-cold"),
      kind:
        cicada_client::entities::encryption_key::EncryptionKeyKind::Memory,
      key: None,
      path: None,
      provider: None,
      key_id: None,
      verification: String::from("verification"),
      verification_encrypted: String::from("verification-encrypted"),
      verification_nonce: String::from("verification-nonce"),
      default: false,
    },
  )
  .await
  .unwrap();
  let missing: Option<Vec<u8>> =
    decrypt_data(&cold.id.0, data.clone(), &ad).await.unwrap();
  assert!(missing.is_none());
  assert!(encrypt_data(&cold.id.0, b"x", &ad).await.is_err());

  // Purge the keys (rows and process map) so later suites see an
  // unchanged db.
  for key in [k1.id, k2.id, cold.id] {
    query::encryption_key::delete_encryption_key(key.0.clone())
      .await
      .unwrap();
    query::encryption_key::delete_encryption_key(key.0.clone())
      .await
      .unwrap();
    encryption_keys().remove(&key.0);
  }
}

/// Environment-wide keys through the write resolvers: a secret
/// moved between environments rotates (checkpoints first) onto the
/// destination's key, re-keying an environment rotates every
/// secret and checkpoint, and environment names reject `/`.
async fn secret_move_rotation_suite() {
  use cicada_client::api::write::{
    CreateSecret, UpdateEnvironment, UpdateSecret,
  };
  use mogh_error::StatusCode;
  use mogh_resolver::Resolve as _;

  use crate::api::WriteArgs;

  let args = WriteArgs {
    client: user_client("rot-admin", true, Vec::new()).await,
    api_key: None,
    token: None,
  };
  let k1 = seeded_memory_key("rot-k1", 31).await;
  let k2 = seeded_memory_key("rot-k2", 32).await;

  // `/` cannot appear in environment names: they address secrets
  // as `<environment>/<name>` over the Vault compatible api.
  let err = CreateEnvironment {
    name: String::from("rot/a"),
    description: String::new(),
    encryption_key: None,
  }
  .resolve(&args)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);

  let create_env = async |name: &str, key| {
    CreateEnvironment {
      name: String::from(name),
      description: String::new(),
      encryption_key: Some(key),
    }
    .resolve(&args)
    .await
    .unwrap()
  };
  let env_a = create_env("rot-a", k1.id.clone()).await;
  let env_b = create_env("rot-b", k2.id.clone()).await;

  // Renames reject `/` the same way.
  let err = UpdateEnvironment {
    id: env_a.id.clone(),
    name: Some(String::from("rot/a")),
    description: None,
    encryption_key: None,
  }
  .resolve(&args)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);

  // A secret created in A encrypts (data and checkpoint) under K1.
  let create_secret = async |name: &str, environment, data: &str| {
    CreateSecret {
      name: String::from(name),
      environment,
      description: String::new(),
      data: Some(String::from(data)),
      checkpoint_name: None,
      checkpoint_description: None,
    }
    .resolve(&args)
    .await
    .unwrap()
  };
  let secret = create_secret(
    "rot-move-secret",
    env_a.id.clone(),
    "rot-plaintext",
  )
  .await;
  assert_eq!(secret.data.as_deref(), Some("rot-plaintext"));
  assert_eq!(secret.encryption_key.as_ref().unwrap().0, k1.id.0);

  // Moving it to B rotates the whole chain onto K2...
  let moved = UpdateSecret {
    id: secret.id.clone(),
    name: None,
    environment: Some(env_b.id.clone()),
    description: None,
  }
  .resolve(&args)
  .await
  .unwrap();
  assert_eq!(moved.environment.0, env_b.id.0);
  assert_eq!(moved.encryption_key.as_ref().unwrap().0, k2.id.0);
  // ...with the data still decrypting to the original plaintext...
  assert_eq!(moved.data.as_deref(), Some("rot-plaintext"));
  // ...its checkpoints on K2 as well...
  let checkpoints = query::checkpoint::list_checkpoint_records(
    CheckpointTarget::Secret(secret.id.clone()),
  )
  .await
  .unwrap();
  assert!(!checkpoints.is_empty());
  for checkpoint in checkpoints {
    assert_eq!(checkpoint.encryption_key.0, k2.id.0);
    let checkpoint =
      crate::encryption::decrypt_checkpoint(checkpoint)
        .await
        .unwrap();
    assert_eq!(checkpoint.data.as_deref(), Some("rot-plaintext"));
  }
  // ...so the destination reports no rotation remainder.
  assert_eq!(
    query::environment::get_environment(&env_b.id.0)
      .await
      .unwrap()
      .unrotated_secrets,
    0
  );

  // Environment re-key end-to-end: real data written under K1, the
  // key update moves every secret (and checkpoint) onto K2, with
  // everything still decrypting.
  let env_c = create_env("rot-c", k1.id.clone()).await;
  let mut ids = Vec::new();
  for name in ["rot-c-one", "rot-c-two"] {
    ids.push(
      create_secret(name, env_c.id.clone(), &format!("{name}-data"))
        .await
        .id,
    );
  }
  let rekeyed = UpdateEnvironment {
    id: env_c.id.clone(),
    name: None,
    description: None,
    encryption_key: Some(k2.id.clone()),
  }
  .resolve(&args)
  .await
  .unwrap();
  assert_eq!(rekeyed.encryption_key.as_ref().unwrap().0, k2.id.0);
  assert_eq!(rekeyed.unrotated_secrets, 0);
  for (id, name) in ids.iter().zip(["rot-c-one", "rot-c-two"]) {
    let record = query::secret::get_secret(&id.0).await.unwrap();
    assert_eq!(record.encryption_key.as_ref().unwrap().0, k2.id.0);
    let entity =
      crate::encryption::decrypt_secret(record).await.unwrap();
    assert_eq!(entity.data, Some(format!("{name}-data")));
    for checkpoint in query::checkpoint::list_checkpoint_records(
      CheckpointTarget::Secret(id.clone()),
    )
    .await
    .unwrap()
    {
      assert_eq!(checkpoint.encryption_key.0, k2.id.0);
    }
  }

  // Purge the fixtures (environments cascade their secrets and
  // checkpoints; keys go last: environments reference them).
  for env in [env_a.id, env_b.id, env_c.id] {
    query::environment::delete_environment(env.clone())
      .await
      .unwrap();
    query::environment::delete_environment(env).await.unwrap();
  }
  for key in [k1.id, k2.id] {
    query::encryption_key::delete_encryption_key(key.0.clone())
      .await
      .unwrap();
    query::encryption_key::delete_encryption_key(key.0.clone())
      .await
      .unwrap();
    crate::encryption::encryption_keys().remove(&key.0);
  }
}

/// GetEnvironmentsFingerprint must move exactly when the served
/// secret material can have changed, and hold still otherwise —
/// peripheries skip audited content reads while it holds.
/// Mapping / remote-store coverage needs a live store and lives in
/// the acceptance recipe; this covers the local inputs.
async fn fingerprint_suite(
  encryption_key: &cicada_client::entities::encryption_key::EncryptionKeyRecord,
) {
  use crate::api::environments_fingerprint;

  let a_id = environment("fp-a").await;
  let b_id = environment("fp-b").await;
  let a = query::environment::get_environment(&a_id.0).await.unwrap();
  let b = query::environment::get_environment(&b_id.0).await.unwrap();

  let fp = |environments: Vec<_>| async move {
    let response =
      environments_fingerprint(&environments).await.unwrap();
    // No mappings anywhere in this suite: never volatile.
    assert!(!response.volatile);
    response.fingerprint
  };

  // Stable across calls, including for no environments.
  assert_eq!(fp(vec![]).await, fp(vec![]).await);
  let base = fp(vec![a.clone()]).await;
  assert_eq!(base, fp(vec![a.clone()]).await);
  assert_ne!(base, fp(vec![]).await);

  // The environment order is part of the material (later wins).
  assert_ne!(
    fp(vec![a.clone(), b.clone()]).await,
    fp(vec![b.clone(), a.clone()]).await
  );

  // Creating a secret moves it.
  let secret =
    query::secret::create_secret(query::secret::CreateSecretQuery {
      name: String::from("FP_SECRET"),
      environment: a_id.clone(),
      description: String::new(),
    })
    .await
    .unwrap();
  let with_secret = fp(vec![a.clone()]).await;
  assert_ne!(with_secret, base);

  // Updating its data moves it (updated_at trigger).
  query::secret::update_secret_data(
    secret.id.clone(),
    encryption_key.id.clone(),
    encrypted_data("fp"),
  )
  .await
  .unwrap();
  let with_data = fp(vec![a.clone()]).await;
  assert_ne!(with_data, with_secret);

  // A secret in another environment does not move it.
  query::secret::create_secret(query::secret::CreateSecretQuery {
    name: String::from("FP_OTHER"),
    environment: b_id.clone(),
    description: String::new(),
  })
  .await
  .unwrap();
  assert_eq!(with_data, fp(vec![a.clone()]).await);

  // Archiving the secret moves it (drops out of the material).
  query::secret::delete_secret(secret.id.0.clone())
    .await
    .unwrap();
  let archived = fp(vec![a.clone()]).await;
  assert_ne!(archived, with_data);
}

/// The public-key authentication paths of
/// [crate::auth::middleware::get_client_from_auth]: the device
/// 401 (unknown — the periphery onboarding trigger) vs 403
/// (known but disabled) split, and onboarding key enablement /
/// expiry.
async fn auth_client_suite() {
  use axum::http::{HeaderMap, HeaderValue, StatusCode};
  use cicada_client::api::write::CreateDevice;
  use mogh_auth_server::RequestAuthentication;

  use crate::auth::middleware::{Client, get_client_from_auth};

  let resolve = |kind: &'static str, public_key: String| async move {
    let mut headers = HeaderMap::new();
    headers.insert("x-api-type", HeaderValue::from_static(kind));
    get_client_from_auth(
      RequestAuthentication::PublicKey(public_key),
      true,
      &headers,
    )
    .await
  };

  // ==== devices ====

  let device = query::device::create_device(CreateDevice {
    name: String::from("auth-suite-device"),
    public_key: String::from("auth-suite-device-pk"),
    enabled: true,
    groups: Vec::new(),
  })
  .await
  .unwrap();

  let (client, _) =
    resolve("Device", device.public_key.clone()).await.unwrap();
  assert!(matches!(client, Client::Device(_)));

  // Unknown public key: 401, the onboarding trigger.
  let err = resolve("Device", String::from("auth-suite-unknown-pk"))
    .await
    .err()
    .unwrap();
  assert_eq!(err.status, StatusCode::UNAUTHORIZED);

  // Known but disabled: 403, so periphery waits instead of
  // looping a doomed re-registration.
  sqlx::query("UPDATE devices SET enabled = FALSE WHERE id = $1")
    .bind(
      crate::db::sql::parse_id::<
        cicada_client::entities::device::DeviceId,
      >(&device.id.0)
      .unwrap(),
    )
    .execute(crate::db::pool())
    .await
    .unwrap();
  let err = resolve("Device", device.public_key.clone())
    .await
    .err()
    .unwrap();
  assert_eq!(err.status, StatusCode::FORBIDDEN);

  // ==== onboarding keys ====

  let live = query::onboarding_key::create_onboarding_key(
    query::onboarding_key::CreateOnboardingKeyQuery {
      name: String::from("auth-suite-live-key"),
      public_key: String::from("auth-suite-live-key-pk"),
      enabled: true,
      expires_at: None,
      groups: None,
    },
  )
  .await
  .unwrap();
  let (client, _) = resolve("OnboardingKey", live.public_key.clone())
    .await
    .unwrap();
  assert!(matches!(client, Client::OnboardingKey(_)));

  // A future expiry still authenticates.
  query::onboarding_key::create_onboarding_key(
    query::onboarding_key::CreateOnboardingKeyQuery {
      name: String::from("auth-suite-future-key"),
      public_key: String::from("auth-suite-future-key-pk"),
      enabled: true,
      expires_at: Some(
        chrono::Utc::now() + chrono::TimeDelta::hours(1),
      ),
      groups: None,
    },
  )
  .await
  .unwrap();
  resolve("OnboardingKey", String::from("auth-suite-future-key-pk"))
    .await
    .unwrap();

  // Expired: 401, indistinguishable from unknown credentials.
  query::onboarding_key::create_onboarding_key(
    query::onboarding_key::CreateOnboardingKeyQuery {
      name: String::from("auth-suite-expired-key"),
      public_key: String::from("auth-suite-expired-key-pk"),
      enabled: true,
      expires_at: Some(
        chrono::Utc::now() - chrono::TimeDelta::hours(1),
      ),
      groups: None,
    },
  )
  .await
  .unwrap();
  let err = resolve(
    "OnboardingKey",
    String::from("auth-suite-expired-key-pk"),
  )
  .await
  .err()
  .unwrap();
  assert_eq!(err.status, StatusCode::UNAUTHORIZED);

  // Disabled: 401 as well.
  query::onboarding_key::create_onboarding_key(
    query::onboarding_key::CreateOnboardingKeyQuery {
      name: String::from("auth-suite-disabled-key"),
      public_key: String::from("auth-suite-disabled-key-pk"),
      enabled: false,
      expires_at: None,
      groups: None,
    },
  )
  .await
  .unwrap();
  let err = resolve(
    "OnboardingKey",
    String::from("auth-suite-disabled-key-pk"),
  )
  .await
  .err()
  .unwrap();
  assert_eq!(err.status, StatusCode::UNAUTHORIZED);
}

/// The instance-metadata read tier (secret / key providers,
/// encryption keys, secret mappings): devices and onboarding keys
/// are refused outright (periphery consumes rendered content,
/// never provider topology), non-admin users get config-redacted
/// records — and, for mappings, only their policy-granted
/// environments — while admins read everything.
async fn metadata_read_suite() {
  use cicada_client::{
    api::read::{
      GetEncryptionKey, GetFilesystemProvider, GetKeyProvider,
      GetSecretMapping, GetSecretProvider, ListEncryptionKeys,
      ListFilesystemProviders, ListKeyProviders, ListSecretMappings,
      ListSecretProviders,
    },
    entities::{
      encryption_key::EncryptionKeyKind,
      key_provider::KeyProviderKind,
      secret_mapping::SecretMappingMode,
      secret_provider::SecretProviderKind,
    },
  };
  use mogh_error::StatusCode;
  use mogh_resolver::Resolve as _;

  use crate::{api::ReadArgs, auth::middleware::Client};

  let admin = user_client("meta-admin", true, Vec::new()).await;
  let user = user_client(
    "meta-user",
    false,
    vec![String::from("meta-readers")],
  )
  .await;
  let device = Client::Device(
    query::device::create_device(
      cicada_client::api::write::CreateDevice {
        name: String::from("meta-device"),
        public_key: String::from("meta-device-pk"),
        enabled: true,
        groups: vec![String::from("meta-readers")],
      },
    )
    .await
    .unwrap(),
  );
  let onboarding = Client::OnboardingKey(
    query::onboarding_key::create_onboarding_key(
      query::onboarding_key::CreateOnboardingKeyQuery {
        name: String::from("meta-onboarding-key"),
        public_key: String::from("meta-onboarding-key-pk"),
        enabled: true,
        expires_at: None,
        groups: None,
      },
    )
    .await
    .unwrap(),
  );
  let args = |client: &Client| ReadArgs {
    client: client.clone(),
    token: None,
  };

  // ==== fixtures ====

  let sp = query::secret_provider::create_secret_provider(
    query::secret_provider::CreateSecretProviderQuery {
      id: crate::db::sql::new_id(),
      name: String::from("meta-sp"),
      kind: SecretProviderKind::Vault,
      endpoint: String::from("https://vault.example.com:8200"),
      auth_endpoint: Some(String::from(
        "https://keystone.example.com:5000",
      )),
      credential_id: Some(String::from("meta-approle-role")),
      token_path: Some(String::from("/run/secrets/vault-token")),
      encryption_key: None,
      credential: None,
      cache_ttl_secs: 120,
    },
  )
  .await
  .unwrap();

  let mut kp_query = query::key_provider::CreateKeyProviderQuery {
    id: crate::db::sql::new_id(),
    name: String::from("meta-kp"),
    kind: KeyProviderKind::OvhKms,
    endpoint: String::from("https://eu-west-rbx.okms.ovh.net"),
    auth_endpoint: Some(String::from(
      "https://auth.example.com:5000",
    )),
    kms_id: None,
    credential_id: Some(String::from("meta-app-cred")),
    token_path: Some(String::from("/var/lib/cicada/meta-token")),
    certificate_path: Some(String::from("/etc/cicada/meta.crt")),
    certificate_key_path: Some(String::from("/etc/cicada/meta.key")),
    encryption_key: None,
    credential: None,
  };
  kp_query.kms_id = Some(String::from("meta-kms-uuid"));
  let kp = query::key_provider::create_key_provider(kp_query)
    .await
    .unwrap();

  let key = query::encryption_key::create_encryption_key(
    query::encryption_key::CreateEncryptionKeyQuery {
      name: String::from("meta-disk-key"),
      kind: EncryptionKeyKind::Disk,
      key: None,
      path: Some(String::from("/var/lib/cicada/keys/meta.key")),
      provider: None,
      key_id: Some(String::from("meta-remote-key-uuid")),
      verification: String::from("verification"),
      verification_encrypted: String::from("verification-encrypted"),
      verification_nonce: String::from("verification-nonce"),
      default: false,
    },
  )
  .await
  .unwrap();

  let fp = query::filesystem_provider::create_filesystem_provider(
    query::filesystem_provider::CreateFilesystemProviderQuery {
      id: crate::db::sql::new_id(),
      name: String::from("meta-fp"),
      kind:
        cicada_client::entities::filesystem_provider::FilesystemProviderKind::Git,
      endpoint: String::from("https://github.com"),
      poll_interval_secs: 300,
      token_path: Some(String::from("/run/secrets/git-token")),
      encryption_key: None,
      credential: None,
    },
  )
  .await
  .unwrap();

  let env_granted = environment("meta-env-granted").await;
  let env_other = environment("meta-env-other").await;
  let mapping = |name: &str, env: &EnvironmentId, position| {
    query::secret_mapping::CreateSecretMappingQuery {
      id: crate::db::sql::new_id(),
      name: String::from(name),
      environment: crate::db::sql::id_uuid(env).unwrap(),
      provider: crate::db::sql::id_uuid(&sp.id).unwrap(),
      position,
      mode: SecretMappingMode::Map,
      path: String::from("secret/data/meta"),
      field: None,
    }
  };
  let mapping_granted = query::secret_mapping::create_secret_mapping(
    mapping("meta-mapping-granted", &env_granted, 0),
  )
  .await
  .unwrap();
  let mapping_other = query::secret_mapping::create_secret_mapping(
    mapping("meta-mapping-other", &env_other, 1),
  )
  .await
  .unwrap();
  query::policy::create_policy(CreatePolicy {
    name: String::from("meta-policy"),
    enabled: true,
    groups: Some(vec![String::from("meta-readers")]),
    filesystems: None,
    environments: Some(vec![env_granted.clone()]),
    filesystem_write: false,
    secret_write: false,
  })
  .await
  .unwrap();

  // ==== devices and onboarding keys: refused outright ====

  let list_keys = || ListEncryptionKeys {
    terms: Vec::new(),
    limit: Some(0),
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
    provider: None,
  };
  for client in [&device, &onboarding] {
    let err = list_keys().resolve(&args(client)).await.err().unwrap();
    assert_eq!(err.status, StatusCode::FORBIDDEN);
  }
  let err = ListSecretProviders {
    terms: Vec::new(),
    limit: None,
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
  }
  .resolve(&args(&device))
  .await
  .err()
  .unwrap();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = ListKeyProviders {
    terms: Vec::new(),
    limit: None,
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
  }
  .resolve(&args(&device))
  .await
  .err()
  .unwrap();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = ListSecretMappings {
    terms: Vec::new(),
    limit: None,
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
    provider: None,
    environment: None,
  }
  .resolve(&args(&device))
  .await
  .err()
  .unwrap();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = ListFilesystemProviders {
    terms: Vec::new(),
    limit: None,
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
  }
  .resolve(&args(&device))
  .await
  .err()
  .unwrap();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = GetSecretProvider { id: sp.id.clone() }
    .resolve(&args(&device))
    .await
    .err()
    .unwrap();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = GetKeyProvider { id: kp.id.clone() }
    .resolve(&args(&device))
    .await
    .err()
    .unwrap();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = GetEncryptionKey { id: key.id.clone() }
    .resolve(&args(&device))
    .await
    .err()
    .unwrap();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = GetSecretMapping {
    id: mapping_granted.id.clone(),
  }
  .resolve(&args(&device))
  .await
  .err()
  .unwrap();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  // Search and GetCounts span the same families: refused too.
  let err = cicada_client::api::read::Search {
    keyword: String::from("meta-"),
  }
  .resolve(&args(&device))
  .await
  .err()
  .unwrap();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = cicada_client::api::read::GetCounts {}
    .resolve(&args(&device))
    .await
    .err()
    .unwrap();
  assert_eq!(err.status, StatusCode::FORBIDDEN);

  // ==== non-admin users: identity kept, config redacted ====

  let fetched = GetSecretProvider { id: sp.id.clone() }
    .resolve(&args(&user))
    .await
    .unwrap();
  assert_eq!(fetched.name, "meta-sp");
  assert_eq!(fetched.kind, SecretProviderKind::Vault);
  assert!(fetched.endpoint.is_empty());
  assert_eq!(fetched.auth_endpoint, None);
  assert_eq!(fetched.credential_id, None);
  assert_eq!(fetched.token_path, None);

  let fetched = GetKeyProvider { id: kp.id.clone() }
    .resolve(&args(&user))
    .await
    .unwrap();
  assert_eq!(fetched.name, "meta-kp");
  assert!(fetched.endpoint.is_empty());
  assert_eq!(fetched.auth_endpoint, None);
  assert_eq!(fetched.kms_id, None);
  assert_eq!(fetched.credential_id, None);
  assert_eq!(fetched.token_path, None);
  assert_eq!(fetched.certificate_path, None);
  assert_eq!(fetched.certificate_key_path, None);

  let fetched = GetEncryptionKey { id: key.id.clone() }
    .resolve(&args(&user))
    .await
    .unwrap();
  assert_eq!(fetched.name, "meta-disk-key");
  assert_eq!(fetched.path, None);
  assert_eq!(fetched.key_id, None);

  let fetched = GetFilesystemProvider { id: fp.id.clone() }
    .resolve(&args(&user))
    .await
    .unwrap();
  assert_eq!(fetched.name, "meta-fp");
  assert!(fetched.endpoint.is_empty());
  assert_eq!(fetched.token_path, None);

  // List rows carry the same redaction as the gets.
  let providers = ListSecretProviders {
    terms: Vec::new(),
    limit: Some(0),
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
  }
  .resolve(&args(&user))
  .await
  .unwrap();
  let row = providers
    .iter()
    .find(|p| p.name == "meta-sp")
    .expect("non-admin provider list must include every provider");
  assert!(row.endpoint.is_empty());
  assert_eq!(row.token_path, None);
  let providers = ListKeyProviders {
    terms: Vec::new(),
    limit: Some(0),
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
  }
  .resolve(&args(&user))
  .await
  .unwrap();
  let row = providers.iter().find(|p| p.name == "meta-kp").unwrap();
  assert!(row.endpoint.is_empty());
  assert_eq!(row.certificate_path, None);
  let providers = ListFilesystemProviders {
    terms: Vec::new(),
    limit: Some(0),
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
  }
  .resolve(&args(&user))
  .await
  .unwrap();
  let row = providers.iter().find(|p| p.name == "meta-fp").unwrap();
  assert!(row.endpoint.is_empty());
  assert_eq!(row.token_path, None);

  // Selectors keep working: the full key list resolves by name,
  // with the config redacted on every row.
  let keys = list_keys().resolve(&args(&user)).await.unwrap();
  let row = keys
    .iter()
    .find(|k| k.name == "meta-disk-key")
    .expect("non-admin key list must include every key");
  assert_eq!(row.path, None);

  // ==== mappings scope to policy-granted environments ====

  let mappings = ListSecretMappings {
    terms: Vec::new(),
    limit: Some(0),
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
    provider: None,
    environment: None,
  }
  .resolve(&args(&user))
  .await
  .unwrap();
  assert!(
    mappings.iter().any(|m| m.id.0 == mapping_granted.id.0),
    "granted environment's mapping must be listed"
  );
  assert!(
    !mappings.iter().any(|m| m.id.0 == mapping_other.id.0),
    "ungranted environment's mapping must be filtered"
  );
  GetSecretMapping {
    id: mapping_granted.id.clone(),
  }
  .resolve(&args(&user))
  .await
  .unwrap();
  let err = GetSecretMapping {
    id: mapping_other.id.clone(),
  }
  .resolve(&args(&user))
  .await
  .err()
  .unwrap();
  assert_eq!(err.status, StatusCode::FORBIDDEN);

  // The scoping runs in SQL before paging: a limit-1 first page
  // holds a granted row, never an invisible ungranted one.
  let mappings = ListSecretMappings {
    terms: Vec::new(),
    limit: Some(1),
    page: Some(0),
    sort_by: Default::default(),
    sort_desc: None,
    provider: Some(sp.id.clone()),
    environment: None,
  }
  .resolve(&args(&user))
  .await
  .unwrap();
  assert_eq!(mappings.len(), 1);
  assert_eq!(mappings[0].id.0, mapping_granted.id.0);

  // ==== Search and GetCounts serve the same tier ====

  let results = cicada_client::api::read::Search {
    keyword: String::from("meta-"),
  }
  .resolve(&args(&user))
  .await
  .unwrap();
  let row = results
    .secret_providers
    .iter()
    .find(|p| p.name == "meta-sp")
    .expect("search must surface the provider for non-admins");
  assert!(row.endpoint.is_empty());
  assert_eq!(row.token_path, None);
  let row = results
    .key_providers
    .iter()
    .find(|p| p.name == "meta-kp")
    .expect("search must surface the key provider for non-admins");
  assert!(row.endpoint.is_empty());
  let row = results
    .encryption_keys
    .iter()
    .find(|k| k.name == "meta-disk-key")
    .expect("search must surface the encryption key for non-admins");
  assert_eq!(row.path, None);
  let row = results
    .filesystem_providers
    .iter()
    .find(|p| p.name == "meta-fp")
    .expect("search must surface the fs provider for non-admins");
  assert!(row.endpoint.is_empty());
  assert!(
    !results
      .secret_mappings
      .iter()
      .any(|m| m.id.0 == mapping_other.id.0),
    "search must not surface ungranted environments' mappings"
  );

  // The mapping count matches the scoped listing, not the table.
  let counts = cicada_client::api::read::GetCounts {}
    .resolve(&args(&user))
    .await
    .unwrap();
  assert_eq!(counts.secret_mappings, 1);
  let admin_counts = cicada_client::api::read::GetCounts {}
    .resolve(&args(&admin))
    .await
    .unwrap();
  assert!(admin_counts.secret_mappings >= 2);

  // ==== admins: everything, unredacted ====

  let fetched = GetSecretProvider { id: sp.id.clone() }
    .resolve(&args(&admin))
    .await
    .unwrap();
  assert_eq!(fetched.endpoint, "https://vault.example.com:8200");
  assert_eq!(
    fetched.token_path.as_deref(),
    Some("/run/secrets/vault-token")
  );
  let fetched = GetEncryptionKey { id: key.id.clone() }
    .resolve(&args(&admin))
    .await
    .unwrap();
  assert_eq!(
    fetched.path.as_deref(),
    Some("/var/lib/cicada/keys/meta.key")
  );
  let mappings = ListSecretMappings {
    terms: Vec::new(),
    limit: Some(0),
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
    provider: None,
    environment: None,
  }
  .resolve(&args(&admin))
  .await
  .unwrap();
  assert!(mappings.iter().any(|m| m.id.0 == mapping_other.id.0));
}
