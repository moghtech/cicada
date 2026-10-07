//! Database integration tests.
//!
//! Run with a Postgres server available:
//! `DATABASE_URL=postgres://user:pass@localhost:5432/postgres cargo test -p cicada_core`
//!
//! `#[sqlx::test]` creates an isolated database per test. The query
//! layer uses a process-global pool, so all scenarios run
//! sequentially inside a single test ([full_db_suite]), split by
//! subject into the submodules here. The shared fixtures / helpers
//! live in this file.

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

/// The request ip the auth suites present when the whitelist is
/// not under test (every whitelist here is either empty or names
/// this ip).
pub(crate) const TEST_IP: std::net::IpAddr =
  std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 1, 2, 3));

mod admin_gates;
mod archive;
mod auth;
mod auth_audit;
mod checkpoints;
pub(crate) mod cicada_mock;
mod cicada_remote;
mod cidr;
mod content_reads;
mod devices;
mod encryption;
mod encryption_keys;
mod endpoint_reentry;
mod environments;
mod filesystem_providers;
mod first_key;
mod folder_sync;
mod followups;
mod guards;
mod init_admin;
mod key_providers;
mod key_rotation;
mod listing;
mod login_providers;
mod logs;
mod nodes;
mod policies;
mod recovery_keys;
mod rewrap_races;
mod schema_checks;
mod secret_mappings;
mod secret_providers;
mod signing_keys;
mod supporter;
mod tokens;
mod users;
mod workload_identity;
mod ws;

use admin_gates::*;
use archive::*;
use auth::*;
use auth_audit::*;
use checkpoints::*;
use cicada_remote::*;
use cidr::*;
use content_reads::*;
use devices::*;
use encryption::*;
use encryption_keys::*;
use endpoint_reentry::*;
use environments::*;
use filesystem_providers::*;
use first_key::*;
use folder_sync::*;
use followups::*;
use guards::*;
use init_admin::*;
use key_providers::*;
use key_rotation::*;
use listing::*;
use login_providers::*;
use logs::*;
use nodes::*;
use policies::*;
use recovery_keys::*;
use rewrap_races::*;
use schema_checks::*;
use secret_mappings::*;
use secret_providers::*;
use signing_keys::*;
use supporter::*;
use tokens::*;
use users::*;
use workload_identity::*;
use ws::*;

fn encrypted_data(tag: &str) -> EncryptedData {
  EncryptedData {
    key: format!("{tag}-key"),
    key_nonce: format!("{tag}-key-nonce"),
    data: format!("{tag}-data"),
    data_nonce: format!("{tag}-data-nonce"),
  }
}

/// A public key for a test device: a valid Ed25519 public key in
/// the canonical form (base64 spki der), which is all the device
/// write layer stores (`query::device::normalize_public_key`).
/// Derived from `label` (its SHA-256 is the key's seed): the same
/// label is the same key, another label another key. A key belongs
/// to one credential (409 for a second), so like names the labels
/// are unique across suites.
pub(crate) fn test_public_key(label: &str) -> String {
  use sha2::Digest as _;
  let seed: [u8; 32] = sha2::Sha256::digest(label).into();
  mogh_pki::Pkcs8PrivateKey::from_raw_bytes(
    mogh_pki::PkiKind::Signature,
    &seed,
  )
  .unwrap()
  .compute_public_key(mogh_pki::PkiKind::Signature)
  .unwrap()
  .into_inner()
}

/// A public key (base64 spki der) as pem, the form of the `.pub`
/// file beside a key file.
pub(crate) fn test_public_key_pem(public_key: &str) -> String {
  mogh_pki::SpkiPublicKey::from(String::from(public_key)).as_pem()
}

/// An X25519 public key (base64 spki der), as device and onboarding
/// keys were before requests were signed with Ed25519: well formed,
/// and no key the device write layer stores (400).
pub(crate) fn test_x25519_public_key() -> String {
  mogh_pki::EncodedKeyPair::generate(mogh_pki::PkiKind::Mutual)
    .unwrap()
    .public
    .into_inner()
}

/// The active environment at the path, if any: `get_environment`
/// with its 404 folded into `None`.
pub(crate) async fn find_environment_by_path(
  path: &str,
) -> mogh_error::Result<
  Option<cicada_client::entities::environment::EnvironmentRecord>,
> {
  match query::environment::get_environment(path).await {
    Ok(environment) => Ok(Some(environment)),
    Err(e) if e.status == mogh_error::StatusCode::NOT_FOUND => {
      Ok(None)
    }
    Err(e) => Err(e),
  }
}

/// The active environment with the name, created on first use —
/// secrets and mappings reference environments by id.
async fn environment(name: &str) -> EnvironmentId {
  match find_environment_by_path(name).await.unwrap() {
    Some(environment) => environment.id,
    None => {
      query::environment::create_environment(CreateEnvironment {
        parent: None,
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

/// Helper: the raw uuid of a typed provider id (mapping create
/// queries take uuids).
fn id_uuid_of(
  id: &cicada_client::entities::secret_provider::SecretProviderId,
) -> uuid::Uuid {
  crate::db::sql::id_uuid(id).unwrap()
}

/// The create body of a plain (local, unkeyed, default settings)
/// filesystem.
fn filesystem_body(
  name: &str,
) -> cicada_client::api::write::CreateFilesystem {
  cicada_client::api::write::CreateFilesystem {
    source_environments: None,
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

/// A plain (local, unkeyed, default settings) filesystem, created.
async fn filesystem(
  name: &str,
) -> cicada_client::entities::filesystem::FilesystemRecord {
  query::filesystem::create_filesystem(filesystem_body(name))
    .await
    .unwrap()
}

/// A [filesystem] under the given encryption key.
async fn keyed_filesystem(
  name: &str,
  key: &cicada_client::entities::encryption_key::EncryptionKeyId,
) -> cicada_client::entities::filesystem::FilesystemRecord {
  query::filesystem::create_filesystem(
    cicada_client::api::write::CreateFilesystem {
      encryption_key: Some(key.clone()),
      ..filesystem_body(name)
    },
  )
  .await
  .unwrap()
}

/// A node under `parent` (inode; 1 = root) in the filesystem, with
/// default settings.
async fn node(
  filesystem: &cicada_client::entities::filesystem::FilesystemId,
  parent: u64,
  name: &str,
  kind: NodeKind,
) -> cicada_client::entities::node::NodeRecord {
  query::node::create_node(query::node::CreateNodeQuery {
    filesystem: filesystem.clone(),
    parent,
    name: String::from(name),
    kind,
    perm: None,
    checkpointing: None,
    interpolation: None,
  })
  .await
  .unwrap()
}

/// The create query for a Disk kind encryption key (placeholder
/// verification: never initialized).
fn disk_key_query(
  name: &str,
) -> query::encryption_key::CreateEncryptionKeyQuery {
  query::encryption_key::CreateEncryptionKeyQuery {
    kms: false,
    name: String::from(name),
    kind:
      cicada_client::entities::encryption_key::EncryptionKeyKind::Disk,
    key: None,
    path: Some(format!("/var/lib/cicada/{name}.key")),
    provider: None,
    key_id: None,
    verification: String::from("verification"),
    verification_encrypted: String::from("verification-encrypted"),
    verification_nonce: String::from("verification-nonce"),
    cipher: Default::default(),
    default: false,
    app: false,
  }
}

/// The update making an encryption key the instance default (or
/// taking the flag off it), everything else unchanged.
fn set_default_key(
  id: &cicada_client::entities::encryption_key::EncryptionKeyId,
  default: bool,
) -> cicada_client::api::write::UpdateEncryptionKey {
  cicada_client::api::write::UpdateEncryptionKey {
    kms: None,
    cipher: None,
    id: id.clone(),
    name: None,
    path: None,
    provider: None,
    default: Some(default),
    app: None,
  }
}

/// The update making an encryption key the app key (or taking the
/// flag off it), everything else unchanged.
fn set_app_key(
  id: &cicada_client::entities::encryption_key::EncryptionKeyId,
  app: bool,
) -> cicada_client::api::write::UpdateEncryptionKey {
  cicada_client::api::write::UpdateEncryptionKey {
    app: Some(app),
    default: None,
    ..set_default_key(id, false)
  }
}

/// The update flagging an encryption key for the WrapKey /
/// UnwrapKey api (or unflagging it), everything else unchanged.
fn set_kms_key(
  id: &cicada_client::entities::encryption_key::EncryptionKeyId,
  kms: bool,
) -> cicada_client::api::write::UpdateEncryptionKey {
  cicada_client::api::write::UpdateEncryptionKey {
    kms: Some(kms),
    default: None,
    ..set_default_key(id, false)
  }
}

/// A Disk kind encryption key row, see [disk_key_query].
async fn disk_key(
  name: &str,
) -> cicada_client::entities::encryption_key::EncryptionKeyRecord {
  query::encryption_key::create_encryption_key(disk_key_query(name))
    .await
    .unwrap()
}

/// Write resolver args for a plain (non token, non api key)
/// session.
fn write_args(
  client: crate::auth::middleware::Client,
) -> crate::api::write::WriteArgs {
  crate::api::write::WriteArgs {
    client,
    ip: TEST_IP,
    api_key: None,
    token: None,
    device_key: None,
  }
}

/// The audit log rows whose method matches `method` (a substring
/// search), once at least `count` landed: recording runs on a
/// spawned task.
async fn wait_logs(
  method: &str,
  count: usize,
) -> Vec<cicada_client::entities::log::LogRecord> {
  for _ in 0..250 {
    let logs = query::log::list_logs(
      query::log::LogFilters::default(),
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

/// Read resolver args for a plain session.
fn read_args(
  client: crate::auth::middleware::Client,
) -> crate::api::ReadArgs {
  crate::api::ReadArgs {
    client,
    token: None,
    device_key: None,
  }
}

/// Two-stage delete (archive, then purge) of a filesystem.
async fn purge_fs(
  id: &cicada_client::entities::filesystem::FilesystemId,
) {
  query::filesystem::delete_filesystem(id.clone())
    .await
    .unwrap();
  query::filesystem::delete_filesystem(id.clone())
    .await
    .unwrap();
}

/// Two-stage delete (archive, then purge) of an environment.
async fn purge_env(id: &EnvironmentId) {
  query::environment::delete_environment(id.clone())
    .await
    .unwrap();
  query::environment::delete_environment(id.clone())
    .await
    .unwrap();
}

/// Two-stage delete (archive, then purge) of an encryption key,
/// dropping any seeded key material with it.
async fn purge_key(
  id: &cicada_client::entities::encryption_key::EncryptionKeyId,
) {
  query::encryption_key::delete_encryption_key(id.0.clone())
    .await
    .unwrap();
  query::encryption_key::delete_encryption_key(id.0.clone())
    .await
    .unwrap();
  crate::encryption::encryption_keys().remove(&id.0);
}

/// The one database test: every suite runs in order on the shared
/// pool.
///
/// The order is a contract, not a convenience — suites share one
/// database and several depend on what earlier ones left behind:
///
/// - `bootstrap_race_suite` then `users_suite` first: both assert
///   on an empty users table (the bootstrap one empties it again),
///   and `users_suite` seeds the users later suites look up by
///   name.
/// - `encryption_keys_suite` returns the instance default key,
///   which `default_encryption_key_suite`, `checkpoints_suite`,
///   `checkpoint_versions_suite`, `encryption_key_usage_suite`,
///   `filesystem_key_rotation_suite`, `environments_suite` and
///   `fingerprint_suite` take as a parameter.
/// - `nodes_suite` returns the filesystem `policies_suite` grants.
/// - `pagination_suite` / `search_suite` assert exact listings, so
///   they run before the suites that add rows to the same tables.
/// - `secret_providers_suite` runs before `key_providers_suite`
///   (both count provider rows) and both before the archive and
///   sorting suites, which reuse the provider fixtures they leave.
/// - `filesystem_providers_suite` leaves the managed filesystem
///   `managed_archive_purge_suite` purges.
/// - `logs_suite`, `logs_retention_suite` and `audit_enrich_suite`
///   in that order: each starts on the empty logs table the
///   previous one leaves, and audit rows are counted per method
///   name, so a suite must not reuse another's.
/// - `ws_interest_suite` after `permissions_suite` (the interest
///   is the permission layer applied to declared mounts) and
///   `resolver_guards_suite` after `metadata_read_suite`: both
///   purge their own fixtures, and the guards suite counts
///   nothing, so they only need the audit suites out of the way.
/// - `sorting_suite` runs late: it exercises whole-table listings
///   and relies on the rows every earlier suite left.
/// - The resolver gate / content read / rotation / mapping suites
///   (`admin_gate_suite` through `secret_mapping_update_suite`)
///   run right after it: they purge their fixtures but leave their
///   users and devices behind, and `read_audit_suite` counts audit
///   rows by its own actor only.
/// - `vault_kv_suite` last, from the vault module (it purges its
///   own fixtures).
/// - `cicada_remote_suite` after everything: it serves this Core's
///   api on a loopback port as the remote of its Cicada providers
///   and leaves those rows behind (the earlier suites keep row
///   creating Cicada cases out, for the exact listings), and its
///   auth failures spend the 127.0.0.1 auth limiter budget.
///
/// Names (users, filesystems, environments, keys, providers) are
/// unique across suites: most tables carry unique-name indexes,
/// and a suite's fixtures outlive it unless it purges them.
#[sqlx::test(migrator = "crate::db::MIGRATOR")]
async fn full_db_suite(pool: PgPool) {
  crate::db::set_pool(pool);

  // Stack: this one future is only ~18 KiB, but in unoptimized
  // builds every level of the poll chain keeps all of its
  // temporaries alive, and the peak was measured at 2-3 MiB —
  // past the 2 MiB test-thread default (boxing each suite here
  // bought ~1 MiB, no more). `.cargo/config.toml` reserves 16 MiB
  // per test thread instead, so suites can keep growing.

  // First: it needs the empty encryption_keys table of a new
  // install.
  first_key_suite().await;
  // On the empty users table of a new install, left empty.
  init_admin_suite().await;
  bootstrap_race_suite().await;
  users_suite().await;
  let encryption_key = encryption_keys_suite().await;
  default_encryption_key_suite(&encryption_key).await;
  let filesystem = nodes_suite().await;
  checkpoints_suite(&encryption_key).await;
  checkpoint_versions_suite(&encryption_key).await;
  api_tokens_suite().await;
  list_api_tokens_suite().await;
  pagination_suite().await;
  search_suite().await;
  secret_providers_suite().await;
  key_providers_suite().await;
  key_chain_suite().await;
  self_loading_suite().await;
  filesystem_providers_suite().await;
  managed_archive_purge_suite().await;
  batch_restore_suite().await;
  batch_restore_families_suite().await;
  batch_permission_filter_suite().await;
  batch_delete_suite().await;
  archive_visibility_suite().await;
  inode_allocation_suite().await;
  node_writes_suite().await;
  node_size_suite().await;
  key_initialization_suite().await;
  encryption_key_delete_suite().await;
  encryption_key_usage_suite(&encryption_key).await;
  filesystem_key_rotation_suite(&encryption_key).await;
  environments_suite(&encryption_key).await;
  environment_tree_suite().await;
  devices_suite().await;
  device_keys_suite().await;
  device_key_expiry_suite().await;
  recovery_keys_suite().await;
  archive_suite().await;
  policies_suite(&filesystem).await;
  groups_suite().await;
  logs_suite().await;
  logs_retention_suite().await;
  audit_enrich_suite().await;
  permissions_suite().await;
  ws_interest_suite().await;
  token_auth_suite().await;
  auth_client_suite().await;
  api_key_auth_suite().await;
  cidr_whitelist_suite().await;
  metadata_read_suite().await;
  resolver_guards_suite().await;
  encryption_suite().await;
  secret_move_rotation_suite().await;
  fingerprint_suite(&encryption_key).await;
  env_file_suite().await;
  folder_sync_suite().await;
  sorting_suite().await;
  admin_gate_suite().await;
  app_key_gate_suite().await;
  kms_flag_gate_suite().await;
  login_secret_gate_suite().await;
  supporter_suite().await;
  filesystem_update_gate_suite().await;
  content_read_guard_suite().await;
  read_audit_suite().await;
  key_wide_rotation_suite().await;
  secret_mapping_update_suite().await;
  schema_checks_suite().await;
  host_path_gate_suite().await;
  endpoint_reentry_suite().await;
  lookup_and_validation_suite().await;
  lock_races_suite().await;
  move_races_suite().await;
  rewrap_races_suite().await;
  crate::api::vault_kv_suite().await;
  crate::api::vault_auth_suite().await;
  workload_identity_suite().await;
  auth_audit_suite().await;
  // After the workload identity suite (whose prune takes every
  // workload user without a rule, the one here included).
  signing_keys_suite().await;
  workload_sync_audit_suite().await;
  // Last: they leave more super admins behind. The remainder
  // suite needs an instance holding no other app secret, which the
  // login providers suite leaves.
  login_providers_suite().await;
  app_key_remainder_suite().await;
  cicada_remote_suite().await;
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
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  crate::auth::middleware::Client::User(
    query::user::get_user_entity(user.id.0).await.unwrap(),
  )
}

/// A super admin client (usernames must be unique across suites).
/// Stays a super admin: the last one can't be stood down.
async fn super_admin_client(
  username: &str,
) -> crate::auth::middleware::Client {
  let user = query::user::create_user(CreateUser {
    username: String::from(username),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: Some(true),
    super_admin: Some(true),
    cidr_whitelist: None,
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
      kms: false,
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
      cipher: Default::default(),
      default: false,
      app: false,
    },
  )
  .await
  .unwrap();
  crate::encryption::encryption_keys().insert(
    key.id.0.clone(),
    mogh_encryption::Key::from_bytes(&mut [byte; 32]),
    Default::default(),
  );
  key
}
