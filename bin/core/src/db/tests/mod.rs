//! Database integration tests.
//!
//! Run with a Postgres server available:
//! `DATABASE_URL=postgres://user:pass@localhost:5432/postgres cargo test -p cicada_core`
//!
//! Some suites only, comma separated (see [runner::SELECTION_VAR]):
//! `CICADA_DB_SUITE=logs_suite cargo test -p cicada_core full_db_suite`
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
    capability::Capability,
    checkpoint::{CheckpointId, CheckpointTarget},
    environment::EnvironmentId,
    external_login::ExternalLoginKind,
    node::{NodeId, NodeKind},
    policy::SCOPE_ALL,
    typeid::ResourceId,
    user::UserId,
  },
};
use sqlx::PgPool;

use crate::db::{
  query,
  sql::{Page, Sort},
};

/// A policy scope (`CreatePolicy::environments` and the like) of
/// typed ids.
pub(crate) fn scope<Id: ResourceId>(
  ids: Option<Vec<Id>>,
) -> Option<Vec<String>> {
  ids.map(|ids| {
    ids.into_iter().map(|id| id.id_str().to_string()).collect()
  })
}

/// The permission suites' check of a filesystem: `file:read`, or
/// with `write` `file:update`.
pub(crate) async fn ensure_client_filesystem_permission(
  client: &crate::auth::middleware::Client,
  filesystem: cicada_client::entities::filesystem::FilesystemId,
  write: bool,
) -> mogh_error::Result<()> {
  let capability = if write {
    Capability::FileUpdate
  } else {
    Capability::FileRead
  };
  crate::permission::ensure_permission(
    client,
    capability,
    &filesystem,
  )
  .await
}

/// The permission suites' check of an environment: `secret:read`,
/// or with `write` `secret:update`.
pub(crate) async fn ensure_client_secret_permission(
  client: &crate::auth::middleware::Client,
  environment: &EnvironmentId,
  write: bool,
) -> mogh_error::Result<()> {
  let capability = if write {
    Capability::SecretUpdate
  } else {
    Capability::SecretRead
  };
  crate::permission::ensure_permission(
    client,
    capability,
    environment,
  )
  .await
}

/// The secret writes short of the purge (what `writer` holds on
/// secrets).
pub(crate) const SECRET_WRITES: &[Capability] = &[
  Capability::SecretCreate,
  Capability::SecretUpdate,
  Capability::SecretRename,
  Capability::SecretMove,
  Capability::SecretDelete,
  Capability::SecretRestore,
];

/// The file writes short of the purge (what `writer` holds on
/// files).
pub(crate) const FILE_WRITES: &[Capability] = &[
  Capability::FileCreate,
  Capability::FileUpdate,
  Capability::FileRename,
  Capability::FileMove,
  Capability::FileDelete,
  Capability::FileRestore,
];

/// The policy scope of everything of a kind: `["*"]`.
pub(crate) fn scope_all() -> Option<Vec<String>> {
  Some(vec![String::from(SCOPE_ALL)])
}

/// The request ip the auth suites present when the whitelist is
/// not under test (every whitelist here is either empty or names
/// this ip).
pub(crate) const TEST_IP: std::net::IpAddr =
  std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 1, 2, 3));

mod access_inspection;
mod admin_gates;
mod archive;
mod auth;
mod auth_audit;
mod checkpoints;
pub(crate) mod cicada_mock;
mod cicada_remote;
mod cidr;
mod cipher_conversion;
mod config_columns;
mod content_reads;
mod core_id;
mod decisions;
mod delegation;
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
mod health;
mod hook_runs;
mod init_admin;
mod key_archive_races;
mod key_providers;
mod key_rotation;
mod key_status;
mod labels;
mod listing;
pub(crate) mod logged;
mod login_providers;
mod logs;
mod nodes;
mod onboarding_tokens;
mod paths;
mod payloads;
mod policies;
mod provider_cache;
mod provider_credentials;
mod provider_identity;
mod provider_kinds;
mod read_gates;
mod recovery_keys;
mod retention;
mod rewrap_races;
mod roles;
mod rotation_sync;
mod runner;
mod schema_checks;
mod secret_mappings;
mod secret_providers;
mod signing_keys;
mod split_keys;
mod subtrees;
mod supporter;
mod test_dir;
mod tokens;
mod users;
pub(crate) mod vault_mock;
mod workload_identity;
mod write_api;
mod ws;

use access_inspection::*;
use admin_gates::*;
use archive::*;
use auth::*;
use auth_audit::*;
use checkpoints::*;
use cicada_remote::*;
use cidr::*;
use cipher_conversion::*;
use config_columns::*;
use content_reads::*;
use core_id::*;
use decisions::*;
use delegation::*;
use devices::*;
use encryption::*;
use encryption_keys::*;
use endpoint_reentry::*;
use environments::*;
use filesystem_providers::*;
use first_key::*;
use folder_sync::*;
use followups::*;
// For the Vault suites, which live in `api::vault`.
pub(crate) use followups::{assert_blocked, backend_pid};
use guards::*;
use health::*;
use hook_runs::*;
use init_admin::*;
use key_archive_races::*;
use key_providers::*;
use key_rotation::*;
use key_status::*;
use labels::*;
use listing::*;
use login_providers::*;
use logs::*;
use nodes::*;
use onboarding_tokens::*;
use paths::*;
use payloads::*;
use policies::*;
use provider_cache::*;
use provider_credentials::*;
use provider_identity::*;
use provider_kinds::*;
use read_gates::*;
use recovery_keys::*;
use retention::*;
use rewrap_races::*;
use roles::*;
use rotation_sync::*;
use schema_checks::*;
use secret_mappings::*;
use secret_providers::*;
use signing_keys::*;
use split_keys::*;
use subtrees::*;
use supporter::*;
use test_dir::TestDir;
use tokens::*;
use users::*;
use workload_identity::*;
use write_api::*;
use ws::*;

/// A provider's inline credential as the write api seals it: the
/// credential parts as JSON, here a token alone (what every kind
/// but OvhKms stores).
fn inline_token(token: &str) -> Vec<u8> {
  serde_json::to_vec(&crate::clients::KeyCredential {
    token: Some(secrecy::SecretString::from(token)),
    certificate: None,
  })
  .unwrap()
}

/// A placeholder envelope, which opens under no key. Its data layer
/// has the shape of mogh_encryption's text form (the marker, base64url
/// of `<tag>-data`, a nonce of 24 bytes taken from the tag), as the
/// content tables store their ciphertext as bytes (db::payload) and
/// refuse other text. A distinct tag gives a distinct nonce: the
/// envelope trigger reads an unchanged nonce as a rewrap.
fn encrypted_data(tag: &str) -> EncryptedData {
  use data_encoding::BASE64URL;
  use sha2::Digest as _;
  let nonce = sha2::Sha256::digest(format!("{tag}-data-nonce"));
  EncryptedData {
    key: format!("{tag}-key"),
    key_nonce: format!("{tag}-key-nonce"),
    data: format!(
      "$xchacha20poly1305${}",
      BASE64URL.encode(format!("{tag}-data").as_bytes())
    ),
    data_nonce: BASE64URL.encode(&nonce[..24]),
  }
}

/// A fresh checkpoint id, for the fixtures planting checkpoints
/// with placeholder envelopes ([encrypted_data]); real ones come
/// from [encrypt_checkpoint](crate::encryption::encrypt_checkpoint).
fn checkpoint_id() -> CheckpointId {
  CheckpointId::from_u128(crate::db::sql::new_id().as_u128())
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
        checkpoint_retention: None,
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
  id: &cicada_client::entities::provider::ProviderId,
) -> uuid::Uuid {
  crate::db::sql::id_uuid(id).unwrap()
}

/// The create body of a plain (local, unkeyed, default settings)
/// filesystem.
fn filesystem_body(
  name: &str,
) -> cicada_client::api::write::CreateFilesystem {
  cicada_client::api::write::CreateFilesystem {
    checkpoint_retention: None,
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
) -> crate::db::records::NodeRecord {
  query::node::create_node(query::node::CreateNodeQuery {
    checkpoint_retention: None,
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
    parts: None,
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
    key: None,
    token: None,
    device_key: None,
    authenticated_at: None,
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
    found_node: Default::default(),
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
pub(crate) async fn purge_key(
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

/// Runs a suite of [full_db_suite] through its [runner], named
/// after its function: `suite!(suites, users_suite())`. `input`
/// runs a suite whose result later suites take, whatever the
/// selection ([runner::Suites::input]); a suite taking `&result` is
/// skipped (and reported) when that one failed.
macro_rules! suite {
  ($suites:ident, input $suite:ident()) => {
    $suites.input(stringify!($suite), $suite()).await
  };
  ($suites:ident, $suite:ident(&$input:ident)) => {
    match &$input.value {
      Some(input) => {
        $suites.run(stringify!($suite), $suite(input)).await
      }
      None => $suites.skip(stringify!($suite), $input.suite),
    }
  };
  ($suites:ident, $suite:ident()) => {
    $suites.run(stringify!($suite), $suite()).await
  };
}

/// The one database test: every suite runs in order on the shared
/// pool. A failing suite does not stop the run: its panic is caught
/// ([runner]), the suites after it still run, and the test fails at
/// the end listing every failed suite with its panic message.
/// [runner::SELECTION_VAR] runs the named suites only (and the
/// input suites, whose results others take), for local iteration.
/// Each suite is also correct when it is the only selected suite. A
/// suite that uses rows of an earlier suite makes these rows when
/// they are not in the database (for example [ensure_base_policy]).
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
/// - `git_partial_sync_suite` after `filesystem_providers_suite`
///   (which counts provider rows from an empty table); it purges
///   the nodes its syncs archive, since `archive_suite` asserts an
///   empty node archive. `repo_cache_gc_suite` likewise purges
///   every filesystem and provider it creates.
/// - `logs_suite`, `logs_retention_suite` and `audit_enrich_suite`
///   in that order: each starts on the empty logs table the
///   previous one leaves, and audit rows are counted per method
///   name, so a suite must not reuse another's.
///   `logs_id_filter_suite` and `logs_page_cap_suite` follow: they
///   delete their own rows.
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
/// - `vault_kv_suite` (from the vault module, it purges its own
///   fixtures), then the Vault, workload and auth suites, in the
///   order the comments at their registration give:
///   `signing_keys_suite` and `workload_sync_audit_suite` after
///   `workload_identity_suite` (whose prune takes every workload
///   user without a rule), and `login_providers_suite` then
///   `app_key_remainder_suite` late, as they leave more admins
///   behind (the remainder suite needs an instance holding no other
///   app secret, which the login providers suite leaves).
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
  use crate::api::{
    read::suites::{
      environment_keys_suite, environment_list_suite,
      grant_resolution_suite, node_info_suite, node_lookup_suite,
      read_bounds_suite,
    },
    vault_auth_suite, vault_capability_suite, vault_kv_suite,
    vault_retention_suite,
  };

  crate::db::set_pool(pool);
  // The built-in role rows, as Core writes them at startup: the
  // suites' policies grant built-in roles by name.
  crate::db::query::role::sync_builtin_roles().await.unwrap();
  // The repository caches of the git providers (a folder of this
  // process in the temp dir, see `git::cache_root`) go at the end,
  // also after a suite that failed.
  let _repo_caches =
    TestDir::removing(crate::filesystem_providers::git::cache_root());

  // Stack: this one future is only ~18 KiB, but in unoptimized
  // builds every level of the poll chain keeps all of its
  // temporaries alive. The peak, the Vault KV suite's, was measured
  // at 2-3 MiB once, and just over 16 MiB by 2026-11 — far past the
  // 2 MiB test-thread default (boxing each suite, as the runner
  // does, bought ~1 MiB, no more). `.cargo/config.toml` reserves
  // 32 MiB per test thread instead, so suites can keep growing.

  let mut suites = runner::Suites::from_env();

  // First: it needs the empty encryption_keys table of a new
  // install.
  suite!(suites, first_key_suite());
  // On the empty users table of a new install, left empty.
  suite!(suites, init_admin_suite());
  // On the empty policies table of a new install: the base policy
  // the other suites' users hold, as every user of a new install
  // does.
  suite!(suites, base_policy_suite());
  // Reads the catalog only.
  suite!(suites, core_id_suite());
  suite!(suites, bootstrap_race_suite());
  suite!(suites, users_suite());
  let encryption_key = suite!(suites, input encryption_keys_suite());
  suite!(suites, default_encryption_key_suite(&encryption_key));
  let filesystem = suite!(suites, input nodes_suite());
  suite!(suites, checkpoints_suite(&encryption_key));
  suite!(suites, checkpoint_versions_suite(&encryption_key));
  suite!(suites, checkpoint_aad_suite());
  suite!(suites, content_payload_suite());
  suite!(suites, checkpoint_retention_suite());
  suite!(suites, api_tokens_suite());
  suite!(suites, list_api_tokens_suite());
  suite!(suites, pagination_suite());
  suite!(suites, search_suite());
  suite!(suites, group_filters_suite());
  suite!(suites, secret_providers_suite());
  suite!(suites, key_providers_suite());
  suite!(suites, key_chain_suite());
  suite!(suites, provider_kinds_suite());
  suite!(suites, self_loading_suite());
  suite!(suites, filesystem_providers_suite());
  suite!(suites, managed_archive_purge_suite());
  suite!(suites, git_partial_sync_suite());
  suite!(suites, repo_cache_gc_suite());
  suite!(suites, batched_sync_writes_suite());
  suite!(suites, sync_key_rotation_suite());
  suite!(suites, batch_restore_suite());
  suite!(suites, batch_restore_families_suite());
  suite!(suites, batch_permission_filter_suite());
  suite!(suites, batch_delete_suite());
  suite!(suites, archive_visibility_suite());
  suite!(suites, inode_allocation_suite());
  suite!(suites, node_writes_suite());
  suite!(suites, node_size_suite());
  suite!(suites, interpolation_delimiters_suite());
  suite!(suites, interpolation_uninitialized_key_suite());
  suite!(suites, key_initialization_suite());
  suite!(suites, encryption_key_delete_suite());
  suite!(suites, split_keys_suite());
  suite!(suites, split_key_ladder_suite());
  suite!(suites, encryption_key_usage_suite(&encryption_key));
  suite!(suites, filesystem_key_rotation_suite(&encryption_key));
  suite!(suites, environments_suite(&encryption_key));
  suite!(suites, environment_tree_suite());
  suite!(suites, devices_suite());
  suite!(suites, device_keys_suite());
  suite!(suites, device_key_expiry_suite());
  suite!(suites, recovery_keys_suite());
  suite!(suites, hook_runs_suite());
  suite!(suites, archive_suite());
  suite!(suites, wide_subtree_layer_suite());
  suite!(suites, archived_node_pages_suite());
  suite!(suites, archived_write_suite());
  suite!(suites, purge_gate_suite());
  suite!(suites, cross_filesystem_move_suite());
  suite!(suites, policies_suite(&filesystem));
  suite!(suites, write_only_suite());
  suite!(suites, delegation_suite());
  suite!(suites, subtree_scopes_suite());
  suite!(suites, path_scopes_suite());
  suite!(suites, roles_suite());
  suite!(suites, access_inspection_suite());
  suite!(suites, encryption_key_usage_scope_suite());
  suite!(suites, health_suite());
  suite!(suites, groups_suite());
  suite!(suites, username_suite());
  suite!(suites, logs_suite());
  suite!(suites, logs_retention_suite());
  suite!(suites, audit_enrich_suite());
  suite!(suites, logs_id_filter_suite());
  suite!(suites, logs_page_cap_suite());
  suite!(suites, log_error_cap_suite());
  suite!(suites, logs_visibility_suite());
  suite!(suites, permissions_suite());
  suite!(suites, implied_access_suite());
  suite!(suites, filesystem_write_flag_suite());
  suite!(suites, ws_interest_suite());
  suite!(suites, ws_shutdown_suite());
  suite!(suites, token_auth_suite());
  suite!(suites, token_rate_limit_suite());
  suite!(suites, auth_client_suite());
  suite!(suites, api_key_auth_suite());
  suite!(suites, cidr_whitelist_suite());
  suite!(suites, metadata_read_suite());
  suite!(suites, resolver_guards_suite());
  suite!(suites, encryption_suite());
  suite!(suites, secret_move_rotation_suite());
  suite!(suites, secret_rechecks_suite());
  suite!(suites, fingerprint_suite(&encryption_key));
  suite!(suites, env_file_suite());
  suite!(suites, folder_sync_suite());
  suite!(suites, batched_folder_sync_suite());
  // After the folder sync suites: it syncs too, and they count
  // every SyncFilesystemFiles audit row.
  suite!(suites, node_path_limit_suite());
  suite!(suites, sorting_suite());
  suite!(suites, admin_gate_suite());
  suite!(suites, read_gate_suite());
  suite!(suites, interpolated_metadata_gate_suite());
  suite!(suites, app_key_gate_suite());
  suite!(suites, kms_flag_gate_suite());
  suite!(suites, kms_grant_suite());
  suite!(suites, login_secret_gate_suite());
  suite!(suites, key_provider_gate_suite());
  suite!(suites, supporter_suite());
  suite!(suites, expired_session_suite());
  suite!(suites, end_user_sessions_suite());
  suite!(suites, unlink_guard_suite());
  suite!(suites, workload_credentials_suite());
  // Both purge their fixtures (devices, keys, the issuer); the
  // token suite spends the exchange limiter budget of ips of its
  // own.
  suite!(suites, ephemeral_devices_suite());
  suite!(suites, onboarding_tokens_suite());
  suite!(suites, filesystem_update_gate_suite());
  suite!(suites, content_read_guard_suite());
  suite!(suites, archived_read_suite());
  suite!(suites, read_audit_suite());
  suite!(suites, read_bounds_suite());
  suite!(suites, environment_list_suite());
  suite!(suites, environment_keys_suite());
  suite!(suites, node_lookup_suite());
  suite!(suites, grant_resolution_suite());
  suite!(suites, node_info_suite());
  suite!(suites, key_wide_rotation_suite());
  suite!(suites, chunked_rotation_suite());
  suite!(suites, rewrap_updated_at_suite());
  suite!(suites, unreadable_data_rotation_suite());
  suite!(suites, cipher_conversion_suite());
  suite!(suites, secret_mapping_update_suite());
  suite!(suites, mapped_secret_list_suite());
  suite!(suites, provider_cache_suite());
  suite!(suites, keyed_fingerprint_suite());
  suite!(suites, schema_checks_suite());
  // After the schema checks, whose plans read the statistics
  // of the tables these suites add rows to.
  suite!(suites, key_status_suite());
  suite!(suites, provider_credentials_suite());
  suite!(suites, key_rotation_sync_suite());
  suite!(suites, key_archive_sync_suite());
  suite!(suites, host_path_gate_suite());
  suite!(suites, endpoint_reentry_suite());
  suite!(suites, provider_identity_suite());
  suite!(suites, config_columns_suite());
  suite!(suites, lookup_and_validation_suite());
  suite!(suites, labels_suite());
  suite!(suites, lock_races_suite());
  suite!(suites, move_races_suite());
  suite!(suites, rewrap_races_suite());
  suite!(suites, key_archive_races_suite());
  suite!(suites, filesystem_provider_delete_races_suite());
  suite!(suites, vault_key_create_suite());
  suite!(suites, key_provider_test_backoff_suite());
  suite!(suites, plain_names_suite());
  // The write api rules of the 2026-10-08 audit: after the audit
  // suites (some count the records these leave).
  suite!(suites, onboarding_key_minting_suite());
  suite!(suites, api_key_responses_suite());
  suite!(suites, canonical_id_guard_suite());
  suite!(suites, refused_key_client_audit_suite());
  suite!(suites, copy_node_rules_suite());
  suite!(suites, create_user_password_suite());
  suite!(suites, partial_commit_events_suite());
  suite!(suites, interpolated_write_answer_suite());
  suite!(suites, batch_gate_queries_suite());
  suite!(suites, batch_audit_suite());
  suite!(suites, provider_events_suite());
  suite!(suites, batch_delete_order_suite());
  suite!(suites, referenced_provider_rules_suite());
  suite!(suites, refresh_status_suite());
  suite!(suites, test_action_status_suite());
  suite!(suites, batch_answer_order_suite());
  suite!(suites, span_bounds_suite());
  // The rules decided after the audit (FX-C-D1).
  suite!(suites, chosen_onboarding_key_suite());
  suite!(suites, node_perm_range_suite());
  suite!(suites, uninitialized_key_node_read_suite());
  suite!(suites, uninitialized_key_secret_read_suite());
  suite!(suites, vault_settings_suite());
  suite!(suites, nested_path_state_suite());
  suite!(suites, recent_login_http_suite());
  suite!(suites, recent_login_suite());
  suite!(suites, vault_kv_suite());
  suite!(suites, vault_capability_suite());
  suite!(suites, vault_retention_suite());
  suite!(suites, vault_auth_suite());
  suite!(suites, workload_identity_suite());
  suite!(suites, token_review_suite());
  suite!(suites, auth_audit_suite());
  suite!(suites, auth_audit_foreign_session_suite());
  suite!(suites, unreadable_passkey_suite());
  // After the workload identity suite (whose prune takes every
  // workload user without a rule, the one here included).
  suite!(suites, signing_keys_suite());
  suite!(suites, signing_key_tokens_suite());
  // Every credential which signs requests, with both keys. Serves
  // this Core on a loopback port for the device runtime.
  suite!(suites, post_quantum_suite());
  suite!(suites, workload_sync_audit_suite());
  // Last: they leave more admins behind. The remainder
  // suite needs an instance holding no other app secret, which the
  // login providers suite leaves.
  suite!(suites, login_providers_suite());
  suite!(suites, app_key_remainder_suite());
  suite!(suites, cicada_remote_suite());
  suites.finish();
}

/// The group holding `provider:list` and `encryption_key:list` over
/// everything, through the policy of the same name
/// ([ensure_listers]): what every user listed by name before the
/// `base` role stopped listing keys and providers. The suites reading
/// providers and keys as a plain user put it in this group
/// ([listing_user_client]).
const LISTERS: &str = "listers";

/// Creates the [LISTERS] policy, once (a later call finds the name
/// taken).
async fn ensure_listers() {
  use cicada_client::{
    api::write::CreatePolicy,
    entities::{capability::Capability, policy::SCOPE_ALL},
  };
  let all = || Some(vec![String::from(SCOPE_ALL)]);
  create_policy_once(CreatePolicy {
    name: String::from(LISTERS),
    enabled: true,
    groups: Some(vec![String::from(LISTERS)]),
    roles: None,
    capabilities: Some(vec![
      Capability::ProviderList,
      Capability::EncryptionKeyList,
    ]),
    environments: None,
    filesystems: None,
    encryption_keys: all(),
    providers: all(),
    managed_groups: None,
  })
  .await;
}

/// Makes the base policy ([crate::base_policy]) if no policy has its
/// name. Each suite that uses the grants of the `base` role starts
/// with this function. Then the suite is also correct when it is the
/// only suite that the test selects ([runner::SELECTION_VAR]). In the
/// full test, `base_policy_suite` makes the policy before these
/// suites, and this function does not change it.
pub(crate) async fn ensure_base_policy() {
  use crate::base_policy::BASE_POLICY_NAME;
  create_policy_once(CreatePolicy {
    name: String::from(BASE_POLICY_NAME),
    enabled: true,
    groups: Some(vec![String::from(SCOPE_ALL)]),
    roles: Some(vec![String::from(BASE_POLICY_NAME)]),
    capabilities: None,
    environments: None,
    filesystems: None,
    encryption_keys: None,
    providers: None,
    managed_groups: None,
  })
  .await;
}

/// Makes the policy of `body`. If a policy with the same name is in
/// the database, this function does not change the database.
async fn create_policy_once(body: CreatePolicy) {
  let name = body.name.clone();
  match query::policy::create_policy(body).await {
    Ok(_) => {}
    // The query layer leaves the unique violation as it is (the api
    // maps it to 409).
    Err(e)
      if format!("{:#}", e.error).contains("policies_name_key") => {}
    Err(e) => panic!("{name} policy: {:#}", e.error),
  }
}

/// A device of `groups` connected to the registry, mounting
/// nothing, so the access changes of the policy and role writes
/// ([AccessChange](crate::ws::events::AccessChange)) find it and
/// resolve its interest. Its events are left pending. The caller
/// removes it ([crate::ws::registry::remove]) and deletes the device.
pub(crate) async fn connected_device(
  name: &str,
  groups: &[&str],
) -> std::sync::Arc<crate::ws::registry::DeviceConnection> {
  use crate::ws::registry::{DeviceConnection, insert};
  let device = query::device::create_device(
    cicada_client::api::write::CreateDevice {
      name: String::from(name),
      public_keys: vec![test_public_key(name)],
      enabled: true,
      groups: groups.iter().map(|group| group.to_string()).collect(),
      cidr_whitelist: Vec::new(),
      key_max_age_secs: 0,
      delete_after_disconnect_secs: 0,
    },
  )
  .await
  .unwrap();
  let (outbound, _) = tokio::sync::mpsc::channel(8);
  let conn = DeviceConnection::new(
    device,
    test_public_key(name),
    None,
    TEST_IP,
    String::from("test"),
    None,
    Vec::new(),
    Default::default(),
    outbound,
  );
  insert(conn.clone());
  conn
}

/// What `future` gives, with the grant resolutions its task made
/// meanwhile ([GRANT_RESOLUTIONS](crate::permission::GRANT_RESOLUTIONS):
/// the client's own, and one per connected device an access change
/// resolves).
pub(crate) async fn counting_grant_resolutions<T>(
  future: impl Future<Output = T>,
) -> (T, usize) {
  use crate::permission::GRANT_RESOLUTIONS;
  GRANT_RESOLUTIONS
    .scope(std::cell::Cell::new(0), async {
      let value = future.await;
      (value, GRANT_RESOLUTIONS.with(|count| count.get()))
    })
    .await
}

/// A [user_client] without admin, in `groups` and the [LISTERS]
/// group.
async fn listing_user_client(
  username: &str,
  mut groups: Vec<String>,
) -> crate::auth::middleware::Client {
  ensure_listers().await;
  groups.push(String::from(LISTERS));
  user_client(username, false, groups).await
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
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  crate::auth::middleware::Client::User(
    query::user::get_user_entity(user.id.0).await.unwrap(),
  )
}

/// A workload user whose issuer is stored nowhere, as a rule's user
/// is once its issuer's row went behind the api's back (an earlier
/// version's row, a delete which skipped the api): created through a
/// stored issuer holding the rule, whose row is dropped again. The
/// user stays for the caller to delete, or for a later suite's
/// startup prune to take. Issuer ids must be unique across suites.
pub(crate) async fn orphan_workload_user(
  issuer_id: &str,
  rule_id: &str,
  rule_name: &str,
  groups: &[&str],
  subject: &str,
) -> (crate::db::records::UserRecord, bool) {
  use mogh_auth_client::config::{
    TrustedIssuer, TrustedIssuerKeys, WorkloadClaim, WorkloadRule,
  };
  crate::auth::trusted_issuer::create_issuer(TrustedIssuer {
    id: String::from(issuer_id),
    name: format!("{issuer_id} issuer"),
    enabled: true,
    issuer: format!("https://{issuer_id}.invalid"),
    keys: TrustedIssuerKeys::Discovery {},
    audiences: vec![String::from("https://cicada.invalid")],
    max_token_age_secs: 0,
    rules: vec![WorkloadRule {
      id: String::from(rule_id),
      name: String::from(rule_name),
      enabled: true,
      claims: vec![WorkloadClaim {
        claim: String::from("sub"),
        pattern: String::from("orphan"),
      }],
      groups: groups.iter().map(|group| group.to_string()).collect(),
      admin: false,
      token_ttl_secs: 900,
    }],
  })
  .await
  .unwrap();
  let user = query::user::get_or_create_workload_user(
    query::user::WorkloadUser {
      issuer_id: String::from(issuer_id),
      rule_id: String::from(rule_id),
      rule_name: String::from(rule_name),
      subject: String::from(subject),
    },
  )
  .await
  .unwrap();
  sqlx::query("DELETE FROM trusted_issuers WHERE issuer_id = $1")
    .bind(issuer_id)
    .execute(crate::db::pool())
    .await
    .unwrap();
  crate::auth::trusted_issuer::invalidate_cache();
  user
}

/// A non-admin holding every grantable capability on everything:
/// the `manager` role over every scope, through a policy of its own
/// (usernames must be unique across suites, and so are the
/// `{username}-managers` group and policy). What only root does
/// stays refused to it.
async fn manager_client(
  username: &str,
) -> crate::auth::middleware::Client {
  let user = manager_user(username).await;
  crate::auth::middleware::Client::User(
    query::user::get_user_entity(user.id.0).await.unwrap(),
  )
}

/// [manager_client]'s user, as its record.
async fn manager_user(
  username: &str,
) -> crate::db::records::UserRecord {
  let group = format!("{username}-managers");
  query::policy::create_policy(CreatePolicy {
    name: group.clone(),
    enabled: true,
    groups: Some(vec![group.clone()]),
    roles: Some(vec![String::from("manager")]),
    capabilities: None,
    environments: scope_all(),
    filesystems: scope_all(),
    encryption_keys: scope_all(),
    providers: scope_all(),
    managed_groups: scope_all(),
  })
  .await
  .unwrap();
  query::user::create_user(CreateUser {
    username: String::from(username),
    password: None,
    avatar: None,
    enabled: true,
    groups: Some(vec![group]),
    admin: None,
    cidr_whitelist: None,
  })
  .await
  .unwrap()
}

/// A non-admin holding every capability but
/// `encryption_key:custody`, on every scope, through a policy of
/// its own (the `{username}-no-custody` group and policy): the
/// custody gates' refused caller, as a manager holds custody.
async fn custody_free_client(
  username: &str,
) -> crate::auth::middleware::Client {
  use strum::IntoEnumIterator as _;
  let group = format!("{username}-no-custody");
  query::policy::create_policy(CreatePolicy {
    name: group.clone(),
    enabled: true,
    groups: Some(vec![group.clone()]),
    roles: None,
    capabilities: Some(
      Capability::iter()
        .filter(|capability| {
          *capability != Capability::EncryptionKeyCustody
        })
        .collect(),
    ),
    environments: scope_all(),
    filesystems: scope_all(),
    encryption_keys: scope_all(),
    providers: scope_all(),
    managed_groups: scope_all(),
  })
  .await
  .unwrap();
  user_client(username, false, vec![group]).await
}

/// An admin client, root (usernames must be unique across suites).
/// Stays an admin: the last one can't be stood down.
async fn admin_client(
  username: &str,
) -> crate::auth::middleware::Client {
  let user = query::user::create_user(CreateUser {
    username: String::from(username),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: Some(true),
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
pub(crate) async fn seeded_memory_key(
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
  crate::encryption::encryption_keys()
    .insert(
      &key.id.0,
      mogh_encryption::Key::from_bytes(&mut [byte; 32]),
      Default::default(),
    )
    .unwrap();
  key
}
