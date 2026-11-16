//! The secret provider cache against scripted Vaults. A fetch made
//! with provider / mapping records a write replaced meanwhile is
//! served to readers still holding those records, never to the
//! readers holding the new ones (they fetch again). Names nothing
//! holds stay out of the remote store while a fresh enumeration
//! answers for them, and never grow a mapping's cache past its
//! bound.

use cicada_client::{
  api::write::{UpdateProvider, UpdateSecretMapping},
  entities::{
    provider::{ProviderKind, ProviderRecord},
    secret_mapping::{SecretMappingMode, SecretMappingRecord},
  },
};
use serde_json::json;

use super::{vault_mock::MockVault, *};
use crate::db::query::{provider as sp, secret_mapping as sm};
use crate::db::sql::{id_uuid, new_id};
use crate::secret_providers::{
  MAX_PATH_MISSES, fetch_mapping_entries, invalidate_provider,
  mapping_names, mapping_remote_state, provider_cache,
  resolve_mapping_names,
};

/// The one name's value the mapping resolves, if any.
async fn resolved(
  mapping: &SecretMappingRecord,
  provider: &ProviderRecord,
  name: &str,
) -> Option<String> {
  resolve_mapping_names(mapping, provider, &[name.to_string()])
    .await
    .unwrap()
    .remove(name)
    .map(|value| value.to_string())
}

pub(super) async fn provider_cache_suite() {
  let old_vault = MockVault::start().await;
  let new_vault = MockVault::start().await;
  old_vault.put("kv/pcache-map", json!({ "A": "old" }));
  new_vault.put("kv/pcache-map", json!({ "A": "new" }));
  old_vault.put("kv/pcache/A", json!({ "value": "old" }));
  new_vault.put("kv/pcache/A", json!({ "value": "new" }));
  new_vault.put("kv/pcache/B", json!({ "value": "new-b" }));
  // A second version: the remote states of the two differ.
  new_vault.put("kv/pcache/A", json!({ "value": "new" }));
  let token_path = std::env::temp_dir()
    .join(format!("cicada-pcache-{}", new_id()))
    .to_string_lossy()
    .to_string();
  std::fs::write(&token_path, "pcache-token").unwrap();
  let env = environment("pcache-env").await;
  let provider = sp::create_provider(sp::CreateProviderQuery {
    id: new_id(),
    name: String::from("pcache-vault"),
    kind: ProviderKind::Vault,
    endpoint: old_vault.endpoint(),
    auth_endpoint: None,
    kms_id: None,
    credential_id: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    token_path: Some(token_path),
    certificate_path: None,
    certificate_key_path: None,
    jwt_path: None,
    encryption_key: None,
    credential: None,
    cache_ttl_secs: 3600,
    poll_interval_secs: 300,
  })
  .await
  .unwrap();
  let mapping = async |name: &str, position, mode, path: &str| {
    sm::create_secret_mapping(sm::CreateSecretMappingQuery {
      id: new_id(),
      name: String::from(name),
      environment: id_uuid(&env).unwrap(),
      provider: id_uuid(&provider.id).unwrap(),
      position,
      mode,
      path: String::from(path),
      field: None,
    })
    .await
    .unwrap()
  };
  let map =
    mapping("pcache-map", 0, SecretMappingMode::Map, "kv/pcache-map")
      .await;
  let path =
    mapping("pcache-path", 1, SecretMappingMode::Path, "kv/pcache")
      .await;

  // ==== records replaced while a read runs ====

  // The records a reader read before the write (an export walking
  // its chain one remote call after another).
  let stale = provider.clone();
  // The provider moves to another Vault; the write invalidates the
  // cache before the reader's fetches run.
  let moved = sp::update_provider(
    UpdateProvider {
      endpoint: Some(new_vault.endpoint()),
      ..update_provider_body(&provider)
    },
    sp::UpdateCredential::Keep,
    sp::ClearFields::default(),
    |_, _| Ok(()),
    |_| Ok(()),
  )
  .await
  .unwrap();
  invalidate_provider(&provider.id).await;
  assert_ne!(moved.updated_at, stale.updated_at);
  // The reader still holding the old records gets what it would
  // have fetched anyway: the old Vault's.
  assert_eq!(
    resolved(&map, &stale, "A").await.as_deref(),
    Some("old")
  );
  assert_eq!(
    resolved(&path, &stale, "A").await.as_deref(),
    Some("old")
  );
  let old_names = mapping_names(&path, &stale).await.unwrap();
  assert_eq!(old_names, ["A"]);
  let old_state = mapping_remote_state(&path, &stale).await.unwrap();
  // A reader holding the new records fetches again, from the new
  // Vault: nothing the stale reader cached is served to it.
  let reads = new_vault.reads().len();
  assert_eq!(
    resolved(&map, &moved, "A").await.as_deref(),
    Some("new")
  );
  assert_eq!(
    resolved(&path, &moved, "A").await.as_deref(),
    Some("new")
  );
  assert!(new_vault.reads().len() > reads, "fetched again");
  assert_eq!(
    mapping_names(&path, &moved).await.unwrap(),
    ["A", "B"],
    "listed again"
  );
  let new_state = mapping_remote_state(&path, &moved).await.unwrap();
  assert_ne!(new_state, old_state, "the state read again");
  let entries = fetch_mapping_entries(&path, &moved).await.unwrap();
  assert_eq!(
    entries.get("B").map(|value| value.as_str()),
    Some("new-b")
  );
  // Fresh records hit what they fetched.
  let reads = new_vault.reads().len();
  assert_eq!(
    resolved(&path, &moved, "A").await.as_deref(),
    Some("new")
  );
  assert_eq!(new_vault.reads().len(), reads, "served from the cache");

  // The same for a mapping record replaced meanwhile: its path
  // moves, the read with the old record fills the cache.
  new_vault.put("kv/pcache-moved/A", json!({ "value": "moved" }));
  let stale_path = path.clone();
  let moved_path = sm::update_secret_mapping(&UpdateSecretMapping {
    id: path.id.clone(),
    name: None,
    environment: None,
    provider: None,
    position: None,
    mode: None,
    path: Some(String::from("kv/pcache-moved")),
    field: None,
  })
  .await
  .unwrap();
  provider_cache().invalidate(&path.id.0);
  assert_eq!(
    resolved(&stale_path, &moved, "A").await.as_deref(),
    Some("new")
  );
  assert_eq!(
    resolved(&moved_path, &moved, "A").await.as_deref(),
    Some("moved")
  );

  // ==== names nothing holds ====

  let misses = mapping(
    "pcache-misses",
    2,
    SecretMappingMode::Path,
    "kv/pcache-misses",
  )
  .await;
  new_vault.put("kv/pcache-misses/A", json!({ "value": "a" }));
  let names = |prefix: &str, count: usize| {
    (0..count)
      .map(|i| format!("{prefix}{i}"))
      .collect::<Vec<_>>()
  };
  let ask = async |names: Vec<String>| {
    for batch in names.chunks(100) {
      resolve_mapping_names(&misses, &moved, batch).await.unwrap();
    }
  };
  // No enumeration yet: each name is asked of the store once, and
  // the misses kept stay within the bound.
  let asked = MAX_PATH_MISSES + 300;
  let reads = new_vault.reads().len();
  ask(names("unknown-", asked)).await;
  assert_eq!(new_vault.reads().len() - reads, asked);
  let (found, missing) = provider_cache().path_entries(&misses.id.0);
  assert_eq!((found, missing), (0, MAX_PATH_MISSES));
  assert_eq!(
    resolved(&misses, &moved, "A").await.as_deref(),
    Some("a")
  );
  // With a fresh enumeration (the export's, a Vault LIST), a name it
  // does not list is missing without a fetch or a cache entry.
  assert_eq!(mapping_names(&misses, &moved).await.unwrap(), ["A"]);
  let reads = new_vault.reads().len();
  let before = provider_cache().path_entries(&misses.id.0);
  ask(names("absent-", 3 * MAX_PATH_MISSES)).await;
  assert_eq!(new_vault.reads().len(), reads, "no fetch");
  assert_eq!(provider_cache().path_entries(&misses.id.0), before);
  assert_eq!(
    resolved(&misses, &moved, "A").await.as_deref(),
    Some("a")
  );
  // Nested names are read, never listed: fetched, within the
  // bound.
  ask(names("nested/absent-", MAX_PATH_MISSES + 10)).await;
  assert_eq!(new_vault.reads().len() - reads, MAX_PATH_MISSES + 10);
  let (_, missing) = provider_cache().path_entries(&misses.id.0);
  assert_eq!(missing, MAX_PATH_MISSES);

  for mapping in [&map, &path, &misses] {
    sm::delete_secret_mapping(mapping.id.0.clone())
      .await
      .unwrap();
  }
  sp::delete_provider(provider.id.0.clone()).await.unwrap();
  sp::delete_provider(provider.id.0.clone()).await.unwrap();
}

/// An update changing nothing (the fields to change set on top).
fn update_provider_body(provider: &ProviderRecord) -> UpdateProvider {
  UpdateProvider {
    id: provider.id.clone(),
    name: None,
    endpoint: None,
    auth_endpoint: None,
    credential_id: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    credential: None,
    certificate: None,
    certificate_key: None,
    encryption_key: None,
    token_path: None,
    certificate_path: None,
    certificate_key_path: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    jwt_path: None,
    cache_ttl_secs: None,
    poll_interval_secs: None,
    clear_credential: None,
  }
}
