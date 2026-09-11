//! External secret resolution (Vault / OpenBao, Barbican,
//! Bitwarden / Vaultwarden) during file
//! interpolation. The resolution unit is a secret mapping —
//! the remote location (mode + path) — resolved through its
//! provider's connection (endpoint + credential), with a TTL
//! memory cache per mapping.

use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use cicada_client::entities::{
  secret_mapping::{SecretMappingMode, SecretMappingRecord},
  secret_provider::{SecretProviderKind, SecretProviderRecord},
};
use dashmap::DashMap;
use futures_util::{StreamExt as _, TryStreamExt as _, stream};
use mogh_encryption::Zeroizing;
use mogh_error::anyhow::{Context as _, anyhow};
use secrecy::SecretString;

use crate::clients::{
  ProviderCredential,
  barbican::Barbican,
  bitwarden::{self, Bitwarden},
  vault,
};
use crate::encryption::decrypt_string;

/// The default `field` read from each KV secret in Vault Path mode.
pub const DEFAULT_VAULT_FIELD: &str = "value";

/// Concurrent per-name remote calls of one Path mode batch, so a
/// file referencing hundreds of names does not open hundreds of
/// connections to the store at once.
const FAN_OUT: usize = 8;

/// How long a Bitwarden vault snapshot is served without checking
/// the account revision date again. The mapping caches above it
/// expire on the provider TTL; this only coalesces the mappings of
/// one provider expiring together (an env file export, a
/// fingerprint over the chain) into one revision check.
const BITWARDEN_REVALIDATION: Duration = Duration::from_secs(1);

/// Split Path mode names into the ones a Vault mapping may be
/// asked for and the ones it may not (see
/// [vault::valid_path_mode_name]). A name is interpolated into the
/// KV path, so `${../team-b/db-password}` would otherwise read
/// outside the location the mapping scopes the environment to.
///
/// An invalid name never reaches the provider and resolves as a
/// missing secret (the interpolation missing behaviors apply), so
/// a mistyped placeholder behaves the same as a name the store
/// does not hold. One warning per batch names them all.
///
/// Barbican Path mode needs none of this, since the name travels as a
/// query parameter and is exact-matched client-side; Bitwarden Path
/// mode matches item names in the decrypted vault, so neither.
fn split_path_names(
  names: &[String],
  mapping: &SecretMappingRecord,
) -> (Vec<String>, Vec<String>) {
  let (valid, invalid): (Vec<_>, Vec<_>) = names
    .iter()
    .cloned()
    .partition(|name| vault::valid_path_mode_name(name));
  if !invalid.is_empty() {
    warn!(
      "Secret mapping '{}' | {} secret name(s) are not valid Vault \
      KV names and were not requested (treated as missing): {}",
      mapping.name,
      invalid.len(),
      invalid.join(", ")
    );
  }
  (valid, invalid)
}

/// Resolve the provider's credential source: decrypt the stored
/// inline credential, or point at the `token_path` file.
pub(crate) async fn resolve_credential(
  provider: &SecretProviderRecord,
) -> mogh_error::Result<ProviderCredential> {
  if provider.credential_set {
    let encryption_key =
      provider.encryption_key.as_ref().context(
        "Secret provider has an inline credential but no encryption key",
      )?;
    let data =
      crate::db::query::secret_provider::get_secret_provider_credential(
        &provider.id,
      )
      .await?
      .context("Secret provider inline credential missing from database")?;
    let value = decrypt_string(
      &encryption_key.0,
      data,
      &provider.id.0,
    )
    .await?
    .context(
      "Secret provider credential encryption key is not initialized",
    )?;
    Ok(ProviderCredential::Inline(SecretString::from(
      value.to_string(),
    )))
  } else {
    let token_path = provider.token_path.clone().context(
      "Secret provider has no credential (neither an inline credential nor 'token_path' is set)",
    )?;
    Ok(ProviderCredential::File(token_path))
  }
}

/// The fetched values, wiped when dropped (from the caches on
/// invalidation / expiry, from the resolution maps when the
/// interpolation is done).
pub type SecretValue = Zeroizing<String>;

/// TTL cache of mapping fetches: whole maps for Map mode
/// mappings, per-name values for Path mode ones. Path mode also
/// caches misses (None), so a file referencing a missing name
/// does not hit the store on every read.
#[derive(Default)]
pub struct ProviderCache {
  maps: DashMap<String, (HashMap<String, SecretValue>, Instant)>,
  /// Path mode values by mapping id, then name.
  values:
    DashMap<String, HashMap<String, (Option<SecretValue>, Instant)>>,
  /// Path mode name enumerations (env file export).
  listings: DashMap<String, (Vec<String>, Instant)>,
  /// Remote state descriptions (change detection), see
  /// [mapping_remote_state].
  remote_states: DashMap<String, (Vec<(String, String)>, Instant)>,
  /// Bumped by [ProviderCache::invalidate]. A fetch started under
  /// the old config checks its generation before caching, so an
  /// in-flight result cannot repopulate the cache with values the
  /// invalidation was meant to drop.
  generations: DashMap<String, u64>,
}

impl ProviderCache {
  /// Drop everything cached for the mapping. Call on mapping
  /// update / delete — and for every mapping of a provider on
  /// provider-level writes — so config changes apply immediately.
  pub fn invalidate(&self, mapping_id: &str) {
    *self.generations.entry(mapping_id.to_string()).or_insert(0) += 1;
    self.maps.remove(mapping_id);
    self.values.remove(mapping_id);
    self.listings.remove(mapping_id);
    self.remote_states.remove(mapping_id);
  }

  fn generation(&self, mapping_id: &str) -> u64 {
    self
      .generations
      .get(mapping_id)
      .map(|generation| *generation)
      .unwrap_or(0)
  }
}

pub fn provider_cache() -> &'static ProviderCache {
  static PROVIDER_CACHE: OnceLock<ProviderCache> = OnceLock::new();
  PROVIDER_CACHE.get_or_init(Default::default)
}

/// Drop the cached values of every mapping on the provider, and
/// its reused AppRole token / Bitwarden session (provider-level
/// config / credential changes, archive, purge).
pub async fn invalidate_provider_mappings(
  provider: &cicada_client::entities::secret_provider::SecretProviderId,
) {
  vault::forget_token(&provider.0);
  bitwarden::forget_session(&provider.0);
  match crate::db::query::secret_mapping::mapping_ids_for_provider(
    provider,
  )
  .await
  {
    Ok(ids) => {
      for id in ids {
        provider_cache().invalidate(&id.0);
      }
    }
    Err(e) => warn!(
      "Failed to list mappings for provider cache invalidation | {:#}",
      e.error
    ),
  }
}

/// Resolve the captured names against the mapping, returning the
/// subset of names it holds. A missing name is simply absent from
/// the result (the interpolation missing behaviors apply); a
/// transport / auth failure is an error.
pub async fn resolve_mapping_names(
  mapping: &SecretMappingRecord,
  provider: &SecretProviderRecord,
  names: &[String],
) -> mogh_error::Result<HashMap<String, SecretValue>> {
  let ttl = Duration::from_secs(provider.cache_ttl_secs);
  match mapping.mode {
    SecretMappingMode::Map => {
      let map = cached_map(mapping, provider, ttl).await?;
      Ok(
        names
          .iter()
          .filter_map(|name| {
            map.get(name).map(|value| (name.clone(), value.clone()))
          })
          .collect(),
      )
    }
    SecretMappingMode::Path => {
      let cache = provider_cache();
      let mut resolved = HashMap::new();
      let mut missing = Vec::new();
      if let Some(values) = cache.values.get(&mapping.id.0) {
        for name in names {
          match values.get(name) {
            Some((value, at)) if at.elapsed() < ttl => {
              if let Some(value) = value {
                resolved.insert(name.clone(), value.clone());
              }
            }
            _ => missing.push(name.clone()),
          }
        }
      } else {
        missing.extend(names.iter().cloned());
      }
      if !missing.is_empty() {
        // Names that stopped being referenced would otherwise
        // linger forever (only live keys are overwritten).
        if let Some(mut values) = cache.values.get_mut(&mapping.id.0)
        {
          values.retain(|_, (_, at)| at.elapsed() < ttl);
        }
        let generation = cache.generation(&mapping.id.0);
        let credential = resolve_credential(provider).await?;
        let values =
          fetch_values(mapping, provider, &missing, credential)
            .await?;
        // A concurrent invalidate means this fetch ran under the
        // old config: serve the values but do not cache them.
        let cache_results =
          generation == cache.generation(&mapping.id.0);
        for (name, value) in values {
          if cache_results {
            cache
              .values
              .entry(mapping.id.0.clone())
              .or_default()
              .insert(name.clone(), (value.clone(), Instant::now()));
          }
          if let Some(value) = value {
            resolved.insert(name, value);
          }
        }
      }
      Ok(resolved)
    }
  }
}

/// Every name -> value pair the mapping holds, for the env file
/// export: the whole map for Map mode; for Path mode the
/// enumerated names (a KV v2 metadata LIST for Vault, a prefix
/// filtered listing for Barbican), resolved like interpolation
/// resolves them. Enumeration is TTL cached like values.
pub async fn fetch_mapping_entries(
  mapping: &SecretMappingRecord,
  provider: &SecretProviderRecord,
) -> mogh_error::Result<HashMap<String, SecretValue>> {
  let ttl = Duration::from_secs(provider.cache_ttl_secs);
  match mapping.mode {
    SecretMappingMode::Map => {
      cached_map(mapping, provider, ttl).await
    }
    SecretMappingMode::Path => {
      let names = cached_names(mapping, provider, ttl).await?;
      resolve_mapping_names(mapping, provider, &names).await
    }
  }
}

/// The mapping's Path mode name enumeration, from cache or listed
/// fresh.
async fn cached_names(
  mapping: &SecretMappingRecord,
  provider: &SecretProviderRecord,
  ttl: Duration,
) -> mogh_error::Result<Vec<String>> {
  let cache = provider_cache();
  if let Some(entry) = cache.listings.get(&mapping.id.0)
    && entry.value().1.elapsed() < ttl
  {
    return Ok(entry.value().0.clone());
  }
  let generation = cache.generation(&mapping.id.0);
  let credential = resolve_credential(provider).await?;
  let names = match provider.kind {
    SecretProviderKind::Vault => {
      let listed = vault::Vault::from_provider(
        provider,
        &mapping.path,
        credential,
      )?
      .list_names()
      .await?;
      // The store's own listing is filtered too: a name Cicada
      // would refuse to request must not be exported either.
      split_path_names(&listed, mapping).0
    }
    SecretProviderKind::Barbican => {
      Barbican::from_provider(provider, credential)?
        .session()
        .await?
        .list_secret_names(&mapping.path)
        .await?
    }
    SecretProviderKind::Bitwarden => {
      let vault = Bitwarden::from_provider(provider, credential)?
        .vault(BITWARDEN_REVALIDATION)
        .await?;
      bitwarden::listed_names(
        vault
          .container_items_lenient(&mapping.path, &mapping.name)?,
      )
    }
  };
  // A concurrent invalidate means this listing ran under the old
  // config: serve the names but do not cache them.
  if generation == cache.generation(&mapping.id.0) {
    cache
      .listings
      .insert(mapping.id.0.clone(), (names.clone(), Instant::now()));
  }
  Ok(names)
}

/// A stable description of the mapping's remote state, metadata
/// only (no secret values are read): (key, state) pairs that
/// change whenever a value the mapping can serve changes. Vault
/// reports KV v2 metadata (updated time + version), Barbican the
/// secret hrefs (every stored version is a new secret), Bitwarden
/// the item revision dates. TTL cached like values, so the state
/// moves at most one TTL after the store does — the freshness
/// served reads have anyway.
pub async fn mapping_remote_state(
  mapping: &SecretMappingRecord,
  provider: &SecretProviderRecord,
) -> mogh_error::Result<Vec<(String, String)>> {
  let ttl = Duration::from_secs(provider.cache_ttl_secs);
  let cache = provider_cache();
  if let Some(entry) = cache.remote_states.get(&mapping.id.0)
    && entry.value().1.elapsed() < ttl
  {
    return Ok(entry.value().0.clone());
  }
  let generation = cache.generation(&mapping.id.0);
  let credential = resolve_credential(provider).await?;
  let mut state = match provider.kind {
    SecretProviderKind::Vault => {
      let vault = vault::Vault::from_provider(
        provider,
        &mapping.path,
        credential,
      )?;
      match mapping.mode {
        SecretMappingMode::Map => vault
          .read_kv_metadata(None)
          .await?
          .map(|state| vec![(mapping.path.clone(), state)])
          .unwrap_or_default(),
        SecretMappingMode::Path => {
          let names =
            split_path_names(&vault.list_names().await?, mapping).0;
          // Collected before streaming: a lazily mapped iterator
          // leaves the future type higher-ranked over the name
          // borrow, which the spawned callers cannot prove Send.
          let reads = names
            .iter()
            .map(|name| {
              let vault = &vault;
              async move {
                let state =
                  vault.read_kv_metadata(Some(name)).await?;
                Ok::<_, mogh_error::anyhow::Error>(
                  state.map(|state| (name.clone(), state)),
                )
              }
            })
            .collect::<Vec<_>>();
          stream::iter(reads)
            .buffer_unordered(FAN_OUT)
            .try_collect::<Vec<_>>()
            .await
            .map_err(mogh_error::Error::from)?
            .into_iter()
            .flatten()
            .collect()
        }
      }
    }
    SecretProviderKind::Barbican => {
      let session = Barbican::from_provider(provider, credential)?
        .session()
        .await?;
      let meta = session.list_meta(Some(&mapping.path)).await?;
      match mapping.mode {
        // The newest secret with the exact name is the one served.
        SecretMappingMode::Map => meta
          .into_iter()
          .find(|(name, _)| *name == mapping.path)
          .map(|(name, secret_ref)| vec![(name, secret_ref)])
          .unwrap_or_default(),
        SecretMappingMode::Path => meta
          .into_iter()
          .filter(|(name, _)| name.starts_with(&mapping.path))
          .collect(),
      }
    }
    SecretProviderKind::Bitwarden => {
      let vault = Bitwarden::from_provider(provider, credential)?
        .vault(BITWARDEN_REVALIDATION)
        .await?;
      match mapping.mode {
        SecretMappingMode::Map => vault
          .find_item_opt(&mapping.path)?
          .map(|item| {
            vec![(item.id.clone(), item.revision_date.clone())]
          })
          .unwrap_or_default(),
        SecretMappingMode::Path => bitwarden::remote_states(
          vault
            .container_items_lenient(&mapping.path, &mapping.name)?,
        ),
      }
    }
  };
  state.sort();
  // The content caches (maps / values / listings) expire on their
  // own clocks. When the remote state moved, they can still be
  // serving pre-change values — and the refetch a moved
  // fingerprint triggers would then cache-hit that stale content
  // and pin it under the new fingerprint, until the next remote
  // change. Drop them, so a moved state guarantees the next
  // content read is fresh.
  let changed = cache
    .remote_states
    .get(&mapping.id.0)
    .map(|entry| entry.value().0 != state)
    .unwrap_or(true);
  if changed {
    cache.maps.remove(&mapping.id.0);
    cache.listings.remove(&mapping.id.0);
    cache.values.remove(&mapping.id.0);
  }
  // A concurrent invalidate means this ran under the old config:
  // serve the state but do not cache it.
  if generation == cache.generation(&mapping.id.0) {
    cache
      .remote_states
      .insert(mapping.id.0.clone(), (state.clone(), Instant::now()));
  }
  Ok(state)
}

/// The mapping's Map mode map, from cache or fetched fresh.
async fn cached_map(
  mapping: &SecretMappingRecord,
  provider: &SecretProviderRecord,
  ttl: Duration,
) -> mogh_error::Result<HashMap<String, SecretValue>> {
  let cache = provider_cache();
  if let Some(entry) = cache.maps.get(&mapping.id.0)
    && entry.value().1.elapsed() < ttl
  {
    return Ok(entry.value().0.clone());
  }
  let generation = cache.generation(&mapping.id.0);
  let credential = resolve_credential(provider).await?;
  let map = fetch_map(mapping, provider, credential).await?;
  // A concurrent invalidate means this fetch ran under the old
  // config: serve the map but do not cache it.
  if generation == cache.generation(&mapping.id.0) {
    cache
      .maps
      .insert(mapping.id.0.clone(), (map.clone(), Instant::now()));
  }
  Ok(map)
}

/// Fetch the Map mode map from the remote store, bypassing the
/// cache.
pub async fn fetch_map(
  mapping: &SecretMappingRecord,
  provider: &SecretProviderRecord,
  credential: ProviderCredential,
) -> mogh_error::Result<HashMap<String, SecretValue>> {
  match provider.kind {
    SecretProviderKind::Vault => Ok(
      vault::Vault::from_provider(
        provider,
        &mapping.path,
        credential,
      )?
      .fetch_map()
      .await?,
    ),
    SecretProviderKind::Barbican => {
      let barbican = Barbican::from_provider(provider, credential)?;
      let session = barbican.session().await?;
      let payload = session
        .fetch_secret_by_name(&mapping.path)
        .await?
        .with_context(|| {
          format!("Barbican holds no secret named '{}'", mapping.path)
        })?;
      parse_map(&payload)
    }
    SecretProviderKind::Bitwarden => {
      // The snapshot revalidates against the account revision
      // date on (almost) every cache miss, so a stale snapshot
      // never outlives the mapping cache it sits under.
      let vault = Bitwarden::from_provider(provider, credential)?
        .vault(BITWARDEN_REVALIDATION)
        .await?;
      let item = vault.find_item(&mapping.path)?;
      match bitwarden::MapSource::parse(mapping.field.as_deref())? {
        // No custom fields = an empty map (every name misses),
        // like an empty Barbican payload.
        bitwarden::MapSource::Fields => Ok(item.fields_map()),
        bitwarden::MapSource::Notes => {
          let notes = item.notes.as_ref().with_context(|| {
            format!(
              "Bitwarden item '{}' has no notes to parse as the map",
              item.name
            )
          })?;
          parse_map(notes)
        }
      }
    }
  }
}

/// Fetch Path mode values for the names, sharing one session /
/// client across the batch, at most [FAN_OUT] calls in flight.
/// Missing names come back as None.
async fn fetch_values(
  mapping: &SecretMappingRecord,
  provider: &SecretProviderRecord,
  names: &[String],
  credential: ProviderCredential,
) -> mogh_error::Result<Vec<(String, Option<SecretValue>)>> {
  match provider.kind {
    SecretProviderKind::Vault => {
      let vault = vault::Vault::from_provider(
        provider,
        &mapping.path,
        credential,
      )?;
      let field =
        mapping.field.as_deref().unwrap_or(DEFAULT_VAULT_FIELD);
      // A name that cannot be a KV path is never sent, and comes
      // back missing (None) like any name the store does not hold.
      let (names, invalid) = split_path_names(names, mapping);
      // Collected before streaming, see [mapping_remote_state].
      let reads = names
        .iter()
        .map(|name| {
          let vault = &vault;
          async move {
            let value = vault.fetch_value(name, field).await?;
            Ok::<_, mogh_error::Error>((name.clone(), value))
          }
        })
        .collect::<Vec<_>>();
      let mut values: Vec<(String, Option<SecretValue>)> =
        stream::iter(reads)
          .buffer_unordered(FAN_OUT)
          .try_collect()
          .await?;
      values.extend(invalid.into_iter().map(|name| (name, None)));
      Ok(values)
    }
    SecretProviderKind::Barbican => {
      let barbican = Barbican::from_provider(provider, credential)?;
      let session = barbican.session().await?;
      let reads = names
        .iter()
        .map(|name| {
          let session = &session;
          let secret_name = format!("{}{name}", mapping.path);
          async move {
            let value =
              session.fetch_secret_by_name(&secret_name).await?;
            Ok((name.clone(), value))
          }
        })
        .collect::<Vec<_>>();
      stream::iter(reads)
        .buffer_unordered(FAN_OUT)
        .try_collect()
        .await
    }
    SecretProviderKind::Bitwarden => {
      let vault = Bitwarden::from_provider(provider, credential)?
        .vault(BITWARDEN_REVALIDATION)
        .await?;
      let attribute =
        bitwarden::Attribute::parse(mapping.field.as_deref())?;
      let items = vault
        .container_items_lenient(&mapping.path, &mapping.name)?;
      Ok(
        vault
          .items_named(&items, names, &mapping.name)
          .into_iter()
          .map(|(name, item)| {
            (name, item.and_then(|item| item.attribute(&attribute)))
          })
          .collect(),
      )
    }
  }
}

/// Verify the provider's connection: the endpoint and credential
/// authenticate against the remote store (no secret is read).
/// Used at provider create and by TestSecretProvider.
/// `credential_override` carries the plaintext credential of a
/// candidate provider not yet stored; None resolves the
/// provider's stored credential source.
pub async fn probe_provider(
  provider: &SecretProviderRecord,
  credential_override: Option<SecretString>,
) -> mogh_error::Result<()> {
  let overridden = credential_override.is_some();
  let credential = match credential_override {
    Some(value) => ProviderCredential::Inline(value),
    None => resolve_credential(provider).await?,
  };
  match provider.kind {
    SecretProviderKind::Vault => {
      let mut vault =
        vault::Vault::from_provider(provider, "", credential)?;
      if overridden {
        // The candidate credential must not be served from (nor
        // cached as) the stored one's AppRole token.
        vault = vault.without_token_reuse();
      }
      vault.probe().await?
    }
    SecretProviderKind::Barbican => {
      Barbican::from_provider(provider, credential)?
        .session()
        .await?
        .probe()
        .await?
    }
    SecretProviderKind::Bitwarden => {
      let mut client =
        Bitwarden::from_provider(provider, credential)?;
      if overridden {
        // The candidate credential must not be served from (nor
        // cached as) the stored one's session.
        client = client.without_session_reuse();
      }
      client.probe().await?
    }
  }
  Ok(())
}

/// Verify the mapping against its provider's remote store,
/// bypassing the cache: Map mode fetches the map and returns its
/// names; Path mode verifies authentication, and on Bitwarden
/// that the folder / collection exists, returning its item names.
/// Used at mapping create and by TestSecretMapping.
pub async fn test_mapping(
  mapping: &SecretMappingRecord,
  provider: &SecretProviderRecord,
) -> mogh_error::Result<Vec<String>> {
  match mapping.mode {
    SecretMappingMode::Map => {
      let credential = resolve_credential(provider).await?;
      let mut names = fetch_map(mapping, provider, credential)
        .await?
        .into_keys()
        .collect::<Vec<_>>();
      names.sort();
      Ok(names)
    }
    SecretMappingMode::Path => match provider.kind {
      SecretProviderKind::Bitwarden => {
        // A mistyped folder / collection must surface here:
        // resolution treats a missing one as empty.
        let credential = resolve_credential(provider).await?;
        let vault = Bitwarden::from_provider(provider, credential)?
          .vault(Duration::ZERO)
          .await?;
        Ok(bitwarden::listed_names(
          vault.container_items(&mapping.path)?,
        ))
      }
      SecretProviderKind::Vault | SecretProviderKind::Barbican => {
        probe_provider(provider, None).await?;
        Ok(Vec::new())
      }
    },
  }
}

/// Parse a Barbican / Bitwarden (notes) Map mode payload: a JSON
/// object, or `KEY=VALUE` lines (`#` comments and blank lines
/// skipped).
fn parse_map(
  payload: &str,
) -> mogh_error::Result<HashMap<String, SecretValue>> {
  if let Ok(map) = serde_json::from_str::<
    HashMap<String, serde_json::Value>,
  >(payload)
  {
    return Ok(
      map
        .into_iter()
        .map(|(k, v)| {
          let v = match v {
            serde_json::Value::String(s) => s,
            v => v.to_string(),
          };
          (k, Zeroizing::new(v))
        })
        .collect(),
    );
  }
  let mut map = HashMap::new();
  for line in payload.lines() {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
      continue;
    }
    let (key, value) = line.split_once('=').with_context(|| {
      format!(
        "Invalid map payload line (expected JSON object or KEY=VALUE lines): {line}"
      )
    })?;
    map.insert(
      key.trim().to_string(),
      Zeroizing::new(value.trim().to_string()),
    );
  }
  if map.is_empty() {
    return Err(
      anyhow!("Map payload holds no entries (expected a JSON object or KEY=VALUE lines)").into(),
    );
  }
  Ok(map)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn invalidate_clears_all_caches_and_bumps_generation() {
    let cache = ProviderCache::default();
    cache
      .maps
      .insert("m".into(), (HashMap::new(), Instant::now()));
    cache.values.insert(
      "m".into(),
      HashMap::from([("a".to_string(), (None, Instant::now()))]),
    );
    cache
      .listings
      .insert("m".into(), (Vec::new(), Instant::now()));
    cache
      .remote_states
      .insert("m".into(), (Vec::new(), Instant::now()));
    let generation = cache.generation("m");

    cache.invalidate("m");

    assert!(cache.maps.get("m").is_none());
    assert!(cache.values.get("m").is_none());
    assert!(cache.listings.get("m").is_none());
    assert!(cache.remote_states.get("m").is_none());
    assert_eq!(cache.generation("m"), generation + 1);
  }

  #[test]
  fn path_mode_names_that_escape_the_location_are_not_requested() {
    use cicada_client::entities::{
      environment::EnvironmentId, secret_mapping::SecretMappingId,
      secret_provider::SecretProviderId,
    };
    let mapping = SecretMappingRecord {
      id: SecretMappingId(String::from("secmap_test")),
      name: String::from("vault-prod"),
      environment: EnvironmentId(String::from("env_test")),
      environment_name: String::from("prod"),
      provider: SecretProviderId(String::from("secprov_test")),
      position: 0,
      mode: SecretMappingMode::Path,
      path: String::from("kv/prod"),
      field: None,
      created_at: Default::default(),
      updated_at: Default::default(),
    };
    let names = [
      "ok",
      "ok/sub",
      "../team-b/db-password",
      "a//b",
      "a/./b",
      "%2e%2e",
    ]
    .map(String::from);
    let (valid, invalid) = split_path_names(&names, &mapping);
    assert_eq!(valid, vec!["ok", "ok/sub"]);
    assert_eq!(
      invalid,
      vec!["../team-b/db-password", "a//b", "a/./b", "%2e%2e"]
    );
  }

  #[test]
  fn map_payloads_parse_json_and_env_lines() {
    let json = r#"{"A": "1", "B": 2, "C": {"nested": true}}"#;
    let map = parse_map(json).unwrap();
    assert_eq!(*map["A"], "1");
    assert_eq!(*map["B"], "2");
    assert_eq!(*map["C"], r#"{"nested":true}"#);

    let env = "# comment\nA=1\n\nB = spaced value \n";
    let map = parse_map(env).unwrap();
    assert_eq!(*map["A"], "1");
    assert_eq!(*map["B"], "spaced value");

    assert!(parse_map("not a map").is_err());
    assert!(parse_map("").is_err());
  }
}
