//! External secret resolution (Vault / OpenBao, Barbican, another
//! Cicada Core) during file interpolation. The resolution unit is
//! a secret mapping —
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
use mogh_encryption::Zeroizing;
use mogh_error::{
  AddStatusCodeError as _,
  anyhow::{Context as _, anyhow},
};
use secrecy::SecretString;

use crate::clients::{
  ProviderCredential, barbican::Barbican, cicada, vault,
};
use crate::db::query::credential::ProviderTable;
use crate::encryption::provider_credential;

/// Resolve the provider's credential source: the stored inline
/// credential, decrypted under the key it rests under now
/// ([provider_credential]: 409 while that key awaits
/// initialization), the workload identity token file (`jwt_path`),
/// or the `token_path` file.
async fn resolve_credential(
  provider: &SecretProviderRecord,
) -> mogh_error::Result<ProviderCredential> {
  if provider.credential_set {
    let value =
      provider_credential(ProviderTable::Secret, &provider.id)
        .await
        .map_err(|e| {
          e.error
            .context(
              "Failed to read the secret provider's credential",
            )
            .status_code(e.status)
        })?
        .context(
          "Secret provider inline credential missing from database",
        )?;
    Ok(ProviderCredential::Inline(SecretString::from(
      value.to_string(),
    )))
  } else if let Some(jwt_path) = &provider.jwt_path {
    Ok(ProviderCredential::Jwt(jwt_path.clone()))
  } else {
    let token_path = provider.token_path.clone().context(
      "Secret provider has no credential (neither an inline credential nor 'token_path' nor 'jwt_path' is set)",
    )?;
    Ok(ProviderCredential::File(token_path))
  }
}

/// The client of a Cicada provider (the remote Core).
fn remote_cicada(
  provider: &SecretProviderRecord,
  credential: ProviderCredential,
) -> mogh_error::anyhow::Result<cicada::RemoteCicada> {
  cicada::RemoteCicada::for_provider(
    &provider.id.0,
    &provider.endpoint,
    provider.credential_id.as_deref(),
    credential,
  )
}

/// Cicada mappings resolve a whole remote environment (validation
/// refuses Path mode on them).
fn cicada_map_mode_only() -> mogh_error::Error {
  anyhow!("Cicada secret mappings support Map mode only").into()
}

/// How long a Cicada mapping's failure (unreachable remote, a
/// volatile remote state, a refused credential) is served from the
/// cache: device fingerprint polls and interpolations then do not
/// fan every read out to the remote (and on through its own
/// providers) while it fails.
const MAX_FAILURE_TTL: Duration = Duration::from_secs(30);

/// The fetched values, wiped when dropped (from the caches on
/// invalidation, or once expired by [ProviderCache::evict_expired];
/// from the resolution maps when the interpolation is done).
pub type SecretValue = Zeroizing<String>;

/// When a cache entry was fetched, and for how long it is served:
/// the provider's TTL at the fetch (a provider write drops its
/// mappings' entries, see [invalidate_provider_mappings]). Kept as
/// the pair rather than an expiry instant, since a TTL is any i64
/// of seconds and the clock cannot hold every sum.
#[derive(Clone, Copy)]
struct Fresh {
  at: Instant,
  ttl: Duration,
}

impl Fresh {
  /// Fetched now, served for `ttl`.
  fn now(ttl: Duration) -> Fresh {
    Fresh {
      at: Instant::now(),
      ttl,
    }
  }

  fn fresh(&self) -> bool {
    self.at.elapsed() < self.ttl
  }
}

/// TTL cache of mapping fetches: whole maps for Map mode
/// mappings, per-name values for Path mode ones. Path mode also
/// caches misses (None), so a file referencing a missing name
/// does not hit the store on every read.
#[derive(Default)]
pub struct ProviderCache {
  maps: DashMap<String, (HashMap<String, SecretValue>, Fresh)>,
  /// Path mode values by mapping id, then name.
  values:
    DashMap<String, HashMap<String, (Option<SecretValue>, Fresh)>>,
  /// Path mode name enumerations (env file export).
  listings: DashMap<String, (Vec<String>, Fresh)>,
  /// Remote state descriptions (change detection), see
  /// [mapping_remote_state].
  remote_states: DashMap<String, (Vec<(String, String)>, Fresh)>,
  /// Cicada mapping failures (by mapping id, then which call:
  /// "map" / "state"), see [MAX_FAILURE_TTL].
  failures: DashMap<(String, &'static str), (String, Fresh)>,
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
    self.failures.retain(|(id, _), _| id != mapping_id);
  }

  /// Drop every expired entry, its values wiped with it: one
  /// nothing reads again would otherwise keep its values (whole
  /// remote maps) resident for the life of the process, although
  /// nothing may serve them past the TTL, the operator's bound on
  /// how long fetched values are held. The poll loop runs it every
  /// tick ([crate::filesystem_providers::poll_loop]), so a value
  /// outlives its TTL by a tick at most.
  ///
  /// The remote states stay: metadata only (no value is ever read
  /// for them), they are the baseline the next state read compares
  /// with, and a dropped one would read as a remote change, dropping
  /// content still fresh.
  pub fn evict_expired(&self) {
    self.maps.retain(|_, (_, fetched)| fetched.fresh());
    self.values.retain(|_, values| {
      values.retain(|_, (_, fetched)| fetched.fresh());
      !values.is_empty()
    });
    self.listings.retain(|_, (_, fetched)| fetched.fresh());
    self.failures.retain(|_, (_, fetched)| fetched.fresh());
  }

  /// A cached Cicada failure of the call, still fresh.
  fn failure(
    &self,
    mapping_id: &str,
    call: &'static str,
  ) -> Option<mogh_error::Error> {
    let entry = self.failures.get(&(mapping_id.to_string(), call))?;
    let (message, fetched) = entry.value();
    fetched
      .fresh()
      .then(|| anyhow!("{message} (cached failure)").into())
  }

  /// Cache a Cicada call's failure for the mapping's TTL (at most
  /// [MAX_FAILURE_TTL]), unless it is a hop limit refusal or seen
  /// while serving a forwarded request (both depend on the request,
  /// not the remote), or the mapping was invalidated meanwhile.
  fn remember_failure(
    &self,
    mapping_id: &str,
    call: &'static str,
    generation: u64,
    ttl: Duration,
    error: &mogh_error::Error,
  ) {
    // A failure seen while serving a request that came through
    // other Cores may be the remaining hop budget's (the header is
    // the caller's to set), never the remote's own.
    if cicada::is_hop_limit(&error.error)
      || cicada::current_hops() > 0
      || generation != self.generation(mapping_id)
    {
      return;
    }
    self.failures.insert(
      (mapping_id.to_string(), call),
      (
        format!("{:#}", error.error),
        Fresh::now(ttl.min(MAX_FAILURE_TTL)),
      ),
    );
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
/// its reused AppRole / Cicada api tokens (provider-level config /
/// credential changes, archive, purge).
pub async fn invalidate_provider_mappings(
  provider: &cicada_client::entities::secret_provider::SecretProviderId,
) {
  vault::forget_token(&provider.0);
  cicada::forget_tokens(&provider.0);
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
            Some((value, fetched)) if fetched.fresh() => {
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
          values.retain(|_, (_, fetched)| fetched.fresh());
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
              .insert(name.clone(), (value.clone(), Fresh::now(ttl)));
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

/// Every name the mapping holds, for the Vault surface's LIST:
/// the keys of the Map mode map (fetched whole into the cache when
/// it does not hold it, as the export's enumeration does: a Map
/// mode store has no names without the values), or the Path mode
/// enumeration (see [fetch_mapping_entries]), TTL cached like
/// values.
pub async fn mapping_names(
  mapping: &SecretMappingRecord,
  provider: &SecretProviderRecord,
) -> mogh_error::Result<Vec<String>> {
  let ttl = Duration::from_secs(provider.cache_ttl_secs);
  match mapping.mode {
    SecretMappingMode::Map => Ok(
      cached_map(mapping, provider, ttl)
        .await?
        .into_keys()
        .collect(),
    ),
    SecretMappingMode::Path => {
      cached_names(mapping, provider, ttl).await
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
    && entry.value().1.fresh()
  {
    return Ok(entry.value().0.clone());
  }
  let generation = cache.generation(&mapping.id.0);
  let credential = resolve_credential(provider).await?;
  let names = match provider.kind {
    SecretProviderKind::Vault => {
      vault::Vault::from_provider(
        provider,
        &mapping.path,
        credential,
      )?
      .path_mode_names(&mapping.name)
      .await?
    }
    SecretProviderKind::Barbican => {
      Barbican::from_provider(provider, credential)?
        .session()
        .await?
        .list_secret_names(&mapping.path)
        .await?
    }
    SecretProviderKind::Cicada => return Err(cicada_map_mode_only()),
  };
  // A concurrent invalidate means this listing ran under the old
  // config: serve the names but do not cache them.
  if generation == cache.generation(&mapping.id.0) {
    cache
      .listings
      .insert(mapping.id.0.clone(), (names.clone(), Fresh::now(ttl)));
  }
  Ok(names)
}

/// A stable description of the mapping's remote state, metadata
/// only (no secret values are read): (key, state) pairs that
/// change whenever a value the mapping can serve changes. Vault
/// reports KV v2 metadata (updated time + version), Barbican the
/// secret hrefs (every stored version is a new secret). TTL
/// cached like values, so the state moves at most one TTL after
/// the store does — the freshness served reads have anyway.
pub async fn mapping_remote_state(
  mapping: &SecretMappingRecord,
  provider: &SecretProviderRecord,
) -> mogh_error::Result<Vec<(String, String)>> {
  let ttl = Duration::from_secs(provider.cache_ttl_secs);
  let cache = provider_cache();
  if let Some(entry) = cache.remote_states.get(&mapping.id.0)
    && entry.value().1.fresh()
  {
    return Ok(entry.value().0.clone());
  }
  if provider.kind == SecretProviderKind::Cicada
    && let Some(failure) = cache.failure(&mapping.id.0, "state")
  {
    return Err(failure);
  }
  let generation = cache.generation(&mapping.id.0);
  let state = remote_state(mapping, provider).await;
  if provider.kind == SecretProviderKind::Cicada
    && let Err(e) = &state
  {
    cache.remember_failure(
      &mapping.id.0,
      "state",
      generation,
      ttl,
      e,
    );
  }
  let mut state = state?;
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
      .insert(mapping.id.0.clone(), (state.clone(), Fresh::now(ttl)));
  }
  Ok(state)
}

/// [mapping_remote_state] fetched from the remote store.
async fn remote_state(
  mapping: &SecretMappingRecord,
  provider: &SecretProviderRecord,
) -> mogh_error::Result<Vec<(String, String)>> {
  let credential = resolve_credential(provider).await?;
  let state = match provider.kind {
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
          vault.path_states(&mapping.name).await?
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
    // The remote's own fingerprint of the environment (ancestors,
    // own secrets, and its mappings' remote states): metadata only,
    // unaudited on the remote. A volatile one cannot vouch for the
    // values, so it makes the local fingerprint volatile too.
    SecretProviderKind::Cicada => {
      let fingerprint = remote_cicada(provider, credential)?
        .environments_fingerprint(std::slice::from_ref(&mapping.path))
        .await?;
      if fingerprint.volatile {
        return Err(
          anyhow!(
            "The remote Cicada Core reports a volatile fingerprint \
            for '{}'",
            mapping.path
          )
          .into(),
        );
      }
      vec![(mapping.path.clone(), fingerprint.fingerprint)]
    }
  };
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
    && entry.value().1.fresh()
  {
    return Ok(entry.value().0.clone());
  }
  if provider.kind == SecretProviderKind::Cicada
    && let Some(failure) = cache.failure(&mapping.id.0, "map")
  {
    return Err(failure);
  }
  let generation = cache.generation(&mapping.id.0);
  let map = match resolve_credential(provider).await {
    Ok(credential) => fetch_map(mapping, provider, credential).await,
    Err(e) => Err(e),
  };
  if provider.kind == SecretProviderKind::Cicada
    && let Err(e) = &map
  {
    cache.remember_failure(&mapping.id.0, "map", generation, ttl, e);
  }
  let map = map?;
  // A concurrent invalidate means this fetch ran under the old
  // config: serve the map but do not cache it.
  if generation == cache.generation(&mapping.id.0) {
    cache
      .maps
      .insert(mapping.id.0.clone(), (map.clone(), Fresh::now(ttl)));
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
    // The remote environment's full resolved view: ancestors, own
    // secrets and its mappings' values. Empty is an empty map.
    SecretProviderKind::Cicada => Ok(
      remote_cicada(provider, credential)?
        .environment_secrets(&mapping.path)
        .await?,
    ),
  }
}

/// Fetch Path mode values for the names, sharing one session /
/// client across the batch, a bounded number of calls in flight
/// ([crate::clients::FAN_OUT]). Missing names come back as None.
async fn fetch_values(
  mapping: &SecretMappingRecord,
  provider: &SecretProviderRecord,
  names: &[String],
  credential: ProviderCredential,
) -> mogh_error::Result<Vec<(String, Option<SecretValue>)>> {
  match provider.kind {
    SecretProviderKind::Vault => Ok(
      vault::Vault::from_provider(
        provider,
        &mapping.path,
        credential,
      )?
      .path_values(names, mapping.field.as_deref(), &mapping.name)
      .await?,
    ),
    SecretProviderKind::Barbican => Ok(
      Barbican::from_provider(provider, credential)?
        .session()
        .await?
        .path_values(&mapping.path, names)
        .await?,
    ),
    SecretProviderKind::Cicada => Err(cicada_map_mode_only()),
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
    SecretProviderKind::Cicada => {
      cicada::RemoteCicada::for_probe(
        &provider.id.0,
        &provider.endpoint,
        provider.credential_id.as_deref(),
        credential,
        overridden,
      )?
      .probe()
      .await?
    }
  }
  Ok(())
}

/// Verify the mapping against its provider's remote store,
/// bypassing the cache: Map mode fetches the map and returns its
/// names, Path mode verifies authentication. Used at mapping
/// create and by TestSecretMapping.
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
    SecretMappingMode::Path => {
      probe_provider(provider, None).await?;
      Ok(Vec::new())
    }
  }
}

/// Parse a Barbican Map mode payload: a JSON object, or `KEY=VALUE`
/// lines (`#` comments and blank lines skipped).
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
  for (index, line) in payload.lines().enumerate() {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
      continue;
    }
    // Named by number only: the payload is the secret material (a
    // multi-line value such as a PEM key breaks the format), and the
    // error reaches the reader, the logs and the audit log.
    let (key, value) = line.split_once('=').with_context(|| {
      format!(
        "Invalid map payload line {} (expected a JSON object or \
        KEY=VALUE lines)",
        index + 1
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

  const HOUR: Duration = Duration::from_secs(3600);

  #[test]
  fn invalidate_clears_all_caches_and_bumps_generation() {
    let cache = ProviderCache::default();
    cache
      .maps
      .insert("m".into(), (HashMap::new(), Fresh::now(HOUR)));
    cache.values.insert(
      "m".into(),
      HashMap::from([("a".to_string(), (None, Fresh::now(HOUR)))]),
    );
    cache
      .listings
      .insert("m".into(), (Vec::new(), Fresh::now(HOUR)));
    cache
      .remote_states
      .insert("m".into(), (Vec::new(), Fresh::now(HOUR)));
    let generation = cache.generation("m");

    cache.invalidate("m");

    assert!(cache.maps.get("m").is_none());
    assert!(cache.values.get("m").is_none());
    assert!(cache.listings.get("m").is_none());
    assert!(cache.remote_states.get("m").is_none());
    assert_eq!(cache.generation("m"), generation + 1);
  }

  /// Expired entries are dropped (their values wiped) by the
  /// sweep, not kept until the mapping is read again: fresh ones
  /// stay, and so do the remote states (metadata, the baseline of
  /// change detection). A TTL of any size is fine.
  #[test]
  fn expired_entries_are_evicted() {
    let cache = ProviderCache::default();
    let value = || Zeroizing::new(String::from("secret"));
    let expired = || Fresh::now(Duration::ZERO);
    let forever = Fresh::now(Duration::from_secs(i64::MAX as u64));
    assert!(forever.fresh());
    cache.maps.insert(
      "old".into(),
      (HashMap::from([("A".into(), value())]), expired()),
    );
    cache.maps.insert(
      "new".into(),
      (HashMap::from([("A".into(), value())]), forever),
    );
    cache.values.insert(
      "old".into(),
      HashMap::from([("a".into(), (Some(value()), expired()))]),
    );
    cache.values.insert(
      "mixed".into(),
      HashMap::from([
        ("a".into(), (Some(value()), expired())),
        ("b".into(), (Some(value()), Fresh::now(HOUR))),
      ]),
    );
    cache
      .listings
      .insert("old".into(), (vec![String::from("a")], expired()));
    cache.failures.insert(
      ("old".into(), "map"),
      (String::from("failed"), expired()),
    );
    cache
      .remote_states
      .insert("old".into(), (Vec::new(), expired()));

    cache.evict_expired();

    assert!(cache.maps.get("old").is_none());
    assert!(cache.maps.get("new").is_some());
    assert!(cache.values.get("old").is_none());
    assert_eq!(
      cache
        .values
        .get("mixed")
        .unwrap()
        .keys()
        .collect::<Vec<_>>(),
      ["b"]
    );
    assert!(cache.listings.get("old").is_none());
    assert!(cache.failures.is_empty());
    assert!(cache.remote_states.get("old").is_some());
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

  /// The payload is the secret material (eg. a PEM key pasted as a
  /// value spans lines): a malformed line is named by its number,
  /// never echoed into the error, which reaches the reader, the logs
  /// and the audit log.
  #[test]
  fn malformed_map_payload_lines_are_never_echoed() {
    for payload in [
      "A=1\nsupersecretvalue",
      "# comment\nA=1\n\nsupersecretvalue\nB=2",
      "TLS_KEY=-----BEGIN PRIVATE KEY-----\nsupersecretvalue\n-----END PRIVATE KEY-----",
    ] {
      let error =
        format!("{:#}", parse_map(payload).unwrap_err().error);
      assert!(!error.contains("supersecretvalue"), "{error}");
      assert!(error.contains("line "), "{error}");
    }
    let error = format!(
      "{:#}",
      parse_map("A=1\nsupersecretvalue").unwrap_err().error
    );
    assert!(error.contains("line 2"), "{error}");
  }
}
