//! External secret resolution (Vault / OpenBao, Barbican, another
//! Cicada Core) during file interpolation. The resolution unit is
//! a secret mapping —
//! the remote location (mode + path) — resolved through its
//! provider's connection (endpoint + credential), with a TTL
//! memory cache per mapping.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use cicada_client::entities::{
  Iso8601Timestamp,
  provider::{ProviderKind, ProviderRecord},
  secret_mapping::{SecretMappingMode, SecretMappingRecord},
};
use dashmap::DashMap;
use hkdf::hmac::{Hmac, KeyInit as _, Mac as _};
use mogh_encryption::Zeroizing;
use mogh_error::anyhow::{Context as _, anyhow};
use sha2::Sha256;
use tokio::sync::Mutex;

use crate::clients::{
  ProviderCredential, barbican::Barbican, cicada, vault,
};
use crate::providers::require_credential;

/// The client of a Cicada provider (the remote Core).
fn remote_cicada(
  provider: &ProviderRecord,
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

/// A mapping on a provider whose kind serves no secrets (the write
/// api refuses linking one).
fn serves_no_secrets(provider: &ProviderRecord) -> mogh_error::Error {
  anyhow!(
    "Provider '{}' is a {} provider: it serves no secrets",
    provider.name,
    provider.kind
  )
  .into()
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

/// The most names a Path mode mapping keeps cached as missing (the
/// store does not hold them), the oldest dropped first. The names
/// come from placeholders and from the Vault surface's reads, any
/// of which a client picks: without a bound, distinct names would
/// grow the cache for as long as they are requested. A name is up
/// to 4 KiB (the Vault surface's path cap), so this holds a few MiB
/// per mapping at most; a miss dropped early is only fetched again.
pub(crate) const MAX_PATH_MISSES: usize = 1024;

/// The provider and mapping records a cache entry was fetched
/// under: their `updated_at`, which every change of what a fetch
/// depends on moves (both tables bump it on any change of the row;
/// a rewrap of the credential envelope keeps it, the credential
/// being the same). An entry answers only a reader holding those
/// same records ([Fresh::serves]).
///
/// The readers pass the records they read before the fetch (an
/// interpolation, an export walking its chain one remote call after
/// another), so a fetch can run under a record a write replaced
/// meanwhile. Its entry then carries the replaced record's stamp:
/// served to readers still holding that record (what they would
/// have fetched anyway), and a miss for every reader holding the
/// new one, which fetches again. The invalidation a write runs
/// ([ProviderCache::invalidate]) cannot do this alone: a fetch
/// started before it and cached after it would be served as fresh.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Stamp {
  provider: Iso8601Timestamp,
  mapping: Iso8601Timestamp,
}

impl Stamp {
  fn of(
    mapping: &SecretMappingRecord,
    provider: &ProviderRecord,
  ) -> Stamp {
    Stamp {
      provider: provider.updated_at,
      mapping: mapping.updated_at,
    }
  }
}

/// When a cache entry was fetched, under which records, and for
/// how long it is served: the provider's TTL at the fetch. Kept as
/// the pair rather than an expiry instant, since a TTL is any i64
/// of seconds and the clock cannot hold every sum.
#[derive(Clone, Copy)]
struct Fresh {
  at: Instant,
  ttl: Duration,
  stamp: Stamp,
}

impl Fresh {
  /// Fetched now under the records of `stamp`, served for `ttl`.
  fn now(ttl: Duration, stamp: Stamp) -> Fresh {
    Fresh {
      at: Instant::now(),
      ttl,
      stamp,
    }
  }

  /// Within its TTL (the eviction's test).
  fn fresh(&self) -> bool {
    self.at.elapsed() < self.ttl
  }

  /// Whether the entry answers a reader holding the records of
  /// `stamp`: within its TTL, and fetched under those records.
  fn serves(&self, stamp: Stamp) -> bool {
    self.fresh() && self.stamp == stamp
  }
}

/// A Path mode mapping's fetched names.
#[derive(Default)]
struct PathValues {
  /// By name: the value, or None for a name the store does not
  /// hold (a miss).
  entries: HashMap<String, (Option<SecretValue>, Fresh)>,
  /// The misses in the order they were cached, with when: at most
  /// [MAX_PATH_MISSES], the oldest dropped first. One replaced
  /// since (found, or fetched again) is passed over when its turn
  /// comes, so `entries` holds at most this many misses.
  misses: VecDeque<(String, Instant)>,
}

impl PathValues {
  fn insert(
    &mut self,
    name: String,
    value: Option<SecretValue>,
    fetched: Fresh,
  ) {
    if value.is_none() {
      while self.misses.len() >= MAX_PATH_MISSES {
        let Some((oldest, at)) = self.misses.pop_front() else {
          break;
        };
        if self.is_miss(&oldest, at) {
          self.entries.remove(&oldest);
        }
      }
      self.misses.push_back((name.clone(), fetched.at));
    }
    self.entries.insert(name, (value, fetched));
  }

  /// Whether `name` is still the miss cached at `at`.
  fn is_miss(&self, name: &str, at: Instant) -> bool {
    self.entries.get(name).is_some_and(|(value, fetched)| {
      value.is_none() && fetched.at == at
    })
  }

  fn evict_expired(&mut self) {
    self.entries.retain(|_, (_, fetched)| fetched.fresh());
    let misses = std::mem::take(&mut self.misses);
    self.misses = misses
      .into_iter()
      .filter(|(name, at)| self.is_miss(name, *at))
      .collect();
  }
}

/// TTL cache of mapping fetches: whole maps for Map mode
/// mappings, per-name values for Path mode ones. Path mode also
/// caches misses (None, at most [MAX_PATH_MISSES] per mapping), so
/// a file referencing a missing name does not hit the store on
/// every read. Every entry carries the records it was fetched
/// under ([Stamp]).
#[derive(Default)]
pub struct ProviderCache {
  maps: DashMap<String, (HashMap<String, SecretValue>, Fresh)>,
  /// Path mode values by mapping id.
  values: DashMap<String, PathValues>,
  /// Path mode name enumerations (env file export, the Vault
  /// surface's LIST), sorted.
  listings: DashMap<String, (Arc<Vec<String>>, Fresh)>,
  /// Remote state descriptions (change detection), see
  /// [mapping_remote_state].
  remote_states: DashMap<String, (Vec<(String, String)>, Fresh)>,
  /// The time of the last remote change that Core saw, by mapping id
  /// ([Self::changed_since]).
  changes: DashMap<String, Instant>,
  /// What each name of a Map mode mapping held at its last remote
  /// state, see [name_digests].
  digests: DashMap<String, Arc<Mutex<Option<NameDigests>>>>,
  /// Cicada mapping failures (by mapping id, then which call:
  /// "map" / "state"), and the failed map reads of [name_digests]
  /// ("digests") for every kind, see [MAX_FAILURE_TTL].
  failures: DashMap<(String, &'static str), (String, Fresh)>,
}

impl ProviderCache {
  /// Drop everything cached for the mapping, so a write frees what
  /// no reader holding the new records is served anyway (the
  /// [Stamp]s keep those readers off the old entries, including the
  /// ones an in-flight fetch caches after this). Call on mapping
  /// update / delete, and for every mapping of a provider on
  /// provider-level writes.
  pub fn invalidate(&self, mapping_id: &str) {
    self.maps.remove(mapping_id);
    self.values.remove(mapping_id);
    self.listings.remove(mapping_id);
    self.remote_states.remove(mapping_id);
    self.changes.remove(mapping_id);
    self.digests.remove(mapping_id);
    self.failures.retain(|(id, _), _| id != mapping_id);
  }

  /// Drop every expired entry, its values wiped with it: one
  /// nothing reads again would otherwise keep its values (whole
  /// remote maps) resident for the life of the process, although
  /// nothing may serve them past the TTL, the operator's bound on
  /// how long fetched values are held. The poll loop runs it every
  /// tick ([crate::filesystem_providers::poll_loop]), so a value
  /// outlives its TTL by a tick at most. This is the only prune of
  /// the Path mode values: a read never scans a mapping's entries.
  ///
  /// The remote states stay: metadata only (no value is ever read
  /// for them), they are the baseline the next state read compares
  /// with, and a dropped one would read as a remote change, dropping
  /// content still fresh. The digests of the names stay for the same
  /// reason: no value comes back out of them.
  pub fn evict_expired(&self) {
    self.maps.retain(|_, (_, fetched)| fetched.fresh());
    self.values.retain(|_, values| {
      values.evict_expired();
      !values.entries.is_empty()
    });
    self.listings.retain(|_, (_, fetched)| fetched.fresh());
    self.failures.retain(|_, (_, fetched)| fetched.fresh());
  }

  /// The Path mode names cached for the mapping: (found, missing).
  #[cfg(test)]
  pub(crate) fn path_entries(
    &self,
    mapping_id: &str,
  ) -> (usize, usize) {
    self.values.get(mapping_id).map_or((0, 0), |values| {
      let missing = values
        .entries
        .values()
        .filter(|(value, _)| value.is_none())
        .count();
      (values.entries.len() - missing, missing)
    })
  }

  /// The mapping's Path mode enumeration, when one fetched under
  /// the records of `stamp` is fresh.
  fn listing(
    &self,
    mapping_id: &str,
    stamp: Stamp,
  ) -> Option<Arc<Vec<String>>> {
    let entry = self.listings.get(mapping_id)?;
    let (names, fetched) = entry.value();
    fetched.serves(stamp).then(|| names.clone())
  }

  /// Tells if Core saw a remote change of the mapping after
  /// `started`. A fetch that started at that time possibly has the
  /// contents from before the change. They must not go into a cache,
  /// where a reader with the new remote state gets them.
  ///
  /// Call this function with the lock of the cache entry that gets
  /// the contents. Core records a change before it drops these
  /// entries. The drop then removes each entry that this function
  /// permitted before the change.
  fn changed_since(
    &self,
    mapping_id: &str,
    started: Instant,
  ) -> bool {
    self
      .changes
      .get(mapping_id)
      .is_some_and(|changed| *changed >= started)
  }

  /// A cached failure of the call, fetched under the records
  /// of `stamp` and still fresh.
  fn failure(
    &self,
    mapping_id: &str,
    call: &'static str,
    stamp: Stamp,
  ) -> Option<mogh_error::Error> {
    self.failure_since(mapping_id, call, stamp, Instant::now())
  }

  /// [Self::failure] for a request that waited since `asked` for the
  /// read of a different request. It gets the error of that read also
  /// after the TTL of the error, for example with a TTL of 0.
  fn failure_since(
    &self,
    mapping_id: &str,
    call: &'static str,
    stamp: Stamp,
    asked: Instant,
  ) -> Option<mogh_error::Error> {
    let entry = self.failures.get(&(mapping_id.to_string(), call))?;
    let (message, failed) = entry.value();
    let waited_for = failed.stamp == stamp && failed.at >= asked;
    (waited_for || failed.serves(stamp))
      .then(|| anyhow!("{message} (cached failure)").into())
  }

  /// Cache a call's failure for the mapping's TTL (at most
  /// [MAX_FAILURE_TTL]), unless it is a hop limit refusal or seen
  /// while serving a forwarded request (both depend on the request,
  /// not the remote).
  fn remember_failure(
    &self,
    mapping_id: &str,
    call: &'static str,
    fetched: Fresh,
    error: &mogh_error::Error,
  ) {
    // A failure seen while serving a request that came through
    // other Cores may be the remaining hop budget's (the header is
    // the caller's to set), never the remote's own.
    if cicada::is_hop_limit(&error.error)
      || cicada::current_hops() > 0
    {
      return;
    }
    self.failures.insert(
      (mapping_id.to_string(), call),
      (
        format!("{:#}", error.error),
        Fresh {
          ttl: fetched.ttl.min(MAX_FAILURE_TTL),
          ..fetched
        },
      ),
    );
  }
}

/// Whether the mapping's Path mode enumeration answers for the
/// name, so a name it does not list is not in the store: a Vault
/// location's listing names its direct secrets (a nested name such
/// as `db/password` is read, never listed). Barbican's listing
/// rests on its server-side name filter matching substrings, which
/// nothing here proves for every deployment: its names are always
/// fetched.
fn enumeration_covers(kind: ProviderKind, name: &str) -> bool {
  matches!(kind, ProviderKind::Vault) && !name.contains('/')
}

pub fn provider_cache() -> &'static ProviderCache {
  static PROVIDER_CACHE: OnceLock<ProviderCache> = OnceLock::new();
  PROVIDER_CACHE.get_or_init(Default::default)
}

/// The one hook of a provider write: every update (whatever it
/// changed), archive, purge (before the mappings cascade away) and
/// restore runs it, and a new kind with a token or value cache
/// drops it here, not in the handlers. It drops, for the provider:
/// - the Vault login tokens (AppRole, JWT login) of every endpoint
///   and login ([vault::forget_token]);
/// - the remote Cicada api tokens and exchanged workload tokens,
///   with the auth backoffs ([cicada::forget_tokens]);
/// - the OVH KMS service account tokens
///   ([crate::clients::okms::forget_tokens]);
/// - everything cached for each of its secret mappings: maps,
///   values, enumerations, remote states and failures
///   ([ProviderCache::invalidate]).
///
/// Tokens are forgotten, not revoked (each expires within its
/// lease). Barbican keeps no token across calls (a Keystone session
/// per client). The cache entries would not be served to readers
/// of the new records anyway ([Stamp]): dropping them frees them.
pub async fn invalidate_provider(
  provider: &cicada_client::entities::provider::ProviderId,
) {
  vault::forget_token(&provider.0);
  cicada::forget_tokens(&provider.0);
  crate::clients::okms::forget_tokens(&provider.0);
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
  provider: &ProviderRecord,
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
      let stamp = Stamp::of(mapping, provider);
      // A fresh enumeration answers for the names it covers: one it
      // does not list is missing, with no fetch and no cache entry,
      // so names nothing holds cost the store nothing while it is
      // fresh (the export and the Vault surface's LIST fill it).
      let listing = cache.listing(&mapping.id.0, stamp);
      let mut resolved = HashMap::new();
      let mut missing = Vec::new();
      {
        let values = cache.values.get(&mapping.id.0);
        for name in names {
          if let Some(listing) = &listing
            && enumeration_covers(provider.kind, name)
            && listing.binary_search(name).is_err()
          {
            continue;
          }
          match values
            .as_ref()
            .and_then(|values| values.entries.get(name))
          {
            Some((value, fetched)) if fetched.serves(stamp) => {
              if let Some(value) = value {
                resolved.insert(name.clone(), value.clone());
              }
            }
            _ => missing.push(name.clone()),
          }
        }
      }
      if !missing.is_empty() {
        let started = Instant::now();
        let credential = require_credential(provider).await?;
        let values =
          fetch_values(mapping, provider, &missing, credential)
            .await?;
        let fetched = Fresh::now(ttl, stamp);
        let mut cached =
          cache.values.entry(mapping.id.0.clone()).or_default();
        let changed = cache.changed_since(&mapping.id.0, started);
        for (name, value) in values {
          if !changed {
            cached.insert(name.clone(), value.clone(), fetched);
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
  provider: &ProviderRecord,
) -> mogh_error::Result<HashMap<String, SecretValue>> {
  let ttl = Duration::from_secs(provider.cache_ttl_secs);
  match mapping.mode {
    SecretMappingMode::Map => {
      cached_map(mapping, provider, ttl).await
    }
    SecretMappingMode::Path => {
      let names = cached_names(mapping, provider, ttl).await?;
      resolve_mapping_names(mapping, provider, names.as_slice()).await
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
  provider: &ProviderRecord,
) -> mogh_error::Result<Vec<String>> {
  let ttl = Duration::from_secs(provider.cache_ttl_secs);
  match mapping.mode {
    SecretMappingMode::Map => Ok(
      cached_map(mapping, provider, ttl)
        .await?
        .into_keys()
        .collect(),
    ),
    SecretMappingMode::Path => Ok(Arc::unwrap_or_clone(
      cached_names(mapping, provider, ttl).await?,
    )),
  }
}

/// A secret mapping's failure as the surfaces reading it report it
/// (the Vault API, ListSecrets' `unread_mappings`), naming the
/// mapping and keeping the failure's status, as the env file export
/// does: a provider credential under a key awaiting initialization
/// is the 409 a stored secret under that key gets, an unreachable
/// key's KMS a 503, a refusal of the remote store a 400, and the
/// Cicada provider hop limit a 508.
pub fn mapping_failure(
  e: mogh_error::Error,
  mapping: &SecretMappingRecord,
  what: &str,
) -> mogh_error::Error {
  use mogh_error::AddStatusCodeError as _;
  e.error
    .context(format!(
      "Secret mapping '{}' failed to {what}",
      mapping.name
    ))
    .status_code(e.status)
}

/// The names a mapping serves its environment's readers:
/// [mapping_names] (the cache, else the remote store, under the
/// provider's TTL and every bound and timeout of its client) that
/// an env file can carry (`representable_env_name`), as the export
/// carries them. What every listing of mapped names lists (the
/// Vault surface's LIST, ListSecrets): one rule for both.
pub async fn served_names(
  mapping: &SecretMappingRecord,
  provider: &ProviderRecord,
) -> mogh_error::Result<Vec<String>> {
  let mut names = mapping_names(mapping, provider).await?;
  names.retain(|name| crate::env_file::representable_env_name(name));
  Ok(names)
}

/// The mapping's Path mode name enumeration (sorted), from cache or
/// listed fresh.
async fn cached_names(
  mapping: &SecretMappingRecord,
  provider: &ProviderRecord,
  ttl: Duration,
) -> mogh_error::Result<Arc<Vec<String>>> {
  let cache = provider_cache();
  let stamp = Stamp::of(mapping, provider);
  if let Some(names) = cache.listing(&mapping.id.0, stamp) {
    return Ok(names);
  }
  let started = Instant::now();
  let credential = require_credential(provider).await?;
  let mut names = match provider.kind {
    ProviderKind::Vault => {
      vault::Vault::from_provider(
        provider,
        &mapping.path,
        credential,
      )?
      .path_mode_names(&mapping.name)
      .await?
    }
    ProviderKind::Barbican => {
      Barbican::from_provider(provider, credential)?
        .session()
        .await?
        .list_secret_names(&mapping.path)
        .await?
    }
    ProviderKind::Cicada => return Err(cicada_map_mode_only()),
    ProviderKind::OvhKms | ProviderKind::Git => {
      return Err(serves_no_secrets(provider));
    }
  };
  // Sorted, so a read looks a name up without a scan.
  names.sort();
  names.dedup();
  let names = Arc::new(names);
  let entry = cache.listings.entry(mapping.id.0.clone());
  if !cache.changed_since(&mapping.id.0, started) {
    entry.insert((names.clone(), Fresh::now(ttl, stamp)));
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
  provider: &ProviderRecord,
) -> mogh_error::Result<Vec<(String, String)>> {
  let ttl = Duration::from_secs(provider.cache_ttl_secs);
  let cache = provider_cache();
  let stamp = Stamp::of(mapping, provider);
  if let Some(entry) = cache.remote_states.get(&mapping.id.0)
    && entry.value().1.serves(stamp)
  {
    return Ok(entry.value().0.clone());
  }
  if provider.kind == ProviderKind::Cicada
    && let Some(failure) =
      cache.failure(&mapping.id.0, "state", stamp)
  {
    return Err(failure);
  }
  let state = remote_state(mapping, provider).await;
  if provider.kind == ProviderKind::Cicada
    && let Err(e) = &state
  {
    cache.remember_failure(
      &mapping.id.0,
      "state",
      Fresh::now(ttl, stamp),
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
  // content read is fresh. A baseline taken under other records
  // tells nothing about this state: as good as none.
  let changed = cache
    .remote_states
    .get(&mapping.id.0)
    .map(|entry| {
      let (cached, fetched) = entry.value();
      fetched.stamp != stamp || *cached != state
    })
    .unwrap_or(true);
  if changed {
    // First: a fetch that runs at this time must not put back what
    // it read before the change (see changed_since).
    cache.changes.insert(mapping.id.0.clone(), Instant::now());
    cache.maps.remove(&mapping.id.0);
    cache.listings.remove(&mapping.id.0);
    cache.values.remove(&mapping.id.0);
  }
  cache.remote_states.insert(
    mapping.id.0.clone(),
    (state.clone(), Fresh::now(ttl, stamp)),
  );
  Ok(state)
}

/// [mapping_remote_state] for a reader of the names in `keys` alone:
/// a change of another name does not move it, as far as the store
/// can tell the names apart. Without `keys` it is the whole state.
///
/// - Path mode keeps each name as its own stored secret, so the
///   state holds one entry per name: the others are left out.
/// - Map mode keeps every name in one stored secret, whose metadata
///   cannot tell which name changed: the map is read once when that
///   metadata moves ([name_digests]). When this read fails the whole
///   state stands in, so no change is missed.
pub async fn selected_remote_state(
  mapping: &SecretMappingRecord,
  provider: &ProviderRecord,
  keys: &[String],
) -> mogh_error::Result<Vec<(String, String)>> {
  // Always the whole state first: it is what notices a remote
  // change, and drops the content cached before it.
  let mut state = mapping_remote_state(mapping, provider).await?;
  // An empty state is a store that holds nothing for the mapping:
  // there is no map to read either.
  if keys.is_empty() || state.is_empty() {
    return Ok(state);
  }
  match mapping.mode {
    SecretMappingMode::Path => {
      state.retain(|(stored, _)| {
        path_state_name(provider.kind, &mapping.path, stored)
          .is_some_and(|name| keys.iter().any(|key| key == name))
      });
      Ok(state)
    }
    SecretMappingMode::Map => {
      let digests = match name_digests(mapping, provider, &state)
        .await
      {
        Ok(digests) => digests,
        Err(e) => {
          debug!(
            "Secret mapping '{}' could not be read by name, its whole remote state is fingerprinted | {:#}",
            mapping.name, e.error
          );
          return Ok(state);
        }
      };
      let mut selected = keys
        .iter()
        .filter_map(|key| {
          digests.get(key).map(|digest| (key.clone(), digest.clone()))
        })
        .collect::<Vec<_>>();
      selected.sort();
      selected.dedup();
      Ok(selected)
    }
  }
}

/// The name a Path mode mapping serves the stored secret as, from
/// its entry in the remote state: Vault reports the names under the
/// path of the mapping, Barbican the stored names, which start with
/// the path.
fn path_state_name<'a>(
  kind: ProviderKind,
  path: &str,
  stored: &'a str,
) -> Option<&'a str> {
  match kind {
    ProviderKind::Barbican => stored.strip_prefix(path),
    _ => Some(stored),
  }
}

/// The digests of a Map mode mapping's values by name, and the
/// remote state and records they were read at.
struct NameDigests {
  stamp: Stamp,
  state: Vec<(String, String)>,
  digests: Arc<HashMap<String, String>>,
}

/// A digest of each value of a Map mode mapping by name, read again
/// only when the remote state is not `state` any more: what a
/// change costs the store is one read of the map, which the mounts
/// made before when they read their secrets again.
///
/// The digests are keyed (HMAC-SHA256) with a random key of this
/// process: a fingerprint made of them tells nothing about a value.
/// After a restart of Core every fingerprint made of them has
/// moved, and the mounts compare their secrets once.
async fn name_digests(
  mapping: &SecretMappingRecord,
  provider: &ProviderRecord,
  state: &[(String, String)],
) -> mogh_error::Result<Arc<HashMap<String, String>>> {
  static KEY: OnceLock<[u8; 32]> = OnceLock::new();

  let cache = provider_cache();
  let stamp = Stamp::of(mapping, provider);
  let slot = cache
    .digests
    .entry(mapping.id.0.clone())
    .or_default()
    .clone();
  let asked = Instant::now();
  // Held across the read: the mounts poll at about the same time
  // after a change, and one read answers all of them.
  let mut slot = slot.lock().await;
  if let Some(known) = slot.as_ref()
    && known.stamp == stamp
    && known.state == state
  {
    return Ok(known.digests.clone());
  }
  // Also when that read failed, whatever the TTL is: otherwise the
  // requests that wait here would each wait for a store that hangs,
  // one after the other.
  if let Some(failure) =
    cache.failure_since(&mapping.id.0, "digests", stamp, asked)
  {
    return Err(failure);
  }
  let ttl = Duration::from_secs(provider.cache_ttl_secs);
  // A cached map is never from before `state` (see changed_since):
  // it would hide the change for as long as the state stays. The
  // mounts whose names did change are served the same map.
  let map = match cached_map(mapping, provider, ttl).await {
    Ok(map) => map,
    Err(e) => {
      cache.remember_failure(
        &mapping.id.0,
        "digests",
        Fresh::now(ttl, stamp),
        &e,
      );
      return Err(e);
    }
  };
  let key = KEY.get_or_init(rand::random);
  let digests = map
    .iter()
    .map(|(name, value)| {
      let mut mac = Hmac::<Sha256>::new_from_slice(key)
        .expect("HMAC takes a key of any length");
      mac.update(value.as_bytes());
      let digest =
        data_encoding::HEXLOWER.encode(&mac.finalize().into_bytes());
      (name.clone(), digest)
    })
    .collect::<HashMap<_, _>>();
  let digests = Arc::new(digests);
  *slot = Some(NameDigests {
    stamp,
    state: state.to_vec(),
    digests: digests.clone(),
  });
  Ok(digests)
}

/// [mapping_remote_state] fetched from the remote store.
async fn remote_state(
  mapping: &SecretMappingRecord,
  provider: &ProviderRecord,
) -> mogh_error::Result<Vec<(String, String)>> {
  let credential = require_credential(provider).await?;
  let state = match provider.kind {
    ProviderKind::OvhKms | ProviderKind::Git => {
      return Err(serves_no_secrets(provider));
    }
    ProviderKind::Vault => {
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
    ProviderKind::Barbican => {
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
    ProviderKind::Cicada => {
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
  provider: &ProviderRecord,
  ttl: Duration,
) -> mogh_error::Result<HashMap<String, SecretValue>> {
  let cache = provider_cache();
  let stamp = Stamp::of(mapping, provider);
  if let Some(entry) = cache.maps.get(&mapping.id.0)
    && entry.value().1.serves(stamp)
  {
    return Ok(entry.value().0.clone());
  }
  if provider.kind == ProviderKind::Cicada
    && let Some(failure) = cache.failure(&mapping.id.0, "map", stamp)
  {
    return Err(failure);
  }
  let started = Instant::now();
  let map = match require_credential(provider).await {
    Ok(credential) => fetch_map(mapping, provider, credential).await,
    Err(e) => Err(e),
  };
  if provider.kind == ProviderKind::Cicada
    && let Err(e) = &map
  {
    cache.remember_failure(
      &mapping.id.0,
      "map",
      Fresh::now(ttl, stamp),
      e,
    );
  }
  let map = map?;
  let entry = cache.maps.entry(mapping.id.0.clone());
  if !cache.changed_since(&mapping.id.0, started) {
    entry.insert((map.clone(), Fresh::now(ttl, stamp)));
  }
  Ok(map)
}

/// Fetch the Map mode map from the remote store, bypassing the
/// cache.
pub async fn fetch_map(
  mapping: &SecretMappingRecord,
  provider: &ProviderRecord,
  credential: ProviderCredential,
) -> mogh_error::Result<HashMap<String, SecretValue>> {
  match provider.kind {
    ProviderKind::OvhKms | ProviderKind::Git => {
      Err(serves_no_secrets(provider))
    }
    ProviderKind::Vault => Ok(
      vault::Vault::from_provider(
        provider,
        &mapping.path,
        credential,
      )?
      .fetch_map()
      .await?,
    ),
    ProviderKind::Barbican => {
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
    ProviderKind::Cicada => Ok(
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
  provider: &ProviderRecord,
  names: &[String],
  credential: ProviderCredential,
) -> mogh_error::Result<Vec<(String, Option<SecretValue>)>> {
  match provider.kind {
    ProviderKind::OvhKms | ProviderKind::Git => {
      Err(serves_no_secrets(provider))
    }
    ProviderKind::Vault => Ok(
      vault::Vault::from_provider(
        provider,
        &mapping.path,
        credential,
      )?
      .path_values(names, mapping.field.as_deref(), &mapping.name)
      .await?,
    ),
    ProviderKind::Barbican => Ok(
      Barbican::from_provider(provider, credential)?
        .session()
        .await?
        .path_values(&mapping.path, names)
        .await?,
    ),
    ProviderKind::Cicada => Err(cicada_map_mode_only()),
  }
}

/// Verify the mapping against its provider's remote store,
/// bypassing the cache: Map mode fetches the map and returns its
/// names, Path mode verifies authentication. Used at mapping
/// create and by TestSecretMapping.
pub async fn test_mapping(
  mapping: &SecretMappingRecord,
  provider: &ProviderRecord,
) -> mogh_error::Result<Vec<String>> {
  match mapping.mode {
    SecretMappingMode::Map => {
      let credential = require_credential(provider).await?;
      let mut names = fetch_map(mapping, provider, credential)
        .await?
        .into_keys()
        .collect::<Vec<_>>();
      names.sort();
      Ok(names)
    }
    SecretMappingMode::Path => {
      crate::providers::probe_provider(provider, None).await?;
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
  use cicada_client::entities::{
    environment::EnvironmentId, provider::ProviderId,
    secret_mapping::SecretMappingId,
  };
  use serde_json::json;

  use super::*;
  use crate::db::tests::vault_mock::MockVault;

  const HOUR: Duration = Duration::from_secs(3600);

  #[test]
  fn path_states_are_matched_by_the_served_name() {
    let barbican = |stored| {
      path_state_name(ProviderKind::Barbican, "app/", stored)
    };
    assert_eq!(barbican("app/DB"), Some("DB"));
    assert_eq!(barbican("DB"), None);
    // Vault's are relative to the path already, also when a name
    // starts like it.
    let vault =
      |stored| path_state_name(ProviderKind::Vault, "app/", stored);
    assert_eq!(vault("DB"), Some("DB"));
    assert_eq!(vault("app/DB"), Some("app/DB"));
  }

  /// The stamp of records last updated `seconds` after the epoch.
  fn stamp(seconds: i64) -> Stamp {
    let at = chrono::DateTime::from_timestamp(seconds, 0).unwrap();
    Stamp {
      provider: at,
      mapping: at,
    }
  }

  fn path_values(
    entries: impl IntoIterator<
      Item = (&'static str, Option<SecretValue>, Fresh),
    >,
  ) -> PathValues {
    let mut values = PathValues::default();
    for (name, value, fetched) in entries {
      values.insert(name.to_string(), value, fetched);
    }
    values
  }

  #[test]
  fn invalidate_clears_all_caches() {
    let cache = ProviderCache::default();
    let fresh = || Fresh::now(HOUR, stamp(1));
    cache.maps.insert("m".into(), (HashMap::new(), fresh()));
    cache
      .values
      .insert("m".into(), path_values([("a", None, fresh())]));
    cache
      .listings
      .insert("m".into(), (Arc::new(Vec::new()), fresh()));
    cache
      .remote_states
      .insert("m".into(), (Vec::new(), fresh()));
    cache.changes.insert("m".into(), Instant::now());
    cache.digests.insert("m".into(), Default::default());
    cache
      .failures
      .insert(("m".into(), "map"), (String::from("failed"), fresh()));

    cache.invalidate("m");

    assert!(cache.maps.get("m").is_none());
    assert!(cache.values.get("m").is_none());
    assert!(cache.listings.get("m").is_none());
    assert!(cache.remote_states.get("m").is_none());
    assert!(cache.changes.get("m").is_none());
    assert!(cache.digests.get("m").is_none());
    assert!(cache.failures.is_empty());
  }

  /// An entry answers only a reader holding the records it was
  /// fetched under: one fetched under records replaced since (a
  /// read that started before the write) is a miss for the new
  /// ones, however fresh, and a miss once expired for anyone.
  #[test]
  fn entries_serve_the_records_they_were_fetched_under() {
    let fetched = Fresh::now(HOUR, stamp(1));
    assert!(fetched.serves(stamp(1)));
    assert!(!fetched.serves(stamp(2)));
    let moved_provider = Stamp {
      provider: stamp(2).provider,
      ..stamp(1)
    };
    assert!(!fetched.serves(moved_provider));
    let moved_mapping = Stamp {
      mapping: stamp(2).mapping,
      ..stamp(1)
    };
    assert!(!fetched.serves(moved_mapping));
    assert!(!Fresh::now(Duration::ZERO, stamp(1)).serves(stamp(1)));

    let cache = ProviderCache::default();
    cache.listings.insert(
      "m".into(),
      (Arc::new(vec![String::from("A")]), fetched),
    );
    assert!(cache.listing("m", stamp(1)).is_some());
    assert!(cache.listing("m", stamp(2)).is_none());
    cache
      .failures
      .insert(("m".into(), "map"), (String::from("failed"), fetched));
    assert!(cache.failure("m", "map", stamp(1)).is_some());
    assert!(cache.failure("m", "map", stamp(2)).is_none());
  }

  /// Misses are kept per mapping up to [MAX_PATH_MISSES], the
  /// oldest dropped first, whatever the number of distinct names
  /// asked; found values are never dropped for them, and a miss
  /// found (or fetched again) since is passed over when its turn
  /// comes.
  #[test]
  fn path_misses_are_bounded() {
    let fresh = || Fresh::now(HOUR, stamp(1));
    let value = || Some(Zeroizing::new(String::from("v")));
    let mut values = PathValues::default();
    values.insert(String::from("FOUND"), value(), fresh());
    values.insert(String::from("miss-0"), None, fresh());
    // Found since: no longer a miss.
    values.insert(String::from("miss-0"), value(), fresh());
    for i in 1..(3 * MAX_PATH_MISSES) {
      values.insert(format!("miss-{i}"), None, fresh());
    }
    let misses = values
      .entries
      .values()
      .filter(|(value, _)| value.is_none())
      .count();
    assert_eq!(misses, MAX_PATH_MISSES);
    assert!(values.misses.len() <= MAX_PATH_MISSES);
    assert!(values.entries["FOUND"].0.is_some());
    assert!(values.entries["miss-0"].0.is_some());
    // The newest misses are the ones kept.
    assert!(
      values
        .entries
        .contains_key(&format!("miss-{}", 3 * MAX_PATH_MISSES - 1))
    );
    assert!(!values.entries.contains_key("miss-1"));
    assert_eq!(values.entries.len(), MAX_PATH_MISSES + 2);
  }

  /// Expired entries are dropped (their values wiped) by the
  /// sweep, not kept until the mapping is read again: fresh ones
  /// stay, and so do the remote states (metadata, the baseline of
  /// change detection). A TTL of any size is fine.
  #[test]
  fn expired_entries_are_evicted() {
    let cache = ProviderCache::default();
    let value = || Some(Zeroizing::new(String::from("secret")));
    let expired = || Fresh::now(Duration::ZERO, stamp(1));
    let forever =
      Fresh::now(Duration::from_secs(i64::MAX as u64), stamp(1));
    assert!(forever.fresh());
    cache.maps.insert(
      "old".into(),
      (
        HashMap::from([("A".into(), Zeroizing::new("v".into()))]),
        expired(),
      ),
    );
    cache.maps.insert(
      "new".into(),
      (
        HashMap::from([("A".into(), Zeroizing::new("v".into()))]),
        forever,
      ),
    );
    cache
      .values
      .insert("old".into(), path_values([("a", value(), expired())]));
    cache.values.insert(
      "mixed".into(),
      path_values([
        ("a", value(), expired()),
        ("b", value(), Fresh::now(HOUR, stamp(1))),
        ("gone", None, expired()),
        ("kept", None, Fresh::now(HOUR, stamp(1))),
      ]),
    );
    cache.listings.insert(
      "old".into(),
      (Arc::new(vec![String::from("a")]), expired()),
    );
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
    let mixed = cache.values.get("mixed").unwrap();
    let mut kept = mixed.entries.keys().collect::<Vec<_>>();
    kept.sort();
    assert_eq!(kept, ["b", "kept"]);
    assert_eq!(
      mixed
        .misses
        .iter()
        .map(|(name, _)| name)
        .collect::<Vec<_>>(),
      ["kept"]
    );
    drop(mixed);
    assert!(cache.listings.get("old").is_none());
    assert!(cache.failures.is_empty());
    assert!(cache.remote_states.get("old").is_some());
  }

  /// A mapping on `vault`, with its provider. `id` is the id of the
  /// mapping, and its path is `kv/<id>`.
  fn vault_mapping(
    vault: &MockVault,
    id: &str,
    mode: SecretMappingMode,
    cache_ttl_secs: u64,
  ) -> (SecretMappingRecord, ProviderRecord) {
    let token_path = std::env::temp_dir()
      .join(format!("cicada-{id}-{}", std::process::id()));
    std::fs::write(&token_path, "token").unwrap();
    let provider = ProviderRecord {
      id: ProviderId(format!("{id}-provider")),
      name: format!("{id}-provider"),
      kind: ProviderKind::Vault,
      serves: ProviderKind::Vault.serves().to_vec(),
      endpoint: vault.endpoint(),
      auth_endpoint: None,
      kms_id: None,
      credential_id: None,
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      credential_set: false,
      encryption_key: None,
      encryption_key_name: None,
      token_path: Some(token_path.display().to_string()),
      certificate_path: None,
      certificate_key_path: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      jwt_path: None,
      cache_ttl_secs,
      poll_interval_secs: 300,
      last_sync: None,
      archived: None,
      created_at: Default::default(),
      updated_at: Default::default(),
    };
    let mapping = SecretMappingRecord {
      id: SecretMappingId(id.into()),
      name: id.into(),
      environment: EnvironmentId(id.into()),
      environment_name: id.into(),
      provider: provider.id.clone(),
      provider_name: provider.name.clone(),
      position: 0,
      mode,
      path: format!("kv/{id}"),
      field: None,
      created_at: Default::default(),
      updated_at: Default::default(),
    };
    (mapping, provider)
  }

  /// The requests that wait for the read of a map get the error of
  /// that read, also with a `cache_ttl_secs` of 0. Without this, they
  /// read the map one after the other, and a store that hangs stops
  /// each of them for the full timeout. A subsequent request reads
  /// the map again, and gets the full remote state for the error.
  #[tokio::test]
  async fn requests_that_wait_for_a_map_get_its_error() {
    let vault = MockVault::start().await;
    let (mapping, provider) =
      vault_mapping(&vault, "no-map", SecretMappingMode::Map, 0);
    // Deleted: the metadata gives a state, and the map an error.
    vault.put(&mapping.path, json!({ "DB": "1" }));
    vault.delete_current(&mapping.path);
    let state = mapping_remote_state(&mapping, &provider).await;
    let state = state.unwrap();

    // On one thread, each request asks before the first one gets its
    // error.
    let asked = futures_util::future::join_all(
      (0..8).map(|_| name_digests(&mapping, &provider, &state)),
    )
    .await;
    assert!(asked.iter().all(Result::is_err));
    assert_eq!(vault.reads().len(), 1);

    let keys = [String::from("DB")];
    let next = selected_remote_state(&mapping, &provider, &keys);
    assert_eq!(next.await.unwrap(), state);
    assert_eq!(vault.reads().len(), 2);
    provider_cache().invalidate(&mapping.id.0);
    std::fs::remove_file(provider.token_path.unwrap()).unwrap();
  }

  /// A read of the store can start before a remote change, and Core
  /// can see the change before the read is completed. The contents
  /// from this read do not go into a cache. Without this, the next
  /// read gets them with the new remote state, and a mount keeps them
  /// until the next remote change. The digests of the names come from
  /// the new contents too.
  #[tokio::test]
  async fn a_read_from_before_a_change_is_not_cached() {
    use SecretMappingMode::{Map, Path};
    let vault = MockVault::start().await;
    let keys = [String::from("DB")];
    let mut stale = Vec::new();
    for (id, mode, held) in [
      ("late-map", Map, "data/late-map"),
      ("late-value", Path, "data/late-value/DB"),
      ("late-names", Path, "metadata/late-names?list=true"),
    ] {
      let (mapping, provider) = vault_mapping(&vault, id, mode, 3600);
      // The same records. Core reads the remote state each time.
      let polled = ProviderRecord {
        cache_ttl_secs: 0,
        ..provider.clone()
      };
      // The secrets of a Path mode mapping, and the map of a Map mode
      // mapping.
      let put = |names: &[&str], value: &str| {
        for name in names {
          let secret = format!("{}/{name}", mapping.path);
          vault.put(&secret, json!({ "value": value }));
        }
        let map = names
          .iter()
          .map(|name| (name.to_string(), json!(value)))
          .collect::<serde_json::Map<_, _>>();
        vault.put(&mapping.path, map.into());
      };
      put(&["DB"], "1");
      let state = selected_remote_state(&mapping, &polled, &keys);
      let state = state.await.unwrap();

      let held = vault.hold(&format!("/v1/kv/{held}"));
      let change = async {
        held.arrived.notified().await;
        put(&["DB", "NEW"], "2");
        mapping_remote_state(&mapping, &polled).await.unwrap();
        held.release.notify_one();
      };
      let (late, ()) = tokio::join!(
        fetch_mapping_entries(&mapping, &provider),
        change
      );
      assert_eq!(late.unwrap().len(), 1, "{id}: no NEW in it");

      let next = fetch_mapping_entries(&mapping, &provider).await;
      let next = next.unwrap();
      if next.len() != 2 || next.values().any(|v| **v != "2") {
        stale.push(format!("the next read of {id}"));
      }
      let named = selected_remote_state(&mapping, &polled, &keys);
      if named.await.unwrap() == state {
        stale.push(format!("the state of DB in {id}"));
      }
      provider_cache().invalidate(&mapping.id.0);
      std::fs::remove_file(provider.token_path.unwrap()).unwrap();
    }
    assert!(stale.is_empty(), "{stale:#?}");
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
