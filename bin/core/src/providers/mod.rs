//! External secret resolution (Vault / OpenBao, Barbican) during
//! file interpolation. The resolution unit is a secret mapping —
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
use futures_util::{TryStreamExt as _, stream::FuturesUnordered};
use mogh_error::anyhow::{Context as _, anyhow};

use crate::clients::{ProviderCredential, barbican::Barbican, vault};
use crate::encryption::decrypt_data;

/// The default `field` read from each KV secret in Vault Path mode.
pub const DEFAULT_VAULT_FIELD: &str = "value";

/// Resolve the provider's credential source: decrypt the stored
/// inline credential, or point at the `token_path` file.
async fn resolve_credential(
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
    let value: String = decrypt_data(
      &encryption_key.0,
      data,
      &provider.id.0,
    )
    .await?
    .context(
      "Secret provider credential encryption key is not initialized",
    )?;
    Ok(ProviderCredential::Inline(value))
  } else {
    let token_path = provider.token_path.clone().context(
      "Secret provider has no credential (neither an inline credential nor 'token_path' is set)",
    )?;
    Ok(ProviderCredential::File(token_path))
  }
}

/// TTL cache of mapping fetches: whole maps for Map mode
/// mappings, per-name values for Path mode ones. Path mode also
/// caches misses (None), so a file referencing a missing name
/// does not hit the store on every read.
#[derive(Default)]
pub struct ProviderCache {
  maps: DashMap<String, (HashMap<String, String>, Instant)>,
  values: DashMap<(String, String), (Option<String>, Instant)>,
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
    *self.generations.entry(mapping_id.to_string()).or_insert(0) +=
      1;
    self.maps.remove(mapping_id);
    self.values.retain(|(id, _), _| id != mapping_id);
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

/// Drop the cached values of every mapping on the provider
/// (provider-level config / credential changes, archive, purge).
pub async fn invalidate_provider_mappings(
  provider: &cicada_client::entities::secret_provider::SecretProviderId,
) {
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
) -> mogh_error::Result<HashMap<String, String>> {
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
      for name in names {
        let key = (mapping.id.0.clone(), name.clone());
        match cache.values.get(&key) {
          Some(entry) if entry.value().1.elapsed() < ttl => {
            if let Some(value) = &entry.value().0 {
              resolved.insert(name.clone(), value.clone());
            }
          }
          _ => missing.push(name.clone()),
        }
      }
      if !missing.is_empty() {
        // Names that stopped being referenced would otherwise
        // linger forever (only live keys are overwritten).
        cache.values.retain(|(id, _), (_, at)| {
          *id != mapping.id.0 || at.elapsed() < ttl
        });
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
            cache.values.insert(
              (mapping.id.0.clone(), name.clone()),
              (value.clone(), Instant::now()),
            );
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

/// The mapping's Map mode map, from cache or fetched fresh.
async fn cached_map(
  mapping: &SecretMappingRecord,
  provider: &SecretProviderRecord,
  ttl: Duration,
) -> mogh_error::Result<HashMap<String, String>> {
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
) -> mogh_error::Result<HashMap<String, String>> {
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
          format!(
            "Barbican holds no secret named '{}'",
            mapping.path
          )
        })?;
      parse_map(&payload)
    }
  }
}

/// Fetch Path mode values for the names, sharing one session /
/// client across the batch. Missing names come back as None.
async fn fetch_values(
  mapping: &SecretMappingRecord,
  provider: &SecretProviderRecord,
  names: &[String],
  credential: ProviderCredential,
) -> mogh_error::Result<Vec<(String, Option<String>)>> {
  match provider.kind {
    SecretProviderKind::Vault => {
      let vault = vault::Vault::from_provider(
        provider,
        &mapping.path,
        credential,
      )?;
      let field =
        mapping.field.as_deref().unwrap_or(DEFAULT_VAULT_FIELD);
      names
        .iter()
        .map(|name| {
          let vault = &vault;
          async move {
            let value = vault.fetch_value(name, field).await?;
            Ok((name.clone(), value))
          }
        })
        .collect::<FuturesUnordered<_>>()
        .try_collect()
        .await
    }
    SecretProviderKind::Barbican => {
      let barbican = Barbican::from_provider(provider, credential)?;
      let session = barbican.session().await?;
      names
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
        .collect::<FuturesUnordered<_>>()
        .try_collect()
        .await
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
  credential_override: Option<String>,
) -> mogh_error::Result<()> {
  let credential = match credential_override {
    Some(value) => ProviderCredential::Inline(value),
    None => resolve_credential(provider).await?,
  };
  match provider.kind {
    SecretProviderKind::Vault => {
      vault::Vault::from_provider(provider, "", credential)?
        .probe()
        .await?
    }
    SecretProviderKind::Barbican => {
      Barbican::from_provider(provider, credential)?
        .session()
        .await?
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
) -> mogh_error::Result<HashMap<String, String>> {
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
          (k, v)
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
    map.insert(key.trim().to_string(), value.trim().to_string());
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
  fn map_payloads_parse_json_and_env_lines() {
    let json = r#"{"A": "1", "B": 2, "C": {"nested": true}}"#;
    let map = parse_map(json).unwrap();
    assert_eq!(map["A"], "1");
    assert_eq!(map["B"], "2");
    assert_eq!(map["C"], r#"{"nested":true}"#);

    let env = "# comment\nA=1\n\nB = spaced value \n";
    let map = parse_map(env).unwrap();
    assert_eq!(map["A"], "1");
    assert_eq!(map["B"], "spaced value");

    assert!(parse_map("not a map").is_err());
    assert!(parse_map("").is_err());
  }
}
