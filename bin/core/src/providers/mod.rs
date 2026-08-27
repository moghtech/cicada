//! External secret providers (Vault / OpenBao, Barbican) resolved
//! during file interpolation, with a TTL memory cache per provider.

use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use cicada_client::entities::secret_provider::{
  SecretProviderKind, SecretProviderMode, SecretProviderRecord,
};
use dashmap::DashMap;
use futures_util::{TryStreamExt as _, stream::FuturesUnordered};
use mogh_error::anyhow::{Context as _, anyhow};

use crate::encryption::barbican::Barbican;

pub mod vault;

/// The default `field` read from each KV secret in Vault Path mode.
pub const DEFAULT_VAULT_FIELD: &str = "value";

/// TTL cache of provider fetches: whole maps for Map mode
/// providers, per-name values for Path mode ones. Path mode also
/// caches misses (None), so a file referencing a missing name
/// does not hit the provider on every read.
#[derive(Default)]
pub struct ProviderCache {
  maps: DashMap<String, (HashMap<String, String>, Instant)>,
  values: DashMap<(String, String), (Option<String>, Instant)>,
}

impl ProviderCache {
  /// Drop everything cached for the provider — call on provider
  /// update / delete / restore so config changes apply immediately.
  pub fn invalidate(&self, provider_id: &str) {
    self.maps.remove(provider_id);
    self.values.retain(|(id, _), _| id != provider_id);
  }
}

pub fn provider_cache() -> &'static ProviderCache {
  static PROVIDER_CACHE: OnceLock<ProviderCache> = OnceLock::new();
  PROVIDER_CACHE.get_or_init(Default::default)
}

/// Resolve the captured names against the provider, returning the
/// subset of names it holds. A missing name is simply absent from
/// the result (the interpolation missing behaviors apply); a
/// transport / auth failure is an error.
pub async fn resolve_provider_names(
  provider: &SecretProviderRecord,
  names: &[String],
) -> mogh_error::Result<HashMap<String, String>> {
  let ttl = Duration::from_secs(provider.cache_ttl_secs);
  match provider.mode {
    SecretProviderMode::Map => {
      let map = cached_map(provider, ttl).await?;
      Ok(
        names
          .iter()
          .filter_map(|name| {
            map.get(name).map(|value| (name.clone(), value.clone()))
          })
          .collect(),
      )
    }
    SecretProviderMode::Path => {
      let cache = provider_cache();
      let mut resolved = HashMap::new();
      let mut missing = Vec::new();
      for name in names {
        let key = (provider.id.0.clone(), name.clone());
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
        for (name, value) in fetch_values(provider, &missing).await? {
          cache.values.insert(
            (provider.id.0.clone(), name.clone()),
            (value.clone(), Instant::now()),
          );
          if let Some(value) = value {
            resolved.insert(name, value);
          }
        }
      }
      Ok(resolved)
    }
  }
}

/// The provider's Map mode map, from cache or fetched fresh.
async fn cached_map(
  provider: &SecretProviderRecord,
  ttl: Duration,
) -> mogh_error::Result<HashMap<String, String>> {
  let cache = provider_cache();
  if let Some(entry) = cache.maps.get(&provider.id.0)
    && entry.value().1.elapsed() < ttl
  {
    return Ok(entry.value().0.clone());
  }
  let map = fetch_map(provider).await?;
  cache
    .maps
    .insert(provider.id.0.clone(), (map.clone(), Instant::now()));
  Ok(map)
}

/// Fetch the Map mode map from the remote store, bypassing the
/// cache.
pub async fn fetch_map(
  provider: &SecretProviderRecord,
) -> mogh_error::Result<HashMap<String, String>> {
  match provider.kind {
    SecretProviderKind::Vault => {
      Ok(vault::Vault::from_provider(provider)?.fetch_map().await?)
    }
    SecretProviderKind::Barbican => {
      let barbican = Barbican::from_provider(provider)?;
      let session = barbican.session().await?;
      let payload = session
        .fetch_secret_by_name(&provider.path)
        .await?
        .with_context(|| {
          format!(
            "Barbican holds no secret named '{}'",
            provider.path
          )
        })?;
      parse_map(&payload)
    }
  }
}

/// Fetch Path mode values for the names, sharing one session /
/// client across the batch. Missing names come back as None.
async fn fetch_values(
  provider: &SecretProviderRecord,
  names: &[String],
) -> mogh_error::Result<Vec<(String, Option<String>)>> {
  match provider.kind {
    SecretProviderKind::Vault => {
      let vault = vault::Vault::from_provider(provider)?;
      let field =
        provider.field.as_deref().unwrap_or(DEFAULT_VAULT_FIELD);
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
      let barbican = Barbican::from_provider(provider)?;
      let session = barbican.session().await?;
      names
        .iter()
        .map(|name| {
          let session = &session;
          let secret_name = format!("{}{name}", provider.path);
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

/// Verify the provider against its remote store, bypassing the
/// cache: Map mode fetches the map and returns its names, Path
/// mode verifies authentication. Used at provider create and by
/// TestSecretProvider.
pub async fn test_provider(
  provider: &SecretProviderRecord,
) -> mogh_error::Result<Vec<String>> {
  match provider.mode {
    SecretProviderMode::Map => {
      let mut names =
        fetch_map(provider).await?.into_keys().collect::<Vec<_>>();
      names.sort();
      Ok(names)
    }
    SecretProviderMode::Path => {
      match provider.kind {
        SecretProviderKind::Vault => {
          vault::Vault::from_provider(provider)?.probe().await?
        }
        SecretProviderKind::Barbican => {
          Barbican::from_provider(provider)?
            .session()
            .await?
            .probe()
            .await?
        }
      }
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
