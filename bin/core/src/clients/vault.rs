use std::collections::HashMap;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use cicada_client::entities::{
  key_provider::KeyProviderRecord,
  secret_provider::SecretProviderRecord,
};
use dashmap::DashMap;
use mogh_encryption::Zeroizing;
use mogh_error::anyhow::{Context as _, anyhow};
use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;
use serde_json::json;

use futures_util::{StreamExt as _, TryStreamExt as _, stream};

use crate::clients::{
  FAN_OUT, ProviderCredential, ensure_success, http_client,
};

/// The KV field holding a Vault encryption key's base64url master key.
const KEY_FIELD: &str = "key";

/// The default `field` read from each KV secret in Path mode.
pub const DEFAULT_FIELD: &str = "value";

const TOKEN_HEADER: &str = "X-Vault-Token";

/// An AppRole login token, reused across clients of the same
/// secret provider until its lease runs out (see
/// [Vault::token]).
struct CachedToken {
  token: SecretString,
  /// None for a token without a lease (never expires by itself;
  /// dropped when Vault rejects it, or on [forget_token]).
  expires_at: Option<Instant>,
}

/// Where a cached AppRole token was minted: the secret provider
/// id, the (normalized) endpoint it logged in at and the role id.
/// A token is only ever reused by a client of the same provider
/// pointing at the same Vault with the same role: after an
/// endpoint move, a client built from the old record (an
/// interpolation in flight across the update) can still log in at
/// the old endpoint and cache that token after [forget_token] ran,
/// and keyed by the provider id alone the next client of the moved
/// provider would send the old Vault's token to the new endpoint.
#[derive(Clone, PartialEq, Eq, Hash)]
struct TokenKey {
  provider: String,
  endpoint: String,
  role_id: String,
}

/// Cached AppRole tokens by [TokenKey]. Each slot is locked around
/// the login, so N concurrent cache misses of one provider mint
/// one token instead of N.
type TokenSlot = Arc<tokio::sync::Mutex<Option<CachedToken>>>;
static APPROLE_TOKENS: LazyLock<DashMap<TokenKey, TokenSlot>> =
  LazyLock::new(Default::default);

/// Drop every cached AppRole token of the secret provider (any
/// endpoint / role), so the next call logs in afresh. Call on
/// provider-level writes (the endpoint / credential may have
/// changed) and delete.
pub fn forget_token(provider_id: &str) {
  APPROLE_TOKENS.retain(|key, _| key.provider != provider_id);
}

/// When a leased token stops being reused: at 90% of its lease,
/// so a call is never attempted with a token about to expire.
fn expires_at(lease_duration_secs: u64) -> Option<Instant> {
  (lease_duration_secs > 0).then(|| {
    Instant::now()
      + Duration::from_secs(lease_duration_secs).mul_f64(0.9)
  })
}

/// Client for the HashiCorp Vault / OpenBao KV version 2 REST
/// API, used to resolve secret provider values during
/// interpolation and to store / fetch the master key of Vault
/// kind encryption keys. Authenticates with a token (from a file
/// on the Core host, or a stored inline credential), or via
/// AppRole when a role id is configured (the credential then
/// holds the secret id).
pub struct Vault {
  /// Server address, eg. `https://vault.example.com:8200`
  endpoint: String,
  /// The KV v2 secrets engine mount, eg. `secret`.
  mount: String,
  /// The location under the mount: the map secret (Map mode) or
  /// the folder names are read under (Path mode, may be empty).
  location: String,
  /// The Vault token (token auth) or the AppRole secret id (when
  /// `role_id` is set).
  credential: ProviderCredential,
  /// AppRole role id. When set, the client logs in through
  /// `auth/approle/login` instead of using a static token.
  role_id: Option<String>,
  /// The token used for calls when AppRole tokens are not shared
  /// (static token clients, and AppRole clients without a
  /// [Vault::token_cache_key]): acquired once per client.
  token: tokio::sync::OnceCell<SecretString>,
  /// The [APPROLE_TOKENS] slot this client's AppRole logins are
  /// shared through (the secret provider id). None for clients
  /// whose credential may not be the provider's stored one.
  token_cache_key: Option<String>,
}

impl Vault {
  /// `path` is the mapping's KV v2 location (empty for pure
  /// auth probes, which read no secret).
  ///
  /// AppRole logins are shared across clients of the provider (see
  /// [Vault::token]); `credential` must be the provider's stored
  /// credential, or the client must be made
  /// [Vault::without_token_reuse].
  pub fn from_provider(
    record: &SecretProviderRecord,
    path: &str,
    credential: ProviderCredential,
  ) -> mogh_error::anyhow::Result<Vault> {
    let mut vault = Vault::new(
      &record.endpoint,
      path,
      credential,
      record.credential_id.clone(),
    )?;
    vault.token_cache_key = Some(record.id.0.clone());
    Ok(vault)
  }

  /// Acquire the call token for this client alone, never through
  /// the provider's shared AppRole token: for probing a candidate
  /// credential that is not the provider's stored one.
  pub fn without_token_reuse(mut self) -> Vault {
    self.token_cache_key = None;
    self
  }

  /// For Vault kind key providers: `kv_location` is the key
  /// secret's location (stored in the encryption key's `key`
  /// column; empty for pure auth probes), and the AppRole role id
  /// (if any) is the provider's `credential_id`. The token comes
  /// from the decrypted inline credential (wrapped by a local
  /// bootstrap key), or the provider's `token_path` file.
  pub fn from_key_provider(
    provider: &KeyProviderRecord,
    kv_location: &str,
    credential: Option<crate::clients::KeyCredential>,
  ) -> mogh_error::anyhow::Result<Vault> {
    Vault::new(
      &provider.endpoint,
      kv_location,
      crate::clients::key_provider_token(provider, credential)?,
      provider.credential_id.clone(),
    )
  }

  pub fn new(
    endpoint: &str,
    kv_path: &str,
    credential: ProviderCredential,
    role_id: Option<String>,
  ) -> mogh_error::anyhow::Result<Vault> {
    // An empty path is allowed for auth-only probes, which read
    // no secret (mapping validation keeps KV accesses off such
    // clients).
    let path = kv_path.trim_matches('/');
    let (mount, location) = match path.split_once('/') {
      Some((mount, location)) => (mount, location),
      None => (path, ""),
    };
    Ok(Vault {
      endpoint: endpoint.trim_end_matches('/').to_string(),
      mount: mount.to_string(),
      location: location.to_string(),
      credential,
      role_id: role_id.filter(|role_id| !role_id.trim().is_empty()),
      token: tokio::sync::OnceCell::new(),
      token_cache_key: None,
    })
  }

  /// The KV location the client points at, as stored on Vault
  /// kind encryption key records.
  pub fn kv_location(&self) -> String {
    if self.location.is_empty() {
      self.mount.clone()
    } else {
      format!("{}/{}", self.mount, self.location)
    }
  }

  /// The KV secret at the configured location, as the Map mode
  /// name -> value map. Non-string values are kept as compact JSON.
  pub async fn fetch_map(
    &self,
  ) -> mogh_error::anyhow::Result<HashMap<String, Zeroizing<String>>>
  {
    if self.location.is_empty() {
      return Err(anyhow!(
        "Vault Map mode 'path' needs the full location of the map secret (`mount/sub/path`)"
      ));
    }
    self
      .read_kv(&self.location)
      .await?
      .with_context(|| {
        format!(
          "Vault holds no KV secret at '{}/{}'",
          self.mount, self.location
        )
      })
      .map(|data| {
        data.into_iter().map(|(k, v)| (k, json_value(v))).collect()
      })
  }

  /// The location of a Path mode name's secret under the mount,
  /// or the configured location itself with None (Map mode / key
  /// storage).
  fn value_path(&self, name: Option<&str>) -> String {
    match name {
      None => self.location.clone(),
      Some(name) if self.location.is_empty() => name.to_string(),
      Some(name) => format!("{}/{name}", self.location),
    }
  }

  /// [Vault::value_path] refusing a name that would not stay under
  /// the mapping's location, see [valid_path_mode_name]. Callers
  /// filter such names out ahead of the batch (they resolve as
  /// missing secrets). This is the last line of defense, so no
  /// name can reach the KV url unchecked.
  fn checked_value_path(
    &self,
    name: Option<&str>,
  ) -> mogh_error::anyhow::Result<String> {
    if let Some(name) = name
      && !valid_path_mode_name(name)
    {
      return Err(anyhow!(
        "Invalid Vault secret name '{name}': names must not \
        contain empty, '.' or '..' path components, '%', '?' or '#'"
      ));
    }
    Ok(self.value_path(name))
  }

  /// The Path mode value for a name: the KV secret at
  /// `location/{name}`, reading `field`. None when the secret (or
  /// the field on it) does not exist.
  pub async fn fetch_value(
    &self,
    name: &str,
    field: &str,
  ) -> mogh_error::anyhow::Result<Option<Zeroizing<String>>> {
    Ok(
      self
        .read_kv(&self.checked_value_path(Some(name))?)
        .await?
        .and_then(|mut data| data.remove(field))
        .map(json_value),
    )
  }

  /// The Path mode name enumeration: the names listed under the
  /// configured location, filtered like a request batch — a listed
  /// name Cicada would refuse to request must not be exported
  /// either.
  pub async fn path_mode_names(
    &self,
    mapping_name: &str,
  ) -> mogh_error::anyhow::Result<Vec<String>> {
    let listed = self.list_names().await?;
    Ok(split_path_names(&listed, mapping_name).0)
  }

  /// The Path mode remote state: each listed name's KV metadata
  /// (see [Vault::read_kv_metadata]), at most [FAN_OUT] reads in
  /// flight. Names whose secret disappeared between the listing
  /// and the read are left out.
  pub async fn path_states(
    &self,
    mapping_name: &str,
  ) -> mogh_error::anyhow::Result<Vec<(String, String)>> {
    let names = self.path_mode_names(mapping_name).await?;
    // Collected before streaming: a lazily mapped iterator leaves
    // the future type higher-ranked over the name borrow, which
    // the spawned callers cannot prove Send.
    let reads = names
      .iter()
      .map(|name| {
        let vault = &self;
        async move {
          let state = vault.read_kv_metadata(Some(name)).await?;
          Ok::<_, mogh_error::anyhow::Error>(
            state.map(|state| (name.clone(), state)),
          )
        }
      })
      .collect::<Vec<_>>();
    Ok(
      stream::iter(reads)
        .buffer_unordered(FAN_OUT)
        .try_collect::<Vec<_>>()
        .await?
        .into_iter()
        .flatten()
        .collect(),
    )
  }

  /// The Path mode values for a batch of names, reading `field`
  /// (default [DEFAULT_FIELD]) from each, at most [FAN_OUT] calls
  /// in flight. A name that cannot be a KV path is never sent, and
  /// comes back missing (None) like any name the store does not
  /// hold.
  pub async fn path_values(
    &self,
    names: &[String],
    field: Option<&str>,
    mapping_name: &str,
  ) -> mogh_error::anyhow::Result<
    Vec<(String, Option<Zeroizing<String>>)>,
  > {
    let field = field.unwrap_or(DEFAULT_FIELD);
    let (names, invalid) = split_path_names(names, mapping_name);
    // Collected before streaming, see [Vault::path_states].
    let reads = names
      .iter()
      .map(|name| {
        let vault = &self;
        async move {
          let value = vault.fetch_value(name, field).await?;
          Ok::<_, mogh_error::anyhow::Error>((name.clone(), value))
        }
      })
      .collect::<Vec<_>>();
    let mut values: Vec<(String, Option<Zeroizing<String>>)> =
      stream::iter(reads)
        .buffer_unordered(FAN_OUT)
        .try_collect()
        .await?;
    values.extend(invalid.into_iter().map(|name| (name, None)));
    Ok(values)
  }

  /// Store a base64url encoded master key as the KV secret at the
  /// configured location, under the `key` field.
  pub async fn store_key(
    &self,
    encoded_key: &str,
  ) -> mogh_error::anyhow::Result<()> {
    if self.location.is_empty() {
      return Err(anyhow!(
        "Vault encryption key 'path' needs the full location of the key secret (`mount/sub/path`)"
      ));
    }
    let response = self
      .send(
        reqwest::Method::POST,
        format!(
          "{}/v1/{}/data/{}",
          self.endpoint, self.mount, self.location
        ),
        Some(&json!({ "data": { KEY_FIELD: encoded_key } })),
      )
      .await?;
    ensure_success(response, "Vault store key failed").await?;
    Ok(())
  }

  /// The base64url encoded master key stored at the configured
  /// location by [Vault::store_key]. None when no secret (or no
  /// `key` field on it) exists there.
  pub async fn fetch_key(
    &self,
  ) -> mogh_error::anyhow::Result<Option<Zeroizing<String>>> {
    Ok(
      self
        .read_kv(&self.location)
        .await?
        .and_then(|mut data| data.remove(KEY_FIELD))
        .map(json_value),
    )
  }

  /// The names directly under the configured location, from a KV
  /// v2 metadata LIST (no secret data is read). Folder entries
  /// (trailing `/`) are skipped: Path mode names never nest.
  /// Empty when the location does not exist. The token needs the
  /// `list` capability on `{mount}/metadata/...`.
  pub async fn list_names(
    &self,
  ) -> mogh_error::anyhow::Result<Vec<String>> {
    let response = self
      .send(
        reqwest::Method::GET,
        format!(
          "{}/v1/{}/metadata/{}?list=true",
          self.endpoint, self.mount, self.location
        ),
        None,
      )
      .await?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
      return Ok(Vec::new());
    }
    let response =
      ensure_success(response, "Vault list KV names failed").await?;
    let res: ListKvResponse = response
      .json()
      .await
      .context("Failed to parse Vault KV list response")?;
    Ok(
      res
        .data
        .keys
        .into_iter()
        .filter(|key| !key.ends_with('/'))
        .collect(),
    )
  }

  /// The KV v2 metadata of a Path mode name's secret (or, with
  /// None, the secret at the configured location), as an opaque
  /// state string over the updated time, the current version and
  /// that version's soft-deletion / destruction state — deleting
  /// or destroying the served version changes what a data read
  /// returns without moving `updated_time`, so the state must
  /// cover it. No secret data is read. None when no secret
  /// exists there.
  pub async fn read_kv_metadata(
    &self,
    name: Option<&str>,
  ) -> mogh_error::anyhow::Result<Option<String>> {
    let response = self
      .send(
        reqwest::Method::GET,
        format!(
          "{}/v1/{}/metadata/{}",
          self.endpoint,
          self.mount,
          self.checked_value_path(name)?
        ),
        None,
      )
      .await?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
      return Ok(None);
    }
    let response =
      ensure_success(response, "Vault read KV metadata failed")
        .await?;
    let res: ReadKvMetadataResponse = response
      .json()
      .await
      .context("Failed to parse Vault KV metadata response")?;
    let meta = res.data;
    let version = meta
      .versions
      .get(&meta.current_version.to_string())
      .cloned()
      .unwrap_or_default();
    Ok(Some(format!(
      "{}@{}@{}@{}",
      meta.updated_time,
      meta.current_version,
      version.deletion_time,
      version.destroyed
    )))
  }

  /// Verify the endpoint / token without reading any secret.
  pub async fn probe(&self) -> mogh_error::anyhow::Result<()> {
    let response = self
      .send(
        reqwest::Method::GET,
        format!("{}/v1/auth/token/lookup-self", self.endpoint),
        None,
      )
      .await?;
    ensure_success(response, "Vault probe failed").await?;
    Ok(())
  }

  /// Read a KV v2 secret's data. None on 404 (no secret at path,
  /// or deleted current version).
  async fn read_kv(
    &self,
    path: &str,
  ) -> mogh_error::anyhow::Result<
    Option<HashMap<String, serde_json::Value>>,
  > {
    let response = self
      .send(
        reqwest::Method::GET,
        format!("{}/v1/{}/data/{path}", self.endpoint, self.mount),
        None,
      )
      .await?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
      return Ok(None);
    }
    let response =
      ensure_success(response, "Vault read KV secret failed").await?;
    let res: ReadKvResponse = response
      .json()
      .await
      .context("Failed to parse Vault KV response")?;
    Ok(Some(res.data.data))
  }

  /// Send an authenticated request. A 403 on a reused AppRole
  /// token (revoked, or expired ahead of its lease) drops it from
  /// the shared cache and retries once with a fresh login.
  async fn send(
    &self,
    method: reqwest::Method,
    url: String,
    body: Option<&serde_json::Value>,
  ) -> mogh_error::anyhow::Result<reqwest::Response> {
    let client = http_client("Vault")?;
    let token = self.token().await?;
    let response = dispatch(
      &client,
      method.clone(),
      &url,
      body,
      token.expose_secret(),
    )
    .await?;
    if response.status() == reqwest::StatusCode::FORBIDDEN
      && self.forget_reused_token(token.expose_secret()).await
    {
      debug!(
        "Vault rejected a reused AppRole token, logging in again"
      );
      let token = self.token().await?;
      return dispatch(
        &client,
        method,
        &url,
        body,
        token.expose_secret(),
      )
      .await;
    }
    Ok(response)
  }

  /// The shared AppRole token slot of this client's provider,
  /// endpoint and role (see [TokenKey]), when its logins are
  /// shared.
  fn token_slot(&self) -> Option<TokenSlot> {
    let key = TokenKey {
      provider: self.token_cache_key.clone()?,
      endpoint: self.endpoint.clone(),
      role_id: self.role_id.clone()?,
    };
    Some(APPROLE_TOKENS.entry(key).or_default().clone())
  }

  /// The call token. AppRole clients of a secret provider share
  /// one login (cached under the provider id, endpoint and role id
  /// until 90% of its lease has passed); other clients acquire
  /// theirs once.
  ///
  /// A client built from a provider record read just before a
  /// credential update can log in with the previous secret id
  /// after [forget_token] ran, and cache that token. It is not
  /// guarded against: the token is as valid as one minted a
  /// moment earlier (Vault does not revoke issued tokens when a
  /// secret id is rotated), and a destroyed secret id fails the
  /// login instead. Such a token only goes back to the Vault that
  /// minted it: an endpoint (or role) change puts the updated
  /// provider's clients on another slot.
  async fn token(&self) -> mogh_error::anyhow::Result<SecretString> {
    let Some(slot) = self.token_slot() else {
      return self
        .token
        .get_or_try_init(|| self.acquire_token())
        .await
        .cloned();
    };
    let mut slot = slot.lock().await;
    if let Some(cached) = slot.as_ref()
      && cached.expires_at.is_none_or(|at| Instant::now() < at)
    {
      return Ok(cached.token.clone());
    }
    let (token, lease_duration) = self.approle_login().await?;
    *slot = Some(CachedToken {
      token: token.clone(),
      expires_at: expires_at(lease_duration),
    });
    Ok(token)
  }

  /// Drop `token` from the shared slot if it is the token cached
  /// there (a newer one, logged in meanwhile by another client, is
  /// kept). False when this client does not share tokens: nothing
  /// to retry with.
  async fn forget_reused_token(&self, token: &str) -> bool {
    let Some(slot) = self.token_slot() else {
      return false;
    };
    let mut slot = slot.lock().await;
    if slot
      .as_ref()
      .is_some_and(|cached| cached.token.expose_secret() == token)
    {
      *slot = None;
    }
    true
  }

  /// Acquire a call token for this client alone: an AppRole login
  /// when `role_id` is set (the credential holds the secret id),
  /// otherwise the credential itself.
  async fn acquire_token(
    &self,
  ) -> mogh_error::anyhow::Result<SecretString> {
    if self.role_id.is_none() {
      return self
        .credential
        .value()
        .await
        .context("Failed to read Vault token");
    }
    Ok(self.approle_login().await?.0)
  }

  /// Log in through `auth/approle/login`: the client token and its
  /// lease duration in seconds (0 when it has none).
  async fn approle_login(
    &self,
  ) -> mogh_error::anyhow::Result<(SecretString, u64)> {
    let role_id = self
      .role_id
      .as_ref()
      .context("Vault AppRole login needs a role id")?;
    let secret_id = self
      .credential
      .value()
      .await
      .context("Failed to read Vault AppRole secret id")?;
    let response = http_client("Vault")?
      .post(format!("{}/v1/auth/approle/login", self.endpoint))
      .json(&json!({
        "role_id": role_id,
        "secret_id": secret_id.expose_secret(),
      }))
      .send()
      .await
      .context("Failed to reach Vault endpoint")?;
    let response =
      ensure_success(response, "Vault AppRole login failed").await?;
    let res: ApproleLoginResponse = response
      .json()
      .await
      .context("Failed to parse Vault AppRole login response")?;
    Ok((res.auth.client_token, res.auth.lease_duration))
  }
}

/// Whether a Path mode secret name may be interpolated into a KV
/// path under the mapping's location.
///
/// The name comes from a file's placeholder (any client that can
/// write an interpolated file picks it), and it is pasted into the
/// KV url. It must not be able to walk out of the location the
/// mapping scopes the environment to (`..`).
/// `url` resolves dot segments before the request leaves the
/// process (and Vault's Go mux cleans the path anyway), so
/// `${../team-b/db-password}` would read another team's mapping.
/// Percent-encoding is not a fix for the same reason, hence '%'
/// is refused outright, along with the '?' / '#' that would end
/// the path and start a query / fragment.
///
/// Every '/'-separated component must be non-empty and be neither
/// "." nor ".." — nesting itself is fine (`ok/sub` is a legitimate
/// KV path), Path mode simply never *enumerates* nested names
/// (see [Vault::list_names]).
/// Split a Path mode batch into the names a mapping may be asked
/// for and the ones it may not (see [valid_path_mode_name]). A
/// name is interpolated into the KV path, so
/// `${../team-b/db-password}` would otherwise read outside the
/// location the mapping scopes the environment to.
///
/// An invalid name never reaches the store and resolves as a
/// missing secret (the interpolation missing behaviors apply), so
/// a mistyped placeholder behaves the same as a name the store
/// does not hold. One warning per batch names them all.
/// `mapping_name` names the secret mapping in it.
///
/// Barbican Path mode needs none of this, since the name travels
/// as a query parameter and is exact-matched client-side.
fn split_path_names(
  names: &[String],
  mapping_name: &str,
) -> (Vec<String>, Vec<String>) {
  let (valid, invalid): (Vec<_>, Vec<_>) = names
    .iter()
    .cloned()
    .partition(|name| valid_path_mode_name(name));
  if !invalid.is_empty() {
    warn!(
      "Secret mapping '{mapping_name}' | {} secret name(s) are not \
      valid Vault KV names and were not requested (treated as \
      missing): {}",
      invalid.len(),
      invalid.join(", ")
    );
  }
  (valid, invalid)
}

pub fn valid_path_mode_name(name: &str) -> bool {
  !name.is_empty()
    && !name.contains(['%', '?', '#'])
    && name
      .split('/')
      .all(|part| !part.is_empty() && part != "." && part != "..")
}

async fn dispatch(
  client: &reqwest::Client,
  method: reqwest::Method,
  url: &str,
  body: Option<&serde_json::Value>,
  token: &str,
) -> mogh_error::anyhow::Result<reqwest::Response> {
  let mut request =
    client.request(method, url).header(TOKEN_HEADER, token);
  if let Some(body) = body {
    request = request.json(body);
  }
  request
    .send()
    .await
    .context("Failed to reach Vault endpoint")
}

/// KV values are strings in practice; anything else is kept as
/// its compact JSON representation. Wiped on drop: these are the
/// secret values.
fn json_value(value: serde_json::Value) -> Zeroizing<String> {
  Zeroizing::new(match value {
    serde_json::Value::String(s) => s,
    value => value.to_string(),
  })
}

#[derive(Deserialize)]
struct ApproleLoginResponse {
  auth: ApproleLoginAuth,
}

#[derive(Deserialize)]
struct ApproleLoginAuth {
  client_token: SecretString,
  /// Seconds the token is valid for; 0 when it has no lease.
  #[serde(default)]
  lease_duration: u64,
}

#[derive(Deserialize)]
struct ReadKvResponse {
  data: ReadKvData,
}

#[derive(Deserialize)]
struct ListKvResponse {
  data: ListKvData,
}

#[derive(Deserialize)]
struct ListKvData {
  #[serde(default)]
  keys: Vec<String>,
}

#[derive(Deserialize)]
struct ReadKvMetadataResponse {
  data: ReadKvMetadata,
}

#[derive(Deserialize)]
struct ReadKvMetadata {
  #[serde(default)]
  updated_time: String,
  #[serde(default)]
  current_version: u64,
  /// Per version metadata, keyed by version number.
  #[serde(default)]
  versions: HashMap<String, KvVersionMetadata>,
}

#[derive(Deserialize, Default, Clone)]
struct KvVersionMetadata {
  #[serde(default)]
  deletion_time: String,
  #[serde(default)]
  destroyed: bool,
}

#[derive(Deserialize)]
struct ReadKvData {
  #[serde(default)]
  data: HashMap<String, serde_json::Value>,
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn value_paths_mirror_data_reads() {
    let vault = |location: &str| Vault {
      endpoint: String::new(),
      mount: "secret".into(),
      location: location.into(),
      credential: ProviderCredential::Inline("token".into()),
      role_id: None,
      token: Default::default(),
      token_cache_key: None,
    };
    // Map mode / key storage: the configured location itself.
    assert_eq!(vault("sub/path").value_path(None), "sub/path");
    // Path mode: names under the location, or directly under the
    // mount when the location is empty.
    assert_eq!(vault("sub").value_path(Some("NAME")), "sub/NAME");
    assert_eq!(vault("").value_path(Some("NAME")), "NAME");
    // A name that would escape the location never becomes a path.
    assert!(vault("sub").checked_value_path(Some("../x")).is_err());
    assert_eq!(
      vault("sub").checked_value_path(Some("ok/sub")).unwrap(),
      "sub/ok/sub"
    );
    // Map mode / key storage passes no name at all.
    assert_eq!(
      vault("sub/path").checked_value_path(None).unwrap(),
      "sub/path"
    );
  }

  #[test]
  fn path_mode_names_stay_under_the_location() {
    // Plain names and legitimate nesting.
    assert!(valid_path_mode_name("ok"));
    assert!(valid_path_mode_name("ok/sub"));
    assert!(valid_path_mode_name("db-password"));
    // Traversal, in every shape it could take.
    assert!(!valid_path_mode_name("../x"));
    assert!(!valid_path_mode_name("a/../b"));
    assert!(!valid_path_mode_name(".."));
    assert!(!valid_path_mode_name("a/./b"));
    assert!(!valid_path_mode_name("a//b"));
    assert!(!valid_path_mode_name("/a"));
    assert!(!valid_path_mode_name("a/"));
    assert!(!valid_path_mode_name(""));
    // Percent-encoding is not a way around it (Vault's mux cleans
    // the decoded path), and no name may open a query / fragment.
    assert!(!valid_path_mode_name("%2e%2e"));
    assert!(!valid_path_mode_name("a?list=true"));
    assert!(!valid_path_mode_name("a#b"));
  }

  /// Names that escape the location are split off a Path mode
  /// batch (never requested, resolved as missing).
  #[test]
  fn path_mode_batches_split_off_invalid_names() {
    let names = [
      "ok",
      "ok/sub",
      "../team-b/db-password",
      "a//b",
      "a/./b",
      "%2e%2e",
    ]
    .map(String::from);
    let (valid, invalid) = split_path_names(&names, "vault-prod");
    assert_eq!(valid, vec!["ok", "ok/sub"]);
    assert_eq!(
      invalid,
      vec!["../team-b/db-password", "a//b", "a/./b", "%2e%2e"]
    );
  }

  #[test]
  fn leased_tokens_expire_early_and_unleased_never() {
    assert!(expires_at(0).is_none());
    let at = expires_at(100).unwrap();
    let left = at.saturating_duration_since(Instant::now());
    assert!(left <= Duration::from_secs(90), "{left:?}");
    assert!(left > Duration::from_secs(85), "{left:?}");
  }

  #[tokio::test]
  async fn token_reuse_is_per_provider_and_forgettable() {
    let vault = |key: Option<&str>, role_id: Option<&str>| Vault {
      endpoint: String::new(),
      mount: "secret".into(),
      location: String::new(),
      credential: ProviderCredential::Inline("secret-id".into()),
      role_id: role_id.map(str::to_string),
      token: Default::default(),
      token_cache_key: key.map(str::to_string),
    };
    // Static token clients and clients without a cache key never
    // share.
    assert!(vault(Some("p"), None).token_slot().is_none());
    assert!(vault(None, Some("r")).token_slot().is_none());
    assert!(!vault(None, Some("r")).forget_reused_token("t").await);
    let shared = vault(Some("test-provider"), Some("r"));
    let slot = shared.token_slot().unwrap();
    *slot.lock().await = Some(CachedToken {
      token: SecretString::from(String::from("t")),
      expires_at: None,
    });
    // Another client of the provider sees the token; a rejected
    // stale token leaves a newer one in place, a rejected current
    // one is dropped for a fresh login.
    let other = vault(Some("test-provider"), Some("r"));
    assert_eq!(other.token().await.unwrap().expose_secret(), "t");
    assert!(other.forget_reused_token("stale").await);
    assert_eq!(
      slot.lock().await.as_ref().unwrap().token.expose_secret(),
      "t"
    );
    assert!(other.forget_reused_token("t").await);
    assert!(slot.lock().await.is_none());
    // Provider writes drop the slot itself.
    forget_token("test-provider");
    assert!(
      !APPROLE_TOKENS
        .iter()
        .any(|e| e.key().provider == "test-provider")
    );
  }

  /// A token is bound to where it was minted: a client of the same
  /// provider at another endpoint (the provider moved, while a
  /// client built from the old record kept logging in at the old
  /// one) or with another role id never gets it, and a provider
  /// write drops the tokens of every endpoint.
  #[tokio::test]
  async fn token_reuse_is_bound_to_endpoint_and_role() {
    let vault = |endpoint: &str, role_id: &str| {
      Vault::new(
        endpoint,
        "secret",
        ProviderCredential::Inline("secret-id".into()),
        Some(role_id.to_string()),
      )
      .map(|mut vault| {
        vault.token_cache_key = Some(String::from("moved-provider"));
        vault
      })
      .unwrap()
    };
    let old = vault("https://old.example", "r");
    *old.token_slot().unwrap().lock().await = Some(CachedToken {
      token: SecretString::from(String::from("old-token")),
      expires_at: None,
    });
    // Same endpoint (normalized) and role: shared.
    let same = vault("https://old.example/", "r");
    assert_eq!(
      same.token().await.unwrap().expose_secret(),
      "old-token"
    );
    // The moved provider's client has its own, empty slot: it
    // would log in at its own endpoint, never reuse the old token.
    for other in [
      vault("https://new.example", "r"),
      vault("https://old.example", "r2"),
    ] {
      assert!(other.token_slot().unwrap().lock().await.is_none());
    }
    forget_token("moved-provider");
    assert!(
      !APPROLE_TOKENS
        .iter()
        .any(|e| e.key().provider == "moved-provider")
    );
  }
}
