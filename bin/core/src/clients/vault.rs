use std::collections::HashMap;
use std::time::Duration;

use cicada_client::entities::{
  key_provider::KeyProviderRecord,
  secret_provider::SecretProviderRecord,
};
use mogh_encryption::Zeroizing;
use mogh_error::anyhow::{Context as _, anyhow};
use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;
use serde_json::json;

use futures_util::{StreamExt as _, TryStreamExt as _, stream};

use crate::clients::{
  CachedToken, FAN_OUT, PAYLOAD_CAP, ProviderCredential,
  SMALL_ANSWER_CAP, TokenCache, ensure_success, found_json,
  http_client, send_json, send_request, url_with_segments,
};

/// The KV field holding a Vault encryption key's base64url master key.
const KEY_FIELD: &str = "key";

/// What a Vault encryption key's location holds, see
/// [Vault::fetch_key_location].
pub enum KeyLocation {
  /// No readable secret: none was ever written, or its current
  /// version is deleted or destroyed.
  Empty,
  /// A secret without a `key` field: not a Cicada key.
  Foreign,
  /// The base64url encoded master key in the secret's `key` field.
  Key(Zeroizing<String>),
}

/// The default `field` read from each KV secret in Path mode.
pub const DEFAULT_FIELD: &str = "value";

const TOKEN_HEADER: &str = "X-Vault-Token";

/// The remote named in transport errors (see [send_request]).
const VAULT: &str = "Vault endpoint";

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

/// AppRole login tokens, reused across clients of the same secret
/// provider, endpoint and role ([TokenKey]) until 90% of their
/// lease (see [Vault::token]); one without a lease until Vault
/// rejects it, or [forget_token].
static APPROLE_TOKENS: TokenCache<TokenKey> = TokenCache::new();

/// Drop every cached AppRole token of the secret provider (any
/// endpoint / role), so the next call logs in afresh. Call on
/// provider-level writes (the endpoint / credential may have
/// changed) and delete.
pub fn forget_token(provider_id: &str) {
  APPROLE_TOKENS.retain(|key| key.provider != provider_id);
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
      .read_kv(None)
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

  /// The KV v2 url (`section`: `data` / `metadata`) of a Path mode
  /// name's secret under the location, or of the configured
  /// location itself with None (Map mode / key storage). The mount
  /// and location are the provider's / mapping's config, as
  /// configured. A name comes from a template (or a listing), so it
  /// must stay under the location: [valid_path_mode_name] refuses
  /// one that would not, and each of its components is appended as
  /// one percent-encoded path segment ([url_with_segments]), so the
  /// url parser cannot re-interpret any of it either. Callers filter
  /// invalid names out ahead of the batch (they resolve as missing
  /// secrets); this is the last line of defense, so no name can
  /// reach the KV url unchecked.
  fn kv_url(
    &self,
    section: &str,
    name: Option<&str>,
  ) -> mogh_error::anyhow::Result<reqwest::Url> {
    let location = format!(
      "{}/v1/{}/{section}/{}",
      self.endpoint, self.mount, self.location
    );
    let Some(name) = name else {
      return reqwest::Url::parse(&location)
        .context("Invalid Vault endpoint url");
    };
    if !valid_path_mode_name(name) {
      return Err(anyhow!(
        "Invalid Vault secret name {name:?}: names must not \
        contain empty, '.' or '..' path components, '%', '?', '#', \
        '\\' or control characters"
      ));
    }
    url_with_segments(&location, name.split('/'))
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
        .read_kv(Some(name))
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
  /// configured location, under the `key` field, only if no secret
  /// exists there (KV v2 check-and-set `cas: 0`). False when Vault
  /// refuses the write (400): the location is taken, by a create
  /// that won a race or a secret whose current version is deleted
  /// or destroyed. Nothing is ever written over.
  pub async fn store_key(
    &self,
    encoded_key: &str,
  ) -> mogh_error::anyhow::Result<bool> {
    if self.location.is_empty() {
      return Err(anyhow!(
        "Vault encryption key 'path' needs the full location of the key secret (`mount/sub/path`)"
      ));
    }
    let response = self
      .send(
        reqwest::Method::POST,
        self.kv_url("data", None)?,
        Some(&json!({
          "options": { "cas": 0 },
          "data": { KEY_FIELD: encoded_key },
        })),
      )
      .await?;
    if response.status() == reqwest::StatusCode::BAD_REQUEST {
      return Ok(false);
    }
    ensure_success(response, "Vault store key failed").await?;
    Ok(true)
  }

  /// The base64url encoded master key stored at the configured
  /// location by [Vault::store_key]. None when no secret (or no
  /// `key` field on it) exists there.
  pub async fn fetch_key(
    &self,
  ) -> mogh_error::anyhow::Result<Option<Zeroizing<String>>> {
    Ok(match self.fetch_key_location().await? {
      KeyLocation::Key(key) => Some(key),
      KeyLocation::Empty | KeyLocation::Foreign => None,
    })
  }

  /// What the configured location holds: [Vault::fetch_key],
  /// telling a secret without a `key` field (never a Cicada key)
  /// from no secret at all.
  pub async fn fetch_key_location(
    &self,
  ) -> mogh_error::anyhow::Result<KeyLocation> {
    Ok(match self.read_kv(None).await? {
      None => KeyLocation::Empty,
      Some(mut data) => match data.remove(KEY_FIELD) {
        Some(key) => KeyLocation::Key(json_value(key)),
        None => KeyLocation::Foreign,
      },
    })
  }

  /// The names directly under the configured location, from a KV
  /// v2 metadata LIST (no secret data is read). Folder entries
  /// (trailing `/`) are skipped: Path mode names never nest.
  /// Empty when the location does not exist. The token needs the
  /// `list` capability on `{mount}/metadata/...`.
  pub async fn list_names(
    &self,
  ) -> mogh_error::anyhow::Result<Vec<String>> {
    let mut url = self.kv_url("metadata", None)?;
    url.set_query(Some("list=true"));
    let response = self.send(reqwest::Method::GET, url, None).await?;
    let Some(res) = found_json::<ListKvResponse>(
      response,
      "Vault list KV names failed",
      "Failed to parse Vault KV list response",
      PAYLOAD_CAP,
    )
    .await?
    else {
      return Ok(Vec::new());
    };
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
        self.kv_url("metadata", name)?,
        None,
      )
      .await?;
    let Some(res) = found_json::<ReadKvMetadataResponse>(
      response,
      "Vault read KV metadata failed",
      "Failed to parse Vault KV metadata response",
      PAYLOAD_CAP,
    )
    .await?
    else {
      return Ok(None);
    };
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
    let url = reqwest::Url::parse(&format!(
      "{}/v1/auth/token/lookup-self",
      self.endpoint
    ))
    .context("Invalid Vault endpoint url")?;
    let response = self.send(reqwest::Method::GET, url, None).await?;
    ensure_success(response, "Vault probe failed").await?;
    Ok(())
  }

  /// Read the data of a Path mode name's KV v2 secret, or of the
  /// one at the configured location with None (see
  /// [Vault::kv_url]). None on 404 (no secret there, or deleted
  /// current version).
  async fn read_kv(
    &self,
    name: Option<&str>,
  ) -> mogh_error::anyhow::Result<
    Option<HashMap<String, serde_json::Value>>,
  > {
    let response = self
      .send(reqwest::Method::GET, self.kv_url("data", name)?, None)
      .await?;
    Ok(
      found_json::<ReadKvResponse>(
        response,
        "Vault read KV secret failed",
        "Failed to parse Vault KV response",
        PAYLOAD_CAP,
      )
      .await?
      .map(|res| res.data.data),
    )
  }

  /// Send an authenticated request. A 403 on a reused AppRole
  /// token (revoked, or expired ahead of its lease) drops it from
  /// the shared cache and retries once with a fresh login.
  async fn send(
    &self,
    method: reqwest::Method,
    url: reqwest::Url,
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
  fn token_key(&self) -> Option<TokenKey> {
    Some(TokenKey {
      provider: self.token_cache_key.clone()?,
      endpoint: self.endpoint.clone(),
      role_id: self.role_id.clone()?,
    })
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
    let Some(key) = self.token_key() else {
      return self
        .token
        .get_or_try_init(|| self.acquire_token())
        .await
        .cloned();
    };
    APPROLE_TOKENS
      .get_or_mint(&key, || async {
        let (token, lease_duration) = self.approle_login().await?;
        Ok(CachedToken::leased(
          token,
          Duration::from_secs(lease_duration),
        ))
      })
      .await
  }

  /// Drop `token` from the shared slot if it is the token cached
  /// there (a newer one, logged in meanwhile by another client, is
  /// kept). False when this client does not share tokens: nothing
  /// to retry with.
  async fn forget_reused_token(&self, token: &str) -> bool {
    let Some(key) = self.token_key() else {
      return false;
    };
    APPROLE_TOKENS.drop_token(&key, token).await;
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
    let res: ApproleLoginResponse = send_json(
      http_client("Vault")?
        .post(format!("{}/v1/auth/approle/login", self.endpoint))
        .json(&json!({
          "role_id": role_id,
          "secret_id": secret_id.expose_secret(),
        })),
      VAULT,
      "Vault AppRole login failed",
      "Failed to parse Vault AppRole login response",
      SMALL_ANSWER_CAP,
    )
    .await?;
    Ok((res.auth.client_token, res.auth.lease_duration))
  }
}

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
    // Debug-quoted: a name may carry control characters, which
    // must not reach the log as they are.
    warn!(
      "Secret mapping '{mapping_name}' | {} secret name(s) are not \
      valid Vault KV names and were not requested (treated as \
      missing): {:?}",
      invalid.len(),
      invalid
    );
  }
  (valid, invalid)
}

/// Whether a Path mode secret name may be interpolated into a KV
/// path under the mapping's location.
///
/// The name comes from a file's placeholder (any client that can
/// write an interpolated file picks it), and it goes into the KV
/// url. It must not be able to walk out of the location the
/// mapping scopes the environment to (`..`).
/// `url` resolves dot segments before the request leaves the
/// process (and Vault's Go mux cleans the path anyway), so
/// `${../team-b/db-password}` would read another team's mapping.
/// The url parser also reads '\' as '/' and drops TAB / LF / CR
/// before it resolves them (`..\team-b\db-password`,
/// `.<TAB>./team-b/db-password`), so '\' and control characters
/// are refused. Percent-encoding is not a fix for the same reason
/// (`%2e%2e` is a dot segment to the url parser), hence '%' is
/// refused outright, along with the '?' / '#' that would end the
/// path and start a query / fragment. ([Vault::kv_url] encodes
/// each component on top, so the url parser has nothing left to
/// re-interpret but a dot segment.)
///
/// Every '/'-separated component must be non-empty and be neither
/// "." nor ".." — nesting itself is fine (`ok/sub` is a legitimate
/// KV path), Path mode simply never *enumerates* nested names
/// (see [Vault::list_names]).
pub fn valid_path_mode_name(name: &str) -> bool {
  !name.is_empty()
    && !name.contains(['%', '?', '#', '\\'])
    && !name.chars().any(char::is_control)
    && name
      .split('/')
      .all(|part| !part.is_empty() && part != "." && part != "..")
}

async fn dispatch(
  client: &reqwest::Client,
  method: reqwest::Method,
  url: &reqwest::Url,
  body: Option<&serde_json::Value>,
  token: &str,
) -> mogh_error::anyhow::Result<reqwest::Response> {
  let mut request = client
    .request(method, url.clone())
    .header(TOKEN_HEADER, token);
  if let Some(body) = body {
    request = request.json(body);
  }
  send_request(request, VAULT).await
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

  fn test_vault(location: &str) -> Vault {
    Vault {
      endpoint: String::from("https://vault.example.com:8200"),
      mount: "secret".into(),
      location: location.into(),
      credential: ProviderCredential::Inline("token".into()),
      role_id: None,
      token: Default::default(),
      token_cache_key: None,
    }
  }

  #[test]
  fn kv_urls_mirror_data_reads() {
    let path = |location: &str, section: &str, name: Option<&str>| {
      test_vault(location)
        .kv_url(section, name)
        .map(|url| url.path().to_string())
    };
    // Map mode / key storage: the configured location itself.
    assert_eq!(
      path("sub/path", "data", None).unwrap(),
      "/v1/secret/data/sub/path"
    );
    assert_eq!(
      path("sub/path", "metadata", None).unwrap(),
      "/v1/secret/metadata/sub/path"
    );
    // Path mode: names under the location, or directly under the
    // mount when the location is empty.
    assert_eq!(
      path("sub", "data", Some("NAME")).unwrap(),
      "/v1/secret/data/sub/NAME"
    );
    assert_eq!(
      path("", "data", Some("NAME")).unwrap(),
      "/v1/secret/data/NAME"
    );
    assert_eq!(
      path("sub", "metadata", Some("ok/sub")).unwrap(),
      "/v1/secret/metadata/sub/ok/sub"
    );
    // The mount root, listed for an empty location.
    assert_eq!(
      path("", "metadata", None).unwrap(),
      "/v1/secret/metadata/"
    );
    // A name that would escape the location never becomes a url.
    assert!(path("sub", "data", Some("../x")).is_err());
  }

  /// Whatever a name holds, the url it is read at stays under the
  /// mapping's location: refused, or one more path below it.
  #[test]
  fn kv_urls_stay_under_the_location() {
    let vault = test_vault("team-a");
    for name in [
      "ok",
      "ok/sub",
      "db password",
      "pässword",
      "...",
      "..\\team-b\\db-password",
      "a\\..\\..\\b",
      "..\\..\\..\\kv2\\data\\x",
      ".\t./team-b/db-password",
      ".\n./x",
      ".\r./x",
      "x/..\u{1}",
      "x/.. ",
      "%2e%2e/x",
      "a?list=true",
      "a#b",
      "../team-b/db-password",
    ] {
      for section in ["data", "metadata"] {
        let Ok(url) = vault.kv_url(section, Some(name)) else {
          assert!(!valid_path_mode_name(name), "{name:?}");
          continue;
        };
        let prefix = format!("/v1/secret/{section}/team-a/");
        assert!(
          url.path().starts_with(&prefix)
            && url.path().len() > prefix.len(),
          "{name:?} -> {url}"
        );
        assert_eq!(url.query(), None, "{name:?} -> {url}");
        assert_eq!(url.fragment(), None, "{name:?} -> {url}");
      }
    }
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

  /// The url parser reads `\` as `/` and drops TAB / LF / CR (and
  /// trims C0 controls off the url's ends) before it resolves dot
  /// segments: names carrying them walk out of the location too.
  #[test]
  fn path_mode_names_refuse_backslashes_and_controls() {
    for name in [
      "..\\team-b\\db-password",
      "a\\..\\..\\b",
      "..\\..\\..\\kv2\\data\\x",
      ".\t./team-b/db-password",
      ".\n./x",
      ".\r./x",
      "ok/.\r\n./x",
      "x/..\u{1}",
      "a\u{7f}b",
      "a\u{85}b",
    ] {
      assert!(!valid_path_mode_name(name), "{name:?}");
    }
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

  /// A redirect within the endpoint's origin (same scheme, host and
  /// port) is followed, the token along, a few hops at most.
  #[tokio::test]
  async fn same_origin_redirects_are_followed() {
    use crate::db::tests::cicada_mock::MockCore;
    let vault_mock = MockCore::start().await;
    vault_mock.script_with_headers(
      "/v1/secret/data/team-a/x",
      axum::http::StatusCode::TEMPORARY_REDIRECT,
      &[(
        "location",
        &format!(
          "{}/v1/secret/data/team-a/moved",
          vault_mock.endpoint()
        ),
      )],
      "",
    );
    vault_mock.script(
      "/v1/secret/data/team-a/moved",
      axum::http::StatusCode::OK,
      r#"{"data": {"data": {"value": "followed"}}}"#,
    );
    let vault = Vault::new(
      &vault_mock.endpoint(),
      "secret/team-a",
      ProviderCredential::Inline("hvs.token".into()),
      None,
    )
    .unwrap();
    let value = vault.fetch_value("x", DEFAULT_FIELD).await.unwrap();
    assert_eq!(
      value.as_deref().map(String::as_str),
      Some("followed")
    );
    let followed = vault_mock.seen_at("/v1/secret/data/team-a/moved");
    assert_eq!(followed.len(), 1);
    assert_eq!(
      followed[0].header("x-vault-token"),
      Some("hvs.token")
    );

    // A loop stops after MAX_REDIRECTS hops.
    use crate::clients::MAX_REDIRECTS;
    for _ in 0..=MAX_REDIRECTS {
      vault_mock.script_redirect(
        "/v1/secret/data/team-a/loop",
        &format!(
          "{}/v1/secret/data/team-a/loop",
          vault_mock.endpoint()
        ),
      );
    }
    let error = format!(
      "{:#}",
      vault.fetch_value("loop", DEFAULT_FIELD).await.unwrap_err()
    );
    assert!(error.contains("redirect"), "{error}");
    assert_eq!(
      vault_mock.seen_at("/v1/secret/data/team-a/loop").len(),
      MAX_REDIRECTS + 1
    );
  }

  /// A redirect to another origin is never followed: reqwest
  /// carries a custom header such as the Vault token to any host
  /// (and re-sends a 307 POST body, the AppRole secret id), so the
  /// target must see nothing, and the error asks for the endpoint's
  /// final address.
  #[tokio::test]
  async fn cross_origin_redirects_are_refused_and_never_followed() {
    use crate::db::tests::cicada_mock::MockCore;
    let vault_mock = MockCore::start().await;
    let target = MockCore::start().await;
    let to = |path: &str| format!("{}{path}", target.endpoint());

    vault_mock.script_redirect(
      "/v1/secret/data/team-a/x",
      &to("/v1/secret/data/team-a/x"),
    );
    let vault = Vault::new(
      &vault_mock.endpoint(),
      "secret/team-a",
      ProviderCredential::Inline("hvs.token".into()),
      None,
    )
    .unwrap();
    let error = format!(
      "{:#}",
      vault.fetch_value("x", DEFAULT_FIELD).await.unwrap_err()
    );
    assert!(error.contains("redirect"), "{error}");

    vault_mock.script_with_headers(
      "/v1/auth/approle/login",
      axum::http::StatusCode::TEMPORARY_REDIRECT,
      &[("location", &to("/v1/auth/approle/login"))],
      "",
    );
    let approle = Vault::new(
      &vault_mock.endpoint(),
      "secret/team-a",
      ProviderCredential::Inline("secret-id".into()),
      Some(String::from("role")),
    )
    .unwrap();
    let error = format!("{:#}", approle.probe().await.unwrap_err());
    assert!(error.contains("redirect"), "{error}");

    assert!(target.seen().is_empty(), "{:#?}", target.seen());
  }

  /// Answers are read up to a cap, error bodies only as far as
  /// they are echoed: an endless body (a hostile or broken endpoint)
  /// fails fast instead of being buffered until the client timeout.
  #[tokio::test]
  async fn endless_answers_are_cut_off() {
    use crate::db::tests::cicada_mock::MockCore;
    const IN_TIME: Duration = Duration::from_secs(10);
    let mock = MockCore::start().await;
    let vault = Vault::new(
      &mock.endpoint(),
      "secret/team-a",
      ProviderCredential::Inline("hvs.token".into()),
      None,
    )
    .unwrap();

    mock.script_stream(
      "/v1/secret/data/team-a/x",
      64 << 10,
      usize::MAX,
    );
    let error = tokio::time::timeout(
      IN_TIME,
      vault.fetch_value("x", DEFAULT_FIELD),
    )
    .await
    .expect("cut off, not read to the end")
    .unwrap_err();
    assert!(format!("{error:#}").contains("exceeds"), "{error:#}");

    mock.script_stream_status(
      "/v1/auth/token/lookup-self",
      axum::http::StatusCode::INTERNAL_SERVER_ERROR,
      64 << 10,
      usize::MAX,
    );
    let error = format!(
      "{:#}",
      tokio::time::timeout(IN_TIME, vault.probe())
        .await
        .expect("cut off, not read to the end")
        .unwrap_err()
    );
    assert!(error.contains("500"), "{error}");
    assert!(error.ends_with("... (truncated)"), "{error}");
    assert!(error.len() < 2048, "{}", error.len());
  }

  /// A transport error names no url: the endpoint is admin-only
  /// config, and the KV path names the location and the secret,
  /// while these errors reach every reader of the interpolated file
  /// and the audit log.
  #[tokio::test]
  async fn transport_errors_carry_no_url() {
    for role_id in [None, Some(String::from("role"))] {
      let vault = Vault::new(
        "http://127.0.0.1:1",
        "secret/team-a",
        ProviderCredential::Inline("hvs.token".into()),
        role_id,
      )
      .unwrap();
      let error = format!(
        "{:#}",
        vault
          .fetch_value("DB_PASSWORD", DEFAULT_FIELD)
          .await
          .unwrap_err()
      );
      assert!(
        error.contains("Failed to reach Vault endpoint"),
        "{error}"
      );
      for leak in ["127.0.0.1", "team-a", "DB_PASSWORD", "/v1/"] {
        assert!(!error.contains(leak), "{leak}: {error}");
      }
    }
  }

  /// An answer of the wrong shape (eg. a KV v1 mount configured as
  /// v2, whose secret has a `data` field) fails without quoting the
  /// answer: a type error would echo the secret value in it.
  #[tokio::test]
  async fn misshaped_answers_are_never_echoed() {
    use crate::db::tests::cicada_mock::MockCore;
    let mock = MockCore::start().await;
    let vault = Vault::new(
      &mock.endpoint(),
      "secret/team-a",
      ProviderCredential::Inline("hvs.token".into()),
      None,
    )
    .unwrap();
    for body in [
      r#"{"data": {"data": "supersecretvalue"}}"#,
      r#"{"data": "supersecretvalue"}"#,
      r#""supersecretvalue""#,
    ] {
      mock.script(
        "/v1/secret/data/team-a/x",
        axum::http::StatusCode::OK,
        body,
      );
      let error = format!(
        "{:#}",
        vault.fetch_value("x", DEFAULT_FIELD).await.unwrap_err()
      );
      assert!(
        error.starts_with("Failed to parse Vault KV response"),
        "{error}"
      );
      assert!(!error.contains("supersecretvalue"), "{error}");
    }
  }

  /// The shared AppRole token slot of the client, when it shares.
  fn token_slot(vault: &Vault) -> Option<crate::clients::TokenSlot> {
    vault.token_key().map(|key| APPROLE_TOKENS.slot(&key))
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
    assert!(token_slot(&vault(Some("p"), None)).is_none());
    assert!(token_slot(&vault(None, Some("r"))).is_none());
    assert!(!vault(None, Some("r")).forget_reused_token("t").await);
    let shared = vault(Some("test-provider"), Some("r"));
    let slot = token_slot(&shared).unwrap();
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
      !APPROLE_TOKENS.any(|key| key.provider == "test-provider")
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
    *token_slot(&old).unwrap().lock().await = Some(CachedToken {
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
      assert!(token_slot(&other).unwrap().lock().await.is_none());
    }
    forget_token("moved-provider");
    assert!(
      !APPROLE_TOKENS.any(|key| key.provider == "moved-provider")
    );
  }
}
