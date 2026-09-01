use std::collections::HashMap;

use cicada_client::entities::{
  key_provider::KeyProviderRecord,
  secret_provider::SecretProviderRecord,
};
use mogh_error::anyhow::{Context as _, anyhow};
use serde::Deserialize;
use serde_json::json;

use crate::clients::{
  ProviderCredential, ensure_success, http_client,
};

/// The KV field holding a Vault encryption key's base64url master key.
const KEY_FIELD: &str = "key";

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
  /// The token used for calls, acquired once per client (an
  /// AppRole login round trip, or a credential read).
  token: tokio::sync::OnceCell<String>,
}

impl Vault {
  /// `path` is the mapping's KV v2 location (empty for pure
  /// auth probes, which read no secret).
  pub fn from_provider(
    record: &SecretProviderRecord,
    path: &str,
    credential: ProviderCredential,
  ) -> mogh_error::anyhow::Result<Vault> {
    Vault::new(
      &record.endpoint,
      path,
      credential,
      record.credential_id.clone(),
    )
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
  ) -> mogh_error::anyhow::Result<HashMap<String, String>> {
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

  /// The Path mode value for a name: the KV secret at
  /// `location/{name}`, reading `field`. None when the secret (or
  /// the field on it) does not exist.
  pub async fn fetch_value(
    &self,
    name: &str,
    field: &str,
  ) -> mogh_error::anyhow::Result<Option<String>> {
    Ok(
      self
        .read_kv(&self.value_path(Some(name)))
        .await?
        .and_then(|mut data| data.remove(field))
        .map(json_value),
    )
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
    let client = http_client("Vault")?;
    let token = self.token().await?;
    let response = client
      .post(format!(
        "{}/v1/{}/data/{}",
        self.endpoint, self.mount, self.location
      ))
      .header("X-Vault-Token", token)
      .json(&json!({ "data": { KEY_FIELD: encoded_key } }))
      .send()
      .await
      .context("Failed to reach Vault endpoint")?;
    ensure_success(response, "Vault store key failed").await?;
    Ok(())
  }

  /// The base64url encoded master key stored at the configured
  /// location by [Vault::store_key]. None when no secret (or no
  /// `key` field on it) exists there.
  pub async fn fetch_key(
    &self,
  ) -> mogh_error::anyhow::Result<Option<String>> {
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
    let client = http_client("Vault")?;
    let token = self.token().await?;
    let response = client
      .get(format!(
        "{}/v1/{}/metadata/{}?list=true",
        self.endpoint, self.mount, self.location
      ))
      .header("X-Vault-Token", token)
      .send()
      .await
      .context("Failed to reach Vault endpoint")?;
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
    let client = http_client("Vault")?;
    let token = self.token().await?;
    let response = client
      .get(format!(
        "{}/v1/{}/metadata/{}",
        self.endpoint,
        self.mount,
        self.value_path(name)
      ))
      .header("X-Vault-Token", token)
      .send()
      .await
      .context("Failed to reach Vault endpoint")?;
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
    let client = http_client("Vault")?;
    let token = self.token().await?;
    let response = client
      .get(format!("{}/v1/auth/token/lookup-self", self.endpoint))
      .header("X-Vault-Token", token)
      .send()
      .await
      .context("Failed to reach Vault endpoint")?;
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
    let client = http_client("Vault")?;
    let token = self.token().await?;
    let response = client
      .get(format!("{}/v1/{}/data/{path}", self.endpoint, self.mount))
      .header("X-Vault-Token", token)
      .send()
      .await
      .context("Failed to reach Vault endpoint")?;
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

  async fn token(&self) -> mogh_error::anyhow::Result<String> {
    self
      .token
      .get_or_try_init(|| self.acquire_token())
      .await
      .cloned()
  }

  /// Acquire the call token: an AppRole login when `role_id` is
  /// set (the credential holds the secret id), otherwise the
  /// credential itself. Once per client; provider resolution
  /// makes several calls per pass.
  async fn acquire_token(
    &self,
  ) -> mogh_error::anyhow::Result<String> {
    let Some(role_id) = &self.role_id else {
      return self
        .credential
        .value()
        .await
        .context("Failed to read Vault token");
    };
    let secret_id = self
      .credential
      .value()
      .await
      .context("Failed to read Vault AppRole secret id")?;
    let response = http_client("Vault")?
      .post(format!("{}/v1/auth/approle/login", self.endpoint))
      .json(&json!({
        "role_id": role_id,
        "secret_id": secret_id,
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
    Ok(res.auth.client_token)
  }
}

/// KV values are strings in practice; anything else is kept as
/// its compact JSON representation.
fn json_value(value: serde_json::Value) -> String {
  match value {
    serde_json::Value::String(s) => s,
    value => value.to_string(),
  }
}

#[derive(Deserialize)]
struct ApproleLoginResponse {
  auth: ApproleLoginAuth,
}

#[derive(Deserialize)]
struct ApproleLoginAuth {
  client_token: String,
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
    };
    // Map mode / key storage: the configured location itself.
    assert_eq!(vault("sub/path").value_path(None), "sub/path");
    // Path mode: names under the location, or directly under the
    // mount when the location is empty.
    assert_eq!(vault("sub").value_path(Some("NAME")), "sub/NAME");
    assert_eq!(vault("").value_path(Some("NAME")), "NAME");
  }
}
