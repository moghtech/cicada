use std::collections::HashMap;
use std::time::Duration;

use cicada_client::entities::{
  encryption_key::EncryptionKeyRecord,
  secret_provider::SecretProviderRecord,
};
use mogh_error::anyhow::{Context as _, anyhow};
use serde::Deserialize;
use serde_json::json;

/// The KV field holding a Vault encryption key's base64url master key.
const KEY_FIELD: &str = "key";

/// Client for the HashiCorp Vault / OpenBao KV version 2 REST
/// API, used to resolve secret provider values during
/// interpolation and to store / fetch the master key of Vault
/// kind encryption keys. Authenticates with a token stored in a
/// file on the Core host, or via AppRole when a role id is
/// configured (the file then holds the secret id).
pub struct Vault {
  /// Server address, eg. `https://vault.example.com:8200`
  endpoint: String,
  /// The KV v2 secrets engine mount, eg. `secret`.
  mount: String,
  /// The location under the mount: the map secret (Map mode) or
  /// the folder names are read under (Path mode, may be empty).
  location: String,
  /// Path to a file containing the Vault token (token auth) or
  /// the AppRole secret id (when `role_id` is set).
  token_path: String,
  /// AppRole role id. When set, the client logs in through
  /// `auth/approle/login` instead of using a static token.
  role_id: Option<String>,
  /// The token used for calls, acquired once per client (an
  /// AppRole login round trip, or a token file read).
  token: tokio::sync::OnceCell<String>,
}

impl Vault {
  pub fn from_provider(
    record: &SecretProviderRecord,
  ) -> mogh_error::anyhow::Result<Vault> {
    Vault::new(
      &record.endpoint,
      &record.path,
      &record.token_path,
      record.credential_id.clone(),
    )
  }

  /// For Vault kind encryption keys, the KV location of the key
  /// secret is stored in the record's `key` column, and the
  /// AppRole role id (if any) in `kms_id`.
  pub fn from_encryption_key(
    record: &EncryptionKeyRecord,
  ) -> mogh_error::anyhow::Result<Vault> {
    Vault::new(
      record
        .endpoint
        .as_deref()
        .context("Vault encryption key missing 'endpoint'")?,
      record
        .key
        .as_deref()
        .context("Vault encryption key missing stored KV location")?,
      record
        .token_path
        .as_deref()
        .context("Vault encryption key missing 'token_path'")?,
      record.kms_id.clone(),
    )
  }

  pub fn new(
    endpoint: &str,
    kv_path: &str,
    token_path: &str,
    role_id: Option<String>,
  ) -> mogh_error::anyhow::Result<Vault> {
    let path = kv_path.trim_matches('/');
    if path.is_empty() {
      return Err(anyhow!(
        "Vault config missing 'path' (KV v2 location, `mount/sub/path`)"
      ));
    }
    let (mount, location) = match path.split_once('/') {
      Some((mount, location)) => (mount, location),
      None => (path, ""),
    };
    Ok(Vault {
      endpoint: endpoint.trim_end_matches('/').to_string(),
      mount: mount.to_string(),
      location: location.to_string(),
      token_path: token_path.to_string(),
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

  /// The Path mode value for a name: the KV secret at
  /// `location/{name}`, reading `field`. None when the secret (or
  /// the field on it) does not exist.
  pub async fn fetch_value(
    &self,
    name: &str,
    field: &str,
  ) -> mogh_error::anyhow::Result<Option<String>> {
    let path = if self.location.is_empty() {
      name.to_string()
    } else {
      format!("{}/{name}", self.location)
    };
    Ok(
      self
        .read_kv(&path)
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
    let client = client()?;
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
    let status = response.status();
    if !status.is_success() {
      let body = response.text().await.unwrap_or_default();
      return Err(anyhow!(
        "Vault store key failed | {status} | {body}"
      ));
    }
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

  /// Verify the endpoint / token without reading any secret.
  pub async fn probe(&self) -> mogh_error::anyhow::Result<()> {
    let client = client()?;
    let token = self.token().await?;
    let response = client
      .get(format!("{}/v1/auth/token/lookup-self", self.endpoint))
      .header("X-Vault-Token", token)
      .send()
      .await
      .context("Failed to reach Vault endpoint")?;
    let status = response.status();
    if !status.is_success() {
      let body = response.text().await.unwrap_or_default();
      return Err(anyhow!("Vault probe failed | {status} | {body}"));
    }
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
    let client = client()?;
    let token = self.token().await?;
    let response = client
      .get(format!("{}/v1/{}/data/{path}", self.endpoint, self.mount))
      .header("X-Vault-Token", token)
      .send()
      .await
      .context("Failed to reach Vault endpoint")?;
    let status = response.status();
    if status == reqwest::StatusCode::NOT_FOUND {
      return Ok(None);
    }
    if !status.is_success() {
      let body = response.text().await.unwrap_or_default();
      return Err(anyhow!(
        "Vault read KV secret failed | {status} | {body}"
      ));
    }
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
  /// set (the credential file holds the secret id), otherwise the
  /// token file's contents. Once per client — provider resolution
  /// makes several calls per pass.
  async fn acquire_token(
    &self,
  ) -> mogh_error::anyhow::Result<String> {
    let Some(role_id) = &self.role_id else {
      let token = tokio::fs::read_to_string(&self.token_path)
        .await
        .context("Failed to read Vault token file")?;
      return Ok(token.trim().to_string());
    };
    let secret_id = tokio::fs::read_to_string(&self.token_path)
      .await
      .context("Failed to read Vault AppRole secret id file")?;
    let response = client()?
      .post(format!("{}/v1/auth/approle/login", self.endpoint))
      .json(&json!({
        "role_id": role_id,
        "secret_id": secret_id.trim(),
      }))
      .send()
      .await
      .context("Failed to reach Vault endpoint")?;
    let status = response.status();
    if !status.is_success() {
      let body = response.text().await.unwrap_or_default();
      return Err(anyhow!(
        "Vault AppRole login failed | {status} | {body}"
      ));
    }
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

fn client() -> mogh_error::anyhow::Result<reqwest::Client> {
  reqwest::Client::builder()
    .timeout(Duration::from_secs(30))
    .build()
    .context("Failed to build Vault http client")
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
struct ReadKvData {
  #[serde(default)]
  data: HashMap<String, serde_json::Value>,
}
