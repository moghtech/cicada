use std::time::Duration;

use cicada_client::entities::{
  encryption_key::EncryptionKeyRecord,
  secret_provider::SecretProviderRecord,
};
use mogh_error::anyhow::{Context as _, anyhow};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::providers::ProviderCredential;

/// Client for the OpenStack Key Manager (Barbican) v1 REST
/// API, used to store / fetch the base64url encoded master key of
/// Barbican kind encryption keys as a Key Manager secret. Called
/// once per key per Core process lifetime (plus once at key
/// creation), so clients and Keystone tokens are acquired per call.
pub struct Barbican {
  /// Key Manager endpoint, eg. `https://keymanager.example.com:9311`
  endpoint: String,
  /// Keystone identity endpoint, eg. `https://keystone.example.com:5000`
  auth_endpoint: String,
  /// The Keystone application credential id (UUID).
  credential_id: String,
  /// The application credential secret.
  credential_secret: ProviderCredential,
}

impl Barbican {
  /// For Barbican kind encryption keys, the application
  /// credential secret comes from the decrypted inline credential
  /// (wrapped by a local bootstrap key), or the `token_path` file.
  pub fn from_record(
    record: &EncryptionKeyRecord,
    credential: Option<crate::encryption::KeyCredential>,
  ) -> mogh_error::anyhow::Result<Barbican> {
    let secret = match credential.and_then(|c| c.token) {
      Some(secret) => ProviderCredential::Inline(secret),
      None => ProviderCredential::File(
        record.token_path.clone().context(
          "Barbican encryption key missing 'token_path' (application credential secret file)",
        )?,
      ),
    };
    Barbican::with_credential(
      record.endpoint.clone(),
      record.auth_endpoint.clone(),
      record.kms_id.clone(),
      secret,
    )
  }

  pub fn from_provider(
    record: &SecretProviderRecord,
    credential: ProviderCredential,
  ) -> mogh_error::anyhow::Result<Barbican> {
    Barbican::with_credential(
      Some(record.endpoint.clone()),
      record.auth_endpoint.clone(),
      record.credential_id.clone(),
      credential,
    )
  }

  pub fn with_credential(
    endpoint: Option<String>,
    auth_endpoint: Option<String>,
    kms_id: Option<String>,
    credential_secret: ProviderCredential,
  ) -> mogh_error::anyhow::Result<Barbican> {
    Ok(Barbican {
      endpoint: endpoint
        .context("Barbican encryption key missing 'endpoint'")?
        .trim_end_matches('/')
        .to_string(),
      auth_endpoint: auth_endpoint
        .context("Barbican encryption key missing 'auth_endpoint'")?
        .trim_end_matches('/')
        .trim_end_matches("/v3")
        .to_string(),
      credential_id: kms_id.context(
        "Barbican encryption key missing 'kms_id' (application credential id)",
      )?,
      credential_secret,
    })
  }

  /// Store the base64url encoded key as a Key Manager secret.
  /// Returns the secret ref to store on the encryption key record.
  pub async fn store_secret(
    &self,
    name: &str,
    payload: &str,
  ) -> mogh_error::anyhow::Result<String> {
    let client = client()?;
    let token = self.token(&client).await?;
    let response = client
      .post(format!("{}/v1/secrets", self.endpoint))
      .header("X-Auth-Token", token)
      .json(&StoreSecretRequest {
        name,
        payload,
        payload_content_type: "text/plain",
      })
      .send()
      .await
      .context("Failed to reach Barbican endpoint")?;
    let status = response.status();
    if !status.is_success() {
      let body = response.text().await.unwrap_or_default();
      return Err(anyhow!(
        "Barbican store secret failed | {status} | {body}"
      ));
    }
    let res: StoreSecretResponse = response
      .json()
      .await
      .context("Failed to parse Barbican store secret response")?;
    Ok(res.secret_ref)
  }

  /// Fetch the base64url encoded key stored at the secret ref
  /// by [Barbican::store_secret].
  pub async fn fetch_secret(
    &self,
    secret_ref: &str,
  ) -> mogh_error::anyhow::Result<String> {
    // The stored ref may carry an internal host; only its secret
    // id is used, against the configured endpoint.
    let id = secret_ref
      .trim_end_matches('/')
      .rsplit('/')
      .next()
      .context("Invalid Barbican secret ref")?;
    let client = client()?;
    let token = self.token(&client).await?;
    let response = client
      .get(format!("{}/v1/secrets/{id}/payload", self.endpoint))
      .header("X-Auth-Token", token)
      .header("Accept", "text/plain")
      .send()
      .await
      .context("Failed to reach Barbican endpoint")?;
    let status = response.status();
    if !status.is_success() {
      let body = response.text().await.unwrap_or_default();
      return Err(anyhow!(
        "Barbican fetch secret failed | {status} | {body}"
      ));
    }
    response
      .text()
      .await
      .context("Failed to read Barbican secret payload")
  }

  /// An authenticated session, acquiring the Keystone token once;
  /// secret provider resolution makes several calls per pass.
  pub async fn session(
    &self,
  ) -> mogh_error::anyhow::Result<BarbicanSession> {
    let client = client()?;
    let token = self.token(&client).await?;
    Ok(BarbicanSession {
      client,
      token,
      endpoint: self.endpoint.clone(),
    })
  }

  /// Obtain a Keystone token using the application credential.
  async fn token(
    &self,
    client: &reqwest::Client,
  ) -> mogh_error::anyhow::Result<String> {
    let secret =
      self.credential_secret.value().await.context(
        "Failed to read Barbican application credential secret",
      )?;
    let response = client
      .post(format!("{}/v3/auth/tokens", self.auth_endpoint))
      .json(&json!({
        "auth": {
          "identity": {
            "methods": ["application_credential"],
            "application_credential": {
              "id": self.credential_id,
              "secret": secret,
            }
          }
        }
      }))
      .send()
      .await
      .context("Failed to reach Keystone endpoint")?;
    let status = response.status();
    if !status.is_success() {
      let body = response.text().await.unwrap_or_default();
      return Err(anyhow!(
        "Keystone authentication failed | {status} | {body}"
      ));
    }
    response
      .headers()
      .get("X-Subject-Token")
      .and_then(|token| token.to_str().ok())
      .map(ToString::to_string)
      .context("Keystone response missing X-Subject-Token header")
  }
}

/// A Key Manager session holding one Keystone token for many calls.
pub struct BarbicanSession {
  client: reqwest::Client,
  token: String,
  endpoint: String,
}

impl BarbicanSession {
  /// Payload of the newest secret with the exact name, or None
  /// when the Key Manager holds no secret with the name.
  pub async fn fetch_secret_by_name(
    &self,
    name: &str,
  ) -> mogh_error::anyhow::Result<Option<String>> {
    let response = self
      .client
      .get(format!("{}/v1/secrets", self.endpoint))
      .query(&[
        ("name", name),
        ("limit", "1"),
        ("sort", "created:desc"),
      ])
      .header("X-Auth-Token", &self.token)
      .send()
      .await
      .context("Failed to reach Barbican endpoint")?;
    let status = response.status();
    if !status.is_success() {
      let body = response.text().await.unwrap_or_default();
      return Err(anyhow!(
        "Barbican list secrets failed | {status} | {body}"
      ));
    }
    let res: ListSecretsResponse = response
      .json()
      .await
      .context("Failed to parse Barbican list secrets response")?;
    let Some(secret) = res.secrets.first() else {
      return Ok(None);
    };
    let id = secret
      .secret_ref
      .trim_end_matches('/')
      .rsplit('/')
      .next()
      .context("Invalid Barbican secret ref")?;
    let response = self
      .client
      .get(format!("{}/v1/secrets/{id}/payload", self.endpoint))
      .header("X-Auth-Token", &self.token)
      .header("Accept", "text/plain")
      .send()
      .await
      .context("Failed to reach Barbican endpoint")?;
    let status = response.status();
    if !status.is_success() {
      let body = response.text().await.unwrap_or_default();
      return Err(anyhow!(
        "Barbican fetch secret payload failed | {status} | {body}"
      ));
    }
    response
      .text()
      .await
      .context("Failed to read Barbican secret payload")
      .map(Some)
  }

  /// Cheap authenticated probe of the Key Manager.
  pub async fn probe(&self) -> mogh_error::anyhow::Result<()> {
    let response = self
      .client
      .get(format!("{}/v1/secrets", self.endpoint))
      .query(&[("limit", "1")])
      .header("X-Auth-Token", &self.token)
      .send()
      .await
      .context("Failed to reach Barbican endpoint")?;
    let status = response.status();
    if !status.is_success() {
      let body = response.text().await.unwrap_or_default();
      return Err(anyhow!(
        "Barbican probe failed | {status} | {body}"
      ));
    }
    Ok(())
  }
}

#[derive(Deserialize)]
struct ListSecretsResponse {
  #[serde(default)]
  secrets: Vec<ListSecretsEntry>,
}

#[derive(Deserialize)]
struct ListSecretsEntry {
  secret_ref: String,
}

fn client() -> mogh_error::anyhow::Result<reqwest::Client> {
  reqwest::Client::builder()
    .timeout(Duration::from_secs(30))
    .build()
    .context("Failed to build Barbican http client")
}

#[derive(Serialize)]
struct StoreSecretRequest<'a> {
  /// Label shown in the Key Manager, set to the cicada key name.
  name: &'a str,
  /// The base64url encoded key, stored as a text secret.
  payload: &'a str,
  payload_content_type: &'a str,
}

#[derive(Deserialize)]
struct StoreSecretResponse {
  /// Href of the created secret.
  secret_ref: String,
}
