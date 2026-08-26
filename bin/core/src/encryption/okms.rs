use std::time::Duration;

use cicada_client::entities::encryption_key::EncryptionKeyRecord;
use data_encoding::BASE64;
use mogh_error::anyhow::{Context as _, anyhow};
use serde::{Deserialize, Serialize};

/// Client for the OVHcloud KMS (okms) data plane REST API,
/// used to wrap / unwrap the 32 byte master key of OvhKms kind
/// encryption keys. Called once per key per Core process lifetime
/// (plus once at key creation / rewrap), so clients are built per call.
pub struct Okms {
  /// Regional REST endpoint, eg. `https://eu-west-rbx.okms.ovh.net`
  endpoint: String,
  /// The KMS (okms) domain id (UUID), part of the API path.
  kms_id: String,
  /// The service key id (UUID) wrapping the master key.
  key_id: String,
  /// Path to a file containing a bearer token (PAT or service
  /// account access token).
  token_path: Option<String>,
  /// Path to a PEM file containing the mTLS access certificate.
  /// Also holds the private key (combined PEM) when
  /// `certificate_key_path` is not set.
  certificate_path: Option<String>,
  /// Path to a PEM file containing the private key for the mTLS
  /// access certificate.
  certificate_key_path: Option<String>,
}

impl Okms {
  pub fn from_record(
    record: &EncryptionKeyRecord,
  ) -> mogh_error::anyhow::Result<Okms> {
    Okms::new(
      record.endpoint.clone(),
      record.kms_id.clone(),
      record.key_id.clone(),
      record.token_path.clone(),
      record.certificate_path.clone(),
      record.certificate_key_path.clone(),
    )
  }

  pub fn new(
    endpoint: Option<String>,
    kms_id: Option<String>,
    key_id: Option<String>,
    token_path: Option<String>,
    certificate_path: Option<String>,
    certificate_key_path: Option<String>,
  ) -> mogh_error::anyhow::Result<Okms> {
    if token_path.is_none() && certificate_path.is_none() {
      return Err(anyhow!(
        "OvhKms encryption key requires one of 'token_path' / 'certificate_path'"
      ));
    }
    if certificate_key_path.is_some() && certificate_path.is_none() {
      return Err(anyhow!(
        "OvhKms encryption key 'certificate_key_path' requires 'certificate_path'"
      ));
    }
    Ok(Okms {
      endpoint: endpoint
        .context("OvhKms encryption key missing 'endpoint'")?
        .trim_end_matches('/')
        .to_string(),
      kms_id: kms_id
        .context("OvhKms encryption key missing 'kms_id'")?,
      key_id: key_id
        .context("OvhKms encryption key missing 'key_id'")?,
      token_path,
      certificate_path,
      certificate_key_path,
    })
  }

  /// Generate a fresh data key inside the KMS, wrapped by the
  /// remote service key (requires the `wrapKey` operation).
  /// Returns the raw key bytes and the opaque wrapped blob
  /// (a JWE token) to store on the encryption key record.
  pub async fn generate_datakey(
    &self,
    name: &str,
  ) -> mogh_error::anyhow::Result<(Vec<u8>, String)> {
    let res: GenerateDataKeyResponse = self
      .request("datakey", &GenerateDataKeyRequest { name, size: 256 })
      .await?;
    let plaintext = res
      .plaintext
      .context("OVH KMS datakey response missing plaintext")?;
    Ok((decode_base64(&plaintext)?, res.key))
  }

  /// Unwrap a blob produced by [Okms::generate_datakey] (requires
  /// the `unwrapKey` operation), returning the raw key bytes.
  pub async fn decrypt_datakey(
    &self,
    key: &str,
  ) -> mogh_error::anyhow::Result<Vec<u8>> {
    let res: DecryptDataKeyResponse = self
      .request("datakey/decrypt", &DecryptDataKeyRequest { key })
      .await?;
    decode_base64(&res.plaintext)
  }

  async fn request<B: Serialize, R: for<'de> Deserialize<'de>>(
    &self,
    operation: &str,
    body: &B,
  ) -> mogh_error::anyhow::Result<R> {
    let Okms {
      endpoint,
      kms_id,
      key_id,
      ..
    } = &self;
    let mut request = self
      .client()
      .await?
      .post(format!(
        "{endpoint}/api/{kms_id}/v1/servicekey/{key_id}/{operation}"
      ))
      .json(body);
    if let Some(token_path) = &self.token_path {
      let token = tokio::fs::read_to_string(token_path)
        .await
        .context("Failed to read OVH KMS bearer token file")?;
      request = request.bearer_auth(token.trim());
    }
    let response = request
      .send()
      .await
      .context("Failed to reach OVH KMS endpoint")?;
    let status = response.status();
    if !status.is_success() {
      let body = response.text().await.unwrap_or_default();
      return Err(anyhow!(
        "OVH KMS {operation} failed | {status} | {body}"
      ));
    }
    response
      .json()
      .await
      .context("Failed to parse OVH KMS response body")
  }

  async fn client(
    &self,
  ) -> mogh_error::anyhow::Result<reqwest::Client> {
    let mut builder =
      reqwest::Client::builder().timeout(Duration::from_secs(30));
    if let Some(certificate_path) = &self.certificate_path {
      let mut pem = tokio::fs::read(certificate_path)
        .await
        .context("Failed to read OVH KMS access certificate file")?;
      // Identity::from_pem takes the certificate and private key
      // as blocks of a single buffer, so a separate key file is
      // appended to the certificate contents.
      if let Some(certificate_key_path) = &self.certificate_key_path {
        let key =
          tokio::fs::read(certificate_key_path).await.context(
            "Failed to read OVH KMS access certificate key file",
          )?;
        pem.push(b'\n');
        pem.extend_from_slice(&key);
      }
      let identity = reqwest::Identity::from_pem(&pem).context(
        "Invalid OVH KMS access certificate / key files, expected PEM contents",
      )?;
      builder = builder.identity(identity);
    }
    builder
      .build()
      .context("Failed to build OVH KMS http client")
  }
}

/// Go servers emit padded standard base64 for byte fields,
/// but accept the unpadded variant defensively.
fn decode_base64(value: &str) -> mogh_error::anyhow::Result<Vec<u8>> {
  BASE64
    .decode(value.as_bytes())
    .or_else(|_| {
      data_encoding::BASE64_NOPAD
        .decode(value.trim_end_matches('=').as_bytes())
    })
    .context("Invalid base64 bytes in OVH KMS response")
}

#[derive(Serialize)]
struct GenerateDataKeyRequest<'a> {
  /// Label embedded in the wrapped blob's metadata.
  name: &'a str,
  /// Size of the key to generate, in bits.
  size: u32,
}

#[derive(Deserialize)]
struct GenerateDataKeyResponse {
  /// The wrapped data key blob (JWE token).
  key: String,
  /// Standard base64 encoded raw key bytes.
  plaintext: Option<String>,
}

#[derive(Serialize)]
struct DecryptDataKeyRequest<'a> {
  /// The wrapped data key blob (JWE token).
  key: &'a str,
}

#[derive(Deserialize)]
struct DecryptDataKeyResponse {
  /// Standard base64 encoded raw key bytes.
  plaintext: String,
}
