use cicada_client::entities::key_provider::KeyProviderRecord;
use data_encoding::BASE64;
use mogh_encryption::Zeroizing;
use mogh_error::anyhow::{Context as _, anyhow};
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize};

use crate::clients::{
  KeyCredential, ProviderCredential, ensure_success,
};

/// The mTLS identity source: PEM files on the Core host (with the
/// private key appended from its own file when split out), or the
/// decrypted inline PEM (private key included).
pub enum CertificateSource {
  Files {
    certificate_path: String,
    key_path: Option<String>,
  },
  Inline(SecretString),
}

impl CertificateSource {
  /// The identity PEM bytes: certificate blocks with the private
  /// key appended, as `reqwest::Identity::from_pem` expects.
  /// Wiped on drop (the private key is in there).
  async fn pem(
    &self,
  ) -> mogh_error::anyhow::Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(match self {
      Self::Inline(pem) => pem.expose_secret().as_bytes().to_vec(),
      Self::Files {
        certificate_path,
        key_path,
      } => {
        let mut pem =
          tokio::fs::read(certificate_path).await.context(
            "Failed to read OVH KMS access certificate file",
          )?;
        if let Some(key_path) = key_path {
          let key = tokio::fs::read(key_path).await.context(
            "Failed to read OVH KMS access certificate key file",
          )?;
          pem.push(b'\n');
          pem.extend_from_slice(&key);
        }
        pem
      }
    }))
  }
}

/// Client for the OVHcloud KMS (okms) data plane REST API,
/// used to wrap / unwrap the 32 byte master key of OvhKms kind
/// encryption keys. Called once per key per Core process lifetime
/// (plus once at key creation / rewrap), so clients are built per call.
pub struct Okms {
  /// Regional REST endpoint, eg. `https://eu-west-rbx.okms.ovh.net`
  endpoint: String,
  /// The KMS (okms) domain id (UUID), part of the API path.
  kms_id: String,
  /// The service key id (UUID) wrapping the master key. None for
  /// provider-level config checks, which make no call.
  key_id: Option<String>,
  /// A bearer token (PAT or service account access token).
  token: Option<ProviderCredential>,
  /// The mTLS access certificate identity.
  certificate: Option<CertificateSource>,
}

impl Okms {
  /// A client on the provider's KMS domain, for the service key
  /// (None only validates the config). The credential comes from
  /// the decrypted inline credential (wrapped by a local
  /// bootstrap key), or the provider's credential files.
  pub fn from_provider(
    provider: &KeyProviderRecord,
    key_id: Option<String>,
    credential: Option<KeyCredential>,
  ) -> mogh_error::anyhow::Result<Okms> {
    let (token, certificate) = match credential {
      Some(credential) => (
        credential.token.map(ProviderCredential::Inline),
        credential.certificate.map(CertificateSource::Inline),
      ),
      None => (
        provider.token_path.clone().map(ProviderCredential::File),
        provider.certificate_path.clone().map(|certificate_path| {
          CertificateSource::Files {
            certificate_path,
            key_path: provider.certificate_key_path.clone(),
          }
        }),
      ),
    };
    if token.is_none() && certificate.is_none() {
      return Err(anyhow!(
        "OvhKms key provider '{}' requires a bearer token or an mTLS access certificate",
        provider.name
      ));
    }
    Ok(Okms {
      endpoint: provider.endpoint.trim_end_matches('/').to_string(),
      kms_id: provider
        .kms_id
        .clone()
        .context("OvhKms key provider missing 'kms_id'")?,
      key_id,
      token,
      certificate,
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
    let key_id = key_id
      .as_deref()
      .context("OvhKms encryption key missing 'key_id'")?;
    let request = self
      .client()
      .await?
      .post(format!(
        "{endpoint}/api/{kms_id}/v1/servicekey/{key_id}/{operation}"
      ))
      .json(body);
    let response = self
      .authorize(request)
      .await?
      .send()
      .await
      .context("Failed to reach OVH KMS endpoint")?;
    let response = ensure_success(
      response,
      &format!("OVH KMS {operation} failed"),
    )
    .await?;
    response
      .json()
      .await
      .context("Failed to parse OVH KMS response body")
  }

  /// Attach the bearer token, when the provider has one (mTLS
  /// only providers authenticate through the client identity).
  async fn authorize(
    &self,
    request: reqwest::RequestBuilder,
  ) -> mogh_error::anyhow::Result<reqwest::RequestBuilder> {
    match &self.token {
      Some(token) => {
        let token = token
          .value()
          .await
          .context("Failed to read OVH KMS bearer token")?;
        Ok(request.bearer_auth(token.expose_secret()))
      }
      None => Ok(request),
    }
  }

  async fn client(
    &self,
  ) -> mogh_error::anyhow::Result<reqwest::Client> {
    let mut builder = crate::clients::http_client_builder();
    if let Some(certificate) = &self.certificate {
      // Identity::from_pem takes the certificate and private key
      // as blocks of a single buffer.
      let pem = certificate.pem().await?;
      let identity = reqwest::Identity::from_pem(&pem).context(
        "Invalid OVH KMS access certificate / key, expected PEM contents",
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
