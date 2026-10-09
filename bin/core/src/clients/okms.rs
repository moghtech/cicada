use cicada_client::entities::key_provider::KeyProviderRecord;
use data_encoding::BASE64;
use mogh_encryption::Zeroizing;
use mogh_error::anyhow::{Context as _, anyhow};
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize};

use crate::clients::{
  KeyCredential, ProviderCredential, SMALL_ANSWER_CAP, send_json,
  url_with_segments,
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
  /// Wiped on drop (the private key is in there), as is every file
  /// read on the way: the certificate file may hold the key too,
  /// and the two files are joined into a buffer sized for both,
  /// never grown (a grown buffer leaves its smaller copy behind
  /// unwiped).
  async fn pem(
    &self,
  ) -> mogh_error::anyhow::Result<Zeroizing<Vec<u8>>> {
    match self {
      Self::Inline(pem) => {
        Ok(Zeroizing::new(pem.expose_secret().as_bytes().to_vec()))
      }
      Self::Files {
        certificate_path,
        key_path,
      } => {
        let certificate = Zeroizing::new(
          tokio::fs::read(certificate_path).await.context(
            "Failed to read OVH KMS access certificate file",
          )?,
        );
        let Some(key_path) = key_path else {
          return Ok(certificate);
        };
        let key =
          Zeroizing::new(tokio::fs::read(key_path).await.context(
            "Failed to read OVH KMS access certificate key file",
          )?);
        let mut pem = Zeroizing::new(Vec::with_capacity(
          certificate.len() + 1 + key.len(),
        ));
        pem.extend_from_slice(&certificate);
        pem.push(b'\n');
        pem.extend_from_slice(&key);
        Ok(pem)
      }
    }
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
  /// Returns the raw key bytes (wiped on drop: they are the master
  /// key) and the opaque wrapped blob (a JWE token) to store on the
  /// encryption key record.
  pub async fn generate_datakey(
    &self,
    name: &str,
  ) -> mogh_error::anyhow::Result<(Zeroizing<Vec<u8>>, String)> {
    let res: GenerateDataKeyResponse = self
      .request("datakey", &GenerateDataKeyRequest { name, size: 256 })
      .await?;
    let plaintext = res
      .plaintext
      .context("OVH KMS datakey response missing plaintext")?;
    Ok((decode_base64(plaintext.expose_secret())?, res.key))
  }

  /// Unwrap a blob produced by [Okms::generate_datakey] (requires
  /// the `unwrapKey` operation), returning the raw key bytes, wiped
  /// on drop.
  pub async fn decrypt_datakey(
    &self,
    key: &str,
  ) -> mogh_error::anyhow::Result<Zeroizing<Vec<u8>>> {
    let res: DecryptDataKeyResponse = self
      .request("datakey/decrypt", &DecryptDataKeyRequest { key })
      .await?;
    decode_base64(res.plaintext.expose_secret())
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
    let url = operation_url(endpoint, kms_id, key_id, operation)?;
    let request = self.client().await?.post(url).json(body);
    send_json(
      self.authorize(request).await?,
      "OVH KMS endpoint",
      &format!("OVH KMS {operation} failed"),
      "Failed to parse OVH KMS response body",
      SMALL_ANSWER_CAP,
    )
    .await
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

/// The url of an operation on the service key: the KMS domain and
/// key ids (UUIDs, from the provider / key config) each go in as one
/// encoded path segment, so neither can point the call elsewhere.
fn operation_url(
  endpoint: &str,
  kms_id: &str,
  key_id: &str,
  operation: &str,
) -> mogh_error::anyhow::Result<reqwest::Url> {
  url_with_segments(
    &format!("{endpoint}/api"),
    [kms_id, "v1", "servicekey", key_id]
      .into_iter()
      .chain(operation.split('/')),
  )
  .context("Invalid OVH KMS 'kms_id' / 'key_id'")
}

/// Go servers emit padded standard base64 for byte fields,
/// but accept the unpadded variant defensively. The bytes are key
/// material: decoded into a buffer of their own, wiped on drop,
/// also when an attempt fails part way (`Encoding::decode` would
/// free what it decoded before a bad symbol unwiped).
fn decode_base64(
  value: &str,
) -> mogh_error::anyhow::Result<Zeroizing<Vec<u8>>> {
  let decode = |encoding: &data_encoding::Encoding, value: &str| {
    let len = encoding.decode_len(value.len()).ok()?;
    let mut decoded = Zeroizing::new(vec![0u8; len]);
    let len =
      encoding.decode_mut(value.as_bytes(), &mut decoded).ok()?;
    decoded.truncate(len);
    Some(decoded)
  };
  decode(&BASE64, value)
    .or_else(|| {
      decode(
        &data_encoding::BASE64_NOPAD,
        value.trim_end_matches('='),
      )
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
  /// Standard base64 encoded raw key bytes: the master key, so
  /// wiped on drop.
  plaintext: Option<SecretString>,
}

#[derive(Serialize)]
struct DecryptDataKeyRequest<'a> {
  /// The wrapped data key blob (JWE token).
  key: &'a str,
}

#[derive(Deserialize)]
struct DecryptDataKeyResponse {
  /// Standard base64 encoded raw key bytes: the master key, so
  /// wiped on drop.
  plaintext: SecretString,
}

#[cfg(test)]
mod tests {
  use super::*;

  /// The data key answers are read up to a cap: an endless body
  /// fails fast instead of being buffered until the client timeout.
  #[tokio::test]
  async fn endless_answers_are_cut_off() {
    use crate::db::tests::cicada_mock::MockCore;
    let mock = MockCore::start().await;
    let okms = Okms {
      endpoint: mock.endpoint(),
      kms_id: String::from("kms"),
      key_id: Some(String::from("key")),
      token: Some(ProviderCredential::Inline("token".into())),
      certificate: None,
    };
    mock.script_stream(
      "/api/kms/v1/servicekey/key/datakey/decrypt",
      64 << 10,
      usize::MAX,
    );
    let error = tokio::time::timeout(
      std::time::Duration::from_secs(10),
      okms.decrypt_datakey("blob"),
    )
    .await
    .expect("cut off, not read to the end")
    .unwrap_err();
    assert!(format!("{error:#}").contains("exceeds"), "{error:#}");
  }

  /// The data key comes back as Go encodes bytes (padded standard
  /// base64), or unpadded; anything else is refused without being
  /// echoed.
  #[tokio::test]
  async fn data_keys_decode_padded_or_unpadded() {
    use crate::db::tests::cicada_mock::MockCore;
    let mock = MockCore::start().await;
    let okms = Okms {
      endpoint: mock.endpoint(),
      kms_id: String::from("kms"),
      key_id: Some(String::from("key")),
      token: Some(ProviderCredential::Inline("token".into())),
      certificate: None,
    };
    let material = [0xfbu8; 32];
    let padded = BASE64.encode(&material);
    for plaintext in [padded.as_str(), padded.trim_end_matches('=')] {
      mock.script(
        "/api/kms/v1/servicekey/key/datakey/decrypt",
        axum::http::StatusCode::OK,
        &serde_json::json!({ "plaintext": plaintext }).to_string(),
      );
      let key = okms.decrypt_datakey("blob").await.unwrap();
      assert_eq!(key.as_slice(), material.as_slice());
    }
    mock.script(
      "/api/kms/v1/servicekey/key/datakey",
      axum::http::StatusCode::OK,
      &serde_json::json!({ "key": "jwe", "plaintext": padded })
        .to_string(),
    );
    let (key, wrapped) = okms.generate_datakey("k").await.unwrap();
    assert_eq!(key.as_slice(), material.as_slice());
    assert_eq!(wrapped, "jwe");
    mock.script(
      "/api/kms/v1/servicekey/key/datakey/decrypt",
      axum::http::StatusCode::OK,
      r#"{"plaintext": "supersecret*value"}"#,
    );
    let error = format!(
      "{:#}",
      okms.decrypt_datakey("blob").await.unwrap_err()
    );
    assert!(error.contains("Invalid base64"), "{error}");
    assert!(!error.contains("supersecret"), "{error}");
  }

  /// The access certificate and its key from two files: joined in
  /// one PEM, the key after the certificate blocks.
  #[tokio::test]
  async fn certificate_files_join_into_one_pem() {
    let dir = std::env::temp_dir().join(format!(
      "cicada-okms-pem-{}",
      uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let certificate = dir.join("cert.pem");
    let key = dir.join("key.pem");
    std::fs::write(&certificate, "CERTIFICATE").unwrap();
    std::fs::write(&key, "PRIVATE KEY").unwrap();
    let source =
      |key_path: Option<&std::path::Path>| CertificateSource::Files {
        certificate_path: certificate.to_str().unwrap().to_string(),
        key_path: key_path
          .map(|path| path.to_str().unwrap().to_string()),
      };
    assert_eq!(
      source(Some(&key)).pem().await.unwrap().as_slice(),
      b"CERTIFICATE\nPRIVATE KEY"
    );
    assert_eq!(
      source(None).pem().await.unwrap().as_slice(),
      b"CERTIFICATE"
    );
    std::fs::remove_dir_all(&dir).unwrap();
  }

  /// A transport error names no url (the endpoint and ids are
  /// admin-only config).
  #[tokio::test]
  async fn transport_errors_carry_no_url() {
    let okms = Okms {
      endpoint: String::from("http://127.0.0.1:1"),
      kms_id: String::from("the-kms-id"),
      key_id: Some(String::from("the-key-id")),
      token: Some(ProviderCredential::Inline("token".into())),
      certificate: None,
    };
    let error = format!(
      "{:#}",
      okms.decrypt_datakey("blob").await.unwrap_err()
    );
    assert!(
      error.contains("Failed to reach OVH KMS endpoint"),
      "{error}"
    );
    for leak in ["127.0.0.1", "the-kms-id", "the-key-id", "/api/"] {
      assert!(!error.contains(leak), "{leak}: {error}");
    }
  }

  #[test]
  fn operation_urls_keep_the_ids_in_their_segments() {
    let endpoint = "https://eu-west-rbx.okms.ovh.net";
    let kms = "5b4ea2b2-6ed7-4ad6-a6b7-1e9c4ff2b2b0";
    let key = "2f6d1a64-0bd0-4f02-9a3c-0b3ae1d0f3e1";
    assert_eq!(
      operation_url(endpoint, kms, key, "datakey/decrypt")
        .unwrap()
        .to_string(),
      format!(
        "{endpoint}/api/{kms}/v1/servicekey/{key}/datakey/decrypt"
      )
    );
    for key in ["../../other/v1/servicekey/x", "x?y", "a\\..\\b"] {
      let url = operation_url(endpoint, kms, key, "datakey").unwrap();
      let segments = url.path_segments().unwrap().collect::<Vec<_>>();
      assert_eq!(segments.len(), 6, "{key:?} -> {url}");
      assert_eq!(segments[..4], ["api", kms, "v1", "servicekey"]);
      assert_eq!(segments[5], "datakey", "{url}");
      assert_eq!(url.query(), None, "{url}");
    }
    assert!(operation_url(endpoint, kms, "..", "datakey").is_err());
    assert!(operation_url(endpoint, "", key, "datakey").is_err());
  }
}
