use cicada_client::entities::provider::ProviderRecord;
use data_encoding::BASE64;
use mogh_encryption::Zeroizing;
use mogh_error::anyhow::{Context as _, anyhow};
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize};

use std::time::Duration;

use crate::clients::{
  CachedToken, KeyCredential, ProviderCredential, SMALL_ANSWER_CAP,
  TokenCache, http_client, send_json, url_with_segments,
};

/// The OAuth2 token endpoint of OVHcloud's EU region, the default
/// `auth_endpoint` of a service account login.
pub const DEFAULT_TOKEN_ENDPOINT: &str =
  "https://www.ovh.com/auth/oauth2/token";

/// Where a cached service account token belongs: the provider id,
/// the token endpoint it was minted at, and the client id. A new
/// endpoint or client is a new slot.
#[derive(Clone, PartialEq, Eq, Hash)]
struct TokenKey {
  provider: String,
  token_endpoint: String,
  client_id: String,
}

/// Service account access tokens, reused across the provider's
/// clients until 90% of their hour has passed (see [TokenCache]).
static TOKENS: TokenCache<TokenKey> = TokenCache::new();

/// Drop the provider's cached service account tokens. Call on
/// provider writes (the client or its secret may have changed).
/// The tokens are not revoked: they expire within the hour.
pub fn forget_tokens(provider_id: &str) {
  TOKENS.retain(|key| key.provider != provider_id);
}

/// A service account login: the OAuth2 client credentials grant
/// at the token endpoint, with the client id (the provider's
/// `credential_id`) and the client secret (its token credential).
/// The access tokens it mints are the bearer of the KMS calls.
struct ServiceAccount {
  client_id: String,
  token_endpoint: String,
  /// The provider id tokens are cached under. None for candidates
  /// (a provider not created yet), which mint their own.
  provider: Option<String>,
}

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
  /// A bearer token (PAT or service account access token), or
  /// with a service account login its client secret.
  token: Option<ProviderCredential>,
  /// The mTLS access certificate identity.
  certificate: Option<CertificateSource>,
  /// The service account login, when `credential_id` names a
  /// client id: the bearer is then an access token it mints.
  service_account: Option<ServiceAccount>,
  /// A candidate's minted token (one mint per client).
  own_token: tokio::sync::Mutex<Option<SecretString>>,
}

impl Okms {
  /// A client on the provider's KMS domain, for the service key
  /// (None only validates the config). The credential comes from
  /// the decrypted inline credential (wrapped by a local
  /// bootstrap key), or the provider's credential files.
  pub fn from_provider(
    provider: &ProviderRecord,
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
        "OvhKms provider '{}' requires a bearer token or an mTLS access certificate",
        provider.name
      ));
    }
    let service_account = match &provider.credential_id {
      Some(client_id) => {
        if token.is_none() {
          return Err(anyhow!(
            "OvhKms provider '{}' names a service account \
            ('credential_id'), so its credential must be the client \
            secret",
            provider.name
          ));
        }
        Some(ServiceAccount {
          client_id: client_id.clone(),
          token_endpoint: provider
            .auth_endpoint
            .as_deref()
            .unwrap_or(DEFAULT_TOKEN_ENDPOINT)
            .trim_end_matches('/')
            .to_string(),
          provider: (!provider.id.0.is_empty())
            .then(|| provider.id.0.clone()),
        })
      }
      None => None,
    };
    Ok(Okms {
      endpoint: provider.endpoint.trim_end_matches('/').to_string(),
      kms_id: provider
        .kms_id
        .clone()
        .context("OvhKms provider missing 'kms_id'")?,
      key_id,
      token,
      certificate,
      service_account,
      own_token: tokio::sync::Mutex::new(None),
    })
  }

  /// Verify a service account login: mint an access token (a
  /// candidate's, or the provider's cached one). Nothing to verify
  /// for the other credentials: a bearer token or a certificate is
  /// only exercised by a KMS call ([Okms::decrypt_datakey]).
  pub async fn probe_login(&self) -> mogh_error::anyhow::Result<()> {
    if self.service_account.is_some() {
      self.access_token().await?;
    }
    Ok(())
  }

  /// The service account's access token: the provider's cached
  /// one, a candidate's own, or minted.
  async fn access_token(
    &self,
  ) -> mogh_error::anyhow::Result<SecretString> {
    let account = self
      .service_account
      .as_ref()
      .context("No service account login")?;
    let Some(provider) = &account.provider else {
      let mut own = self.own_token.lock().await;
      if let Some(token) = &*own {
        return Ok(token.clone());
      }
      let minted = self.mint(account).await?;
      *own = Some(minted.token.clone());
      return Ok(minted.token);
    };
    TOKENS
      .get_or_mint(
        &TokenKey {
          provider: provider.clone(),
          token_endpoint: account.token_endpoint.clone(),
          client_id: account.client_id.clone(),
        },
        || self.mint(account),
      )
      .await
  }

  /// Drop `token` from the cache: a KMS call it was refused for
  /// mints anew.
  async fn drop_access_token(&self, token: &SecretString) {
    let Some(account) = &self.service_account else {
      return;
    };
    match &account.provider {
      Some(provider) => {
        TOKENS
          .drop_token(
            &TokenKey {
              provider: provider.clone(),
              token_endpoint: account.token_endpoint.clone(),
              client_id: account.client_id.clone(),
            },
            token.expose_secret(),
          )
          .await;
      }
      None => {
        let mut own = self.own_token.lock().await;
        if own.as_ref().is_some_and(|own| {
          own.expose_secret() == token.expose_secret()
        }) {
          *own = None;
        }
      }
    }
  }

  /// The OAuth2 client credentials grant at the token endpoint,
  /// the client id and secret as basic auth: an access token and
  /// its lifetime (about an hour).
  async fn mint(
    &self,
    account: &ServiceAccount,
  ) -> mogh_error::anyhow::Result<CachedToken> {
    #[derive(Deserialize)]
    struct Minted {
      access_token: String,
      #[serde(default)]
      expires_in: Option<u64>,
    }
    let secret = self
      .token
      .as_ref()
      .context("No client secret")?
      .value()
      .await
      .context(
        "Failed to read the OVHcloud service account's client secret",
      )?;
    let request = http_client("OVHcloud token endpoint")?
      .post(&account.token_endpoint)
      .basic_auth(&account.client_id, Some(secret.expose_secret()))
      .form(&[
        ("grant_type", "client_credentials"),
        ("scope", "all"),
      ]);
    let minted: Minted = send_json(
      request,
      "OVHcloud token endpoint",
      "OVHcloud service account login failed (check the client id \
      and secret, 'credential_id' and the credential)",
      "Failed to parse the OVHcloud token response",
      SMALL_ANSWER_CAP,
    )
    .await?;
    let token = Zeroizing::new(minted.access_token);
    Ok(CachedToken::leased(
      SecretString::from(token.to_string()),
      Duration::from_secs(minted.expires_in.unwrap_or(3600)),
    ))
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
    let client = self.client().await?;
    // A service account's cached token the KMS refuses (revoked,
    // or expired early) is dropped and minted anew, once.
    if self.service_account.is_some() {
      let token = self.access_token().await?;
      let request = client.post(url.clone()).json(body);
      let response = crate::clients::send_request(
        request.bearer_auth(token.expose_secret()),
        "OVH KMS endpoint",
      )
      .await?;
      if response.status() == reqwest::StatusCode::UNAUTHORIZED {
        self.drop_access_token(&token).await;
        let token = self.access_token().await?;
        let request = client.post(url).json(body);
        return send_json(
          request.bearer_auth(token.expose_secret()),
          "OVH KMS endpoint",
          &format!("OVH KMS {operation} failed"),
          "Failed to parse OVH KMS response body",
          SMALL_ANSWER_CAP,
        )
        .await;
      }
      let response = crate::clients::ensure_success(
        response,
        &format!("OVH KMS {operation} failed"),
      )
      .await?;
      return crate::clients::read_json(
        response,
        SMALL_ANSWER_CAP,
        "Failed to parse OVH KMS response body",
      )
      .await;
    }
    let request = client.post(url).json(body);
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
      service_account: None,
      own_token: tokio::sync::Mutex::new(None),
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
      service_account: None,
      own_token: tokio::sync::Mutex::new(None),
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
      service_account: None,
      own_token: tokio::sync::Mutex::new(None),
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

  /// A service account login: the client id and secret buy an
  /// access token at the token endpoint, which the KMS calls carry
  /// as the bearer; one the KMS refuses is minted anew, once.
  #[tokio::test]
  async fn service_account_login_mints_the_bearer() {
    use crate::db::tests::cicada_mock::MockCore;
    use axum::http::StatusCode;
    use cicada_client::entities::provider::{
      ProviderId, ProviderKind,
    };
    let mock = MockCore::start().await;
    let decrypt = "/api/kms/v1/servicekey/key/datakey/decrypt";
    let plaintext =
      format!(r#"{{"plaintext": "{}"}}"#, BASE64.encode(&[7u8; 32]));
    mock.script(
      "/auth/oauth2/token",
      StatusCode::OK,
      r#"{"access_token": "sa-token", "expires_in": 3599, "token_type": "Bearer"}"#,
    );
    mock.script(decrypt, StatusCode::OK, &plaintext);
    let provider = ProviderRecord {
      serves: ProviderKind::OvhKms.serves().to_vec(),
      cache_ttl_secs: 120,
      poll_interval_secs: 300,
      last_sync: None,
      id: ProviderId(String::new()),
      name: String::from("sa"),
      kind: ProviderKind::OvhKms,
      endpoint: mock.endpoint(),
      auth_endpoint: Some(format!(
        "{}/auth/oauth2/token",
        mock.endpoint()
      )),
      kms_id: Some(String::from("kms")),
      credential_id: Some(String::from("client-id")),
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      credential_set: true,
      encryption_key: None,
      encryption_key_name: None,
      token_path: None,
      certificate_path: None,
      certificate_key_path: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      jwt_path: None,
      archived: None,
      created_at: Default::default(),
      updated_at: Default::default(),
    };
    let okms = Okms::from_provider(
      &provider,
      Some(String::from("key")),
      Some(KeyCredential {
        token: Some("client-secret".into()),
        certificate: None,
      }),
    )
    .unwrap();
    let key = okms.decrypt_datakey("blob").await.unwrap();
    assert_eq!(key.as_slice(), &[7u8; 32]);
    let mint = mock.seen_at("/auth/oauth2/token");
    assert_eq!(mint.len(), 1);
    assert_eq!(
      mint[0].header("authorization"),
      Some(
        format!(
          "Basic {}",
          BASE64.encode(b"client-id:client-secret")
        )
        .as_str()
      )
    );
    assert_eq!(
      std::str::from_utf8(&mint[0].body).unwrap(),
      "grant_type=client_credentials&scope=all"
    );
    let calls = mock.seen_at(decrypt);
    assert_eq!(
      calls[0].header("authorization"),
      Some("Bearer sa-token")
    );

    // Refused by the KMS: minted anew, once.
    mock.script(
      decrypt,
      StatusCode::UNAUTHORIZED,
      r#"{"error": "expired"}"#,
    );
    mock.script(
      "/auth/oauth2/token",
      StatusCode::OK,
      r#"{"access_token": "sa-token-2", "expires_in": 3599}"#,
    );
    mock.script(decrypt, StatusCode::OK, &plaintext);
    okms.decrypt_datakey("blob").await.unwrap();
    assert_eq!(mock.seen_at("/auth/oauth2/token").len(), 2);
    let calls = mock.seen_at(decrypt);
    assert_eq!(
      calls.last().unwrap().header("authorization"),
      Some("Bearer sa-token-2")
    );

    // A client id without the client secret is refused up front.
    let error = format!(
      "{:#}",
      Okms::from_provider(
        &provider,
        None,
        Some(KeyCredential {
          token: None,
          certificate: Some("pem".into()),
        }),
      )
      .err()
      .expect("refused")
    );
    assert!(error.contains("client secret"), "{error}");
  }
}
