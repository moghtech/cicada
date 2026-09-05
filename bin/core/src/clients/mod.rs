//! HTTP clients for the external systems Cicada talks to:
//! Vault / OpenBao, OpenStack (Keystone + Barbican), and the
//! OVHcloud KMS. Both the encryption-key subsystem and the secret
//! provider subsystem build on these, so the clients (and the
//! credential source types they share) live below either of them.

use std::sync::OnceLock;
use std::time::Duration;

use mogh_encryption::Zeroizing;
use mogh_error::anyhow::{Context as _, anyhow};
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize};

pub mod barbican;
pub mod git;
pub mod okms;
pub mod vault;

/// A credential for an external system (Vault token / AppRole
/// secret id, Keystone application credential secret, OVH bearer
/// token): the path of a file on the Core host, read on use, or a
/// value held inline (decrypted from the database, or supplied
/// directly when testing a candidate config).
///
/// Values are [SecretString]s: wiped when dropped, redacted by
/// `Debug`, read through `expose_secret` at the call that sends
/// them.
pub enum ProviderCredential {
  File(String),
  Inline(SecretString),
}

impl ProviderCredential {
  /// The credential value: the inline value, or the trimmed
  /// contents of the file.
  pub async fn value(
    &self,
  ) -> mogh_error::anyhow::Result<SecretString> {
    match self {
      Self::Inline(value) => Ok(SecretString::from(
        value.expose_secret().trim().to_string(),
      )),
      Self::File(path) => {
        let contents = Zeroizing::new(
          tokio::fs::read_to_string(path)
            .await
            .context("Failed to read provider credential file")?,
        );
        Ok(SecretString::from(contents.trim().to_string()))
      }
    }
  }
}

/// The decrypted inline credential of a key provider, stored
/// JSON-serialized in the provider's credential envelope. Each
/// kind uses the parts it needs. The parts are [SecretString]s
/// (wiped on drop, redacted by `Debug`); serializing exposes them
/// only into the buffer that is encrypted right after.
#[derive(Debug, Clone, Deserialize)]
pub struct KeyCredential {
  /// OvhKms bearer token / Vault token (or AppRole secret id) /
  /// Barbican application credential secret.
  #[serde(default)]
  pub token: Option<SecretString>,
  /// OvhKms mTLS access certificate PEM, with its private key
  /// appended.
  #[serde(default)]
  pub certificate: Option<SecretString>,
}

impl Serialize for KeyCredential {
  fn serialize<S: serde::Serializer>(
    &self,
    serializer: S,
  ) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeStruct as _;
    let mut fields =
      serializer.serialize_struct("KeyCredential", 2)?;
    if let Some(token) = &self.token {
      fields.serialize_field("token", token.expose_secret())?;
    }
    if let Some(certificate) = &self.certificate {
      fields.serialize_field(
        "certificate",
        certificate.expose_secret(),
      )?;
    }
    fields.end()
  }
}

/// A key provider's token-shaped credential source: the decrypted
/// inline token, or the `token_path` file on the Core host.
pub fn key_provider_token(
  provider: &cicada_client::entities::key_provider::KeyProviderRecord,
  credential: Option<KeyCredential>,
) -> mogh_error::anyhow::Result<ProviderCredential> {
  match credential.and_then(|c| c.token) {
    Some(token) => Ok(ProviderCredential::Inline(token)),
    None => provider
      .token_path
      .clone()
      .map(ProviderCredential::File)
      .with_context(|| {
        format!(
          "Key provider '{}' has no credential (neither an inline credential nor 'token_path' is set)",
          provider.name
        )
      }),
  }
}

/// The client builder shared by the external system clients, for
/// clients needing extra configuration (eg. an mTLS identity).
pub(crate) fn http_client_builder() -> reqwest::ClientBuilder {
  reqwest::Client::builder().timeout(Duration::from_secs(30))
}

/// The reqwest client shared by the external system clients:
/// built once per process (the TLS root store is loaded on
/// build, and a shared client pools connections), handed out as
/// a cheap clone. Clients needing extra configuration build their
/// own from [http_client_builder].
pub(crate) fn http_client(
  what: &str,
) -> mogh_error::anyhow::Result<reqwest::Client> {
  static HTTP_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
  if let Some(client) = HTTP_CLIENT.get() {
    return Ok(client.clone());
  }
  let client = http_client_builder()
    .build()
    .with_context(|| format!("Failed to build {what} http client"))?;
  // A concurrent first build loses the race: its client is
  // dropped in favor of the stored one.
  Ok(HTTP_CLIENT.get_or_init(|| client).clone())
}

/// Bail with `"{what} | {status} | {body}"` unless the response
/// succeeded: the error shape shared by every external call.
pub(crate) async fn ensure_success(
  response: reqwest::Response,
  what: &str,
) -> mogh_error::anyhow::Result<reqwest::Response> {
  let status = response.status();
  if !status.is_success() {
    let body = response.text().await.unwrap_or_default();
    return Err(anyhow!("{what} | {status} | {body}"));
  }
  Ok(response)
}
