//! HTTP clients for the external systems Cicada talks to:
//! Vault / OpenBao, OpenStack (Keystone + Barbican), the OVHcloud
//! KMS, and other Cicada Cores. The encryption-key, secret provider
//! and filesystem provider subsystems build on these, so the
//! clients (and the credential source types they share) live below
//! all of them.

use std::sync::OnceLock;
use std::time::Duration;

use mogh_encryption::Zeroizing;
use mogh_error::AddStatusCodeError as _;
use mogh_error::anyhow::{Context as _, anyhow};
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize};

pub mod barbican;
pub mod cicada;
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

/// Concurrent per-name remote calls of one Path mode batch, so a
/// file referencing hundreds of names does not open hundreds of
/// connections to the store at once.
pub(crate) const FAN_OUT: usize = 8;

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

/// How much of a remote error body is echoed into an error
/// string. A failed key load is cached for the key cache's
/// `FAILURE_TTL` (`crate::encryption::keys`), a failed git sync is
/// stored in `filesystems.last_error`, and the Test* requests
/// return them. An endpoint answering with megabytes must not
/// be stored.
const MAX_ERROR_BODY_BYTES: usize = 1024;

/// The remote error body as it goes into an error string: at most
/// [MAX_ERROR_BODY_BYTES], cut on a character boundary and marked
/// as cut.
fn truncated_body(mut body: String) -> String {
  if body.len() <= MAX_ERROR_BODY_BYTES {
    return body;
  }
  let end = (0..=MAX_ERROR_BODY_BYTES)
    .rev()
    .find(|at| body.is_char_boundary(*at))
    .unwrap_or_default();
  body.truncate(end);
  body.push_str("... (truncated)");
  body
}

/// Bail with `"{what} | {status} | {body}"` unless the response
/// succeeded: the error shape shared by every external call. The
/// body is capped, see [truncated_body].
pub(crate) async fn ensure_success(
  response: reqwest::Response,
  what: &str,
) -> mogh_error::anyhow::Result<reqwest::Response> {
  let status = response.status();
  if !status.is_success() {
    let body =
      truncated_body(response.text().await.unwrap_or_default());
    return Err(anyhow!("{what} | {status} | {body}"));
  }
  Ok(response)
}

/// Provider endpoints (secret / key / filesystem providers) never
/// carry URL userinfo: `https://<token>@github.com` is not a
/// supported credential path (credentials live in the provider's
/// `credential` / `token_path`), and an endpoint is guarded far
/// more loosely than a credential — it reaches every client that
/// can read a filesystem sourced from the provider (as `link`),
/// and rides along in connection error messages. 400 rather than
/// a quietly published token.
pub fn ensure_endpoint_no_userinfo(
  endpoint: &str,
) -> mogh_error::Result<()> {
  if endpoint_has_userinfo(endpoint) {
    return Err(
      anyhow!(
        "Endpoints must not carry credentials \
        (`scheme://user:password@host`). Use 'credential' / \
        'token_path' for the credential."
      )
      .status_code(axum::http::StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// A url of a trusted issuer or login provider (issuer, JWKS,
/// OIDC provider / redirect host) never carries URL userinfo
/// either: a key set and a discovery document are public by
/// design, so there is no credential to hold for them, and a
/// userinfo credential would rest in the configuration as
/// plaintext, go out as an `Authorization: Basic` header, and ride
/// along in fetch errors. `field` names the url in the 400; the
/// url itself is never echoed, it carries the credential.
pub fn ensure_url_no_userinfo(
  field: &str,
  url: &str,
) -> mogh_error::Result<()> {
  if endpoint_has_userinfo(url) {
    return Err(
      anyhow!(
        "'{field}' must not carry credentials \
        (`scheme://user:password@host`)"
      )
      .status_code(axum::http::StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// Whether the endpoint's authority carries userinfo. Only the
/// authority counts: an `@` after it belongs to the path or query
/// (`https://host/users/me@example.com`), and a string without a
/// scheme has no authority at all. What the http client makes of
/// it counts too: it reads `http:user:password@host` (no `//`) as
/// that host with credentials.
fn endpoint_has_userinfo(endpoint: &str) -> bool {
  let in_authority =
    endpoint.split_once("://").is_some_and(|(_, rest)| {
      rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
        .contains('@')
    });
  in_authority
    || reqwest::Url::parse(endpoint).is_ok_and(|url| {
      !url.username().is_empty() || url.password().is_some()
    })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn remote_error_bodies_are_capped() {
    assert_eq!(truncated_body(String::from("short")), "short");
    // Multi byte characters are never cut in half.
    let body = truncated_body("é".repeat(MAX_ERROR_BODY_BYTES));
    assert!(body.ends_with("... (truncated)"), "{body}");
    assert!(
      body.len() <= MAX_ERROR_BODY_BYTES + "... (truncated)".len(),
      "{}",
      body.len()
    );
    assert!(body.starts_with("éé"), "{body}");
  }

  #[test]
  fn endpoints_carrying_userinfo_are_refused() {
    for endpoint in [
      "https://token@github.com",
      "https://user:password@vault.example.com:8200",
      "https://user@host/path",
      "ssh://git@github.com",
      "https://:password@host",
      // No `//`: parsed as the host with credentials all the same.
      "http:user:password@vault.example.com",
    ] {
      assert!(
        ensure_endpoint_no_userinfo(endpoint).is_err(),
        "{endpoint}"
      );
    }
    for endpoint in [
      "https://vault.example.com:8200",
      // An `@` outside the authority is path / query, not a
      // credential.
      "https://example.com/users/me@example.com",
      "https://example.com/?to=me@example.com",
      "file:///var/lib/cicada/repos",
      "vault.example.com:8200",
    ] {
      assert!(
        ensure_endpoint_no_userinfo(endpoint).is_ok(),
        "{endpoint}"
      );
    }
  }

  #[test]
  fn urls_carrying_userinfo_are_refused_without_echoing_them() {
    let err = ensure_url_no_userinfo(
      "keys",
      "http://user:hunter2@idp.example.com/jwks",
    )
    .unwrap_err();
    assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
    let message = format!("{:#}", err.error);
    assert!(message.contains("'keys'"), "{message}");
    assert!(!message.contains("hunter2"), "{message}");
    assert!(
      ensure_url_no_userinfo(
        "issuer",
        "https://token.actions.githubusercontent.com"
      )
      .is_ok()
    );
    assert!(ensure_url_no_userinfo("redirect_host", "").is_ok());
    assert!(
      ensure_url_no_userinfo(
        "provider",
        "https:sso:pw@idp.example.com"
      )
      .is_err()
    );
  }
}
