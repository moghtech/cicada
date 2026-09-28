//! # Cicada
//!
//! This is a client library for the Cicada Core API.
//! It contains:
//! - Definitions for the application [api] and [entities].
//! - A [client][CicadaClient] to interact with the Cicada Core API.
//! - Information on configuring Cicada [Core][entities::config::core] and [Periphery][entities::config::periphery].
//!

use http::Method;
use mogh_error::anyhow;
use mogh_pki::{Pkcs8PrivateKey, SpkiPublicKey};

use crate::entities::ClientType;

pub use reqwest;

pub mod api;
pub mod entities;

#[cfg(feature = "utoipa")]
pub mod openapi;

#[cfg(feature = "ws")]
pub mod ws;

#[cfg(feature = "device")]
pub mod device;

mod request;

/// How much of an http request body Core reads: the signed body
/// of a signed request (read before its signature is verified, the
/// auth server's `signed_request_body_limit`), and axum's default
/// body limit on the `/read` and `/write` JSON extractors. A larger
/// body is refused `413` before any handler runs. The device
/// websocket carries messages up to
/// [MAX_MESSAGE_BYTES](crate::api::ws::MAX_MESSAGE_BYTES) instead.
pub const MAX_HTTP_BODY_BYTES: usize = 2 * 1024 * 1024;

/// The header a request carries its W3C trace context in
/// (`mogh_logger::TRACEPARENT_HEADER`). Sent with the `logger`
/// feature, when the process exports traces; other builds send
/// none.
pub const TRACEPARENT_HEADER: &str = "traceparent";

/// The current span's `traceparent` to send with a request:
/// `mogh_logger::current_traceparent`, `None` without the `logger`
/// feature.
pub(crate) fn current_traceparent() -> Option<String> {
  #[cfg(feature = "logger")]
  {
    mogh_logger::current_traceparent()
  }
  #[cfg(not(feature = "logger"))]
  {
    None
  }
}

#[cfg(not(feature = "blocking"))]
type ReqwestClient = reqwest::Client;
#[cfg(feature = "blocking")]
type ReqwestClient = reqwest::blocking::Client;

pub struct CicadaClient {
  reqwest: ReqwestClient,
  address: String,
  auth_address: String,
  client_type: ClientType,
  /// Raw private key
  private_key: [u8; 32],
  /// Raw public key
  core_public_key: [u8; 32],
}

impl CicadaClient {
  /// The same client (address, client type, Core public key, http
  /// client) signing with another private key: a periphery key
  /// rotation probes and then adopts its new key this way, without
  /// fetching Core's public key again.
  pub fn with_private_key(
    &self,
    private_key: &Pkcs8PrivateKey,
  ) -> anyhow::Result<CicadaClient> {
    Ok(CicadaClient {
      reqwest: self.reqwest.clone(),
      address: self.address.clone(),
      auth_address: self.auth_address.clone(),
      client_type: self.client_type,
      private_key: Pkcs8PrivateKey::maybe_raw_bytes(
        private_key.as_str(),
      )?,
      core_public_key: self.core_public_key,
    })
  }

  /// The raw X25519 public key of Core this client signs for.
  pub fn core_public_key(&self) -> [u8; 32] {
    self.core_public_key
  }

  /// The same client (address, client type, private key, http
  /// client) signing for another Core public key: a device whose
  /// Core now runs with another key pair adopts the new public key
  /// this way, keeping its own key.
  pub fn with_core_public_key(
    &self,
    core_public_key: [u8; 32],
  ) -> CicadaClient {
    CicadaClient {
      reqwest: self.reqwest.clone(),
      address: self.address.clone(),
      auth_address: self.auth_address.clone(),
      client_type: self.client_type,
      private_key: self.private_key,
      core_public_key,
    }
  }

  /// Configure a client authenticating as the user owning the
  /// signing key `private_key` (pkcs8, base64 der or pem: the
  /// `private_key` the auth api's `CreateSigningKey` returns, or
  /// one of a pair generated elsewhere whose public key was given
  /// to it), then finish with [CicadaClientBuilder::build]. Every
  /// request is signed with it (`X-API-TYPE: User`), the key itself
  /// is never sent. [auth_manage](Self::auth_manage) is signed too:
  /// Core lets a signing key do what an api key may there (the login
  /// provider / trusted issuer management of a super admin, deleting
  /// a key), not the account requests.
  pub fn signing_key(
    address: impl Into<String>,
    private_key: &Pkcs8PrivateKey,
  ) -> CicadaClientBuilder<'_> {
    Self::builder(address, ClientType::User, private_key)
  }

  /// Configure a new cicada client for the given
  /// address / client type / private key,
  /// then finish with [CicadaClientBuilder::build].
  pub fn builder(
    address: impl Into<String>,
    client_type: ClientType,
    private_key: &Pkcs8PrivateKey,
  ) -> CicadaClientBuilder<'_> {
    CicadaClientBuilder {
      address: address.into(),
      client_type,
      private_key,
      core_public_key: None,
      reqwest: None,
    }
  }
}

/// Builder for [CicadaClient], created with [CicadaClient::builder].
pub struct CicadaClientBuilder<'a> {
  address: String,
  client_type: ClientType,
  private_key: &'a Pkcs8PrivateKey,
  core_public_key: Option<&'a SpkiPublicKey>,
  reqwest: Option<ReqwestClient>,
}

impl<'a> CicadaClientBuilder<'a> {
  /// Provide the core public key up front.
  /// If not provided (or None), [build][Self::build]
  /// will query the cicada address for it.
  pub fn core_public_key(
    mut self,
    core_public_key: impl Into<Option<&'a SpkiPublicKey>>,
  ) -> Self {
    self.core_public_key = core_public_key.into();
    self
  }

  /// Use a custom reqwest client instead of the default.
  pub fn reqwest(mut self, reqwest: ReqwestClient) -> Self {
    self.reqwest = Some(reqwest);
    self
  }

  fn init(
    self,
  ) -> anyhow::Result<(CicadaClient, Option<&'a SpkiPublicKey>)> {
    let CicadaClientBuilder {
      address,
      client_type,
      private_key,
      core_public_key,
      reqwest,
    } = self;
    let private_key =
      Pkcs8PrivateKey::maybe_raw_bytes(private_key.as_str())?;
    let address = http_address(&address);
    let cicada = CicadaClient {
      reqwest: reqwest.unwrap_or_default(),
      auth_address: format!("{address}/auth"),
      address,
      client_type,
      private_key,
      core_public_key: Default::default(),
    };
    Ok((cicada, core_public_key))
  }

  #[cfg(not(feature = "blocking"))]
  pub async fn build(self) -> anyhow::Result<CicadaClient> {
    let (mut cicada, core_public_key) = self.init()?;
    // maybe load public key
    cicada.core_public_key = if let Some(pk) = core_public_key {
      SpkiPublicKey::maybe_pem_to_raw_bytes(pk.as_str())?
    } else {
      SpkiPublicKey::maybe_pem_to_raw_bytes(
        cicada.public_key().await?.as_str(),
      )?
    };
    Ok(cicada)
  }

  #[cfg(feature = "blocking")]
  pub fn build(self) -> anyhow::Result<CicadaClient> {
    let (mut cicada, core_public_key) = self.init()?;
    // maybe load public key
    cicada.core_public_key = if let Some(pk) = core_public_key {
      SpkiPublicKey::maybe_pem_to_raw_bytes(pk.as_str())?
    } else {
      SpkiPublicKey::maybe_pem_to_raw_bytes(
        cicada.public_key()?.as_str(),
      )?
    };
    Ok(cicada)
  }
}

/// Normalizes a configured Core address for HTTP requests: the
/// scheme is lowercased (`HTTPS://` is `https://`), a `ws(s)://`
/// address (the websocket is the primary transport, so users may
/// configure it that way) maps to `http(s)://`, an address without
/// a scheme defaults to `https://`, and a trailing slash is dropped
/// so path joins stay clean. The websocket url is derived from the
/// result, so `https` there means `wss`.
pub fn http_address(address: &str) -> String {
  let address = address.trim();
  let address = match address.split_once("://") {
    Some((scheme, rest)) => {
      match scheme.to_ascii_lowercase().as_str() {
        "wss" => format!("https://{rest}"),
        "ws" => format!("http://{rest}"),
        scheme => format!("{scheme}://{rest}"),
      }
    }
    None => format!("https://{address}"),
  };
  address.trim_end_matches('/').to_string()
}

/// What a request signature (a user's signing key, a device /
/// onboarding key / recovery key) covers: `{METHOD}|{path_and_query}|{timestamp}|{sha256(body)}`,
/// the scheme of mogh_auth_server's signed requests
/// ([mogh_auth_client::signature::pki_auth_prologue]), which Core
/// verifies them with. The body is the exact bytes sent (empty for
/// the `GET /ws` upgrade), the path and query as Core receives them.
///
/// Since 0.19 (mogh_auth 5): 0.18 and earlier signed
/// `{method}|{uri}|{timestamp}` without the body, which Core no
/// longer accepts, and the other way around. Core and its devices
/// upgrade together.
pub fn pki_auth_prologue(
  method: &Method,
  path_and_query: &str,
  timestamp: i64,
  body: &[u8],
) -> String {
  mogh_auth_client::signature::pki_auth_prologue(
    method.as_str(),
    path_and_query,
    timestamp,
    body,
  )
}

/// Signs a request made now for Core's raw X25519
/// `core_public_key`: the Noise signature over
/// [pki_auth_prologue] of `method`, `path_and_query`, the current
/// timestamp (unix millis) and `body`. `path_and_query` is the path
/// Core receives (relative to its address: a reverse proxy strips
/// any prefix), `body` exactly the bytes sent (empty for a `GET`).
/// Returns `(timestamp, signature)` for the [API_TIMESTAMP_HEADER]
/// and [API_SIGNATURE_HEADER] headers. Sign every attempt anew,
/// right before sending: Core refuses a signature it has seen, and
/// one older than its tolerance.
pub fn sign_request(
  private_key: &[u8; 32],
  core_public_key: &[u8; 32],
  method: &Method,
  path_and_query: &str,
  body: &[u8],
) -> anyhow::Result<(i64, String)> {
  use anyhow::Context;
  let timestamp = std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .context("Failed to get system timestamp, which is required for request signature")?
    .as_millis() as i64;
  let prologue =
    pki_auth_prologue(method, path_and_query, timestamp, body);
  let signature =
    mogh_pki::one_way::OneWayNoiseHandshake::new_initiator(
      private_key,
      core_public_key,
      prologue.as_bytes(),
    )
    .context("Failed to generate request handshake")?
    .generate_signature()
    .context("Failed to generate request signature")?;
  Ok((timestamp, signature))
}

pub use mogh_auth_client::signature::{
  API_SIGNATURE_HEADER, API_TIMESTAMP_HEADER,
};
pub use request::API_TYPE_HEADER;

/// Possible client states based on
/// authenticated call to [api::read::GetVersion].
pub enum CicadaClientState {
  /// Client is authenticated
  Ok,
  /// Client is being rate limited by IP,
  /// not necessarily with invalid credentials.
  RateLimited,
  /// Client is failing with unauthenticated
  /// credentials.
  NotAuthenticated,
  /// Other error
  OtherError(anyhow::Error),
}

#[cfg(test)]
mod tests {
  use super::http_address;

  #[test]
  fn http_address_normalizes_scheme_and_slash() {
    for (input, expected) in [
      ("http://localhost:9120", "http://localhost:9120"),
      ("https://c.example.com/", "https://c.example.com"),
      ("ws://localhost:9120", "http://localhost:9120"),
      ("wss://c.example.com/", "https://c.example.com"),
      (" wss://c.example.com ", "https://c.example.com"),
      ("c.example.com", "https://c.example.com"),
      ("localhost:9120/", "https://localhost:9120"),
      ("[::1]:9120", "https://[::1]:9120"),
      ("ftp://x", "ftp://x"),
      // Schemes are case-insensitive: normalized once, here, so
      // the websocket url derived from the result connects too.
      ("HTTPS://c.example.com", "https://c.example.com"),
      ("Http://localhost:9120", "http://localhost:9120"),
      ("WSS://c.example.com/", "https://c.example.com"),
      ("WS://localhost:9120", "http://localhost:9120"),
    ] {
      assert_eq!(http_address(input), expected, "{input}");
    }
  }
}
