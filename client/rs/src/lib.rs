//! # Cicada
//!
//! This is a client library for the Cicada Core API.
//! It contains:
//! - Definitions for the application [api] and [entities].
//! - A [client][CicadaClient] to interact with the Cicada Core API.
//! - Information on configuring Cicada [Core][entities::config::core] and [Periphery][entities::config::periphery].
//!

use http::Method;
use mogh_error::anyhow::{self, Context as _};
use mogh_pki::{EncodedKeyPair, Pkcs8PrivateKey, PkiKind};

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

// The dev dependencies of the device runtime's tests
// (`device::core_tests`).
#[cfg(all(test, not(feature = "device")))]
use {axum as _, mogh_auth_server as _, mogh_rate_limit as _};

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
  /// The host of `address`, which every request is signed for
  /// ([url_host]).
  host: String,
  client_type: ClientType,
  /// The key pair requests are signed with (Ed25519).
  keys: EncodedKeyPair,
}

impl CicadaClient {
  /// The same client (address, client type, http client) signing
  /// with another private key: a periphery key rotation probes and
  /// then adopts its new key this way.
  pub fn with_private_key(
    &self,
    private_key: &Pkcs8PrivateKey,
  ) -> anyhow::Result<CicadaClient> {
    Ok(CicadaClient {
      reqwest: self.reqwest.clone(),
      address: self.address.clone(),
      auth_address: self.auth_address.clone(),
      host: self.host.clone(),
      client_type: self.client_type,
      keys: signing_keys(private_key)?,
    })
  }

  /// The host this client signs its requests for: the lowercase
  /// `host[:port]` of its address, without the port when it is the
  /// default of the scheme. Core accepts a request signed for its
  /// `host` or one of its `extra_hosts`.
  pub fn host(&self) -> &str {
    &self.host
  }

  /// Configure a client authenticating as the user owning the
  /// signing key `private_key` (an Ed25519 key in pkcs8, base64 der
  /// or pem: the `private_key` the auth api's `CreateSigningKey`
  /// returns, or one of a pair generated elsewhere whose public key
  /// was given to it), then finish with
  /// [CicadaClientBuilder::build]. Every request is signed with it
  /// (`X-API-TYPE: User`), the key itself is never sent.
  /// [auth_manage](Self::auth_manage) is signed too: Core lets a
  /// signing key do what an api key may there (the login provider /
  /// trusted issuer management of a super admin, deleting a key),
  /// not the account requests.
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
      reqwest: None,
    }
  }
}

/// The key pair of a private key requests are signed with: an
/// Ed25519 key. A key of another algorithm (an X25519 key) is
/// refused, saying so.
fn signing_keys(
  private_key: &Pkcs8PrivateKey,
) -> anyhow::Result<EncodedKeyPair> {
  EncodedKeyPair::from_private_key(
    PkiKind::Signature,
    private_key.as_str(),
  )
  .context(
    "Invalid private key: requests are signed with an Ed25519 key",
  )
}

/// Builder for [CicadaClient], created with [CicadaClient::builder].
pub struct CicadaClientBuilder<'a> {
  address: String,
  client_type: ClientType,
  private_key: &'a Pkcs8PrivateKey,
  reqwest: Option<ReqwestClient>,
}

impl CicadaClientBuilder<'_> {
  /// Use a custom reqwest client instead of the default, which
  /// follows no redirects: a signed request is made for one host and
  /// path, and whatever redirects it would get its body.
  pub fn reqwest(mut self, reqwest: ReqwestClient) -> Self {
    self.reqwest = Some(reqwest);
    self
  }

  /// The client. Nothing is requested from Core: a request is signed
  /// with the private key alone, for the host of the address.
  pub fn build(self) -> anyhow::Result<CicadaClient> {
    let CicadaClientBuilder {
      address,
      client_type,
      private_key,
      reqwest,
    } = self;
    let keys = signing_keys(private_key)?;
    let address = http_address(&address);
    let host = signed_host(&address)?;
    let reqwest = match reqwest {
      Some(reqwest) => reqwest,
      None => ReqwestClient::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("Failed to build the http client")?,
    };
    Ok(CicadaClient {
      reqwest,
      auth_address: format!("{address}/auth"),
      address,
      host,
      client_type,
      keys,
    })
  }
}

/// The host requests to the Core at `address` (normalized, see
/// [http_address]) are signed for ([url_host]).
///
/// An address carrying credentials (`https://user:password@host`) is
/// refused: they would go out as basic auth, which Core takes for
/// the credential of the request ahead of its signature. Errors
/// never repeat such an address.
fn signed_host(address: &str) -> anyhow::Result<String> {
  let credentials = reqwest::Url::parse(address).is_ok_and(|url| {
    !url.username().is_empty() || url.password().is_some()
  });
  if credentials {
    anyhow::bail!(
      "Invalid Core address: it carries credentials (user:password@), which a signed request can't be sent with"
    );
  }
  url_host(address).with_context(|| {
    // What failed to parse may hold credentials as well.
    if address.contains('@') {
      String::from("Invalid Core address")
    } else {
      format!("Invalid Core address '{address}'")
    }
  })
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

/// The headers of a signed request made now (a user's signing key,
/// a device / onboarding key / recovery key): the scheme of
/// mogh_auth_server's signed requests, which Core verifies them
/// with. An Ed25519 signature by `keys` over the
/// [message](SignedRequest::message) of `host`, `method`,
/// `path_and_query`, the current timestamp (unix millis), a new
/// random nonce and `body`:
///
/// - `host`: the host of the Core address the request is sent to
///   ([url_host]). Core accepts a request signed for its `host` or
///   one of its `extra_hosts`, and no other.
/// - `path_and_query`: the path Core receives (relative to its
///   address: a reverse proxy strips any prefix).
/// - `body`: exactly the bytes sent (empty for a `GET`, and for the
///   `GET /ws` upgrade).
///
/// Returns the [API_PUBLIC_KEY_HEADER], [API_HOST_HEADER],
/// [API_TIMESTAMP_HEADER], [API_NONCE_HEADER] and
/// [API_SIGNATURE_HEADER] headers, to send with the client type in
/// [API_TYPE_HEADER]. Sign every attempt anew, right before sending:
/// Core refuses a signature it has seen, and one older than its
/// tolerance. A request Core could not accept (a host which is none,
/// see [SignedRequest::check]) is an error.
pub fn signed_request_headers(
  keys: &EncodedKeyPair,
  host: &str,
  method: &Method,
  path_and_query: &str,
  body: &[u8],
) -> anyhow::Result<[(&'static str, String); 5]> {
  let timestamp = std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .context("Failed to get system timestamp, which is required for request signature")?
    .as_millis() as i64;
  let nonce = mogh_auth_client::signature::random_nonce()?;
  let request = SignedRequest {
    host,
    method: method.as_str(),
    path_and_query,
    timestamp,
    nonce: &nonce,
    body,
  };
  request.check()?;
  let signature = mogh_pki::signature::sign(
    &keys.private,
    request.message().as_bytes(),
  )
  .context("Failed to generate request signature")?;
  Ok([
    (API_PUBLIC_KEY_HEADER, keys.public.as_str().to_string()),
    (API_HOST_HEADER, host.to_string()),
    (API_TIMESTAMP_HEADER, timestamp.to_string()),
    (API_NONCE_HEADER, nonce),
    (API_SIGNATURE_HEADER, signature),
  ])
}

pub use mogh_auth_client::signature::{
  API_HOST_HEADER, API_NONCE_HEADER, API_PUBLIC_KEY_HEADER,
  API_SIGNATURE_HEADER, API_TIMESTAMP_HEADER, SIGNED_AT_ANOTHER_TIME,
  SIGNED_FOR_ANOTHER_HOST, SignedRequest, url_host,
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
  /// Other error. Also the 401 of a request Core says is signed
  /// for a host it is not configured as
  /// ([SIGNED_FOR_ANOTHER_HOST]), or at a time too far from its
  /// clock ([SIGNED_AT_ANOTHER_TIME]): then it is not the
  /// credentials which are refused, no key would get through.
  OtherError(anyhow::Error),
}

#[cfg(test)]
mod tests {
  use super::{http_address, signed_host};

  /// The host a client signs for is the one of its address, and an
  /// address with credentials is refused without repeating them.
  #[test]
  fn the_signed_host_is_the_host_of_the_address() {
    for (address, host) in [
      ("https://c.example.com", "c.example.com"),
      ("https://C.Example.com:443/prefix", "c.example.com"),
      ("http://localhost:9220", "localhost:9220"),
      ("http://cicada_core:9220", "cicada_core:9220"),
      ("http://[::1]:9220", "[::1]:9220"),
    ] {
      assert_eq!(
        signed_host(&http_address(address)).unwrap(),
        host,
        "{address}"
      );
    }
    for address in [
      "https://user:hunter2@c.example.com",
      "https://user@c.example.com",
      "user:hunter2@c.example.com",
      "https://user:hunter2@",
    ] {
      let e = signed_host(&http_address(address)).unwrap_err();
      let e = format!("{e:#}");
      assert!(e.starts_with("Invalid Core address"), "{e}");
      assert!(!e.contains("hunter2"), "{e}");
    }
    for address in
      ["ftp://c.example.com", "https://*.example.com", ""]
    {
      assert!(
        signed_host(&http_address(address)).is_err(),
        "{address}"
      );
    }
  }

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
