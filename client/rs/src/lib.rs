//! # Cicada
//!
//! This is a client library for the Cicada Core API.
//! It contains:
//! - Definitions for the application [api] and [entities].
//! - Two clients to interact with the Cicada Core API, with the
//!   same methods: [CicadaClient], async (feature `async`, on by
//!   default), and [sync::CicadaClient], blocking (feature `sync`).
//! - Information on configuring Cicada [Core][entities::config::core] and [Periphery][entities::config::periphery].
//!
//! The clients sign every request with an Ed25519 private key they
//! never send: a user's signing key (the `private_key` the auth
//! api's `CreateSigningKey` returns, see `signing_key`), or a
//! device, onboarding or recovery key (`builder`). They do not log
//! in with a jwt or present an api key on their requests; their
//! token helpers (`create_api_token` and the others next to it)
//! take an api key pair or a token explicitly. See [api] for every
//! credential Core accepts and the two request body shapes.
//!
//! Their default http client follows no redirect and gives up on a
//! Core which doesn't answer: `CONNECT_TIMEOUT` (10 s) to connect,
//! `DEFAULT_REQUEST_TIMEOUT` (a minute) per request, which the
//! builder's `timeout` changes (or give it a reqwest client of your
//! own with `reqwest`).
//!
//! ## Features
//!
//! The features are additive: a client is the same whatever else
//! the build enables, so a crate using the async client keeps it
//! async next to one using the blocking client.
//!
//! - `async` (default): the async client, [CicadaClient], whose
//!   request methods (`read`, `write`, `auth_login`, the api token
//!   calls, ...) are `async fn`s. Without it (`default-features =
//!   false`) it is not compiled at all.
//! - `sync`: the blocking client, [sync::CicadaClient], with the
//!   same methods as blocking `fn`s. It can be enabled next to
//!   `async`.
//! - `ws`: the device websocket (`cicada_client::ws`), opened with
//!   `connect_ws` of the clients enabled next to it: it needs
//!   `async` or `sync`.
//! - `device`: the device runtime shared by Periphery and
//!   `cicada_loader` (`cicada_client::device`): onboarding, recovery,
//!   key rotation, the supervised websocket link. Implies `sync` and
//!   `ws`, not `async`.
//! - `logger`: requests carry the current span's trace context
//!   ([TRACEPARENT_HEADER]).
//! - `utoipa`: the OpenAPI schemas of the api.
//!
// A client the build leaves out is linked on docs.rs, which
// documents every feature.
#![cfg_attr(
  not(feature = "async"),
  doc = "[CicadaClient]: https://docs.rs/cicada_client/latest/cicada_client/struct.CicadaClient.html"
)]
#![cfg_attr(
  not(feature = "sync"),
  doc = "[sync::CicadaClient]: https://docs.rs/cicada_client/latest/cicada_client/sync/struct.CicadaClient.html"
)]

use http::Method;
use mogh_error::anyhow;
use mogh_pki::EncodedKeyPair;

pub use reqwest;

pub mod api;
pub mod entities;
mod redact;

#[cfg(feature = "utoipa")]
pub mod openapi;

#[cfg(any(feature = "async", feature = "sync"))]
mod request;
#[cfg(any(feature = "async", feature = "sync"))]
pub use request::{CONNECT_TIMEOUT, DEFAULT_REQUEST_TIMEOUT};

#[cfg(feature = "async")]
mod async_client;
#[cfg(feature = "async")]
pub use async_client::{CicadaClient, CicadaClientBuilder};

#[cfg(feature = "sync")]
pub mod sync;

#[cfg(all(feature = "ws", any(feature = "async", feature = "sync")))]
pub mod ws;
#[cfg(all(
  feature = "ws",
  not(any(feature = "async", feature = "sync"))
))]
compile_error!(
  "cicada_client's `ws` feature opens the websocket with a client: enable `async` or `sync` with it"
);

#[cfg(feature = "device")]
pub mod device;

// Dev dependencies of tests a feature set leaves out: tokio runs the
// async ones, the others serve the device runtime's
// (`device::core_tests`).
#[cfg(all(test, not(any(feature = "async", feature = "ws"))))]
use tokio as _;
#[cfg(all(test, not(feature = "device")))]
use {axum as _, mogh_auth_server as _, mogh_rate_limit as _};

/// How much of an http request body Core reads: the signed body
/// of a signed request (read before its signature is verified, the
/// auth server's `signed_request_body_limit`), and axum's default
/// body limit on the `/read` and `/write` JSON extractors. A larger
/// body is refused `413` before any handler runs, and the clients
/// refuse to send one ([RequestTooLarge]). The device websocket
/// carries messages up to
/// [MAX_MESSAGE_BYTES](crate::api::ws::MAX_MESSAGE_BYTES) instead.
pub const MAX_HTTP_BODY_BYTES: usize = 2 * 1024 * 1024;

/// A request the client refused to send: as serialized for its
/// transport (`size` bytes), it is over what that transport takes
/// (`limit`): [MAX_HTTP_BODY_BYTES] for the body of an http request,
/// [MAX_MESSAGE_BYTES](crate::api::ws::MAX_MESSAGE_BYTES) for a
/// device websocket message. Nothing was sent, so nothing was
/// handled.
///
/// Over http the error also carries `413` as its status (the
/// outermost context, as Core's answer would): it means what Core's
/// refusal of the body means. Over the websocket it carries no
/// status: there a `413` is Core refusing to send the response of a
/// request it handled, and an oversized message would have closed
/// the connection, failing every request in flight on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestTooLarge {
  /// The size of the request, in bytes.
  pub size: usize,
  /// What its transport takes, in bytes.
  pub limit: usize,
  /// Whether it was to go over the device websocket (else http).
  pub websocket: bool,
}

impl std::fmt::Display for RequestTooLarge {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    let RequestTooLarge {
      size,
      limit,
      websocket,
    } = self;
    let transport = if *websocket {
      "one websocket message"
    } else {
      "an http request (the websocket transport carries more)"
    };
    write!(
      f,
      "The request is {size} bytes, more than the {limit} bytes Core takes in {transport}: not sent"
    )
  }
}

impl std::error::Error for RequestTooLarge {}

/// The header a request carries its W3C trace context in
/// (`mogh_logger::TRACEPARENT_HEADER`). Sent with the `logger`
/// feature, when the process exports traces; other builds send
/// none.
pub const TRACEPARENT_HEADER: &str = mogh_logger::TRACEPARENT_HEADER;

/// The header carrying a signed request's
/// [ClientType](entities::ClientType).
pub const API_TYPE_HEADER: &str = "x-api-type";

/// The current span's `traceparent` to send with a request:
/// `mogh_logger::current_traceparent`, `None` without the `logger`
/// feature.
#[cfg(any(feature = "async", feature = "sync"))]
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
/// with. A hybrid signature by `keys`, the Ed25519 key and the
/// ML-DSA-65 key derived from it (both signatures over the
/// [hybrid message](SignedRequest::hybrid_message)), of `host`,
/// `method`, `path_and_query`, the current timestamp (unix millis),
/// a new random nonce and `body`:
///
/// - `host`: the host of the Core address the request is sent to
///   ([url_host]). Core accepts a request signed for its `host` or
///   one of its `extra_hosts`, and no other.
/// - `path_and_query`: the path Core receives (relative to its
///   address: a reverse proxy strips any prefix).
/// - `body`: exactly the bytes sent (empty for a `GET`, and for the
///   `GET /ws` upgrade).
///
/// Returns the [API_PUBLIC_KEY_HEADER], [API_PQ_PUBLIC_KEY_HEADER],
/// [API_HOST_HEADER], [API_TIMESTAMP_HEADER], [API_NONCE_HEADER] and
/// [API_SIGNATURE_HEADER] headers, to send with the client type in
/// [API_TYPE_HEADER]. Sign every attempt anew, right before sending:
/// Core refuses a request it has seen (its key, timestamp and
/// nonce), and one older than its tolerance. A request Core could
/// not accept (a host which is none, see [SignedRequest::check]) is
/// an error.
///
/// Core enrolls a key with the ML-DSA-65 key of its first request
/// signed with both (unless it was registered with its fingerprint,
/// [hybrid_public_key]): from then on it takes the key's requests
/// signed with both alone (`signed_request_post_quantum_signatures`).
pub fn signed_request_headers(
  keys: &EncodedKeyPair,
  host: &str,
  method: &Method,
  path_and_query: &str,
  body: &[u8],
) -> anyhow::Result<Vec<(&'static str, String)>> {
  mogh_auth_client::signature::signed_request_headers_with_keys(
    keys,
    host,
    method.as_str(),
    path_and_query,
    body,
  )
}

pub use mogh_auth_client::signature::{
  API_HOST_HEADER, API_NONCE_HEADER, API_PQ_PUBLIC_KEY_HEADER,
  API_PUBLIC_KEY_HEADER, API_SIGNATURE_HEADER, API_TIMESTAMP_HEADER,
  POST_QUANTUM_SIGNATURE_REQUIRED, SIGNED_AT_ANOTHER_TIME,
  SIGNED_FOR_ANOTHER_HOST, SignedRequest, url_host,
};

// Texts of the auth server which mogh_auth_client has no constant
// for. A test of Core compares them with what the auth server
// answers (`auth::signed_requests`).

/// The start of a `401` answer: Core has a different post-quantum key
/// for the key that signed the request.
pub const SIGNED_WITH_ANOTHER_POST_QUANTUM_KEY: &str =
  "Signed with another post-quantum key";

/// The start of a `401` answer: Core has no post-quantum key for the
/// key that signed the request. Core gives this answer only if it must
/// have one for each key
/// (`signed_request_post_quantum_signatures = "required"`).
pub const POST_QUANTUM_KEY_NOT_REGISTERED: &str =
  "This key is registered without its post-quantum key";

/// A part of a `401` answer: the request has a signature of the two
/// keys, but no [API_PQ_PUBLIC_KEY_HEADER]. The usual cause is a proxy
/// that removes the header.
pub const HYBRID_SIGNATURE_WITHOUT_KEY: &str =
  "it is a hybrid signature, which comes with X-API-PQ-PUBLIC-KEY";

/// The public key of `keys` as Core registers a key which signs
/// requests: `<public key>.<fingerprint>`, the Ed25519 public key
/// (base64 spki der) followed by the fingerprint of the ML-DSA-65
/// key derived from it. A key registered this way (a device's,
/// onboarding with `CreateDevice`, rotating with
/// `AddDevicePublicKey`, recovering with `RecoverDevice`) is
/// enrolled from the start: Core takes its requests signed with both
/// keys alone, as this client signs them. Only for a key pair whose
/// private key this side holds: the fingerprint is the holder's
/// proof-to-be, never derived from a public key.
pub fn hybrid_public_key(
  keys: &EncodedKeyPair,
) -> anyhow::Result<String> {
  keys
    .hybrid_public_key(mogh_pki::PkiKind::Signature)
    .map(|key| key.to_string())
}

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
  ///
  /// Also the 401 that is about the post-quantum half of the
  /// signature ([SIGNED_WITH_ANOTHER_POST_QUANTUM_KEY],
  /// [POST_QUANTUM_KEY_NOT_REGISTERED],
  /// [POST_QUANTUM_SIGNATURE_REQUIRED],
  /// [HYBRID_SIGNATURE_WITHOUT_KEY]). The error tells what to
  /// correct.
  OtherError(anyhow::Error),
}

/// Whether the answer the error `e` carries is Cicada Core's own:
/// its error body (a [Serror](mogh_error::Serror)), which the
/// clients' requests and the device websocket's make the error
/// from. Not so for whatever answers in Core's place, as the page of
/// a proxy or gateway in front of it (Traefik's `404 page not found`
/// while Core's container is down, a firewall's `403`): such an
/// answer carries its status as well (`downcast_ref::<StatusCode>()`),
/// but says nothing Core said. Nor for an error which is no answer
/// (Core not reached).
#[cfg(any(feature = "async", feature = "sync"))]
pub fn answered_by_core(e: &anyhow::Error) -> bool {
  e.downcast_ref::<request::CoreError>().is_some()
}

/// The error the clients make of an answer of Core's api which is no
/// success, with its error body: the status is the outermost
/// context (`downcast_ref::<StatusCode>()`), the message Core's
/// where the body is Core's error ([answered_by_core]), else the
/// body itself (as mogh_auth_client's `parse_response` makes it).
/// For a stand-in of Core's answer, eg. in a test.
#[cfg(any(feature = "async", feature = "sync"))]
pub fn answer_error(
  status: reqwest::StatusCode,
  body: &[u8],
) -> anyhow::Error {
  request::answer_error(status, body)
}

#[cfg(test)]
mod tests {
  use mogh_pki::{EncodedKeyPair, PkiKind, SpkiPublicKey};

  use super::{SignedRequest, http_address};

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

  /// The pinned request signature the Terraform provider's Go signer
  /// reproduces byte for byte (terraform/internal/client's test
  /// vector, mogh_auth_client's own, which `openssl pkeyutl -sign`
  /// reproduces too): it verifies here, as Core verifies requests,
  /// as the client key, and over nothing else.
  #[test]
  fn the_cross_language_signature_vector_verifies() {
    const CLIENT_PRIVATE: &str = "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";
    const CLIENT_PUBLIC: &str =
      "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";
    const SIGNATURE: &str = "6bjRdFlvAuIZdoF5TkwRxSbdaW4hlMGmr2/b8EA7kJk8kvlXlG/dCfaJv7BdFs25rxNJNvRIrlcl7/S7YuRcAg==";
    let body = br#"{"type":"GetUserId","params":{}}"#;
    let request =
      |path: &'static str, timestamp: i64| SignedRequest {
        host: "example.com",
        method: "POST",
        path_and_query: path,
        timestamp,
        nonce: "0123456789abcdef0123456789abcdef",
        body,
      };
    assert_eq!(
      request("/read?x=1", 1_718_000_000_000).message(),
      "MOGH1-ED25519\nexample.com\nPOST\n/read?x=1\n1718000000000\n0123456789abcdef0123456789abcdef\n1063e6f54ccbb0c3e238533021c0952c1cd6c646f177a3bd44b396d640d8a0d8"
    );
    let verify = |path: &'static str, timestamp: i64| {
      mogh_pki::signature::verify(
        &SpkiPublicKey::from(String::from(CLIENT_PUBLIC)),
        request(path, timestamp).message().as_bytes(),
        SIGNATURE,
      )
    };
    verify("/read?x=1", 1_718_000_000_000).unwrap();
    assert!(verify("/read?x=1", 1_718_000_000_001).is_err());
    assert!(verify("/write?x=1", 1_718_000_000_000).is_err());
    // Signing is deterministic: this key signs it the same again.
    let keys = EncodedKeyPair::from_private_key(
      PkiKind::Signature,
      CLIENT_PRIVATE,
    )
    .unwrap();
    assert_eq!(keys.public.as_str(), CLIENT_PUBLIC);
    assert_eq!(
      mogh_pki::signature::sign(
        &keys.private,
        request("/read?x=1", 1_718_000_000_000).message().as_bytes()
      )
      .unwrap(),
      SIGNATURE
    );
  }
}
