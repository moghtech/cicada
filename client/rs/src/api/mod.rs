//! # Cicada Core API
//!
//! Cicada Core exposes an RPC-like HTTP api using standard JSON
//! serialization: every request is a JSON `POST` to `/read` or
//! `/write`, following the schemas in [read] and [mod@write]. The
//! account requests (logins, api keys, signing keys) live under
//! `/auth` ([auth]).
//!
//! ## Request body
//!
//! The request type goes either in the body or in the path:
//! - `POST /read` (`/write`): the body names the request type
//!   (`type`) and carries its parameters (`params`).
//! - `POST /read/{REQUEST_NAME}` (`/write/{REQUEST_NAME}`): the
//!   body is the parameters alone.
//!
//! Both of these call [read::GetFilesystem]:
//! ```text
//! POST /read
//! { "type": "GetFilesystem", "params": { "id": "my-filesystem" } }
//!
//! POST /read/GetFilesystem
//! { "id": "my-filesystem" }
//! ```
//!
//! Send `Content-Type: application/json` with either form.
//!
//! ## Authentication
//!
//! Every request carries one credential:
//! - **Session jwt**: `Authorization: your_jwt` (bare, or after
//!   `Bearer`), the login session the UI uses.
//! - **Api key**: `X-Api-Key: your_api_key` and
//!   `X-Api-Secret: your_api_secret`. Created on the user profile
//!   page, with the full permissions of its user.
//! - **Api token**: `X-API-TOKEN: T_.._T`, or `Authorization:
//!   Bearer T_.._T`. [write::CreateApiToken] makes this short lived
//!   token from an api key or from a signing key. The key then
//!   authenticates only that one request.
//! - **Signed request**: an Ed25519 private key signs each request
//!   (the host, method, path, a timestamp, a nonce and the body's
//!   hash), sent as `X-API-PUBLIC-KEY`, `X-API-HOST`,
//!   `X-API-TIMESTAMP`, `X-API-NONCE` and `X-API-SIGNATURE`, with
//!   `X-API-TYPE` naming the kind of key: `User` (or no type) for a
//!   user's signing key, created with the auth api's
//!   `CreateSigningKey`, and `Device`, `OnboardingKey` or
//!   `RecoveryKey` for the keys devices own. The private key never
//!   leaves the client.
//!
//!   The client also signs with an ML-DSA-65 key, which it calculates
//!   from the private key. `X-API-PQ-PUBLIC-KEY` contains the public
//!   key of this second key, and `X-API-SIGNATURE` then contains the
//!   two signatures. Core rejects a request without the second
//!   signature if the key is enrolled for post-quantum signatures.
//!   Refer to [Signed requests](https://docs.mogh.tech/cicada/docs/integrations/api#signed-requests).
//!
//! The clients of this crate sign their requests (the async
//! `CicadaClient` and the blocking `sync::CicadaClient`, see the
//! [crate docs](crate)): `signing_key` builds one for a user's
//! signing key, `builder` for the device kinds. Api keys and tokens
//! reach them only through their token helpers, which take them
//! explicitly: `create_api_token` mints a token from an api key
//! pair, and `api_token_info` / `renew_api_token` /
//! `revoke_api_token` act on the token they are given. A client of
//! a signing key makes a token with a signed `write` of
//! [write::CreateApiToken]. The jwt, api
//! key and api token credentials are otherwise for other http
//! clients (curl, the TypeScript client).
//!
//! ## Curl Example
//!
//! Putting it all together, here is an example `curl` for
//! [write::CreateFilesystem], with an api key and the request type
//! in the path:
//!
//! ```text
//! curl --header "Content-Type: application/json" \
//!     --header "X-Api-Key: your_api_key" \
//!     --header "X-Api-Secret: your_api_secret" \
//!     --data '{ "name": "new-filesystem" }' \
//!     https://cicada.example.com/write/CreateFilesystem
//! ```
//!
//! ## Modules
//!
//! - [auth]: Requests relating to logging in / obtaining authentication tokens.
//! - [read]: Read only requests which retrieve data from Cicada.
//! - [mod@write]: Requests which alter data, like create / update / delete resources.
//! - [ws]: The messages of the device websocket (`/ws`).
//!
//! ## Errors
//!
//! Request errors will be returned with a JSON body containing information about the error.
//! They will have the following common format:
//! ```json
//! {
//!   "error": "top level error message",
//!   "trace": [
//!     "first traceback message",
//!     "second traceback message"
//!   ]
//! }
//! ```

use serde::Serialize;

pub mod read;
/// OpenAPI documentation for the Vault / OpenBao compatible API
/// (documentation stubs only, no typed request methods).
#[cfg(feature = "utoipa")]
pub mod vault;
pub mod write;
pub mod ws;

pub mod auth {
  pub use mogh_auth_client::api::*;
}

/// The body naming its request type, `{ "type": .., "params": .. }`
/// (see [Request body](self#request-body)), as the clients send it
/// to `/read`, `/write` and the auth management api, and over the
/// device websocket ([ws::WsRequest]). Serialized straight from the
/// request, `type` first (Core reads the type before the parameters,
/// without buffering them): never through a JSON tree, whose nodes
/// cost many times the text, and never panicking on a request which
/// doesn't serialize (a path which is not UTF-8), which is an error
/// of the request instead.
///
/// No `Debug`: the parameters may hold secrets.
#[derive(Serialize)]
pub(crate) struct RequestBody<'a, P> {
  /// The request type, eg. `GetFilesystem`.
  pub(crate) r#type: &'a str,
  /// Its parameters.
  pub(crate) params: P,
}
