//! The blocking client, [CicadaClient] (feature `sync`): the
//! methods of the async `cicada_client::CicadaClient` as blocking
//! `fn`s of the same names. The features are additive, so a build
//! may have both: enabling `sync` (as the device runtime of
//! Periphery and `cicada_loader` does) leaves the async client
//! async.

crate::request::client! {
  /// The blocking client of the Cicada Core API (feature `sync`):
  /// its request methods (`read`, `write`, `auth_login`, the api
  /// token calls, ...) are blocking `fn`s. The async
  /// `cicada_client::CicadaClient` (feature `async`) has the same
  /// methods as `async fn`s.
  ///
  /// It signs every request with an Ed25519 private key it never
  /// sends: a user's signing key ([CicadaClient::signing_key]), or a
  /// device, onboarding or recovery key ([CicadaClient::builder]).
  ///
  /// Not for the threads of an async runtime, where reqwest's
  /// blocking client panics as it blocks ([reqwest::blocking]). In
  /// async code, build, use and drop it inside
  /// `tokio::task::spawn_blocking`.
  async: [],
  await: [],
  client: reqwest::blocking::Client,
  response: reqwest::blocking::Response,
  requests: mogh_auth_client::request::blocking,
  test: test,
}
