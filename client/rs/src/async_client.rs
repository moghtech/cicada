//! The async client, [CicadaClient] (feature `async`).

crate::request::client! {
  /// The async client of the Cicada Core API (feature `async`, on
  /// by default): its request methods (`read`, `write`,
  /// `auth_login`, the api token calls, ...) are `async fn`s.
  /// `sync::CicadaClient` (feature `sync`) has the same methods,
  /// blocking.
  ///
  /// It signs every request with an Ed25519 private key it never
  /// sends: a user's signing key ([CicadaClient::signing_key]), or a
  /// device, onboarding or recovery key ([CicadaClient::builder]).
  async: [async],
  await: [.await],
  client: reqwest::Client,
  response: reqwest::Response,
  requests: mogh_auth_client::request,
  test: tokio::test,
}
