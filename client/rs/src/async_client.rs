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
  request: reqwest::RequestBuilder,
  response: reqwest::Response,
  login: mogh_auth_client::request::login,
  test: tokio::test,
}

/// The body of an error response, up to
/// [MAX_ERROR_BODY_BYTES](crate::request::MAX_ERROR_BODY_BYTES).
/// Empty when it can't be read.
async fn error_text(mut res: reqwest::Response) -> String {
  use crate::request::MAX_ERROR_BODY_BYTES;
  let mut body = Vec::new();
  while body.len() < MAX_ERROR_BODY_BYTES
    && let Ok(Some(chunk)) = res.chunk().await
  {
    let room = MAX_ERROR_BODY_BYTES - body.len();
    body.extend_from_slice(&chunk[..chunk.len().min(room)]);
  }
  String::from_utf8_lossy(&body).into_owned()
}
