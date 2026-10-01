use http::{Method, StatusCode};
use mogh_auth_client::api::{
  login::MoghAuthLoginRequest, manage::MoghAuthManageRequest,
};
use mogh_error::anyhow::{self, Context, anyhow};
use mogh_error::deserialize_error;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::json;

use crate::{
  CicadaClient,
  api::{read::CicadaReadRequest, write::CicadaWriteRequest},
};

#[cfg(not(feature = "blocking"))]
type ReqwestRequestBuilder = reqwest::RequestBuilder;
#[cfg(feature = "blocking")]
type ReqwestRequestBuilder = reqwest::blocking::RequestBuilder;

/// The header carrying a signed request's [ClientType](crate::entities::ClientType).
pub const API_TYPE_HEADER: &str = "x-api-type";

impl CicadaClient {
  /// Signs a request to `path` with `method`, the scheme every
  /// authenticated request shares (http `/read` / `/write` and the
  /// websocket upgrade): an Ed25519 signature over the
  /// [message](crate::SignedRequest::message) of this client's host,
  /// the method, path, the current timestamp, a new nonce and the
  /// sha256 of `body`, the exact bytes the request sends (empty for
  /// the upgrade). Returns the five headers which carry it
  /// ([crate::signed_request_headers]), to send with the client type
  /// in [API_TYPE_HEADER].
  pub(crate) fn sign(
    &self,
    method: &Method,
    path: &str,
    body: &[u8],
  ) -> anyhow::Result<[(&'static str, String); 5]> {
    crate::signed_request_headers(
      &self.keys, &self.host, method, path, body,
    )
  }

  #[cfg(not(feature = "blocking"))]
  pub async fn auth_login<T>(
    &self,
    request: T,
  ) -> anyhow::Result<T::Response>
  where
    T: Serialize + MoghAuthLoginRequest,
    T::Response: DeserializeOwned,
  {
    mogh_auth_client::request::login(
      &self.reqwest,
      &self.auth_address,
      request,
    )
    .await
  }

  #[cfg(feature = "blocking")]
  pub fn auth_login<T>(
    &self,
    request: T,
  ) -> anyhow::Result<T::Response>
  where
    T: Serialize + MoghAuthLoginRequest,
    T::Response: DeserializeOwned,
  {
    mogh_auth_client::request::blocking::login(
      &self.reqwest,
      &self.auth_address,
      request,
    )
  }

  /// A request of the auth management api (`/auth/manage`),
  /// signed like [read](Self::read) / [write](Self::write). Core
  /// accepts a user's signing key there
  /// ([CicadaClient::signing_key]) for what the auth server lets
  /// credentials without a login do: the caller's id, the login
  /// provider / trusted issuer listings and management (a super
  /// admin's key), deleting an api key or signing key. The account
  /// requests (passwords, 2fa, new keys) need a session (403), and
  /// device, onboarding and recovery keys are refused (403).
  #[cfg(not(feature = "blocking"))]
  pub async fn auth_manage<T>(
    &self,
    request: T,
  ) -> anyhow::Result<T::Response>
  where
    T: Serialize + MoghAuthManageRequest,
    T::Response: DeserializeOwned,
  {
    self.post(AUTH_MANAGE_PATH, manage_body(request)).await
  }

  /// A request of the auth management api (`/auth/manage`),
  /// signed like [read](Self::read) / [write](Self::write). Core
  /// accepts a user's signing key there
  /// ([CicadaClient::signing_key]) for what the auth server lets
  /// credentials without a login do: the caller's id, the login
  /// provider / trusted issuer listings and management (a super
  /// admin's key), deleting an api key or signing key. The account
  /// requests (passwords, 2fa, new keys) need a session (403), and
  /// device, onboarding and recovery keys are refused (403).
  #[cfg(feature = "blocking")]
  pub fn auth_manage<T>(
    &self,
    request: T,
  ) -> anyhow::Result<T::Response>
  where
    T: Serialize + MoghAuthManageRequest,
    T::Response: DeserializeOwned,
  {
    self.post(AUTH_MANAGE_PATH, manage_body(request))
  }

  #[cfg(not(feature = "blocking"))]
  pub async fn version(&self) -> anyhow::Result<String> {
    let res = self
      .reqwest
      .get(format!("{}/version", self.address))
      .send()
      .await
      .context("Failed to reach Cicada API")?;
    text_response(res, "/version").await
  }

  #[cfg(feature = "blocking")]
  pub fn version(&self) -> anyhow::Result<String> {
    let res = self
      .reqwest
      .get(format!("{}/version", self.address))
      .send()
      .context("Failed to reach Cicada API")?;
    text_response(res, "/version")
  }

  /// Core's public key (`/public_key`). It only identifies a Core:
  /// no request is signed for it, and no client needs it.
  #[cfg(not(feature = "blocking"))]
  pub async fn public_key(&self) -> anyhow::Result<String> {
    let res = self
      .reqwest
      .get(format!("{}/public_key", self.address))
      .send()
      .await
      .context("Failed to reach Cicada API")?;
    text_response(res, "/public_key").await
  }

  /// Core's public key (`/public_key`). It only identifies a Core:
  /// no request is signed for it, and no client needs it.
  #[cfg(feature = "blocking")]
  pub fn public_key(&self) -> anyhow::Result<String> {
    let res = self
      .reqwest
      .get(format!("{}/public_key", self.address))
      .send()
      .context("Failed to reach Cicada API")?;
    text_response(res, "/public_key")
  }

  #[cfg(not(feature = "blocking"))]
  pub async fn read<T>(
    &self,
    request: T,
  ) -> anyhow::Result<T::Response>
  where
    T: Serialize + CicadaReadRequest,
    T::Response: DeserializeOwned,
  {
    self
      .post(
        "/read",
        json!({
          "type": T::req_type(),
          "params": request
        }),
      )
      .await
  }

  #[cfg(feature = "blocking")]
  pub fn read<T>(&self, request: T) -> anyhow::Result<T::Response>
  where
    T: Serialize + CicadaReadRequest,
    T::Response: DeserializeOwned,
  {
    self.post(
      "/read",
      json!({
        "type": T::req_type(),
        "params": request
      }),
    )
  }

  #[cfg(not(feature = "blocking"))]
  pub async fn write<T>(
    &self,
    request: T,
  ) -> anyhow::Result<T::Response>
  where
    T: Serialize + CicadaWriteRequest,
    T::Response: DeserializeOwned,
  {
    self
      .post(
        "/write",
        json!({
          "type": T::req_type(),
          "params": request
        }),
      )
      .await
  }

  #[cfg(feature = "blocking")]
  pub fn write<T>(&self, request: T) -> anyhow::Result<T::Response>
  where
    T: Serialize + CicadaWriteRequest,
    T::Response: DeserializeOwned,
  {
    self.post(
      "/write",
      json!({
        "type": T::req_type(),
        "params": request
      }),
    )
  }

  /// A signed request to `endpoint` (`/read`, `/write`,
  /// `/auth/manage`): the JSON
  /// body, serialized once, and the signature headers over the
  /// host / method / endpoint / timestamp / nonce / body message.
  /// The signature covers exactly the bytes sent, so they are sent
  /// as signed (never re-serialized). Shared by every authenticated
  /// call in both the async and the blocking client.
  fn signed_post<B: Serialize>(
    &self,
    endpoint: &str,
    body: &B,
  ) -> anyhow::Result<ReqwestRequestBuilder> {
    let body = serde_json::to_vec(body)
      .context("Failed to serialize request body")?;
    let mut request = self
      .reqwest
      .post(format!("{}{endpoint}", self.address))
      .header(API_TYPE_HEADER, self.client_type.as_ref())
      .header("content-type", "application/json");
    for (header, value) in
      self.sign(&Method::POST, endpoint, &body)?
    {
      request = request.header(header, value);
    }
    // The current span's trace context, when this process exports
    // traces (see mogh_logger's trace context helpers): Core joins
    // its handling of the request to the caller's trace.
    let request = match crate::current_traceparent() {
      Some(traceparent) => {
        request.header(crate::TRACEPARENT_HEADER, traceparent)
      }
      None => request,
    };
    Ok(request.body(body))
  }

  /// A request is signed before it is sent, so the time to connect
  /// counts against Core's timestamp tolerance (a second by
  /// default). When Core says the timestamp is what it refuses
  /// ([SIGNED_AT_ANOTHER_TIME](crate::SIGNED_AT_ANOTHER_TIME), which
  /// it finds out before anything else and counts against nobody),
  /// the request goes out once more, signed anew, over a connection
  /// which is open by then ([Self::open_connection]).
  #[cfg(not(feature = "blocking"))]
  async fn post<B: Serialize, R: DeserializeOwned>(
    &self,
    endpoint: &str,
    body: B,
  ) -> anyhow::Result<R> {
    let send = || async {
      self
        .signed_post(endpoint, &body)?
        .send()
        .await
        .context("Failed to reach Cicada API")
    };
    let res = send().await?;
    if res.status() != StatusCode::UNAUTHORIZED {
      return json_response(res).await;
    }
    let refusal = error_text(res).await;
    if !refusal.contains(crate::SIGNED_AT_ANOTHER_TIME) {
      return Err(
        deserialize_error(refusal).context(StatusCode::UNAUTHORIZED),
      );
    }
    self.open_connection().await;
    json_response(send().await?).await
  }

  /// Makes sure a connection to Core is open, for a request signed
  /// anew to go out over at once. Core answers a timestamp it
  /// refuses on the headers alone: a body it did not read closed
  /// the connection the request came over, and the next request
  /// would be signed before another one is set up, as the first
  /// was. An unsigned `GET /version` opens it. Best effort.
  #[cfg(not(feature = "blocking"))]
  async fn open_connection(&self) {
    let _ = self.version().await;
  }

  /// A request is signed before it is sent, so the time to connect
  /// counts against Core's timestamp tolerance (a second by
  /// default). When Core says the timestamp is what it refuses
  /// ([SIGNED_AT_ANOTHER_TIME](crate::SIGNED_AT_ANOTHER_TIME), which
  /// it finds out before anything else and counts against nobody),
  /// the request goes out once more, signed anew, over a connection
  /// which is open by then ([Self::open_connection]).
  #[cfg(feature = "blocking")]
  fn post<B: Serialize, R: DeserializeOwned>(
    &self,
    endpoint: &str,
    body: B,
  ) -> anyhow::Result<R> {
    let send = || {
      self
        .signed_post(endpoint, &body)?
        .send()
        .context("Failed to reach Cicada API")
    };
    let res = send()?;
    if res.status() != StatusCode::UNAUTHORIZED {
      return json_response(res);
    }
    let refusal = error_text(res);
    if !refusal.contains(crate::SIGNED_AT_ANOTHER_TIME) {
      return Err(
        deserialize_error(refusal).context(StatusCode::UNAUTHORIZED),
      );
    }
    self.open_connection();
    json_response(send()?)
  }

  /// Makes sure a connection to Core is open, for a request signed
  /// anew to go out over at once. Core answers a timestamp it
  /// refuses on the headers alone: a body it did not read closed
  /// the connection the request came over, and the next request
  /// would be signed before another one is set up, as the first
  /// was. An unsigned `GET /version` opens it. Best effort.
  #[cfg(feature = "blocking")]
  fn open_connection(&self) {
    let _ = self.version();
  }

  /// Get client state based on an authenticated call to
  /// [GetVersion](crate::api::read::GetVersion).
  #[cfg(not(feature = "blocking"))]
  pub async fn get_client_state(&self) -> crate::CicadaClientState {
    let mut signed_anew = false;
    loop {
      let req = match self.signed_post("/read", &version_request()) {
        Ok(req) => req,
        Err(e) => return crate::CicadaClientState::OtherError(e),
      };
      let res = match req
        .send()
        .await
        .context("Failed to reach Cicada API")
      {
        Ok(res) => res,
        Err(e) => return crate::CicadaClientState::OtherError(e),
      };
      let status = res.status();
      if status.is_success() {
        return version_state(status, &error_text(res).await);
      }
      if status == StatusCode::TOO_MANY_REQUESTS {
        return crate::CicadaClientState::RateLimited;
      }
      let body = error_text(res).await;
      // The time to connect may have aged the timestamp: once more,
      // as [Self::post] does.
      if status == StatusCode::UNAUTHORIZED
        && !signed_anew
        && body.contains(crate::SIGNED_AT_ANOTHER_TIME)
      {
        signed_anew = true;
        continue;
      }
      return refused_state(status, body);
    }
  }

  /// Get client state based on an authenticated call to
  /// [GetVersion](crate::api::read::GetVersion).
  #[cfg(feature = "blocking")]
  pub fn get_client_state(&self) -> crate::CicadaClientState {
    let mut signed_anew = false;
    loop {
      let req = match self.signed_post("/read", &version_request()) {
        Ok(req) => req,
        Err(e) => return crate::CicadaClientState::OtherError(e),
      };
      let res = match req.send().context("Failed to reach Cicada API")
      {
        Ok(res) => res,
        Err(e) => return crate::CicadaClientState::OtherError(e),
      };
      let status = res.status();
      if status.is_success() {
        return version_state(status, &error_text(res));
      }
      if status == StatusCode::TOO_MANY_REQUESTS {
        return crate::CicadaClientState::RateLimited;
      }
      let body = error_text(res);
      // The time to connect may have aged the timestamp: once more,
      // as [Self::post] does.
      if status == StatusCode::UNAUTHORIZED
        && !signed_anew
        && body.contains(crate::SIGNED_AT_ANOTHER_TIME)
      {
        signed_anew = true;
        continue;
      }
      return refused_state(status, body);
    }
  }
}

/// How much of an error body is read: Core's errors are a few lines,
/// and whatever answers in its place is not read without end. So of
/// every answer which is no success: of a signed request, and of the
/// plain text endpoints. And of the authentication probe's success,
/// which is a line.
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

/// The body of an error response, up to [MAX_ERROR_BODY_BYTES].
/// Empty when it can't be read.
#[cfg(not(feature = "blocking"))]
async fn error_text(mut res: reqwest::Response) -> String {
  let mut body = Vec::new();
  while body.len() < MAX_ERROR_BODY_BYTES
    && let Ok(Some(chunk)) = res.chunk().await
  {
    let room = MAX_ERROR_BODY_BYTES - body.len();
    body.extend_from_slice(&chunk[..chunk.len().min(room)]);
  }
  String::from_utf8_lossy(&body).into_owned()
}

/// The body of an error response, up to [MAX_ERROR_BODY_BYTES].
/// Empty when it can't be read.
#[cfg(feature = "blocking")]
fn error_text(res: reqwest::blocking::Response) -> String {
  use std::io::Read as _;
  let mut body = Vec::new();
  let _ =
    res.take(MAX_ERROR_BODY_BYTES as u64).read_to_end(&mut body);
  String::from_utf8_lossy(&body).into_owned()
}

/// Where the auth management api is served, and signed for: the
/// path Core receives, under the address.
const AUTH_MANAGE_PATH: &str = "/auth/manage";

/// The body of an auth management request: the untyped root's
/// `{type, params}` (as mogh_auth_client sends it).
fn manage_body<T: Serialize + MoghAuthManageRequest>(
  request: T,
) -> serde_json::Value {
  json!({
    "type": T::req_type(),
    "params": request,
  })
}

/// The `/read` body probing authentication: GetVersion is the
/// cheapest authenticated request.
fn version_request() -> serde_json::Value {
  json!({
    "type": "GetVersion",
    "params": {},
  })
}

/// What a success of the authentication probe says: Core takes the
/// key where the answer is the one
/// [GetVersion](crate::api::read::GetVersion) gets. Anything else
/// with a success status is something answering in Core's place (a
/// maintenance page, a catch-all route), which says nothing of the
/// key: a device taking it for Core's word would switch to a key
/// Core never saw.
fn version_state(
  status: StatusCode,
  body: &str,
) -> crate::CicadaClientState {
  match serde_json::from_str::<crate::api::read::GetVersionResponse>(
    body,
  ) {
    Ok(_) => crate::CicadaClientState::Ok,
    Err(_) => crate::CicadaClientState::OtherError(
      anyhow!(
        "The answer to the authentication check is not one of Cicada Core: something else answers at this address"
      )
      .context(status),
    ),
  }
}

/// What a refusal of the authentication probe says. A 401 means
/// Core doesn't know the client's key, unless it answers that the
/// request is signed for a host Core is not configured as
/// ([SIGNED_FOR_ANOTHER_HOST](crate::SIGNED_FOR_ANOTHER_HOST)), or
/// at a time too far from its clock
/// ([SIGNED_AT_ANOTHER_TIME](crate::SIGNED_AT_ANOTHER_TIME)). No key
/// gets through then, so it is an error of its own, not credentials
/// to replace.
fn refused_state(
  status: StatusCode,
  body: String,
) -> crate::CicadaClientState {
  let unknown_key = status == StatusCode::UNAUTHORIZED
    && !body.contains(crate::SIGNED_FOR_ANOTHER_HOST)
    && !body.contains(crate::SIGNED_AT_ANOTHER_TIME);
  if unknown_key {
    crate::CicadaClientState::NotAuthenticated
  } else {
    crate::CicadaClientState::OtherError(
      deserialize_error(body).context(status),
    )
  }
}

/// The plain-text endpoints (`/version`, `/public_key`) return
/// their value only on success: a 4xx/5xx body (an error page, a
/// proxy response) must never be mistaken for one.
#[cfg(not(feature = "blocking"))]
async fn text_response(
  res: reqwest::Response,
  endpoint: &str,
) -> anyhow::Result<String> {
  let status = res.status();
  if status.is_success() {
    res
      .text()
      .await
      .with_context(|| format!("Failed to read {endpoint} response"))
  } else {
    Err(deserialize_error(error_text(res).await).context(status))
  }
}

/// The plain-text endpoints (`/version`, `/public_key`) return
/// their value only on success: a 4xx/5xx body (an error page, a
/// proxy response) must never be mistaken for one.
#[cfg(feature = "blocking")]
fn text_response(
  res: reqwest::blocking::Response,
  endpoint: &str,
) -> anyhow::Result<String> {
  let status = res.status();
  if status.is_success() {
    res
      .text()
      .with_context(|| format!("Failed to read {endpoint} response"))
  } else {
    Err(deserialize_error(error_text(res)).context(status))
  }
}

// ==============
// = API TOKENS =
// ==============

use crate::api::{
  read::{GetApiTokenInfo, GetApiTokenInfoResponse},
  write::{
    CreateApiToken, CreateApiTokenResponse, RenewApiToken,
    RenewApiTokenResponse, RevokeApiToken,
  },
};

/// Typed access to the short lived api token requests (see
/// [crate::api::write::CreateApiToken] and friends). They ride the
/// standard `/read` / `/write` dispatch, but with their own
/// credentials instead of the client's PKI identity: minting takes
/// the api key explicitly, and the self-ops present the token they
/// act on.
impl CicadaClient {
  #[cfg(not(feature = "blocking"))]
  pub async fn create_api_token(
    &self,
    key: &str,
    secret: &str,
    body: CreateApiToken,
  ) -> anyhow::Result<CreateApiTokenResponse> {
    let res = self
      .reqwest
      .post(format!("{}/write/CreateApiToken", self.address))
      .header("x-api-key", key)
      .header("x-api-secret", secret)
      .json(&body)
      .send()
      .await
      .context("Failed to reach Cicada API")?;
    json_response(res).await
  }

  #[cfg(feature = "blocking")]
  pub fn create_api_token(
    &self,
    key: &str,
    secret: &str,
    body: CreateApiToken,
  ) -> anyhow::Result<CreateApiTokenResponse> {
    let res = self
      .reqwest
      .post(format!("{}/write/CreateApiToken", self.address))
      .header("x-api-key", key)
      .header("x-api-secret", secret)
      .json(&body)
      .send()
      .context("Failed to reach Cicada API")?;
    json_response(res)
  }

  #[cfg(not(feature = "blocking"))]
  pub async fn api_token_info(
    &self,
    token: &str,
  ) -> anyhow::Result<GetApiTokenInfoResponse> {
    let res = self
      .reqwest
      .post(format!("{}/read/GetApiTokenInfo", self.address))
      .header("x-api-token", token)
      .json(&GetApiTokenInfo {})
      .send()
      .await
      .context("Failed to reach Cicada API")?;
    json_response(res).await
  }

  #[cfg(feature = "blocking")]
  pub fn api_token_info(
    &self,
    token: &str,
  ) -> anyhow::Result<GetApiTokenInfoResponse> {
    let res = self
      .reqwest
      .post(format!("{}/read/GetApiTokenInfo", self.address))
      .header("x-api-token", token)
      .json(&GetApiTokenInfo {})
      .send()
      .context("Failed to reach Cicada API")?;
    json_response(res)
  }

  #[cfg(not(feature = "blocking"))]
  pub async fn renew_api_token(
    &self,
    token: &str,
    body: RenewApiToken,
  ) -> anyhow::Result<RenewApiTokenResponse> {
    let res = self
      .reqwest
      .post(format!("{}/write/RenewApiToken", self.address))
      .header("x-api-token", token)
      .json(&body)
      .send()
      .await
      .context("Failed to reach Cicada API")?;
    json_response(res).await
  }

  #[cfg(feature = "blocking")]
  pub fn renew_api_token(
    &self,
    token: &str,
    body: RenewApiToken,
  ) -> anyhow::Result<RenewApiTokenResponse> {
    let res = self
      .reqwest
      .post(format!("{}/write/RenewApiToken", self.address))
      .header("x-api-token", token)
      .json(&body)
      .send()
      .context("Failed to reach Cicada API")?;
    json_response(res)
  }

  #[cfg(not(feature = "blocking"))]
  pub async fn revoke_api_token(
    &self,
    token: &str,
  ) -> anyhow::Result<()> {
    let res = self
      .reqwest
      .post(format!("{}/write/RevokeApiToken", self.address))
      .header("x-api-token", token)
      .json(&RevokeApiToken { id: None })
      .send()
      .await
      .context("Failed to reach Cicada API")?;
    json_response::<serde_json::Value>(res).await.map(|_| ())
  }

  #[cfg(feature = "blocking")]
  pub fn revoke_api_token(&self, token: &str) -> anyhow::Result<()> {
    let res = self
      .reqwest
      .post(format!("{}/write/RevokeApiToken", self.address))
      .header("x-api-token", token)
      .json(&RevokeApiToken { id: None })
      .send()
      .context("Failed to reach Cicada API")?;
    json_response::<serde_json::Value>(res).map(|_| ())
  }
}

/// The shared success / error handling of every JSON request: the
/// body on success, the deserialized server error (with the status
/// attached as context) otherwise.
#[cfg(not(feature = "blocking"))]
async fn json_response<R: DeserializeOwned>(
  res: reqwest::Response,
) -> anyhow::Result<R> {
  let status = res.status();
  if status.is_success() {
    match res.json().await {
      Ok(res) => Ok(res),
      Err(e) => Err(anyhow!("{e:#?}").context(status)),
    }
  } else {
    Err(deserialize_error(error_text(res).await).context(status))
  }
}

/// The shared success / error handling of every JSON request: the
/// body on success, the deserialized server error (with the status
/// attached as context) otherwise.
#[cfg(feature = "blocking")]
fn json_response<R: DeserializeOwned>(
  res: reqwest::blocking::Response,
) -> anyhow::Result<R> {
  let status = res.status();
  if status.is_success() {
    match res.json() {
      Ok(res) => Ok(res),
      Err(e) => Err(anyhow!("{e:#?}").context(status)),
    }
  } else {
    Err(deserialize_error(error_text(res)).context(status))
  }
}

#[cfg(test)]
mod tests {
  use mogh_pki::{EncodedKeyPair, PkiKind, SpkiPublicKey};

  use super::*;
  use crate::{
    API_HOST_HEADER, API_NONCE_HEADER, API_PUBLIC_KEY_HEADER,
    API_SIGNATURE_HEADER, API_TIMESTAMP_HEADER, CicadaClientState,
    SIGNED_AT_ANOTHER_TIME, SIGNED_FOR_ANOTHER_HOST, SignedRequest,
    entities::ClientType,
  };

  fn client(
    address: &str,
    client_type: ClientType,
    keys: &EncodedKeyPair,
  ) -> CicadaClient {
    CicadaClient::builder(address, client_type, &keys.private)
      .build()
      .unwrap()
  }

  /// The headers of a signed request, as Core reads them.
  struct Signed {
    public_key: String,
    host: String,
    timestamp: i64,
    nonce: String,
    signature: String,
  }

  impl Signed {
    fn of(
      headers: impl IntoIterator<Item = (String, String)>,
    ) -> Signed {
      let headers = headers.into_iter().collect::<Vec<_>>();
      let header = |name: &str| {
        headers
          .iter()
          .find(|(header, _)| header.eq_ignore_ascii_case(name))
          .unwrap_or_else(|| panic!("no {name} header"))
          .1
          .clone()
      };
      Signed {
        public_key: header(API_PUBLIC_KEY_HEADER),
        host: header(API_HOST_HEADER),
        timestamp: header(API_TIMESTAMP_HEADER).parse().unwrap(),
        nonce: header(API_NONCE_HEADER),
        signature: header(API_SIGNATURE_HEADER),
      }
    }

    /// Verifies the way Core's auth does (mogh_auth_server's
    /// middleware): with the public key the request names, over the
    /// message mogh_auth_client builds.
    fn verify(
      &self,
      host: &str,
      method: &str,
      path: &str,
      timestamp: i64,
      body: &[u8],
    ) -> anyhow::Result<()> {
      mogh_pki::signature::verify(
        &SpkiPublicKey::from(self.public_key.clone()),
        SignedRequest {
          host,
          method,
          path_and_query: path,
          timestamp,
          nonce: &self.nonce,
          body,
        }
        .message()
        .as_bytes(),
        &self.signature,
      )
    }
  }

  fn signed_by(headers: [(&'static str, String); 5]) -> Signed {
    Signed::of(
      headers
        .into_iter()
        .map(|(header, value)| (header.to_string(), value)),
    )
  }

  /// The one signing scheme every authenticated request shares
  /// verifies the way Core's auth does (mogh_auth_server's message,
  /// see [crate::signed_request_headers]): as this device, and over
  /// exactly the host, method, path, timestamp, nonce and body it
  /// was made for.
  #[test]
  fn signatures_verify_over_their_message() {
    let device =
      EncodedKeyPair::generate(PkiKind::Signature).unwrap();
    let client =
      client("http://localhost:9120", ClientType::Device, &device);
    let host = "localhost:9120";
    assert_eq!(client.host(), host);
    let body = serde_json::to_vec(&version_request()).unwrap();
    for (method, path, body) in [
      (Method::POST, "/read", body.as_slice()),
      // The websocket upgrade has no body.
      (Method::GET, "/ws", &[][..]),
    ] {
      let signed =
        signed_by(client.sign(&method, path, body).unwrap());
      let timestamp = signed.timestamp;
      // The request names the key which signed it, the device's, and
      // the host it is signed for.
      assert_eq!(signed.public_key, device.public.as_str());
      assert_eq!(signed.host, host);
      signed
        .verify(host, method.as_str(), path, timestamp, body)
        .unwrap();
      // Another host, path, timestamp, method or body does not
      // verify.
      for (host, method, path, timestamp, body) in [
        ("localhost:9121", method.as_str(), path, timestamp, body),
        ("localhost", method.as_str(), path, timestamp, body),
        (
          "cicada.example.com",
          method.as_str(),
          path,
          timestamp,
          body,
        ),
        (host, method.as_str(), "/write", timestamp, body),
        (host, method.as_str(), path, timestamp + 1, body),
        (host, "PUT", path, timestamp, body),
        (host, method.as_str(), path, timestamp, &b"{}"[..]),
      ] {
        assert!(
          signed.verify(host, method, path, timestamp, body).is_err(),
          "{host} {method} {path} {timestamp}"
        );
      }
      // Nor does another nonce, or another key.
      let other_nonce = Signed {
        nonce: String::from("0123456789abcdef0123456789abcdef"),
        ..signed_by(client.sign(&method, path, body).unwrap())
      };
      assert!(
        other_nonce
          .verify(
            host,
            method.as_str(),
            path,
            other_nonce.timestamp,
            body
          )
          .is_err()
      );
      let other_key = Signed {
        public_key: EncodedKeyPair::generate(PkiKind::Signature)
          .unwrap()
          .public
          .into_inner(),
        ..signed_by(client.sign(&method, path, body).unwrap())
      };
      assert!(
        other_key
          .verify(
            host,
            method.as_str(),
            path,
            other_key.timestamp,
            body
          )
          .is_err()
      );
    }
    // Every request has its own nonce, and so its own signature.
    let first =
      signed_by(client.sign(&Method::GET, "/ws", &[]).unwrap());
    let second =
      signed_by(client.sign(&Method::GET, "/ws", &[]).unwrap());
    assert_ne!(first.nonce, second.nonce);
    assert_ne!(first.signature, second.signature);
  }

  /// A request is signed for the host of the address it is sent to,
  /// as Core knows itself (`host`, `extra_hosts`): lowercase, without
  /// the port when it is the scheme's default, a path prefix or the
  /// scheme.
  #[test]
  fn requests_are_signed_for_the_host_of_the_address() {
    let keys = EncodedKeyPair::generate(PkiKind::Signature).unwrap();
    for (address, host) in [
      ("http://localhost:9120", "localhost:9120"),
      ("https://Cicada.Example.com/", "cicada.example.com"),
      ("https://cicada.example.com:443", "cicada.example.com"),
      ("https://cicada.example.com:8443", "cicada.example.com:8443"),
      ("https://cicada.example.com/prefix", "cicada.example.com"),
      // The websocket address of the same Core.
      ("wss://cicada.example.com", "cicada.example.com"),
      ("ws://localhost:9120", "localhost:9120"),
      // Without a scheme the address is https.
      ("cicada.example.com", "cicada.example.com"),
      ("[::1]:9120", "[::1]:9120"),
    ] {
      let client = client(address, ClientType::User, &keys);
      assert_eq!(client.host(), host, "{address}");
      let signed = signed_by(
        client.sign(&Method::POST, "/read", b"{}").unwrap(),
      );
      assert_eq!(signed.host, host, "{address}");
      signed
        .verify(host, "POST", "/read", signed.timestamp, b"{}")
        .unwrap();
    }
    // An address without a host, or with credentials (which would go
    // out as basic auth, ahead of the signature), is refused when the
    // client is built.
    for address in
      ["http://", "https://user:password@cicada.example.com"]
    {
      assert!(
        CicadaClient::builder(
          address,
          ClientType::User,
          &keys.private
        )
        .build()
        .is_err(),
        "{address}"
      );
    }
  }

  /// A 401 means a key Core doesn't know, unless Core says the
  /// request was made for another host or at another time: then no
  /// key gets through, and none is to be replaced.
  #[test]
  fn refusals_which_are_not_about_the_key_are_told_apart() {
    let state = |status, body: &str| {
      refused_state(
        status,
        serde_json::json!({ "error": body }).to_string(),
      )
    };
    assert!(matches!(
      state(StatusCode::UNAUTHORIZED, "Invalid client credentials"),
      CicadaClientState::NotAuthenticated
    ));
    assert!(matches!(
      refused_state(StatusCode::UNAUTHORIZED, String::new()),
      CicadaClientState::NotAuthenticated
    ));
    for (status, body) in [
      (
        StatusCode::UNAUTHORIZED,
        format!(
          "{SIGNED_FOR_ANOTHER_HOST}: 'cicada-core:9220' is none of the hosts it takes signed requests for"
        ),
      ),
      (
        StatusCode::UNAUTHORIZED,
        format!(
          "{SIGNED_AT_ANOTHER_TIME}: X-API-TIMESTAMP is 4000ms from it, 1000ms are tolerated"
        ),
      ),
      (StatusCode::FORBIDDEN, String::from("Device is disabled")),
      (StatusCode::INTERNAL_SERVER_ERROR, String::from("boom")),
    ] {
      let CicadaClientState::OtherError(e) = state(status, &body)
      else {
        panic!("{status} {body}");
      };
      assert_eq!(e.downcast_ref::<StatusCode>(), Some(&status));
      assert!(format!("{e:#}").contains(&body), "{e:#}");
    }
  }

  /// A success of the authentication probe is Core's where it is
  /// GetVersion's answer. A page of whatever answers in Core's place
  /// is no word on the key, with a success status or not.
  #[test]
  fn a_success_which_is_not_cores_authenticates_nothing() {
    assert!(matches!(
      version_state(StatusCode::OK, r#"{"version":"0.21.0"}"#),
      CicadaClientState::Ok
    ));
    for body in [
      "",
      "{}",
      "test",
      "<html><body>Back soon</body></html>",
      r#"{"error":"maintenance"}"#,
      r#"{"version":7}"#,
    ] {
      let CicadaClientState::OtherError(e) =
        version_state(StatusCode::OK, body)
      else {
        panic!("{body}");
      };
      assert_eq!(e.downcast_ref(), Some(&StatusCode::OK), "{body}");
      assert!(!format!("{e:#}").contains("Back soon"), "{e:#}");
    }
  }

  /// A signing key client ([CicadaClient::signing_key]) signs as a
  /// user (`X-API-TYPE: User`), and signs its auth management
  /// requests too: over the path Core receives them at
  /// (`/auth/manage`), with the untyped root's body.
  #[test]
  fn signing_key_clients_sign_auth_manage_as_users() {
    use mogh_auth_client::api::manage::GetUserId;

    let user = EncodedKeyPair::generate(PkiKind::Signature).unwrap();
    let client = CicadaClient::signing_key(
      "https://cicada.example.com/",
      &user.private,
    )
    .build()
    .unwrap();
    assert_eq!(client.client_type, ClientType::User);
    let request = client
      .signed_post(AUTH_MANAGE_PATH, &manage_body(GetUserId {}))
      .unwrap()
      .build()
      .unwrap();
    assert_eq!(
      request.url().as_str(),
      "https://cicada.example.com/auth/manage"
    );
    let header = |name: &str| {
      request
        .headers()
        .get(name)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string()
    };
    assert_eq!(header(API_TYPE_HEADER), "User");
    let body = request.body().unwrap().as_bytes().unwrap().to_vec();
    assert_eq!(
      serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
      json!({ "type": "GetUserId", "params": {} })
    );
    let signed =
      Signed::of(request.headers().iter().map(|(header, value)| {
        (header.to_string(), value.to_str().unwrap().to_string())
      }));
    assert_eq!(signed.public_key, user.public.as_str());
    signed
      .verify(
        "cicada.example.com",
        "POST",
        "/auth/manage",
        signed.timestamp,
        &body,
      )
      .unwrap();
  }

  /// Requests are signed with an Ed25519 key. An X25519 key is
  /// refused when the client is built, saying which key is needed.
  #[test]
  fn x25519_keys_are_refused() {
    let x25519 = EncodedKeyPair::generate(PkiKind::Mutual).unwrap();
    let err = CicadaClient::signing_key(
      "https://cicada.example.com",
      &x25519.private,
    )
    .build()
    .err()
    .unwrap();
    let err = format!("{err:#}");
    assert!(err.contains("Ed25519"), "{err}");
    assert!(err.contains("X25519"), "{err}");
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
    const SIGNATURE: &str = "Njr3/bBJ/8KlrrnfSauEu0CQZg8NvcK1WIeNqfC6kXri2ZHm3whO7Z8JINSNeknfgE4kFv9gfJbt4bu9TW1kAw==";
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
      "mogh-signed-request-v1\nexample.com\nPOST\n/read?x=1\n1718000000000\n0123456789abcdef0123456789abcdef\n1063e6f54ccbb0c3e238533021c0952c1cd6c646f177a3bd44b396d640d8a0d8"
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
