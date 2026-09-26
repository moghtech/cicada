use std::time::{SystemTime, UNIX_EPOCH};

use http::{Method, StatusCode};
use mogh_auth_client::api::{
  login::MoghAuthLoginRequest, manage::MoghAuthManageRequest,
};
use mogh_error::anyhow::{self, Context, anyhow};
use mogh_error::deserialize_error;
use mogh_pki::one_way::OneWayNoiseHandshake;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::json;

use crate::{
  CicadaClient,
  api::{read::CicadaReadRequest, write::CicadaWriteRequest},
  pki_auth_prologue,
};

#[cfg(not(feature = "blocking"))]
type ReqwestRequestBuilder = reqwest::RequestBuilder;
#[cfg(feature = "blocking")]
type ReqwestRequestBuilder = reqwest::blocking::RequestBuilder;

/// The header carrying a signed request's [ClientType](crate::entities::ClientType).
pub(crate) const API_TYPE_HEADER: &str = "x-api-type";
/// The header carrying a signed request's Noise signature, and the
/// one carrying the timestamp (unix millis) the signature's prologue
/// covers: mogh_auth's own, which Core verifies them with.
pub(crate) use mogh_auth_client::signature::{
  API_SIGNATURE_HEADER, API_TIMESTAMP_HEADER,
};

impl CicadaClient {
  /// Signs a request to `path` with `method`, the scheme every
  /// authenticated request shares (http `/read` / `/write` and the
  /// websocket upgrade): a Noise signature over the
  /// [prologue](crate::pki_auth_prologue) of method, path, the
  /// current timestamp and the sha256 of `body`, the exact bytes the
  /// request sends (empty for the upgrade). Returns
  /// `(timestamp, signature)`, for the [API_TIMESTAMP_HEADER] and
  /// [API_SIGNATURE_HEADER] headers (with the client type in
  /// [API_TYPE_HEADER]).
  pub(crate) fn sign(
    &self,
    method: &Method,
    path: &str,
    body: &[u8],
  ) -> anyhow::Result<(i64, String)> {
    let timestamp = SystemTime::now()
      .duration_since(UNIX_EPOCH)
      .context("Failed to get system timestamp, which is required for request signature")?
      .as_millis() as i64;

    let prologue = pki_auth_prologue(method, path, timestamp, body);

    let signature = OneWayNoiseHandshake::new_initiator(
      &self.private_key,
      &self.core_public_key,
      prologue.as_bytes(),
    )
    .context("Failed to generate request handshake")?
    .generate_signature()
    .context("Failed to generate request signature")?;

    Ok((timestamp, signature))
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
    let status = res.status();
    let text = res
      .text()
      .await
      .context("Failed to read /version response")?;
    text_response(status, text)
  }

  #[cfg(feature = "blocking")]
  pub fn version(&self) -> anyhow::Result<String> {
    let res = self
      .reqwest
      .get(format!("{}/version", self.address))
      .send()
      .context("Failed to reach Cicada API")?;
    let status = res.status();
    let text =
      res.text().context("Failed to read /version response")?;
    text_response(status, text)
  }

  #[cfg(not(feature = "blocking"))]
  pub async fn public_key(&self) -> anyhow::Result<String> {
    let res = self
      .reqwest
      .get(format!("{}/public_key", self.address))
      .send()
      .await
      .context("Failed to reach Cicada API")?;
    let status = res.status();
    let text = res
      .text()
      .await
      .context("Failed to read /public_key response")?;
    text_response(status, text)
  }

  #[cfg(feature = "blocking")]
  pub fn public_key(&self) -> anyhow::Result<String> {
    let res = self
      .reqwest
      .get(format!("{}/public_key", self.address))
      .send()
      .context("Failed to reach Cicada API")?;
    let status = res.status();
    let text =
      res.text().context("Failed to read /public_key response")?;
    text_response(status, text)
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
  /// body, serialized once, and the PKI signature headers over the
  /// method / endpoint / timestamp / body prologue. The signature
  /// covers exactly the bytes sent, so they are sent as signed
  /// (never re-serialized). Shared by every authenticated call in
  /// both the async and the blocking client.
  fn signed_post<B: Serialize>(
    &self,
    endpoint: &str,
    body: &B,
  ) -> anyhow::Result<ReqwestRequestBuilder> {
    let body = serde_json::to_vec(body)
      .context("Failed to serialize request body")?;
    let (timestamp, signature) =
      self.sign(&Method::POST, endpoint, &body)?;
    let request = self
      .reqwest
      .post(format!("{}{endpoint}", self.address))
      .header(API_TYPE_HEADER, self.client_type.as_ref())
      .header(API_SIGNATURE_HEADER, signature)
      .header(API_TIMESTAMP_HEADER, timestamp)
      .header("content-type", "application/json");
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

  #[cfg(not(feature = "blocking"))]
  async fn post<B: Serialize, R: DeserializeOwned>(
    &self,
    endpoint: &str,
    body: B,
  ) -> anyhow::Result<R> {
    let res = self
      .signed_post(endpoint, &body)?
      .send()
      .await
      .context("Failed to reach Cicada API")?;
    json_response(res).await
  }

  #[cfg(feature = "blocking")]
  fn post<B: Serialize, R: DeserializeOwned>(
    &self,
    endpoint: &str,
    body: B,
  ) -> anyhow::Result<R> {
    let res = self
      .signed_post(endpoint, &body)?
      .send()
      .context("Failed to reach Cicada API")?;
    json_response(res)
  }

  /// Get client state based on an authenticated call to
  /// [GetVersion](crate::api::read::GetVersion).
  #[cfg(not(feature = "blocking"))]
  pub async fn get_client_state(&self) -> crate::CicadaClientState {
    let req = match self.signed_post("/read", &version_request()) {
      Ok(req) => req,
      Err(e) => return crate::CicadaClientState::OtherError(e),
    };
    let res =
      match req.send().await.context("Failed to reach Cicada API") {
        Ok(res) => res,
        Err(e) => return crate::CicadaClientState::OtherError(e),
      };
    let status = res.status();
    if status.is_success() {
      return crate::CicadaClientState::Ok;
    }
    match status {
      StatusCode::TOO_MANY_REQUESTS => {
        crate::CicadaClientState::RateLimited
      }
      StatusCode::UNAUTHORIZED => {
        crate::CicadaClientState::NotAuthenticated
      }
      _ => match res.text().await {
        Ok(res) => crate::CicadaClientState::OtherError(
          deserialize_error(res).context(status),
        ),
        Err(e) => crate::CicadaClientState::OtherError(
          anyhow!("{e:?}").context(status),
        ),
      },
    }
  }

  /// Get client state based on an authenticated call to
  /// [GetVersion](crate::api::read::GetVersion).
  #[cfg(feature = "blocking")]
  pub fn get_client_state(&self) -> crate::CicadaClientState {
    let req = match self.signed_post("/read", &version_request()) {
      Ok(req) => req,
      Err(e) => return crate::CicadaClientState::OtherError(e),
    };
    let res = match req.send().context("Failed to reach Cicada API") {
      Ok(res) => res,
      Err(e) => return crate::CicadaClientState::OtherError(e),
    };
    let status = res.status();
    if status.is_success() {
      return crate::CicadaClientState::Ok;
    }
    match status {
      StatusCode::TOO_MANY_REQUESTS => {
        crate::CicadaClientState::RateLimited
      }
      StatusCode::UNAUTHORIZED => {
        crate::CicadaClientState::NotAuthenticated
      }
      _ => match res.text() {
        Ok(res) => crate::CicadaClientState::OtherError(
          deserialize_error(res).context(status),
        ),
        Err(e) => crate::CicadaClientState::OtherError(
          anyhow!("{e:?}").context(status),
        ),
      },
    }
  }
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

/// The plain-text endpoints (`/version`, `/public_key`) return
/// their value only on success: a 4xx/5xx body (an error page, a
/// proxy response) must never be mistaken for one.
fn text_response(
  status: StatusCode,
  text: String,
) -> anyhow::Result<String> {
  if status.is_success() {
    Ok(text)
  } else {
    Err(deserialize_error(text).context(status))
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
      .json(&RevokeApiToken {})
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
      .json(&RevokeApiToken {})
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
    match res.text().await {
      Ok(res) => Err(deserialize_error(res).context(status)),
      Err(e) => Err(anyhow!("{e:?}").context(status)),
    }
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
    match res.text() {
      Ok(res) => Err(deserialize_error(res).context(status)),
      Err(e) => Err(anyhow!("{e:?}").context(status)),
    }
  }
}

#[cfg(test)]
mod tests {
  use mogh_pki::{
    EncodedKeyPair, Pkcs8PrivateKey, PkiKind, SpkiPublicKey,
  };

  use super::*;
  use crate::entities::ClientType;

  /// The one signing scheme every authenticated request shares
  /// verifies the way Core's auth does (mogh_auth_server's
  /// prologue, see [crate::pki_auth_prologue]): as this device, and
  /// over exactly the method, path, timestamp and body it was made
  /// for.
  #[test]
  fn signatures_verify_over_their_prologue() {
    let device = EncodedKeyPair::generate(PkiKind::OneWay).unwrap();
    let core = EncodedKeyPair::generate(PkiKind::OneWay).unwrap();
    let client = CicadaClient {
      reqwest: Default::default(),
      address: String::from("http://localhost:9120"),
      auth_address: String::from("http://localhost:9120/auth"),
      client_type: ClientType::Device,
      private_key: Pkcs8PrivateKey::maybe_raw_bytes(
        device.private.as_str(),
      )
      .unwrap(),
      core_public_key: SpkiPublicKey::maybe_pem_to_raw_bytes(
        core.public.as_str(),
      )
      .unwrap(),
    };
    let core_private =
      Pkcs8PrivateKey::maybe_raw_bytes(core.private.as_str())
        .unwrap();
    let verify = |method: &str,
                  path: &str,
                  timestamp: i64,
                  body: &[u8],
                  signature: &str| {
      // The string mogh_auth_client builds, which the server side
      // (mogh_auth_server's middleware) verifies against.
      let prologue = mogh_auth_client::signature::pki_auth_prologue(
        method, path, timestamp, body,
      );
      OneWayNoiseHandshake::new_responder(
        &core_private,
        prologue.as_bytes(),
      )
      .unwrap()
      .validate_signature(signature)
    };
    let body = serde_json::to_vec(&version_request()).unwrap();
    for (method, path, body) in [
      (Method::POST, "/read", body.as_slice()),
      // The websocket upgrade has no body.
      (Method::GET, "/ws", &[][..]),
    ] {
      let (timestamp, signature) =
        client.sign(&method, path, body).unwrap();
      let signer =
        verify(method.as_str(), path, timestamp, body, &signature)
          .unwrap();
      assert_eq!(signer.as_str(), device.public.as_str());
      // Another path, timestamp, method or body does not verify.
      assert!(
        verify(
          method.as_str(),
          "/write",
          timestamp,
          body,
          &signature
        )
        .is_err()
      );
      assert!(
        verify(
          method.as_str(),
          path,
          timestamp + 1,
          body,
          &signature
        )
        .is_err()
      );
      assert!(
        verify("PUT", path, timestamp, body, &signature).is_err()
      );
      assert!(
        verify(method.as_str(), path, timestamp, b"{}", &signature)
          .is_err()
      );
      // The 0.18 prologue (no body) is not what is signed anymore.
      let legacy = format!("{method}|{path}|{timestamp}");
      assert!(
        OneWayNoiseHandshake::new_responder(
          &core_private,
          legacy.as_bytes(),
        )
        .unwrap()
        .validate_signature(&signature)
        .is_err()
      );
    }
  }

  /// A signing key client ([CicadaClient::signing_key]) signs as a
  /// user (`X-API-TYPE: User`), and signs its auth management
  /// requests too: over the path Core receives them at
  /// (`/auth/manage`), with the untyped root's body.
  #[test]
  fn signing_key_clients_sign_auth_manage_as_users() {
    use mogh_auth_client::api::manage::GetUserId;

    let user = EncodedKeyPair::generate(PkiKind::OneWay).unwrap();
    let core = EncodedKeyPair::generate(PkiKind::OneWay).unwrap();
    let builder = CicadaClient::signing_key(
      "https://cicada.example.com/",
      &user.private,
    );
    let (mut client, _) = builder.init().unwrap();
    client.core_public_key =
      SpkiPublicKey::maybe_pem_to_raw_bytes(core.public.as_str())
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
    let prologue = mogh_auth_client::signature::pki_auth_prologue(
      "POST",
      "/auth/manage",
      header(API_TIMESTAMP_HEADER).parse().unwrap(),
      &body,
    );
    let signer = OneWayNoiseHandshake::new_responder(
      &Pkcs8PrivateKey::maybe_raw_bytes(core.private.as_str())
        .unwrap(),
      prologue.as_bytes(),
    )
    .unwrap()
    .validate_signature(&header(API_SIGNATURE_HEADER))
    .unwrap();
    assert_eq!(signer.as_str(), user.public.as_str());
  }

  /// The pinned request signature the Terraform provider's Go signer
  /// reproduces byte for byte (terraform/internal/client's test
  /// vector, a fixed ephemeral key): it verifies here, as Core
  /// verifies requests, as the client key, and over nothing else.
  #[test]
  fn the_cross_language_signature_vector_verifies() {
    const SERVER_PRIVATE: &str = "MC4CAQAwBQYDK2VuBCIEICUrB68BfYHLCVHbSMVZNaTq1yk/xRf6c4TZ6mP/DWAR";
    const CLIENT_PUBLIC: &str =
      "MCowBQYDK2VuAyEAwRo9XrP09PWCyhRx4XU6CTS25fUbwYrhYRDHVidVOnw=";
    const SIGNATURE: &str = "TTzDPpkGmOBB7aGeWM6BsxKY/vTUZP9ii+yTxHo+1VnMVcr164Voi4A8FJFjNQJ9Mqpaw2JeA12pDcf+Yc/kZq3e30pNIJM+J/CpCfr3AalyaFBlprLXJjZffmde6Xnx";
    let body = br#"{"type":"GetVersion","params":{}}"#;
    let verify = |method: &str, path: &str, timestamp: i64| {
      let prologue = mogh_auth_client::signature::pki_auth_prologue(
        method, path, timestamp, body,
      );
      OneWayNoiseHandshake::new_responder(
        &Pkcs8PrivateKey::maybe_raw_bytes(SERVER_PRIVATE).unwrap(),
        prologue.as_bytes(),
      )
      .unwrap()
      .validate_signature(SIGNATURE)
    };
    assert_eq!(
      mogh_auth_client::signature::pki_auth_prologue(
        "POST",
        "/read/GetVersion",
        1_758_800_000_000,
        body
      ),
      "POST|/read/GetVersion|1758800000000|9a32eb668c1e00294f355cdd9afcf4be7a1e014327deee6c830b70490c9b8f47"
    );
    let signer =
      verify("POST", "/read/GetVersion", 1_758_800_000_000).unwrap();
    assert_eq!(signer.as_str(), CLIENT_PUBLIC);
    assert!(
      verify("POST", "/read/GetVersion", 1_758_800_000_001).is_err()
    );
    assert!(
      verify("POST", "/write/GetVersion", 1_758_800_000_000).is_err()
    );
  }
}
