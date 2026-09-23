use std::{
  str::FromStr,
  time::{SystemTime, UNIX_EPOCH},
};

use http::{Method, StatusCode, Uri};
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
/// The header carrying a signed request's Noise signature.
pub(crate) const API_SIGNATURE_HEADER: &str = "x-api-signature";
/// The header carrying the timestamp (unix millis) the signature's
/// prologue covers.
pub(crate) const API_TIMESTAMP_HEADER: &str = "x-api-timestamp";

impl CicadaClient {
  /// Signs a request to `path` with `method`, the scheme every
  /// authenticated request shares (http `/read` / `/write` and the
  /// websocket upgrade): a Noise signature over the
  /// [prologue](crate::pki_auth_prologue) of method, path and the
  /// current timestamp. Returns `(timestamp, signature)`, for the
  /// [API_TIMESTAMP_HEADER] and [API_SIGNATURE_HEADER] headers
  /// (with the client type in [API_TYPE_HEADER]).
  pub(crate) fn sign(
    &self,
    method: &Method,
    path: &str,
  ) -> anyhow::Result<(i64, String)> {
    let timestamp = SystemTime::now()
      .duration_since(UNIX_EPOCH)
      .context("Failed to get system timestamp, which is required for request signature")?
      .as_millis() as i64;

    let prologue =
      pki_auth_prologue(method, &Uri::from_str(path)?, timestamp);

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
    mogh_auth_client::request::login(
      &self.reqwest,
      &self.auth_address,
      request,
    )
  }

  #[cfg(not(feature = "blocking"))]
  pub async fn auth_manage<T>(
    &self,
    request: T,
  ) -> anyhow::Result<T::Response>
  where
    T: Serialize + MoghAuthManageRequest,
    T::Response: DeserializeOwned,
  {
    mogh_auth_client::request::manage(
      &self.reqwest,
      &self.auth_address,
      request,
    )
    .await
  }

  #[cfg(feature = "blocking")]
  pub fn auth_manage<T>(
    &self,
    request: T,
  ) -> anyhow::Result<T::Response>
  where
    T: Serialize + MoghAuthManageRequest,
    T::Response: DeserializeOwned,
  {
    mogh_auth_client::request::manage(
      &self.reqwest,
      &self.auth_address,
      request,
    )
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

  /// A signed request to `endpoint` (`/read`, `/write`): the PKI
  /// signature headers over the method / endpoint / timestamp
  /// prologue, plus the JSON body. Shared by every authenticated
  /// call in both the async and the blocking client.
  fn signed_post<B: Serialize>(
    &self,
    endpoint: &str,
    body: &B,
  ) -> anyhow::Result<ReqwestRequestBuilder> {
    let (timestamp, signature) =
      self.sign(&Method::POST, endpoint)?;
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
    Ok(request.json(body))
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
  /// verifies the way Core's auth does: as this device, and over
  /// exactly the method, path and timestamp it was made for.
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
    let verify = |method: &Method,
                  path: &str,
                  timestamp: i64,
                  signature: &str| {
      let prologue = pki_auth_prologue(
        method,
        &Uri::from_str(path).unwrap(),
        timestamp,
      );
      OneWayNoiseHandshake::new_responder(
        &core_private,
        prologue.as_bytes(),
      )
      .unwrap()
      .validate_signature(signature)
    };
    for (method, path) in
      [(Method::POST, "/read"), (Method::GET, "/ws")]
    {
      let (timestamp, signature) =
        client.sign(&method, path).unwrap();
      let signer =
        verify(&method, path, timestamp, &signature).unwrap();
      assert_eq!(signer.as_str(), device.public.as_str());
      // Another path, or another timestamp, does not verify.
      assert!(
        verify(&method, "/write", timestamp, &signature).is_err()
      );
      assert!(
        verify(&method, path, timestamp + 1, &signature).is_err()
      );
    }
  }
}
