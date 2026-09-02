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

impl CicadaClient {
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
    let text = res
      .text()
      .context("Failed to read /version response")?;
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
    let text = res
      .text()
      .context("Failed to read /public_key response")?;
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

  #[cfg(not(feature = "blocking"))]
  async fn post<
    B: Serialize + std::fmt::Debug,
    R: DeserializeOwned,
  >(
    &self,
    endpoint: &str,
    body: B,
  ) -> anyhow::Result<R> {
    let timestamp = SystemTime::now()
      .duration_since(UNIX_EPOCH)?
      .as_millis() as i64;

    let prologue = pki_auth_prologue(
      &Method::POST,
      &Uri::from_str(endpoint)?,
      timestamp,
    );

    let mut handshake = OneWayNoiseHandshake::new_initiator(
      &self.private_key,
      &self.core_public_key,
      prologue.as_bytes(),
    )?;

    let signature = handshake.generate_signature()?;

    let req = self
      .reqwest
      .post(format!("{}{endpoint}", self.address))
      .header("x-api-type", self.client_type.as_ref())
      .header("x-api-signature", signature)
      .header("x-api-timestamp", timestamp)
      .header("content-type", "application/json")
      .json(&body);

    let res =
      req.send().await.context("Failed to reach Cicada API")?;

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

  #[cfg(feature = "blocking")]
  fn post<B: Serialize + std::fmt::Debug, R: DeserializeOwned>(
    &self,
    endpoint: &str,
    body: B,
  ) -> anyhow::Result<R> {
    let timestamp = SystemTime::now()
      .duration_since(UNIX_EPOCH)?
      .as_millis() as i64;

    let prologue = pki_auth_prologue(
      &Method::POST,
      &Uri::from_str(endpoint)?,
      timestamp,
    );

    let mut handshake = OneWayNoiseHandshake::new_initiator(
      &self.private_key,
      &self.core_public_key,
      prologue.as_bytes(),
    )?;

    let signature = handshake.generate_signature()?;

    let req = self
      .reqwest
      .post(format!("{}{endpoint}", self.address))
      .header("x-api-type", self.client_type.as_ref())
      .header("x-api-signature", signature)
      .header("x-api-timestamp", timestamp)
      .header("content-type", "application/json")
      .json(&body);

    let res = req.send().context("Failed to reach Cicada API")?;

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

  /// Get client state based on
  /// authenticated call to [api::read::GetVersion].
  #[cfg(not(feature = "blocking"))]
  pub async fn get_client_state(&self) -> crate::CicadaClientState {
    let timestamp = match SystemTime::now()
      .duration_since(UNIX_EPOCH)
      .context("Failed to get system timestamp, which is required for request signature")
    {
      Ok(ts) => ts.as_millis() as i64,
      Err(e) => return crate::CicadaClientState::OtherError(e),
    };

    let prologue = pki_auth_prologue(
      &Method::POST,
      // Safe unwrap, /read is valid Uri
      &Uri::from_str("/read").unwrap(),
      timestamp,
    );

    let signature = match OneWayNoiseHandshake::new_initiator(
      &self.private_key,
      &self.core_public_key,
      prologue.as_bytes(),
    )
    .context("Failed to generate request handshake")
    .and_then(|mut handshake| {
      handshake
        .generate_signature()
        .context("Failed to generate request signature")
    }) {
      Ok(signature) => signature,
      Err(e) => return crate::CicadaClientState::OtherError(e),
    };

    let req = self
      .reqwest
      .post(format!("{}/read", self.address))
      .header("x-api-type", self.client_type.as_ref())
      .header("x-api-signature", signature)
      .header("x-api-timestamp", timestamp)
      .header("content-type", "application/json")
      .json(&json!({
        "type": "GetVersion",
        "params": {},
      }));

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

  /// Get client state based on
  /// authenticated call to [api::read::GetVersion].
  #[cfg(feature = "blocking")]
  pub fn get_client_state(&self) -> crate::CicadaClientState {
    let timestamp = match SystemTime::now()
      .duration_since(UNIX_EPOCH)
      .context("Failed to get system timestamp, which is required for request signature")
    {
      Ok(ts) => ts.as_millis() as i64,
      Err(e) => return crate::CicadaClientState::OtherError(e),
    };

    let prologue = pki_auth_prologue(
      &Method::POST,
      // Safe unwrap, /read is valid Uri
      &Uri::from_str("/read").unwrap(),
      timestamp,
    );

    let signature = match OneWayNoiseHandshake::new_initiator(
      &self.private_key,
      &self.core_public_key,
      prologue.as_bytes(),
    )
    .context("Failed to generate request handshake")
    .and_then(|mut handshake| {
      handshake
        .generate_signature()
        .context("Failed to generate request signature")
    }) {
      Ok(signature) => signature,
      Err(e) => return crate::CicadaClientState::OtherError(e),
    };

    let req = self
      .reqwest
      .post(format!("{}/read", self.address))
      .header("x-api-type", self.client_type.as_ref())
      .header("x-api-signature", signature)
      .header("x-api-timestamp", timestamp)
      .header("content-type", "application/json")
      .json(&json!({
        "type": "GetVersion",
        "params": {},
      }));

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
    token_response(res).await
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
    token_response_blocking(res)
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
    token_response(res).await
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
    token_response_blocking(res)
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
    token_response(res).await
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
    token_response_blocking(res)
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
    token_response::<serde_json::Value>(res).await.map(|_| ())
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
    token_response_blocking::<serde_json::Value>(res).map(|_| ())
  }
}

/// The shared success / error handling of the token requests,
/// matching [CicadaClient::post].
#[cfg(not(feature = "blocking"))]
async fn token_response<R: DeserializeOwned>(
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

/// The shared success / error handling of the token requests,
/// matching [CicadaClient::post].
#[cfg(feature = "blocking")]
fn token_response_blocking<R: DeserializeOwned>(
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
