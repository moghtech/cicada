//! What the two clients share: the async one (`CicadaClient`,
//! feature `async`) and the blocking one (`sync::CicadaClient`,
//! feature `sync`). Where requests go and how they are signed
//! ([Signer]), the bodies, the reading of Core's answers, and
//! [client], the one source both clients and their request methods
//! are written out from.

use http::{Method, StatusCode};
use mogh_error::anyhow::{self, Context as _, anyhow};
use mogh_error::deserialize_error;
use mogh_pki::{EncodedKeyPair, Pkcs8PrivateKey, PkiKind};
use serde::Serialize;
use serde_json::json;

use crate::{
  API_TYPE_HEADER, CicadaClientState, entities::ClientType,
};

/// Where a client's requests go and how they are signed, whichever
/// http client sends them.
pub(crate) struct Signer {
  /// Core's address, normalized ([crate::http_address]).
  pub(crate) address: String,
  /// Where the auth api is served: `{address}/auth`.
  pub(crate) auth_address: String,
  /// The host of `address`, which every request is signed for
  /// ([crate::url_host]).
  pub(crate) host: String,
  pub(crate) client_type: ClientType,
  /// The key pair requests are signed with (Ed25519).
  keys: EncodedKeyPair,
}

impl Signer {
  /// Signs for the Core at `address` (normalized, see
  /// [crate::http_address]) as `client_type`, with `private_key`.
  /// A key which is no Ed25519 key, and an address without a host
  /// or with credentials, are refused.
  pub(crate) fn new(
    address: &str,
    client_type: ClientType,
    private_key: &Pkcs8PrivateKey,
  ) -> anyhow::Result<Signer> {
    let keys = signing_keys(private_key)?;
    let address = crate::http_address(address);
    let host = signed_host(&address)?;
    Ok(Signer {
      auth_address: format!("{address}/auth"),
      address,
      host,
      client_type,
      keys,
    })
  }

  /// The same signer (address, client type) with another private
  /// key.
  pub(crate) fn with_private_key(
    &self,
    private_key: &Pkcs8PrivateKey,
  ) -> anyhow::Result<Signer> {
    Ok(Signer {
      address: self.address.clone(),
      auth_address: self.auth_address.clone(),
      host: self.host.clone(),
      client_type: self.client_type,
      keys: signing_keys(private_key)?,
    })
  }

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

  /// A signed request to `endpoint` (`/read`, `/write`,
  /// `/auth/manage`): the JSON body, serialized once, and the
  /// signature headers over the host / method / endpoint /
  /// timestamp / nonce / body message. The signature covers exactly
  /// the bytes sent, so they are sent as signed (never
  /// re-serialized).
  pub(crate) fn signed_post(
    &self,
    endpoint: &str,
    body: &impl Serialize,
  ) -> anyhow::Result<SignedPost> {
    let body = serde_json::to_vec(body)
      .context("Failed to serialize request body")?;
    let mut headers = vec![
      (API_TYPE_HEADER, self.client_type.as_ref().to_string()),
      ("content-type", String::from("application/json")),
    ];
    headers.extend(self.sign(&Method::POST, endpoint, &body)?);
    // The current span's trace context, when this process exports
    // traces (see mogh_logger's trace context helpers): Core joins
    // its handling of the request to the caller's trace.
    if let Some(traceparent) = crate::current_traceparent() {
      headers.push((crate::TRACEPARENT_HEADER, traceparent));
    }
    Ok(SignedPost {
      url: format!("{}{endpoint}", self.address),
      headers,
      body,
    })
  }
}

/// A signed `POST` ([Signer::signed_post]), for either http client
/// to send as it is.
pub(crate) struct SignedPost {
  pub(crate) url: String,
  /// The client type, the content type, the signature and the
  /// trace context.
  pub(crate) headers: Vec<(&'static str, String)>,
  /// Exactly the bytes signed.
  pub(crate) body: Vec<u8>,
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

/// The host requests to the Core at `address` (normalized, see
/// [crate::http_address]) are signed for ([crate::url_host]).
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
  crate::url_host(address).with_context(|| {
    // What failed to parse may hold credentials as well.
    if address.contains('@') {
      String::from("Invalid Core address")
    } else {
      format!("Invalid Core address '{address}'")
    }
  })
}

/// How much of an error body is read: Core's errors are a few lines,
/// and whatever answers in its place is not read without end. So of
/// every answer which is no success: of a signed request, and of the
/// plain text endpoints. And of the authentication probe's success,
/// which is a line.
pub(crate) const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

/// Where the auth management api is served, and signed for: the
/// path Core receives, under the address.
pub(crate) const AUTH_MANAGE_PATH: &str = "/auth/manage";

/// The body naming its request type: `{type, params}`, the body of
/// `/read`, `/write` and the auth management api (as
/// mogh_auth_client sends that).
pub(crate) fn request_body(
  req_type: &str,
  params: impl Serialize,
) -> serde_json::Value {
  json!({
    "type": req_type,
    "params": params,
  })
}

/// The `/read` body probing authentication: GetVersion is the
/// cheapest authenticated request.
pub(crate) fn version_request() -> serde_json::Value {
  request_body("GetVersion", json!({}))
}

/// What a success of the authentication probe says: Core takes the
/// key where the answer is the one
/// [GetVersion](crate::api::read::GetVersion) gets. Anything else
/// with a success status is something answering in Core's place (a
/// maintenance page, a catch-all route), which says nothing of the
/// key: a device taking it for Core's word would switch to a key
/// Core never saw.
pub(crate) fn version_state(
  status: StatusCode,
  body: &str,
) -> CicadaClientState {
  match serde_json::from_str::<crate::api::read::GetVersionResponse>(
    body,
  ) {
    Ok(_) => CicadaClientState::Ok,
    Err(_) => CicadaClientState::OtherError(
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
pub(crate) fn refused_state(
  status: StatusCode,
  body: String,
) -> CicadaClientState {
  let unknown_key = status == StatusCode::UNAUTHORIZED
    && !body.contains(crate::SIGNED_FOR_ANOTHER_HOST)
    && !body.contains(crate::SIGNED_AT_ANOTHER_TIME);
  if unknown_key {
    CicadaClientState::NotAuthenticated
  } else {
    CicadaClientState::OtherError(
      deserialize_error(body).context(status),
    )
  }
}

/// Writes out a client of the Core api over one of reqwest's http
/// clients: the `CicadaClient` and `CicadaClientBuilder` of the
/// module it is invoked in, their request methods and their tests.
/// The async client and the blocking one are both written out from
/// here, differing where the invocation says:
///
/// - `async`: what comes before the `fn` of a request method,
///   `async` or nothing.
/// - `await`: what comes after each call which sends or reads,
///   `.await` or nothing.
/// - `client`, `request`, `response`: reqwest's client, request
///   builder and response of the transport.
/// - `login`: the auth api's login call of the transport.
/// - `test`: the attribute of the tests, `tokio::test` or `test`.
///
/// The module defines one function besides, `error_text(response)
/// -> String`: the body of an error response, read up to
/// [MAX_ERROR_BODY_BYTES], empty when it can't be read. The async
/// and the blocking response read their bodies in their own ways.
macro_rules! client {
  (
    $(#[$client_doc:meta])*
    async: [$($async:tt)?],
    await: [$($await:tt)*],
    client: $client:ty,
    request: $request:ty,
    response: $response:ty,
    login: $login:path,
    test: $test:meta $(,)?
  ) => {
    use ::http::StatusCode;
    use ::mogh_auth_client::api::{
      login::MoghAuthLoginRequest, manage::MoghAuthManageRequest,
    };
    use ::mogh_error::anyhow::{self, Context as _, anyhow};
    use ::mogh_error::deserialize_error;
    use ::mogh_pki::Pkcs8PrivateKey;
    use ::serde::{Serialize, de::DeserializeOwned};

    use crate::{
      CicadaClientState,
      api::{
        read::{
          CicadaReadRequest, GetApiTokenInfo, GetApiTokenInfoResponse,
        },
        write::{
          CicadaWriteRequest, CreateApiToken, CreateApiTokenResponse,
          RenewApiToken, RenewApiTokenResponse, RevokeApiToken,
        },
      },
      entities::ClientType,
      request::{AUTH_MANAGE_PATH, Signer, request_body},
    };

    $(#[$client_doc])*
    pub struct CicadaClient {
      reqwest: $client,
      signer: Signer,
    }

    impl CicadaClient {
      /// Configure a client authenticating as the user owning the
      /// signing key `private_key` (an Ed25519 key in pkcs8, base64
      /// der or pem: the `private_key` the auth api's
      /// `CreateSigningKey` returns, or one of a pair generated
      /// elsewhere whose public key was given to it), then finish
      /// with [CicadaClientBuilder::build]. Every request is signed
      /// with it (`X-API-TYPE: User`), the key itself is never sent.
      /// [auth_manage](Self::auth_manage) is signed too: Core lets a
      /// signing key do what an api key may there (the login
      /// provider / trusted issuer management of a super admin,
      /// deleting a key), not the account requests.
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

      /// The same client (address, client type, http client)
      /// signing with another private key: a periphery key rotation
      /// probes and then adopts its new key this way.
      pub fn with_private_key(
        &self,
        private_key: &Pkcs8PrivateKey,
      ) -> anyhow::Result<CicadaClient> {
        Ok(CicadaClient {
          reqwest: self.reqwest.clone(),
          signer: self.signer.with_private_key(private_key)?,
        })
      }

      /// The host this client signs its requests for: the lowercase
      /// `host[:port]` of its address, without the port when it is
      /// the default of the scheme. Core accepts a request signed
      /// for its `host` or one of its `extra_hosts`.
      pub fn host(&self) -> &str {
        &self.signer.host
      }

      /// A request of the auth login api (`/auth/login`), as
      /// mogh_auth_client sends it: unsigned, it carries no key of
      /// this client.
      pub $($async)? fn auth_login<T>(
        &self,
        request: T,
      ) -> anyhow::Result<T::Response>
      where
        T: Serialize + MoghAuthLoginRequest,
        T::Response: DeserializeOwned,
      {
        $login(&self.reqwest, &self.signer.auth_address, request)
          $($await)*
      }

      /// A request of the auth management api (`/auth/manage`),
      /// signed like [read](Self::read) / [write](Self::write). Core
      /// accepts a user's signing key there
      /// ([CicadaClient::signing_key]) for what the auth server lets
      /// credentials without a login do: the caller's id, the login
      /// provider / trusted issuer listings and management (a super
      /// admin's key), deleting an api key or signing key. The
      /// account requests (passwords, 2fa, new keys) need a session
      /// (403), and device, onboarding and recovery keys are refused
      /// (403).
      pub $($async)? fn auth_manage<T>(
        &self,
        request: T,
      ) -> anyhow::Result<T::Response>
      where
        T: Serialize + MoghAuthManageRequest,
        T::Response: DeserializeOwned,
      {
        self
          .post(
            AUTH_MANAGE_PATH,
            request_body(T::req_type(), request),
          )
          $($await)*
      }

      /// Core's version (`/version`), unauthenticated.
      pub $($async)? fn version(&self) -> anyhow::Result<String> {
        self.text("/version")$($await)*
      }

      /// Core's public key (`/public_key`). It only identifies a
      /// Core: no request is signed for it, and no client needs it.
      pub $($async)? fn public_key(&self) -> anyhow::Result<String> {
        self.text("/public_key")$($await)*
      }

      /// A read request (`POST /read`), signed.
      pub $($async)? fn read<T>(
        &self,
        request: T,
      ) -> anyhow::Result<T::Response>
      where
        T: Serialize + CicadaReadRequest,
        T::Response: DeserializeOwned,
      {
        self.post("/read", request_body(T::req_type(), request))
          $($await)*
      }

      /// A write request (`POST /write`), signed.
      pub $($async)? fn write<T>(
        &self,
        request: T,
      ) -> anyhow::Result<T::Response>
      where
        T: Serialize + CicadaWriteRequest,
        T::Response: DeserializeOwned,
      {
        self.post("/write", request_body(T::req_type(), request))
          $($await)*
      }

      /// Get client state based on an authenticated call to
      /// [GetVersion](crate::api::read::GetVersion).
      pub $($async)? fn get_client_state(&self) -> CicadaClientState {
        let mut signed_anew = false;
        loop {
          let request = match self
            .signed_post("/read", &crate::request::version_request())
          {
            Ok(request) => request,
            Err(e) => return CicadaClientState::OtherError(e),
          };
          let res = match request
            .send()
            $($await)*
            .context("Failed to reach Cicada API")
          {
            Ok(res) => res,
            Err(e) => return CicadaClientState::OtherError(e),
          };
          let status = res.status();
          if status.is_success() {
            return crate::request::version_state(
              status,
              &error_text(res)$($await)*,
            );
          }
          if status == StatusCode::TOO_MANY_REQUESTS {
            return CicadaClientState::RateLimited;
          }
          let body = error_text(res)$($await)*;
          // The time to connect may have aged the timestamp: once
          // more, as [Self::post] does.
          if status == StatusCode::UNAUTHORIZED
            && !signed_anew
            && body.contains(crate::SIGNED_AT_ANOTHER_TIME)
          {
            signed_anew = true;
            continue;
          }
          return crate::request::refused_state(status, body);
        }
      }

      // ==============
      // = API TOKENS =
      // ==============
      //
      // Typed access to the short lived api token requests (see
      // [CreateApiToken] and friends). They ride the standard
      // `/read` / `/write` dispatch, but with their own credentials
      // instead of the client's key: minting takes the api key
      // explicitly, and the self-ops present the token they act on.

      /// Mints an api token ([CreateApiToken]) with the api key
      /// pair `key` / `secret`, which goes to this request alone.
      pub $($async)? fn create_api_token(
        &self,
        key: &str,
        secret: &str,
        body: CreateApiToken,
      ) -> anyhow::Result<CreateApiTokenResponse> {
        self
          .token_call(
            "/write/CreateApiToken",
            &[("x-api-key", key), ("x-api-secret", secret)],
            &body,
          )
          $($await)*
      }

      /// The info of the api token `token` ([GetApiTokenInfo]),
      /// which is the credential of the request.
      pub $($async)? fn api_token_info(
        &self,
        token: &str,
      ) -> anyhow::Result<GetApiTokenInfoResponse> {
        self
          .token_call(
            "/read/GetApiTokenInfo",
            &[("x-api-token", token)],
            &GetApiTokenInfo {},
          )
          $($await)*
      }

      /// Renews the api token `token` ([RenewApiToken]), which is
      /// the credential of the request.
      pub $($async)? fn renew_api_token(
        &self,
        token: &str,
        body: RenewApiToken,
      ) -> anyhow::Result<RenewApiTokenResponse> {
        self
          .token_call(
            "/write/RenewApiToken",
            &[("x-api-token", token)],
            &body,
          )
          $($await)*
      }

      /// Revokes the api token `token` ([RevokeApiToken]), which is
      /// the credential of the request.
      pub $($async)? fn revoke_api_token(
        &self,
        token: &str,
      ) -> anyhow::Result<()> {
        self
          .token_call::<serde_json::Value>(
            "/write/RevokeApiToken",
            &[("x-api-token", token)],
            &RevokeApiToken { id: None },
          )
          $($await)*
          .map(|_| ())
      }

      /// The signed request to `endpoint` ([Signer::signed_post]),
      /// ready to send.
      fn signed_post<B: Serialize>(
        &self,
        endpoint: &str,
        body: &B,
      ) -> anyhow::Result<$request> {
        let signed = self.signer.signed_post(endpoint, body)?;
        let mut request = self.reqwest.post(signed.url);
        for (header, value) in signed.headers {
          request = request.header(header, value);
        }
        Ok(request.body(signed.body))
      }

      /// The signed request to `endpoint`, sent.
      $($async)? fn send_signed<B: Serialize>(
        &self,
        endpoint: &str,
        body: &B,
      ) -> anyhow::Result<$response> {
        self
          .signed_post(endpoint, body)?
          .send()
          $($await)*
          .context("Failed to reach Cicada API")
      }

      /// A request is signed before it is sent, so the time to
      /// connect counts against Core's timestamp tolerance (a second
      /// by default). When Core says the timestamp is what it
      /// refuses
      /// ([SIGNED_AT_ANOTHER_TIME](crate::SIGNED_AT_ANOTHER_TIME),
      /// which it finds out before anything else and counts against
      /// nobody), the request goes out once more, signed anew, over
      /// a connection which is open by then
      /// ([Self::open_connection]).
      $($async)? fn post<B: Serialize, R: DeserializeOwned>(
        &self,
        endpoint: &str,
        body: B,
      ) -> anyhow::Result<R> {
        let res = self.send_signed(endpoint, &body)$($await)*?;
        if res.status() != StatusCode::UNAUTHORIZED {
          return json_response(res)$($await)*;
        }
        let refusal = error_text(res)$($await)*;
        if !refusal.contains(crate::SIGNED_AT_ANOTHER_TIME) {
          return Err(
            deserialize_error(refusal)
              .context(StatusCode::UNAUTHORIZED),
          );
        }
        self.open_connection()$($await)*;
        json_response(self.send_signed(endpoint, &body)$($await)*?)
          $($await)*
      }

      /// Makes sure a connection to Core is open, for a request
      /// signed anew to go out over at once. Core answers a
      /// timestamp it refuses on the headers alone: a body it did
      /// not read closed the connection the request came over, and
      /// the next request would be signed before another one is set
      /// up, as the first was. An unsigned `GET /version` opens it.
      /// Best effort.
      $($async)? fn open_connection(&self) {
        let _ = self.version()$($await)*;
      }

      /// A plain text endpoint (`/version`, `/public_key`): an
      /// unsigned `GET`.
      $($async)? fn text(
        &self,
        endpoint: &str,
      ) -> anyhow::Result<String> {
        let res = self
          .reqwest
          .get(format!("{}{endpoint}", self.signer.address))
          .send()
          $($await)*
          .context("Failed to reach Cicada API")?;
        text_response(res, endpoint)$($await)*
      }

      /// A token call: an unsigned `POST` of the json `body` to
      /// `endpoint`, carrying the call's own credential `headers`
      /// (the api key, or the token it acts on).
      $($async)? fn token_call<R: DeserializeOwned>(
        &self,
        endpoint: &str,
        headers: &[(&str, &str)],
        body: &impl Serialize,
      ) -> anyhow::Result<R> {
        let mut request = self
          .reqwest
          .post(format!("{}{endpoint}", self.signer.address));
        for (header, value) in headers {
          request = request.header(*header, *value);
        }
        let res = request
          .json(body)
          .send()
          $($await)*
          .context("Failed to reach Cicada API")?;
        json_response(res)$($await)*
      }
    }

    #[cfg(feature = "ws")]
    impl CicadaClient {
      /// Opens the device websocket: signs the upgrade (the same
      /// scheme as HTTP requests, a signature over `GET /ws`),
      /// performs the Hello / Welcome handshake, and spawns the
      /// driver tasks on the current tokio runtime: async in either
      /// client. Also returns the stream of server pushes.
      ///
      /// A refused upgrade surfaces with its status (`401`, `403`)
      /// in the error chain, like a refused request of the HTTP api.
      /// Where Core's whole answer arrived with the refusal, the
      /// error says why as that api's would, and carries
      /// [RefusedUpgrade](crate::ws::RefusedUpgrade). Only what came
      /// with the head of the answer is read, so the reason may be
      /// missing: it is asked for over http then.
      pub async fn connect_ws(
        &self,
        hello: crate::api::ws::WsHello,
        options: &crate::ws::WsConnectOptions,
      ) -> anyhow::Result<(
        crate::ws::WsConnection,
        ::tokio::sync::mpsc::Receiver<crate::ws::WsPush>,
      )> {
        self.signer.connect_ws(hello, options).await
      }
    }

    /// Builder for [CicadaClient], created with
    /// [CicadaClient::builder].
    pub struct CicadaClientBuilder<'a> {
      address: String,
      client_type: ClientType,
      private_key: &'a Pkcs8PrivateKey,
      reqwest: Option<$client>,
    }

    impl CicadaClientBuilder<'_> {
      /// Use a custom reqwest client instead of the default, which
      /// follows no redirects: a signed request is made for one host
      /// and path, and whatever redirects it would get its body.
      pub fn reqwest(mut self, reqwest: $client) -> Self {
        self.reqwest = Some(reqwest);
        self
      }

      /// The client. Nothing is requested from Core: a request is
      /// signed with the private key alone, for the host of the
      /// address.
      pub fn build(self) -> anyhow::Result<CicadaClient> {
        let CicadaClientBuilder {
          address,
          client_type,
          private_key,
          reqwest,
        } = self;
        let signer = Signer::new(&address, client_type, private_key)?;
        let reqwest = match reqwest {
          Some(reqwest) => reqwest,
          None => <$client>::builder()
            .redirect(::reqwest::redirect::Policy::none())
            .build()
            .context("Failed to build the http client")?,
        };
        Ok(CicadaClient { reqwest, signer })
      }
    }

    /// The shared success / error handling of every JSON request:
    /// the body on success, the deserialized server error (with the
    /// status attached as context) otherwise.
    $($async)? fn json_response<R: DeserializeOwned>(
      res: $response,
    ) -> anyhow::Result<R> {
      let status = res.status();
      if status.is_success() {
        match res.json()$($await)* {
          Ok(res) => Ok(res),
          Err(e) => Err(anyhow!("{e:#?}").context(status)),
        }
      } else {
        let error = error_text(res)$($await)*;
        Err(deserialize_error(error).context(status))
      }
    }

    /// The plain-text endpoints (`/version`, `/public_key`) return
    /// their value only on success: a 4xx/5xx body (an error page,
    /// a proxy response) must never be mistaken for one.
    $($async)? fn text_response(
      res: $response,
      endpoint: &str,
    ) -> anyhow::Result<String> {
      let status = res.status();
      if status.is_success() {
        res.text()$($await)*.with_context(|| {
          format!("Failed to read {endpoint} response")
        })
      } else {
        let error = error_text(res)$($await)*;
        Err(deserialize_error(error).context(status))
      }
    }

    #[cfg(test)]
    mod tests {
      use mogh_pki::{EncodedKeyPair, PkiKind};

      use super::*;
      use crate::request::tests::{
        AUTH_MANAGE_BODY, TOKEN_RESPONSES, assert_signed_auth_manage,
        assert_token_calls, token_server,
      };

      /// The api token calls carry their own credential (the api
      /// key, or the token they act on) to their typed route,
      /// unsigned.
      #[$test]
      $($async)? fn token_calls_carry_their_own_credentials() {
        let (address, received) =
          token_server(TOKEN_RESPONSES.to_vec());
        let keys =
          EncodedKeyPair::generate(PkiKind::Signature).unwrap();
        let client = CicadaClient::builder(
          address,
          ClientType::User,
          &keys.private,
        )
        .build()
        .unwrap();

        let created = client
          .create_api_token(
            "K_key_K",
            "S_secret_S",
            CreateApiToken {
              ttl_seconds: Some(60),
              name: String::from("ci"),
            },
          )
          $($await)*
          .unwrap();
        assert_eq!(created.token, "T_new_T");
        let info =
          client.api_token_info("T_new_T")$($await)*.unwrap();
        assert_eq!(info.ttl_seconds, 3600);
        let renewed = client
          .renew_api_token(
            "T_new_T",
            RenewApiToken {
              increment_seconds: None,
            },
          )
          $($await)*
          .unwrap();
        assert_eq!(
          renewed.expires.to_rfc3339(),
          "2026-01-01T01:00:00+00:00"
        );
        client.revoke_api_token("T_new_T")$($await)*.unwrap();

        assert_token_calls(&received);
      }

      /// A signing key client ([CicadaClient::signing_key]) signs as
      /// a user (`X-API-TYPE: User`), and signs its auth management
      /// requests too: over the path Core receives them at
      /// (`/auth/manage`), with the untyped root's body.
      #[$test]
      $($async)? fn signing_key_clients_sign_auth_manage_as_users() {
        let user =
          EncodedKeyPair::generate(PkiKind::Signature).unwrap();
        let client = CicadaClient::signing_key(
          "https://cicada.example.com/",
          &user.private,
        )
        .build()
        .unwrap();
        assert_eq!(client.signer.client_type, ClientType::User);
        let request = client
          .signed_post(
            AUTH_MANAGE_PATH,
            &request_body("GetUserId", AUTH_MANAGE_BODY),
          )
          .unwrap()
          .build()
          .unwrap();
        assert_signed_auth_manage(
          &user,
          request.url().as_str(),
          request.headers(),
          request.body().unwrap().as_bytes().unwrap(),
        );
      }
    }
  };
}

pub(crate) use client;

#[cfg(test)]
pub(crate) mod tests {
  use mogh_pki::{EncodedKeyPair, PkiKind, SpkiPublicKey};

  use super::*;
  use crate::{
    API_HOST_HEADER, API_NONCE_HEADER, API_PUBLIC_KEY_HEADER,
    API_SIGNATURE_HEADER, API_TIMESTAMP_HEADER,
    SIGNED_AT_ANOTHER_TIME, SIGNED_FOR_ANOTHER_HOST, SignedRequest,
  };

  fn signer(
    address: &str,
    client_type: ClientType,
    keys: &EncodedKeyPair,
  ) -> Signer {
    Signer::new(address, client_type, &keys.private).unwrap()
  }

  /// A request [token_server] received.
  pub(crate) struct Received {
    request_line: String,
    /// Lowercase names.
    headers: Vec<(String, String)>,
    body: serde_json::Value,
  }

  /// What [token_server] answers the api token calls with, in the
  /// order of [assert_token_calls]: the created token, its info,
  /// the renewal, the revocation.
  pub(crate) const TOKEN_RESPONSES: [&str; 4] = [
    r#"{"token":"T_new_T","expires":"2026-01-01T00:00:00Z","max_expires":"2026-01-02T00:00:00Z","renewable":true}"#,
    r#"{"expires":"2026-01-01T00:00:00Z","max_expires":"2026-01-02T00:00:00Z","ttl_seconds":3600}"#,
    r#"{"expires":"2026-01-01T01:00:00Z","max_expires":"2026-01-02T00:00:00Z"}"#,
    "{}",
  ];

  /// An http server answering one request per connection with the
  /// next of `responses` (json), handing over each request it
  /// received.
  pub(crate) fn token_server(
    responses: Vec<&'static str>,
  ) -> (String, std::sync::mpsc::Receiver<Received>) {
    use std::io::{BufRead as _, Read as _, Write as _};
    let listener =
      std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address =
      format!("http://{}", listener.local_addr().unwrap());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
      for response in responses {
        let (mut stream, _) = listener.accept().unwrap();
        let mut reader =
          std::io::BufReader::new(stream.try_clone().unwrap());
        let mut request_line = String::new();
        reader.read_line(&mut request_line).unwrap();
        let mut headers = Vec::new();
        loop {
          let mut line = String::new();
          reader.read_line(&mut line).unwrap();
          let Some((name, value)) = line.trim_end().split_once(':')
          else {
            break;
          };
          headers.push((
            name.trim().to_ascii_lowercase(),
            value.trim().to_string(),
          ));
        }
        let length = headers
          .iter()
          .find(|(name, _)| name == "content-length")
          .map_or(0, |(_, value)| value.parse().unwrap());
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        write!(
          stream,
          "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{response}",
          response.len()
        )
        .unwrap();
        tx.send(Received {
          request_line: request_line.trim_end().to_string(),
          headers,
          body: serde_json::from_slice(&body).unwrap(),
        })
        .unwrap();
      }
    });
    (address, rx)
  }

  /// The api token calls a client made against [token_server]
  /// (create, info, renew, revoke): each to its typed route,
  /// carrying its own credential, unsigned.
  pub(crate) fn assert_token_calls(
    received: &std::sync::mpsc::Receiver<Received>,
  ) {
    for (path, credentials, body) in [
      (
        "/write/CreateApiToken",
        &[("x-api-key", "K_key_K"), ("x-api-secret", "S_secret_S")][..],
        json!({ "ttl_seconds": 60, "name": "ci" }),
      ),
      (
        "/read/GetApiTokenInfo",
        &[("x-api-token", "T_new_T")],
        json!({}),
      ),
      (
        "/write/RenewApiToken",
        &[("x-api-token", "T_new_T")],
        json!({}),
      ),
      (
        "/write/RevokeApiToken",
        &[("x-api-token", "T_new_T")],
        json!({}),
      ),
    ] {
      let request = received.recv().unwrap();
      assert_eq!(
        request.request_line,
        format!("POST {path} HTTP/1.1")
      );
      let header = |name: &str| {
        request
          .headers
          .iter()
          .find(|(header, _)| header == name)
          .map(|(_, value)| value.as_str())
      };
      for (name, value) in credentials {
        assert_eq!(header(name), Some(*value), "{path} {name}");
      }
      assert_eq!(
        header("content-type"),
        Some("application/json"),
        "{path}"
      );
      // The credential is the call's own: the client's key signs
      // nothing here.
      for name in [API_TYPE_HEADER, API_SIGNATURE_HEADER, "x-api-key"]
        .into_iter()
        .filter(|name| !credentials.iter().any(|(c, _)| c == name))
      {
        assert_eq!(header(name), None, "{path} {name}");
      }
      assert_eq!(request.body, body, "{path}");
    }
  }

  /// The params of the auth management request the clients' test
  /// signs: `GetUserId {}`.
  pub(crate) const AUTH_MANAGE_BODY:
    mogh_auth_client::api::manage::GetUserId =
    mogh_auth_client::api::manage::GetUserId {};

  /// A signed auth management request, as a signing key client of
  /// `user` built it for `https://cicada.example.com`: to
  /// `/auth/manage`, as a user, with the untyped root's body, and
  /// signed by the user's key over exactly that.
  pub(crate) fn assert_signed_auth_manage(
    user: &EncodedKeyPair,
    url: &str,
    headers: &http::HeaderMap,
    body: &[u8],
  ) {
    assert_eq!(url, "https://cicada.example.com/auth/manage");
    let header = |name: &str| {
      headers.get(name).unwrap().to_str().unwrap().to_string()
    };
    assert_eq!(header(API_TYPE_HEADER), "User");
    assert_eq!(
      serde_json::from_slice::<serde_json::Value>(body).unwrap(),
      json!({ "type": "GetUserId", "params": {} })
    );
    let signed = Signed::of(headers.iter().map(|(header, value)| {
      (header.to_string(), value.to_str().unwrap().to_string())
    }));
    assert_eq!(signed.public_key, user.public.as_str());
    signed
      .verify(
        "cicada.example.com",
        "POST",
        "/auth/manage",
        signed.timestamp,
        body,
      )
      .unwrap();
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
    let signer =
      signer("http://localhost:9120", ClientType::Device, &device);
    let host = "localhost:9120";
    assert_eq!(signer.host, host);
    let body = serde_json::to_vec(&version_request()).unwrap();
    for (method, path, body) in [
      (Method::POST, "/read", body.as_slice()),
      // The websocket upgrade has no body.
      (Method::GET, "/ws", &[][..]),
    ] {
      let signed =
        signed_by(signer.sign(&method, path, body).unwrap());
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
        ..signed_by(signer.sign(&method, path, body).unwrap())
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
        ..signed_by(signer.sign(&method, path, body).unwrap())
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
      signed_by(signer.sign(&Method::GET, "/ws", &[]).unwrap());
    let second =
      signed_by(signer.sign(&Method::GET, "/ws", &[]).unwrap());
    assert_ne!(first.nonce, second.nonce);
    assert_ne!(first.signature, second.signature);
  }

  /// A signed post carries the client type, the content type and
  /// the signature over exactly the body it sends, to the endpoint
  /// under the address.
  #[test]
  fn signed_posts_send_the_bytes_they_sign() {
    let device =
      EncodedKeyPair::generate(PkiKind::Signature).unwrap();
    let signer = signer(
      "https://cicada.example.com/prefix/",
      ClientType::Device,
      &device,
    );
    let post =
      signer.signed_post("/read", &version_request()).unwrap();
    assert_eq!(post.url, "https://cicada.example.com/prefix/read");
    assert_eq!(
      serde_json::from_slice::<serde_json::Value>(&post.body)
        .unwrap(),
      version_request()
    );
    let header = |name: &str| {
      post
        .headers
        .iter()
        .find(|(header, _)| *header == name)
        .map(|(_, value)| value.as_str())
    };
    assert_eq!(header(API_TYPE_HEADER), Some("Device"));
    assert_eq!(header("content-type"), Some("application/json"));
    let signed = Signed::of(
      post
        .headers
        .iter()
        .map(|(header, value)| (header.to_string(), value.clone())),
    );
    signed
      .verify(
        "cicada.example.com",
        "POST",
        "/read",
        signed.timestamp,
        &post.body,
      )
      .unwrap();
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
      let signer = signer(address, ClientType::User, &keys);
      assert_eq!(signer.host, host, "{address}");
      let signed = signed_by(
        signer.sign(&Method::POST, "/read", b"{}").unwrap(),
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
        Signer::new(address, ClientType::User, &keys.private)
          .is_err(),
        "{address}"
      );
    }
  }

  /// The host a client signs for is the one of its address, and an
  /// address with credentials is refused without repeating them.
  #[test]
  fn the_signed_host_is_the_host_of_the_address() {
    use crate::http_address;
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

  /// Requests are signed with an Ed25519 key. An X25519 key is
  /// refused when the client is built, saying which key is needed.
  #[test]
  fn x25519_keys_are_refused() {
    let x25519 = EncodedKeyPair::generate(PkiKind::Mutual).unwrap();
    let err = Signer::new(
      "https://cicada.example.com",
      ClientType::User,
      &x25519.private,
    )
    .err()
    .unwrap();
    let err = format!("{err:#}");
    assert!(err.contains("Ed25519"), "{err}");
    assert!(err.contains("X25519"), "{err}");
  }

  /// The features are additive: with `async` and `sync` both on,
  /// the async client keeps its `async fn`s and the blocking one its
  /// blocking `fn`s, side by side in one build, against one Core.
  #[cfg(all(feature = "async", feature = "sync"))]
  #[tokio::test]
  async fn both_clients_serve_one_build() {
    let (address, received) =
      token_server(vec![TOKEN_RESPONSES[1], TOKEN_RESPONSES[1]]);
    let keys = EncodedKeyPair::generate(PkiKind::Signature).unwrap();
    let client = crate::CicadaClient::builder(
      &address,
      ClientType::User,
      &keys.private,
    )
    .build()
    .unwrap();
    let info = client.api_token_info("T_new_T").await.unwrap();
    assert_eq!(info.ttl_seconds, 3600);
    // The blocking client off the runtime's threads, as async code
    // calls it: built, used and dropped on a blocking one.
    let info = tokio::task::spawn_blocking(move || {
      crate::sync::CicadaClient::builder(
        address,
        ClientType::User,
        &keys.private,
      )
      .build()
      .unwrap()
      .api_token_info("T_new_T")
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(info.ttl_seconds, 3600);
    for _ in 0..2 {
      assert_eq!(
        received.recv().unwrap().request_line,
        "POST /read/GetApiTokenInfo HTTP/1.1"
      );
    }
  }

  /// The async client's requests are `Send` futures: they can be
  /// spawned onto a multi threaded runtime.
  #[cfg(feature = "async")]
  #[test]
  fn async_requests_are_send() {
    fn send<T: Send>(_: T) {}
    let keys = EncodedKeyPair::generate(PkiKind::Signature).unwrap();
    let client = crate::CicadaClient::builder(
      "http://localhost:9120",
      ClientType::User,
      &keys.private,
    )
    .build()
    .unwrap();
    send(client.read(crate::api::read::GetVersion {}));
    send(
      client.write(crate::api::write::RevokeApiToken { id: None }),
    );
    send(client.auth_manage(AUTH_MANAGE_BODY));
    send(client.get_client_state());
    send(client.version());
    send(client.api_token_info("T_new_T"));
  }
}
