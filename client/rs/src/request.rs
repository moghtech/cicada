//! What the two clients share: the async one (`CicadaClient`,
//! feature `async`) and the blocking one (`sync::CicadaClient`,
//! feature `sync`). Where requests go and how they are signed
//! ([Signer]), the bodies, the reading of Core's answers, and
//! [client], the one source both clients and their request methods
//! are written out from.
//!
//! A signed `POST` is mogh_auth_client's `SignedPost`, signed right
//! before each attempt ([attempt_headers], with mogh_auth_client's
//! signature) and sent once more, signed anew, when Core refused its
//! timestamp, as its `signed_post` does. The clients send it
//! themselves to read an error body whole: Core's own error (a
//! [Serror](mogh_error::Serror)) is told from the page of whatever
//! answers in its place ([answer_error], [CoreError]). Reading is
//! mogh_auth_client's (`request`, and `request::blocking` for the
//! blocking client): answers are read with a limit
//! (`json_response`, `read_body`), an error body up to its
//! `MAX_ERROR_BODY_BYTES`, so whatever answers in Core's place is
//! not read without end, and serde's errors never carry a value of a
//! successful body.

use http::StatusCode;
use mogh_auth_client::request::SignedPost;
use mogh_error::anyhow::{self, Context as _, anyhow};
use mogh_pki::{EncodedKeyPair, Pkcs8PrivateKey, PkiKind};
use reqwest::header::HeaderValue;
use serde::Serialize;

use crate::{
  API_TYPE_HEADER, CicadaClientState,
  api::{RequestBody, read::GetVersion},
  entities::ClientType,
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
  /// authenticated request shares (the websocket upgrade here; the
  /// http `/read` / `/write` go out as mogh_auth_client's
  /// `SignedPost`, [Self::signed_post], signed the same way by
  /// [attempt_headers]): a hybrid signature (Ed25519 and ML-DSA-65)
  /// over the [hybrid message](crate::SignedRequest::hybrid_message)
  /// of this client's host, the method, path, the current timestamp,
  /// a new nonce and the sha256 of `body`, the exact bytes the
  /// request sends (empty for the upgrade). Returns the six headers which carry it
  /// ([crate::signed_request_headers]), to send with the client type
  /// in [API_TYPE_HEADER].
  #[cfg(any(feature = "ws", test))]
  pub(crate) fn sign(
    &self,
    method: &http::Method,
    path: &str,
    body: &[u8],
  ) -> anyhow::Result<Vec<(&'static str, String)>> {
    crate::signed_request_headers(
      &self.keys, &self.host, method, path, body,
    )
  }

  /// A signed request to `endpoint` (`/read`, `/write`,
  /// `/auth/manage`), for the client's `signed_post` to send: the
  /// JSON body, serialized once (straight from `body`: one which
  /// doesn't serialize is an error) and sent exactly as signed,
  /// signed right before each attempt for this client's host and
  /// the endpoint (the path Core receives: a reverse proxy strips a
  /// path prefix of the address), with the client type and the
  /// trace context sent along.
  pub(crate) fn signed_post(
    &self,
    endpoint: &str,
    body: &impl Serialize,
  ) -> anyhow::Result<SignedPost<'_>> {
    let mut post = SignedPost::new(
      &format!("{}{endpoint}", self.address),
      &self.keys,
      body,
    )?;
    // Core would refuse it (413) after reading the start of it.
    if post.body.len() > crate::MAX_HTTP_BODY_BYTES {
      return Err(
        anyhow::Error::new(crate::RequestTooLarge {
          size: post.body.len(),
          limit: crate::MAX_HTTP_BODY_BYTES,
          websocket: false,
        })
        .context(StatusCode::PAYLOAD_TOO_LARGE),
      );
    }
    post.host = self.host.clone();
    post.path_and_query = endpoint.to_string();
    post.headers.insert(
      API_TYPE_HEADER,
      HeaderValue::from_str(self.client_type.as_ref())
        .context("Invalid client type")?,
    );
    // The current span's trace context, when this process exports
    // traces (see mogh_logger's trace context helpers): Core joins
    // its handling of the request to the caller's trace.
    if let Some(traceparent) = crate::current_traceparent() {
      post.headers.insert(
        crate::TRACEPARENT_HEADER,
        HeaderValue::from_str(&traceparent)
          .context("Invalid trace context")?,
      );
    }
    Ok(post)
  }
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
/// refused: they would go out as basic auth on the http requests
/// (which Core passes over next to a signature), but not on the
/// device websocket, so a proxy asking for them would let through
/// half of what a device sends. Errors never repeat such an address.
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

/// The headers of one attempt of a signed `post`, signed now: the
/// JSON content type, the post's own headers and the six of the
/// signature (mogh_auth_client's, over the host, path and body the
/// post is signed for), as mogh_auth_client's `signed_post` sends
/// them. The post carries no other credentials: [Signer] refuses an
/// address with some, and adds none of its own but the signature.
pub(crate) fn attempt_headers(
  post: &SignedPost<'_>,
) -> anyhow::Result<reqwest::header::HeaderMap> {
  let mut headers = reqwest::header::HeaderMap::new();
  headers.insert(
    reqwest::header::CONTENT_TYPE,
    HeaderValue::from_static("application/json"),
  );
  headers.extend(post.headers.clone());
  let signed =
    mogh_auth_client::signature::signed_request_headers_with_keys(
      post.keys,
      &post.host,
      "POST",
      &post.path_and_query,
      &post.body,
    )?;
  for (header, value) in signed {
    headers.insert(
      header,
      HeaderValue::from_str(&value)
        .context("Invalid signature header")?,
    );
  }
  Ok(headers)
}

/// The message of an error Cicada Core answered with: its error
/// body (a [Serror](mogh_error::Serror)) made the error. Its Display
/// is Core's message, so the error reads as mogh_auth_client's
/// `parse_response` makes it; its type tells Core's own answer from
/// whatever answers in Core's place, as the page of a proxy or
/// gateway in front of it, which carries a status (a `404`, a
/// `403`) but no Serror. See [crate::answered_by_core].
#[derive(Debug)]
pub(crate) struct CoreError(String);

impl std::fmt::Display for CoreError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str(&self.0)
  }
}

impl std::error::Error for CoreError {}

/// The error of an answer which is no success: `body` (an error
/// body, read up to mogh_auth_client's `MAX_ERROR_BODY_BYTES`) made
/// into an error as mogh_auth_client's `parse_response` makes it,
/// the status its outermost context. Where the body is Core's error
/// (a [Serror](mogh_error::Serror)), its message is a [CoreError].
pub(crate) fn answer_error(
  status: StatusCode,
  body: &[u8],
) -> anyhow::Error {
  if !status.is_success()
    && !status.is_redirection()
    && let Ok(serror) = mogh_error::try_deserialize_serror_bytes(body)
  {
    return core_error(serror).context(status);
  }
  match mogh_auth_client::request::parse_response::<
    serde::de::IgnoredAny,
  >(status, body)
  {
    Err(e) => e,
    Ok(_) => anyhow!("Not an error answer").context(status),
  }
}

/// Parses an answer of Core's json api which arrived whole (a
/// response over the device websocket): a success as
/// mogh_auth_client's `parse_response` parses it (none of a body
/// serde refuses is kept), anything else as [answer_error] makes
/// it.
#[cfg(feature = "ws")]
pub(crate) fn parse_answer<R: serde::de::DeserializeOwned>(
  status: StatusCode,
  body: &[u8],
) -> anyhow::Result<R> {
  if status.is_success() {
    mogh_auth_client::request::parse_response(status, body)
  } else {
    Err(answer_error(status, body))
  }
}

/// A Serror's error chain, as mogh_error's
/// `serror_into_anyhow_error` rebuilds it (its trace folded at
/// `MAX_TRACE_DEPTH` the same way), with the message on top a
/// [CoreError].
fn core_error(serror: mogh_error::Serror) -> anyhow::Error {
  let mogh_error::Serror { error, mut trace } = serror;
  if trace.is_empty() {
    return anyhow::Error::new(CoreError(error));
  }
  let cause = trace.remove(0);
  mogh_error::serror_into_anyhow_error(mogh_error::Serror {
    error: cause,
    trace,
  })
  .context(CoreError(error))
}

/// How much of a successful http answer of Core is read: enough for
/// its largest, a file's contents. Core keeps files of up to 256 MiB
/// (`MAX_FILE_BYTES` of its node writes), which go out as a JSON
/// string: a few percent longer for typical text, up to twice for
/// one of quotes and backslashes (control characters, six times,
/// are where this gives out). The http transport is the one for
/// what doesn't fit a message of the device websocket
/// ([MAX_MESSAGE_BYTES](crate::api::ws::MAX_MESSAGE_BYTES), Core
/// answers 413 there), so its cap is far above that one. Whatever
/// answers in Core's place without end is not read further. An
/// error body is read up to mogh_auth_client's
/// `MAX_ERROR_BODY_BYTES` (64 KiB).
pub(crate) const MAX_RESPONSE_BODY_BYTES: usize = 1024 * 1024 * 1024;

// The http transport carries what the websocket can't.
const _: () = assert!(
  MAX_RESPONSE_BODY_BYTES >= 4 * crate::api::ws::MAX_MESSAGE_BYTES
);

/// How much of the authentication probe's success (GetVersion's
/// answer, a line) and of the plain text endpoints' (`/version`,
/// `/id`) is read.
pub(crate) const MAX_SHORT_BODY_BYTES: usize =
  mogh_auth_client::request::MAX_ERROR_BODY_BYTES;

/// Where the auth management api is served, and signed for: the
/// path Core receives, under the address.
pub(crate) const AUTH_MANAGE_PATH: &str = "/auth/manage";

/// How long the clients' default http client waits for a connection
/// to Core (the name lookup, TCP and TLS).
pub const CONNECT_TIMEOUT: std::time::Duration =
  std::time::Duration::from_secs(10);

/// How long a request of the clients' default http client may take,
/// unless the builder sets another
/// (`CicadaClientBuilder::timeout`): a Core (or whatever answers in
/// its place) which takes the connection and never answers fails
/// the request with a timeout, rather than holding the caller
/// forever. Every request returns once Core did what it asks (none
/// waits on anything to run), so a minute is plenty; a file's
/// contents over a slow link may want more.
///
/// The async client counts it for the whole request, from the
/// connection to the end of the answer's body. The blocking one
/// (reqwest's blocking client) counts it for each wait: for the
/// answer's head, then for each read of its body.
pub const DEFAULT_REQUEST_TIMEOUT: std::time::Duration =
  std::time::Duration::from_secs(60);

/// The body naming its request type: `{type, params}`, the body of
/// `/read`, `/write` and the auth management api (as
/// mogh_auth_client sends that), serialized straight from `params`
/// ([RequestBody]).
pub(crate) fn request_body<P: Serialize>(
  req_type: &str,
  params: P,
) -> RequestBody<'_, P> {
  RequestBody {
    r#type: req_type,
    params,
  }
}

/// The `/read` body probing authentication: GetVersion is the
/// cheapest authenticated request.
pub(crate) fn version_request() -> RequestBody<'static, GetVersion> {
  request_body("GetVersion", GetVersion {})
}

/// The texts of a `401` that is not about an unknown key.
const NOT_AN_UNKNOWN_KEY: [&str; 6] = [
  crate::SIGNED_FOR_ANOTHER_HOST,
  crate::SIGNED_AT_ANOTHER_TIME,
  crate::SIGNED_WITH_ANOTHER_POST_QUANTUM_KEY,
  crate::POST_QUANTUM_KEY_NOT_REGISTERED,
  crate::POST_QUANTUM_SIGNATURE_REQUIRED,
  crate::HYBRID_SIGNATURE_WITHOUT_KEY,
];

/// What the authentication probe's answer says
/// ([CicadaClient::get_client_state](crate::CicadaClient::get_client_state)):
///
/// - GetVersion's answer: Core takes the key. A success which is
///   not that answer (a maintenance page, a catch-all route) is
///   something answering in Core's place, which says nothing of the
///   key: a device taking it for Core's word would switch to a key
///   Core never saw.
/// - 429: the client's ip is rate limited, whatever the key.
/// - 401: Core doesn't know the key, unless it answers that the
///   request is signed for a host Core is not configured as
///   ([SIGNED_FOR_ANOTHER_HOST](crate::SIGNED_FOR_ANOTHER_HOST)), or
///   at a time too far from its clock
///   ([SIGNED_AT_ANOTHER_TIME](crate::SIGNED_AT_ANOTHER_TIME)). No
///   key gets through then, so it is an error of its own, not
///   credentials to replace. The same applies if the answer is about
///   the post-quantum half of the signature
///   ([`NOT_AN_UNKNOWN_KEY`] has all these texts).
/// - Anything else is an error, its status the outermost context
///   where Core answered.
pub(crate) fn client_state(
  answer: anyhow::Result<crate::api::read::GetVersionResponse>,
) -> CicadaClientState {
  let e = match answer {
    Ok(_) => return CicadaClientState::Ok,
    Err(e) => e,
  };
  match e.downcast_ref::<StatusCode>().copied() {
    Some(StatusCode::TOO_MANY_REQUESTS) => {
      CicadaClientState::RateLimited
    }
    Some(StatusCode::UNAUTHORIZED) => {
      let refusal = format!("{e:#}");
      if NOT_AN_UNKNOWN_KEY.iter().any(|said| refusal.contains(said))
      {
        CicadaClientState::OtherError(e)
      } else {
        CicadaClientState::NotAuthenticated
      }
    }
    // Not GetVersion's answer: none of the body is kept.
    Some(status) if status.is_success() => {
      CicadaClientState::OtherError(
        anyhow!(
          "The answer to the authentication check is not one of Cicada Core: something else answers at this address"
        )
        .context(status),
      )
    }
    _ => CicadaClientState::OtherError(e),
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
/// - `client`, `response`: reqwest's client and response of the
///   transport.
/// - `requests`: mogh_auth_client's request functions for that
///   client, `mogh_auth_client::request` or
///   `mogh_auth_client::request::blocking`: the login, the signed
///   posts and the bounded reading of the answers.
/// - `test`: the attribute of the tests, `tokio::test` or `test`.
macro_rules! client {
  (
    $(#[$client_doc:meta])*
    async: [$($async:tt)?],
    await: [$($await:tt)*],
    client: $client:ty,
    response: $response:ty,
    requests: $($requests:ident)::+,
    test: $test:meta $(,)?
  ) => {
    use ::mogh_auth_client::api::{
      login::MoghAuthLoginRequest, manage::MoghAuthManageRequest,
    };
    use ::mogh_error::anyhow::{self, Context as _};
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
      request::{
        AUTH_MANAGE_PATH, CONNECT_TIMEOUT, DEFAULT_REQUEST_TIMEOUT,
        MAX_RESPONSE_BODY_BYTES, MAX_SHORT_BODY_BYTES, Signer,
        request_body,
      },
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
      /// provider / trusted issuer management of an admin,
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
          timeout: DEFAULT_REQUEST_TIMEOUT,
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
      ///
      /// The default http client keeps no cookies, so a login with
      /// a second factor (`LoginLocalUser` answering `Totp` or
      /// `Passkey`, then `CompleteTotpLogin` / ...) can't complete:
      /// its second step needs the session cookie of the first
      /// (`401` "TOTP login has not been initiated"). For one, give
      /// [CicadaClientBuilder::reqwest] a client with a cookie store
      /// (reqwest's `cookies` feature,
      /// `ClientBuilder::cookie_store(true)`).
      pub $($async)? fn auth_login<T>(
        &self,
        request: T,
      ) -> anyhow::Result<T::Response>
      where
        T: Serialize + MoghAuthLoginRequest,
        T::Response: DeserializeOwned,
      {
        $($requests)::+::login(
          &self.reqwest,
          &self.signer.auth_address,
          request,
        )
        $($await)*
      }

      /// A request of the auth management api (`/auth/manage`),
      /// signed like [read](Self::read) / [write](Self::write). Core
      /// accepts a user's signing key there
      /// ([CicadaClient::signing_key]) for what the auth server lets
      /// credentials without a login do: the caller's id, the login
      /// provider / trusted issuer listings and management (an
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

      /// Core's id (`/id`), unauthenticated. It only tells one Core
      /// from another: no client needs it.
      pub $($async)? fn id(&self) -> anyhow::Result<String> {
        self.text("/id")$($await)*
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
      /// [GetVersion](crate::api::read::GetVersion), signed and
      /// sent as [Self::read] sends one, its answer read up to a
      /// line's worth (`client_state` says what each answer means).
      pub $($async)? fn get_client_state(&self) -> CicadaClientState {
        let post = match self
          .signer
          .signed_post("/read", &crate::request::version_request())
        {
          Ok(post) => post,
          Err(e) => return CicadaClientState::OtherError(e),
        };
        crate::request::client_state(
          self.signed_post(&post, MAX_SHORT_BODY_BYTES)$($await)*,
        )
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
      ///
      /// A client of a signing key does not use this function. Its
      /// [Self::write] of [CreateApiToken] is a signed request, and
      /// Core makes the token from the signing key.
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

      /// A signed request to `endpoint`, its answer read up to
      /// [MAX_RESPONSE_BODY_BYTES] and parsed ([Self::signed_post]).
      $($async)? fn post<B: Serialize, R: DeserializeOwned>(
        &self,
        endpoint: &str,
        body: B,
      ) -> anyhow::Result<R> {
        let post = self.signer.signed_post(endpoint, &body)?;
        self.signed_post(&post, MAX_RESPONSE_BODY_BYTES)$($await)*
      }

      /// Sends `post` as mogh_auth_client's `signed_post` does, and
      /// reads the answer ([Self::read_answer]): a success up to
      /// `max_bytes` (keeping none of a body serde refuses), an
      /// error with Core's own error told from a page answering in
      /// its place ([answer_error](crate::request::answer_error)),
      /// which needs the error body whole.
      ///
      /// A request is signed before it is sent, so the time to
      /// connect counts against Core's timestamp tolerance (10
      /// seconds by default). When Core says the timestamp is what it
      /// refuses
      /// ([SIGNED_AT_ANOTHER_TIME](crate::SIGNED_AT_ANOTHER_TIME),
      /// which it finds out before anything else and counts against
      /// nobody), the request goes out once more, signed anew, over
      /// a connection opened before (an unsigned `HEAD` of the
      /// endpoint, no credential in it). Only once: any other
      /// answer, a second refusal included, is the result.
      $($async)? fn signed_post<R: DeserializeOwned>(
        &self,
        post: &::mogh_auth_client::request::SignedPost<'_>,
        max_bytes: usize,
      ) -> anyhow::Result<R> {
        let res = self.send_signed(post)$($await)*?;
        if res.status() != ::http::StatusCode::UNAUTHORIZED {
          return Self::read_answer(res, max_bytes)$($await)*;
        }
        let refusal = $($requests)::+::error_text(res)$($await)*;
        if !refusal.contains(crate::SIGNED_AT_ANOTHER_TIME) {
          return Err(crate::request::answer_error(
            ::http::StatusCode::UNAUTHORIZED,
            refusal.as_bytes(),
          ));
        }
        // Best effort, the request is sent anyway. The answer has
        // no body, the connection goes back to the pool for the
        // request to take.
        if let Ok(res) =
          self.reqwest.head(post.url.clone()).send()$($await)*
        {
          let _ = res.bytes()$($await)*;
        }
        let res = self.send_signed(post)$($await)*?;
        Self::read_answer(res, max_bytes)$($await)*
      }

      /// One attempt of [Self::signed_post], signed now.
      $($async)? fn send_signed(
        &self,
        post: &::mogh_auth_client::request::SignedPost<'_>,
      ) -> anyhow::Result<$response> {
        self
          .reqwest
          .post(post.url.clone())
          .headers(crate::request::attempt_headers(post)?)
          .body(post.body.clone())
          .send()
          $($await)*
          .context("Failed to send the signed request")
      }

      /// Reads an answer of Core's json api: a success up to
      /// `max_bytes` (mogh_auth_client's `json_response`), an error
      /// body up to its `MAX_ERROR_BODY_BYTES`
      /// ([answer_error](crate::request::answer_error)).
      $($async)? fn read_answer<R: DeserializeOwned>(
        res: $response,
        max_bytes: usize,
      ) -> anyhow::Result<R> {
        let status = res.status();
        if status.is_success() {
          return $($requests)::+::json_response(res, max_bytes)
            $($await)*;
        }
        let body = $($requests)::+::error_text(res)$($await)*;
        Err(crate::request::answer_error(status, body.as_bytes()))
      }

      /// A plain text endpoint (`/version`, `/id`): an
      /// unsigned `GET`. Its value only on success, read up to
      /// [MAX_SHORT_BODY_BYTES]: an error page (of a proxy, say) is
      /// never mistaken for one, nor a body without end read.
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
        let status = res.status();
        if !status.is_success() {
          let error = $($requests)::+::error_text(res)$($await)*;
          return Err(crate::request::answer_error(
            status,
            error.as_bytes(),
          ));
        }
        let body =
          $($requests)::+::read_body(res, MAX_SHORT_BODY_BYTES)
            $($await)*
            .with_context(|| {
              format!("Failed to read {endpoint} response")
            })?;
        anyhow::ensure!(
          !body.truncated,
          "The {endpoint} response is longer than {MAX_SHORT_BODY_BYTES} bytes: something else answers at this address"
        );
        String::from_utf8(body.bytes).with_context(|| {
          format!("The {endpoint} response is not UTF-8 text")
        })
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
        Self::read_answer(res, MAX_RESPONSE_BODY_BYTES)$($await)*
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
      timeout: std::time::Duration,
    }

    impl CicadaClientBuilder<'_> {
      /// Use a custom reqwest client instead of the default, which
      /// follows no redirects (a signed request is made for one host
      /// and path, and whatever redirects it would get its body), and
      /// is bounded: [CONNECT_TIMEOUT](crate::CONNECT_TIMEOUT)
      /// to connect,
      /// [Self::timeout] per request. The given client keeps its own
      /// redirect policy and timeouts.
      pub fn reqwest(mut self, reqwest: $client) -> Self {
        self.reqwest = Some(reqwest);
        self
      }

      /// How long a request of the default http client may take:
      /// [DEFAULT_REQUEST_TIMEOUT](crate::DEFAULT_REQUEST_TIMEOUT)
      /// (a minute) unless set here, which says how it is counted.
      /// A client given to [Self::reqwest] keeps its own.
      pub fn timeout(mut self, timeout: std::time::Duration) -> Self {
        self.timeout = timeout;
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
          timeout,
        } = self;
        let signer = Signer::new(&address, client_type, private_key)?;
        let reqwest = match reqwest {
          Some(reqwest) => reqwest,
          None => <$client>::builder()
            .redirect(::reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(timeout)
            .build()
            .context("Failed to build the http client")?,
        };
        Ok(CicadaClient { reqwest, signer })
      }
    }

    #[cfg(test)]
    mod tests {
      use mogh_pki::{EncodedKeyPair, PkiKind};

      use super::*;
      use crate::request::tests::{
        AUTH_MANAGE_BODY, TOKEN_RESPONSES, USER_ID_RESPONSE,
        answering_server, assert_signed_auth_manage,
        assert_token_calls, silent_server, token_server,
      };

      /// A Core which takes the connection and never answers fails
      /// the request once its timeout passed, rather than holding the
      /// caller: a signed request, and a plain one.
      #[$test]
      $($async)? fn requests_time_out() {
        let address = silent_server();
        let keys =
          EncodedKeyPair::generate(PkiKind::Signature).unwrap();
        let client = CicadaClient::builder(
          &address,
          ClientType::User,
          &keys.private,
        )
        .timeout(std::time::Duration::from_millis(300))
        .build()
        .unwrap();
        let started = std::time::Instant::now();
        let e = client
          .read(crate::api::read::GetVersion {})
          $($await)*
          .unwrap_err();
        let timed_out = |e: &anyhow::Error| {
          e.chain().any(|e| {
            e.downcast_ref::<::reqwest::Error>()
              .is_some_and(::reqwest::Error::is_timeout)
          })
        };
        assert!(timed_out(&e), "{e:#}");
        let e = client.version()$($await)*.unwrap_err();
        assert!(timed_out(&e), "{e:#}");
        assert!(
          started.elapsed() < std::time::Duration::from_secs(5),
          "{:?}",
          started.elapsed()
        );
      }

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
        let (address, received) =
          token_server(vec![USER_ID_RESPONSE]);
        let user =
          EncodedKeyPair::generate(PkiKind::Signature).unwrap();
        let client = CicadaClient::signing_key(&address, &user.private)
          .build()
          .unwrap();
        assert_eq!(client.signer.client_type, ClientType::User);
        let response =
          client.auth_manage(AUTH_MANAGE_BODY)$($await)*.unwrap();
        assert_eq!(response.id, "user-1");
        let host = address.trim_start_matches("http://");
        assert_signed_auth_manage(&user, host, &received.recv().unwrap());
      }

      /// An error answer is Core's own where its body is Core's
      /// error (a Serror), read as before (the status outermost,
      /// Core's message and trace below it): not the page of what
      /// answers in its place (a proxy's `404`, a firewall's
      /// `403`, html or json of another shape), which keeps its
      /// status and its text. The same for every request: signed,
      /// plain, and the api token calls.
      #[$test]
      $($async)? fn core_errors_are_told_from_what_answers_in_its_place() {
        let (address, _received) = answering_server(vec![
          ("404 Not Found", "404 page not found"),
          (
            "403 Forbidden",
            r#"{"error":"Device may not read this","trace":["no grant"]}"#,
          ),
          ("404 Not Found", r#"{"error":"No node at path","trace":[]}"#),
          ("403 Forbidden", r#"{"message":"Request blocked"}"#),
          ("403 Forbidden", "<html><body>Access denied</body></html>"),
          ("502 Bad Gateway", "Bad gateway"),
          (
            "503 Service Unavailable",
            r#"{"error":"Starting","trace":[]}"#,
          ),
          ("404 Not Found", r#"{"error":"Unknown token","trace":[]}"#),
          ("403 Forbidden", "Access denied"),
        ]);
        let keys =
          EncodedKeyPair::generate(PkiKind::Signature).unwrap();
        let client =
          CicadaClient::builder(&address, ClientType::Device, &keys.private)
            .build()
            .unwrap();
        let read = || client.read(crate::api::read::GetVersion {});
        for (status, core, text) in [
          (404, false, "404 Not Found: 404 page not found"),
          (
            403,
            true,
            "403 Forbidden: Device may not read this: no grant",
          ),
          (404, true, "404 Not Found: No node at path"),
          (403, false, r#"403 Forbidden: {"message":"Request blocked"}"#),
          (
            403,
            false,
            "403 Forbidden: <html><body>Access denied</body></html>",
          ),
        ] {
          let e = read()$($await)*.unwrap_err();
          assert_eq!(
            e.downcast_ref::<::http::StatusCode>().map(|s| s.as_u16()),
            Some(status),
            "{e:#}"
          );
          assert_eq!(crate::answered_by_core(&e), core, "{e:#}");
          assert_eq!(format!("{e:#}"), text);
        }
        let e = client.version()$($await)*.unwrap_err();
        assert!(!crate::answered_by_core(&e), "{e:#}");
        let e = client.version()$($await)*.unwrap_err();
        assert!(crate::answered_by_core(&e), "{e:#}");
        assert_eq!(format!("{e:#}"), "503 Service Unavailable: Starting");
        let e = client.api_token_info("T")$($await)*.unwrap_err();
        assert!(crate::answered_by_core(&e), "{e:#}");
        let e = client.api_token_info("T")$($await)*.unwrap_err();
        assert!(!crate::answered_by_core(&e), "{e:#}");
      }

      /// A request Core refuses for its timestamp goes out once more,
      /// signed anew, over a connection an unsigned `HEAD` opened:
      /// only once. Any other `401` is the answer.
      #[$test]
      $($async)? fn a_refused_timestamp_is_sent_once_more() {
        let refused: &'static str = Box::leak(
          format!(
            r#"{{"error":"{}","trace":[]}}"#,
            crate::SIGNED_AT_ANOTHER_TIME
          )
          .into_boxed_str(),
        );
        let (address, received) = answering_server(vec![
          ("401 Unauthorized", refused),
          ("200 OK", ""),
          ("200 OK", r#"{"version":"0.27.0"}"#),
          ("401 Unauthorized", refused),
          ("200 OK", ""),
          ("401 Unauthorized", refused),
          (
            "401 Unauthorized",
            r#"{"error":"Invalid client credentials","trace":[]}"#,
          ),
        ]);
        let keys =
          EncodedKeyPair::generate(PkiKind::Signature).unwrap();
        let client =
          CicadaClient::builder(&address, ClientType::Device, &keys.private)
            .build()
            .unwrap();
        let read = || client.read(crate::api::read::GetVersion {});
        assert_eq!(read()$($await)*.unwrap().version, "0.27.0");
        let lines = (0..3)
          .map(|_| received.recv().unwrap().request_line)
          .collect::<Vec<_>>();
        assert_eq!(
          lines,
          ["POST /read HTTP/1.1", "HEAD /read HTTP/1.1", "POST /read HTTP/1.1"]
        );
        // Refused twice: the second refusal is the answer.
        let e = read()$($await)*.unwrap_err();
        assert!(
          format!("{e:#}").contains(crate::SIGNED_AT_ANOTHER_TIME),
          "{e:#}"
        );
        assert!(crate::answered_by_core(&e), "{e:#}");
        // Another refusal is not sent again.
        let e = read()$($await)*.unwrap_err();
        assert_eq!(
          format!("{e:#}"),
          "401 Unauthorized: Invalid client credentials"
        );
        assert_eq!(received.iter().count(), 4);
      }

      /// The plain text endpoints read their answer with a limit:
      /// a longer one (whatever answers in Core's place) is an error,
      /// not read on.
      #[$test]
      $($async)? fn plain_text_answers_are_read_with_a_limit() {
        let long: &'static str = Box::leak(
          "x".repeat(MAX_SHORT_BODY_BYTES + 1).into_boxed_str(),
        );
        let (address, _received) = token_server(vec!["0.23.0", long]);
        let keys =
          EncodedKeyPair::generate(PkiKind::Signature).unwrap();
        let client =
          CicadaClient::builder(&address, ClientType::User, &keys.private)
            .build()
            .unwrap();
        assert_eq!(client.version()$($await)*.unwrap(), "0.23.0");
        let e = client.version()$($await)*.unwrap_err();
        assert!(format!("{e:#}").contains("longer than"), "{e:#}");
      }
    }
  };
}

pub(crate) use client;

#[cfg(test)]
pub(crate) mod tests {
  use http::Method;
  use mogh_pki::{EncodedKeyPair, PkiKind};

  use serde_json::json;

  use super::*;
  use crate::{
    API_HOST_HEADER, API_NONCE_HEADER, API_PUBLIC_KEY_HEADER,
    API_SIGNATURE_HEADER, API_TIMESTAMP_HEADER,
    HYBRID_SIGNATURE_WITHOUT_KEY, POST_QUANTUM_KEY_NOT_REGISTERED,
    POST_QUANTUM_SIGNATURE_REQUIRED, SIGNED_AT_ANOTHER_TIME,
    SIGNED_FOR_ANOTHER_HOST, SIGNED_WITH_ANOTHER_POST_QUANTUM_KEY,
    SignedRequest,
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
    pub(crate) request_line: String,
    /// Lowercase names.
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: serde_json::Value,
    /// The body as it came, which a signature covers.
    pub(crate) raw_body: Vec<u8>,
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
    answering_server(
      responses.into_iter().map(|body| ("200 OK", body)).collect(),
    )
  }

  /// [token_server] answering with a status of its own each: the
  /// status line's code and reason (`404 Not Found`), and the body.
  pub(crate) fn answering_server(
    responses: Vec<(&'static str, &'static str)>,
  ) -> (String, std::sync::mpsc::Receiver<Received>) {
    use std::io::{BufRead as _, Read as _, Write as _};
    let listener =
      std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address =
      format!("http://{}", listener.local_addr().unwrap());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
      for (status, response) in responses {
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
          "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{response}",
          response.len()
        )
        .unwrap();
        tx.send(Received {
          request_line: request_line.trim_end().to_string(),
          headers,
          body: serde_json::from_slice(&body)
            .unwrap_or(serde_json::Value::Null),
          raw_body: body,
        })
        .unwrap();
      }
    });
    (address, rx)
  }

  /// An http server which takes every connection and never answers,
  /// holding it open. Returns its address.
  pub(crate) fn silent_server() -> String {
    let listener =
      std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address =
      format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
      let mut held = Vec::new();
      for stream in listener.incoming() {
        held.push(stream);
      }
    });
    address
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

  /// What [token_server] answers a signed `GetUserId`.
  pub(crate) const USER_ID_RESPONSE: &str = r#"{"id":"user-1"}"#;

  /// A signed auth management request, as a signing key client of
  /// `user` sent it to [token_server] at `host`: to `/auth/manage`,
  /// as a user, with the untyped root's body, and signed by the
  /// user's key for the host, over exactly that body.
  pub(crate) fn assert_signed_auth_manage(
    user: &EncodedKeyPair,
    host: &str,
    request: &Received,
  ) {
    assert_eq!(request.request_line, "POST /auth/manage HTTP/1.1");
    let header = |name: &str| {
      request
        .headers
        .iter()
        .find(|(header, _)| header == name)
        .map(|(_, value)| value.clone())
        .unwrap_or_else(|| panic!("no {name} header"))
    };
    assert_eq!(header(API_TYPE_HEADER), "User");
    assert_eq!(
      request.body,
      json!({ "type": "GetUserId", "params": {} })
    );
    let signed = Signed::of(request.headers.iter().cloned());
    assert_eq!(signed.public_key, user.public.as_str());
    assert_eq!(signed.host, host);
    signed
      .verify(
        host,
        "POST",
        "/auth/manage",
        signed.timestamp,
        &request.raw_body,
      )
      .unwrap();
  }

  /// The headers of a signed request, as Core reads them.
  struct Signed {
    public_key: String,
    /// `X-API-PQ-PUBLIC-KEY`, sent by a hybrid signer.
    post_quantum_public_key: Option<String>,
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
      let optional = |name: &str| {
        headers
          .iter()
          .find(|(header, _)| header.eq_ignore_ascii_case(name))
          .map(|(_, value)| value.clone())
      };
      let header = |name: &str| {
        optional(name).unwrap_or_else(|| panic!("no {name} header"))
      };
      Signed {
        public_key: header(API_PUBLIC_KEY_HEADER),
        post_quantum_public_key: optional(
          crate::API_PQ_PUBLIC_KEY_HEADER,
        ),
        host: header(API_HOST_HEADER),
        timestamp: header(API_TIMESTAMP_HEADER).parse().unwrap(),
        nonce: header(API_NONCE_HEADER),
        signature: header(API_SIGNATURE_HEADER),
      }
    }

    /// Verifies the way Core's auth does (mogh_auth_server's
    /// middleware): with the public keys the request names, over the
    /// message mogh_auth_client builds. Every request Cicada's
    /// clients sign is signed with both keys.
    fn verify(
      &self,
      host: &str,
      method: &str,
      path: &str,
      timestamp: i64,
      body: &[u8],
    ) -> anyhow::Result<()> {
      let fingerprint =
        mogh_auth_client::signature::verify_request_signature(
          &SignedRequest {
            host,
            method,
            path_and_query: path,
            timestamp,
            nonce: &self.nonce,
            body,
          },
          &self.public_key,
          self.post_quantum_public_key.as_deref(),
          &self.signature,
        )?;
      anyhow::ensure!(fingerprint.is_some(), "not signed hybrid");
      Ok(())
    }
  }

  fn signed_by(headers: Vec<(&'static str, String)>) -> Signed {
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

  /// A signed post goes to the endpoint under the address, and is
  /// signed for the address' host and the endpoint itself (the path
  /// Core receives: a reverse proxy strips the address' path
  /// prefix), with the client type along and exactly the body it
  /// sends.
  #[test]
  fn signed_posts_are_signed_for_what_core_receives() {
    let device =
      EncodedKeyPair::generate(PkiKind::Signature).unwrap();
    let signer = signer(
      "https://cicada.example.com/prefix/",
      ClientType::Device,
      &device,
    );
    let post =
      signer.signed_post("/read", &version_request()).unwrap();
    assert_eq!(
      post.url.as_str(),
      "https://cicada.example.com/prefix/read"
    );
    assert_eq!(post.host, "cicada.example.com");
    assert_eq!(post.path_and_query, "/read");
    assert_eq!(post.keys.public.as_str(), device.public.as_str());
    // The tagged body, as its text: `type` first.
    assert_eq!(
      String::from_utf8(post.body.clone()).unwrap(),
      r#"{"type":"GetVersion","params":{}}"#
    );
    assert_eq!(post.headers.get(API_TYPE_HEADER).unwrap(), "Device");
  }

  /// A body over what Core reads of an http request is not sent:
  /// refused as Core would (413), and told apart as the client's
  /// own refusal ([crate::RequestTooLarge]). One at the limit goes.
  #[test]
  fn signed_posts_over_the_body_limit_are_not_sent() {
    let keys = EncodedKeyPair::generate(PkiKind::Signature).unwrap();
    let signer =
      signer("https://c.example.com", ClientType::Device, &keys);
    // The envelope: `{"type":"T","params":"..."}`.
    let envelope = r#"{"type":"T","params":""}"#.len();
    let params = |len: usize| "x".repeat(len - envelope);
    let limit = crate::MAX_HTTP_BODY_BYTES;
    let at_limit = params(limit);
    let post = signer
      .signed_post("/write", &request_body("T", at_limit.as_str()))
      .unwrap();
    assert_eq!(post.body.len(), limit);
    let over = params(limit + 1);
    let e = signer
      .signed_post("/write", &request_body("T", over.as_str()))
      .err()
      .expect("an oversized body was signed to be sent");
    assert_eq!(
      e.downcast_ref::<StatusCode>(),
      Some(&StatusCode::PAYLOAD_TOO_LARGE)
    );
    assert_eq!(
      e.downcast_ref::<crate::RequestTooLarge>(),
      Some(&crate::RequestTooLarge {
        size: limit + 1,
        limit,
        websocket: false,
      })
    );
  }

  /// A request which doesn't serialize (a path which is not UTF-8)
  /// is an error of the request, never a panic of the client: the
  /// body goes straight from the request to its text.
  #[cfg(unix)]
  #[test]
  fn a_request_which_does_not_serialize_is_an_error() {
    use std::os::unix::ffi::OsStrExt as _;
    let keys = EncodedKeyPair::generate(PkiKind::Signature).unwrap();
    let signer =
      signer("https://c.example.com", ClientType::Device, &keys);
    let request = crate::api::read::FindNodeWithPath {
      filesystem: crate::entities::filesystem::FilesystemId(
        String::from("fs"),
      ),
      path: std::path::PathBuf::from(std::ffi::OsStr::from_bytes(
        b"app/\xff.yaml",
      )),
      interpolated: false,
      environments: Vec::new(),
    };
    let e = signer
      .signed_post(
        "/read",
        &request_body("FindNodeWithPath", &request),
      )
      .err()
      .expect("a path which is not UTF-8 serialized");
    assert!(format!("{e:#}").contains("UTF-8"), "{e:#}");
    let e = crate::api::ws::WsRequest::new(
      1,
      "FindNodeWithPath",
      &request,
      None,
    )
    .expect_err("a path which is not UTF-8 serialized");
    assert!(e.to_string().contains("UTF-8"), "{e}");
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
  /// key gets through, and none is to be replaced. The same applies
  /// if Core says that it does not accept the post-quantum half of the
  /// signature.
  #[test]
  fn refusals_which_are_not_about_the_key_are_told_apart() {
    // Core's answer as the client reads it (mogh_auth_client's
    // parse of an error body).
    let answer = |status, body: &str| {
      mogh_auth_client::request::parse_response(
        status,
        body.as_bytes(),
      )
    };
    let state = |status, body: &str| {
      client_state(answer(
        status,
        &serde_json::json!({ "error": body }).to_string(),
      ))
    };
    assert!(matches!(
      state(StatusCode::UNAUTHORIZED, "Invalid client credentials"),
      CicadaClientState::NotAuthenticated
    ));
    assert!(matches!(
      client_state(answer(StatusCode::UNAUTHORIZED, "")),
      CicadaClientState::NotAuthenticated
    ));
    assert!(matches!(
      state(StatusCode::TOO_MANY_REQUESTS, "Too many attempts"),
      CicadaClientState::RateLimited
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
      (
        StatusCode::UNAUTHORIZED,
        format!(
          "{SIGNED_WITH_ANOTHER_POST_QUANTUM_KEY} than the one this key is registered with"
        ),
      ),
      (
        StatusCode::UNAUTHORIZED,
        format!(
          "{POST_QUANTUM_KEY_NOT_REGISTERED}, and this server only takes keys which are"
        ),
      ),
      (
        StatusCode::UNAUTHORIZED,
        format!(
          "{POST_QUANTUM_SIGNATURE_REQUIRED}: this key is registered with its post-quantum key"
        ),
      ),
      (
        StatusCode::UNAUTHORIZED,
        format!(
          "X-API-SIGNATURE is not a signature (64 bytes, base64): {HYBRID_SIGNATURE_WITHOUT_KEY}"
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
    let version_state = |status, body: &str| {
      client_state(mogh_auth_client::request::parse_response(
        status,
        body.as_bytes(),
      ))
    };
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

  /// The http transport carries what doesn't fit a websocket
  /// message: an answer past the websocket's cap (a file of more
  /// than 64 MiB, which Core keeps up to 256 MiB) is read whole.
  #[cfg(feature = "async")]
  #[tokio::test]
  async fn answers_past_the_websocket_cap_are_read_over_http() {
    let data = "x".repeat(crate::api::ws::MAX_MESSAGE_BYTES + 1024);
    let answer: &'static str = Box::leak(
      format!(r#"{{"env_file":"{data}"}}"#).into_boxed_str(),
    );
    let (address, _received) = token_server(vec![answer]);
    let keys = EncodedKeyPair::generate(PkiKind::Signature).unwrap();
    let client = crate::CicadaClient::builder(
      &address,
      ClientType::Device,
      &keys.private,
    )
    .build()
    .unwrap();
    let response = client
      .read(crate::api::read::GetEnvironmentEnvFile {
        environments: vec![String::from("app")],
        local_only: false,
        keys: Vec::new(),
      })
      .await
      .unwrap();
    assert_eq!(response.env_file.len(), data.len());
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
