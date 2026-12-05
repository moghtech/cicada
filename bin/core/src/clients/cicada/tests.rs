//! The remote Cicada client against a scripted remote
//! ([MockCore]): both auth modes on the wire, token reuse and
//! backoffs, the hop guard, and the hardening (no redirects,
//! capped reads, no echoed bodies).
//!
//! The caches are process-global: every test uses its own mock
//! (its own port, so its own endpoint and origin) and its own
//! provider ids.

use std::time::Duration;

use axum::{
  Router,
  body::Body,
  http::{Method, Request, StatusCode},
  routing::post,
};
use mogh_pki::{EncodedKeyPair, PkiKind};
use tower::ServiceExt as _;

use super::*;
use crate::db::tests::cicada_mock::{
  MOCK_API_KEY, MOCK_API_SECRET, MOCK_PREFIX, MockCore, Seen, serror,
};

fn inline(value: &str) -> ProviderCredential {
  ProviderCredential::Inline(SecretString::from(value.to_string()))
}

fn signing_key() -> EncodedKeyPair {
  EncodedKeyPair::generate(PkiKind::Signature).unwrap()
}

/// A stored api key mode provider on the mock.
fn api_key_remote(provider: &str, mock: &MockCore) -> RemoteCicada {
  RemoteCicada::for_provider(
    provider,
    &mock.endpoint(),
    Some(MOCK_API_KEY),
    inline(MOCK_API_SECRET),
  )
  .unwrap()
}

/// A stored signing key mode provider on the mock.
fn signing_remote(
  provider: &str,
  endpoint: &str,
  key: &EncodedKeyPair,
) -> RemoteCicada {
  RemoteCicada::for_provider(
    provider,
    endpoint,
    None,
    inline(key.private.as_str()),
  )
  .unwrap()
}

/// The `{error}` of a failed call, with its context chain.
fn failure<T>(result: anyhow::Result<T>) -> String {
  match result {
    Ok(_) => panic!("the call must fail"),
    Err(e) => format!("{e:#}"),
  }
}

fn auth_backoff_set(provider: &str) -> bool {
  AUTH_BACKOFFS
    .iter()
    .any(|entry| entry.key().provider == provider)
}

fn origin(mock: &MockCore) -> String {
  mock.endpoint()
}

// ================
//  SIGNING KEY MODE
// ================

/// A signed request is signed right before it is sent, for the
/// host of the endpoint, over the path relative to the endpoint (a
/// proxy strips the endpoint's path prefix, the remote verifies what
/// it receives) and exactly the body sent; it carries the signature
/// headers and no other credential. Nothing is asked of the remote
/// first: the signing key is all it takes.
#[tokio::test]
async fn signed_requests_verify_on_the_path_relative_to_the_endpoint()
{
  let mock = MockCore::start().await;
  let key = signing_key();
  let endpoint = format!("{}{MOCK_PREFIX}/", mock.endpoint());
  let remote = signing_remote("sp_unit_signed", &endpoint, &key);

  let secrets = remote.environment_secrets("app/prod").await.unwrap();
  assert_eq!(secrets.len(), 1);
  assert_eq!(secrets["A"].as_str(), "1");

  let seen = mock.seen();
  // The read alone: the remote's public key is not needed to sign.
  assert_eq!(seen.len(), 1, "{seen:#?}");
  let read = &seen[0];
  assert!(read.prefixed, "the endpoint's prefix is in the url");
  assert_eq!(read.path, "/read/GetEnvironmentSecrets");
  assert_eq!(
    read.signer.as_deref(),
    Some(key.public.as_str()),
    "the signature verifies over the path relative to the endpoint"
  );
  assert_eq!(read.header("x-api-type"), Some("User"));
  assert_eq!(read.header(HOPS_HEADER), Some("1"));
  assert_eq!(read.header("content-type"), Some("application/json"));
  for credential in ["x-api-token", "x-api-key", "x-api-secret"] {
    assert!(read.headers.get(credential).is_none(), "{credential}");
  }
  assert_eq!(
    serde_json::from_slice::<serde_json::Value>(&read.body).unwrap(),
    serde_json::json!({
      "environments": ["app/prod"],
      "local_only": false,
    })
  );
  // The request names the signing key, and is signed for the
  // mock's host (the endpoint's, without its path prefix): the
  // prefixed path is not what was signed, nor is another host.
  assert_eq!(
    read.header(cicada_client::API_PUBLIC_KEY_HEADER),
    Some(key.public.as_str())
  );
  assert_eq!(
    read.header(cicada_client::API_HOST_HEADER),
    Some(mock.addr.to_string().as_str())
  );
  // Signed with both keys, as Cicada's clients sign.
  assert!(
    read
      .header(cicada_client::API_PQ_PUBLIC_KEY_HEADER)
      .is_some()
  );
  let verifies = |host: &str, path: &str| {
    mogh_auth_client::signature::verify_request_signature(
      &cicada_client::SignedRequest {
        host,
        method: "POST",
        path_and_query: path,
        timestamp: read
          .header(cicada_client::API_TIMESTAMP_HEADER)
          .unwrap()
          .parse()
          .unwrap(),
        nonce: read.header(cicada_client::API_NONCE_HEADER).unwrap(),
        body: &read.body,
      },
      key.public.as_str(),
      read.header(cicada_client::API_PQ_PUBLIC_KEY_HEADER),
      read.header(cicada_client::API_SIGNATURE_HEADER).unwrap(),
    )
    .is_ok_and(|fingerprint| fingerprint.is_some())
  };
  let host = mock.addr.to_string();
  assert!(verifies(&host, "/read/GetEnvironmentSecrets"));
  assert!(!verifies(
    &host,
    &format!("{MOCK_PREFIX}/read/GetEnvironmentSecrets")
  ));
  assert!(!verifies(
    "cicada.example.com",
    "/read/GetEnvironmentSecrets"
  ));

  // The probe signs its GET /user too (an empty body).
  remote.probe().await.unwrap();
  let user = mock.seen_at("/user");
  assert_eq!(user.len(), 1);
  assert_eq!(user[0].method, Method::GET);
  assert_eq!(user[0].signer.as_deref(), Some(key.public.as_str()));
  assert!(user[0].body.is_empty());
  assert_eq!(
    mock.seen_at("/read/GetCoreInfo")[0].signer.as_deref(),
    Some(key.public.as_str())
  );
  // The remote's id is asked for by the probe alone, to tell the
  // remote from this Core: nothing is signed for it, and the
  // request for it carries no credential.
  let id = mock.seen_at("/id");
  assert_eq!(id.len(), 1);
  assert_eq!(id[0].method, Method::GET);
  assert!(id[0].signer.is_none());
}

/// A request the remote refuses for the time it was signed at is
/// sent once more, signed anew: it may only have been slow to get
/// there, and the remote's replay cache refuses a signature twice.
/// Nothing is backed off.
#[tokio::test]
async fn retries_are_signed_anew() {
  let mock = MockCore::start().await;
  let key = signing_key();
  let remote =
    signing_remote("sp_unit_resign", &mock.endpoint(), &key);
  let stale = format!(
    "{}: X-API-TIMESTAMP is 4000ms from it, 1000ms are tolerated",
    cicada_client::SIGNED_AT_ANOTHER_TIME
  );
  mock.script_error(
    "/read/GetEnvironmentsFingerprint",
    StatusCode::UNAUTHORIZED,
    &stale,
  );
  let fingerprint = remote
    .environments_fingerprint(&[String::from("app")])
    .await
    .unwrap();
  assert_eq!(fingerprint.fingerprint, "mock-fingerprint");
  assert!(!fingerprint.volatile);

  let reads = mock.seen_at("/read/GetEnvironmentsFingerprint");
  assert_eq!(reads.len(), 2, "one retry");
  for read in &reads {
    assert_eq!(read.signer.as_deref(), Some(key.public.as_str()));
  }
  let signature = |seen: &Seen| {
    seen
      .header(cicada_client::API_SIGNATURE_HEADER)
      .unwrap()
      .to_string()
  };
  assert_ne!(signature(&reads[0]), signature(&reads[1]));
  // Nothing else was asked of the remote in between.
  assert_eq!(mock.seen().len(), 2);
  assert!(!auth_backoff_set("sp_unit_resign"));

  // Refused for the time again: it is the clocks, by as much as the
  // remote says. Not the key, and nothing a wait would change.
  for _ in 0..2 {
    mock.script_error(
      "/read/GetEnvironmentsFingerprint",
      StatusCode::UNAUTHORIZED,
      &stale,
    );
  }
  let error = failure(
    remote
      .environments_fingerprint(&[String::from("app")])
      .await,
  );
  assert!(error.contains("clocks"), "{error}");
  assert!(error.contains("4000ms"), "{error}");
  assert!(!error.contains("refused the signing key"), "{error}");
  assert!(!auth_backoff_set("sp_unit_resign"));
  assert_eq!(
    mock.seen_at("/read/GetEnvironmentsFingerprint").len(),
    4
  );

  // Any other refusal is about the key, counted by the remote's
  // limiter or not: not sent again, and backed off.
  mock.script_error(
    "/read/GetEnvironmentsFingerprint",
    StatusCode::UNAUTHORIZED,
    "Invalid client credentials",
  );
  let error = failure(
    remote
      .environments_fingerprint(&[String::from("app")])
      .await,
  );
  assert!(error.contains("refused the signing key"), "{error}");
  assert!(!error.contains("clocks"), "{error}");
  assert!(auth_backoff_set("sp_unit_resign"));
  assert_eq!(
    mock.seen_at("/read/GetEnvironmentsFingerprint").len(),
    5
  );
}

/// A remote's own id only tells it from another Core: one whose id
/// changed (its database restored elsewhere) takes the signed
/// requests as before, nothing is refetched or retried.
#[tokio::test]
async fn a_remote_with_another_id_changes_nothing() {
  let mock = MockCore::start().await;
  let key = signing_key();
  let remote =
    signing_remote("sp_unit_rekey", &mock.endpoint(), &key);
  remote.environment_secrets("app").await.unwrap();
  mock.set_id(&crate::config::random_core_id());
  remote.environment_secrets("app").await.unwrap();

  let seen = mock.seen();
  assert_eq!(seen.len(), 2, "{seen:#?}");
  for read in &seen {
    assert_eq!(read.path, "/read/GetEnvironmentSecrets");
    assert_eq!(read.signer.as_deref(), Some(key.public.as_str()));
  }
  assert!(!auth_backoff_set("sp_unit_rekey"));
}

/// A remote which doesn't know itself by the endpoint's host (the
/// address is missing from its `host` / `extra_hosts`) refuses every
/// signed request for it, whatever the key: the error says what to
/// change on the remote, rather than blaming the signing key, and
/// names neither the host nor the endpoint (it reaches readers
/// without `provider:read`).
/// Not retried, and backed off like a refused credential: nothing
/// gets through until the remote's hosts change.
#[tokio::test]
async fn a_remote_which_does_not_know_the_host_says_so() {
  let mock = MockCore::start().await;
  let key = signing_key();
  let provider = "sp_unit_unknown_host";
  let remote = signing_remote(provider, &mock.endpoint(), &key);
  let host = mock.addr.to_string();

  mock.script_error(
    "/read/GetEnvironmentSecrets",
    StatusCode::UNAUTHORIZED,
    &format!(
      "{}: '{host}' is none of the hosts it takes signed requests \
      for",
      cicada_client::SIGNED_FOR_ANOTHER_HOST
    ),
  );
  let error = failure(remote.environment_secrets("app").await);
  assert!(error.contains("extra_hosts"), "{error}");
  assert!(!error.contains(&host), "{error}");
  assert!(!error.contains("refused the signing key"), "{error}");
  assert_eq!(mock.seen().len(), 1, "not retried");
  assert!(auth_backoff_set(provider));

  // While it waits the remote is not asked again, and the error
  // still says what to change.
  let error = failure(remote.environment_secrets("app").await);
  assert!(error.contains("extra_hosts"), "{error}");
  assert!(!error.contains(&host), "{error}");
  assert_eq!(mock.seen().len(), 1);
}

/// A counted refusal of a signed request: the credential is
/// backed off, and later calls fail
/// locally (each would cost the remote's per-ip auth budget) until
/// a Test clears it, or a provider write forgets it.
#[tokio::test]
async fn a_refused_signing_key_backs_off_until_cleared() {
  let mock = MockCore::start().await;
  let key = signing_key();
  let provider = "sp_unit_sig_backoff";
  let remote = signing_remote(provider, &mock.endpoint(), &key);
  let refuse = || {
    mock.script_error(
      "/read/GetEnvironmentSecrets",
      StatusCode::UNAUTHORIZED,
      "Invalid signature | You have 3 attempts remaining",
    )
  };
  refuse();
  let error = failure(remote.environment_secrets("app").await);
  assert!(error.contains("refused the signing key"), "{error}");
  // The key as the remote can register it, whatever it wants.
  let registration = cicada_client::hybrid_public_key(&key).unwrap();
  assert!(error.contains(&registration), "{error}");
  assert!(auth_backoff_set(provider));
  let requests = mock.seen().len();

  let error = failure(remote.environment_secrets("app").await);
  assert!(error.contains("refused this credential"), "{error}");
  assert_eq!(mock.seen().len(), requests, "failed locally");

  clear_backoff(provider);
  assert!(!auth_backoff_set(provider));
  remote.environment_secrets("app").await.unwrap();

  refuse();
  remote.environment_secrets("app").await.unwrap_err();
  assert!(auth_backoff_set(provider));
  forget_tokens(provider);
  assert!(!auth_backoff_set(provider));
  remote.environment_secrets("app").await.unwrap();
}

/// A 429 from the remote's auth limiter (it names the wait, and
/// sends no Retry-After) backs off every signed request to that
/// remote for the wait, rounded up to a second. Api token calls
/// are never limited by the remote: a 429 on one (a proxy's) sets
/// nothing.
#[tokio::test]
async fn rate_limits_back_off_limited_requests_only() {
  let mock = MockCore::start().await;
  let key = signing_key();
  let remote =
    signing_remote("sp_unit_ratelimit", &mock.endpoint(), &key);
  mock.script_error(
    "/read/GetEnvironmentSecrets",
    StatusCode::TOO_MANY_REQUESTS,
    "Too many attempts | Try again in 500ms",
  );
  // Bounded by instants taken around the call: no assumption on how
  // long the call takes.
  let before = Instant::now();
  let error = failure(remote.environment_secrets("app").await);
  assert!(error.contains("429"), "{error}");
  let until =
    ENDPOINT_BACKOFFS.get(&origin(&mock)).unwrap().value().0;
  assert!(until >= before + Duration::from_secs(1), "rounded up");
  assert!(until <= Instant::now() + Duration::from_secs(1));
  let wait = until.saturating_duration_since(Instant::now());
  let requests = mock.seen().len();
  let error = failure(remote.environment_secrets("app").await);
  assert!(error.contains("rate limited"), "{error}");
  assert_eq!(mock.seen().len(), requests, "failed locally");
  tokio::time::sleep(wait + Duration::from_millis(50)).await;
  remote.environment_secrets("app").await.unwrap();

  // Api key mode: a token call's 429 is not the remote's limiter.
  let api = MockCore::start().await;
  let remote = api_key_remote("sp_unit_ratelimit_token", &api);
  api.script_error(
    "/read/GetEnvironmentSecrets",
    StatusCode::TOO_MANY_REQUESTS,
    "Too many requests",
  );
  remote.environment_secrets("app").await.unwrap_err();
  assert!(!ENDPOINT_BACKOFFS.contains_key(&origin(&api)));
  remote.environment_secrets("app").await.unwrap();
  // The mint is limited: its 429 backs the remote off.
  let remote = api_key_remote("sp_unit_ratelimit_mint", &api);
  api.script_error(
    "/write/CreateApiToken",
    StatusCode::TOO_MANY_REQUESTS,
    "Too many attempts | Try again in 12s",
  );
  let before = Instant::now();
  remote.environment_secrets("app").await.unwrap_err();
  let until = ENDPOINT_BACKOFFS.get(&origin(&api)).unwrap().value().0;
  assert!(until >= before + Duration::from_secs(12));
  // A provider already holding a valid token keeps reading: token
  // calls never pass the remote's limiter.
  let holding = api_key_remote("sp_unit_ratelimit_token", &api);
  holding.environment_secrets("app").await.unwrap();
}

// ================
//  API KEY MODE
// ================

/// Concurrent calls of a provider without a token mint one: the
/// slot is locked around the mint. The secret travels to the mint
/// only, every read carries the token alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_calls_mint_one_token() {
  let mock = MockCore::start().await;
  mock.set_mint_delay(Duration::from_millis(100));
  let provider = "fp_unit_mint_once";
  let remote = api_key_remote(provider, &mock);
  let results = futures_util::future::join_all(
    (0..8).map(|_| remote.environment_secrets("app")),
  )
  .await;
  for result in results {
    result.unwrap();
  }
  assert_eq!(mock.mints(), 1);
  let token = mock.tokens().pop().unwrap();

  let mints = mock.seen_at("/write/CreateApiToken");
  assert_eq!(mints.len(), 1);
  assert_eq!(mints[0].header("x-api-key"), Some(MOCK_API_KEY));
  assert_eq!(mints[0].header("x-api-secret"), Some(MOCK_API_SECRET));
  assert!(mints[0].headers.get("x-api-token").is_none());
  assert_eq!(
    serde_json::from_slice::<serde_json::Value>(&mints[0].body)
      .unwrap(),
    serde_json::json!({
      "ttl_seconds": 3600,
      "name": format!("cicada provider {provider}"),
    })
  );
  let reads = mock.seen_at("/read/GetEnvironmentSecrets");
  assert_eq!(reads.len(), 8);
  for read in reads {
    assert_eq!(read.header("x-api-token"), Some(token.as_str()));
    for other in
      ["x-api-key", "x-api-secret", "x-api-signature", "x-api-type"]
    {
      assert!(read.headers.get(other).is_none(), "{other}");
    }
  }

  // Another client of the provider (same endpoint and credential)
  // reuses the cached token.
  api_key_remote(provider, &mock)
    .environment_secrets("app")
    .await
    .unwrap();
  assert_eq!(mock.mints(), 1);
}

/// A 401 on a reused token (expired, revoked) drops it and mints
/// once more; a token refused again right after is reported, not
/// minted for in a loop.
#[tokio::test]
async fn a_refused_token_is_reminted_once() {
  let mock = MockCore::start().await;
  let remote = api_key_remote("sp_unit_remint", &mock);
  remote.environment_secrets("app").await.unwrap();
  assert_eq!(mock.mints(), 1);
  mock.revoke_tokens();
  remote.environment_secrets("app").await.unwrap();
  assert_eq!(mock.mints(), 2);
  let paths = mock
    .seen()
    .into_iter()
    .map(|seen| seen.path)
    .collect::<Vec<_>>();
  assert_eq!(
    paths,
    [
      "/write/CreateApiToken",
      "/read/GetEnvironmentSecrets",
      "/read/GetEnvironmentSecrets",
      "/write/CreateApiToken",
      "/read/GetEnvironmentSecrets",
    ]
  );

  for _ in 0..2 {
    mock.script_error(
      "/read/GetEnvironmentSecrets",
      StatusCode::UNAUTHORIZED,
      "Invalid api token",
    );
  }
  let error = failure(remote.environment_secrets("app").await);
  assert!(error.contains("refused the credential"), "{error}");
  assert_eq!(mock.mints(), 3, "one more mint, no loop");
  // A token refusal is not an auth failure the remote counts.
  assert!(!auth_backoff_set("sp_unit_remint"));
}

/// The remote refusing the api key at the mint backs the
/// credential off: later calls fail locally, without the secret
/// travelling again, until a provider write forgets the provider's
/// state or a Test clears the backoff.
#[tokio::test]
async fn a_refused_api_key_backs_off_until_forgotten() {
  let mock = MockCore::start().await;
  let provider = "sp_unit_mint_refused";
  let remote = RemoteCicada::for_provider(
    provider,
    &mock.endpoint(),
    Some(MOCK_API_KEY),
    inline("S_wrong_secret_S"),
  )
  .unwrap();
  let attempts = || mock.seen_at("/write/CreateApiToken").len();
  let error = failure(remote.environment_secrets("app").await);
  assert!(error.contains("refused the api key"), "{error}");
  assert!(error.contains("attempts remaining"), "{error}");
  assert!(!error.contains("S_wrong_secret_S"), "{error}");
  assert_eq!(attempts(), 1);
  assert!(auth_backoff_set(provider));

  let error = failure(remote.environment_secrets("app").await);
  assert!(error.contains("refused this credential"), "{error}");
  assert_eq!(attempts(), 1, "failed locally");
  assert!(mock.seen_at("/read/GetEnvironmentSecrets").is_empty());

  forget_tokens(provider);
  remote.environment_secrets("app").await.unwrap_err();
  assert_eq!(attempts(), 2);
  clear_backoff(provider);
  remote.environment_secrets("app").await.unwrap_err();
  assert_eq!(attempts(), 3);
  assert_eq!(mock.mints(), 0);

  // A corrected secret is another credential: never blocked by the
  // old one's backoff.
  api_key_remote(provider, &mock)
    .environment_secrets("app")
    .await
    .unwrap();
  assert_eq!(mock.mints(), 1);
}

/// forget_tokens drops the provider's cached tokens: the next call
/// mints anew.
#[tokio::test]
async fn forgotten_tokens_are_minted_anew() {
  let mock = MockCore::start().await;
  let provider = "sp_unit_forget";
  let remote = api_key_remote(provider, &mock);
  remote.environment_secrets("app").await.unwrap();
  remote.environment_secrets("app").await.unwrap();
  assert_eq!(mock.mints(), 1);
  assert!(TOKENS.any(|key| key.provider == provider));
  forget_tokens(provider);
  assert!(!TOKENS.any(|key| key.provider == provider));
  remote.environment_secrets("app").await.unwrap();
  assert_eq!(mock.mints(), 2);
}

// ================
//  PROBE
// ================

/// A candidate (a credential or provider not stored yet) never
/// populates the shared caches: its token is its own (minted for
/// the shortest ttl, and revoked after the probe).
#[tokio::test]
async fn candidates_never_populate_the_caches() {
  let mock = MockCore::start().await;
  let endpoint = mock.endpoint();
  let candidate = || {
    RemoteCicada::candidate(
      &endpoint,
      Some(MOCK_API_KEY),
      inline(MOCK_API_SECRET),
    )
    .unwrap()
  };
  candidate().probe().await.unwrap();
  candidate().probe().await.unwrap();
  assert_eq!(mock.mints(), 2, "nothing shared between candidates");
  assert!(!TOKENS.any(|key| key.endpoint == endpoint));
  let mint = &mock.seen_at("/write/CreateApiToken")[0];
  assert_eq!(
    serde_json::from_slice::<serde_json::Value>(&mint.body).unwrap(),
    serde_json::json!({
      "ttl_seconds": 60,
      "name": "cicada provider probe",
    })
  );
  // Both probe tokens were revoked, with the token they revoke.
  assert_eq!(mock.seen_at("/write/RevokeApiToken").len(), 2);
  assert!(mock.tokens().is_empty());
  let info = mock.seen_at("/read/GetCoreInfo");
  assert_eq!(info.len(), 2);
  assert!(info[0].header("x-api-token").is_some());
  assert_eq!(mock.seen_at("/user").len(), 2);

  // Signing key mode: the probe is the two signed reads, after the
  // question who the remote is. Nothing of the remote is fetched (or
  // kept) to sign them.
  let signing = MockCore::start().await;
  let key = signing_key();
  RemoteCicada::candidate(
    &signing.endpoint(),
    None,
    inline(key.private.as_str()),
  )
  .unwrap()
  .probe()
  .await
  .unwrap();
  assert_eq!(
    signing.seen_at("/read/GetCoreInfo")[0].signer.as_deref(),
    Some(key.public.as_str())
  );
  // A stored provider's probe is the same.
  signing_remote("sp_unit_probe_stored", &signing.endpoint(), &key)
    .probe()
    .await
    .unwrap();
  let seen = signing.seen();
  assert_eq!(seen.len(), 6, "{seen:#?}");
  assert!(seen.iter().all(|seen| match seen.path.as_str() {
    "/read/GetCoreInfo" | "/user" => {
      seen.signer.as_deref() == Some(key.public.as_str())
    }
    // Asked without a credential.
    "/id" => seen.signer.is_none(),
    _ => false,
  }));
  assert_eq!(signing.seen_at("/id").len(), 2);
}

/// The probe refuses an endpoint that is this Core itself (its id
/// is this Core's), in both modes, before it presents the
/// credential: the one of a remote user is none this Core knows,
/// and its refusal would count against this Core's own address.
#[tokio::test]
async fn the_probe_refuses_this_core_itself() {
  let mock = MockCore::start().await;
  mock.set_id(crate::config::core_id());
  let key = signing_key();
  let error = failure(
    RemoteCicada::candidate(
      &mock.endpoint(),
      None,
      inline(key.private.as_str()),
    )
    .unwrap()
    .probe()
    .await,
  );
  assert!(error.contains("this Cicada Core itself"), "{error}");
  let seen = mock.seen();
  assert_eq!(seen.len(), 1, "only its id was read: {seen:#?}");
  assert_eq!(seen[0].path, "/id");
  assert!(seen[0].signer.is_none());

  let error = failure(
    RemoteCicada::candidate(
      &mock.endpoint(),
      Some(MOCK_API_KEY),
      inline(MOCK_API_SECRET),
    )
    .unwrap()
    .probe()
    .await,
  );
  assert!(error.contains("this Cicada Core itself"), "{error}");
  assert!(mock.seen_at("/user").is_empty());
  // No token was minted for it.
  assert!(mock.seen_at("/write/CreateApiToken").is_empty());
  assert!(mock.tokens().is_empty());
}

/// A refused candidate is backed off too (briefly): a create
/// retried with the same wrong credential fails locally instead of
/// spending the remote's per-ip auth budget again, and another
/// credential is not blocked by it.
#[tokio::test]
async fn refused_candidates_back_off() {
  let mock = MockCore::start().await;
  let candidate = |secret: &str| {
    RemoteCicada::candidate(
      &mock.endpoint(),
      Some(MOCK_API_KEY),
      inline(secret),
    )
    .unwrap()
  };
  let attempts = || mock.seen_at("/write/CreateApiToken").len();
  let error = failure(candidate("S_candidate_wrong_S").probe().await);
  assert!(error.contains("refused the api key"), "{error}");
  assert_eq!(attempts(), 1);
  let until = AUTH_BACKOFFS
    .iter()
    .find(|entry| {
      entry.key().provider.is_empty()
        && entry.key().endpoint == mock.endpoint()
    })
    .map(|entry| entry.value().0)
    .expect("the candidate is backed off");
  assert!(until - Instant::now() <= CANDIDATE_AUTH_BACKOFF);

  let error = failure(candidate("S_candidate_wrong_S").probe().await);
  assert!(error.contains("refused this credential"), "{error}");
  assert_eq!(attempts(), 1, "failed locally");
  candidate(MOCK_API_SECRET).probe().await.unwrap();
  assert_eq!(attempts(), 2);
}

// ================
//  HARDENING
// ================

/// Redirects are never followed (reqwest would carry the credential
/// headers along): each is an error, and the redirect's target
/// sees no request at all.
#[tokio::test]
async fn redirects_are_refused_and_never_followed() {
  let mock = MockCore::start().await;
  let target = MockCore::start().await;
  let to = |path: &str| format!("{}{path}", target.endpoint());

  // Api key mode: a data call, and the mint.
  mock.script_redirect(
    "/read/GetEnvironmentSecrets",
    &to("/read/GetEnvironmentSecrets"),
  );
  let error = failure(
    api_key_remote("sp_unit_redirect", &mock)
      .environment_secrets("app")
      .await,
  );
  assert!(error.contains("redirect"), "{error}");
  mock.script_redirect(
    "/write/CreateApiToken",
    &to("/write/CreateApiToken"),
  );
  let error = failure(
    api_key_remote("sp_unit_redirect_mint", &mock)
      .environment_secrets("app")
      .await,
  );
  assert!(error.contains("redirect"), "{error}");

  // Signing key mode: a signed call.
  let key = signing_key();
  mock.script_redirect(
    "/read/GetEnvironmentSecrets",
    &to("/read/GetEnvironmentSecrets"),
  );
  let error = failure(
    signing_remote("sp_unit_redirect_signed", &mock.endpoint(), &key)
      .environment_secrets("app")
      .await,
  );
  assert!(error.contains("redirect"), "{error}");

  assert!(target.seen().is_empty(), "{:#?}", target.seen());
}

/// Outbound calls carry the hop count + 1 and the chain of Core
/// ids with this Core appended, and past MAX_HOPS nothing is sent
/// at all (not even a mint).
#[tokio::test]
async fn outbound_hops_are_counted_and_bounded() {
  let mock = MockCore::start().await;
  let remote = api_key_remote("sp_unit_hops", &mock);
  let error = with_chain(
    MAX_HOPS,
    Vec::new(),
    remote.environment_secrets("app"),
  )
  .await
  .unwrap_err();
  assert!(is_hop_limit(&error), "{error:#}");
  assert!(
    format!("{error:#}")
      .contains(&format!("exceeds {MAX_HOPS} hops")),
    "{error:#}"
  );
  assert!(mock.seen().is_empty());

  with_chain(
    MAX_HOPS - 1,
    vec![String::from("coreA"), String::from("coreB")],
    remote.environment_secrets("app"),
  )
  .await
  .unwrap();
  remote.environment_secrets("app").await.unwrap();
  let chain = mock
    .seen()
    .iter()
    .map(|seen| {
      (
        seen.header(HOPS_HEADER).unwrap().to_string(),
        seen.header(VIA_HEADER).unwrap().to_string(),
      )
    })
    .collect::<Vec<_>>();
  // The mint and the read in scope, then the read out of it.
  let own = own_id();
  assert_eq!(
    chain,
    [
      (MAX_HOPS.to_string(), format!("coreA,coreB,{own}")),
      (MAX_HOPS.to_string(), format!("coreA,coreB,{own}")),
      (String::from("1"), own.to_string()),
    ]
  );
}

/// The inbound layer: the request's hop count (absent = 0) and
/// chain of Core ids are in scope for the handler; garbage is a
/// 400, this Core's own id on the chain (a loop) or a count past
/// MAX_HOPS a 508.
#[tokio::test]
async fn the_hops_layer_scopes_inbound_counts() {
  let app = Router::new()
    .route(
      "/",
      post(|| async {
        format!("{} via {}", current_hops(), current_via().join(","))
      }),
    )
    .layer(axum::middleware::from_fn(hops_layer));
  let send = |hops: Option<&str>, via: Option<&str>| {
    let mut request = Request::builder().method("POST").uri("/");
    if let Some(hops) = hops {
      request = request.header(HOPS_HEADER, hops);
    }
    if let Some(via) = via {
      request = request.header(VIA_HEADER, via);
    }
    let request = request.body(Body::empty()).unwrap();
    let app = app.clone();
    async move {
      let response = app.oneshot(request).await.unwrap();
      let status = response.status();
      let body =
        axum::body::to_bytes(response.into_body(), usize::MAX)
          .await
          .unwrap();
      (status, String::from_utf8_lossy(&body).to_string())
    }
  };
  assert_eq!(
    send(None, None).await,
    (StatusCode::OK, String::from("0 via "))
  );
  assert_eq!(
    send(Some("2"), Some("coreA, coreB")).await,
    (StatusCode::OK, String::from("2 via coreA,coreB"))
  );
  assert_eq!(send(Some(" 3 "), None).await.1, "3 via ");
  // A loop: this Core is on the chain already, whatever the count.
  let (status, body) =
    send(Some("1"), Some(&format!("coreA,{}", own_id()))).await;
  assert_eq!(status, StatusCode::LOOP_DETECTED);
  assert!(body.contains("loops back to this Core"), "{body}");
  let (status, body) =
    send(Some(&(MAX_HOPS + 1).to_string()), None).await;
  assert_eq!(status, StatusCode::LOOP_DETECTED);
  assert!(
    body.contains(&format!("exceeds {MAX_HOPS} hops")),
    "{body}"
  );
  // One hop past the limit as a real client sends it (the Vault
  // client does not refuse locally): one id per Core passed,
  // MAX_HOPS + 1 of them. The typed 508, not a malformed chain.
  let ids = |count: u8| {
    (0..count)
      .map(|i| format!("core{i}"))
      .collect::<Vec<_>>()
      .join(",")
  };
  let (status, body) =
    send(Some(&(MAX_HOPS + 1).to_string()), Some(&ids(MAX_HOPS + 1)))
      .await;
  assert_eq!(status, StatusCode::LOOP_DETECTED, "{body}");
  assert!(
    body.contains(&format!("exceeds {MAX_HOPS} hops")),
    "{body}"
  );
  // At the limit the chain is served, and more ids than a chain
  // within it may hold stay garbage.
  assert_eq!(
    send(Some(&MAX_HOPS.to_string()), Some(&ids(MAX_HOPS)))
      .await
      .0,
    StatusCode::OK
  );
  assert_eq!(
    send(Some(&MAX_HOPS.to_string()), Some(&ids(MAX_HOPS + 1)))
      .await
      .0,
    StatusCode::BAD_REQUEST
  );
  for garbage in ["core A", "a,b!", &"x,".repeat(20)] {
    assert_eq!(
      send(Some("1"), Some(garbage)).await.0,
      StatusCode::BAD_REQUEST,
      "{garbage:?}"
    );
  }
  let send = |hops: Option<&str>| send(hops, None);
  for garbage in ["abc", "-1", "256", ""] {
    assert_eq!(
      send(Some(garbage)).await.0,
      StatusCode::BAD_REQUEST,
      "{garbage:?}"
    );
  }
}

#[test]
fn rate_limit_waits_parse() {
  for (message, wait) in [
    ("Too many attempts | Try again in 500ms", Some(1)),
    ("Too many attempts | Try again in 1500ms", Some(2)),
    ("Too many attempts | Try again in 0ms", Some(1)),
    ("Too many attempts | Try again in 12s", Some(12)),
    ("Too many attempts | Try again in 12s | trace", Some(12)),
    ("Too many attempts", None),
    ("Too many attempts | Try again in soon", None),
    ("Too many attempts | Try again in 5m", None),
  ] {
    assert_eq!(
      rate_limit_wait(message),
      wait.map(Duration::from_secs),
      "{message}"
    );
  }
  // Capped, and a default when the wait is not named.
  let before = Instant::now();
  set_endpoint_backoff("unit://capped", "Try again in 99999s");
  let until =
    ENDPOINT_BACKOFFS.get("unit://capped").unwrap().value().0;
  assert!(until <= Instant::now() + MAX_RATE_LIMIT_BACKOFF);
  assert!(until >= before + MAX_RATE_LIMIT_BACKOFF);
  set_endpoint_backoff("unit://default", "Too many requests");
  let until =
    ENDPOINT_BACKOFFS.get("unit://default").unwrap().value().0;
  assert!(until <= Instant::now() + DEFAULT_RATE_LIMIT_BACKOFF);
  assert!(until >= before + DEFAULT_RATE_LIMIT_BACKOFF);
}

fn response(
  status: StatusCode,
  body: impl Into<String>,
) -> reqwest::Response {
  reqwest::Response::from(
    axum::http::Response::builder()
      .status(status)
      .body(body.into())
      .unwrap(),
  )
}

/// Only the remote's own error message (a mogh Serror) is echoed,
/// capped: `last_error` and interpolation errors reach readers
/// without `provider:read`, and a proxy's page or an arbitrary body
/// must never land there.
#[tokio::test]
async fn remote_messages_echo_only_capped_serrors() {
  let page = "<html>SECRET-ECHO</html>";
  let message =
    remote_message(response(StatusCode::BAD_GATEWAY, page)).await;
  assert_eq!(message, "not a Cicada response");
  let message = remote_message(response(
    StatusCode::INTERNAL_SERVER_ERROR,
    serde_json::json!({ "error": "boom", "trace": ["cause"] })
      .to_string(),
  ))
  .await;
  assert_eq!(message, "boom | cause");
  for long in ["x".repeat(5000), "é".repeat(1000)] {
    let message = remote_message(response(
      StatusCode::INTERNAL_SERVER_ERROR,
      serror(&long).to_string(),
    ))
    .await;
    assert!(message.ends_with("... (truncated)"), "{message}");
    assert!(
      message.len()
        <= MAX_REMOTE_MESSAGE_BYTES + "... (truncated)".len(),
      "{}",
      message.len()
    );
  }

  // Through a call: the page never reaches the error; an unknown
  // variant names the remote as too old.
  let mock = MockCore::start().await;
  let remote = api_key_remote("sp_unit_messages", &mock);
  mock.script(
    "/read/GetEnvironmentSecrets",
    StatusCode::BAD_GATEWAY,
    page,
  );
  let error = failure(remote.environment_secrets("app").await);
  assert!(!error.contains("SECRET-ECHO"), "{error}");
  assert!(error.contains("not a Cicada response"), "{error}");
  mock.script_error(
    "/read/GetEnvironmentSecrets",
    StatusCode::INTERNAL_SERVER_ERROR,
    "unknown variant `GetEnvironmentSecrets`",
  );
  let error = failure(remote.environment_secrets("app").await);
  assert!(error.contains("too old"), "{error}");
  mock.script_error(
    "/read/GetEnvironmentSecrets",
    StatusCode::FORBIDDEN,
    "Permission denied",
  );
  let error = failure(remote.environment_secrets("app").await);
  assert!(error.contains("not found or not granted"), "{error}");
}

/// Bodies over the cap are refused: by their declared length before
/// reading, and as they stream in otherwise.
#[tokio::test]
async fn capped_reads_refuse_oversize_bodies() {
  let body = "x".repeat(100);
  let error = read_capped(
    response(StatusCode::OK, body.clone()),
    99,
    transport_error,
  )
  .await
  .unwrap_err();
  assert!(format!("{error:#}").contains("exceeds 99 bytes"));
  assert_eq!(
    read_capped(response(StatusCode::OK, body), 100, transport_error)
      .await
      .unwrap()
      .len(),
    100
  );

  let mock = MockCore::start().await;
  let url = format!("{}/stream", mock.endpoint());
  mock.script_stream("/stream", 1024, 64);
  let streamed = reqwest::get(&url).await.unwrap();
  assert_eq!(streamed.content_length(), None);
  let error = read_capped(streamed, 10_000, transport_error)
    .await
    .unwrap_err();
  assert!(format!("{error:#}").contains("exceeds 10000 bytes"));
  mock.script_stream("/stream", 1024, 64);
  let streamed = reqwest::get(&url).await.unwrap();
  assert_eq!(
    read_capped(streamed, 1 << 20, transport_error)
      .await
      .unwrap()
      .len(),
    65536
  );
}

/// A fetched node is checked before its content is trusted: an
/// archived one, one on another filesystem or not a file is gone
/// (the next walk sees it), and data the remote could not decrypt
/// is an error, never an empty file.
#[tokio::test]
async fn node_contents_are_validated() {
  let mock = MockCore::start().await;
  let remote = api_key_remote("fp_unit_node", &mock);
  let node = |changes: serde_json::Value| {
    let mut node = serde_json::json!({
      "id": "node_1",
      "filesystem": "fs_1",
      "inode": 2,
      "parent": 1,
      "name": "a.conf",
      "perm": 420,
      "kind": "File",
      "interpolation": "Inherit",
      "synced_oid": null,
      "size": 4,
      "archived": null,
      "updated_at": "2026-09-27T00:00:00Z",
      "data": "data",
      "encryption_key": "ek_1",
    });
    for (field, value) in changes.as_object().unwrap() {
      node[field] = value.clone();
    }
    node.to_string()
  };
  for (changes, expected) in [
    (
      serde_json::json!({ "archived": "2026-09-27T00:00:00Z" }),
      "changed while syncing",
    ),
    (
      serde_json::json!({ "filesystem": "fs_2" }),
      "changed while syncing",
    ),
    (
      serde_json::json!({ "kind": "Folder" }),
      "changed while syncing",
    ),
    (serde_json::json!({ "data": null }), "could not decrypt"),
  ] {
    mock.script("/read/GetNode", StatusCode::OK, &node(changes));
    let error = failure(
      remote.node_contents("node_1", "fs_1", Some(4), None).await,
    );
    assert!(error.contains(expected), "{error}");
  }
  mock.script(
    "/read/GetNode",
    StatusCode::OK,
    &node(serde_json::json!({})),
  );
  let contents = remote
    .node_contents("node_1", "fs_1", Some(4), None)
    .await
    .unwrap();
  assert_eq!(contents.data.as_str(), "data");
  assert_eq!(contents.node.perm, Some(420));
  // A file without data (and no key) is an empty file.
  mock.script(
    "/read/GetNode",
    StatusCode::OK,
    &node(
      serde_json::json!({ "data": null, "encryption_key": null }),
    ),
  );
  let contents = remote
    .node_contents("node_1", "fs_1", Some(0), None)
    .await
    .unwrap();
  assert!(contents.data.is_empty());
  // Rendered: the environments travel with the request.
  mock.script(
    "/read/GetNode",
    StatusCode::OK,
    &node(serde_json::json!({})),
  );
  remote
    .node_contents(
      "node_1",
      "fs_1",
      Some(4),
      Some(&[String::from("app/prod")]),
    )
    .await
    .unwrap();
  let request = mock.seen_at("/read/GetNode").pop().unwrap();
  assert_eq!(
    serde_json::from_slice::<serde_json::Value>(&request.body)
      .unwrap(),
    serde_json::json!({
      "id": "node_1",
      "interpolated": true,
      "environments": ["app/prod"],
    })
  );

  // Content past the listed size is refused, however far within
  // the answer cap (which allows for JSON's escaping): raw content
  // gets no growth, rendered content the render allowance.
  mock.script(
    "/read/GetNode",
    StatusCode::OK,
    &node(serde_json::json!({ "data": "datadata" })),
  );
  let error = failure(
    remote.node_contents("node_1", "fs_1", Some(4), None).await,
  );
  assert!(error.contains("answered 8 bytes"), "{error}");
  assert!(error.contains("listed at 4 bytes"), "{error}");
  // Raw content past its listing changed between the listing and
  // the fetch: the next sync lists it again.
  assert!(error.contains("changed meanwhile"), "{error}");
  let grown = "x".repeat(4 + RENDER_GROWTH_BYTES as usize);
  for (data, accepted) in
    [(grown.clone(), true), (grown + "x", false)]
  {
    mock.script(
      "/read/GetNode",
      StatusCode::OK,
      &node(serde_json::json!({ "data": data })),
    );
    let result = remote
      .node_contents(
        "node_1",
        "fs_1",
        Some(4),
        Some(&[String::from("app/prod")]),
      )
      .await;
    assert_eq!(result.is_ok(), accepted, "{}", data.len());
    // A render past the allowance is a limit the same file hits on
    // every sync: the refusal says so, and does not send the
    // operator to wait for the next one.
    if !accepted {
      let error = failure(result);
      assert!(
        error.contains(&format!(
          "rendering added more than {RENDER_GROWTH_BYTES} bytes"
        )),
        "{error}"
      );
      assert!(error.contains("refused on every sync"), "{error}");
      assert!(!error.contains("next sync"), "{error}");
    }
  }
}

/// What content fetches hold in flight is bounded by bytes, not by
/// count: a fetch waits while the others hold the budget, and one
/// whose answer cap exceeds the whole budget takes all of it (it
/// fetches alone, never waits forever).
#[tokio::test]
async fn content_fetches_reserve_their_answer_caps() {
  let permits = tokio::sync::Semaphore::new(100);
  let first = reserve_content(&permits, 100, 60).await.unwrap();
  assert_eq!(permits.available_permits(), 40);
  // 60 more do not fit beside the first.
  let waiting = reserve_content(&permits, 100, 60);
  tokio::pin!(waiting);
  assert!(
    tokio::time::timeout(Duration::from_millis(50), &mut waiting)
      .await
      .is_err(),
    "must wait"
  );
  drop(first);
  let second = waiting.await.unwrap();
  assert_eq!(permits.available_permits(), 40);
  drop(second);
  // Past the budget: all of it.
  let alone = reserve_content(&permits, 100, 1 << 30).await.unwrap();
  assert_eq!(permits.available_permits(), 0);
  drop(alone);
  assert_eq!(permits.available_permits(), 100);
}

/// A 508 from the remote (the chain's hop limit, somewhere past
/// it) comes back typed as [HopLimit], so no Core on the way caches
/// it as the remote's own failure.
#[tokio::test]
async fn relayed_hop_limits_stay_typed() {
  let mock = MockCore::start().await;
  let remote = api_key_remote("sp_unit_relayed_hops", &mock);
  mock.script_error(
    "/read/GetEnvironmentsFingerprint",
    StatusCode::LOOP_DETECTED,
    "Cicada provider chain exceeds 3 hops",
  );
  let error = remote
    .environments_fingerprint(&[String::from("app")])
    .await
    .expect_err("the remote refused the chain");
  assert!(is_hop_limit(&error), "{error:#}");
  // Outside a served request, no hops are in scope.
  assert_eq!(current_hops(), 0);
}

#[test]
fn remote_ids_are_bounded_to_the_id_charset() {
  for id in ["fs_01abc", "node_x-y:z", "0123abcdef"] {
    assert!(valid_remote_id(id), "{id}");
  }
  for id in ["", "has space", "a/b", "a#b", &"x".repeat(129)] {
    assert!(!valid_remote_id(id), "{id}");
  }
}

// ================
//  WORKLOAD IDENTITY
// ================

/// A workload identity as the credential: the token file's jwt is
/// exchanged at the remote's `/auth/token` for a Cicada token, sent
/// as the bearer and cached under the provider; one the remote
/// refuses is exchanged anew, once, reading the file again (the
/// platform rotates it); a token no rule matches fails with the
/// remote's reason.
#[tokio::test]
async fn workload_identity_is_exchanged_for_a_bearer_token() {
  let mock = MockCore::start().await;
  let dir = std::env::temp_dir().join(format!(
    "cicada-workload-{}",
    uuid::Uuid::new_v4().simple()
  ));
  std::fs::create_dir_all(&dir).unwrap();
  let token_file = dir.join("token");
  std::fs::write(&token_file, "eyJ.sa.token\n").unwrap();
  mock.add_workload_token("eyJ.sa.token");
  let remote = RemoteCicada::for_provider(
    "sp_unit_workload",
    &mock.endpoint(),
    None,
    ProviderCredential::Jwt(token_file.to_string_lossy().to_string()),
  )
  .unwrap();
  let secrets = remote.environment_secrets("app/prod").await.unwrap();
  assert_eq!(secrets["A"].as_str(), "1");
  let exchanges = mock.seen_at("/auth/token");
  assert_eq!(exchanges.len(), 1);
  let form = std::str::from_utf8(&exchanges[0].body).unwrap();
  assert!(
    form.contains(
      "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange"
    ),
    "{form}"
  );
  assert!(form.contains("subject_token=eyJ.sa.token"), "{form}");
  assert!(
    form.contains(
      "subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Ajwt"
    ),
    "{form}"
  );
  let read = mock.seen_at("/read/GetEnvironmentSecrets");
  assert_eq!(
    read[0].header("authorization"),
    Some("Bearer W_mock1_W")
  );
  assert!(read[0].header("x-api-token").is_none());
  assert!(read[0].header("x-api-key").is_none());

  // Reused across calls: no second exchange.
  remote.environment_secrets("app/prod").await.unwrap();
  assert_eq!(mock.seen_at("/auth/token").len(), 1);

  // Refused on the remote (expired, revoked): exchanged anew, once.
  mock.revoke_tokens();
  remote.environment_secrets("app/prod").await.unwrap();
  assert_eq!(mock.seen_at("/auth/token").len(), 2);
  let read = mock.seen_at("/read/GetEnvironmentSecrets");
  assert_eq!(
    read.last().unwrap().header("authorization"),
    Some("Bearer W_mock2_W")
  );

  // The file is read at each exchange: a rotated token no rule
  // matches fails with the remote's reason.
  std::fs::write(&token_file, "eyJ.unknown\n").unwrap();
  mock.revoke_tokens();
  let error = failure(remote.environment_secrets("app/prod").await);
  assert!(
    error.contains("no trusted issuer rule matches"),
    "{error}"
  );
  assert!(
    error.contains("refused the workload identity token"),
    "{error}"
  );
  std::fs::remove_dir_all(&dir).unwrap();
}

/// The exchange's refusal is the remote's text (an OAuth error's
/// JSON strings decode `\n` into real line breaks): logged, kept as
/// the backoff's message and stored as a sync error, it is
/// control-escaped and capped, both for an OAuth error and for any
/// other body.
#[tokio::test]
async fn exchange_refusals_are_escaped_and_capped() {
  let mock = MockCore::start().await;
  let dir = std::env::temp_dir().join(format!(
    "cicada-workload-esc-{}",
    uuid::Uuid::new_v4().simple()
  ));
  std::fs::create_dir_all(&dir).unwrap();
  let token_file = dir.join("token");
  std::fs::write(&token_file, "eyJ.sa.token\n").unwrap();
  let remote = RemoteCicada::for_provider(
    "sp_unit_workload_escaped",
    &mock.endpoint(),
    None,
    ProviderCredential::Jwt(token_file.to_string_lossy().to_string()),
  )
  .unwrap();
  let forged = "\n2026-11-13T18:00:00Z  INFO ccore: forged line";
  // Not an OAuth answer (no backoff for a 500).
  mock.script(
    "/auth/token",
    StatusCode::INTERNAL_SERVER_ERROR,
    &format!("plain{forged}"),
  );
  let error = failure(remote.environment_secrets("app/prod").await);
  assert!(error.contains("plain\\n2026-11-13"), "{error}");
  assert!(!error.contains('\n'), "{error}");
  // An OAuth error, its description long past the cap.
  mock.script(
    "/auth/token",
    StatusCode::BAD_REQUEST,
    &serde_json::json!({
      "error": format!("invalid_grant{forged}"),
      "error_description": format!("bad\r\n{}", "x".repeat(10_000)),
    })
    .to_string(),
  );
  let error = failure(remote.environment_secrets("app/prod").await);
  assert!(error.contains("invalid_grant\\n2026-11-13"), "{error}");
  assert!(error.contains("bad\\r\\n"), "{error}");
  assert!(error.contains("(truncated)"), "{error}");
  assert!(!error.contains('\n') && !error.contains('\r'), "{error}");
  assert!(error.len() < 2048, "{}", error.len());
  // The backoff serves the same escaped message.
  let error = failure(remote.environment_secrets("app/prod").await);
  assert!(!error.contains('\n'), "{error}");
  std::fs::remove_dir_all(&dir).unwrap();
}
