//! Refuses a signed request's exact signature the second time
//! Core sees it.
//!
//! A request signature (mogh_auth's signed requests: a user's
//! signing key, a device, onboarding or recovery key) covers the
//! host, method, path and query, timestamp, nonce and body, and
//! Core refuses one whose `X-API-TIMESTAMP` is further than
//! `signed_request_timestamp_tolerance_ms` from its clock. Within
//! that window the same request could still be sent again by
//! whoever captured it. Each signature is unique (a client signs
//! every request, and every retry, with a new random nonce) and
//! has one accepted form (the auth server verifies an Ed25519
//! signature strictly: a canonical one, in canonical base64, so
//! nobody can turn it into another which verifies), so one seen
//! before is a replay: 401.
//!
//! The auth server checks the timestamp once, when the headers
//! arrive, and reads the body after (the time a large body takes
//! doesn't count against the tolerance). So the whole request is
//! bounded by its own timestamp here, not by when its body
//! finished: a signed request's body must arrive within the
//! tolerance plus [MAX_SIGNED_BODY_WAIT_MS] of its timestamp
//! ([body_deadline] refuses it with 408 once that passes, while
//! it is read), a signature checked later than that is refused
//! (401), and a signature is remembered until past it (plus
//! [EVICTION_SLACK_MS]). A replay whose headers arrive in time but
//! whose body is held back until the original's entry would have
//! expired is refused either way.
//!
//! Only signatures which verified are remembered (a forged one
//! can't fill the cache or block a real one). Per Core instance
//! and in memory: behind a load balancer spreading requests over
//! several instances (or right after a restart) a replay can land
//! where the signature wasn't seen, TLS stays the primary
//! protection.
//!
//! The request apis check it in the credential override
//! ([CicadaAuthImpl](super::CicadaAuthImpl)'s
//! `handle_request_authentication`, which has the headers). The
//! auth management api's hook sees no headers: [layer] keeps the
//! request's signature in a task local for it
//! ([check_manage_signature]).

use std::{
  collections::HashMap,
  sync::{
    Arc, LazyLock, Mutex,
    atomic::{AtomicBool, Ordering},
  },
  time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
  body::Body,
  extract::Request,
  http::{HeaderMap, Method, header::AUTHORIZATION},
  middleware::Next,
  response::{IntoResponse as _, Response},
};
use futures_util::StreamExt as _;
use mogh_auth_client::signature::{
  API_SIGNATURE_HEADER, API_TIMESTAMP_HEADER,
};
use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};
use sha2::{Digest as _, Sha256};

use crate::config::core_config;

/// The largest `signed_request_timestamp_tolerance_ms` Core starts
/// with: the tolerance is the replay window of a captured request
/// (per instance, see the module docs) as much as the clock skew
/// allowed.
pub const MAX_TIMESTAMP_TOLERANCE_MS: u64 = 60_000;

/// How long past the timestamp tolerance a signed request's body
/// may still be arriving: its whole request must be in within
/// `signed_request_timestamp_tolerance_ms` + this of its
/// `X-API-TIMESTAMP` ([body_deadline], [check_fresh]). 30 seconds
/// carries the largest signed body Core reads (2 MiB,
/// [MAX_HTTP_BODY_BYTES](cicada_client::MAX_HTTP_BODY_BYTES)) over
/// a link of ~70 KB/s, and keeps the remembered signatures to half
/// a minute's worth.
pub const MAX_SIGNED_BODY_WAIT_MS: u64 = 30_000;

/// Beyond the window ([window_ms]), so a signature is forgotten
/// only once a request carrying it can't be accepted any more.
const EVICTION_SLACK_MS: i64 = 1_000;

/// Past this many remembered signatures, expired ones are pruned
/// (at most once a second).
const PRUNE_ABOVE: usize = 1_024;

/// X-API-TOKEN: Core's short lived api tokens, which take the
/// request past the signature ([authenticate_request_with_tokens](super::middleware::authenticate_request_with_tokens)).
const API_TOKEN_HEADER: &str = "x-api-token";
/// X-API-KEY: an api key, which the auth server takes over a
/// signature.
const API_KEY_HEADER: &str = "x-api-key";

struct Seen {
  /// sha256 of the signature → when it may be forgotten (unix ms).
  signatures: HashMap<[u8; 32], i64>,
  last_prune: i64,
}

static SEEN: LazyLock<Mutex<Seen>> = LazyLock::new(|| {
  Mutex::new(Seen {
    signatures: HashMap::new(),
    last_prune: 0,
  })
});

fn now_ms() -> i64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|now| now.as_millis() as i64)
    .unwrap_or_default()
}

/// How long after its timestamp a signed request may still be
/// accepted (ms): the tolerance plus [MAX_SIGNED_BODY_WAIT_MS].
fn window_ms(tolerance_ms: u64) -> i64 {
  i64::try_from(tolerance_ms.saturating_add(MAX_SIGNED_BODY_WAIT_MS))
    .unwrap_or(i64::MAX)
}

/// [window_ms] for Core's configured tolerance.
fn configured_window_ms() -> i64 {
  window_ms(core_config().signed_request_timestamp_tolerance_ms)
}

fn replayed() -> mogh_error::Error {
  anyhow!("Invalid client credentials")
    .status_code(StatusCode::UNAUTHORIZED)
}

/// A request which verified, checked later after its timestamp
/// than any is accepted (its body took too long). It is the time
/// which is refused, not the key: said as the auth server says it
/// of a timestamp outside its tolerance, so a client signs anew
/// rather than take its key for one Core doesn't know.
fn expired(off_ms: i64) -> mogh_error::Error {
  anyhow!(
    "{}: the request completed {off_ms}ms after its X-API-TIMESTAMP",
    cicada_client::SIGNED_AT_ANOTHER_TIME
  )
  .status_code(StatusCode::UNAUTHORIZED)
}

/// A request whose timestamp is past its whole window when it
/// arrives: refused as the auth server refuses one outside its
/// tolerance, saying it is the time. A client then tells clocks
/// which differ from a key Core doesn't know.
fn stale_on_arrival(off_ms: i64) -> mogh_error::Error {
  anyhow!(
    "{}: X-API-TIMESTAMP is {off_ms}ms from it",
    cicada_client::SIGNED_AT_ANOTHER_TIME
  )
  .status_code(StatusCode::UNAUTHORIZED)
}

fn late_body() -> mogh_error::Error {
  anyhow!(
    "The signed request's body did not arrive in time: within \
    signed_request_timestamp_tolerance_ms + {} seconds of its \
    X-API-TIMESTAMP",
    MAX_SIGNED_BODY_WAIT_MS / 1_000
  )
  .status_code(StatusCode::REQUEST_TIMEOUT)
}

/// Remembers the verified `signature` (signed at `timestamp`, unix
/// ms), 401 if it was seen already, or if its request completed
/// longer than the tolerance plus [MAX_SIGNED_BODY_WAIT_MS] after
/// `timestamp` (the auth server checked the timestamp before the
/// body arrived, not now).
pub fn check_fresh(
  signature: &str,
  timestamp: i64,
) -> mogh_error::Result<()> {
  check_fresh_at(
    signature,
    timestamp,
    now_ms(),
    configured_window_ms(),
  )
}

fn check_fresh_at(
  signature: &str,
  timestamp: i64,
  now: i64,
  window_ms: i64,
) -> mogh_error::Result<()> {
  // A signature verified with this timestamp (it is signed), so a
  // request carrying it is only ever accepted up to the window:
  // one remembered until past it can't come back unnoticed.
  if now.saturating_sub(timestamp) > window_ms {
    return Err(expired(now.saturating_sub(timestamp)));
  }
  let digest: [u8; 32] = Sha256::digest(signature.trim()).into();
  let forget_at = timestamp
    .saturating_add(window_ms)
    .saturating_add(EVICTION_SLACK_MS);
  let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
  if seen.signatures.len() > PRUNE_ABOVE
    && now - seen.last_prune >= 1_000
  {
    seen.signatures.retain(|_, forget_at| *forget_at > now);
    seen.last_prune = now;
  }
  match seen.signatures.get(&digest) {
    Some(previous) if *previous > now => Err(replayed()),
    _ => {
      seen.signatures.insert(digest, forget_at);
      Ok(())
    }
  }
}

/// The signature and timestamp of a signed request's headers, if
/// it carries them. Only meaningful once the signature verified.
pub fn signature_of(headers: &HeaderMap) -> Option<(String, i64)> {
  let signature = headers.get(API_SIGNATURE_HEADER)?.to_str().ok()?;
  let timestamp = timestamp_of(headers)?;
  Some((signature.to_string(), timestamp))
}

fn timestamp_of(headers: &HeaderMap) -> Option<i64> {
  headers
    .get(API_TIMESTAMP_HEADER)?
    .to_str()
    .ok()?
    .trim()
    .parse()
    .ok()
}

/// [check_fresh] for a verified signed request, by its headers.
/// Nothing to check without them.
pub fn check_headers(headers: &HeaderMap) -> mogh_error::Result<()> {
  check_headers_within(headers, configured_window_ms())
}

pub(super) fn check_headers_within(
  headers: &HeaderMap,
  window_ms: i64,
) -> mogh_error::Result<()> {
  match signature_of(headers) {
    Some((signature, timestamp)) => {
      check_fresh_at(&signature, timestamp, now_ms(), window_ms)
    }
    None => Ok(()),
  }
}

/// The timestamp of a request whose body the auth server reads to
/// verify its signature: it carries X-API-SIGNATURE, and no jwt,
/// api key (the auth server takes those first) or api token (Core
/// takes it first). Not a CONNECT, whose body is the tunnel.
fn signed_body_timestamp(req: &Request) -> Option<i64> {
  let headers = req.headers();
  if !headers.contains_key(API_SIGNATURE_HEADER)
    || headers.contains_key(AUTHORIZATION)
    || headers.contains_key(API_KEY_HEADER)
    || headers.contains_key(API_TOKEN_HEADER)
    || req.method() == Method::CONNECT
  {
    return None;
  }
  timestamp_of(headers)
}

/// The middleware on Core's app: a signed request's body must have
/// arrived within the tolerance plus [MAX_SIGNED_BODY_WAIT_MS] of
/// its timestamp, when [check_fresh] would refuse it anyway, or
/// the request is refused with 408 (Request Timeout) then, not
/// whenever the body finishes. Covers every api which reads a
/// signed body (`/read`, `/write`, `/user`, `/ws`, `/auth`, the
/// auth api's audit layer included). Other requests pass as they
/// are.
pub async fn body_deadline(req: Request, next: Next) -> Response {
  with_body_deadline(req, next, configured_window_ms()).await
}

pub(super) async fn with_body_deadline(
  req: Request,
  next: Next,
  window_ms: i64,
) -> Response {
  let Some(timestamp) = signed_body_timestamp(&req) else {
    return next.run(req).await;
  };
  let now = now_ms();
  let remaining =
    timestamp.saturating_add(window_ms).saturating_sub(now);
  // Stale on arrival: refused as a request signed at another time
  // (401), not as a late body (408), whoever would have read the
  // body first (the audit layer on the /auth roots does).
  if remaining <= 0 {
    return stale_on_arrival(now.saturating_sub(timestamp))
      .into_response();
  }
  let deadline = tokio::time::Instant::now()
    + Duration::from_millis(remaining.unsigned_abs());
  let expired = Arc::new(AtomicBool::new(false));
  let req = req
    .map(|body| deadline_body(body, deadline, Arc::clone(&expired)));
  let response = next.run(req).await;
  // Whoever read the body failed on it (the auth server, as a 400):
  // the deadline is the reason.
  if expired.load(Ordering::Acquire) {
    return late_body().into_response();
  }
  response
}

/// `body`, failing (and flagging `expired`) once `deadline` passes
/// before it has ended.
fn deadline_body(
  body: Body,
  deadline: tokio::time::Instant,
  expired: Arc<AtomicBool>,
) -> Body {
  let stream = futures_util::stream::unfold(
    Some(body.into_data_stream()),
    move |stream| {
      let expired = Arc::clone(&expired);
      async move {
        let mut stream = stream?;
        // The body is polled first: what already arrived passes.
        match tokio::time::timeout_at(deadline, stream.next()).await {
          Ok(Some(chunk)) => Some((chunk, Some(stream))),
          Ok(None) => None,
          Err(_) => {
            expired.store(true, Ordering::Release);
            let error = std::io::Error::new(
              std::io::ErrorKind::TimedOut,
              "signed request body deadline passed",
            );
            Some((Err(axum::Error::new(error)), None))
          }
        }
      }
    },
  );
  Body::from_stream(stream)
}

tokio::task_local! {
  static MANAGE_SIGNATURE: Option<(String, i64)>;
}

/// The middleware on the `/auth` router: runs the request with its
/// signature (if any) at hand for [check_manage_signature].
pub async fn layer(req: Request, next: Next) -> Response {
  let signature = signature_of(req.headers());
  MANAGE_SIGNATURE.scope(signature, next.run(req)).await
}

/// [check_fresh] for the auth management request in progress, once
/// its signature verified. Outside [layer] (no request), or for a
/// request without a signature, there is nothing to check.
pub fn check_manage_signature() -> mogh_error::Result<()> {
  match MANAGE_SIGNATURE.try_with(Clone::clone) {
    Ok(Some((signature, timestamp))) => {
      check_fresh(&signature, timestamp)
    }
    _ => Ok(()),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// The window of the default 1 s tolerance.
  const WINDOW: i64 = 1_000 + MAX_SIGNED_BODY_WAIT_MS as i64;

  /// A signature is accepted once, refused again while a request
  /// carrying it could still be accepted, and forgotten after.
  #[test]
  fn signatures_are_accepted_once() {
    let now = 1_758_800_000_000;
    let signature = format!("replay-test-{}", uuid::Uuid::new_v4());
    check_fresh_at(&signature, now, now, WINDOW).unwrap();
    let err =
      check_fresh_at(&signature, now, now + 500, WINDOW).unwrap_err();
    assert_eq!(err.status, StatusCode::UNAUTHORIZED);
    // Still remembered up to the window plus the slack.
    assert!(
      check_fresh_at(&signature, now, now + WINDOW, WINDOW).is_err()
    );
    // Past the window: refused for its age, whether remembered or
    // not.
    assert!(
      check_fresh_at(&signature, now, now + WINDOW + 1, WINDOW)
        .is_err()
    );
    // Another signature is its own.
    let other = format!("replay-test-{}", uuid::Uuid::new_v4());
    check_fresh_at(&other, now, now, WINDOW).unwrap();
  }

  /// The bypass: the auth server checks the timestamp when the
  /// headers arrive, the replay check runs once the body did. A
  /// replay whose headers came in time but whose body was held back
  /// past the tolerance plus a second (when the old cache forgot
  /// the original) is still refused.
  #[test]
  fn replays_with_a_late_body_are_refused() {
    let timestamp = 1_758_800_000_000;
    let signature = format!("replay-test-{}", uuid::Uuid::new_v4());
    check_fresh_at(&signature, timestamp, timestamp + 5, WINDOW)
      .unwrap();
    for late in [2_001, 3_000, 10_000, WINDOW] {
      let err = check_fresh_at(
        &signature,
        timestamp,
        timestamp + late,
        WINDOW,
      )
      .unwrap_err();
      assert_eq!(err.status, StatusCode::UNAUTHORIZED, "{late}");
    }
  }

  /// A signature first checked later than the window after its
  /// timestamp (its body arrived that late) is refused, and not
  /// remembered in place of anything.
  #[test]
  fn signatures_older_than_the_window_are_refused() {
    let timestamp = 1_758_800_000_000;
    let signature = format!("replay-test-{}", uuid::Uuid::new_v4());
    let err = check_fresh_at(
      &signature,
      timestamp,
      timestamp + WINDOW + 1,
      WINDOW,
    )
    .unwrap_err();
    assert_eq!(err.status, StatusCode::UNAUTHORIZED);
    // A legitimately slow body, within the window: accepted once.
    let slow = format!("replay-test-{}", uuid::Uuid::new_v4());
    check_fresh_at(&slow, timestamp, timestamp + WINDOW, WINDOW)
      .unwrap();
    assert!(
      check_fresh_at(&slow, timestamp, timestamp + WINDOW, WINDOW)
        .is_err()
    );
  }

  /// A timestamp from the future (a client clock ahead, within the
  /// tolerance) is remembered from it, not from now.
  #[test]
  fn future_timestamps_are_remembered_long_enough() {
    let now = 1_758_800_000_000;
    let signature = format!("replay-test-{}", uuid::Uuid::new_v4());
    check_fresh_at(&signature, now + 900, now, WINDOW).unwrap();
    assert!(
      check_fresh_at(
        &signature,
        now + 900,
        now + 900 + WINDOW,
        WINDOW
      )
      .is_err()
    );
  }

  /// A body arriving in time passes through the deadline whole; one
  /// still arriving at the deadline fails (and flags it), rather
  /// than being waited for.
  #[tokio::test]
  async fn bodies_are_read_until_the_deadline() {
    let deadline =
      tokio::time::Instant::now() + Duration::from_secs(5);
    let expired = Arc::new(AtomicBool::new(false));
    let body = deadline_body(
      Body::from("in time"),
      deadline,
      Arc::clone(&expired),
    );
    let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    assert_eq!(&bytes[..], b"in time");
    assert!(!expired.load(Ordering::Acquire));

    let (tx, rx) = tokio::sync::mpsc::channel::<
      Result<axum::body::Bytes, std::io::Error>,
    >(1);
    tx.send(Ok("the first half".into())).await.unwrap();
    let body = Body::from_stream(tokio_stream_from(rx));
    let deadline =
      tokio::time::Instant::now() + Duration::from_millis(200);
    let started = std::time::Instant::now();
    let body = deadline_body(body, deadline, Arc::clone(&expired));
    // The second half never comes (the sender is kept alive).
    assert!(axum::body::to_bytes(body, usize::MAX).await.is_err());
    assert!(expired.load(Ordering::Acquire));
    assert!(started.elapsed() < Duration::from_secs(5));
    drop(tx);
  }

  /// A signed request whose window already passed when it arrived is
  /// refused (401) before anything reads its body, even where the
  /// body is read first (the /auth roots' audit layer), not as a late
  /// body (408). The answer says it is the time, as the auth server
  /// says of a timestamp outside its tolerance: a client whose clock
  /// is far behind must not take it for a key Core doesn't know.
  #[tokio::test]
  async fn stale_on_arrival_is_expired_not_late() {
    use axum::{Router, routing::post};
    use tower::ServiceExt as _;
    let app = Router::new()
      .route("/", post(|_body: axum::body::Bytes| async { "read" }))
      .layer(axum::middleware::from_fn(|req, next| {
        with_body_deadline(req, next, 1_000)
      }));
    let request = |timestamp: i64| {
      axum::http::Request::post("/")
        .header(API_SIGNATURE_HEADER, "c2ln")
        .header(API_TIMESTAMP_HEADER, timestamp.to_string())
        .body(Body::from("a body"))
        .unwrap()
    };
    let stale = app
      .clone()
      .oneshot(request(now_ms() - 5_000))
      .await
      .unwrap();
    assert_eq!(stale.status(), StatusCode::UNAUTHORIZED);
    let answer =
      axum::body::to_bytes(stale.into_body(), 4096).await.unwrap();
    let answer = String::from_utf8_lossy(&answer);
    assert!(
      answer.contains(cicada_client::SIGNED_AT_ANOTHER_TIME),
      "{answer}"
    );
    let fresh = app.oneshot(request(now_ms())).await.unwrap();
    assert_eq!(fresh.status(), StatusCode::OK);
  }

  fn tokio_stream_from<T: Send + 'static>(
    mut rx: tokio::sync::mpsc::Receiver<T>,
  ) -> impl futures_util::Stream<Item = T> + Send + 'static {
    futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx))
  }

  #[test]
  fn headers_carry_the_signature() {
    let mut headers = HeaderMap::new();
    assert_eq!(signature_of(&headers), None);
    headers.insert(API_SIGNATURE_HEADER, "abc".parse().unwrap());
    assert_eq!(signature_of(&headers), None);
    headers.insert(API_TIMESTAMP_HEADER, " 12 ".parse().unwrap());
    assert_eq!(
      signature_of(&headers),
      Some((String::from("abc"), 12))
    );
  }
}
