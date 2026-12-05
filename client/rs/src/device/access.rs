//! Whether the device's key authenticates, and regaining access
//! when it does not: an unknown device onboards, an expired or
//! replaced key recovers with a recovery key.
//!
//! Core counts every refused credential against the source ip it
//! came from (five in fifteen seconds by default), and answers
//! `429` to everything from that ip once the count is reached,
//! which a device shares with whatever else sits behind its
//! address. So regaining access is sparing with refusals: one probe
//! says why the key is refused, only an answer a key can change
//! leads to a recovery or onboarding request, a recovery key Core
//! refused is not presented again for a while, and an attempt that
//! failed waits longer before the next one. What Core answered a
//! moment ago stands for whoever asks next (the probe, the websocket
//! supervisor, the key check and a loader's next load all get here):
//! nothing is asked twice.

use std::{
  sync::{
    Arc, Mutex, MutexGuard, TryLockError,
    atomic::{AtomicBool, AtomicU64, Ordering},
  },
  time::{Duration, Instant},
};

use http::StatusCode;
use mogh_error::anyhow::{self, anyhow};
use mogh_pki::{EncodedKeyPair, Pkcs8PrivateKey, PkiKind};
use tokio::sync::watch;
use tracing::{debug, error, info, warn};

use super::Device;
use crate::{
  CicadaClientState, HYBRID_SIGNATURE_WITHOUT_KEY,
  POST_QUANTUM_KEY_NOT_REGISTERED, POST_QUANTUM_SIGNATURE_REQUIRED,
  SIGNED_AT_ANOTHER_TIME, SIGNED_FOR_ANOTHER_HOST,
  SIGNED_WITH_ANOTHER_POST_QUANTUM_KEY,
  entities::device::{
    DEVICE_ADDRESS_NOT_ALLOWED, DEVICE_DISABLED, DEVICE_KEY_EXPIRED,
  },
  sync::CicadaClient,
};

/// The shortest wait after an attempt to regain access failed,
/// doubled with every further one up to [MAX_REFUSED_BACKOFF]. As
/// long as Core's default rate limit window: the refusals of two
/// attempts never add up within one.
pub(crate) const REFUSED_BACKOFF: Duration = Duration::from_secs(15);
/// The longest wait between attempts to regain access over http:
/// an operator fixing what was refused (a recovery key, an enabled
/// device) is noticed within about a minute.
const MAX_REFUSED_BACKOFF: Duration = Duration::from_secs(60);
/// The wait while Core can't be reached, which costs nobody
/// anything.
const UNREACHABLE_RETRY: Duration = Duration::from_secs(3);
/// How long Core's refusal of one request under the device key
/// stands for the answer to the next ([Device::note_refusal]).
const REFUSAL_STANDS: Duration = Duration::from_secs(5);
/// How long the outcome of a failed attempt to regain access stands
/// for whoever asks again: the other of two callers, or a caller
/// without a backoff of its own (a loader's next load). The backoff
/// of the others is never shorter.
const ATTEMPT_STANDS: Duration = REFUSED_BACKOFF;
/// How long the device waits for different clocks to agree, before
/// it tells the answer of Core as a refusal ([Device::refusal]). At
/// boot, the clock of a host is possibly not set when the device
/// starts, and the host sets it a short time after that. A clock
/// that is not set after this time stays as it is until a person
/// sets it.
///
/// The value is the time for which the device keeps an answer of
/// Core ([`ATTEMPT_STANDS`]). As a result, Core gave the answer to
/// two tries of the device before the answer is told
/// ([Device::clocks_stay_apart]).
const CLOCKS_MAY_AGREE: Duration = ATTEMPT_STANDS;
/// How long a request waits for the one which is asking Core
/// whether it still refuses the device ([Device::request]): about
/// what an answer takes. Longer, and Core is slow or can't be
/// reached, so the one waiting would not get through either.
const ASKING_WAIT: Duration = Duration::from_secs(1);
/// How often it looks whether the answer is there.
const ASKING_POLL: Duration = Duration::from_millis(10);
/// How long Core's refusal of a key stands which is not the device
/// key: the configured recovery key, and a candidate key waiting at
/// `<key>.next`. Neither is presented again within it (each time
/// would cost a refusal), and both are after it: what was refused
/// may have been answered by something in front of Core, and a
/// recovery whose answer was lost may still have gone through.
const KEY_REFUSAL_STANDS: Duration = Duration::from_secs(5 * 60);

/// Whether Core refused the device key as expired (403 with
/// [DEVICE_KEY_EXPIRED], the contract with Core's auth), which
/// only a recovery key can fix.
pub(crate) fn key_expired(e: &anyhow::Error) -> bool {
  e.downcast_ref::<StatusCode>() == Some(&StatusCode::FORBIDDEN)
    && format!("{e:#}").contains(DEVICE_KEY_EXPIRED)
}

/// Whether Core refused the device as disabled (403 with
/// [DEVICE_DISABLED]): by its text, which tells it from the 403 of
/// a request for what the device may not read.
fn device_disabled(e: &anyhow::Error) -> bool {
  e.downcast_ref::<StatusCode>() == Some(&StatusCode::FORBIDDEN)
    && format!("{e:#}").contains(DEVICE_DISABLED)
}

/// Whether Core refused the device as outside its CIDR whitelist
/// (403 with [DEVICE_ADDRESS_NOT_ALLOWED]).
fn address_not_allowed(e: &anyhow::Error) -> bool {
  e.downcast_ref::<StatusCode>() == Some(&StatusCode::FORBIDDEN)
    && format!("{e:#}").contains(DEVICE_ADDRESS_NOT_ALLOWED)
}

/// Whether Core refused a request as signed for a host it is not
/// configured as (401 with [SIGNED_FOR_ANOTHER_HOST], the
/// contract with the auth server): the address this device reaches
/// Core at is missing from Core's `host` / `extra_hosts`. No key of
/// the device gets through, so neither onboarding nor a recovery
/// key can help: Core's configuration has to change.
pub(crate) fn signed_for_another_host(e: &anyhow::Error) -> bool {
  e.downcast_ref::<StatusCode>() == Some(&StatusCode::UNAUTHORIZED)
    && format!("{e:#}").contains(SIGNED_FOR_ANOTHER_HOST)
}

/// Whether Core refused a request as signed at a time too far from
/// its clock (401 with [SIGNED_AT_ANOTHER_TIME]): the
/// clocks of this device and of Core differ by more than Core
/// tolerates. No key of the device gets through until they agree.
pub(crate) fn signed_at_another_time(e: &anyhow::Error) -> bool {
  e.downcast_ref::<StatusCode>() == Some(&StatusCode::UNAUTHORIZED)
    && format!("{e:#}").contains(SIGNED_AT_ANOTHER_TIME)
}

/// Tells if Core rejected a request because it has no post-quantum key
/// for the key that signed it, or a different one. An operator must
/// save the key on Core again, with its fingerprint ([save_again]).
pub(crate) fn post_quantum_key_refused(e: &anyhow::Error) -> bool {
  unauthorized_saying(
    e,
    [
      POST_QUANTUM_KEY_NOT_REGISTERED,
      SIGNED_WITH_ANOTHER_POST_QUANTUM_KEY,
    ],
  )
}

/// Tells if Core did not get the post-quantum half of a signature. The
/// device signs all its requests with the two keys. The cause is
/// between the device and Core, for example a proxy that removes a
/// header.
fn post_quantum_half_lost(e: &anyhow::Error) -> bool {
  unauthorized_saying(
    e,
    [
      HYBRID_SIGNATURE_WITHOUT_KEY,
      POST_QUANTUM_SIGNATURE_REQUIRED,
    ],
  )
}

/// Tells if `e` is a `401` with one of `texts`.
fn unauthorized_saying(e: &anyhow::Error, texts: [&str; 2]) -> bool {
  e.downcast_ref::<StatusCode>() == Some(&StatusCode::UNAUTHORIZED)
    && {
      let said = format!("{e:#}");
      texts.iter().any(|text| said.contains(text))
    }
}

/// Adds to the answer `e` of Core the value with which an operator
/// saves the key on Core again: its public key with its fingerprint.
/// Only the side that has `private_key` can tell the fingerprint.
/// `name` is the name of the key in the text.
pub(crate) fn save_again(
  e: anyhow::Error,
  name: &str,
  private_key: &Pkcs8PrivateKey,
) -> anyhow::Error {
  let key = EncodedKeyPair::from_private_key(
    PkiKind::Signature,
    private_key.as_str(),
  )
  .and_then(|keys| crate::hybrid_public_key(&keys));
  let Ok(key) = key else {
    return e;
  };
  // Core keeps the post-quantum key of a key for as long as it has
  // the key.
  let another =
    format!("{e:#}").contains(SIGNED_WITH_ANOTHER_POST_QUANTUM_KEY);
  e.context(if another {
    format!(
      "Save another key in place of {name} on Core, then {name} again, as {key}"
    )
  } else {
    format!("Save {name} on Core again, as {key}")
  })
}

/// Whether Core refused the device itself, whatever the request
/// asked for: it is disabled ([DEVICE_DISABLED]), or Core does not
/// take it from its address ([DEVICE_ADDRESS_NOT_ALLOWED]). Every
/// request under its key is refused alike until an operator acts.
/// Not a request held back meanwhile, which Core never got, nor a
/// key which expired ([DEVICE_KEY_EXPIRED]: a recovery fixes it) or
/// which Core does not know (`401`).
pub fn device_refused(e: &anyhow::Error) -> bool {
  device_disabled(e) || address_not_allowed(e)
}

/// Whether the error means "Core is unreachable" (the websocket
/// being down, or an http connect / timeout failure), as opposed to
/// a request-level failure. Unreachability is logged quietly and
/// retried; everything else is a real error.
pub fn core_unreachable(e: &anyhow::Error) -> bool {
  e.downcast_ref::<crate::ws::WsDisconnected>().is_some()
    || e
      .downcast_ref::<crate::reqwest::Error>()
      .is_some_and(|e| e.is_connect() || e.is_timeout())
}

/// Why the device's key does not authenticate. Sits in an anyhow
/// chain (`downcast_ref::<Denied>()`) like the crate's status codes.
#[derive(Debug)]
pub(crate) enum Denied {
  /// 401: Core does not know the key. Never onboarded, or the key
  /// was replaced (a recovery, an UpdateDevice). Onboarding (or a
  /// recovery key) helps.
  Unknown,
  /// 403 with [DEVICE_KEY_EXPIRED]: the key aged past the device's
  /// max age. Only a recovery key helps.
  KeyExpired,
  /// 403 with [DEVICE_ADDRESS_NOT_ALLOWED]: the device is outside
  /// its CIDR whitelist on Core. No key helps; an operator must
  /// change the whitelist, or the device its address.
  AddressNotAllowed(anyhow::Error),
  /// 403 with [DEVICE_DISABLED]: the device is disabled. Onboarding
  /// cannot help; an operator must act. Any other 403 is not Core's
  /// answer about the device (the probe asks for nothing else, so
  /// it is what answers in Core's place, a firewall or a gateway):
  /// [Self::Other].
  Disabled,
  /// 401 with [SIGNED_FOR_ANOTHER_HOST]: Core is not configured
  /// with the address this device reaches it at. No key helps; an
  /// operator must add the address to Core's hosts.
  UnknownHost(anyhow::Error),
  /// 401 with [SIGNED_AT_ANOTHER_TIME]: the clocks of the device
  /// and of Core differ by more than Core tolerates. No key helps;
  /// the clocks have to be synchronized.
  ClockSkew(anyhow::Error),
  /// `401` for the post-quantum key of the device
  /// ([post_quantum_key_refused]). An operator must save the key of
  /// the device on Core again. The device uses no recovery key or
  /// onboarding key for this.
  PostQuantumKey(anyhow::Error),
  /// `401` because Core did not get the post-quantum half of the
  /// signature ([post_quantum_half_lost]). A different key does not
  /// help. An operator must correct the proxy that removes it.
  PostQuantumLost(anyhow::Error),
  /// 429: rate limited by ip, not necessarily bad credentials.
  RateLimited,
  /// Core could not be reached ([core_unreachable]).
  Unreachable(anyhow::Error),
  /// Anything else Core answered.
  Other(anyhow::Error),
}

impl std::fmt::Display for Denied {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Denied::Unknown => {
        f.write_str("Core does not know this device's key")
      }
      Denied::KeyExpired => {
        f.write_str("This device's key expired on Core")
      }
      Denied::AddressNotAllowed(e) => write!(
        f,
        "Cicada Core does not take this device from its address (the device's CIDR whitelist on Core) | {e:#}"
      ),
      Denied::Disabled => {
        f.write_str("This device is disabled on Cicada Core")
      }
      Denied::UnknownHost(e) => write!(
        f,
        "Cicada Core is not configured with the address this device reaches it at (the device's `address`): add it to Core's extra_hosts (CICADA_EXTRA_HOSTS), or use the address in Core's host | {e:#}"
      ),
      Denied::ClockSkew(e) => write!(
        f,
        "The clocks of this device and of Cicada Core differ by more than Core tolerates (its signed_request_timestamp_tolerance_ms): synchronize them (NTP) | {e:#}"
      ),
      Denied::PostQuantumKey(e) => write!(
        f,
        "Cicada Core does not take the post-quantum key of this device | {e:#}"
      ),
      Denied::PostQuantumLost(e) => write!(
        f,
        "The post-quantum half of this device's signatures does not reach Cicada Core: let the X-API-PQ-PUBLIC-KEY header through what is in front of it (a proxy) | {e:#}"
      ),
      Denied::RateLimited => f.write_str(
        "Cicada Core is rate limiting this client, retry later",
      ),
      Denied::Unreachable(e) => {
        write!(f, "Failed to reach Cicada Core: {e:#}")
      }
      Denied::Other(e) => write!(f, "{e:#}"),
    }
  }
}

impl std::error::Error for Denied {}

impl Denied {
  /// Maps the auth probe's outcome.
  pub(crate) fn classify(
    state: CicadaClientState,
  ) -> Result<(), Denied> {
    match state {
      CicadaClientState::Ok => Ok(()),
      CicadaClientState::NotAuthenticated => Err(Denied::Unknown),
      CicadaClientState::RateLimited => Err(Denied::RateLimited),
      CicadaClientState::OtherError(e) => Err(Denied::from_error(e)),
    }
  }

  /// Classifies a failed request or client build.
  pub(crate) fn from_error(e: anyhow::Error) -> Denied {
    let status = e.downcast_ref::<StatusCode>().copied();
    if signed_for_another_host(&e) {
      Denied::UnknownHost(e)
    } else if signed_at_another_time(&e) {
      Denied::ClockSkew(e)
    } else if post_quantum_key_refused(&e) {
      Denied::PostQuantumKey(e)
    } else if post_quantum_half_lost(&e) {
      Denied::PostQuantumLost(e)
    } else if key_expired(&e) {
      Denied::KeyExpired
    } else if address_not_allowed(&e) {
      Denied::AddressNotAllowed(e)
    } else if status == Some(StatusCode::UNAUTHORIZED) {
      Denied::Unknown
    } else if device_disabled(&e) {
      Denied::Disabled
    } else if status == Some(StatusCode::TOO_MANY_REQUESTS) {
      Denied::RateLimited
    } else if core_unreachable(&e) {
      Denied::Unreachable(e)
    } else {
      Denied::Other(e)
    }
  }

  /// [Self::from_error] of an error its caller keeps: whether it is
  /// an answer of Core about the device, and which.
  pub(crate) fn answer(e: &anyhow::Error) -> Option<Denied> {
    let status = e.downcast_ref::<StatusCode>().copied();
    let copy = || anyhow!("{e:#}");
    if signed_for_another_host(e) {
      Some(Denied::UnknownHost(copy()))
    } else if signed_at_another_time(e) {
      Some(Denied::ClockSkew(copy()))
    } else if post_quantum_key_refused(e) {
      Some(Denied::PostQuantumKey(copy()))
    } else if post_quantum_half_lost(e) {
      Some(Denied::PostQuantumLost(copy()))
    } else if key_expired(e) {
      Some(Denied::KeyExpired)
    } else if address_not_allowed(e) {
      Some(Denied::AddressNotAllowed(copy()))
    } else if status == Some(StatusCode::UNAUTHORIZED) {
      Some(Denied::Unknown)
    } else if device_disabled(e) {
      Some(Denied::Disabled)
    } else if status == Some(StatusCode::TOO_MANY_REQUESTS) {
      Some(Denied::RateLimited)
    } else {
      None
    }
  }

  /// [Self::answer] to a request which asks for more than whether
  /// the key authenticates (a mount's sync, a load), where it is
  /// one to hold the next request back for ([Self::holds_requests]).
  /// Core's 403 for what the device may not read says nothing of
  /// the device: only its own texts do ([Self::answer] knows no
  /// other 403).
  fn of_the_device(e: &anyhow::Error) -> Option<Denied> {
    Denied::answer(e).filter(Denied::holds_requests)
  }

  /// Whether Core refusing with this is a reason to hold the
  /// device's other requests back: its refusal of the device
  /// itself, which it counts against the device's address, and the
  /// rate limit that leads to. A request refused for its timestamp
  /// or its host is not counted, nor is the next one bound to be
  /// refused (a request held up on its way is refused for its
  /// time). Core also does not count a request that it rejects for
  /// the post-quantum half of its signature.
  fn holds_requests(&self) -> bool {
    matches!(
      self,
      Denied::Unknown
        | Denied::KeyExpired
        | Denied::Disabled
        | Denied::AddressNotAllowed(_)
        | Denied::RateLimited
    )
  }

  /// The same answer, for whoever asks while it stands.
  fn again(&self) -> Denied {
    let again = |e: &anyhow::Error| anyhow!("{e:#}");
    match self {
      Denied::Unknown => Denied::Unknown,
      Denied::KeyExpired => Denied::KeyExpired,
      Denied::Disabled => Denied::Disabled,
      Denied::AddressNotAllowed(e) => {
        Denied::AddressNotAllowed(again(e))
      }
      Denied::RateLimited => Denied::RateLimited,
      Denied::UnknownHost(e) => Denied::UnknownHost(again(e)),
      Denied::ClockSkew(e) => Denied::ClockSkew(again(e)),
      Denied::PostQuantumKey(e) => Denied::PostQuantumKey(again(e)),
      Denied::PostQuantumLost(e) => Denied::PostQuantumLost(again(e)),
      Denied::Unreachable(e) => Denied::Unreachable(again(e)),
      Denied::Other(e) => Denied::Other(again(e)),
    }
  }

  /// Whether it is an answer of Core about the device, which the
  /// next request would get again: not that Core can't be reached,
  /// or failed.
  fn is_answer(&self) -> bool {
    !matches!(self, Denied::Unreachable(_) | Denied::Other(_))
  }

  /// Whether it may end without anybody acting on it: the rate
  /// limit ends with its window, and clocks which differ agree once
  /// the device's is set (at boot it may not be yet). Who waits for
  /// the device may get it by waiting, so they are not told of a
  /// refusal ([Device::refusal]).
  ///
  /// Clocks that stay different are told as a refusal
  /// ([Device::clocks_stay_apart]).
  fn may_pass(&self) -> bool {
    matches!(self, Denied::RateLimited | Denied::ClockSkew(_))
  }
}

/// How an attempt to regain access ended which another caller (or
/// an earlier call) made a moment ago: Core would answer this one
/// the same, so it is not asked.
#[derive(Debug)]
pub(crate) struct Stands(String);

impl std::fmt::Display for Stands {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(f, "{} (tried a moment ago, and not again yet)", self.0)
  }
}

impl std::error::Error for Stands {}

/// A request given up on while another one finds out whether Core
/// still refuses the device ([Device::request]), and no answer came
/// within [ASKING_WAIT]: both refused would both be counted.
#[derive(Debug)]
pub(crate) struct BeingAsked;

impl std::fmt::Display for BeingAsked {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str(
      "Cicada Core refused this device, and whether it still does is being asked: not asked twice at once",
    )
  }
}

impl std::error::Error for BeingAsked {}

/// What Core answered about the device key, while it stands for the
/// next who asks.
struct Standing {
  /// The access epoch the answer is about.
  epoch: u64,
  /// When Core gave it.
  since: Instant,
  until: Instant,
  denied: Denied,
  /// How the attempt to regain access ended, where one followed.
  failure: Option<String>,
}

/// Core's refusal of the device itself, given to an http request
/// under its key: what holds the device's other requests back
/// ([Device::request]), for [ATTEMPT_STANDS] from when Core said so.
struct Holding {
  /// The access epoch the refusal is about.
  epoch: u64,
  until: Instant,
  /// What Core said.
  said: String,
}

/// What regaining access keeps between its attempts.
#[derive(Default)]
pub(crate) struct AccessState {
  /// Counts the changes to which key authenticates: a recovery, an
  /// onboarding and a rotation each move it. Who regains access
  /// compares it with the count from before Core refused the key.
  epoch: AtomicU64,
  /// One question about the device key at a time, with the attempt
  /// to regain access which may follow: the http probe, the
  /// websocket supervisor and a loader's loads all get there.
  lock: Mutex<()>,
  /// When Core refused the configured recovery key (unknown, used
  /// or expired). They work once, so it is not presented again
  /// while that stands ([KEY_REFUSAL_STANDS]).
  recovery_key_refused: Mutex<Option<Instant>>,
  /// The candidate key at `<key>.next` Core did not know, and when
  /// it said so: not asked about again while that stands.
  candidate_refused: Mutex<Option<(String, Instant)>>,
  /// Core refused the device, last it was asked about it: the
  /// websocket supervisor asks over http before the next upgrade
  /// (see [Device::access_refused]). Only that: nothing waits on it.
  refused: AtomicBool,
  /// Core refused the device itself, and has taken no request under
  /// its key since: of the device's requests one at a time finds
  /// out whether it still does ([Device::request]). Nothing is held
  /// back by it for longer than that one's answer takes.
  one_at_a_time: AtomicBool,
  /// See [Holding].
  holding: Mutex<Option<Holding>>,
  /// The key file was generated at this start, and Core has not
  /// answered anything about the device since: it can't know the
  /// key ([Device::key_is_new]).
  new_key: AtomicBool,
  /// What Core answered a request under the device key a moment
  /// ago: who asks next learns nothing by asking again
  /// ([Device::note_refusal], [Device::regain_access]).
  standing: Mutex<Option<Standing>>,
  /// The time when Core first gave the answer that the clocks are
  /// different, with no different answer after it
  /// ([Device::clocks_stay_apart]). The value is `None` when the last
  /// answer of Core about the device was a different one.
  clocks_differ_since: Mutex<Option<Instant>>,
  /// How the last attempt to regain access ended, where Core's
  /// answer ended it, for whoever follows [Device::refusal]. Changed
  /// together with `refused`: there is none while that is false.
  refusal: watch::Sender<Option<Arc<str>>>,
  /// The tests' clock runs ahead of the real one by this much.
  #[cfg(test)]
  ahead: Mutex<Duration>,
  /// How often the tests' device asked whether its key
  /// authenticates ([Device::probe]), from memory or not.
  #[cfg(test)]
  asked: AtomicU64,
}

impl Device {
  /// The count of changes to which key authenticates (see
  /// [AccessState]).
  pub(crate) fn access_epoch(&self) -> u64 {
    self.access.epoch.load(Ordering::SeqCst)
  }

  /// Another key authenticates from here (a rotation, a recovery),
  /// or the device was registered (onboarding).
  pub(crate) fn access_changed(&self) {
    self.access.epoch.fetch_add(1, Ordering::SeqCst);
    self.not_refused();
    self.access.one_at_a_time.store(false, Ordering::SeqCst);
    self.access.new_key.store(false, Ordering::SeqCst);
  }

  /// Whether Core refused the device, last it was asked. The
  /// websocket supervisor then asks over http before it tries the
  /// upgrade again, which a device Core refuses can't pass: the http
  /// answer says why, and what can be done about it.
  pub(crate) fn access_refused(&self) -> bool {
    self.access.refused.load(Ordering::SeqCst)
  }

  /// Why Core refuses the device, while it does and only an
  /// operator can change that: how the device's last attempt to
  /// regain access ended (Core doesn't know its key and takes no
  /// onboarding key of its own, the device is disabled, Core is not
  /// configured with its address, the onboarding token can't be
  /// read from its file), as the attempt logged it. `None`
  /// until Core answered such an attempt, and again from when Core
  /// takes the device: it welcomes the websocket, takes a request
  /// under the device key, or registers another key. Nothing
  /// changes either way while waiting may still help: Core gives no
  /// answer (it can't be reached, or fails), is rate limiting, or
  /// goes by another time. For an owner which tells the two apart
  /// to others, as Periphery's refused marker does.
  ///
  /// Clocks that are different are told as a refusal after
  /// `CLOCKS_MAY_AGREE`. The device waits only for a clock that the
  /// host did not set at boot.
  pub fn refusal(&self) -> watch::Receiver<Option<Arc<str>>> {
    self.access.refusal.subscribe()
  }

  /// An attempt to regain access for the key of `epoch` ended with
  /// Core's refusal, `why`: whoever follows [Self::refusal] is told.
  /// Unless the device signs with another key by now (a recovery
  /// registered it, and failed after): the refusal was of the key
  /// before. Looked at under the lock [Self::not_refused] takes, so
  /// a key which changes meanwhile ends what is told here.
  fn refused_with(&self, epoch: u64, why: &str) {
    self.access.refusal.send_if_modified(|refusal| {
      if epoch != self.access_epoch() {
        return false;
      }
      self.access.refused.store(true, Ordering::SeqCst);
      if refusal.as_deref() == Some(why) {
        return false;
      }
      *refusal = Some(Arc::from(why));
      true
    });
  }

  /// Core refuses the device no longer, as far as known: whoever
  /// follows [Self::refusal] is told.
  fn not_refused(&self) {
    // Core took the device: its clock answers are not in a row with
    // a later one (see Self::clocks_stay_apart).
    *self.clocks_differ_since() = None;
    self.access.refusal.send_if_modified(|refusal| {
      self.access.refused.store(false, Ordering::SeqCst);
      refusal.take().is_some()
    });
  }

  fn clocks_differ_since(&self) -> MutexGuard<'_, Option<Instant>> {
    self
      .access
      .clocks_differ_since
      .lock()
      .unwrap_or_else(|e| e.into_inner())
  }

  /// Notes the answer `said` of Core in the row of its answers that
  /// the clocks are different. The result is `true` if the clocks
  /// stay different: Core gave this answer [`CLOCKS_MAY_AGREE`] or
  /// longer after the first answer of the row. A different answer of
  /// Core that ends a try to get access ends the row. A request that
  /// Core accepts also ends it ([Self::not_refused]). An error that
  /// is no answer of Core makes no change. An answer of Core about
  /// the key also makes no change: Core does not know the key, or
  /// the key is expired. The try that comes after such an answer
  /// gives the result ([Self::regain_access]).
  ///
  /// The device waits for different clocks when it starts: at boot,
  /// the clock of the host is possibly not set. After
  /// [`CLOCKS_MAY_AGREE`], the clock stays as it is until a person
  /// sets it. The answer is then a refusal for who follows
  /// [Self::refusal], as each other answer for which an operator is
  /// necessary.
  fn clocks_stay_apart(&self, said: &Denied) -> bool {
    if !said.is_answer() {
      return false;
    }
    let mut first = self.clocks_differ_since();
    if !matches!(said, Denied::ClockSkew(_)) {
      *first = None;
      return false;
    }
    // The time when Core gave the answer. The answer that stands is
    // this answer, or the same answer from a moment before: a caller
    // that gets it from memory has no new answer of Core.
    let given = self
      .standing_lock()
      .as_ref()
      .filter(|standing| {
        matches!(standing.denied, Denied::ClockSkew(_))
      })
      .map(|standing| standing.since)
      .unwrap_or_else(|| self.now());
    given.saturating_duration_since(*first.get_or_insert(given))
      >= CLOCKS_MAY_AGREE
  }

  /// Core took the device as it is (it welcomed the websocket, or a
  /// request under the device key): whatever it refused before, it
  /// does not now.
  pub(crate) fn access_granted(&self) {
    let mut holding = self.holding_lock();
    self.not_refused();
    self.access.one_at_a_time.store(false, Ordering::SeqCst);
    self.access.new_key.store(false, Ordering::SeqCst);
    *holding = None;
    *self.standing_lock() = None;
  }

  /// The key file was generated at this start: Core can't know the
  /// key, which is what it would answer. So a new device asks
  /// nothing under it before it onboards (or recovers), where every
  /// one behind the same address would otherwise spend a refusal.
  /// It holds until Core answers the device something: while Core
  /// can't be reached (devices started before it), nothing changes
  /// what it knows.
  pub(crate) fn key_is_new(&self) {
    self.access.refused.store(true, Ordering::SeqCst);
    self.access.new_key.store(true, Ordering::SeqCst);
  }

  /// Core refused an http request signed with the device key (`e`,
  /// made when the access epoch was `epoch`): the same answer a
  /// probe would get. It stands for the next [Self::probe], which
  /// comes right after at startup (the key check, then the access
  /// check), so that one refusal says what two would. Errors which
  /// are no answer about the key (Core unreachable, a server error)
  /// are not kept, nor is an answer about a key the device doesn't
  /// sign with anymore.
  pub(crate) fn note_refusal(&self, epoch: u64, e: &anyhow::Error) {
    if let Some(denied) = Denied::of_the_device(e) {
      self.hold(epoch, &denied);
    }
    self.note_refused_upgrade(epoch, e);
  }

  /// [Self::note_refusal] for the websocket upgrade. What Core says
  /// of the key there stands for who asks next, and holds no http
  /// request back: where the two differ (something in front of Core
  /// which changes the upgrade on its way), the http requests are
  /// the ones which work.
  pub(crate) fn note_refused_upgrade(
    &self,
    epoch: u64,
    e: &anyhow::Error,
  ) {
    if let Some(denied) = Denied::answer(e) {
      self.stand(epoch, denied, None, REFUSAL_STANDS);
    }
  }

  fn standing_lock(&self) -> MutexGuard<'_, Option<Standing>> {
    self
      .access
      .standing
      .lock()
      .unwrap_or_else(|e| e.into_inner())
  }

  fn holding_lock(&self) -> MutexGuard<'_, Option<Holding>> {
    self
      .access
      .holding
      .lock()
      .unwrap_or_else(|e| e.into_inner())
  }

  /// The time the access state goes by.
  fn now(&self) -> Instant {
    #[cfg(test)]
    return Instant::now()
      + *self.access.ahead.lock().unwrap_or_else(|e| e.into_inner());
    #[cfg(not(test))]
    Instant::now()
  }

  /// Keeps what Core answered about the key of `epoch` for the next
  /// who asks, `stands` long. The same answer standing already is
  /// kept, and for no longer than `stands` from when Core gave it:
  /// it may be where this one is from. The outcome of an attempt to
  /// regain access (`failure`) takes the place of what stands (none
  /// is made while one stands), and so does another answer than the
  /// one standing, unless that is such an outcome. An answer about a
  /// key the device doesn't sign with anymore is not kept.
  fn stand(
    &self,
    epoch: u64,
    denied: Denied,
    failure: Option<String>,
    stands: Duration,
  ) {
    if epoch != self.access_epoch() {
      return;
    }
    let now = self.now();
    let mut standing = self.standing_lock();
    self.access.refused.store(true, Ordering::SeqCst);
    if denied.holds_requests() {
      self.access.one_at_a_time.store(true, Ordering::SeqCst);
    }
    if failure.is_none()
      && let Some(current) = standing.as_mut()
      && current.epoch == epoch
      && current.until > now
    {
      if current.failure.is_some() {
        return;
      }
      // The same answer, which may be where this one is from.
      // Another one is what Core says now.
      if std::mem::discriminant(&current.denied)
        == std::mem::discriminant(&denied)
      {
        current.until = current.until.max(current.since + stands);
        return;
      }
    }
    *standing = Some(Standing {
      epoch,
      since: now,
      until: now + stands,
      denied,
      failure,
    });
  }

  /// What Core answered about the key of `epoch` goes on standing,
  /// for `stands` from when Core gave the answer. Only that: who
  /// goes by the answer learned nothing new from Core, so it is
  /// never noted again from here (it would stand without end, were
  /// each who heard it to pass it on as new).
  fn keep_standing(&self, epoch: u64, stands: Duration) {
    if let Some(current) = self.standing_lock().as_mut()
      && current.epoch == epoch
      && current.failure.is_none()
    {
      current.until = current.until.max(current.since + stands);
    }
  }

  /// What Core answered a moment ago, while it stands: about the key
  /// the device signs with now. With how the attempt to regain
  /// access ended, where one followed.
  fn standing(&self) -> Option<(u64, Denied, Option<String>)> {
    let epoch = self.access_epoch();
    let now = self.now();
    let mut standing = self.standing_lock();
    let stands = standing.as_ref().is_some_and(|standing| {
      standing.epoch == epoch && standing.until > now
    });
    if !stands {
      *standing = None;
      return None;
    }
    standing.as_ref().map(|standing| {
      (epoch, standing.denied.again(), standing.failure.clone())
    })
  }

  /// Whether a request under the device key would be refused right
  /// now, as far as the device knows: Core refused the key a moment
  /// ago, or can't know it yet.
  pub(crate) fn refusal_stands(&self) -> bool {
    self.access.new_key.load(Ordering::SeqCst)
      || self.standing().is_some()
  }

  /// How often the device asked whether its key authenticates.
  #[cfg(test)]
  pub(crate) fn asked(&self) -> u64 {
    self.access.asked.load(Ordering::SeqCst)
  }

  /// As if what Core answered a moment ago had stood its time: the
  /// next attempt asks again, without the wait.
  #[cfg(test)]
  pub(crate) fn forget_standing(&self) {
    *self.standing_lock() = None;
  }

  /// An attempt to regain access is under way, for as long as the
  /// tests hold on to this.
  #[cfg(test)]
  pub(crate) fn attempt_under_way(&self) -> MutexGuard<'_, ()> {
    self.access_lock()
  }

  /// The clock of the access state moves ahead by `by`.
  #[cfg(test)]
  pub(crate) fn time_moves(&self, by: Duration) {
    *self.access.ahead.lock().unwrap_or_else(|e| e.into_inner()) +=
      by;
  }

  /// Enough time passes for Core to be asked again: what it
  /// answered a moment ago stands no longer.
  #[cfg(test)]
  pub(crate) fn time_passes(&self) {
    self.time_moves(ATTEMPT_STANDS + Duration::from_secs(1));
  }

  /// [KEY_REFUSAL_STANDS] passes: the recovery key and a waiting
  /// candidate key are presented again.
  #[cfg(test)]
  pub(crate) fn much_time_passes(&self) {
    self.time_moves(KEY_REFUSAL_STANDS + Duration::from_secs(1));
  }

  /// Whether Core refused the configured recovery key not long ago.
  fn recovery_key_refused(&self) -> bool {
    let now = self.now();
    self
      .access
      .recovery_key_refused
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .is_some_and(|at| now < at + KEY_REFUSAL_STANDS)
  }

  /// Core does not take the candidate key `public_key` (the one
  /// waiting at `<key>.next`) as it is: it doesn't know it, or
  /// knows it as expired.
  pub(crate) fn note_candidate_refused(&self, public_key: &str) {
    *self
      .access
      .candidate_refused
      .lock()
      .unwrap_or_else(|e| e.into_inner()) =
      Some((public_key.to_string(), self.now()));
  }

  /// What Core said of the candidate key is not known to hold
  /// anymore: a request offering it to Core went through, or went
  /// unanswered and may have ([may_have_gone_through]).
  pub(crate) fn forget_candidate_refused(&self) {
    *self
      .access
      .candidate_refused
      .lock()
      .unwrap_or_else(|e| e.into_inner()) = None;
  }

  /// Whether Core said not long ago that it does not take the
  /// candidate key `public_key`.
  pub(crate) fn candidate_refused(&self, public_key: &str) -> bool {
    let now = self.now();
    self
      .access
      .candidate_refused
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .as_ref()
      .is_some_and(|(refused, at)| {
        refused == public_key && now < *at + KEY_REFUSAL_STANDS
      })
  }

  /// Whether the device's key authenticates right now (one
  /// `GetVersion` under it, unless Core just refused the key), with
  /// the access epoch from before the request, for
  /// [Self::regain_access]. Waits for an attempt to regain access
  /// which is under way: its outcome is the answer. Blocking.
  pub(crate) fn probe(&self) -> (u64, Result<(), Denied>) {
    let _one_at_a_time = self.access_lock();
    #[cfg(test)]
    self.access.asked.fetch_add(1, Ordering::SeqCst);
    if let Some((epoch, denied, _)) = self.standing() {
      return (epoch, Err(denied));
    }
    let epoch = self.access_epoch();
    // A key generated at this start, which Core has heard nothing
    // of: it doesn't know it.
    if self.access.new_key.load(Ordering::SeqCst) {
      return (epoch, Err(Denied::Unknown));
    }
    // Building the client is local (no request to Core): a failure
    // is not a refusal of the device's key.
    let client = match self.client() {
      Ok(client) => client,
      Err(e) => {
        return (
          epoch,
          Err(Denied::Other(
            e.context("Failed to initialize Cicada client"),
          )),
        );
      }
    };
    let probed = Denied::classify(client.get_client_state());
    match &probed {
      Ok(()) => self.taken(epoch),
      Err(denied) if denied.is_answer() => {
        self.answered(epoch, denied)
      }
      Err(_) => {}
    }
    (epoch, probed)
  }

  /// Core refused the device key of `epoch` when asked over http
  /// whether it authenticates: its answer as of now, which stands
  /// for who asks next, and holds the device's other requests back
  /// where it is a refusal of the device itself.
  fn answered(&self, epoch: u64, denied: &Denied) {
    // In this order: see [Self::taken].
    self.hold(epoch, denied);
    self.stand(epoch, denied.again(), None, REFUSAL_STANDS);
  }

  /// Core refused the device itself to an http request under its
  /// key of `epoch`: the device's other requests are held back from
  /// here ([Holding]).
  fn hold(&self, epoch: u64, denied: &Denied) {
    if !denied.holds_requests() || epoch != self.access_epoch() {
      return;
    }
    let until = self.now() + ATTEMPT_STANDS;
    let mut holding = self.holding_lock();
    self.access.one_at_a_time.store(true, Ordering::SeqCst);
    *holding = Some(Holding {
      epoch,
      until,
      said: denied.to_string(),
    });
  }

  /// Core took an http request under the device key of `epoch`: it
  /// refuses the device no longer, whatever it said before, to this
  /// device or of the websocket upgrade. Unless it refused the
  /// device to another request since this one was sent (none is
  /// sent while that holds them back, so the refusal is the later
  /// word): then nothing changes. Who notes such a refusal holds
  /// the requests back first, and whatever else after, so that this
  /// never undoes a part of it.
  fn taken(&self, epoch: u64) {
    if !self.access.refused.load(Ordering::SeqCst)
      && !self.access.one_at_a_time.load(Ordering::SeqCst)
    {
      return;
    }
    let now = self.now();
    let holding = self.holding_lock();
    let held = holding
      .as_ref()
      .is_some_and(|held| held.epoch == epoch && held.until > now);
    if held || epoch != self.access_epoch() {
      return;
    }
    self.not_refused();
    self.access.one_at_a_time.store(false, Ordering::SeqCst);
    let mut standing = self.standing_lock();
    if standing.as_ref().is_some_and(|said| said.epoch == epoch) {
      *standing = None;
    }
  }

  /// Makes a request signed with the device key which is no part of
  /// regaining access: a mount's sync over http, a loader's load.
  /// Core counts every request it refuses against the address it
  /// came from, whoever made it, so these go by what Core said last:
  /// for fifteen seconds from when it refused the device itself to
  /// an http request under its key, none is sent, and the caller is
  /// told what Core said. A refusal of the device which one of them
  /// gets holds the next ones back, and has whoever regains access
  /// ask before anything else. Core refusing what a request asks
  /// for (the device may not read it) says nothing of the device,
  /// and holds nothing back. Nor does a request refused for its
  /// timestamp or host, which Core does not count. The same applies
  /// to a request that Core rejects for the post-quantum half of its
  /// signature.
  ///
  /// Once Core refused the device, one request at a time finds out
  /// whether it still does, until Core takes one. The others wait
  /// for its answer, which is theirs too, for a second at most and
  /// fail after that, as they do while an attempt to regain access
  /// takes longer. Blocking.
  pub fn request<T>(
    &self,
    request: impl FnOnce(&CicadaClient) -> anyhow::Result<T>,
  ) -> anyhow::Result<T> {
    self.held_back()?;
    let _asking = self.asking()?;
    let epoch = self.access_epoch();
    let client = self.client()?;
    let result = request(&client);
    match &result {
      Ok(_) => self.taken(epoch),
      Err(e) => {
        if let Some(denied) = Denied::of_the_device(e) {
          // In this order: see [Self::taken].
          self.hold(epoch, &denied);
          self.stand(epoch, denied, None, ATTEMPT_STANDS);
        }
      }
    }
    result
  }

  /// Whether a request under the device key is held back
  /// ([Self::request]): by Core's refusal of the device a moment
  /// ago, or by a key it can't know yet.
  fn held_back(&self) -> anyhow::Result<()> {
    let epoch = self.access_epoch();
    let now = self.now();
    if let Some(held) = self.holding_lock().as_ref()
      && held.epoch == epoch
      && held.until > now
    {
      return Err(Stands(held.said.clone()).into());
    }
    if self.access.new_key.load(Ordering::SeqCst) {
      return Err(Stands(Denied::Unknown.to_string()).into());
    }
    Ok(())
  }

  /// The turn of a request to find out whether Core still refuses
  /// the device ([Self::request]): `None` where it does not, as far
  /// as known. Those which come back together when a refusal lapsed
  /// would all be refused and counted, so one asks. The others wait
  /// for its answer: held back by it where it is a refusal, and
  /// sent like any request once Core took it. One which is given up
  /// on is [BeingAsked].
  fn asking(&self) -> anyhow::Result<Option<MutexGuard<'_, ()>>> {
    let give_up = Instant::now() + ASKING_WAIT;
    loop {
      if !self.access.one_at_a_time.load(Ordering::SeqCst) {
        return Ok(None);
      }
      let asking = match self.access.lock.try_lock() {
        Ok(asking) => Some(asking),
        Err(TryLockError::Poisoned(e)) => Some(e.into_inner()),
        Err(TryLockError::WouldBlock) => None,
      };
      // What the one before was answered.
      self.held_back()?;
      if let Some(asking) = asking {
        // Core took the one before: nothing left to find out.
        let ask = self.access.one_at_a_time.load(Ordering::SeqCst);
        return Ok(ask.then_some(asking));
      }
      if Instant::now() >= give_up {
        return Err(BeingAsked.into());
      }
      std::thread::sleep(ASKING_POLL);
    }
  }

  /// Makes sure the device authenticates, in one pass: an unknown
  /// device onboards (or recovers), an expired key recovers, then
  /// the key is probed again. Anything else (disabled, rate
  /// limited, unreachable) is an error saying why. Blocking.
  pub fn ensure_access(&self) -> anyhow::Result<()> {
    let (epoch, probed) = self.probe();
    let Err(denied) = probed else {
      info!("Authenticated with Cicada Core");
      self.authenticated();
      return Ok(());
    };
    match denied {
      Denied::Unknown => info!(
        "Not authenticated with Cicada Core, attempting to regain access..."
      ),
      Denied::KeyExpired => info!(
        "This device's key expired on Cicada Core, attempting recovery..."
      ),
      _ => {}
    }
    self.regain_access(denied, epoch)?;
    match self.probe().1 {
      Ok(()) => {
        info!("Authenticated with Cicada Core");
        self.authenticated();
        Ok(())
      }
      Err(denied) => Err(anyhow::Error::from(denied).context(
        "The device key still does not authenticate after regaining access",
      )),
    }
  }

  /// What a fresh authentication tells us: a recovery key left in
  /// the configuration is unused, and the key's age is worth a
  /// check (a max age may have been set meanwhile).
  fn authenticated(&self) {
    self.warn_if_recovery_key_unused();
    self.check_key_soon();
  }

  /// Waits until the device authenticates over plain http, for
  /// callers that cannot rely on the websocket (whose supervisor
  /// regains access for the others): a periphery without any
  /// websocket-transport mount. Regains access as needed, until
  /// authenticated or shutdown. An attempt Core refused waits 15
  /// seconds or more before the next, and longer after each further
  /// one (Core counts refusals by ip, in windows of that length); a
  /// Core which can't be reached, or fails, is asked again every few
  /// seconds.
  pub async fn wait_for_access(
    self: &std::sync::Arc<Self>,
  ) -> anyhow::Result<()> {
    let device = self.clone();
    tokio::task::spawn_blocking(move || {
      let mut backoff = REFUSED_BACKOFF;
      loop {
        let (epoch, probed) = device.probe();
        let wait = match probed {
          Ok(()) => {
            info!("Authenticated with Cicada Core over http");
            device.authenticated();
            return Ok(());
          }
          // Core simply down: quiet wait, like the mount loops.
          Err(Denied::Unreachable(_)) => {
            debug!(
              "Core is unreachable, retrying in {}s",
              UNREACHABLE_RETRY.as_secs()
            );
            UNREACHABLE_RETRY
          }
          // Core (or what is in front of it) failed: no answer
          // about the device, and asking again costs nothing.
          Err(Denied::Other(e)) => {
            warn!(
              "Cicada Core did not answer whether the device key authenticates, retrying in {}s | {e:#}",
              UNREACHABLE_RETRY.as_secs()
            );
            UNREACHABLE_RETRY
          }
          Err(denied) => match device.regain_access(denied, epoch) {
            // Recovered or onboarded: the next probe says so. It
            // waits a moment rather than loop, should Core not
            // agree.
            Ok(()) => Duration::from_secs(1),
            // Core refused nothing (it can't be reached, or failed
            // while the device onboarded): asked again soon.
            Err(e) if unanswered(&e) => {
              warn!(
                "Cicada Core did not answer, retrying in {}s | {e:#}",
                UNREACHABLE_RETRY.as_secs()
              );
              UNREACHABLE_RETRY
            }
            Err(e) => {
              let wait = refused_wait(backoff);
              if e.is::<Stands>() {
                debug!("Will retry in {}s. {e:#}", wait.as_secs());
              } else {
                error!("Will retry in {}s. {e:#}", wait.as_secs());
              }
              backoff = (backoff * 2).min(MAX_REFUSED_BACKOFF);
              wait
            }
          },
        };
        if device.shutdown.sleep_unless_triggered(wait) {
          return Err(anyhow!(
            "Shutdown requested during onboarding"
          ));
        }
      }
    })
    .await?
  }

  /// Regains access after Core refused the device key as `denied`
  /// says (the answer to a [Self::probe], whose `epoch` came with
  /// it): an unknown key (401) recovers with a configured recovery
  /// key (see [Self::recover]), and onboards when there is none or
  /// Core doesn't take it (the device was deleted with its recovery
  /// keys); an expired key (403) only recovers. Ok when the next
  /// attempt should authenticate, also when another caller got
  /// there first. Blocking.
  ///
  /// Any other answer is returned as the error it is: Core doesn't
  /// take requests for the address the device uses, the clocks
  /// differ, the device is disabled, Core is rate limiting or can't
  /// be reached. No key of this device changes those, so neither a
  /// recovery key nor a refusal is spent on them. The same applies if
  /// Core does not accept the post-quantum half of the signature. An
  /// operator corrects that, and the error tells how.
  ///
  /// An attempt which failed stands for a while ([Stands]): who
  /// asks again before Core would answer anything else is told how
  /// it ended, and nothing is requested.
  pub(crate) fn regain_access(
    &self,
    denied: Denied,
    epoch: u64,
  ) -> anyhow::Result<()> {
    let expired = match denied {
      Denied::Unknown => false,
      Denied::KeyExpired => true,
      denied => {
        // Core can't say which fingerprint is the right one, only
        // this device can (and the application loader logs its key
        // nowhere else).
        let denied = match denied {
          Denied::PostQuantumKey(e) => {
            Denied::PostQuantumKey(save_again(
              e,
              "this device's key",
              &self.keys.load().private,
            ))
          }
          denied => denied,
        };
        // An answer of Core is the one the next request gets too:
        // it stands on, for a caller which doesn't wait by itself.
        // Unless it is about a key the device signed with before.
        if denied.is_answer() && epoch == self.access_epoch() {
          // Clocks that continue to differ are told, as each other
          // answer that needs an operator.
          let stays = self.clocks_stay_apart(&denied);
          if denied.may_pass() && !stays {
            self.access.refused.store(true, Ordering::SeqCst);
          } else {
            self.refused_with(epoch, &denied.to_string());
          }
          self.keep_standing(epoch, ATTEMPT_STANDS);
        }
        return Err(denied.into());
      }
    };
    // An answer of Core about the key does not end the row of the
    // clock answers (see Self::clocks_stay_apart). The device now
    // tries to get access, and the result of that try tells if the
    // clocks are the cause: the request of the try can get the clock
    // answer where the question about the key did not.
    let _one_at_a_time = self.access_lock();
    // Whoever held the lock before may have regained access (the
    // http probe and the websocket supervisor both get here): what
    // Core refused is then not what the device signs with anymore.
    if self.access_epoch() != epoch {
      return Ok(());
    }
    // Or it failed to, a moment ago: Core would answer the same.
    if let Some((_, _, Some(failure))) = self.standing() {
      return Err(Stands(failure).into());
    }
    let regained = self.recover_or_onboard(expired, epoch);
    if regained.is_ok() {
      self.not_refused();
    } else {
      self.access.refused.store(true, Ordering::SeqCst);
    }
    if let Err(e) = &regained {
      if unanswered(e) {
        // A Core which could not be reached, or failed, refused
        // nothing, and knows as much as before: the attempt is made
        // again soon. What Core said of the device key holds on for
        // a while (from when it said so), and is not asked for
        // again with every one of them. A key it can't know is not
        // asked about at all.
        self.keep_standing(epoch, ATTEMPT_STANDS);
      } else {
        // What says nothing of a key (the rate limit, the clocks,
        // the address, a signature which lost its post-quantum half
        // on the way, a recovery which may have gone through with
        // its own new key) leaves a new key what it is: one Core
        // can't know. From any other answer on, Core is asked about
        // the key like about any other (it may have been registered
        // by hand meanwhile).
        let not_about_a_key = e.is::<MayHaveGoneThrough>()
          || matches!(
            e.downcast_ref::<Denied>(),
            Some(
              Denied::RateLimited
                | Denied::ClockSkew(_)
                | Denied::UnknownHost(_)
                | Denied::PostQuantumLost(_)
            )
          );
        if !not_about_a_key {
          self.access.new_key.store(false, Ordering::SeqCst);
        }
        // What Core said of the device key, which the attempt was
        // for, with how the attempt ended.
        let denied = if expired {
          Denied::KeyExpired
        } else {
          Denied::Unknown
        };
        let failure = format!("{e:#}");
        // Core's refusal, for whoever follows it. A recovery which
        // may have gone through was not refused (no answer came),
        // and a refusal which may pass is waited out, whichever
        // request of the attempt got it. An onboarding token file
        // which can't be read, or is empty, is told like a refusal:
        // nothing brings the token but whoever configured the file.
        // The answer of Core that ended the attempt, if one did.
        // Clocks that continue to differ are not waited out (see
        // Self::clocks_stay_apart).
        let said = match e.downcast_ref::<Denied>() {
          Some(said) => Some(said.again()),
          None => Denied::answer(e),
        };
        let stays = said
          .as_ref()
          .is_some_and(|said| self.clocks_stay_apart(said));
        let may_pass =
          e.downcast_ref::<Denied>().is_some_and(Denied::may_pass)
            || Denied::answer(e).is_some_and(|said| said.may_pass());
        let waited_out =
          e.is::<MayHaveGoneThrough>() || (may_pass && !stays);
        if !waited_out {
          self.refused_with(epoch, &failure);
        }
        self.stand(epoch, denied, Some(failure), ATTEMPT_STANDS);
      }
    }
    regained
  }

  /// [Self::regain_access] under its lock.
  fn recover_or_onboard(
    &self,
    expired: bool,
    epoch: u64,
  ) -> anyhow::Result<()> {
    // A recovery key Core refused is not presented again for a
    // while. A candidate key Core may know by now gets its turn
    // either way, with or without a recovery key: an earlier
    // recovery whose answer was lost, or a rotation which registered
    // the candidate before the live key was refused.
    let configured = self.recovery_key_configured();
    let present = if !configured {
      Present::NotConfigured
    } else if self.recovery_key_refused() {
      Present::RefusedBefore
    } else {
      Present::Yes
    };
    // Why the recovery key (when one is configured) is of no use:
    // onboarding then gets its turn, for a device Core doesn't know.
    let recovery = match self.recover(epoch, present) {
      Ok(()) => return Ok(()),
      Err(e) => configured.then_some(self.recovery_failed(e)?),
    };
    if expired {
      return Err(match recovery {
        Some(e) => e.context("Device recovery failed"),
        None => anyhow!(
          "The device key expired: create a recovery key on the device page, for this device's recovery_key (CICADA_RECOVERY_KEY)"
        ),
      });
    }
    // Unknown to Core, and nothing to recover with: a device which
    // was never onboarded, or was deleted (with its recovery keys).
    match (self.onboard(), recovery) {
      (Ok(()), _) => Ok(()),
      (Err(e), None) => Err(e),
      // The onboarding error stays what it is underneath (whether
      // Core answered it at all is read from it).
      (Err(e), Some(recovery)) => Err(e.context(format!(
        "Device recovery failed ({recovery:#}), and so did onboarding"
      ))),
    }
  }

  /// What a failed recovery means for the attempt: Ok with the
  /// reason the recovery key is of no use (onboarding may still
  /// help), or the error which ends the attempt, where the answer
  /// was not about the recovery key.
  fn recovery_failed(
    &self,
    e: anyhow::Error,
  ) -> anyhow::Result<anyhow::Error> {
    // Nothing was asked of Core: the recovery key (or the device
    // key) is not one a recovery can be made with.
    let e = match e.downcast::<super::recover::Unusable>() {
      Ok(unusable) => return Ok(unusable.0),
      Err(e) => e,
    };
    // Kept as it is: the attempt waits like one Core refused.
    if e.is::<MayHaveGoneThrough>() {
      return Err(e.context("Device recovery failed"));
    }
    match Denied::from_error(e) {
      // Core answers 401 to a recovery key it doesn't know, or
      // which is used up or expired.
      Denied::Unknown => {
        *self
          .access
          .recovery_key_refused
          .lock()
          .unwrap_or_else(|e| e.into_inner()) = Some(self.now());
        Ok(anyhow!(
          "Core refused the recovery key (unknown, used or expired): recovery keys work once, create a new one on the device page"
        ))
      }
      Denied::Other(e) => Err(e.context("Device recovery failed")),
      denied => Err(
        anyhow::Error::from(denied).context("Device recovery failed"),
      ),
    }
  }

  fn access_lock(&self) -> MutexGuard<'_, ()> {
    self.access.lock.lock().unwrap_or_else(|e| e.into_inner())
  }
}

/// Whether an attempt to regain access failed without an answer of
/// Core: it could not be reached, the request failed on its way, or
/// what came back is no refusal of Core's ([core_refuses_with]: a
/// `5xx`, or what answers in its place while it is not there, as a
/// proxy's `404` before it routes to Core). Nothing was refused, so
/// asking again costs nothing and nothing was learned. Unless Core
/// may have done what was asked ([MayHaveGoneThrough]).
pub(crate) fn unanswered(e: &anyhow::Error) -> bool {
  if e.is::<MayHaveGoneThrough>() {
    return false;
  }
  if let Some(denied) = e.downcast_ref::<Denied>() {
    return !denied.is_answer();
  }
  match e.downcast_ref::<StatusCode>() {
    Some(status) => !core_refuses_with(*status),
    // No answer at all, where a request was made. What failed
    // before one (a key which is none, nothing to onboard with) is
    // no question of asking again.
    None => {
      core_unreachable(e)
        || e.downcast_ref::<crate::reqwest::Error>().is_some()
    }
  }
}

/// The statuses Core refuses a request with which regains access
/// (the authentication probe, onboarding, a recovery): what it says
/// of a credential (`401`, `403`, and `429` for the address), of
/// the device asked for (`409`) and of the request itself (`400`,
/// `422`). Any other status is not Core's word on any of them.
fn core_refuses_with(status: StatusCode) -> bool {
  matches!(
    status,
    StatusCode::BAD_REQUEST
      | StatusCode::UNAUTHORIZED
      | StatusCode::FORBIDDEN
      | StatusCode::CONFLICT
      | StatusCode::UNPROCESSABLE_ENTITY
      | StatusCode::TOO_MANY_REQUESTS
  )
}

/// Whether a request which failed may have been taken by Core all
/// the same. Not one Core refused (a `4xx`: it did nothing), nor
/// one which never left (no connection was made).
pub(crate) fn may_have_gone_through(e: &anyhow::Error) -> bool {
  let refused = e
    .downcast_ref::<StatusCode>()
    .is_some_and(|status| status.is_client_error());
  let never_left = e
    .downcast_ref::<crate::reqwest::Error>()
    .is_some_and(|e| e.is_connect());
  !refused && !never_left
}

/// A recovery request no answer came back to, which Core may have
/// taken all the same: the new key is then the device's only one.
/// Finding out is a request under that key, which Core refuses (and
/// counts) where it did nothing. So the next attempt waits like one
/// after a refusal, though nothing was refused.
#[derive(Debug)]
pub(crate) struct MayHaveGoneThrough;

impl std::fmt::Display for MayHaveGoneThrough {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str(
      "No answer came back, and Cicada Core may have taken the request",
    )
  }
}

impl std::error::Error for MayHaveGoneThrough {}

/// Whether the recovery key is presented by a recovery
/// ([Device::recover]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Present {
  Yes,
  /// Core refused it not long ago: only a new key Core knows
  /// already is switched to.
  RefusedBefore,
  /// There is none: only a new key Core knows already is switched
  /// to.
  NotConfigured,
}

/// The wait before the next attempt to regain access: `backoff`, and
/// up to a quarter more, so devices started together don't come back
/// together. Never less: [REFUSED_BACKOFF] is the least which keeps
/// the refusals of two attempts out of one rate limit window.
pub(crate) fn refused_wait(backoff: Duration) -> Duration {
  backoff.mul_f64(rand::random_range(1.0..=1.25))
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::device::testing::{
    device, device_with, generate, sibling, temp_key_path,
    unreachable_core,
  };

  /// Refusals that no local step can fix say what an operator must
  /// do, before any request is made.
  #[test]
  fn regaining_access_explains_what_is_missing() {
    let device = device(
      &unreachable_core(),
      generate().private.into_inner(),
      None,
    );
    let epoch = device.access_epoch();
    // Expired, no recovery key: never onboards.
    let err = device
      .regain_access(Denied::KeyExpired, epoch)
      .unwrap_err()
      .to_string();
    assert!(err.contains("recovery key"), "{err}");
    // Who asks again right away is told the same, as from memory.
    assert!(matches!(device.probe().1, Err(Denied::KeyExpired)));
    let err =
      device.regain_access(Denied::Unknown, epoch).unwrap_err();
    assert!(err.is::<Stands>(), "{err:#}");
    assert!(err.to_string().contains("recovery key"), "{err:#}");
    // Unknown, no recovery and no onboarding key.
    device.time_passes();
    let err = device
      .regain_access(Denied::Unknown, epoch)
      .unwrap_err()
      .to_string();
    assert!(err.contains("no onboarding key"), "{err}");
    assert!(device.access_refused());
    assert!(matches!(device.probe().1, Err(Denied::Unknown)));
  }

  /// What Core answered stands for who asks next, for as long as it
  /// was given, and no longer for being asked about: a caller in a
  /// loop gets to Core again.
  #[test]
  fn a_standing_answer_is_not_extended_by_asking() {
    let device = device(
      &unreachable_core(),
      generate().private.into_inner(),
      None,
    );
    let epoch = device.access_epoch();
    assert!(!device.refusal_stands());
    // Core's answer to a probe, and the attempt it leads to.
    let disabled = |device: &Device, epoch| {
      device.answered(epoch, &Denied::Disabled);
      let _ = device.regain_access(Denied::Disabled, epoch);
    };
    disabled(&device, epoch);
    assert!(device.refusal_stands() && device.access_refused());
    let until = |device: &Device| {
      device
        .standing_lock()
        .as_ref()
        .map(|standing| standing.until)
    };
    let stands_until = until(&device).unwrap();
    std::thread::sleep(Duration::from_millis(20));
    for _ in 0..3 {
      let (epoch, probed) = device.probe();
      let denied = probed.unwrap_err();
      assert!(matches!(denied, Denied::Disabled));
      let err = device.regain_access(denied, epoch).unwrap_err();
      assert!(matches!(err.downcast_ref(), Some(Denied::Disabled)));
    }
    assert_eq!(until(&device), Some(stands_until));
    // It lapses: Core is asked again.
    device.time_moves(ATTEMPT_STANDS - Duration::from_secs(1));
    assert!(device.refusal_stands());
    device.time_moves(Duration::from_secs(1));
    assert!(!device.refusal_stands());
    // Who still goes by the answer learned nothing new from Core:
    // it does not stand again for being passed on.
    let _ = device.regain_access(Denied::Disabled, epoch);
    assert!(!device.refusal_stands());
    disabled(&device, epoch);
    assert!(device.refusal_stands());
    // An answer about the key before is none about this one.
    device.access_changed();
    assert!(!device.refusal_stands() && !device.access_refused());
    let forbidden =
      || anyhow!("Device is disabled").context(StatusCode::FORBIDDEN);
    device.note_refusal(epoch, &forbidden());
    let _ = device.regain_access(Denied::Disabled, epoch);
    assert!(!device.refusal_stands());
    // A Core which can't be reached, or failed, answered nothing.
    let epoch = device.access_epoch();
    for denied in [
      Denied::Unreachable(anyhow!("down")),
      Denied::Other(anyhow!("boom")),
    ] {
      let _ = device.regain_access(denied, epoch);
      assert!(!device.refusal_stands() && !device.access_refused());
    }
    // A request Core refused under the key stands for the probe
    // which follows, not one which is no answer about the key.
    device.note_refusal(
      epoch,
      &anyhow!("Internal error").context(StatusCode::BAD_GATEWAY),
    );
    assert!(!device.refusal_stands() && !device.access_refused());
    device.note_refusal(epoch, &forbidden());
    assert!(device.access_refused());
    assert!(matches!(device.probe().1, Err(Denied::Disabled)));
    // For a moment only.
    device.time_moves(REFUSAL_STANDS);
    assert!(!device.refusal_stands());
    // What an attempt is told stands for as long as an attempt's
    // answer does, counted from when Core gave it: also where a
    // request before the probe was the one to hear it.
    device.note_refusal(epoch, &forbidden());
    let (epoch, probed) = device.probe();
    let _ = device.regain_access(probed.unwrap_err(), epoch);
    device.time_moves(REFUSAL_STANDS + Duration::from_secs(1));
    assert!(device.refusal_stands());
    device.time_moves(ATTEMPT_STANDS - REFUSAL_STANDS);
    assert!(!device.refusal_stands());
    // Core welcomed the device since: nothing stands.
    device.note_refusal(epoch, &forbidden());
    device.access_granted();
    assert!(!device.refusal_stands() && !device.access_refused());
  }

  /// Who asks whether the key authenticates while an attempt to
  /// regain access is under way waits for it: its outcome is the
  /// answer, and Core is not asked beside it.
  #[test]
  fn a_probe_waits_for_an_attempt_under_way() {
    let device = device(
      &unreachable_core(),
      generate().private.into_inner(),
      None,
    );
    let attempt = device.access_lock();
    std::thread::scope(|scope| {
      let asking = scope.spawn(|| device.probe());
      std::thread::sleep(Duration::from_millis(300));
      assert!(!asking.is_finished());
      assert_eq!(device.asked(), 0);
      drop(attempt);
      let (_, probed) = asking.join().unwrap();
      assert!(matches!(probed, Err(Denied::Unreachable(_))));
    });
  }

  /// A key file generated at this start holds a key Core can't know:
  /// the device asks nothing under it. That holds while Core gives
  /// no answer at all (devices started before it), and ends with
  /// the first thing Core, or the configuration, says of an attempt.
  #[test]
  fn a_new_key_is_unknown_to_core_until_it_answers() {
    let new_device = |name: &str, onboarding_key: Option<&str>| {
      let key = temp_key_path(name);
      assert!(!key.exists());
      Device::new(
        crate::device::DeviceConfig {
          address: unreachable_core(),
          private_key: format!("file:{}", key.display()),
          onboarding_key: onboarding_key.map(String::from),
          device_name: String::from("test-device"),
          connect_timeout_secs: 2,
          request_timeout_secs: 2,
          ..Default::default()
        },
        crate::device::Shutdown::new(),
      )
      .unwrap()
    };
    // Core can't be reached: the device keeps trying to onboard,
    // and never asks under its key.
    let device = new_device("access-new-key", Some("O_onboard_O"));
    assert!(device.refusal_stands() && device.access_refused());
    for _ in 0..3 {
      let (epoch, probed) = device.probe();
      assert!(matches!(probed, Err(Denied::Unknown)));
      let e =
        device.regain_access(Denied::Unknown, epoch).unwrap_err();
      assert!(unanswered(&e), "{e:#}");
      assert!(!e.is::<Stands>(), "{e:#}");
    }
    assert!(device.refusal_stands());
    // Once it has access, its key is one like any other.
    device.access_changed();
    assert!(!device.refusal_stands());
    assert!(matches!(device.probe().1, Err(Denied::Unreachable(_))));

    // An attempt which ends without Core (nothing to onboard with):
    // the key may be registered by hand, so Core is asked about it
    // from here on.
    let device = new_device("access-new-key-by-hand", None);
    let (epoch, probed) = device.probe();
    assert!(matches!(probed, Err(Denied::Unknown)));
    let e = device.regain_access(Denied::Unknown, epoch).unwrap_err();
    assert!(e.to_string().contains("no onboarding key"), "{e:#}");
    assert!(matches!(device.probe().1, Err(Denied::Unknown)));
    device.time_passes();
    assert!(!device.refusal_stands());
    assert!(matches!(device.probe().1, Err(Denied::Unreachable(_))));

    // A key file which was there is no new key.
    let key = temp_key_path("access-known-key");
    let device = device_with(
      &unreachable_core(),
      format!("file:{}", key.display()),
      None,
      None,
    );
    assert!(!device.refusal_stands() && !device.access_refused());
  }

  /// Who follows [Device::refusal] is told of an attempt to regain
  /// access which Core's answer ended, with how it ended, until Core
  /// takes the device or another key is registered. A Core which
  /// gives no answer is not one which refuses: nothing is told.
  #[test]
  fn a_refusal_is_told_until_core_takes_the_device() {
    let told = |device: &Device| {
      device.refusal().borrow().as_deref().map(String::from)
    };
    // Core can't be reached: the onboarding gets no answer.
    let waiting = device_with(
      &unreachable_core(),
      generate().private.into_inner(),
      None,
      Some("O_onboard_O"),
    );
    let epoch = waiting.access_epoch();
    assert_eq!(told(&waiting), None);
    let e =
      waiting.regain_access(Denied::Unknown, epoch).unwrap_err();
    assert!(unanswered(&e), "{e:#}");
    assert_eq!(told(&waiting), None);
    // Nor did a Core which could not be asked about the key, or
    // one whose refusal may pass with the wait: the rate limit,
    // clocks which differ.
    for denied in [
      Denied::Unreachable(anyhow!("down")),
      Denied::Other(anyhow!("boom")),
      Denied::RateLimited,
      Denied::ClockSkew(anyhow!("4000ms")),
    ] {
      waiting.time_passes();
      waiting.access_granted();
      let held = denied.is_answer();
      let _ = waiting.regain_access(denied, epoch);
      assert_eq!(told(&waiting), None);
      // An answer of Core is held against the device all the same:
      // the websocket supervisor asks over http first.
      assert_eq!(waiting.access_refused(), held);
    }

    // Core's answer about the device ends the attempt: told as it
    // is, once.
    let device = device(
      &unreachable_core(),
      generate().private.into_inner(),
      None,
    );
    let epoch = device.access_epoch();
    let mut refusal = device.refusal();
    assert!(!refusal.has_changed().unwrap());
    device.answered(epoch, &Denied::Disabled);
    assert_eq!(told(&device), None);
    let _ = device.regain_access(Denied::Disabled, epoch);
    assert_eq!(
      told(&device).as_deref(),
      Some("This device is disabled on Cicada Core")
    );
    assert!(refusal.has_changed().unwrap());
    refusal.mark_unchanged();
    let _ = device.regain_access(Denied::Disabled, epoch);
    assert!(!refusal.has_changed().unwrap());
    // Core welcomes the device: refused no longer.
    device.access_granted();
    assert_eq!(told(&device), None);
    assert!(refusal.has_changed().unwrap());

    // A key Core does not know, and nothing to onboard with: how
    // the attempt ended is what is told, also to who asks while
    // that stands.
    device.time_passes();
    let e = device.regain_access(Denied::Unknown, epoch).unwrap_err();
    let failure = format!("{e:#}");
    assert!(failure.contains("no onboarding key"), "{failure}");
    assert_eq!(told(&device), Some(failure.clone()));
    let e = device.regain_access(Denied::Unknown, epoch).unwrap_err();
    assert!(e.is::<Stands>(), "{e:#}");
    assert_eq!(told(&device), Some(failure));
    // An attempt without an answer after it leaves what Core said.
    device.time_passes();
    let _ = device
      .regain_access(Denied::Unreachable(anyhow!("down")), epoch);
    assert!(told(&device).is_some());
    // Another key is registered: the refusal was of the one before,
    // and so is an answer which arrives late, or an attempt which
    // ends after it registered the key (a recovery whose last step
    // failed).
    device.access_changed();
    assert_eq!(told(&device), None);
    let _ = device.regain_access(Denied::Disabled, epoch);
    assert_eq!(told(&device), None);
    device.refused_with(epoch, "Device recovery failed");
    assert_eq!(told(&device), None);
    assert!(!device.access_refused());
    // A request Core takes under the key ends a refusal too.
    let epoch = device.access_epoch();
    device.answered(epoch, &Denied::Disabled);
    let _ = device.regain_access(Denied::Disabled, epoch);
    assert!(told(&device).is_some());
    device.time_passes();
    device.taken(epoch);
    assert_eq!(told(&device), None);

    // An onboarding token file which is not there, or empty: nothing
    // was presented to Core, and waiting does not write the file.
    // The attempt waits like one Core refused, and is told like one.
    let token =
      temp_key_path("refusal-token").with_file_name("token");
    let unwritten = Device::new(
      crate::device::DeviceConfig {
        address: unreachable_core(),
        private_key: generate().private.into_inner(),
        onboarding_token: Some(format!("file:{}", token.display())),
        device_name: String::from("test-device"),
        ..Default::default()
      },
      crate::device::Shutdown::new(),
    )
    .unwrap();
    for contents in [None, Some("\n")] {
      if let Some(contents) = contents {
        std::fs::write(&token, contents).unwrap();
      }
      unwritten.time_passes();
      let e = unwritten
        .regain_access(Denied::Unknown, unwritten.access_epoch())
        .unwrap_err();
      assert!(format!("{e:#}").contains("onboarding token"), "{e:#}");
      assert!(!unanswered(&e), "{e:#}");
      assert!(
        told(&unwritten)
          .is_some_and(|why| why.contains("onboarding token")),
        "{:?}",
        told(&unwritten)
      );
    }
  }

  /// Clocks that are different are waited out one time. The row of
  /// the clock answers starts when Core gave its first answer, also
  /// if the device examined that answer a time after it. A different
  /// answer of Core ends the row. An error that is no answer of Core
  /// makes no change.
  #[test]
  fn clocks_that_stay_different_are_told_after_their_time() {
    let told = |device: &Device| {
      device.refusal().borrow().as_deref().map(String::from)
    };
    let at_another_time = || {
      anyhow!(SIGNED_AT_ANOTHER_TIME)
        .context(StatusCode::UNAUTHORIZED)
    };
    let clocks = || Denied::ClockSkew(anyhow!("4000ms"));
    let device = device(
      &unreachable_core(),
      generate().private.into_inner(),
      None,
    );
    let epoch = device.access_epoch();

    // Core gives the answer to the upgrade of the websocket. The
    // device examines it three seconds after that: it waits.
    device.note_refused_upgrade(epoch, &at_another_time());
    device.time_moves(Duration::from_secs(3));
    let _ = device.regain_access(clocks(), epoch);
    assert_eq!(told(&device), None);
    // The same answer from memory, 13 seconds after Core gave it, is
    // no new answer of Core.
    device.time_moves(Duration::from_secs(10));
    let _ = device.regain_access(clocks(), epoch);
    assert_eq!(told(&device), None);
    // Core gives the answer again, 16 seconds after its first
    // answer and 13 seconds after the device examined that one.
    device.time_moves(Duration::from_secs(3));
    device.note_refused_upgrade(epoch, &at_another_time());
    let _ = device.regain_access(clocks(), epoch);
    assert!(
      told(&device).is_some_and(|why| why.contains("NTP")),
      "{:?}",
      told(&device)
    );

    // A different answer of Core ends the row: the next clock answer
    // starts a new row.
    let other = super::tests::device(
      &unreachable_core(),
      generate().private.into_inner(),
      None,
    );
    let epoch = other.access_epoch();
    let _ = other.regain_access(clocks(), epoch);
    other.time_passes();
    let _ = other.regain_access(Denied::RateLimited, epoch);
    assert_eq!(told(&other), None);
    let _ = other.regain_access(clocks(), epoch);
    assert_eq!(told(&other), None);
    // An error that is no answer of Core makes no change to the row.
    other.time_passes();
    let _ = other
      .regain_access(Denied::Unreachable(anyhow!("down")), epoch);
    assert_eq!(told(&other), None);
    let _ = other.regain_access(clocks(), epoch);
    assert!(told(&other).is_some());

    // The row itself: an error that is no answer of Core does not
    // end it, and does not start it.
    let third = super::tests::device(
      &unreachable_core(),
      generate().private.into_inner(),
      None,
    );
    assert!(
      !third.clocks_stay_apart(&Denied::Unreachable(anyhow!("down")))
    );
    assert!(third.clocks_differ_since().is_none());
    assert!(!third.clocks_stay_apart(&clocks()));
    third.time_passes();
    for no_answer in [
      Denied::Unreachable(anyhow!("down")),
      Denied::Other(anyhow!("boom")),
    ] {
      assert!(!third.clocks_stay_apart(&no_answer));
    }
    assert!(third.clocks_stay_apart(&clocks()));

    // An answer of Core about the key does not end the row. The try
    // to get access comes after it, and the result of that try tells
    // if the clocks are the cause. Here the try stops before a
    // request (the device has no onboarding key): no change.
    let fourth = super::tests::device(
      &unreachable_core(),
      generate().private.into_inner(),
      None,
    );
    let epoch = fourth.access_epoch();
    let _ = fourth.regain_access(clocks(), epoch);
    assert!(fourth.clocks_differ_since().is_some());
    fourth.time_passes();
    for about_the_key in [Denied::Unknown, Denied::KeyExpired] {
      let _ = fourth.regain_access(about_the_key, epoch);
      assert!(fourth.clocks_differ_since().is_some());
    }
    let _ = fourth.regain_access(clocks(), epoch);
    assert!(
      told(&fourth).is_some_and(|why| why.contains("NTP")),
      "{:?}",
      told(&fourth)
    );
  }

  /// The waits between attempts to regain access are never shorter
  /// than Core's rate limit window.
  #[test]
  fn refused_waits_are_never_shorter_than_the_backoff() {
    for _ in 0..1_000 {
      let wait = refused_wait(REFUSED_BACKOFF);
      assert!(wait >= REFUSED_BACKOFF, "{wait:?}");
      assert!(wait <= REFUSED_BACKOFF.mul_f64(1.25), "{wait:?}");
    }
    assert!(ATTEMPT_STANDS <= REFUSED_BACKOFF);
  }

  /// Only a key Core doesn't know (or which expired) is something a
  /// recovery key or onboarding can change. Every other answer is
  /// returned as it is, before any request: nothing is spent on it.
  #[test]
  fn only_a_refused_key_is_recovered_or_onboarded() {
    // A recovery key and an onboarding key are configured: either
    // would be presented to Core (which is not listening), and a
    // recovery would leave its candidate key behind.
    let key = temp_key_path("regain-only");
    let device = device_with(
      &unreachable_core(),
      format!("file:{}", key.display()),
      Some("R_recover_R"),
      Some("O_onboard_O"),
    );
    let epoch = device.access_epoch();
    let refused = |status, message: &str| {
      anyhow!(message.to_string()).context(status)
    };
    for denied in [
      Denied::UnknownHost(refused(
        StatusCode::UNAUTHORIZED,
        SIGNED_FOR_ANOTHER_HOST,
      )),
      Denied::ClockSkew(refused(
        StatusCode::UNAUTHORIZED,
        SIGNED_AT_ANOTHER_TIME,
      )),
      Denied::PostQuantumLost(refused(
        StatusCode::UNAUTHORIZED,
        HYBRID_SIGNATURE_WITHOUT_KEY,
      )),
      Denied::Disabled,
      Denied::RateLimited,
      Denied::Other(refused(
        StatusCode::INTERNAL_SERVER_ERROR,
        "boom",
      )),
    ] {
      device.time_passes();
      device.access_granted();
      // Only an answer of Core is held against the device.
      let answer = denied.is_answer();
      let expected = denied.to_string();
      if answer {
        device.answered(epoch, &denied);
      }
      let err = device.regain_access(denied, epoch).unwrap_err();
      assert_eq!(err.to_string(), expected);
      assert!(!sibling(&key, ".next").exists(), "{expected}");
      assert_eq!(device.access_refused(), answer, "{expected}");
      assert_eq!(device.refusal_stands(), answer, "{expected}");
    }
    // Nor when another caller regained access since Core refused.
    device.access_changed();
    assert!(!device.access_refused());
    device.regain_access(Denied::Unknown, epoch).unwrap();
    assert!(!sibling(&key, ".next").exists());
    // Whatever the device has to regain it with: one with an
    // onboarding key alone would present it.
    let onboarding = device_with(
      &unreachable_core(),
      generate().private.into_inner(),
      None,
      Some("O_onboard_O"),
    );
    let epoch = onboarding.access_epoch();
    onboarding.access_changed();
    onboarding.regain_access(Denied::Unknown, epoch).unwrap();
    assert!(
      onboarding
        .regain_access(Denied::Unknown, onboarding.access_epoch())
        .is_err()
    );
  }

  #[test]
  fn expired_keys_are_told_apart_from_other_refusals() {
    let refused = |status, message: &str| {
      anyhow!(message.to_string()).context(status)
    };
    assert!(key_expired(&refused(
      StatusCode::FORBIDDEN,
      &format!(
        "{DEVICE_KEY_EXPIRED}: create a recovery key for the device"
      ),
    )));
    // Disabled, outside the whitelist: not recoverable this way.
    assert!(!key_expired(&refused(
      StatusCode::FORBIDDEN,
      "Device is disabled"
    )));
    // The status is part of it.
    assert!(!key_expired(&refused(
      StatusCode::UNAUTHORIZED,
      &format!("{DEVICE_KEY_EXPIRED}: recover"),
    )));
  }

  /// What a failed recovery means for the attempt: only a recovery
  /// key Core refused is kept from being presented again, and only a
  /// recovery which could not be attempted lets onboarding have its
  /// turn too.
  #[test]
  fn only_a_refused_recovery_key_is_remembered() {
    let device = device_with(
      &unreachable_core(),
      generate().private.into_inner(),
      Some("R_recover_R"),
      None,
    );
    let refused = |status, message: &str| {
      anyhow!(message.to_string()).context(status)
    };
    // Not about the recovery key: the attempt ends, the key is
    // presented again next time.
    for e in [
      refused(StatusCode::TOO_MANY_REQUESTS, "Too many attempts"),
      refused(StatusCode::BAD_GATEWAY, "boom"),
      refused(
        StatusCode::UNAUTHORIZED,
        &format!("{SIGNED_AT_ANOTHER_TIME}: 4000ms"),
      ),
      refused(
        StatusCode::UNAUTHORIZED,
        &format!("{SIGNED_FOR_ANOTHER_HOST}: 'core'"),
      ),
      refused(StatusCode::UNAUTHORIZED, HYBRID_SIGNATURE_WITHOUT_KEY),
      refused(StatusCode::FORBIDDEN, "Device is disabled"),
    ] {
      let shown = format!("{e:#}");
      assert!(device.recovery_failed(e).is_err(), "{shown}");
      assert!(!device.recovery_key_refused(), "{shown}");
    }
    // Nothing was asked of Core: onboarding may still help.
    let unusable = super::super::recover::Unusable(anyhow!("no key"));
    assert!(device.recovery_failed(unusable.into()).is_ok());
    assert!(!device.recovery_key_refused());
    // Core refused the recovery key.
    let reason = device
      .recovery_failed(refused(
        StatusCode::UNAUTHORIZED,
        "Invalid client credentials",
      ))
      .unwrap();
    assert!(reason.to_string().contains("refused the recovery key"));
    assert!(device.recovery_key_refused());
    // Not for good: it may have been something in front of Core.
    device.much_time_passes();
    assert!(!device.recovery_key_refused());
  }

  /// A recovery key which is no key is not presented, and onboarding
  /// gets its turn in the same attempt.
  #[test]
  fn an_unusable_recovery_key_gives_way_to_onboarding() {
    let key = temp_key_path("regain-unusable");
    let device = device_with(
      &unreachable_core(),
      format!("file:{}", key.display()),
      Some("not a recovery key, and longer than a raw key could be"),
      None,
    );
    let err = format!(
      "{:#}",
      device
        .regain_access(Denied::Unknown, device.access_epoch())
        .unwrap_err()
    );
    assert!(err.contains("Invalid recovery_key"), "{err}");
    assert!(err.contains("no onboarding key"), "{err}");
    assert!(!sibling(&key, ".next").exists());
    // An expired key never onboards.
    device.time_passes();
    let err = format!(
      "{:#}",
      device
        .regain_access(Denied::KeyExpired, device.access_epoch())
        .unwrap_err()
    );
    assert!(err.contains("Invalid recovery_key"), "{err}");
    assert!(!err.contains("onboarding"), "{err}");
  }

  #[test]
  fn refusals_classify() {
    let refused = |status, message: &str| {
      CicadaClientState::OtherError(
        anyhow!(message.to_string()).context(status),
      )
    };
    assert!(Denied::classify(CicadaClientState::Ok).is_ok());
    assert!(matches!(
      Denied::classify(CicadaClientState::NotAuthenticated),
      Err(Denied::Unknown)
    ));
    assert!(matches!(
      Denied::classify(CicadaClientState::RateLimited),
      Err(Denied::RateLimited)
    ));
    assert!(matches!(
      Denied::classify(refused(
        StatusCode::FORBIDDEN,
        &format!("{DEVICE_KEY_EXPIRED}: recover")
      )),
      Err(Denied::KeyExpired)
    ));
    assert!(matches!(
      Denied::classify(refused(
        StatusCode::FORBIDDEN,
        "Device is disabled"
      )),
      Err(Denied::Disabled)
    ));
    assert!(matches!(
      Denied::classify(CicadaClientState::OtherError(
        crate::ws::WsDisconnected.into()
      )),
      Err(Denied::Unreachable(_))
    ));
    assert!(matches!(
      Denied::classify(refused(
        StatusCode::INTERNAL_SERVER_ERROR,
        "boom"
      )),
      Err(Denied::Other(_))
    ));
    // The errors of a request (a recovery, the websocket upgrade)
    // classify by their status like the probe's.
    assert!(matches!(
      Denied::from_error(
        anyhow!("Invalid client credentials")
          .context(StatusCode::UNAUTHORIZED)
      ),
      Denied::Unknown
    ));
    assert!(matches!(
      Denied::from_error(
        anyhow!("Too many attempts")
          .context(StatusCode::TOO_MANY_REQUESTS)
      ),
      Denied::RateLimited
    ));
    // Core is not configured with the address the device reaches it
    // at: not an unknown key (which would onboard or recover).
    let unknown_host = Denied::classify(refused(
      StatusCode::UNAUTHORIZED,
      &format!(
        "{SIGNED_FOR_ANOTHER_HOST}: 'cicada-core:9220' is none of the hosts it takes signed requests for"
      ),
    ))
    .unwrap_err();
    assert!(matches!(unknown_host, Denied::UnknownHost(_)));
    let message = unknown_host.to_string();
    assert!(message.contains("extra_hosts"), "{message}");
    assert!(message.contains("'cicada-core:9220'"), "{message}");
    // Nor are clocks which differ.
    let clock_skew = Denied::classify(refused(
      StatusCode::UNAUTHORIZED,
      &format!(
        "{SIGNED_AT_ANOTHER_TIME}: X-API-TIMESTAMP is 4000ms from it, 1000ms are tolerated"
      ),
    ))
    .unwrap_err();
    assert!(matches!(clock_skew, Denied::ClockSkew(_)));
    let message = clock_skew.to_string();
    assert!(message.contains("NTP"), "{message}");
    assert!(message.contains("4000ms"), "{message}");
    // Nor is a key which Core has without its post-quantum key, or
    // with another one, and a post-quantum half which got lost.
    for said in [
      POST_QUANTUM_KEY_NOT_REGISTERED,
      SIGNED_WITH_ANOTHER_POST_QUANTUM_KEY,
    ] {
      let denied =
        Denied::classify(refused(StatusCode::UNAUTHORIZED, said))
          .unwrap_err();
      assert!(matches!(denied, Denied::PostQuantumKey(_)), "{said}");
      assert!(denied.to_string().contains(said), "{denied}");
      assert!(!denied.holds_requests() && !denied.may_pass());
    }
    for said in [
      POST_QUANTUM_SIGNATURE_REQUIRED,
      HYBRID_SIGNATURE_WITHOUT_KEY,
    ] {
      let denied =
        Denied::classify(refused(StatusCode::UNAUTHORIZED, said))
          .unwrap_err();
      assert!(matches!(denied, Denied::PostQuantumLost(_)), "{said}");
      assert!(denied.to_string().contains(said), "{denied}");
      assert!(!denied.holds_requests() && !denied.may_pass());
    }
    // Any other 401 answer is none of these.
    let plain = anyhow!("Invalid client credentials")
      .context(StatusCode::UNAUTHORIZED);
    assert!(!signed_for_another_host(&plain));
    assert!(!signed_at_another_time(&plain));
    assert!(!post_quantum_key_refused(&plain));
    assert!(!post_quantum_half_lost(&plain));
    assert!(!post_quantum_key_refused(
      &anyhow!(POST_QUANTUM_KEY_NOT_REGISTERED)
        .context(StatusCode::FORBIDDEN)
    ));
    assert!(!signed_for_another_host(
      &anyhow!(SIGNED_FOR_ANOTHER_HOST)
        .context(StatusCode::FORBIDDEN)
    ));
  }

  /// Which failed attempts are made again soon: those Core gave no
  /// answer to.
  #[test]
  fn only_an_attempt_without_an_answer_is_unanswered() {
    let status =
      |status: StatusCode| anyhow!("failed").context(status);
    // Core, or what is in front of it, failed. Or what answers in
    // Core's place is not there for it yet (a proxy before it routes
    // to Core), or answers a success of its own.
    for failed in [
      StatusCode::INTERNAL_SERVER_ERROR,
      StatusCode::BAD_GATEWAY,
      StatusCode::SERVICE_UNAVAILABLE,
      StatusCode::GATEWAY_TIMEOUT,
      StatusCode::NOT_FOUND,
      StatusCode::METHOD_NOT_ALLOWED,
      StatusCode::REQUEST_TIMEOUT,
      StatusCode::MISDIRECTED_REQUEST,
      StatusCode::PERMANENT_REDIRECT,
      StatusCode::OK,
    ] {
      assert!(unanswered(&status(failed)), "{failed}");
    }
    // It could not be reached.
    assert!(unanswered(&crate::ws::WsDisconnected.into()));
    let unreachable = crate::reqwest::blocking::Client::new()
      .get(unreachable_core())
      .send()
      .unwrap_err();
    assert!(unanswered(
      &anyhow::Error::from(unreachable)
        .context("Failed to reach Cicada Core")
    ));
    assert!(unanswered(&Denied::Unreachable(anyhow!("down")).into()));
    assert!(unanswered(&Denied::Other(anyhow!("boom")).into()));

    // The request was sent, and the connection closed on it.
    let listener =
      std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
      use std::io::Read as _;
      for mut stream in listener.incoming().flatten() {
        let _ = stream.read(&mut [0u8; 16]);
      }
    });
    let closed = crate::reqwest::blocking::Client::new()
      .get(format!("http://{address}"))
      .send()
      .unwrap_err();
    assert!(!closed.is_connect() && !closed.is_timeout());
    assert!(unanswered(
      &anyhow::Error::from(closed)
        .context("Failed to reach Cicada API")
    ));

    // Core answered: a refusal, which asking again would repeat.
    for answered in [
      StatusCode::BAD_REQUEST,
      StatusCode::UNAUTHORIZED,
      StatusCode::FORBIDDEN,
      StatusCode::CONFLICT,
      StatusCode::UNPROCESSABLE_ENTITY,
      StatusCode::TOO_MANY_REQUESTS,
    ] {
      assert!(!unanswered(&status(answered)), "{answered}");
    }
    for denied in [
      Denied::Unknown,
      Denied::KeyExpired,
      Denied::Disabled,
      Denied::RateLimited,
      Denied::UnknownHost(anyhow!("host")),
      Denied::ClockSkew(anyhow!("time")),
    ] {
      let denied = anyhow::Error::from(denied);
      assert!(!unanswered(&denied), "{denied:#}");
    }
    // Nothing was asked.
    assert!(!unanswered(&anyhow!("Invalid onboarding_key")));
    assert!(!unanswered(&Stands(String::from("refused")).into()));

    // No answer came back, but Core may have done what was asked.
    assert!(!unanswered(
      &status(StatusCode::BAD_GATEWAY).context(MayHaveGoneThrough)
    ));
    assert!(!unanswered(
      &anyhow::Error::from(crate::ws::WsDisconnected)
        .context(MayHaveGoneThrough)
    ));
  }

  /// What Core said of the device key stands from when Core said
  /// it, however many attempts go by it without an answer of their
  /// own: Core is asked again when the answer is an attempt's time
  /// old, and an attempt made on it after that does not bring it
  /// back.
  #[test]
  fn an_answer_stands_from_when_core_gave_it() {
    let key = temp_key_path("access-stands-from");
    let device = device_with(
      &unreachable_core(),
      format!("file:{}", key.display()),
      None,
      Some("O_onboard_O"),
    );
    let epoch = device.access_epoch();
    // Core does not know the key, and then can't be reached for the
    // onboarding.
    device.answered(epoch, &Denied::Unknown);
    let attempt = |device: &Device| {
      let (epoch, probed) = device.probe();
      assert!(matches!(probed, Err(Denied::Unknown)));
      let e =
        device.regain_access(Denied::Unknown, epoch).unwrap_err();
      assert!(unanswered(&e), "{e:#}");
    };
    for _ in 0..3 {
      attempt(&device);
      device.time_moves(Duration::from_secs(2));
    }
    // Six seconds, three attempts: none of them asked Core about the
    // key, and the answer stands on (it would not anymore, had the
    // first of them not kept it standing).
    assert_eq!(device.asked(), 3);
    assert!(device.refusal_stands());
    device.time_moves(Duration::from_secs(10));
    assert!(!device.refusal_stands());
    // An attempt which still goes by it learned nothing new.
    let e = device.regain_access(Denied::Unknown, epoch).unwrap_err();
    assert!(unanswered(&e), "{e:#}");
    assert!(!device.refusal_stands());
    // So the next who asks, asks Core.
    assert!(matches!(device.probe().1, Err(Denied::Unreachable(_))));
  }

  /// How an attempt ended stands for its time: an answer of Core to
  /// another request in between does not take its place (the next
  /// attempt would be made before its turn).
  #[test]
  fn an_answer_does_not_replace_how_an_attempt_ended() {
    let device = device(
      &unreachable_core(),
      generate().private.into_inner(),
      None,
    );
    let epoch = device.access_epoch();
    device.answered(epoch, &Denied::Unknown);
    let err = device
      .regain_access(Denied::Unknown, epoch)
      .unwrap_err()
      .to_string();
    assert!(err.contains("no onboarding key"), "{err}");
    device.note_refusal(
      epoch,
      &anyhow!(DEVICE_DISABLED).context(StatusCode::FORBIDDEN),
    );
    let err =
      device.regain_access(Denied::Unknown, epoch).unwrap_err();
    assert!(err.is::<Stands>(), "{err:#}");
    assert!(err.to_string().contains("no onboarding key"), "{err:#}");
    assert!(matches!(device.probe().1, Err(Denied::Unknown)));
  }

  /// An answer which stands holds a request back, and so does a key
  /// Core can't know: whatever else is remembered.
  #[test]
  fn an_answer_which_stands_holds_a_request_back() {
    let device = device(
      &unreachable_core(),
      generate().private.into_inner(),
      None,
    );
    let epoch = device.access_epoch();
    let sent = std::cell::Cell::new(0);
    let request = |device: &Device| {
      device.request(|_| {
        sent.set(sent.get() + 1);
        anyhow::Ok(())
      })
    };
    request(&device).unwrap();
    assert_eq!(sent.get(), 1);

    device.note_refusal(
      epoch,
      &anyhow!(DEVICE_DISABLED).context(StatusCode::FORBIDDEN),
    );
    device.access.refused.store(false, Ordering::SeqCst);
    let e = request(&device).unwrap_err();
    assert!(e.is::<Stands>(), "{e:#}");
    assert!(e.to_string().contains("disabled"), "{e:#}");
    assert_eq!(sent.get(), 1);

    device.time_passes();
    request(&device).unwrap();
    assert_eq!(sent.get(), 2);
    device.key_is_new();
    device.access.refused.store(false, Ordering::SeqCst);
    assert!(request(&device).unwrap_err().is::<Stands>());
    assert_eq!(sent.get(), 2);
  }

  /// A request Core took which was sent before Core refused the
  /// device to another one: the refusal is the later word, and
  /// nothing of it is undone. Where nothing was refused since, Core
  /// taking a request ends what stood before.
  #[test]
  fn a_request_core_took_before_it_refused_the_device_undoes_nothing()
  {
    let device = device(
      &unreachable_core(),
      generate().private.into_inner(),
      None,
    );
    let one_at_a_time =
      || device.access.one_at_a_time.load(Ordering::SeqCst);
    // While this one is on its way, another one is refused.
    device
      .request(|_| {
        let refused = device.request(|_| {
          Err::<(), _>(
            anyhow!(DEVICE_DISABLED).context(StatusCode::FORBIDDEN),
          )
        });
        assert!(refused.is_err());
        anyhow::Ok(())
      })
      .unwrap();
    assert!(device.access_refused() && device.refusal_stands());
    assert!(one_at_a_time());
    let e = device.request(|_| anyhow::Ok(())).unwrap_err();
    assert!(e.is::<Stands>(), "{e:#}");
    assert!(e.to_string().contains("disabled"), "{e:#}");

    device.time_passes();
    device.request(|_| anyhow::Ok(())).unwrap();
    assert!(!device.access_refused() && !device.refusal_stands());
    assert!(!one_at_a_time());

    // The same for the probe: Core taking the key ends what stood,
    // unless Core refused the device since.
    let epoch = device.access_epoch();
    device.note_refused_upgrade(
      epoch,
      &anyhow!("Invalid client credentials")
        .context(StatusCode::UNAUTHORIZED),
    );
    assert!(device.access_refused() && one_at_a_time());
    device.taken(epoch);
    assert!(!device.access_refused() && !device.refusal_stands());
    assert!(!one_at_a_time());
    device.answered(epoch, &Denied::Disabled);
    device.taken(epoch);
    assert!(device.access_refused() && device.refusal_stands());
    assert!(one_at_a_time());
  }

  /// What Core does not count holds no request back: a request
  /// refused for its timestamp or its host (to the key check, to a
  /// probe) says nothing of the next one, and Core taking that ends
  /// what stood.
  #[test]
  fn an_answer_core_does_not_count_holds_no_request_back() {
    let device = device(
      &unreachable_core(),
      generate().private.into_inner(),
      None,
    );
    let epoch = device.access_epoch();
    let sent = std::cell::Cell::new(0);
    let request = |device: &Device| {
      device.request(|_| {
        sent.set(sent.get() + 1);
        anyhow::Ok(())
      })
    };
    let at_another_time = || {
      anyhow!(SIGNED_AT_ANOTHER_TIME)
        .context(StatusCode::UNAUTHORIZED)
    };
    // To the key check.
    device.note_refusal(epoch, &at_another_time());
    assert!(device.refusal_stands() && device.access_refused());
    assert!(!device.access.one_at_a_time.load(Ordering::SeqCst));
    request(&device).unwrap();
    assert_eq!(sent.get(), 1);
    assert!(!device.refusal_stands() && !device.access_refused());
    // To a probe, and the attempt it leads to.
    for denied in [
      Denied::ClockSkew(at_another_time()),
      Denied::UnknownHost(anyhow!("another host")),
    ] {
      device.answered(epoch, &denied);
      let _ = device.regain_access(denied, epoch);
      assert!(device.refusal_stands());
      request(&device).unwrap();
      assert!(!device.refusal_stands());
    }
    assert_eq!(sent.get(), 3);
  }

  /// Requests are held back for an attempt's time from when Core
  /// refused the device, and no longer for an attempt to regain
  /// access which went by that answer and failed here: Core said
  /// nothing new.
  #[test]
  fn requests_are_held_back_from_when_core_refused_the_device() {
    let device = device(
      &unreachable_core(),
      generate().private.into_inner(),
      None,
    );
    let sent = std::cell::Cell::new(0);
    let request = |device: &Device| {
      device.request(|_| {
        sent.set(sent.get() + 1);
        anyhow::Ok(())
      })
    };
    // Core does not know the key, it tells a request.
    let e = device
      .request(|_| {
        Err::<(), _>(
          anyhow!("Invalid client credentials")
            .context(StatusCode::UNAUTHORIZED),
        )
      })
      .unwrap_err();
    assert!(!e.is::<Stands>(), "{e:#}");
    // Regaining access comes to it late, goes by that answer, and
    // has nothing to regain access with.
    device.time_moves(Duration::from_secs(14));
    let (epoch, probed) = device.probe();
    assert!(matches!(probed, Err(Denied::Unknown)));
    assert_eq!(device.asked(), 1);
    assert!(device.regain_access(Denied::Unknown, epoch).is_err());
    assert!(request(&device).unwrap_err().is::<Stands>());

    // How that ended stands on for who regains access. The requests
    // go by Core's own word, which is sixteen seconds old.
    device.time_moves(Duration::from_secs(2));
    let again =
      device.regain_access(Denied::Unknown, epoch).unwrap_err();
    assert!(again.is::<Stands>(), "{again:#}");
    assert_eq!(sent.get(), 0);
    request(&device).unwrap();
    assert_eq!(sent.get(), 1);
  }

  /// What Core answers a request under the key before (the key was
  /// switched while the request was on its way) is not held against
  /// the key the device signs with now. Nor does a request Core
  /// took under the key before end what it says of this one.
  #[test]
  fn an_answer_about_the_key_before_holds_nothing_back() {
    let device = device(
      &unreachable_core(),
      generate().private.into_inner(),
      None,
    );
    let refused = device.request(|_| {
      device.access_changed();
      Err::<(), _>(
        anyhow!(DEVICE_DISABLED).context(StatusCode::FORBIDDEN),
      )
    });
    assert!(refused.is_err());
    assert!(!device.access_refused() && !device.refusal_stands());
    assert!(!device.access.one_at_a_time.load(Ordering::SeqCst));
    device.request(|_| anyhow::Ok(())).unwrap();

    let before = device.access_epoch();
    device.access_changed();
    device.note_refused_upgrade(
      device.access_epoch(),
      &anyhow!(DEVICE_DISABLED).context(StatusCode::FORBIDDEN),
    );
    device.taken(before);
    assert!(device.access_refused() && device.refusal_stands());
  }

  /// While one asks Core whether it still refuses the device, the
  /// others wait for its answer a moment: a refusal holds them back,
  /// Core taking it lets them through. One which takes longer is not
  /// waited for.
  #[test]
  fn a_request_waits_for_the_answer_of_the_one_asking() {
    let device = device(
      &unreachable_core(),
      generate().private.into_inner(),
      None,
    );
    let epoch = device.access_epoch();
    let sent = AtomicU64::new(0);
    let request = |device: &Device| {
      device.request(|_| {
        sent.fetch_add(1, Ordering::SeqCst);
        anyhow::Ok(())
      })
    };
    // Core refused the device a while ago.
    let refused_before = |device: &Device| {
      device.answered(epoch, &Denied::Disabled);
      device.time_passes();
    };

    refused_before(&device);
    std::thread::scope(|scope| {
      let asking = device.attempt_under_way();
      let waiting = scope.spawn(|| request(&device));
      std::thread::sleep(Duration::from_millis(50));
      assert!(!waiting.is_finished());
      // The one asking is refused again.
      device.answered(epoch, &Denied::Disabled);
      let e = waiting.join().unwrap().unwrap_err();
      assert!(e.is::<Stands>(), "{e:#}");
      drop(asking);
    });
    assert_eq!(sent.load(Ordering::SeqCst), 0);

    device.time_passes();
    std::thread::scope(|scope| {
      let asking = device.attempt_under_way();
      let waiting = scope.spawn(|| request(&device));
      std::thread::sleep(Duration::from_millis(50));
      assert!(!waiting.is_finished());
      // Core takes the one asking.
      device.taken(epoch);
      waiting.join().unwrap().unwrap();
      drop(asking);
    });
    assert_eq!(sent.load(Ordering::SeqCst), 1);

    refused_before(&device);
    let _asking = device.attempt_under_way();
    let started = Instant::now();
    let e = request(&device).unwrap_err();
    assert!(e.is::<BeingAsked>(), "{e:#}");
    assert!(started.elapsed() >= ASKING_WAIT);
    assert_eq!(sent.load(Ordering::SeqCst), 1);
  }

  /// Core refuses a device itself in texts of its own: the 403 of a
  /// request for what the device may not read is told from them.
  #[test]
  fn a_refusal_of_the_device_is_told_from_one_of_a_request() {
    let refused = |status, message: &str| {
      anyhow!(message.to_string()).context(status)
    };
    assert!(matches!(
      Denied::of_the_device(&refused(
        StatusCode::FORBIDDEN,
        DEVICE_DISABLED
      )),
      Some(Denied::Disabled)
    ));
    // Outside its whitelist the device is not disabled, and is not
    // told so.
    let outside = refused(
      StatusCode::FORBIDDEN,
      &format!(
        "{DEVICE_ADDRESS_NOT_ALLOWED}: Request from ip 10.0.0.9 is not in the CIDR whitelist"
      ),
    );
    let Some(denied @ Denied::AddressNotAllowed(_)) =
      Denied::of_the_device(&outside)
    else {
      panic!("{outside:#}");
    };
    let said = denied.to_string();
    assert!(said.contains("whitelist"), "{said}");
    assert!(said.contains("10.0.0.9"), "{said}");
    assert!(!said.contains("disabled"), "{said}");
    assert!(denied.is_answer() && denied.holds_requests());
    assert!(matches!(
      Denied::from_error(outside),
      Denied::AddressNotAllowed(_)
    ));
    assert!(matches!(
      Denied::of_the_device(&refused(
        StatusCode::FORBIDDEN,
        &format!("{DEVICE_KEY_EXPIRED}: recover")
      )),
      Some(Denied::KeyExpired)
    ));
    assert!(matches!(
      Denied::of_the_device(&refused(
        StatusCode::UNAUTHORIZED,
        "Invalid client credentials"
      )),
      Some(Denied::Unknown)
    ));
    assert!(matches!(
      Denied::of_the_device(&refused(
        StatusCode::TOO_MANY_REQUESTS,
        "Too many attempts"
      )),
      Some(Denied::RateLimited)
    ));
    // Of what was asked for, no answer at all, or one Core does not
    // count, which the next request need not get.
    for (status, message) in [
      (StatusCode::FORBIDDEN, "Permission denied"),
      (StatusCode::NOT_FOUND, "No filesystem matching"),
      (StatusCode::BAD_GATEWAY, DEVICE_DISABLED),
      (StatusCode::BAD_REQUEST, DEVICE_DISABLED),
      (StatusCode::UNAUTHORIZED, SIGNED_AT_ANOTHER_TIME),
      (StatusCode::UNAUTHORIZED, SIGNED_FOR_ANOTHER_HOST),
    ] {
      assert!(
        Denied::of_the_device(&refused(status, message)).is_none(),
        "{status} {message}"
      );
    }
    // The probe asks for nothing else, so a 403 without one of
    // Core's texts is what answers in its place (a firewall, a
    // gateway): no answer about the device, nor a disabled one.
    let blocked = refused(StatusCode::FORBIDDEN, "Request blocked");
    assert!(Denied::answer(&blocked).is_none());
    assert!(matches!(Denied::from_error(blocked), Denied::Other(_)));
    assert!(matches!(
      Denied::classify(CicadaClientState::OtherError(refused(
        StatusCode::FORBIDDEN,
        "<html>Access denied</html>"
      ))),
      Err(Denied::Other(_))
    ));
  }

  /// Which failed requests Core may have taken all the same.
  #[test]
  fn a_request_core_refused_or_never_got_did_not_go_through() {
    let status =
      |status: StatusCode| anyhow!("failed").context(status);
    // Core answered, and did nothing.
    for refused in [
      StatusCode::BAD_REQUEST,
      StatusCode::UNAUTHORIZED,
      StatusCode::FORBIDDEN,
      StatusCode::CONFLICT,
      StatusCode::TOO_MANY_REQUESTS,
    ] {
      assert!(!may_have_gone_through(&status(refused)), "{refused}");
    }
    // No connection was made: nothing was sent.
    let never_left = crate::reqwest::blocking::Client::new()
      .get(unreachable_core())
      .send()
      .unwrap_err();
    assert!(!may_have_gone_through(
      &anyhow::Error::from(never_left)
        .context("Failed to recover the device")
    ));

    // What is in front of Core answered in its place.
    for lost in [
      StatusCode::INTERNAL_SERVER_ERROR,
      StatusCode::BAD_GATEWAY,
      StatusCode::SERVICE_UNAVAILABLE,
      StatusCode::GATEWAY_TIMEOUT,
    ] {
      assert!(may_have_gone_through(&status(lost)), "{lost}");
    }
    // The request was sent, and no answer came in time.
    let listener =
      std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let no_answer = crate::reqwest::blocking::Client::builder()
      .timeout(Duration::from_millis(200))
      .build()
      .unwrap()
      .get(format!("http://{}", listener.local_addr().unwrap()))
      .send()
      .unwrap_err();
    assert!(no_answer.is_timeout() && !no_answer.is_connect());
    assert!(may_have_gone_through(&no_answer.into()));
    // An answer which could not be read.
    assert!(may_have_gone_through(&anyhow!(
      "Failed to parse the response"
    )));
  }
}
