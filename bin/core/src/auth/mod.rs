use std::{
  net::IpAddr,
  sync::{Arc, LazyLock},
  time::Duration,
};

use async_timing_util::{Timelength, get_timelength_in_ms};
use cicada_client::{
  api::write::CreateUser,
  entities::{
    Iso8601Timestamp,
    log::{LogOperation, LogTargetKind},
    typeid::ResourceId as _,
    user::UserId,
  },
};
use mogh_auth_client::config::{
  ExternalLoginProvider, PostQuantumSignatures, TrustedIssuer,
};
use mogh_auth_server::{
  AcceptedSignature, AuthImpl, Login, LoginKind,
  RequestAuthentication,
  api_key::{StoredApiKey, StoredSigningKey},
  login_start::LoginStartLimiter,
  middleware::check_cidr_whitelist,
  passkey::Passkey,
  provider::{
    external::ExternalLoginInfo,
    jwt::JwtProvider,
    passkey::PasskeyProvider,
    workload::{WorkloadAccess, WorkloadIdentity},
  },
  rand::random_string,
  replay::SeenSignatures,
  user::{AuthUserImpl, BoxAuthUser},
};
use mogh_encryption::Zeroizing;
use mogh_error::{
  AddStatusCode as _, AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use mogh_rate_limit::RateLimiter;

use crate::{
  audit::AuditTarget,
  auth::audit::{
    record, record_granted_login, recorded, user_target,
  },
  auth::{
    api_key::find_verify_api_key,
    middleware::{
      Authenticated, deleted_user_unauthorized, get_client_from_auth,
      user_not_enabled,
    },
  },
  config::core_config,
  db::{
    query::{
      api_key::{
        CreateApiKeyQuery, create_api_key, delete_api_key_with_key,
      },
      signing_key::{
        CreateSigningKeyQuery, create_signing_key,
        delete_signing_key_with_public_key,
        find_credential_public_key_kind, find_signing_key,
      },
      user::*,
    },
    records::UserRecord,
    sql::{expires_at_from_millis, parse_id},
  },
  encryption::{decrypt_string, seal_app_secret},
};

pub mod api_key;
pub mod audit;
pub mod init_admin;
pub mod login_provider;
pub mod middleware;
pub mod onboarding_token;
pub mod post_quantum;
pub mod session;
#[cfg(test)]
mod signed_requests;
pub mod signing_key;
pub mod token;
pub mod trusted_issuer;

/// How long the body of a signed request may take once its headers
/// arrived ([CicadaAuthImpl]'s `signed_request_body_timeout`): 30
/// seconds carries the largest signed body Core reads (2 MiB,
/// [MAX_HTTP_BODY_BYTES](cicada_client::MAX_HTTP_BODY_BYTES)) over a
/// link of ~70 KB/s, and keeps the signatures remembered against
/// replays ([mogh_auth_server::replay]) to half a minute's worth
/// past the timestamp tolerance. The auth server's default, set here
/// as the window `signed_request_timestamp_tolerance_ms` documents.
const SIGNED_BODY_TIMEOUT: Duration = Duration::from_secs(30);

/// Core's session jwts, signed with `jwt_secret` (a secret generated
/// for the run when it is empty).
///
/// An expired one which verified is refused by the auth server
/// without counting against the client's ip
/// (`JwtProvider::decode_claims` marks it `uncounted`): it is no
/// guess at a credential, and a tab left open past its session must
/// not lock its ip out of logging in again.
struct SessionJwts {
  /// Issues and verifies them: the auth server's
  /// [jwt_provider](AuthImpl::jwt_provider).
  provider: JwtProvider,
  /// The secret, for the suites to sign tokens of any age.
  #[cfg(test)]
  secret: String,
}

impl SessionJwts {
  /// Core's session jwts with `jwt_secret`, or with 40 random
  /// characters for the run when it is empty (sessions then end on
  /// restart). A configured secret shorter than
  /// [MIN_SECRET_BYTES](mogh_auth_server::provider::jwt::MIN_SECRET_BYTES)
  /// is refused ([JwtProvider::try_new]): anyone holding a session
  /// (or a workload token) could guess it offline from their token
  /// and sign one for any user.
  fn new(
    jwt_secret: &str,
    jwt_ttl: cicada_client::entities::Timelength,
  ) -> mogh_error::anyhow::Result<SessionJwts> {
    let secret = if jwt_secret.is_empty() {
      random_string(40)
    } else {
      jwt_secret.to_string()
    };
    let ttl_ms = get_timelength_in_ms(
      jwt_ttl.to_string().parse().unwrap_or_else(|e| {
        warn!(
          "Failed to parse 'jwt_ttl' | Using default of 1-day | {e:?}"
        );
        Timelength::OneDay
      }),
    );
    Ok(SessionJwts {
      provider: JwtProvider::try_new(secret.as_bytes(), ttl_ms)?,
      #[cfg(test)]
      secret,
    })
  }
}

/// Built from the config on first use, which [check_session_jwts]
/// makes at startup: Core does not start on a refused secret.
static SESSION_JWTS: LazyLock<Result<SessionJwts, String>> =
  LazyLock::new(|| {
    let config = core_config();
    SessionJwts::new(&config.jwt_secret, config.jwt_ttl)
      .map_err(|e| format!("{e:#}"))
  });

/// Refuses a `jwt_secret` Core can't issue sessions with (shorter
/// than 32 bytes), checked at startup with the rest of the config.
pub fn check_session_jwts() -> mogh_error::anyhow::Result<()> {
  match &*SESSION_JWTS {
    Ok(_) => Ok(()),
    Err(e) => Err(anyhow!("{e}")),
  }
}

/// The session jwt provider. Where the secret was refused (Core
/// does not start then, [check_session_jwts]) one which issues and
/// accepts nothing.
fn session_jwt_provider() -> &'static JwtProvider {
  static REFUSED: LazyLock<JwtProvider> =
    LazyLock::new(|| JwtProvider::new(&[], 0));
  match &*SESSION_JWTS {
    Ok(jwts) => &jwts.provider,
    Err(_) => &REFUSED,
  }
}

/// A session jwt for `user_id` with any `iat` / `exp` (unix
/// seconds), signed like Core's own, which only issues current ones.
#[cfg(test)]
pub(crate) fn sign_session_jwt(
  user_id: &str,
  iat: u64,
  exp: u64,
) -> String {
  use mogh_auth_server::{
    jsonwebtoken,
    provider::jwt::{DEFAULT_ISS_AUD, JwtClaims},
  };
  jsonwebtoken::encode(
    &jsonwebtoken::Header::default(),
    &JwtClaims {
      sub: user_id.to_string(),
      iss: DEFAULT_ISS_AUD.to_string(),
      aud: DEFAULT_ISS_AUD.to_string(),
      iat,
      exp,
      auth_time: None,
    },
    &jsonwebtoken::EncodingKey::from_secret(
      SESSION_JWTS.as_ref().unwrap().secret.as_bytes(),
    )
    .unwrap(),
  )
  .unwrap()
}

/// The expiry the auth server stamped on a granted login
/// ([Login::token_expires]: the issued jwt's `exp` — a workload
/// rule's `token_ttl_secs` capped at `jwt_ttl`, everything else
/// `jwt_ttl`) as a timestamp for the audit row, saturating outside
/// chrono's range. For an external (callback) login it is an
/// estimate made at the callback: the jwt is only issued when the
/// UI redeems the login, up to 2 minutes later (and expires that
/// much later), or never when it isn't redeemed.
fn login_expires_at(token_expires: u64) -> Iso8601Timestamp {
  chrono::DateTime::from_timestamp(
    i64::try_from(token_expires).unwrap_or(i64::MAX),
    0,
  )
  .unwrap_or(chrono::DateTime::<chrono::Utc>::MAX_UTC)
}

static GENERAL_RATE_LIMITER: LazyLock<Arc<RateLimiter>> =
  LazyLock::new(|| {
    let config = core_config();
    RateLimiter::new(
      config.auth_rate_limit_disabled,
      config.auth_rate_limit_max_attempts as usize,
      Duration::from_secs(config.auth_rate_limit_window_seconds),
    )
  });

static LOCAL_LOGIN_RATE_LIMITER: LazyLock<Arc<RateLimiter>> =
  LazyLock::new(|| {
    let config = core_config();
    RateLimiter::new(
      config.auth_rate_limit_disabled,
      config.auth_rate_limit_max_attempts as usize,
      Duration::from_secs(config.auth_rate_limit_window_seconds),
    )
  });

/// The external login starts per client ip, and the login sessions
/// per user, from the config ([login_start_limiter]).
static LOGIN_START_LIMITER: LazyLock<LoginStartLimiter> =
  LazyLock::new(|| {
    let config = core_config();
    login_start_limiter(
      config.auth_rate_limit_disabled,
      config.auth_login_start_limit,
      config.auth_login_start_window_seconds,
    )
  });

/// `auth_login_start_limit` external login starts per client ip,
/// and the auth server's default of login sessions per user with
/// it, refilled over `auth_login_start_window_seconds`. Both are
/// off with `auth_rate_limit_disabled` (it turns off every auth
/// limiter), a limit of `0` or a window of `0`.
fn login_start_limiter(
  rate_limit_disabled: bool,
  limit: u32,
  window_seconds: u64,
) -> LoginStartLimiter {
  let client_limit = if rate_limit_disabled { 0 } else { limit };
  // The per user limit goes with the client limit.
  let user_limit = if client_limit == 0 {
    0
  } else {
    LoginStartLimiter::DEFAULT_USER_LIMIT
  };
  LoginStartLimiter::new(
    client_limit,
    user_limit,
    Duration::from_secs(window_seconds),
  )
}

/// A user as the auth server sees it: the row, and its TOTP secret
/// decrypted only where a login checks a code against it
/// ([AuthUser::load], for [TOTP_LOGIN_REQUEST]).
pub struct AuthUser {
  record: UserRecord,
  totp: Totp,
}

/// The TOTP secret of an [AuthUser].
enum Totp {
  /// Not enrolled.
  None,
  /// Enrolled, the secret decrypted (wiped on drop).
  Secret(Zeroizing<String>),
  /// Enrolled, the secret left encrypted: the user was built from
  /// its row alone ([AuthUser::from]) for anything but a code check,
  /// or the secret's encryption key can't be loaded right now
  /// ([AuthUser::load]).
  Sealed,
}

/// What [AuthUser::totp_secret] reports for a [Totp::Sealed]
/// secret. The user is enrolled, so the second factor stays
/// required, but no code ever matches: the `!` is outside the
/// base32 alphabet the auth server decodes the secret with, and
/// the rest is random per process, so nothing can derive codes
/// from it either way.
static SEALED_TOTP_SECRET: LazyLock<String> =
  LazyLock::new(|| format!("!sealed-{}", random_string(32)));

/// The auth request checking a TOTP code, the one which needs the
/// secret itself.
const TOTP_LOGIN_REQUEST: &str = "CompleteTotpLogin";

/// The method of the records of a link completed through the
/// callback of an external login, see [link_external_login_recorded].
const LINK_EXTERNAL_LOGIN_METHOD: &str = "LinkExternalLogin";

impl AuthUser {
  /// The user, with its TOTP secret decrypted. A secret which
  /// can't be decrypted (its encryption key is not loaded, or
  /// unavailable) is logged and leaves the user [Totp::Sealed]:
  /// its TOTP codes are refused, everything else about it works as
  /// before (recovery codes included, which are hashes).
  pub(crate) async fn load(record: UserRecord) -> Self {
    let totp = match decrypt_totp_secret(&record).await {
      Ok(Some(secret)) => Totp::Secret(secret),
      Ok(None) => Totp::None,
      Err(e) => {
        warn!(
          "User {} ({}) | Cannot decrypt the TOTP secret | {:#}",
          record.username, record.id.0, e.error
        );
        Totp::Sealed
      }
    };
    Self { record, totp }
  }

  /// Whether the user is enrolled in TOTP, but its secret is not
  /// at hand (see [Totp::Sealed]).
  fn totp_sealed(&self) -> bool {
    matches!(self.totp, Totp::Sealed)
  }
}

impl From<UserRecord> for AuthUser {
  /// The user as its row has it, an enrolled TOTP secret left
  /// [sealed](Totp::Sealed): for every lookup but the code check
  /// (the first factor, the manage api, the other logins), which
  /// only need to know whether TOTP is on. The code is checked on
  /// a user from [AuthUser::load] (`get_user` in a
  /// [TOTP_LOGIN_REQUEST]).
  fn from(record: UserRecord) -> Self {
    let totp = if record.totp_secret.is_some() {
      Totp::Sealed
    } else {
      Totp::None
    };
    Self { record, totp }
  }
}

/// The user's TOTP secret, decrypted. `None` when the user is not
/// enrolled, an error when the secret can't be decrypted.
async fn decrypt_totp_secret(
  record: &UserRecord,
) -> mogh_error::Result<Option<Zeroizing<String>>> {
  let (Some(encryption_key), Some(secret)) =
    (&record.totp_encryption_key, &record.totp_secret)
  else {
    return Ok(None);
  };
  let secret =
    decrypt_string(&encryption_key.0, secret.clone(), &record.id.0)
      .await?
      .with_context(|| {
        format!(
          "Encryption key '{}' awaits initialization",
          encryption_key.0
        )
      })?;
  Ok(Some(secret))
}

/// A user's stored passkey, as the auth server reads it. An error
/// for one it can't read: a format another version wrote, a row
/// edited by hand.
fn read_passkey(
  stored: &serde_json::Value,
) -> serde_json::Result<Passkey> {
  serde_json::from_str(&serde_json::to_string(stored)?)
}

/// Refuses a login granted without a second factor to a user
/// enrolled in a passkey, for the logins the user's second factor
/// applies to: a password login, and a provider login unless the
/// user skips the second factor for external logins. A workload
/// holds no second factor.
///
/// The auth server only gets there when it found no passkey to ask
/// for: [AuthUser]'s `passkey` can only report one it can't read as
/// `None`, "not enrolled", which would let the first factor alone
/// log in. Refused (503) with the reason instead, fail closed like
/// a sealed TOTP secret. Checked against the row as it is now, so a
/// passkey enrolled while the login was under way is refused too
/// (409): the first factor was checked against the user without it.
async fn check_passkey_login(
  login: &Login,
) -> mogh_error::Result<()> {
  if login.second_factor.is_some()
    || matches!(login.kind, LoginKind::Workload { .. })
  {
    return Ok(());
  }
  let user = get_user(&login.user_id)
    .await
    .map_err(deleted_user_unauthorized)?;
  let Some(passkey) = &user.passkey else {
    return Ok(());
  };
  if matches!(login.kind, LoginKind::Provider { .. })
    && user.external_skip_2fa
  {
    return Ok(());
  }
  match read_passkey(passkey) {
    Err(e) => {
      warn!(
        "User {} ({}) | Login refused: the passkey on database can't be read | {e:?}",
        user.username, user.id.0,
      );
      Err(
        anyhow!(
          "This account's passkey can't be read, so the login can't \
          be completed with it. Ask an administrator to clear it"
        )
        .status_code(StatusCode::SERVICE_UNAVAILABLE),
      )
    }
    Ok(_) => Err(
      anyhow!(
        "A passkey was enrolled during the login, log in again"
      )
      .status_code(StatusCode::CONFLICT),
    ),
  }
}

impl AuthUserImpl for AuthUser {
  fn id(&self) -> &str {
    &self.record.id.0
  }

  fn username(&self) -> &str {
    &self.record.username
  }

  fn hashed_password(&self) -> Option<&str> {
    if self.record.password.is_empty() {
      None
    } else {
      Some(&self.record.password)
    }
  }

  /// `None` when the user is not enrolled, and when the stored
  /// passkey can't be read (logged). The auth server takes either
  /// for "not enrolled" and asks for no second factor, so the
  /// unreadable one fails closed in [CicadaAuthImpl]'s
  /// `record_login` instead ([check_passkey_login]).
  fn passkey(&self) -> Option<Passkey> {
    let passkey = self.record.passkey.as_ref()?;
    read_passkey(passkey)
      .inspect_err(|e| {
        warn!(
          "User {} ({}) | Invalid passkey on database | {e:?}",
          self.username(),
          self.id(),
        )
      })
      .ok()
  }

  /// `None` only when the user is not enrolled: a sealed secret
  /// reports [SEALED_TOTP_SECRET], so the second factor is still
  /// asked for, and refused.
  fn totp_secret(&self) -> Option<&str> {
    match &self.totp {
      Totp::None => None,
      Totp::Secret(secret) => Some(secret),
      Totp::Sealed => Some(&SEALED_TOTP_SECRET),
    }
  }

  /// Stored with the secret by [CicadaAuthImpl]'s
  /// `update_user_stored_totp`, consumed one at a time by its
  /// `remove_totp_recovery_code`.
  fn hashed_totp_recovery_codes(&self) -> &[String] {
    &self.record.totp_recovery_codes
  }

  fn external_skip_2fa(&self) -> bool {
    self.record.external_skip_2fa
  }

  /// The auth server refuses a disabled user its whole management
  /// api (`GetUserId` aside) on this. Cicada's credential override
  /// ([CicadaAuthImpl]'s `get_user_id_from_request_authentication`)
  /// already refuses them every request, `GetUserId` included, so
  /// this backs it up.
  fn is_enabled(&self) -> bool {
    self.record.enabled
  }

  /// Who may manage the stored external login providers and the
  /// trusted issuers over the auth api: acting admins only. A
  /// provider under someone's control signs up users and maps their
  /// groups, and an issuer hands its workloads the access of its
  /// rules' groups.
  fn is_admin(&self) -> bool {
    self.record.enabled && self.record.admin
  }

  /// The user of a workload identity rule. The auth server then
  /// refuses it the whole management api (passwords, 2FA, api keys,
  /// linked logins, ...): a workload must not mint itself a
  /// credential that outlives its rule. Cicada's own requests
  /// creating a credential for anyone (onboarding and recovery keys,
  /// the public keys of devices, users with a password) refuse it too
  /// ([Client::can_mint_credentials](middleware::Client::can_mint_credentials)).
  fn is_workload(&self) -> bool {
    self.record.workload.is_some()
  }

  /// Enforced by the auth server on every login flow, and by
  /// [middleware::get_client_from_auth] on every api request.
  fn cidr_whitelist(&self) -> &[String] {
    &self.record.cidr_whitelist
  }
}

/// A cidr whitelist a client sent for a user, a device, an
/// onboarding key or an owned credential's update, held to the rules
/// of the auth server's api key and signing key whitelists
/// ([mogh_auth_server::validations::normalize_cidr_whitelist]):
/// entries trimmed, blank and repeated ones dropped, at most
/// [MAX_CIDR_WHITELIST_ENTRIES](mogh_auth_server::validations::MAX_CIDR_WHITELIST_ENTRIES)
/// of them, each valid (400 otherwise). So a whitelist which would
/// fail closed at request time (500) never reaches the database, and
/// none grows without bound: it is parsed again on every request of
/// its holder (an onboarding key's holder names a device's).
pub fn normalize_cidr_whitelist(
  cidr_whitelist: Vec<String>,
) -> mogh_error::Result<Vec<String>> {
  mogh_auth_server::validations::normalize_cidr_whitelist(
    &CicadaAuthImpl,
    cidr_whitelist,
  )
}

/// [normalize_cidr_whitelist] of an optional whitelist: `None`
/// (absent, which an update leaves alone) stays `None`.
pub fn normalize_opt_cidr_whitelist(
  cidr_whitelist: Option<Vec<String>>,
) -> mogh_error::Result<Option<Vec<String>>> {
  cidr_whitelist.map(normalize_cidr_whitelist).transpose()
}

/// The [CreateUser] body of a registration through the auth
/// surface, shared by the local and the external sign up flows.
/// The very first user of an instance is created enabled and as an
/// admin. Every user after it follows `enable_new_users` and is no
/// admin.
///
/// Whether this really is the first user is decided inside the
/// insert's transaction (see [sign_up_user]) rather than by the
/// auth server's earlier check, so two concurrent first sign ups
/// cannot both take the flag.
fn sign_up_user_body(
  username: String,
  password: Option<String>,
  avatar: Option<String>,
) -> impl FnOnce(bool) -> CreateUser {
  move |no_users_exist| CreateUser {
    username,
    password,
    avatar,
    enabled: no_users_exist || core_config().enable_new_users,
    admin: Some(no_users_exist),
    groups: None,
    cidr_whitelist: None,
  }
}

/// A sign up's record: the created user is its own actor and its
/// target. A failed insert has no actor to record against (the
/// auth server logs it).
fn record_sign_up(created: &mogh_error::Result<String>) {
  if let Ok(user_id) = created {
    record(
      LogOperation::Create,
      Some(user_id),
      user_target(user_id),
      None,
    );
  }
}

/// Stores a TOTP enrollment: the secret, an app secret, sealed
/// under the app key ([seal_app_secret]: the chosen app key, else a
/// fallback which loads by itself) with the user id as associated
/// data, and the recovery codes' hashes. Refused (400) without such
/// a key, 409 while the picked key awaits initialization, 503 while
/// it is unavailable.
async fn store_totp(
  user_id: &str,
  secret: &str,
  hashed_recovery_codes: Vec<String>,
) -> mogh_error::Result<UserRecord> {
  // The id as the row reads back, which decrypting passes as the
  // associated data.
  let user_id =
    UserId::from_u128(parse_id::<UserId>(user_id)?.as_u128());
  let (encryption_key, sealed) =
    seal_app_secret(secret.as_bytes(), &user_id.0).await?;
  update_user_totp(
    &user_id.0,
    Some((&encryption_key.id, sealed)),
    hashed_recovery_codes,
  )
  .await
}

/// Whether a change of how the user logs in ends the user's other
/// sessions ([CicadaAuthImpl]'s `credentials_changed`). Every change
/// of a credential does: a stolen session must not outlive the
/// victim's password change, nor a passkey or login an attacker
/// enrolled or linked. Turning off the 2FA skip of external logins
/// makes a provider login alone no longer enough, so a session from
/// such a login (a leaked provider account or ID token) ends.
/// Turning the skip on only makes logins weaker: no session has to
/// end for it.
fn ends_other_sessions(
  change: &mogh_auth_server::CredentialChange,
) -> bool {
  use mogh_auth_server::CredentialChange;
  // Exhaustive: a new kind of change is a decision to make here.
  match change {
    CredentialChange::Password
    | CredentialChange::TotpEnrolled
    | CredentialChange::TotpUnenrolled
    | CredentialChange::PasskeyEnrolled
    | CredentialChange::PasskeyUnenrolled
    | CredentialChange::LocalLoginUnlinked
    | CredentialChange::ExternalLoginUnlinked { .. } => true,
    CredentialChange::ExternalSkip2faChanged {
      external_skip_2fa,
    } => !external_skip_2fa,
  }
}

/// Whether the login provider is a stored one (a `login_providers`
/// row, locked while a login writes or follows a link to it). The
/// Core config's providers have no row to hold; they win over a
/// stored one of the same id, like the auth server merges them.
fn is_stored_provider(provider_id: &str) -> bool {
  !login_provider::static_providers()
    .iter()
    .any(|provider| provider.id == provider_id)
}

/// The `external_logins` row for a user authenticated by an
/// external login provider.
fn external_login_link(info: ExternalLoginInfo) -> ExternalLoginLink {
  ExternalLoginLink {
    stored_provider: is_stored_provider(&info.provider_id),
    provider_id: info.provider_id,
    kind: login_provider::login_kind(info.kind),
    external_id: info.external_id,
    report: ExternalUserReport {
      groups: info.groups,
    },
  }
}

/// Links the login to the user, recorded against the request
/// ([AuthImpl::link_external_login]). The auth server links in the
/// callback of an external login, which the trail names for the
/// login a callback usually completes (`ExternalLoginCallback`):
/// the request is renamed after the update made instead,
/// `LinkExternalLogin`, for this record and the sync of the
/// provider's report that follows it ([audit::set_method]).
pub(crate) async fn link_external_login_recorded(
  user_id: String,
  link: ExternalLoginLink,
) -> mogh_error::Result<()> {
  audit::set_method(LINK_EXTERNAL_LOGIN_METHOD);
  let target = user_target(&user_id);
  recorded(
    LogOperation::Update,
    Some(&user_id),
    |_| target,
    link_external_login(UserId(user_id.clone()), link)
      .await
      .map(|_| ()),
  )
}

/// Maps the provider's report onto the user
/// ([AuthImpl::sync_external_user]), recorded against the request
/// when it changed the user: only the logins and links that did
/// leave a record.
pub(crate) async fn sync_external_user_recorded(
  user_id: String,
  provider_id: String,
  report: ExternalUserReport,
) -> mogh_error::Result<()> {
  let stored_provider = is_stored_provider(&provider_id);
  let synced = sync_external_user(
    user_id.clone(),
    provider_id,
    stored_provider,
    report,
  )
  .await;
  if !matches!(synced, Ok(false)) {
    record(
      LogOperation::Update,
      Some(&user_id),
      user_target(&user_id),
      synced.as_ref().err(),
    );
  }
  synced.map(|_| ())
}

/// The addresses the tests serve an auth implementation at over
/// real http, which signed requests are accepted for (`extra_hosts`
/// in a deployment): a test's server listens on a port only known
/// once it does.
#[cfg(test)]
pub(crate) mod test_hosts {
  use std::sync::Mutex;

  static HOSTS: Mutex<&'static [String]> = Mutex::new(&[]);

  /// Accept signed requests for `address` (`http://127.0.0.1:{port}`)
  /// from here on.
  pub fn add(address: String) {
    let mut hosts = HOSTS.lock().unwrap();
    let mut all = hosts.to_vec();
    all.push(address);
    // Leaked: a few addresses per test process.
    *hosts = Box::leak(all.into_boxed_slice());
  }

  pub fn all() -> &'static [String] {
    *HOSTS.lock().unwrap()
  }
}

pub struct CicadaAuthImpl;

/// The signed requests this Core process accepted
/// ([CicadaAuthImpl]'s `accept_signed_request`), started in `main`
/// before Core serves: a request signed before, which the previous
/// Core process may have accepted, is refused for its time (the
/// client signs anew). Tests never start it.
pub static SEEN_SIGNATURES: SeenSignatures = SeenSignatures::new();

/// The cluster `in_cluster` token reviews resolve in tests, instead
/// of the real pod environment.
#[cfg(test)]
pub(crate) static TEST_IN_CLUSTER_ENV: std::sync::Mutex<
  Option<mogh_auth_server::provider::workload::InClusterEnv>,
> = std::sync::Mutex::new(None);

impl AuthImpl for CicadaAuthImpl {
  fn new() -> Self {
    Self
  }

  fn app_name(&self) -> &'static str {
    "Cicada"
  }

  /// The auth api is nested at the default [AuthImpl::path]
  /// (`/auth`) on it: external login callbacks land on
  /// `{host}/auth/...`, finished logins redirect back to `{host}`.
  ///
  /// It is also the host signed requests are made for, see
  /// [Self::signing_keys_enabled].
  fn host(&self) -> &str {
    &core_config().host
  }

  /// `extra_hosts`: the other addresses devices and signing key
  /// clients reach Core at, whose signed requests are accepted too.
  fn extra_hosts(&self) -> &[String] {
    // The tests serve Core on ports only known once they listen.
    #[cfg(test)]
    return test_hosts::all();
    #[cfg(not(test))]
    &core_config().extra_hosts
  }

  fn post_link_redirect(&self) -> &str {
    static POST_LINK_REDIRECT: LazyLock<String> =
      LazyLock::new(|| format!("{}/profile", core_config().host));
    &POST_LINK_REDIRECT
  }

  /// A failed external login (registration disabled, not in an
  /// allowed group, denied at the provider) sends the browser back
  /// to the login page with the reason (the auth server appends
  /// `login_error`), which the UI shows, rather than leaving the
  /// user on a page of JSON.
  ///
  /// The login page doesn't send them straight back to a provider
  /// with `auto_redirect` (where the provider would sign them in
  /// again silently, the callback fail again, and the browser loop
  /// between the two): mogh_ui skips the auto redirect while
  /// `login_error` is in the url, and after consuming it for the
  /// rest of the page's life.
  fn external_login_error_redirect(&self) -> Option<&str> {
    static LOGIN_PAGE: LazyLock<String> =
      LazyLock::new(|| format!("{}/login", core_config().host));
    Some(&LOGIN_PAGE)
  }

  /// Measured from the login behind a session jwt, on the requests
  /// which change how someone can log in: its `iat` for a password /
  /// second factor login, the time the provider's callback completed
  /// a browser external login (its `auth_time`: redeemed later, it is
  /// no fresher), the provider's `auth_time`
  /// (else the provider token's `iat`) for a jwt issued by token
  /// exchange (`/auth/token`, `ExchangeExternalForJwt`, the Vault
  /// api's `auth/jwt/login`), with the jwt validation's clock skew
  /// allowed. An old provider token exchanged again is not a fresh
  /// login. An api key or signing key has
  /// no login to measure: the auth server passes it the provider /
  /// issuer requests and the ones needing no login, and refuses it
  /// the account requests whatever the window (`0` included), so
  /// `0` only drops the session age check.
  fn reauthentication_window_secs(&self) -> u64 {
    core_config().reauthentication_window_seconds
  }

  /// Every login is a record of the audit trail (a `Login`
  /// operation, the user its actor), targeting the login provider
  /// or trusted issuer it came through. Recording never holds up
  /// the login, see [audit::record].
  ///
  /// It is also the one step every granted login passes before its
  /// session or token is issued, where an error fails the login:
  /// a login missing the passkey its user enrolled is refused here
  /// ([check_passkey_login]).
  fn record_login(
    &self,
    login: Login,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      check_passkey_login(&login).await?;
      let target = match &login.kind {
        LoginKind::Local => None,
        LoginKind::Provider {
          provider_id,
          provider_name,
        } => {
          login_provider::audit_target(provider_id, provider_name)
            .await
        }
        LoginKind::Workload {
          issuer_id,
          issuer_name,
          ..
        } => {
          trusted_issuer::audit_target(issuer_id, issuer_name).await
        }
      };
      record_granted_login(
        &login.user_id,
        target,
        login_expires_at(login.token_expires),
      );
      Ok(())
    })
  }

  /// The user, its TOTP secret decrypted ([AuthUser::load]) only
  /// in the request checking a code ([TOTP_LOGIN_REQUEST], as the
  /// auth server names the request it handles: its request context,
  /// whichever form of the login route it came by), the one place
  /// the auth server reads the secret itself. Every other request
  /// (the manage api, the other logins) only asks whether TOTP is on
  /// and gets the secret [sealed](Totp::Sealed) ([AuthUser::from]),
  /// so the plaintext never sits in memory for them, and an
  /// unavailable key costs them nothing. A call outside a request of
  /// the auth server gets it sealed too, which fails closed. When the secret can't be decrypted for a code check
  /// (the cause is logged), the check is refused (503) with a
  /// message pointing at the recovery codes.
  fn get_user(
    &self,
    user_id: String,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<BoxAuthUser>>
  {
    Box::pin(async move {
      // The id comes from a verified credential (a jwt), so a row
      // that is gone is a credential failure, not a 404.
      let user = get_user(&user_id)
        .await
        .map_err(deleted_user_unauthorized)?;
      let checking_code =
        audit::current_method() == Some(TOTP_LOGIN_REQUEST);
      let user = if checking_code {
        AuthUser::load(user).await
      } else {
        AuthUser::from(user)
      };
      if checking_code && user.totp_sealed() {
        return Err(
          anyhow!(
            "TOTP codes can't be checked right now: the encryption key \
            holding this account's TOTP secret is unavailable. Log in \
            with a recovery code instead, or ask an administrator to \
            make the key available"
          )
          .status_code(StatusCode::SERVICE_UNAVAILABLE),
        );
      }
      Ok(Box::new(user) as BoxAuthUser)
    })
  }

  fn no_users_exist(
    &self,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<bool>> {
    Box::pin(async { no_users_exist().await })
  }

  fn locked_usernames(&self) -> &'static [String] {
    &core_config().lock_login_credentials_for
  }

  fn registration_disabled(&self) -> bool {
    core_config().disable_user_registration
  }

  /// A name, then the auth server's own rule
  /// ([validate_api_key_name](mogh_auth_server::validations::validate_api_key_name):
  /// at most 200 characters, no control characters). An empty (or
  /// whitespace only) name is refused: keys are listed and told
  /// apart by name, and each owner's names are unique, so `''`
  /// would only ever fit one key. UpdateApiKey applies the same
  /// rule to a rename. 400 on either.
  fn validate_api_key_name(
    &self,
    api_key_name: &str,
  ) -> mogh_error::Result<()> {
    if api_key_name.trim().is_empty() {
      return Err(
        anyhow!("Api key name cannot be empty")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }
    mogh_auth_server::validations::validate_api_key_name(api_key_name)
      .status_code(StatusCode::BAD_REQUEST)
  }

  fn handle_request_authentication(
    &self,
    auth: mogh_auth_server::RequestAuthentication,
    ip: IpAddr,
    require_user_enabled: bool,
    mut req: axum::extract::Request,
  ) -> mogh_auth_server::DynFuture<
    mogh_error::Result<axum::extract::Request>,
  > {
    Box::pin(async move {
      let Authenticated {
        client,
        key,
        device_key,
      } = get_client_from_auth(
        auth,
        ip,
        require_user_enabled,
        req.headers(),
      )
      .await?;
      // Nothing secret to take out first: a user is its entity
      // (no password hash or second factor in it), and the device /
      // key records hold public keys only.
      req.extensions_mut().insert(client);
      if let Some(key) = key {
        req.extensions_mut().insert(key);
      }
      if let Some(device_key) = device_key {
        req.extensions_mut().insert(device_key);
      }
      Ok(req)
    })
  }

  /// This authenticates the `/auth/manage` surface only (the
  /// request apis come through
  /// [Self::handle_request_authentication], where device keys and
  /// onboarding keys are credentials as well).
  ///
  /// Managing a profile — password, 2FA enrollment, minting api
  /// keys or signing keys, linked logins — is for interactive
  /// sessions: a leaked api key or signing key must not be able to
  /// unenroll 2FA or mint replacement credentials. Both are
  /// accepted here, and the auth server lets them do what needs no
  /// login: chiefly the login provider and trusted issuer
  /// management (admins, for Terraform and scripts), plus the
  /// caller's id, the provider / issuer listings and deleting an
  /// api key or signing key. It refuses them every account request
  /// (403), whatever `reauthentication_window_seconds` says. A
  /// signing key is checked like an api key (usable, its own
  /// whitelist; the user's whitelist is the caller's check), and
  /// its signature is refused a second time
  /// ([Self::accept_signed_request]). Device, onboarding and
  /// recovery keys are refused (403). A disabled
  /// user's still valid credential is refused as well (403 "User is
  /// not enabled", uncounted: the credential authenticated), every
  /// request `GetUserId` included, before the auth server's own
  /// check ([AuthUser]'s `is_enabled`, which would let `GetUserId`
  /// through and answer the rest 403), and so is a workload user's
  /// signing key (they hold none: 401).
  ///
  /// A short lived api token (`T_.._T`) operates as the key that
  /// made it, an api key or a signing key. It has no login, the same
  /// as the key. The token comes as the bearer of `Authorization`,
  /// or in `X-API-TOKEN`, which
  /// [api_token_as_bearer](middleware::api_token_as_bearer) moves to
  /// `Authorization`. Its checks are the checks of the request APIs
  /// ([token::resolve_api_token]).
  fn get_user_id_from_request_authentication(
    &self,
    auth: RequestAuthentication,
    ip: IpAddr,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<String>> {
    Box::pin(async move {
      let mut signed = false;
      // A signing key's enrollment, once every check passed.
      let mut enroll = None;
      // A session: checked against the sessions the user ended once
      // the user is loaded.
      let mut session = None;
      let user_id = match auth {
        // Not a jwt: a short lived api token, which stands for its
        // key. The user enabled is checked below, as for the keys.
        RequestAuthentication::Jwt(token)
          if token.starts_with(token::TOKEN_PREFIX) =>
        {
          let (client, _) =
            token::resolve_api_token(&token, ip, false).await?;
          client.into_user()?.id.0
        }
        RequestAuthentication::Jwt(jwt) => {
          let claims = session::claims(&jwt)?;
          let user_id = claims.sub.clone();
          session = Some((claims, jwt));
          user_id
        }
        // Verified as the request apis verify a key: the secret,
        // and the key's own whitelist. The user's whitelist is the
        // caller's check (mogh_auth_server's
        // get_user_from_request_authentication), for both.
        RequestAuthentication::ApiKey { key, secret } => {
          let key = find_verify_api_key(key, &secret).await?;
          check_cidr_whitelist(ip, &key.cidr_whitelist)?;
          key.user.0
        }
        RequestAuthentication::PublicKey(signed_by) => {
          match signing_key::find_verify_signing_key(&signed_by, ip)
            .await
          {
            Ok((key, pin)) => {
              check_cidr_whitelist(ip, &key.cidr_whitelist)?;
              signed = true;
              let user_id = key.user.0.clone();
              // The key goes with the enrollment, for its audit
              // record.
              enroll = Some((pin, key));
              user_id
            }
            // A device's own key: a credential, but not for this.
            Err(e)
              if e.status == StatusCode::UNAUTHORIZED
                && matches!(
                  find_credential_public_key_kind(
                    &signed_by.public_key
                  )
                  .await?
                  .as_deref(),
                  Some("Device" | "OnboardingKey" | "RecoveryKey")
                ) =>
            {
              return Err(
                anyhow!(
                  "Device keys can't use the auth management api"
                )
                .status_code(StatusCode::FORBIDDEN),
              );
            }
            Err(e) => return Err(e),
          }
        }
      };
      let user = get_user(&user_id)
        .await
        .map_err(deleted_user_unauthorized)?;
      if let Some((claims, jwt)) = &session {
        session::check(&user, claims, jwt)?;
      }
      // Workload users hold no signing key (refused when created):
      // one found anyway authenticates nothing.
      if signed && user.workload.is_some() {
        return Err(
          anyhow!("Invalid client credentials")
            .status_code(StatusCode::UNAUTHORIZED)
            .uncounted(),
        );
      }
      if !user.enabled {
        return Err(user_not_enabled());
      }
      // A signing key not enrolled is enrolled by its request once
      // taken: the user's whitelist is the auth server's check, after
      // this, so it is checked here too first.
      if let Some((pin, key)) = enroll {
        check_cidr_whitelist(ip, &user.cidr_whitelist)?;
        pin
          .enroll(post_quantum::Enrolled::SigningKey(
            &key,
            &user.username,
          ))
          .await?;
      }
      Ok(user_id)
    })
  }

  // =========
  // = STATE =
  // =========

  fn jwt_provider(&self) -> &JwtProvider {
    session_jwt_provider()
  }

  fn passkey_provider(&self) -> Option<&PasskeyProvider> {
    static PASSKEY_PROVIDER: LazyLock<Option<PasskeyProvider>> =
      LazyLock::new(|| {
        PasskeyProvider::new(&core_config().host)
          .inspect_err(|e| {
            warn!("Invalid 'host' for passkey provider | {e:#}")
          })
          .ok()
      });
    PASSKEY_PROVIDER.as_ref()
  }

  fn general_rate_limiter(&self) -> &RateLimiter {
    &GENERAL_RATE_LIMITER
  }

  /// `auth_login_start_limit` / `auth_login_start_window_seconds`,
  /// off with `auth_rate_limit_disabled` ([login_start_limiter]). A
  /// refused external login start is sent back to the login page
  /// with the error ([AuthImpl::external_login_error_redirect]), a
  /// refused session start of a logged in user answered `429`.
  fn login_start_limiter(&self) -> &LoginStartLimiter {
    &LOGIN_START_LIMITER
  }

  // ==============
  // = LOCAL AUTH =
  // ==============

  fn local_auth_enabled(&self) -> bool {
    core_config().local_auth
  }

  fn local_login_rate_limiter(&self) -> &RateLimiter {
    &LOCAL_LOGIN_RATE_LIMITER
  }

  /// `no_users_exist` is the auth server's own pre-check, which
  /// two simultaneous first sign ups both pass: the flags are
  /// decided again inside the insert instead (see
  /// [sign_up_user_body]), and with local registration disabled the
  /// loser is refused there ([sign_up_user]).
  fn sign_up_local_user(
    &self,
    username: String,
    hashed_password: String,
    _no_users_exist: bool,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<String>> {
    let registration_disabled = self.local_registration_disabled();
    Box::pin(async move {
      let created = sign_up_user(
        sign_up_user_body(username, Some(hashed_password), None),
        None,
        registration_disabled,
      )
      .await;
      record_sign_up(&created);
      created
    })
  }

  fn find_user_with_username(
    &self,
    username: String,
  ) -> mogh_auth_server::DynFuture<
    mogh_error::Result<Option<BoxAuthUser>>,
  > {
    Box::pin(async move {
      let user = find_user_with_username(username)
        .await?
        .map(|user| Box::new(AuthUser::from(user)) as BoxAuthUser);
      Ok(user)
    })
  }

  fn update_user_username(
    &self,
    user_id: String,
    username: String,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      let target = user_target(&user_id);
      recorded(
        LogOperation::Update,
        Some(&user_id),
        |_| target,
        update_user_fields(
          user_id.clone(),
          UpdateUserFields {
            name: Some(username),
            ..Default::default()
          },
        )
        .await
        .map(|_| ()),
      )
    })
  }

  fn update_user_password(
    &self,
    user_id: String,
    password: String,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      let target = user_target(&user_id);
      recorded(
        LogOperation::Update,
        Some(&user_id),
        |_| target,
        update_user_fields(
          user_id.clone(),
          UpdateUserFields {
            password: Some(password),
            ..Default::default()
          },
        )
        .await
        .map(|_| ()),
      )
    })
  }

  // ==================
  // = EXTERNAL LOGIN =
  // ==================

  /// The `oidc` / `github_oauth` / `google_oauth` providers of the
  /// Core config, see [login_provider::static_providers].
  fn static_external_providers(&self) -> Vec<ExternalLoginProvider> {
    login_provider::static_providers()
  }

  fn list_external_providers(
    &self,
  ) -> mogh_auth_server::DynFuture<
    mogh_error::Result<Vec<ExternalLoginProvider>>,
  > {
    Box::pin(login_provider::list_providers())
  }

  fn get_external_provider(
    &self,
    id: String,
  ) -> mogh_auth_server::DynFuture<
    mogh_error::Result<Option<ExternalLoginProvider>>,
  > {
    Box::pin(login_provider::get_provider(id))
  }

  fn create_external_provider(
    &self,
    provider: ExternalLoginProvider,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      let name = provider.name.clone();
      recorded(
        LogOperation::Create,
        None,
        |created| match created {
          Ok(created) => {
            AuditTarget::id(LogTargetKind::LoginProvider, &created.id)
          }
          Err(_) => {
            AuditTarget::name(LogTargetKind::LoginProvider, name)
          }
        },
        login_provider::create_provider(provider).await,
      )
      .map(|_| ())
    })
  }

  fn update_external_provider(
    &self,
    provider: ExternalLoginProvider,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      let name = provider.name.clone();
      recorded(
        LogOperation::Update,
        None,
        |updated| match updated {
          Ok(updated) => {
            AuditTarget::id(LogTargetKind::LoginProvider, &updated.id)
          }
          Err(_) => {
            AuditTarget::name(LogTargetKind::LoginProvider, name)
          }
        },
        login_provider::update_provider(provider).await,
      )
      .map(|_| ())
    })
  }

  fn delete_external_provider(
    &self,
    id: String,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      recorded(
        LogOperation::Delete,
        None,
        |deleted| match deleted {
          Ok(deleted) => {
            AuditTarget::id(LogTargetKind::LoginProvider, &deleted.id)
              .map(|target| target.named(&deleted.name))
          }
          Err(_) => {
            AuditTarget::name(LogTargetKind::LoginProvider, &id)
          }
        },
        login_provider::delete_provider(id.clone()).await,
      )
      .map(|_| ())
    })
  }

  fn find_user_with_external_login(
    &self,
    provider_id: String,
    external_id: String,
  ) -> mogh_auth_server::DynFuture<
    mogh_error::Result<Option<BoxAuthUser>>,
  > {
    Box::pin(async move {
      let user =
        find_user_with_external_login(provider_id, external_id)
          .await?
          .map(|user| Box::new(AuthUser::from(user)) as BoxAuthUser);
      Ok(user)
    })
  }

  /// See [Self::sign_up_local_user] on `no_users_exist`; the
  /// registration which decides the loser of a first sign up race
  /// is the provider's ([AuthImpl::external_registration_disabled],
  /// closed for a provider removed meanwhile).
  ///
  /// The groups the provider reports (OIDC group mapping) become
  /// the new user's groups, which grant the access of the policies
  /// naming them. A provider makes no admin: whatever it reports of
  /// one is ignored (stored providers refuse admin groups).
  fn sign_up_external_user(
    &self,
    username: String,
    info: ExternalLoginInfo,
    _no_users_exist: bool,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<String>> {
    Box::pin(async move {
      let provider = match login_provider::static_providers()
        .into_iter()
        .find(|provider| provider.id == info.provider_id)
      {
        Some(provider) => Some(provider),
        None => {
          login_provider::get_provider(info.provider_id.clone())
            .await?
        }
      };
      let registration_disabled = provider.is_none_or(|provider| {
        CicadaAuthImpl.external_registration_disabled(&provider)
      });
      let groups = info.groups.clone();
      let body =
        sign_up_user_body(username, None, info.avatar_url.clone());
      let created = sign_up_user(
        move |no_users_exist| CreateUser {
          groups,
          ..body(no_users_exist)
        },
        Some(external_login_link(info)),
        registration_disabled,
      )
      .await;
      record_sign_up(&created);
      created
    })
  }

  /// Maps the provider's groups onto the user on every external
  /// login, see [sync_external_user_recorded].
  fn sync_external_user(
    &self,
    user_id: String,
    info: ExternalLoginInfo,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(sync_external_user_recorded(
      user_id,
      info.provider_id,
      ExternalUserReport {
        groups: info.groups,
      },
    ))
  }

  /// See [link_external_login_recorded].
  fn link_external_login(
    &self,
    user_id: String,
    info: ExternalLoginInfo,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(link_external_login_recorded(
      user_id,
      external_login_link(info),
    ))
  }

  fn unlink_external_login(
    &self,
    user_id: String,
    provider_id: String,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      let target = user_target(&user_id);
      recorded(
        LogOperation::Update,
        Some(&user_id),
        |_| target,
        unlink_external_login(user_id.clone(), provider_id)
          .await
          .map(|_| ()),
      )
    })
  }

  // =====================
  // = WORKLOAD IDENTITY =
  // =====================

  fn list_trusted_issuers(
    &self,
  ) -> mogh_auth_server::DynFuture<
    mogh_error::Result<Vec<TrustedIssuer>>,
  > {
    Box::pin(trusted_issuer::list_issuers())
  }

  /// The Kubernetes cluster this Core runs in, for `in_cluster`
  /// token reviews. Tests point it at a mock cluster.
  fn in_cluster_env(
    &self,
  ) -> Option<mogh_auth_server::provider::workload::InClusterEnv> {
    #[cfg(test)]
    if let Some(env) = TEST_IN_CLUSTER_ENV.lock().unwrap().clone() {
      return Some(env);
    }
    mogh_auth_server::provider::workload::InClusterEnv::detect()
  }

  /// Peripheries review tokens with their own service account
  /// ([Self::review_workload_token]), so the auth server's manage
  /// api takes a TokenReview issuer naming a `device` (it refuses one
  /// with 400 for apps without review devices).
  fn reviews_through_devices(&self) -> bool {
    true
  }

  /// A TokenReview issuer naming a `device` reviews through that
  /// periphery's own service account
  /// ([review_through_device](trusted_issuer::review_through_device));
  /// one naming a `url` or `in_cluster` reviews directly, like the
  /// auth server's default. The auth server runs either behind its
  /// review gate: the token's own claims checked first, the issuer
  /// left alone (503 without a review) for 30 seconds after a review
  /// failed for another reason than the token (a periphery not
  /// connected included, until it connects: see
  /// [reviewer_connected](trusted_issuer::reviewer_connected)), and
  /// at most 16 reviews of an issuer at once.
  fn review_workload_token(
    &self,
    issuer: TrustedIssuer,
    token: String,
  ) -> mogh_auth_server::DynFuture<
    mogh_error::Result<
      mogh_auth_server::provider::workload::ReviewedToken,
    >,
  > {
    use mogh_auth_client::config::TrustedIssuerKeys;
    let device = match &issuer.keys {
      TrustedIssuerKeys::TokenReview(config)
        if !config.device.is_empty() =>
      {
        config.device.clone()
      }
      _ => {
        return mogh_auth_server::provider::workload::default_review_workload_token(
          self, issuer, token,
        );
      }
    };
    Box::pin(async move {
      trusted_issuer::review_through_device(&issuer, &device, &token)
        .await
    })
  }

  fn create_trusted_issuer(
    &self,
    issuer: TrustedIssuer,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      let name = issuer.name.clone();
      recorded(
        LogOperation::Create,
        None,
        |created| match created {
          Ok(id) => AuditTarget::id(LogTargetKind::TrustedIssuer, id),
          Err(_) => {
            AuditTarget::name(LogTargetKind::TrustedIssuer, name)
          }
        },
        trusted_issuer::create_issuer(issuer).await,
      )
      .map(|_| ())
    })
  }

  fn update_trusted_issuer(
    &self,
    issuer: TrustedIssuer,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      let name = issuer.name.clone();
      recorded(
        LogOperation::Update,
        None,
        |updated| match updated {
          Ok(id) => AuditTarget::id(LogTargetKind::TrustedIssuer, id),
          Err(_) => {
            AuditTarget::name(LogTargetKind::TrustedIssuer, name)
          }
        },
        trusted_issuer::update_issuer(issuer).await,
      )
      .map(|_| ())
    })
  }

  /// After [Self::update_trusted_issuer] stored an update (which
  /// synced the users in its own transaction already), and for
  /// every issuer at startup.
  fn sync_workload_users(
    &self,
    issuer_id: String,
    rules: Vec<WorkloadAccess>,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(trusted_issuer::sync_workload_users(issuer_id, rules))
  }

  /// See [trusted_issuer::remove_workload_users_except].
  fn remove_workload_users_except(
    &self,
    live: Vec<mogh_auth_server::provider::workload::LiveIssuer>,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(trusted_issuer::remove_workload_users_except(live))
  }

  fn delete_trusted_issuer(
    &self,
    id: String,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      recorded(
        LogOperation::Delete,
        None,
        |deleted| match deleted {
          Ok((row, name)) => {
            AuditTarget::id(LogTargetKind::TrustedIssuer, row)
              .map(|target| target.named(name))
          }
          Err(_) => {
            AuditTarget::name(LogTargetKind::TrustedIssuer, &id)
          }
        },
        trusted_issuer::delete_issuer(id.clone()).await,
      )
      .map(|_| ())
    })
  }

  fn get_or_create_workload_user(
    &self,
    identity: WorkloadIdentity,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<String>> {
    Box::pin(async move {
      let user =
        trusted_issuer::get_or_create_workload_user(identity).await;
      // The exchange itself is the login ([Self::record_login]);
      // the user a rule's first one creates is a write.
      if let Ok((user, true)) = &user {
        record(
          LogOperation::Create,
          Some(&user.id.0),
          user_target(&user.id.0),
          None,
        );
      }
      user.map(|(user, _)| user.id.0)
    })
  }

  fn unlink_local_login(
    &self,
    user_id: String,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      let target = user_target(&user_id);
      recorded(
        LogOperation::Update,
        Some(&user_id),
        |_| target,
        // Refused when no linked provider remains, decided under
        // the user's row lock.
        unlink_local_login(user_id.clone()).await.map(|_| ()),
      )
    })
  }

  // ===============
  // = PASSKEY 2FA =
  // ===============

  fn update_user_stored_passkey(
    &self,
    user_id: String,
    passkey: Option<Passkey>,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      let target = user_target(&user_id);
      recorded(
        LogOperation::Update,
        Some(&user_id),
        |_| target,
        update_user_passkey(user_id.clone(), passkey)
          .await
          .map(|_| ()),
      )
    })
  }

  /// The passkey a login used, with the signature counter its
  /// authenticator reported: no change of how the user logs in, so
  /// nothing is recorded or ended. Written only while the user's
  /// stored passkey is still that credential, never over an
  /// unenrollment or a re-enrollment made during the login, which
  /// is refused instead (409: the passkey it proved no longer is the
  /// user's).
  fn update_user_passkey_counter(
    &self,
    user_id: String,
    passkey: Passkey,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      if update_user_passkey_counter(&user_id, &passkey).await? {
        return Ok(());
      }
      Err(
        anyhow!("The passkey changed while logging in, log in again")
          .status_code(StatusCode::CONFLICT),
      )
    })
  }

  /// A change of how the user logs in (the password, TOTP or a
  /// passkey enrolled or removed, a login unlinked, the 2FA skip of
  /// external logins turned off) ends the user's other sessions: a
  /// stolen session must not outlive the victim's password change.
  /// Turning the 2FA skip on ends none ([ends_other_sessions]). The
  /// one which made the change is kept (see [session]); a change made
  /// with an api key or signing key keeps none.
  fn credentials_changed(
    &self,
    user_id: String,
    change: mogh_auth_server::CredentialChange,
    kept_jwt: Option<String>,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      if !ends_other_sessions(&change) {
        return Ok(());
      }
      end_user_sessions(
        &user_id,
        kept_jwt.as_deref().map(session::hash),
      )
      .await
    })
  }

  // ============
  // = TOTP 2FA =
  // ============

  /// The secret is stored encrypted, see [store_totp]. It lands
  /// with the recovery codes' hashes in one statement: a
  /// (re-)enrollment replaces the previous codes, which stop working
  /// with the previous secret.
  fn update_user_stored_totp(
    &self,
    user_id: String,
    totp_secret: String,
    hashed_recovery_codes: Vec<String>,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    let totp_secret = Zeroizing::new(totp_secret);
    Box::pin(async move {
      let target = user_target(&user_id);
      recorded(
        LogOperation::Update,
        Some(&user_id),
        |_| target,
        store_totp(&user_id, &totp_secret, hashed_recovery_codes)
          .await
          .map(|_| ()),
      )
    })
  }

  fn remove_user_stored_totp(
    &self,
    user_id: String,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      let target = user_target(&user_id);
      recorded(
        LogOperation::Update,
        Some(&user_id),
        |_| target,
        update_user_totp(&user_id, None, Vec::new())
          .await
          .map(|_| ()),
      )
    })
  }

  /// A recovery login consumes the code it used (see
  /// [remove_totp_recovery_code]):
  /// of two racing logins with the same code, the second is refused
  /// (401).
  fn remove_totp_recovery_code(
    &self,
    user_id: String,
    hashed_code: String,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      let target = user_target(&user_id);
      recorded(
        LogOperation::Update,
        Some(&user_id),
        |_| target,
        remove_totp_recovery_code(&user_id, &hashed_code).await,
      )
    })
  }

  /// The last accepted step lives on the user's row
  /// ([consume_totp_step]), not in the auth server's process memory
  /// (its default): a code used just before a restart stays used
  /// after it. Like the passkey counter, it is no change of how the
  /// user logs in: nothing is recorded, and `updated_at` stays.
  fn consume_totp_step(
    &self,
    user_id: String,
    step: u64,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<bool>> {
    Box::pin(async move { consume_totp_step(&user_id, step).await })
  }

  // ============
  // = SKIP 2FA =
  // ============
  fn update_user_external_skip_2fa(
    &self,
    user_id: String,
    external_skip_2fa: bool,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      let target = user_target(&user_id);
      recorded(
        LogOperation::Update,
        Some(&user_id),
        |_| target,
        update_user_fields(
          user_id.clone(),
          UpdateUserFields {
            external_skip_2fa: Some(external_skip_2fa),
            ..Default::default()
          },
        )
        .await
        .map(|_| ()),
      )
    })
  }

  // ================
  // = SIGNING KEYS =
  // ================

  /// Users' signing keys, devices, onboarding keys and recovery
  /// keys sign their requests (mogh_auth's signed requests; Core's
  /// own [middleware::get_client_from_auth] matches the signer).
  /// Each request has an Ed25519 signature, and can also have an
  /// ML-DSA-65 signature
  /// ([Self::signing_key_post_quantum_signatures]). Core uses only
  /// the public keys to make sure that they are correct, and has no
  /// data that can sign for a client. A request is signed for the
  /// host of the address the client reaches Core at, and accepted
  /// for `host` and `extra_hosts`.
  fn signing_keys_enabled(&self) -> bool {
    true
  }

  /// `signed_request_timestamp_tolerance_ms` (default 10 seconds).
  fn signing_key_timestamp_tolerance_ms(&self) -> u64 {
    core_config().signed_request_timestamp_tolerance_ms
  }

  /// `signed_request_post_quantum_signatures` (default `enrolled`):
  /// for every credential which signs requests, users' signing keys
  /// ([signing_key::find_verify_signing_key], and the auth server's
  /// own create: whether a public key without its fingerprint is
  /// rejected) as well as device, onboarding and recovery keys
  /// ([middleware::get_client_from_auth]).
  fn signing_key_post_quantum_signatures(
    &self,
  ) -> PostQuantumSignatures {
    post_quantum::policy()
  }

  /// Rejects the request (500, [default_signing_key_path_rejected]).
  /// The auth server uses this function only for an app that does
  /// not authenticate signing keys. Core authenticates signing keys
  /// with [signing_key::find_verify_signing_key].
  fn get_signing_key(
    &self,
    _signed_by: mogh_auth_server::SignedBy,
  ) -> mogh_auth_server::DynFuture<
    mogh_error::Result<mogh_auth_server::api_key::BoxAuthApiKey>,
  > {
    Box::pin(async { Err(default_signing_key_path_rejected()) })
  }

  /// Rejects the request (500, [default_signing_key_path_rejected]).
  /// The auth server uses this function to enroll a signing key only
  /// after its `get_signing_key` found the key. Core enrolls signing
  /// keys with one function ([post_quantum::PostQuantumCheck::enroll]),
  /// which writes the log line and the audit record of the
  /// enrollment.
  fn pin_signing_key_post_quantum(
    &self,
    _public_key: String,
    _fingerprint: String,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<Option<String>>>
  {
    Box::pin(async { Err(default_signing_key_path_rejected()) })
  }

  /// [MAX_HTTP_BODY_BYTES](cicada_client::MAX_HTTP_BODY_BYTES) (the
  /// auth server's 2 MB default, which axum's body extractors apply
  /// to the request apis as well): Periphery's http transport
  /// leaves larger files local against it.
  fn signed_request_body_limit(&self) -> usize {
    cicada_client::MAX_HTTP_BODY_BYTES
  }

  /// How long the body of a signed request may take once its
  /// headers arrived (408 after): [SIGNED_BODY_TIMEOUT]. The headers
  /// arrive within the timestamp tolerance of the request's own
  /// timestamp, so its body is in within the tolerance plus this of
  /// it, the window [mogh_auth_server::replay] holds a signature to
  /// (read from here on every check). The one deadline of a signed
  /// body: the auth server reads it first wherever Core takes one
  /// (the request apis, `/auth/manage`, `/supporter`).
  fn signed_request_body_timeout(&self) -> Duration {
    SIGNED_BODY_TIMEOUT
  }

  /// A signed request whose signer authenticated, right before it is
  /// handled: a second one with its public key, timestamp and nonce
  /// ([AcceptedSignature::replay_key], what the signature covers,
  /// never the signature itself: whoever broke one algorithm of a
  /// hybrid signature makes that half anew) is a replay, refused
  /// (401), and one completed later than the timestamp tolerance plus
  /// the body timeout after its timestamp is refused for its time
  /// ([mogh_auth_server::replay], in the memory of this Core
  /// process: [SEEN_SIGNATURES]). So is one signed before this Core
  /// process started, which the previous one may have accepted: a
  /// request isn't accepted again after a restart either. Behind a
  /// load balancer spreading requests over several instances, or
  /// while an update runs a new Core next to the old one, a replay
  /// can still land where the signature wasn't seen, within the
  /// tolerance: TLS stays the primary protection. The auth server
  /// calls this once for every signed request, on the request apis,
  /// the auth management api and the supporter api alike.
  fn accept_signed_request(
    &self,
    accepted: AcceptedSignature,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    let res = SEEN_SIGNATURES.accept_once(self, &accepted);
    Box::pin(async move { res })
  }

  /// A new signing key of the user (the auth server validated the
  /// name and whitelist, and normalized the public key, an Ed25519
  /// key, or generated the pair). `post_quantum` is the fingerprint
  /// of its ML-DSA-65 key where it was registered with one (or the
  /// auth server generated the pair): stored with it, the key is
  /// enrolled from the start. Unique among every credential's public
  /// key (the `credential_public_keys` registry: 409).
  /// Workload users are refused (403) here as well as by the auth
  /// server: they only act through the short lived tokens of their
  /// exchanges.
  fn create_signing_key(
    &self,
    user_id: String,
    body: mogh_auth_client::api::manage::CreateApiKey,
    public_key: String,
    post_quantum: Option<String>,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    // 0 means "never expires", as for api keys.
    let expires = expires_at_from_millis(body.expires);
    Box::pin(async move {
      let expires = expires?;
      let user = get_user(&user_id)
        .await
        .map_err(deleted_user_unauthorized)?;
      if user.workload.is_some() {
        return Err(
          anyhow!("Workload users can't create credentials")
            .status_code(StatusCode::FORBIDDEN),
        );
      }
      let name = body.name.clone();
      recorded(
        LogOperation::Create,
        Some(&user_id),
        |created| match created {
          Ok(created) => {
            AuditTarget::id(LogTargetKind::SigningKey, &created.id)
          }
          Err(_) => {
            AuditTarget::name(LogTargetKind::SigningKey, name)
          }
        },
        create_signing_key(CreateSigningKeyQuery {
          user: UserId(user_id.clone()),
          name: body.name,
          public_key,
          post_quantum,
          enabled: true,
          expires_at: expires,
          // Already trimmed + validated by the auth server.
          cidr_whitelist: body.cidr_whitelist,
        })
        .await,
      )
      .map(|_| ())
    })
  }

  /// Any key with the public key, disabled and expired ones
  /// included, with its status ([signing_key::stored]): the auth
  /// server's default `get_signing_key_owner_id` answers from it
  /// (`DeleteSigningKey`, the create's pre-check: 404 when there is
  /// none). Core does not authenticate a request with this function
  /// (refer to [Self::get_signing_key]).
  fn find_signing_key(
    &self,
    public_key: String,
  ) -> mogh_auth_server::DynFuture<
    mogh_error::Result<Option<StoredSigningKey>>,
  > {
    Box::pin(async move {
      Ok(
        find_signing_key(&public_key)
          .await?
          .as_ref()
          .map(signing_key::stored),
      )
    })
  }

  fn delete_signing_key(
    &self,
    public_key: String,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      recorded(
        LogOperation::Delete,
        None,
        |deleted| match deleted {
          Ok(deleted) => {
            AuditTarget::id(LogTargetKind::SigningKey, &deleted.id)
              .map(|target| target.named(&deleted.name))
          }
          Err(_) => None,
        },
        delete_signing_key_with_public_key(&public_key).await,
      )
      .map(|_| ())
    })
  }

  // ============
  // = API KEYS =
  // ============

  /// Any api key with the key string, disabled and expired ones
  /// included, with its status ([api_key::stored]): the auth
  /// server's default `get_api_key_owner_id` answers from it (the
  /// ownership check of its `DeleteApiKey`: 404 when there is none,
  /// here the key is the resource the request addresses, not its
  /// credential), and its default `get_api_key` verifies the secret,
  /// then refuses a disabled or expired key (401, uncounted), as
  /// [api_key::find_verify_api_key] does for Core's own request
  /// authentication.
  fn find_api_key(
    &self,
    key: String,
  ) -> mogh_auth_server::DynFuture<
    mogh_error::Result<Option<StoredApiKey>>,
  > {
    Box::pin(async move {
      Ok(api_key::find(key).await?.as_ref().map(api_key::stored))
    })
  }

  fn create_api_key(
    &self,
    user_id: String,
    body: mogh_auth_client::api::manage::CreateApiKey,
    key: String,
    hashed_secret: String,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    // 0 means "never expires"; anything else must land inside
    // chrono's range, or the key would silently become a
    // never-expiring one instead of the bounded key that was
    // asked for. The same rule as the onboarding / recovery keys.
    let expires = expires_at_from_millis(body.expires);
    Box::pin(async move {
      let expires = expires?;
      let name = body.name.clone();
      recorded(
        LogOperation::Create,
        Some(&user_id),
        |created| match created {
          Ok(created) => {
            AuditTarget::id(LogTargetKind::ApiKey, &created.id)
          }
          Err(_) => AuditTarget::name(LogTargetKind::ApiKey, name),
        },
        create_api_key(CreateApiKeyQuery {
          user: UserId(user_id.clone()),
          name: body.name,
          key,
          secret: hashed_secret,
          enabled: true,
          expires_at: expires,
          // Already trimmed + validated by the auth server.
          cidr_whitelist: body.cidr_whitelist,
        })
        .await,
      )
      .map(|_| ())
    })
  }

  fn delete_api_key(
    &self,
    key: String,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      recorded(
        LogOperation::Delete,
        None,
        |deleted| match deleted {
          Ok(deleted) => {
            AuditTarget::id(LogTargetKind::ApiKey, &deleted.id)
              .map(|target| target.named(&deleted.name))
          }
          Err(_) => None,
        },
        delete_api_key_with_key(key).await,
      )
      .map(|_| ())
    })
  }
}

/// The error message of [default_signing_key_path_rejected].
pub const SIGNING_KEY_PATH_NOT_IN_USE: &str =
  "Core authenticates signing keys, not the auth server";

/// Rejects a request on the default signing key path of the auth
/// server (500). On this path, `get_signing_key` finds the signing
/// key of the request, and `pin_signing_key_post_quantum` enrolls
/// the key. Core does not use this path. Core authenticates signing
/// keys ([CicadaAuthImpl::get_user_id_from_request_authentication],
/// [middleware::get_client_from_auth]). Core enrolls them with one
/// function ([post_quantum::PostQuantumCheck::enroll]). That
/// function writes the log line and the audit record of each
/// enrollment, with the address of the request. The default path
/// does not do the checks of Core, and does not write these records.
///
/// Only a change of the auth server can send a request on this path.
/// If this occurs, Core rejects the request and writes an error to
/// the log. The request does not get access, and the signing key
/// does not change.
fn default_signing_key_path_rejected() -> mogh_error::Error {
  error!(
    "A request came on the default signing key path of the auth \
    server, which Core does not use: rejected"
  );
  anyhow!(SIGNING_KEY_PATH_NOT_IN_USE)
    .status_code(StatusCode::INTERNAL_SERVER_ERROR)
}

#[cfg(test)]
mod tests {
  use super::*;

  /// A configured `jwt_secret` shorter than 32 bytes is refused (Core
  /// doesn't start, see [check_session_jwts]); an empty one is a
  /// random secret for the run, and a long one is used as given.
  #[test]
  fn short_jwt_secrets_are_refused() {
    use cicada_client::entities::Timelength;
    let e = SessionJwts::new("cicada2026", Timelength::OneDay)
      .err()
      .expect("a short secret is refused");
    assert!(format!("{e:#}").contains("at least 32"), "{e:#}");
    assert!(!format!("{e:#}").contains("cicada2026"), "{e:#}");
    let random = SessionJwts::new("", Timelength::OneDay).unwrap();
    assert_eq!(random.secret.len(), 40);
    let configured = SessionJwts::new(
      "a-configured-secret-of-at-least-32-bytes",
      Timelength::OneDay,
    )
    .unwrap();
    let jwt = configured.provider.encode_sub("user-1").unwrap().jwt;
    assert_eq!(
      configured.provider.decode_sub(&jwt).unwrap(),
      "user-1"
    );
    // The default config (the suites') starts.
    check_session_jwts().unwrap();
  }

  /// Signed requests are on, within the configured tolerance (which
  /// Core starts with). A verified request always carries its
  /// signature: the auth server refuses (401) one whose signature
  /// headers can't be read back, rather than hand the hook nothing to
  /// check. The hook refuses a request the second time it sees it
  /// (its public key, timestamp and nonce), even with one half of its
  /// hybrid signature made anew, and one whose request completed
  /// later than the tolerance plus
  /// the 30 second body timeout after its timestamp (Core's own
  /// window, read from this impl).
  #[tokio::test]
  async fn signed_requests_are_accepted_once() {
    use mogh_auth_server::{
      RequestAuthentication, middleware::accepted_signature,
    };
    assert!(CicadaAuthImpl.signing_keys_enabled());
    mogh_auth_server::replay::check_timestamp_tolerance(
      &CicadaAuthImpl,
    )
    .unwrap();
    assert_eq!(
      CicadaAuthImpl.signed_request_body_timeout(),
      Duration::from_secs(30)
    );
    let err = accepted_signature(
      &RequestAuthentication::PublicKey(
        mogh_auth_server::SignedBy::ed25519("key"),
      ),
      &axum::http::HeaderMap::new(),
    )
    .err()
    .unwrap();
    assert_eq!(err.status, StatusCode::UNAUTHORIZED);

    let window_ms =
      CicadaAuthImpl.signing_key_timestamp_tolerance_ms() as i64
        + 30_000;
    let signed_ago = |ago_ms: i64| {
      AcceptedSignature::new(
        "key",
        Some(String::from("FINGERPRINT")),
        "cicada.example.com",
        chrono::Utc::now().timestamp_millis() - ago_ms,
        // Each check a request of its own.
        uuid::Uuid::new_v4().to_string(),
        "ed25519.mldsa65",
      )
    };
    // A slow body, within the window: accepted.
    CicadaAuthImpl
      .accept_signed_request(signed_ago(window_ms - 5_000))
      .await
      .unwrap();
    let err = CicadaAuthImpl
      .accept_signed_request(signed_ago(window_ms + 5_000))
      .await
      .unwrap_err();
    assert_eq!(err.status, StatusCode::UNAUTHORIZED);
    assert!(
      err
        .error
        .to_string()
        .starts_with(cicada_client::SIGNED_AT_ANOTHER_TIME),
      "{:#}",
      err.error
    );
    let accepted = signed_ago(0);
    CicadaAuthImpl
      .accept_signed_request(accepted.clone())
      .await
      .unwrap();
    let err = CicadaAuthImpl
      .accept_signed_request(accepted.clone())
      .await
      .unwrap_err();
    assert_eq!(err.status, StatusCode::UNAUTHORIZED);
    assert_eq!(err.error.to_string(), "Invalid client credentials");
    // The same request with one half of its hybrid signature made
    // anew (whoever broke that algorithm can): still the request seen.
    let mut resigned = accepted;
    resigned.signature = String::from("ed25519.another-mldsa65");
    let err = CicadaAuthImpl
      .accept_signed_request(resigned)
      .await
      .unwrap_err();
    assert_eq!(err.status, StatusCode::UNAUTHORIZED);
    assert_eq!(err.error.to_string(), "Invalid client credentials");
  }

  /// `auth_login_start_limit` limits the external login starts per
  /// client ip and, with it, the login sessions per user (the auth
  /// server's 10), refilled over `auth_login_start_window_seconds`.
  /// `auth_rate_limit_disabled`, a limit of `0` or a window of `0`
  /// turns both off. Core's defaults are the auth server's, and the
  /// auth server is handed the limiter built from the config.
  #[test]
  fn login_start_limits_follow_the_config() {
    let ip = IpAddr::from([10, 9, 8, 7]);
    let defaults =
      cicada_client::entities::config::core::CoreConfig::default();
    let limiter = login_start_limiter(
      defaults.auth_rate_limit_disabled,
      defaults.auth_login_start_limit,
      defaults.auth_login_start_window_seconds,
    );
    assert_eq!(
      limiter.client_limit(),
      LoginStartLimiter::DEFAULT_CLIENT_LIMIT
    );
    assert_eq!(
      limiter.user_limit(),
      LoginStartLimiter::DEFAULT_USER_LIMIT
    );
    assert_eq!(limiter.window(), LoginStartLimiter::DEFAULT_WINDOW);
    assert!(std::ptr::eq(
      CicadaAuthImpl.login_start_limiter(),
      &*LOGIN_START_LIMITER
    ));

    // A limit of its own: that many starts at once, then 429.
    let limiter = login_start_limiter(false, 2, 30);
    assert_eq!(limiter.client_limit(), 2);
    assert_eq!(limiter.user_limit(), 10);
    assert_eq!(limiter.window(), Duration::from_secs(30));
    limiter.take_client_start(ip).unwrap();
    limiter.take_client_start(ip).unwrap();
    assert_eq!(
      limiter.take_client_start(ip).unwrap_err().status,
      StatusCode::TOO_MANY_REQUESTS
    );

    // Off: no start is refused, nor a session of a user.
    let disabled = login_start_limiter(true, 2, 30);
    assert_eq!(
      (disabled.client_limit(), disabled.user_limit()),
      (0, 0)
    );
    let no_limit = login_start_limiter(false, 0, 30);
    assert_eq!(
      (no_limit.client_limit(), no_limit.user_limit()),
      (0, 0)
    );
    let no_window = login_start_limiter(false, 2, 0);
    for off in [disabled, no_limit, no_window] {
      for _ in 0..20 {
        off.take_client_start(ip).unwrap();
        off.take_user_start("user").unwrap();
      }
    }
  }

  /// Every change of a credential ends the user's other sessions,
  /// and so does turning off the 2FA skip of external logins; turning
  /// it on ends none.
  #[test]
  fn credential_changes_end_the_other_sessions() {
    use mogh_auth_server::CredentialChange;
    for change in [
      CredentialChange::Password,
      CredentialChange::TotpEnrolled,
      CredentialChange::TotpUnenrolled,
      CredentialChange::PasskeyEnrolled,
      CredentialChange::PasskeyUnenrolled,
      CredentialChange::LocalLoginUnlinked,
      CredentialChange::ExternalLoginUnlinked {
        provider_id: String::from("oidc"),
      },
      CredentialChange::ExternalSkip2faChanged {
        external_skip_2fa: false,
      },
    ] {
      assert!(ends_other_sessions(&change), "{change:?}");
    }
    assert!(!ends_other_sessions(
      &CredentialChange::ExternalSkip2faChanged {
        external_skip_2fa: true,
      }
    ));
  }

  /// Entries are trimmed, valid CIDR / bare ip entries (v4 and v6,
  /// IPv4-mapped included) pass, the empty whitelist passes (all
  /// ips allowed), blank entries are dropped, and any invalid
  /// entry refuses the whole list with 400.
  #[test]
  fn normalize_cidr_whitelist_trims_and_validates() {
    assert_eq!(
      normalize_cidr_whitelist(Vec::new()).unwrap(),
      Vec::<String>::new()
    );
    let normalized = normalize_cidr_whitelist(vec![
      String::from(" 10.0.0.0/8"),
      String::from("192.168.1.1 "),
      String::from("::1"),
      String::from("fd00::/8"),
      String::from("::ffff:1.2.3.4/128"),
    ])
    .unwrap();
    assert_eq!(
      normalized,
      [
        "10.0.0.0/8",
        "192.168.1.1",
        "::1",
        "fd00::/8",
        "::ffff:1.2.3.4/128"
      ]
    );
    // A blank entry is a trailing comma in the clients' comma
    // separated field, not a range that would fail closed: it is
    // dropped, and a list of nothing but blanks is the empty
    // (all ips allowed) whitelist.
    assert_eq!(
      normalize_cidr_whitelist(vec![
        String::from("10.0.0.0/8"),
        String::from(" "),
      ])
      .unwrap(),
      ["10.0.0.0/8"]
    );
    assert_eq!(
      normalize_cidr_whitelist(vec![String::from("")]).unwrap(),
      Vec::<String>::new()
    );
    // Repeated entries are kept once, in their first place.
    assert_eq!(
      normalize_cidr_whitelist(vec![
        String::from("10.0.0.0/8"),
        String::from("::1"),
        String::from(" 10.0.0.0/8"),
      ])
      .unwrap(),
      ["10.0.0.0/8", "::1"]
    );
    // At most MAX_CIDR_WHITELIST_ENTRIES distinct entries: one
    // more is refused (an onboarding key's holder names a device's
    // whitelist, which every request of the device parses again).
    let max =
      mogh_auth_server::validations::MAX_CIDR_WHITELIST_ENTRIES;
    let entries = |count: usize| {
      (0..count)
        .map(|i| format!("10.{}.{}.0/24", i / 256, i % 256))
        .collect::<Vec<_>>()
    };
    assert_eq!(
      normalize_cidr_whitelist(entries(max)).unwrap().len(),
      max
    );
    let mut repeated = entries(max);
    repeated.extend(entries(max));
    assert_eq!(
      normalize_cidr_whitelist(repeated).unwrap().len(),
      max
    );
    assert_eq!(
      normalize_cidr_whitelist(entries(max + 1))
        .unwrap_err()
        .status,
      axum::http::StatusCode::BAD_REQUEST
    );
    for invalid in
      ["nope", "10.0.0.0/33", "1.2.3", "10.0.0.0/8 10.0.0.0/8"]
    {
      let err = normalize_cidr_whitelist(vec![
        String::from("10.0.0.0/8"),
        String::from(invalid),
      ])
      .unwrap_err();
      assert_eq!(
        err.status,
        axum::http::StatusCode::BAD_REQUEST,
        "{invalid:?}"
      );
    }
  }
}
