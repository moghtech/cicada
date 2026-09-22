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
    user::{UserId, UserRecord},
  },
};
use mogh_auth_client::{
  config::{ExternalLoginProvider, TrustedIssuer},
  passkey::Passkey,
};
use mogh_auth_server::{
  AuthImpl, Login, LoginKind, RequestAuthentication,
  api_key::{AuthApiKey, BoxAuthApiKey},
  middleware::{check_cidr_whitelist, get_jwt_user_id},
  provider::{
    external::ExternalLoginInfo, jwt::JwtProvider,
    passkey::PasskeyProvider, workload::WorkloadIdentity,
  },
  rand::random_string,
  user::{AuthUserImpl, BoxAuthUser},
};
use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};
use mogh_pki::RotatableKeyPair;
use mogh_rate_limit::RateLimiter;

use crate::{
  api::audit::AuditTarget,
  auth::audit::{record, recorded, user_target},
  auth::middleware::{
    Authenticated, deleted_user_unauthorized, find_verify_api_key,
    get_client_from_auth,
  },
  config::{core_config, core_keys},
  db::query::{
    api_key::{
      CreateApiKeyQuery, create_api_key, delete_api_key_with_key,
      find_api_key,
    },
    user::*,
  },
};

pub mod api_key;
pub mod audit;
mod load_cache;
pub mod login_provider;
pub mod middleware;
pub mod token;
pub mod trusted_issuer;

static JWT_PROVIDER: LazyLock<JwtProvider> = LazyLock::new(|| {
  let config = core_config();
  let secret = if config.jwt_secret.is_empty() {
    random_string(40)
  } else {
    config.jwt_secret.clone()
  };
  JwtProvider::new(
    secret.as_bytes(),
    get_timelength_in_ms(
      config.jwt_ttl.to_string().parse().unwrap_or_else(|e| {
        warn!(
          "Failed to parse 'jwt_ttl' | Using default of 1-day | {e:?}"
        );
        Timelength::OneDay
      }),
    ),
  )
});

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

pub struct AuthUser(pub(crate) UserRecord);

impl AuthUserImpl for AuthUser {
  fn id(&self) -> &str {
    &self.0.id.0
  }

  fn username(&self) -> &str {
    &self.0.username
  }

  fn hashed_password(&self) -> Option<&str> {
    if self.0.password.is_empty() {
      None
    } else {
      Some(&self.0.password)
    }
  }

  fn passkey(&self) -> Option<Passkey> {
    let passkey = self.0.passkey.as_ref()?;
    serde_json::from_str(&serde_json::to_string(passkey).ok()?)
      .inspect_err(|e| {
        warn!(
          "User {} ({}) | Invalid passkey on database | {e:?}",
          self.username(),
          self.id(),
        )
      })
      .ok()
  }

  fn totp_secret(&self) -> Option<&str> {
    if self.0.totp_secret.is_empty() {
      None
    } else {
      Some(&self.0.totp_secret)
    }
  }

  fn external_skip_2fa(&self) -> bool {
    self.0.external_skip_2fa
  }

  /// Who may manage the stored external login providers over the
  /// auth api: acting super admins only. A provider under someone's
  /// control can sign up users and, through its admin groups, make
  /// them admins, and granting the admin flag is the super admin's
  /// privilege everywhere else (see `api::write::user`).
  fn is_admin(&self) -> bool {
    self.0.enabled && self.0.admin && self.0.super_admin
  }

  /// The user of a workload identity rule. The auth server then
  /// refuses it the whole management api (passwords, 2FA, api keys,
  /// linked logins, ...): a workload must not mint itself a
  /// credential that outlives its rule. Cicada's own api has no
  /// request creating a credential for the caller.
  fn is_workload(&self) -> bool {
    self.0.workload.is_some()
  }

  /// Enforced by the auth server on every login flow, and by
  /// [middleware::get_client_from_auth] on every api request.
  fn cidr_whitelist(&self) -> &[String] {
    &self.0.cidr_whitelist
  }
}

/// Trims a user supplied cidr whitelist (users, devices, api keys)
/// and refuses invalid entries with 400, so a whitelist that would
/// fail closed at request time (500) never reaches the database.
///
/// Entries that are empty after trimming are dropped rather than refused.
/// The auth server's own api key whitelist normalization does the same.
pub fn normalize_cidr_whitelist(
  cidr_whitelist: Vec<String>,
) -> mogh_error::Result<Vec<String>> {
  let cidr_whitelist = cidr_whitelist
    .into_iter()
    .map(|entry| entry.trim().to_string())
    .filter(|entry| !entry.is_empty())
    .collect::<Vec<_>>();
  CicadaAuthImpl.validate_cidr_whitelist(&cidr_whitelist)?;
  Ok(cidr_whitelist)
}

/// The `expires` field the credential creating requests carry
/// (unix milliseconds, 0 = never expires) as a timestamp.
///
/// A value outside chrono's range is refused with 400.
pub(crate) fn expires_at(
  expires: u64,
) -> mogh_error::Result<Option<Iso8601Timestamp>> {
  if expires == 0 {
    return Ok(None);
  }
  let invalid = || {
    anyhow!("Invalid 'expires': {expires} is not a valid timestamp")
      .status_code(StatusCode::BAD_REQUEST)
  };
  let seconds =
    i64::try_from(expires / 1_000).map_err(|_| invalid())?;
  Iso8601Timestamp::from_timestamp(seconds, 0)
    .map(Some)
    .ok_or_else(invalid)
}

/// The [CreateUser] body of a registration through the auth
/// surface, shared by the local and the external sign up flows.
/// The very first user of an instance is created enabled
/// and as the super admin. Every user after it follows `enable_new_users`
/// and carries no flags.
///
/// Whether this really is the first user is decided inside the
/// insert's transaction (see
/// [sign_up_user](crate::db::query::user::sign_up_user)) rather
/// than by the auth server's earlier check, so two concurrent
/// first sign ups cannot both take the flags.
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
    super_admin: Some(no_users_exist),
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

/// The `external_logins` row for a user authenticated by an
/// external login provider.
fn external_login_link(info: ExternalLoginInfo) -> ExternalLoginLink {
  ExternalLoginLink {
    provider_id: info.provider_id,
    kind: login_provider::login_kind(info.kind),
    external_id: info.external_id,
    report: ExternalUserReport {
      groups: info.groups,
      admin: info.admin,
    },
  }
}

pub struct CicadaAuthImpl;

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
  fn host(&self) -> &str {
    &core_config().host
  }

  fn post_link_redirect(&self) -> &str {
    static POST_LINK_REDIRECT: LazyLock<String> =
      LazyLock::new(|| format!("{}/profile", core_config().host));
    &POST_LINK_REDIRECT
  }

  /// A failed external login (registration disabled, not in an
  /// allowed group, denied at the provider) sends the browser back
  /// to the login page with the reason, which the UI shows, rather
  /// than leaving the user on a page of JSON.
  ///
  /// `disableAutoLogin` keeps the login page from sending them
  /// straight back to a provider with `auto_redirect`: the provider
  /// would sign them in again silently, the callback fail again,
  /// and the browser loop between the two forever.
  fn external_login_error_redirect(&self) -> Option<&str> {
    static LOGIN_PAGE: LazyLock<String> = LazyLock::new(|| {
      format!("{}/login?disableAutoLogin=true", core_config().host)
    });
    Some(&LOGIN_PAGE)
  }

  /// Every credential accepted by
  /// [Self::get_user_id_from_request_authentication] is a jwt of
  /// [Self::jwt_provider], so the window applies to all of the
  /// management api.
  fn reauthentication_window_secs(&self) -> u64 {
    core_config().reauthentication_window_seconds
  }

  /// Every login is a record of the audit trail (a `Login`
  /// operation, the user its actor), targeting the login provider
  /// or trusted issuer it came through. Recording never holds up
  /// the login, see [audit::record].
  fn record_login(
    &self,
    login: Login,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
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
      record(LogOperation::Login, Some(&login.user_id), target, None);
      Ok(())
    })
  }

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
      Ok(Box::new(AuthUser(user)) as BoxAuthUser)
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
        mut client,
        api_key,
        device_key,
      } = get_client_from_auth(
        auth,
        ip,
        require_user_enabled,
        req.headers(),
      )
      .await?;
      // Sanitize the user for safety before
      // attaching to the request handlers.
      client.sanitize();
      req.extensions_mut().insert(client);
      if let Some(api_key) = api_key {
        req.extensions_mut().insert(api_key);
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
  /// Managing a profile — password, 2FA enrollment, minting and
  /// deleting api keys — is for interactive sessions: a leaked api
  /// key must not be able to unenroll 2FA or mint replacement
  /// credentials, and the auth server refuses a credential without
  /// a login those requests. An api key is accepted here for what
  /// it can do: the login provider and trusted issuer management
  /// (super admins, for Terraform and scripts). Device keys are
  /// refused (403). A disabled user's still valid credential is
  /// refused as well (401); the auth server's manage middleware
  /// loads the user without checking `enabled` itself.
  fn get_user_id_from_request_authentication(
    &self,
    auth: RequestAuthentication,
    ip: IpAddr,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<String>> {
    Box::pin(async move {
      let user_id = match auth {
        RequestAuthentication::Jwt(jwt) => {
          get_jwt_user_id(&CicadaAuthImpl, &jwt)?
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
        RequestAuthentication::PublicKey(_) => {
          return Err(
            anyhow!("Device keys can't use the auth management api")
              .status_code(StatusCode::FORBIDDEN),
          );
        }
      };
      let user = get_user(&user_id)
        .await
        .map_err(deleted_user_unauthorized)?;
      if !user.enabled {
        return Err(
          anyhow!("Invalid client credentials")
            .status_code(StatusCode::UNAUTHORIZED),
        );
      }
      // The records of this request name the caller (a session
      // is named by the audit layer already).
      audit::set_actor(&user_id);
      Ok(user_id)
    })
  }

  // =========
  // = STATE =
  // =========

  fn jwt_provider(&self) -> &JwtProvider {
    &JWT_PROVIDER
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
  /// [sign_up_user_body]).
  fn sign_up_local_user(
    &self,
    username: String,
    hashed_password: String,
    _no_users_exist: bool,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<String>> {
    Box::pin(async move {
      let created = sign_up_user(
        sign_up_user_body(username, Some(hashed_password), None),
        None,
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
        .map(|user| Box::new(AuthUser(user)) as BoxAuthUser);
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
          .map(|user| Box::new(AuthUser(user)) as BoxAuthUser);
      Ok(user)
    })
  }

  /// See [Self::sign_up_local_user] on `no_users_exist`.
  ///
  /// The groups the provider reports (OIDC group mapping) become
  /// the new user's groups, and a user in one of the provider's
  /// admin groups is created as an enabled admin, whatever
  /// `enable_new_users` says: onboarding admins through the
  /// provider is what the admin groups are for.
  fn sign_up_external_user(
    &self,
    username: String,
    info: ExternalLoginInfo,
    _no_users_exist: bool,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<String>> {
    Box::pin(async move {
      let admin = info.admin == Some(true);
      let groups = info.groups.clone();
      let body =
        sign_up_user_body(username, None, info.avatar_url.clone());
      let created = sign_up_user(
        move |no_users_exist| {
          let body = body(no_users_exist);
          CreateUser {
            enabled: body.enabled || admin,
            admin: Some(no_users_exist || admin),
            groups,
            ..body
          }
        },
        Some(external_login_link(info)),
      )
      .await;
      record_sign_up(&created);
      created
    })
  }

  /// Maps the provider's groups / admin groups onto the user on
  /// every external login, see
  /// [sync_external_user](crate::db::query::user::sync_external_user).
  fn sync_external_user(
    &self,
    user_id: String,
    info: ExternalLoginInfo,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      let synced = sync_external_user(
        user_id.clone(),
        info.provider_id,
        ExternalUserReport {
          groups: info.groups,
          admin: info.admin,
        },
      )
      .await;
      // Only the logins that changed the user leave a record.
      if !matches!(synced, Ok(false)) {
        record(
          LogOperation::Update,
          Some(&user_id),
          user_target(&user_id),
          synced.as_ref().err(),
        );
      }
      synced.map(|_| ())
    })
  }

  fn link_external_login(
    &self,
    user_id: String,
    info: ExternalLoginInfo,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      let target = user_target(&user_id);
      recorded(
        LogOperation::Update,
        Some(&user_id),
        |_| target,
        link_external_login(
          UserId(user_id.clone()),
          external_login_link(info),
        )
        .await
        .map(|_| ()),
      )
    })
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

  /// The `trusted_issuers` of the Core config.
  fn static_trusted_issuers(&self) -> Vec<TrustedIssuer> {
    trusted_issuer::static_issuers()
  }

  fn list_trusted_issuers(
    &self,
  ) -> mogh_auth_server::DynFuture<
    mogh_error::Result<Vec<TrustedIssuer>>,
  > {
    Box::pin(trusted_issuer::list_issuers())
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
        // The empty hash means password login is not set up.
        update_user_fields(
          user_id.clone(),
          UpdateUserFields {
            password: Some(String::new()),
            ..Default::default()
          },
        )
        .await
        .map(|_| ()),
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

  // ============
  // = TOTP 2FA =
  // ============

  fn update_user_stored_totp(
    &self,
    user_id: String,
    totp_secret: String,
    _hashed_recovery_codes: Vec<String>,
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
            totp_secret: Some(totp_secret),
            ..Default::default()
          },
        )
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
        update_user_fields(
          user_id.clone(),
          UpdateUserFields {
            totp_secret: Some(String::new()),
            ..Default::default()
          },
        )
        .await
        .map(|_| ()),
      )
    })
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

  fn server_private_key(&self) -> Option<&RotatableKeyPair> {
    Some(core_keys())
  }

  // ============
  // = API KEYS =
  // ============

  fn get_api_key(
    &self,
    key: String,
    secret: String,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<BoxAuthApiKey>>
  {
    Box::pin(async move {
      find_verify_api_key(key, &secret).await.map(|key| {
        AuthApiKey {
          user_id: key.user.0,
          cidr_whitelist: key.cidr_whitelist,
        }
        .into()
      })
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
    // asked for.
    let expires = expires_at(body.expires);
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

  /// The ownership check in front of the auth surface's own
  /// `DeleteApiKey`: a user may only delete their own keys. An
  /// unknown key is UNAUTHORIZED here, like every other credential
  /// lookup — the caller turns a mismatch into 403 either way.
  fn get_api_key_owner_id(
    &self,
    key: String,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<String>> {
    Box::pin(
      async move { find_api_key(key).await.map(|key| key.user.0) },
    )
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

#[cfg(test)]
mod tests {
  use super::*;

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

  /// 0 is "never expires", a sane millisecond timestamp converts,
  /// and a value chrono cannot represent is refused with 400
  /// rather than quietly becoming a never-expiring credential.
  #[test]
  fn expires_at_refuses_unrepresentable_timestamps() {
    assert_eq!(expires_at(0).unwrap(), None);
    assert_eq!(
      expires_at(1_700_000_000_000).unwrap(),
      Iso8601Timestamp::from_timestamp(1_700_000_000, 0)
    );
    for invalid in [u64::MAX, u64::MAX / 1_000, 1 << 60] {
      let err = expires_at(invalid).unwrap_err();
      assert_eq!(
        err.status,
        axum::http::StatusCode::BAD_REQUEST,
        "{invalid}"
      );
    }
  }
}
