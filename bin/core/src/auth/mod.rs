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
    external_login::ExternalLoginKind,
    user::{UserId, UserRecord},
  },
};
use mogh_auth_client::{
  api::login::LoginProvider,
  config::{NamedOauthConfig, OidcConfig},
  passkey::Passkey,
};
// use cicada_client::entities::user::u
use mogh_auth_server::{
  AuthImpl, RequestAuthentication,
  api_key::{AuthApiKey, BoxAuthApiKey},
  middleware::get_jwt_user_id,
  provider::{
    jwt::JwtProvider, oidc::SubjectIdentifier,
    passkey::PasskeyProvider,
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
pub mod middleware;
pub mod token;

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

pub struct AuthUser(UserRecord);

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
/// surface, shared by all four sign up flows (local, OIDC, GitHub,
/// Google). The very first user of an instance is created enabled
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

pub struct CicadaAuthImpl;

impl AuthImpl for CicadaAuthImpl {
  fn new() -> Self {
    Self
  }

  fn app_name(&self) -> &'static str {
    "Cicada"
  }

  fn host(&self) -> &str {
    static AUTH_HOST: LazyLock<String> =
      LazyLock::new(|| format!("{}/auth", core_config().host));
    &AUTH_HOST
  }

  fn post_link_redirect(&self) -> &str {
    static POST_LINK_REDIRECT: LazyLock<String> =
      LazyLock::new(|| format!("{}/profile", core_config().host));
    &POST_LINK_REDIRECT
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

  /// This authenticates the `/auth/manage` profile surface only
  /// (the request apis come through
  /// [Self::handle_request_authentication], where api keys, device
  /// keys and onboarding keys are all valid credentials).
  ///
  /// Managing a profile — password, 2FA enrollment, minting and
  /// deleting api keys — is for interactive sessions, so only a
  /// jwt is accepted here: a leaked api key must not be able to
  /// unenroll 2FA or mint replacement credentials (403). A
  /// disabled user's still valid jwt is refused as well (401);
  /// the auth server's manage middleware loads the user without
  /// checking `enabled` itself.
  fn get_user_id_from_request_authentication(
    &self,
    auth: RequestAuthentication,
    _ip: IpAddr,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<String>> {
    let jwt = match auth {
      RequestAuthentication::Jwt(jwt) => jwt,
      RequestAuthentication::ApiKey { .. }
      | RequestAuthentication::PublicKey(_) => {
        return Box::pin(async {
          Err(
            anyhow!(
              "This method is only for login session (jwt) clients"
            )
            .status_code(StatusCode::FORBIDDEN),
          )
        });
      }
    };
    Box::pin(async move {
      let user_id = get_jwt_user_id(&CicadaAuthImpl, &jwt)?;
      // The user's own cidr whitelist is checked by the caller
      // (mogh_auth_server's get_user_from_request_authentication)
      // once it has loaded the user.
      let user = get_user(&user_id)
        .await
        .map_err(deleted_user_unauthorized)?;
      if !user.enabled {
        return Err(
          anyhow!("Invalid client credentials")
            .status_code(StatusCode::UNAUTHORIZED),
        );
      }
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
      sign_up_user(
        sign_up_user_body(username, Some(hashed_password), None),
        None,
      )
      .await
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
    Box::pin(async {
      update_user_fields(
        user_id,
        UpdateUserFields {
          name: Some(username),
          ..Default::default()
        },
      )
      .await
      .map(|_| ())
    })
  }

  fn update_user_password(
    &self,
    user_id: String,
    password: String,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async {
      update_user_fields(
        user_id,
        UpdateUserFields {
          password: Some(password),
          ..Default::default()
        },
      )
      .await
      .map(|_| ())
    })
  }

  // =============
  // = OIDC AUTH =
  // =============

  fn oidc_config(&self) -> Option<&OidcConfig> {
    Some(&core_config().oidc)
  }

  fn find_user_with_oidc_subject(
    &self,
    subject: SubjectIdentifier,
  ) -> mogh_auth_server::DynFuture<
    mogh_error::Result<Option<BoxAuthUser>>,
  > {
    Box::pin(async move {
      let user = find_user_with_external_login(
        ExternalLoginKind::Oidc,
        subject.into(),
      )
      .await?
      .map(|user| Box::new(AuthUser(user)) as BoxAuthUser);
      Ok(user)
    })
  }

  /// See [Self::sign_up_local_user] on `no_users_exist`.
  fn sign_up_oidc_user(
    &self,
    username: String,
    subject: SubjectIdentifier,
    _no_users_exist: bool,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<String>> {
    Box::pin(async move {
      sign_up_user(
        sign_up_user_body(username, None, None),
        Some((ExternalLoginKind::Oidc, subject.into())),
      )
      .await
    })
  }

  fn link_oidc_login(
    &self,
    user_id: String,
    subject: SubjectIdentifier,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      link_external_login(
        UserId(user_id),
        ExternalLoginKind::Oidc,
        subject.into(),
      )
      .await
      .map(|_| ())
    })
  }

  // ===============
  // = GITHUB AUTH =
  // ===============

  fn github_config(&self) -> Option<&NamedOauthConfig> {
    Some(&core_config().github_oauth)
  }

  fn find_user_with_github_id(
    &self,
    github_id: String,
  ) -> mogh_auth_server::DynFuture<
    mogh_error::Result<Option<BoxAuthUser>>,
  > {
    Box::pin(async move {
      let user = find_user_with_external_login(
        ExternalLoginKind::Github,
        github_id,
      )
      .await?
      .map(|user| Box::new(AuthUser(user)) as BoxAuthUser);
      Ok(user)
    })
  }

  fn link_github_login(
    &self,
    user_id: String,
    github_id: String,
    _avatar_url: String,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      link_external_login(
        UserId(user_id),
        ExternalLoginKind::Github,
        github_id,
      )
      .await
      .map(|_| ())
    })
  }

  /// See [Self::sign_up_local_user] on `no_users_exist`.
  fn sign_up_github_user(
    &self,
    username: String,
    github_id: String,
    avatar: String,
    _no_users_exist: bool,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<String>> {
    Box::pin(async move {
      sign_up_user(
        sign_up_user_body(username, None, Some(avatar)),
        Some((ExternalLoginKind::Github, github_id)),
      )
      .await
    })
  }

  // ===============
  // = GOOGLE AUTH =
  // ===============

  fn google_config(&self) -> Option<&NamedOauthConfig> {
    Some(&core_config().google_oauth)
  }

  fn find_user_with_google_id(
    &self,
    google_id: String,
  ) -> mogh_auth_server::DynFuture<
    mogh_error::Result<Option<BoxAuthUser>>,
  > {
    Box::pin(async move {
      let user = find_user_with_external_login(
        ExternalLoginKind::Google,
        google_id,
      )
      .await?
      .map(|user| Box::new(AuthUser(user)) as BoxAuthUser);
      Ok(user)
    })
  }

  fn link_google_login(
    &self,
    user_id: String,
    google_id: String,
    _avatar_url: String,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      link_external_login(
        UserId(user_id),
        ExternalLoginKind::Google,
        google_id,
      )
      .await
      .map(|_| ())
    })
  }

  /// See [Self::sign_up_local_user] on `no_users_exist`.
  fn sign_up_google_user(
    &self,
    username: String,
    google_id: String,
    avatar: String,
    _no_users_exist: bool,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<String>> {
    Box::pin(async move {
      sign_up_user(
        sign_up_user_body(username, None, Some(avatar)),
        Some((ExternalLoginKind::Google, google_id)),
      )
      .await
    })
  }

  // ==========
  // = UNLINK =
  // ==========

  fn unlink_login(
    &self,
    user_id: String,
    provider: LoginProvider,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      let kind = match provider {
        LoginProvider::Local => {
          // Handle password updates using field updater
          let update = UpdateUserFields {
            password: Some(String::new()),
            ..Default::default()
          };
          return update_user_fields(user_id, update)
            .await
            .map(|_| ());
        }
        LoginProvider::Oidc => ExternalLoginKind::Oidc,
        LoginProvider::Github => ExternalLoginKind::Github,
        LoginProvider::Google => ExternalLoginKind::Google,
      };
      unlink_external_login(user_id, kind).await?;
      Ok(())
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
    Box::pin(async {
      update_user_passkey(user_id, passkey).await.map(|_| ())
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
    Box::pin(async {
      update_user_fields(
        user_id,
        UpdateUserFields {
          totp_secret: Some(totp_secret),
          ..Default::default()
        },
      )
      .await
      .map(|_| ())
    })
  }

  fn remove_user_stored_totp(
    &self,
    user_id: String,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async {
      update_user_fields(
        user_id,
        UpdateUserFields {
          totp_secret: Some(String::new()),
          ..Default::default()
        },
      )
      .await
      .map(|_| ())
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
      update_user_fields(
        user_id,
        UpdateUserFields {
          external_skip_2fa: Some(external_skip_2fa),
          ..Default::default()
        },
      )
      .await
      .map(|_| ())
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
      create_api_key(CreateApiKeyQuery {
        user: UserId(user_id),
        name: body.name,
        key,
        secret: hashed_secret,
        enabled: true,
        expires_at: expires,
        // Already trimmed + validated by the auth server.
        cidr_whitelist: body.cidr_whitelist,
      })
      .await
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
    Box::pin(
      async move { delete_api_key_with_key(key).await.map(|_| ()) },
    )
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
