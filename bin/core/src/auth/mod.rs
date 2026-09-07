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
  AuthImpl,
  api_key::{AuthApiKey, BoxAuthApiKey},
  provider::{
    jwt::JwtProvider, oidc::SubjectIdentifier,
    passkey::PasskeyProvider,
  },
  rand::random_string,
  user::{AuthUserImpl, BoxAuthUser},
};
use mogh_pki::RotatableKeyPair;
use mogh_rate_limit::RateLimiter;

use crate::{
  auth::middleware::{find_verify_api_key, get_client_from_auth},
  config::{core_config, core_keys},
  db::query::{
    api_key::{
      CreateApiKeyQuery, create_api_key, delete_api_key_with_key,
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
pub fn normalize_cidr_whitelist(
  cidr_whitelist: Vec<String>,
) -> mogh_error::Result<Vec<String>> {
  let cidr_whitelist = cidr_whitelist
    .into_iter()
    .map(|entry| entry.trim().to_string())
    .collect::<Vec<_>>();
  CicadaAuthImpl.validate_cidr_whitelist(&cidr_whitelist)?;
  Ok(cidr_whitelist)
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
      Ok(Box::new(AuthUser(get_user(&user_id).await?)) as BoxAuthUser)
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
      let (mut client, api_key) = get_client_from_auth(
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
      Ok(req)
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

  fn sign_up_local_user(
    &self,
    username: String,
    hashed_password: String,
    no_users_exist: bool,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<String>> {
    Box::pin(async move {
      create_user(CreateUser {
        username,
        password: Some(hashed_password),
        avatar: None,
        enabled: no_users_exist || core_config().enable_new_users,
        admin: Some(no_users_exist),
        super_admin: Some(no_users_exist),
        groups: None,
        cidr_whitelist: None,
      })
      .await
      .map(|user| user.id.0)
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

  fn sign_up_oidc_user(
    &self,
    username: String,
    subject: SubjectIdentifier,
    no_users_exist: bool,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<String>> {
    Box::pin(async move {
      sign_up_external_user(
        CreateUser {
          username,
          password: None,
          avatar: None,
          enabled: no_users_exist || core_config().enable_new_users,
          admin: Some(no_users_exist),
          super_admin: Some(no_users_exist),
          groups: None,
          cidr_whitelist: None,
        },
        ExternalLoginKind::Oidc,
        subject.into(),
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

  fn sign_up_github_user(
    &self,
    username: String,
    github_id: String,
    avatar: String,
    no_users_exist: bool,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<String>> {
    Box::pin(async move {
      sign_up_external_user(
        CreateUser {
          username,
          password: None,
          avatar: Some(avatar),
          enabled: no_users_exist || core_config().enable_new_users,
          admin: Some(no_users_exist),
          super_admin: Some(no_users_exist),
          groups: None,
          cidr_whitelist: None,
        },
        ExternalLoginKind::Github,
        github_id,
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

  fn sign_up_google_user(
    &self,
    username: String,
    google_id: String,
    avatar: String,
    no_users_exist: bool,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<String>> {
    Box::pin(async move {
      sign_up_external_user(
        CreateUser {
          username,
          password: None,
          avatar: Some(avatar),
          enabled: no_users_exist || core_config().enable_new_users,
          admin: Some(no_users_exist),
          super_admin: Some(no_users_exist),
          groups: None,
          cidr_whitelist: None,
        },
        ExternalLoginKind::Google,
        google_id,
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
    let expires = if body.expires == 0 {
      None
    } else {
      Iso8601Timestamp::from_timestamp(body.expires as i64 / 1_000, 0)
    };
    Box::pin(async move {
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
  /// ips allowed), and any invalid entry refuses the whole list
  /// with 400.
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
    for invalid in [
      "",
      "  ",
      "nope",
      "10.0.0.0/33",
      "1.2.3",
      "10.0.0.0/8 10.0.0.0/8",
    ] {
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
