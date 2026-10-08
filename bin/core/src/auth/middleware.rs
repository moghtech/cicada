use std::net::IpAddr;

use axum::http::{HeaderMap, StatusCode};
use cicada_client::entities::{
  ClientType,
  api_key::ApiKeyId,
  device::{
    DEVICE_ADDRESS_NOT_ALLOWED, DEVICE_DISABLED, DEVICE_KEY_EXPIRED,
    DeviceRecord,
  },
  onboarding_key::OnboardingKeyRecord,
  recovery_key::RecoveryKeyRecord,
  user::UserEntity,
};
use mogh_auth_server::{
  AuthImpl as _, RequestAuthentication,
  middleware::{
    check_cidr_whitelist, extract_request_jwt, get_jwt_user_id,
    verify_api_key_secret_async,
  },
};
use mogh_error::{
  AddStatusCode as _, AddStatusCodeError as _,
  anyhow::{Context as _, anyhow},
};
use mogh_rate_limit::WithFailureRateLimit as _;

use crate::{
  auth::CicadaAuthImpl,
  db::query::{self, api_key::find_api_key},
};

/// The api key behind a key-authenticated request, inserted as a
/// request extension by the auth path so the write api can mint
/// short lived tokens from it
/// ([CreateApiToken](cicada_client::api::write::CreateApiToken)).
/// A request signed with a signing key carries none: signing keys
/// don't mint api tokens.
#[derive(Clone)]
pub struct ApiKeySession {
  pub id: ApiKeyId,
}

/// The key a device request was signed with: one of the device's
/// [public_keys](cicada_client::entities::device::DeviceRecord::public_keys).
/// A websocket session is admitted under one key and stands only
/// while the device still has it;
/// [RetireOtherDevicePublicKeys](cicada_client::api::write::RetireOtherDevicePublicKeys)
/// keeps the key its own request authenticated with and removes
/// the rest.
#[derive(Clone)]
pub struct DeviceSession {
  pub public_key: String,
}

/// What a request's credentials resolved to, see
/// [get_client_from_auth].
pub struct Authenticated {
  pub client: Client,
  /// The api key behind api key credentials.
  pub api_key: Option<ApiKeySession>,
  /// The key a device request was signed with.
  pub device_key: Option<DeviceSession>,
}

impl Authenticated {
  fn client(client: Client) -> Self {
    Self {
      client,
      api_key: None,
      device_key: None,
    }
  }
}

#[derive(Clone)]
pub enum Client {
  /// The user
  User(UserEntity),
  /// The device
  Device(DeviceRecord),
  /// The onboarding key
  OnboardingKey(OnboardingKeyRecord),
  /// A recovery key (unused, unexpired), with the device it
  /// recovers: good for [RecoverDevice] alone.
  ///
  /// [RecoverDevice]: cicada_client::api::write::RecoverDevice
  RecoveryKey(RecoveryKeyRecord, Box<DeviceRecord>),
}

impl Client {
  pub fn sanitize(&mut self) {
    match self {
      // User entity already sanitized
      Client::User(_) => {}
      Client::Device(device_record) => device_record.sanitize(),
      Client::OnboardingKey(onboarding_key_record) => {
        onboarding_key_record.sanitize()
      }
      Client::RecoveryKey(_, device) => device.sanitize(),
    }
  }

  pub fn is_admin_user(&self) -> bool {
    if let Client::User(user) = self {
      user.admin
    } else {
      false
    }
  }

  pub fn not_device(&self) -> mogh_error::Result<()> {
    if matches!(self, Client::Device(_)) {
      Err(
        anyhow!("This method is not for device type clients")
          .status_code(StatusCode::FORBIDDEN),
      )
    } else {
      Ok(())
    }
  }

  pub fn not_onboarding_key(&self) -> mogh_error::Result<()> {
    if matches!(self, Client::OnboardingKey(_)) {
      Err(
        anyhow!("This method is not for onboarding type clients")
          .status_code(StatusCode::FORBIDDEN),
      )
    } else {
      Ok(())
    }
  }

  pub fn not_recovery_key(&self) -> mogh_error::Result<()> {
    if matches!(self, Client::RecoveryKey(..)) {
      Err(
        anyhow!("This method is not for recovery key type clients")
          .status_code(StatusCode::FORBIDDEN),
      )
    } else {
      Ok(())
    }
  }

  /// Only user clients (admin or not): devices, onboarding keys
  /// and recovery keys are refused. Guards the instance-metadata
  /// reads (providers, encryption keys, secret mappings) that
  /// devices have no business enumerating — periphery consumes
  /// rendered content, never provider topology.
  pub fn users_only(&self) -> mogh_error::Result<()> {
    self.not_device()?;
    self.not_onboarding_key()?;
    self.not_recovery_key()
  }

  pub fn into_user(self) -> mogh_error::Result<UserEntity> {
    if let Client::User(user) = self {
      Ok(user)
    } else {
      Err(
        anyhow!("This method is only for user type clients")
          .status_code(StatusCode::FORBIDDEN),
      )
    }
  }

  pub fn as_user(&self) -> mogh_error::Result<&UserEntity> {
    if let Client::User(user) = self {
      Ok(user)
    } else {
      Err(
        anyhow!("This method is only for user type clients")
          .status_code(StatusCode::FORBIDDEN),
      )
    }
  }

  /// When client is user, they must be admin.
  /// Other client types are still allowed.
  pub fn only_admin_users(&self) -> mogh_error::Result<()> {
    if let Client::User(user) = self
      && !user.admin
    {
      Err(
        anyhow!("This method is only for admin users")
          .status_code(StatusCode::FORBIDDEN),
      )
    } else {
      Ok(())
    }
  }

  /// This ONLY allows user admin clients.
  /// Other client types are NOT allowed.
  pub fn admin_only(&self) -> mogh_error::Result<()> {
    if let Client::User(user) = self
      && user.admin
    {
      Ok(())
    } else {
      Err(
        anyhow!("This method is admin-only")
          .status_code(StatusCode::FORBIDDEN),
      )
    }
  }

  /// [Client::admin_only], and the admin must be a super admin.
  /// Login providers and trusted issuers are managed by super
  /// admins only, over the auth api (see `AuthUser::is_admin`): a
  /// provider can mint admins, an issuer hands out tokens. Holds
  /// the providers' and issuers' listings, and the rotation of a
  /// provider's client secret, to that bar (the key it rests under
  /// is the app key's, see `UpdateEncryptionKey`).
  pub fn super_admin_only(&self) -> mogh_error::Result<()> {
    self.admin_only()?;
    if self.as_user()?.super_admin {
      Ok(())
    } else {
      Err(
        anyhow!(
          "Only a super admin can manage login providers and trusted issuers"
        )
        .status_code(StatusCode::FORBIDDEN),
      )
    }
  }
}

impl std::fmt::Display for Client {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Client::User(client) => f.write_fmt(format_args!(
        "USER: {} ({})",
        client.username, client.id.0
      )),
      Client::Device(client) => f.write_fmt(format_args!(
        "DEVICE: {} ({})",
        client.name, client.id.0
      )),
      Client::OnboardingKey(client) => f.write_fmt(format_args!(
        "ONBOARDING KEY: {} ({})",
        client.name, client.id.0
      )),
      Client::RecoveryKey(key, device) => f.write_fmt(format_args!(
        "RECOVERY KEY: {} ({})",
        device.name, key.id.0
      )),
    }
  }
}

/// The [Client] for the request's authentication, plus the
/// [ApiKeySession] when it authenticated with api key credentials
/// and the [DeviceSession] when a device signed it. A request
/// signed with a user's signing key is that user (`X-API-TYPE:
/// User`, or no type).
///
/// `ip` is the client request ip (the `RequestIp` extractor, which
/// believes forwarding headers only from the configured trusted
/// proxies), checked against the `cidr_whitelist` of the api key,
/// the user and the device: a request from outside the whitelist
/// is refused with 403, before the enabled checks. The signing
/// key's whitelist applies like an api key's.
pub async fn get_client_from_auth(
  auth: RequestAuthentication,
  ip: IpAddr,
  require_user_enabled: bool,
  headers: &HeaderMap,
) -> mogh_error::Result<Authenticated> {
  match auth {
    RequestAuthentication::Jwt(jwt) => {
      let user_id = get_jwt_user_id(&CicadaAuthImpl, &jwt)?;
      let user = query::user::get_user_entity(user_id)
        .await
        .map_err(deleted_user_unauthorized)?;
      check_cidr_whitelist(ip, &user.cidr_whitelist)?;
      if !require_user_enabled || user.enabled {
        Ok(Authenticated::client(Client::User(user)))
      } else {
        Err(
          anyhow!("Invalid client credentials")
            .status_code(StatusCode::UNAUTHORIZED),
        )
      }
    }
    RequestAuthentication::ApiKey { key, secret } => {
      let key = find_verify_api_key(key, &secret).await?;
      check_cidr_whitelist(ip, &key.cidr_whitelist)?;
      let user = query::user::get_user_entity(key.user.0).await?;
      check_cidr_whitelist(ip, &user.cidr_whitelist)?;
      if !require_user_enabled || user.enabled {
        Ok(Authenticated {
          client: Client::User(user),
          api_key: Some(ApiKeySession { id: key.id }),
          device_key: None,
        })
      } else {
        Err(
          anyhow!("Invalid client credentials")
            .status_code(StatusCode::UNAUTHORIZED),
        )
      }
    }
    RequestAuthentication::PublicKey(public_key) => {
      // A routing hint, not covered by the signature: which table
      // the verified signer is looked up in. A public key belongs to
      // one credential of any kind (the credential_public_keys
      // registry), so a request relabelled as another type finds
      // nothing (401). None is a user: generic mogh clients sign
      // without the header.
      let client_type = match headers.get("x-api-type") {
        None => ClientType::User,
        Some(value) => value
          .to_str()
          .ok()
          .and_then(|value| value.trim().parse::<ClientType>().ok())
          .filter(|client_type| *client_type != ClientType::System)
          .context(
            "X-API-TYPE is invalid: User, Device, OnboardingKey or \
            RecoveryKey",
          )
          .status_code(StatusCode::UNAUTHORIZED)?,
      };
      match client_type {
        // A user's signing key: checked like an api key (the key's
        // status, its whitelist, the user's whitelist, the user
        // enabled). Workload users hold no signing keys (the auth
        // server refuses them CreateSigningKey): one found anyway is
        // refused too.
        ClientType::User => {
          let key =
            super::signing_key::find_verify_signing_key(&public_key)
              .await?;
          check_cidr_whitelist(ip, &key.cidr_whitelist)?;
          let user = query::user::get_user_entity(key.user.0)
            .await
            .map_err(deleted_user_unauthorized)?;
          check_cidr_whitelist(ip, &user.cidr_whitelist)?;
          if user.workload.is_some()
            || (require_user_enabled && !user.enabled)
          {
            return Err(
              anyhow!("Invalid client credentials")
                .status_code(StatusCode::UNAUTHORIZED),
            );
          }
          Ok(Authenticated {
            client: Client::User(user),
            api_key: None,
            device_key: None,
          })
        }
        // Filtered out above: Core's own audit actor, no client.
        ClientType::System => Err(
          anyhow!("Invalid client credentials")
            .status_code(StatusCode::UNAUTHORIZED),
        ),
        ClientType::Device => {
          // UNAUTHORIZED so a not yet onboarded periphery knows to
          // attempt onboarding rather than treating it as a Core
          // failure.
          let device = query::device::find_device_with_public_key(
            public_key.clone(),
          )
          .await?
          .context("Invalid client credentials")
          .status_code(StatusCode::UNAUTHORIZED)?;
          // FORBIDDEN like the disabled case below: the device is
          // known, re-onboarding cannot help. Said in a text of its
          // own, like the other refusals of a device: its client
          // tells them from the 403 of something it may not read.
          check_cidr_whitelist(ip, &device.cidr_whitelist).map_err(
            |mut e| {
              if e.status == StatusCode::FORBIDDEN {
                e.error = e.error.context(DEVICE_ADDRESS_NOT_ALLOWED);
              }
              e
            },
          )?;
          // FORBIDDEN too, after the disabled check (a disabled
          // device cannot be recovered, so the periphery should not
          // try): the key is known, it just aged out. The periphery
          // matches "public key expired" to try its recovery key.
          let expired = device
            .public_keys
            .iter()
            .find(|key| key.public_key == public_key)
            .and_then(|key| key.expires_at)
            .is_some_and(|expires| expires <= chrono::Utc::now());
          if device.enabled && expired {
            return Err(
              anyhow!(
                "{DEVICE_KEY_EXPIRED}: an admin can create a recovery \
                key for the device"
              )
              .status_code(StatusCode::FORBIDDEN),
            );
          }
          if device.enabled {
            // Devices syncing over plain http have no websocket
            // feeding last_seen: record it here (throttled).
            crate::ws::registry::note_device_seen(&device);
            Ok(Authenticated {
              client: Client::Device(device),
              api_key: None,
              device_key: Some(DeviceSession { public_key }),
            })
          } else {
            // FORBIDDEN, distinct from the 401 above: the device
            // is known, so onboarding (CreateDevice) cannot help —
            // periphery waits instead of looping a doomed
            // re-registration.
            Err(
              anyhow!(DEVICE_DISABLED)
                .status_code(StatusCode::FORBIDDEN),
            )
          }
        }
        ClientType::OnboardingKey => {
          let onboarding_key =
            query::onboarding_key::find_onboarding_key_with_public_key(public_key)
              .await?
              .context("Invalid client credentials")
              .status_code(StatusCode::UNAUTHORIZED)?;

          // FORBIDDEN, like a device outside its whitelist.
          check_cidr_whitelist(ip, &onboarding_key.cidr_whitelist)?;

          if !onboarding_key.enabled {
            return Err(
              anyhow!("Invalid client credentials")
                .status_code(StatusCode::UNAUTHORIZED),
            );
          }

          // Expired at the instant itself, like every credential.
          if let Some(expires) = onboarding_key.expires_at
            && expires <= chrono::Utc::now()
          {
            return Err(
              anyhow!("Invalid client credentials")
                .status_code(StatusCode::UNAUTHORIZED),
            );
          }

          Ok(Authenticated::client(Client::OnboardingKey(
            onboarding_key,
          )))
        }
        ClientType::RecoveryKey => {
          // UNAUTHORIZED for every unusable key (unknown, consumed,
          // expired), like the onboarding keys: the state is not
          // disclosed to whoever presents one.
          let invalid = || {
            anyhow!("Invalid client credentials")
              .status_code(StatusCode::UNAUTHORIZED)
          };
          let key =
            query::recovery_key::find_recovery_key_with_public_key(
              public_key,
            )
            .await?
            .ok_or_else(invalid)?;
          if key.consumed_at.is_some()
            || key
              .expires_at
              .is_some_and(|expires| expires <= chrono::Utc::now())
          {
            return Err(invalid());
          }
          let device = query::device::find_device(&key.device)
            .await?
            .ok_or_else(invalid)?;
          // The request acts as the device: its whitelist applies.
          check_cidr_whitelist(ip, &device.cidr_whitelist)?;
          if !device.enabled {
            return Err(
              anyhow!("Device is disabled")
                .status_code(StatusCode::FORBIDDEN),
            );
          }
          Ok(Authenticated::client(Client::RecoveryKey(
            key,
            Box::new(device),
          )))
        }
      }
    }
  }
}

/// A user lookup made on behalf of an already verified credential
/// (a jwt) finding nothing is an authentication failure, not a
/// missing resource: the deleted user's session cannot stand, and
/// 404 would both confuse clients (which retry a login on 401
/// only) and confirm that the id was once real. Every other
/// failure passes through untouched.
pub fn deleted_user_unauthorized(
  e: mogh_error::Error,
) -> mogh_error::Error {
  if e.status == StatusCode::NOT_FOUND {
    anyhow!("Invalid client credentials")
      .status_code(StatusCode::UNAUTHORIZED)
  } else {
    e
  }
}

/// Api key credential verification shared by request
/// authentication ([get_client_from_auth]) and the Vault
/// compatible API's AppRole login: key existence, the bcrypt
/// secret match, enabled and expiry.
///
/// The bcrypt compare runs on the auth server's bounded bcrypt
/// pool, on its own api key budget ([verify_api_key_secret_async]),
/// so a flood of made up keys queues there instead of stalling the
/// async runtime or the logins, and runs for an unknown key too
/// (against no hash), so the timing doesn't tell whether a key
/// exists. Every refusal is the same `401 Invalid client
/// credentials`.
pub async fn find_verify_api_key(
  key: String,
  secret: &str,
) -> mogh_error::Result<cicada_client::entities::api_key::ApiKeyRecord>
{
  let key = match find_api_key(key).await {
    Ok(key) => Some(key),
    // Not found: still hashed below.
    Err(e) if e.status == StatusCode::UNAUTHORIZED => None,
    Err(e) => return Err(e),
  };
  verify_api_key_secret_async(
    &CicadaAuthImpl,
    secret.to_string(),
    key.as_ref().and_then(|key| key.secret.clone()),
  )
  .await?;
  let key = key
    .context("Invalid client credentials")
    .status_code(StatusCode::UNAUTHORIZED)?;
  super::api_key::verify_status(&key)?;
  Ok(key)
}

/// `401` for a request whose session jwt (the Authorization bearer,
/// which the auth server takes over any other credential) only
/// expired ([session_jwt_expired](super::session_jwt_expired)),
/// answered here rather than by the auth server, which would count
/// it against the auth rate limiter for the ip. A stale tab keeps
/// polling with its expired session: as failures, those would lock
/// the ip out of logging in again. A jwt which doesn't verify
/// (forged, malformed) is left to the auth server, and counts.
pub fn refuse_expired_session(
  headers: &HeaderMap,
) -> mogh_error::Result<()> {
  match extract_request_jwt(headers) {
    Ok(Some(jwt)) if super::session_jwt_expired(&jwt) => Err(
      anyhow!("The session has expired, log in again")
        .status_code(StatusCode::UNAUTHORIZED),
    ),
    _ => Ok(()),
  }
}

/// Whether a request of the `/auth` router, by its path there
/// (without `/auth`), is one of the auth management api's: the only
/// requests there which a session jwt authenticates.
pub fn is_manage_path(path: &str) -> bool {
  path.trim_start_matches('/').split('/').next() == Some("manage")
}

/// [refuse_expired_session] for the routers whose requests the auth
/// server authenticates itself: the `/supporter` router, and the
/// management requests of the `/auth` router (`MANAGE_ONLY`). The
/// request apis check in [authenticate_request_with_tokens].
pub async fn refuse_expired_sessions<const MANAGE_ONLY: bool>(
  req: axum::extract::Request,
  next: axum::middleware::Next,
) -> axum::response::Response {
  use axum::response::IntoResponse as _;
  if MANAGE_ONLY && !is_manage_path(req.uri().path()) {
    return next.run(req).await;
  }
  match refuse_expired_session(req.headers()) {
    Err(e) => e.into_response(),
    Ok(()) => next.run(req).await,
  }
}

/// [mogh_auth_server::middleware::authenticate_request] extended
/// with short lived api token support: a `T_..` token (in
/// `X-API-TOKEN`, or as the Authorization bearer) authenticates
/// from the token store; anything else takes the standard jwt /
/// api key / signature path.
///
/// A token is rate limited like the auth server limits the other
/// credentials: a client the auth rate limiter locked out for its
/// ip is refused (429) before the lookup, and a token presented but
/// not taken (malformed, unknown, expired, refused) counts as a
/// failure. An expired session jwt does not
/// ([refuse_expired_session]).
pub async fn authenticate_request_with_tokens<
  const REQUIRE_USER_ENABLED: bool,
>(
  ip: mogh_auth_server::request_ip::RequestIp,
  uri: axum::extract::OriginalUri,
  mut req: axum::extract::Request,
  next: axum::middleware::Next,
) -> mogh_error::Result<axum::response::Response> {
  let token = match api_token_from_headers(req.headers()) {
    Ok(None) => {
      refuse_expired_session(req.headers())?;
      return mogh_auth_server::middleware::authenticate_request::<
        crate::auth::CicadaAuthImpl,
        REQUIRE_USER_ENABLED,
      >(ip, uri, req, next)
      .await;
    }
    Ok(Some(token)) => Ok(token),
    Err(e) => Err(e),
  };
  let (client, session) = async {
    crate::auth::token::resolve_api_token(
      &token?,
      ip.0,
      REQUIRE_USER_ENABLED,
    )
    .await
  }
  .with_failure_rate_limit_using_ip(
    CicadaAuthImpl.general_rate_limiter(),
    &ip.0,
  )
  .await?;
  req.extensions_mut().insert(client);
  req.extensions_mut().insert(session);
  Ok(next.run(req).await)
}

/// The short lived api token on a request, if it carries one:
/// `X-API-TOKEN`, or an Authorization bearer starting with the
/// `T_` token prefix (which cannot be a jwt).
pub fn api_token_from_headers(
  headers: &HeaderMap,
) -> mogh_error::Result<Option<String>> {
  if let Some(token) = headers.get("x-api-token") {
    let token = token
      .to_str()
      .context("X-API-TOKEN is not valid UTF-8")
      .status_code(StatusCode::UNAUTHORIZED)?
      .trim();
    return Ok(Some(token.to_string()));
  }
  // As the auth server reads the header: the `Bearer` scheme in
  // any case, or none.
  if let Ok(Some(bearer)) = extract_request_jwt(headers)
    && bearer.starts_with(crate::auth::token::TOKEN_PREFIX)
  {
    return Ok(Some(bearer));
  }
  Ok(None)
}

#[cfg(test)]
mod tests {
  use axum::http::HeaderValue;

  use super::*;

  /// A `T_..` api token is recognized in X-API-TOKEN, and as the
  /// Authorization bearer with the scheme in any case (as the auth
  /// server reads it) or none. A jwt bearer is not a token.
  #[test]
  fn api_tokens_are_found_in_either_header() {
    let token = format!("{}abc_T", crate::auth::token::TOKEN_PREFIX);
    let found = |name: &'static str, value: &str| {
      let mut headers = HeaderMap::new();
      headers.insert(name, HeaderValue::from_str(value).unwrap());
      api_token_from_headers(&headers).unwrap()
    };
    for authorization in [
      format!("Bearer {token}"),
      format!("bearer {token}"),
      format!("BEARER\t{token}"),
      token.clone(),
    ] {
      assert_eq!(
        found("authorization", &authorization).as_deref(),
        Some(token.as_str()),
        "{authorization:?}"
      );
    }
    assert_eq!(
      found("x-api-token", &format!(" {token} ")).as_deref(),
      Some(token.as_str())
    );
    assert_eq!(found("authorization", "Bearer eyJ.a.b"), None);
    assert_eq!(
      api_token_from_headers(&HeaderMap::new()).unwrap(),
      None
    );
  }
}
