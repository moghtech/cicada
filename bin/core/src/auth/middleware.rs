use std::net::IpAddr;

use axum::http::{HeaderMap, StatusCode};
use cicada_client::entities::{
  ClientType,
  api_key::ApiKeyId,
  device::{DEVICE_KEY_EXPIRED, DeviceRecord},
  onboarding_key::OnboardingKeyRecord,
  recovery_key::RecoveryKeyRecord,
  user::UserEntity,
};
use mogh_auth_server::{
  RequestAuthentication,
  middleware::{check_cidr_whitelist, get_jwt_user_id},
};
use mogh_error::{
  AddStatusCode as _, AddStatusCodeError as _,
  anyhow::{Context as _, anyhow},
};

use crate::{
  auth::CicadaAuthImpl,
  db::query::{self, api_key::find_api_key},
};

/// The api key behind a key-authenticated request, inserted as a
/// request extension by the auth path so the write api can mint
/// short lived tokens from it ([CreateApiToken]
/// (cicada_client::api::write::CreateApiToken)).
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
/// and the [DeviceSession] when a device signed it.
///
/// `ip` is the client request ip (the `RequestIp` extractor, which
/// believes forwarding headers only from the configured trusted
/// proxies), checked against the `cidr_whitelist` of the api key,
/// the user and the device: a request from outside the whitelist
/// is refused with 403, before the enabled checks.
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
      let client_type = headers
        .get("x-api-type")
        .context(
          "Missing X-API-TYPE: User, Device, OnboardingKey, or RecoveryKey",
        )?
        .to_str()
        .context("X-API-TYPE is not valid UTF-8")?
        .parse::<ClientType>()
        .context("X-API-TYPE is invalid")?;
      match client_type {
        // Signature authentication proves possession of a private
        // key, which is a device / onboarding credential. Users
        // authenticate with a jwt or their api key.
        ClientType::User => Err(
          anyhow!(
            "X-API-TYPE: User is not supported for signature \
             authentication: users authenticate with a jwt or api \
             key credentials"
          )
          .status_code(StatusCode::BAD_REQUEST),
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
          // known, re-onboarding cannot help.
          check_cidr_whitelist(ip, &device.cidr_whitelist)?;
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
              anyhow!("Device is disabled")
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

          if let Some(expires) = onboarding_key.expires_at
            && expires < chrono::Utc::now()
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
/// compatible API's AppRole login: key existence, enabled,
/// expiry, and the bcrypt secret match.
pub async fn find_verify_api_key(
  key: String,
  secret: &str,
) -> mogh_error::Result<cicada_client::entities::api_key::ApiKeyRecord>
{
  let key = find_api_key(key).await?;
  super::api_key::verify(&key, secret)?;
  Ok(key)
}

/// [mogh_auth_server::middleware::authenticate_request] extended
/// with short lived api token support: a `T_..` token (in
/// `X-API-TOKEN`, or as the Authorization bearer) authenticates
/// from the token store; anything else takes the standard jwt /
/// api key / signature path.
pub async fn authenticate_request_with_tokens<
  const REQUIRE_USER_ENABLED: bool,
>(
  ip: mogh_auth_server::request_ip::RequestIp,
  uri: axum::extract::OriginalUri,
  mut req: axum::extract::Request,
  next: axum::middleware::Next,
) -> mogh_error::Result<axum::response::Response> {
  let Some(token) = api_token_from_headers(req.headers())? else {
    return mogh_auth_server::middleware::authenticate_request::<
      crate::auth::CicadaAuthImpl,
      REQUIRE_USER_ENABLED,
    >(ip, uri, req, next)
    .await;
  };
  let (client, session) = crate::auth::token::resolve_api_token(
    &token,
    ip.0,
    REQUIRE_USER_ENABLED,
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
      .context("X-API-TOKEN is not valid UTF-8")?
      .trim();
    return Ok(Some(token.to_string()));
  }
  if let Some(authorization) = headers.get("authorization")
    && let Ok(bearer) = authorization.to_str()
  {
    let bearer =
      bearer.strip_prefix("Bearer ").unwrap_or(bearer).trim();
    if bearer.starts_with(crate::auth::token::TOKEN_PREFIX) {
      return Ok(Some(bearer.to_string()));
    }
  }
  Ok(None)
}
