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
  middleware::{check_cidr_whitelist, extract_request_jwt},
};
use mogh_error::{
  AddStatusCode as _, AddStatusCodeError as _,
  anyhow::{Context as _, anyhow},
};
use mogh_rate_limit::WithFailureRateLimit as _;

use crate::{
  auth::{CicadaAuthImpl, api_key::find_verify_api_key},
  db::query,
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
  pub(crate) fn client(client: Client) -> Self {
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
  pub fn is_admin_user(&self) -> bool {
    if let Client::User(user) = self {
      user.admin
    } else {
      false
    }
  }

  /// Whether the client is a user acting as a super admin: enabled,
  /// admin and super admin, the same three flags the last super
  /// admin guard counts. The flag alone is not enough: UpdateUser
  /// can revoke `admin` and leave `super_admin` set, and such a
  /// demoted user is no admin at all. The one spelling of the check
  /// ([Client::super_admin_only] is its gate form); an api key or a
  /// signing key acts as its user.
  pub fn is_super_admin_user(&self) -> bool {
    matches!(
      self,
      Client::User(user)
        if user.enabled && user.admin && user.super_admin
    )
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

  /// Refuses (403) the user of a workload identity rule the
  /// requests which create a credential, for anyone: an onboarding
  /// key or its public key, a recovery key, a device or its public
  /// keys, a user with a password. What a workload may do ends with its rule (disabled,
  /// deleted, its issuer gone), and a credential it minted would
  /// outlive that: an admin rule's leaked CI token must not leave
  /// behind an onboarding key, a device or a user which keeps
  /// reading secrets. The auth server refuses it its whole
  /// management api for the same reason. Other clients pass.
  pub fn can_mint_credentials(&self) -> mogh_error::Result<()> {
    if let Client::User(user) = self
      && user.workload.is_some()
    {
      return Err(
        anyhow!("Workload users can't create credentials")
          .status_code(StatusCode::FORBIDDEN),
      );
    }
    Ok(())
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
    if self.is_super_admin_user() {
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

/// How the request log lines name the client. The names are escaped
/// (`escape_debug`): a device or onboarding key name stored before
/// names refused control characters may hold a line break, which
/// would forge log lines.
impl std::fmt::Display for Client {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Client::User(client) => f.write_fmt(format_args!(
        "USER: {} ({})",
        client.username.escape_debug(),
        client.id.0
      )),
      Client::Device(client) => f.write_fmt(format_args!(
        "DEVICE: {} ({})",
        client.name.escape_debug(),
        client.id.0
      )),
      Client::OnboardingKey(client) => f.write_fmt(format_args!(
        "ONBOARDING KEY: {} ({})",
        client.name.escape_debug(),
        client.id.0
      )),
      Client::RecoveryKey(key, device) => f.write_fmt(format_args!(
        "RECOVERY KEY: {} ({})",
        device.name.escape_debug(),
        key.id.0
      )),
    }
  }
}

/// A user whose credential authenticated, refused because the
/// account is disabled: 403 saying so, and no failed guess at a
/// credential (uncounted by the auth rate limiter), so a disabled
/// account's script polling with its api key doesn't lock its whole
/// ip out, and its log says why.
pub fn user_not_enabled() -> mogh_error::Error {
  anyhow!("User is not enabled")
    .status_code(StatusCode::FORBIDDEN)
    .uncounted()
}

/// A credential which authenticated (a key found, a signature which
/// verified) but is refused: no failed guess, uncounted.
fn refused_authentic() -> mogh_error::Error {
  anyhow!("Invalid client credentials")
    .status_code(StatusCode::UNAUTHORIZED)
    .uncounted()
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
      // A platform token presented for onboarding (`X-API-TYPE:
      // OnboardingKey` with a bearer token in place of a
      // signature): never a session, see onboarding_token.
      // (A header naming no type is ignored on a session's request,
      // as it always was.)
      if client_type_header(headers).ok().flatten()
        == Some(ClientType::OnboardingKey)
      {
        return super::onboarding_token::authenticate(&jwt, ip).await;
      }
      let claims = super::session::claims(&jwt)?;
      let record = query::user::get_user(&claims.sub)
        .await
        .map_err(deleted_user_unauthorized)?;
      // A session the user's sessions ended since it was issued.
      super::session::check(&record, &claims, &jwt)?;
      let user = query::user::authenticated_user(record);
      check_cidr_whitelist(ip, &user.cidr_whitelist)?;
      if !require_user_enabled || user.enabled {
        Ok(Authenticated::client(Client::User(user)))
      } else {
        Err(user_not_enabled())
      }
    }
    RequestAuthentication::ApiKey { key, secret } => {
      let key = find_verify_api_key(key, &secret).await?;
      check_cidr_whitelist(ip, &key.cidr_whitelist)?;
      let user = authenticated_user(&key.user.0).await?;
      check_cidr_whitelist(ip, &user.cidr_whitelist)?;
      if !require_user_enabled || user.enabled {
        Ok(Authenticated {
          client: Client::User(user),
          api_key: Some(ApiKeySession { id: key.id }),
          device_key: None,
        })
      } else {
        Err(user_not_enabled())
      }
    }
    RequestAuthentication::PublicKey(public_key) => {
      // A routing hint, not covered by the signature: which table
      // the verified signer is looked up in. A public key belongs to
      // one credential of any kind (the credential_public_keys
      // registry), so a request relabelled as another type finds
      // nothing (401). None is a user: generic mogh clients sign
      // without the header.
      let client_type =
        client_type_header(headers)?.unwrap_or(ClientType::User);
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
          let user = authenticated_user(&key.user.0).await?;
          check_cidr_whitelist(ip, &user.cidr_whitelist)?;
          if user.workload.is_some() {
            return Err(refused_authentic());
          }
          if require_user_enabled && !user.enabled {
            return Err(user_not_enabled());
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
          // Authentic, so alive, whatever it is answered below: a
          // device refused for its address or an expired key is not
          // gone (see ephemeral_devices). Devices syncing over plain
          // http have no websocket feeding last_seen: this records
          // it (throttled). A disabled device is held, not counted.
          if device.enabled {
            crate::ws::registry::note_device_seen(&device);
          }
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
          ensure_onboarding_key_usable(&onboarding_key)?;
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

/// The user a verified credential belongs to, as the request's
/// [Client::User]: from its row alone
/// ([authenticated_user](query::user::authenticated_user): no
/// external logins), a user gone since a 401 ([deleted_user_unauthorized]).
/// The client type a request names in `X-API-TYPE` (`None` without
/// the header): a routing hint, which table the verified credential
/// is looked up in, see [get_client_from_auth]. 401 for a value
/// which is no type, or Core's own audit actor.
fn client_type_header(
  headers: &HeaderMap,
) -> mogh_error::Result<Option<ClientType>> {
  match headers.get("x-api-type") {
    None => Ok(None),
    Some(value) => value
      .to_str()
      .ok()
      .and_then(|value| value.trim().parse::<ClientType>().ok())
      .filter(|client_type| *client_type != ClientType::System)
      .map(Some)
      .context(
        "X-API-TYPE is invalid: User, Device, OnboardingKey or \
        RecoveryKey",
      )
      .status_code(StatusCode::UNAUTHORIZED),
  }
}

/// Refuses (401) an onboarding key which is disabled or expired, as
/// an unknown one is refused: the state is not disclosed to whoever
/// presents it. Expired at the instant itself, like every
/// credential.
pub fn ensure_onboarding_key_usable(
  onboarding_key: &OnboardingKeyRecord,
) -> mogh_error::Result<()> {
  let expired = onboarding_key
    .expires_at
    .is_some_and(|expires| expires <= chrono::Utc::now());
  if !onboarding_key.enabled || expired {
    return Err(
      anyhow!("Invalid client credentials")
        .status_code(StatusCode::UNAUTHORIZED),
    );
  }
  Ok(())
}

pub async fn authenticated_user(
  user_id: &str,
) -> mogh_error::Result<UserEntity> {
  query::user::get_user(user_id)
    .await
    .map(query::user::authenticated_user)
    .map_err(deleted_user_unauthorized)
}

/// A user lookup made on behalf of an already verified credential
/// (a jwt) finding nothing is an authentication failure, not a
/// missing resource: the deleted user's session cannot stand, and
/// 404 would both confuse clients (which retry a login on 401
/// only) and confirm that the id was once real. It is no guess at a
/// credential though (the jwt verified): uncounted. Every other
/// failure passes through untouched.
pub fn deleted_user_unauthorized(
  e: mogh_error::Error,
) -> mogh_error::Error {
  if e.status == StatusCode::NOT_FOUND {
    refused_authentic()
  } else {
    e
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
/// not taken counts as a failure when it could be a guess
/// (malformed, unknown). One found by its hash is authentic, so its
/// refusal (expired, its api key disabled or expired) is
/// `uncounted`, as the auth server leaves an expired session jwt
/// uncounted.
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
  // An api token stands for its api key: a credential without a
  // login (the write api reads it, see WriteArgs::authenticated_at;
  // the standard path attaches it in the auth server).
  req
    .extensions_mut()
    .insert(mogh_auth_server::middleware::AuthenticatedAt(None));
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
  use cicada_client::entities::{
    typeid::ResourceId as _, user::UserId,
  };

  use super::*;

  fn user_client(
    enabled: bool,
    admin: bool,
    super_admin: bool,
  ) -> Client {
    Client::User(UserEntity {
      id: UserId::from_u128(1),
      username: String::from("predicate-user"),
      avatar: String::new(),
      enabled,
      password: false,
      external_logins: Vec::new(),
      passkey: false,
      totp: false,
      external_skip_2fa: false,
      groups: Vec::new(),
      admin,
      super_admin,
      cidr_whitelist: Vec::new(),
      workload: None,
      created_at: Default::default(),
      updated_at: Default::default(),
    })
  }

  /// A super admin is enabled, admin and super admin at once: the
  /// flag left on a user whose admin flag was revoked (or a disabled
  /// one) passes neither the predicate nor its gate form.
  #[test]
  fn super_admins_hold_every_flag() {
    assert!(user_client(true, true, true).is_super_admin_user());
    assert!(user_client(true, true, true).super_admin_only().is_ok());
    for (enabled, admin, super_admin) in [
      // Demoted: UpdateUser revoked `admin`, left the flag.
      (true, false, true),
      (false, true, true),
      (true, true, false),
      (false, false, false),
    ] {
      let client = user_client(enabled, admin, super_admin);
      assert!(
        !client.is_super_admin_user(),
        "{enabled} {admin} {super_admin}"
      );
      assert_eq!(
        client.super_admin_only().unwrap_err().status,
        StatusCode::FORBIDDEN,
        "{enabled} {admin} {super_admin}"
      );
    }
  }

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
