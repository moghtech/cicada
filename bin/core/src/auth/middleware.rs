use std::net::IpAddr;

use axum::http::{HeaderMap, StatusCode};
use cicada_client::entities::{
  ClientType,
  api_key::ApiKeyId,
  capability::Capability,
  device::{
    DEVICE_ADDRESS_NOT_ALLOWED, DEVICE_DISABLED, DEVICE_KEY_EXPIRED,
    DevicePublicKey, DeviceRecord,
  },
  onboarding_key::OnboardingKeyRecord,
  recovery_key::RecoveryKeyRecord,
  signing_key::SigningKeyId,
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
  auth::{
    CicadaAuthImpl,
    api_key::{api_key_client, find_verify_api_key},
    post_quantum::Enrolled,
  },
  db::query,
  permission::Access,
};

/// The key of a user that authenticated a request: an api key, or
/// a signing key that signed the request. The auth path adds it to
/// the request as an extension. The write API makes short lived
/// tokens from it
/// ([CreateApiToken](cicada_client::api::write::CreateApiToken)).
/// A token also keeps the key that made it
/// ([TokenSession](super::token::TokenSession)).
#[derive(Debug, Clone)]
pub enum KeySession {
  /// An api key (`X-API-KEY` / `X-API-SECRET`).
  ApiKey(ApiKeyId),
  /// A signing key of the user.
  SigningKey(SigningKeyId),
}

impl KeySession {
  /// The key as a target of an audit log record.
  pub fn audit_target(&self) -> Option<crate::audit::AuditTarget> {
    use cicada_client::entities::log::LogTargetKind;
    match self {
      KeySession::ApiKey(id) => {
        crate::audit::AuditTarget::id(LogTargetKind::ApiKey, id)
      }
      KeySession::SigningKey(id) => {
        crate::audit::AuditTarget::id(LogTargetKind::SigningKey, id)
      }
    }
  }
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
  /// The fingerprint of the ML-DSA-65 key the request was signed
  /// with too, `None` for one signed with the Ed25519 key alone. A
  /// websocket session stands only while the key's own fingerprint
  /// still takes it (`post_quantum::session_still_valid`).
  pub post_quantum: Option<String>,
}

/// What a request's credentials resolved to, see
/// [get_client_from_auth].
pub struct Authenticated {
  pub client: Client,
  /// The key of a user that authenticated the request: an api key
  /// or a signing key.
  pub key: Option<KeySession>,
  /// The key a device request was signed with.
  pub device_key: Option<DeviceSession>,
}

impl Authenticated {
  pub(crate) fn client(client: Client) -> Self {
    Self {
      client,
      key: None,
      device_key: None,
    }
  }
}

/// The capabilities whose every use mints a credential, so a
/// workload user is refused them whatever its grants
/// ([Client::can_mint_credentials]): a device's public keys and its
/// recovery keys (`device:credential`), and an onboarding key's
/// create. Of `device:create` the public keys, of
/// `onboarding_key:update` a new public key or rule, and of
/// `user:create` a password, are refused it too, the rest of those
/// writes left open: a device created without a key is no
/// credential. ExplainAccess decides by this list
/// (`AccessDenial::WorkloadCredential`).
pub const MINTS_CREDENTIALS: &[Capability] = &[
  Capability::DeviceCredential,
  Capability::OnboardingKeyCreate,
];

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
  /// Whether the client is a user acting as an admin, which is
  /// enabled and admin, the flags the last admin guard counts.
  /// The one spelling of the check ([Client::admin_only] is its
  /// gate form); an api key or a signing key acts as its user.
  pub fn is_admin_user(&self) -> bool {
    matches!(self, Client::User(user) if user.enabled && user.admin)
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
  /// key or its public key, a recovery key, a device's public keys
  /// (at its create too), a user with a password
  /// ([MINTS_CREDENTIALS] lists the capabilities refused whole).
  /// What a workload may do ends with its rule (disabled, deleted,
  /// its issuer gone), and a credential it minted would outlive
  /// that: an admin rule's leaked CI token must not leave behind an
  /// onboarding key, a device key or a user which keeps reading
  /// secrets. A device it creates without a key reads nothing: its
  /// first key is a recovery key's to give, which this refuses. The
  /// auth server refuses it its whole management api for the same
  /// reason. Other clients pass.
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

  /// The request-level gate of a request needing `capability`:
  /// FORBIDDEN unless the client holds it on something (see
  /// [Access::require]). Which resources it reaches is the
  /// handler's check. Admins hold every capability without a policy
  /// query.
  pub async fn require(
    &self,
    capability: Capability,
  ) -> mogh_error::Result<()> {
    Access::of(self).await?.require(capability)
  }

  /// An admin alone: login providers and trusted issuers
  /// are managed by admins only, over the auth api (see
  /// `AuthUser::is_admin`): a provider signs users up, an issuer
  /// hands out tokens. Holds the providers' and issuers' listings,
  /// and the rotation of a provider's client secret, to that bar
  /// (the key it rests under is the app key's, see
  /// `UpdateEncryptionKey`).
  pub fn admin_only(&self) -> mogh_error::Result<()> {
    if self.is_admin_user() {
      Ok(())
    } else {
      Err(
        anyhow!(
          "Only an admin can manage login providers and trusted issuers"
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
/// [KeySession] when an api key or a signing key of a user
/// authenticated it, and the [DeviceSession] when a device signed
/// it. A request signed with a user's signing key is that user
/// (`X-API-TYPE: User`, or no type).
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
      api_key_client(key, ip, require_user_enabled).await
    }
    RequestAuthentication::PublicKey(signed_by) => {
      let public_key = signed_by.public_key.clone();
      // A routing hint, not covered by the signature: which table
      // the verified signer is looked up in. A public key belongs to
      // one credential of any kind (the credential_public_keys
      // registry), so a request relabelled as another type finds
      // nothing (401). None is a user: generic mogh clients sign
      // without the header.
      let client_type =
        client_type_header(headers)?.unwrap_or(ClientType::User);
      match client_type {
        // A user's signing key: its post-quantum key, then checked
        // like an api key (the key's status, its whitelist, the
        // user's whitelist, the user enabled). Workload users hold no
        // signing keys (the auth server refuses them
        // CreateSigningKey): one found anyway is refused too.
        ClientType::User => {
          let (key, pin) =
            super::signing_key::find_verify_signing_key(
              &signed_by, ip,
            )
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
          // A disabled user's request is answered where the route
          // takes one (`/user`), and enrolls nothing.
          if user.enabled {
            pin
              .enroll(Enrolled::SigningKey(&key, &user.username))
              .await?;
          }
          Ok(Authenticated {
            client: Client::User(user),
            key: Some(KeySession::SigningKey(key.id)),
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
          let key = signing_device_key(&device, &public_key)?;
          // The key's post-quantum key, before anything else is said
          // of the device (see post_quantum).
          let pin = super::post_quantum::check(
            ClientType::Device,
            &device.id.0,
            key.post_quantum.as_deref(),
            &signed_by,
            ip,
          )?;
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
          let expired = key
            .expires_at
            .is_some_and(|expires| expires <= chrono::Utc::now());
          if device.enabled && expired {
            // The signature verified: an aged-out key is no guess
            // (uncounted), and a fleet of them behind one egress
            // ip must not burn the ip's budget.
            return Err(
              anyhow!(
                "{DEVICE_KEY_EXPIRED}: create a recovery key for the \
                device"
              )
              .status_code(StatusCode::FORBIDDEN)
              .uncounted(),
            );
          }
          if device.enabled {
            pin.enroll(Enrolled::Device(&device)).await?;
            Ok(Authenticated {
              client: Client::Device(device),
              key: None,
              device_key: Some(DeviceSession {
                public_key,
                post_quantum: signed_by.post_quantum,
              }),
            })
          } else {
            // FORBIDDEN, distinct from the 401 above: the device
            // is known, so onboarding (CreateDevice) cannot help —
            // periphery waits instead of looping a doomed
            // re-registration. Uncounted, like a disabled user: the
            // signature verified, and disabled devices behind one
            // egress ip must not lock the healthy ones out.
            Err(
              anyhow!(DEVICE_DISABLED)
                .status_code(StatusCode::FORBIDDEN)
                .uncounted(),
            )
          }
        }
        ClientType::OnboardingKey => {
          let onboarding_key =
            query::onboarding_key::find_onboarding_key_with_public_key(public_key)
              .await?
              .context("Invalid client credentials")
              .status_code(StatusCode::UNAUTHORIZED)?;
          // Its post-quantum key first (see post_quantum).
          let pin = super::post_quantum::check(
            ClientType::OnboardingKey,
            &onboarding_key.id.0,
            onboarding_key.post_quantum.as_deref(),
            &signed_by,
            ip,
          )?;

          // FORBIDDEN, like a device outside its whitelist.
          check_cidr_whitelist(ip, &onboarding_key.cidr_whitelist)?;
          ensure_onboarding_key_usable(&onboarding_key)?;
          pin
            .enroll(Enrolled::OnboardingKey(&onboarding_key))
            .await?;
          Ok(Authenticated::client(Client::OnboardingKey(
            onboarding_key,
          )))
        }
        ClientType::RecoveryKey => {
          // UNAUTHORIZED for every unusable key (unknown, consumed,
          // expired), like the onboarding keys: the state is not
          // disclosed to whoever presents one. Only the unknown key
          // counts as a guess: past the lookup the signature
          // verified for the stored key, and an authentic one
          // consumed or aged out is no guess (uncounted).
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
          // Its post-quantum key first (see post_quantum): a request
          // whose signature doesn't count learns nothing of the
          // key's state. Core made the key with its fingerprint, so
          // the request enrolls nothing.
          super::post_quantum::check_enrolled(
            ClientType::RecoveryKey,
            &key.device.0,
            &key.post_quantum,
            &signed_by,
            ip,
          )?;
          if key.consumed_at.is_some()
            || key
              .expires_at
              .is_some_and(|expires| expires <= chrono::Utc::now())
          {
            return Err(invalid().uncounted());
          }
          let device = query::device::find_device(&key.device)
            .await?
            .ok_or_else(|| invalid().uncounted())?;
          // The request acts as the device: its whitelist applies,
          // refused in the device's own texts, which its client
          // tells a refusal of the device by.
          check_cidr_whitelist(ip, &device.cidr_whitelist).map_err(
            |mut e| {
              if e.status == StatusCode::FORBIDDEN {
                e.error = e.error.context(DEVICE_ADDRESS_NOT_ALLOWED);
              }
              e
            },
          )?;
          if !device.enabled {
            return Err(
              anyhow!(DEVICE_DISABLED)
                .status_code(StatusCode::FORBIDDEN)
                .uncounted(),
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

/// The key of `device` which signed the request (`public_key`, the
/// one the device was found by), for its fingerprint and its expiry.
/// A server error (500, logged) should the device's key list not
/// hold it: read as a key which is neither enrolled nor expired, the
/// request would pass both checks.
fn signing_device_key<'a>(
  device: &'a DeviceRecord,
  public_key: &str,
) -> mogh_error::Result<&'a DevicePublicKey> {
  let key = device
    .public_keys
    .iter()
    .find(|key| key.public_key == public_key);
  if key.is_none() {
    error!(
      "Device {} ({}) was found by public key {public_key}, which \
      its key list does not hold",
      device.name.escape_debug(),
      device.id.0
    );
  }
  key
    .context("Failed to read the device key which signed the request")
    .status_code(StatusCode::INTERNAL_SERVER_ERROR)
}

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
/// credential. Uncounted: the caller runs it only once the key
/// authenticated (its signature verified, or its token matched a
/// bound rule), and an authentic credential is no guess.
pub fn ensure_onboarding_key_usable(
  onboarding_key: &OnboardingKeyRecord,
) -> mogh_error::Result<()> {
  let expired = onboarding_key
    .expires_at
    .is_some_and(|expires| expires <= chrono::Utc::now());
  if !onboarding_key.enabled || expired {
    return Err(
      anyhow!("Invalid client credentials")
        .status_code(StatusCode::UNAUTHORIZED)
        .uncounted(),
    );
  }
  Ok(())
}

/// The user a verified credential belongs to, as the request's
/// [Client::User]: from its row alone
/// ([authenticated_user](query::user::authenticated_user): no
/// external logins), a user gone since a 401 ([deleted_user_unauthorized]).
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
  // An api token stands for its key (an api key or a signing key):
  // a credential without a login (the write api reads it, see
  // WriteArgs::authenticated_at; the standard path attaches it in
  // the auth server).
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

/// Moves the short lived api token of `X-API-TOKEN` to the bearer of
/// `Authorization`, for the APIs that the auth server authenticates
/// (`/auth/manage` and `/supporter`). The auth server reads only
/// `Authorization`. As a result, a token in `X-API-TOKEN` operates
/// there the same as on the request APIs
/// ([authenticate_request_with_tokens]). There too, `X-API-TOKEN`
/// goes before `Authorization`. A client can then send a token next
/// to the `Authorization: Basic` header of a proxy.
///
/// A value without the token prefix (`T_`) gets 401. The auth rate
/// limiter counts it, the same as on the request APIs.
pub async fn api_token_as_bearer(
  ip: mogh_auth_server::request_ip::RequestIp,
  mut req: axum::extract::Request,
  next: axum::middleware::Next,
) -> mogh_error::Result<axum::response::Response> {
  if req.headers().contains_key("x-api-token") {
    // Read before the future: it holds no borrow of the request
    // (whose body is not Sync).
    let token = api_token_from_headers(req.headers());
    let bearer = async move {
      let token = token?.unwrap_or_default();
      if !token.starts_with(crate::auth::token::TOKEN_PREFIX) {
        return Err(
          anyhow!("Invalid client credentials")
            .status_code(StatusCode::UNAUTHORIZED),
        );
      }
      axum::http::HeaderValue::from_str(&format!("Bearer {token}"))
        .context("X-API-TOKEN is not a valid header value")
        .status_code(StatusCode::UNAUTHORIZED)
    }
    .with_failure_rate_limit_using_ip(
      CicadaAuthImpl.general_rate_limiter(),
      &ip.0,
    )
    .await?;
    req
      .headers_mut()
      .insert(axum::http::header::AUTHORIZATION, bearer);
  }
  Ok(next.run(req).await)
}

#[cfg(test)]
mod tests {
  use axum::http::HeaderValue;
  use cicada_client::entities::{
    device::DeviceId, typeid::ResourceId as _, user::UserId,
  };

  use super::*;

  fn user_client(enabled: bool, admin: bool) -> Client {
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
      cidr_whitelist: Vec::new(),
      workload: None,
      created_at: Default::default(),
      updated_at: Default::default(),
    })
  }

  /// An admin is enabled and admin at once: the flag left on a
  /// disabled user passes neither the predicate nor its gate form.
  #[test]
  fn admins_are_enabled_admins() {
    assert!(user_client(true, true).is_admin_user());
    assert!(user_client(true, true).admin_only().is_ok());
    for (enabled, admin) in
      [(false, true), (true, false), (false, false)]
    {
      let client = user_client(enabled, admin);
      assert!(!client.is_admin_user(), "{enabled} {admin}");
      assert_eq!(
        client.admin_only().unwrap_err().status,
        StatusCode::FORBIDDEN,
        "{enabled} {admin}"
      );
    }
  }

  /// The key which signed a device's request is read from the
  /// device's key list. Should the list not hold it, the request
  /// fails (500) instead of passing as the request of a key which is
  /// neither enrolled nor expired.
  #[test]
  fn a_device_key_missing_from_its_list_is_a_server_error() {
    let now = chrono::Utc::now();
    let device = DeviceRecord {
      id: DeviceId::from_u128(1),
      name: String::from("key-list-device"),
      public_keys: vec![DevicePublicKey {
        public_key: String::from("listed"),
        post_quantum: Some(String::from("fingerprint")),
        created_at: now,
        expires_at: Some(now),
      }],
      enabled: true,
      groups: Vec::new(),
      connected: false,
      periphery_version: None,
      agent: None,
      mounts: Vec::new(),
      last_seen_at: None,
      cidr_whitelist: Vec::new(),
      created_at: now,
      updated_at: now,
      key_max_age_secs: 0,
      delete_after_disconnect_secs: 0,
    };
    let key = signing_device_key(&device, "listed").unwrap();
    assert_eq!(key.post_quantum.as_deref(), Some("fingerprint"));
    assert_eq!(key.expires_at, Some(now));
    let missing = signing_device_key(&device, "missing").unwrap_err();
    assert_eq!(missing.status, StatusCode::INTERNAL_SERVER_ERROR);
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
