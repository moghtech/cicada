//! The Vault JWT auth method (`auth/jwt/login`): a token issued
//! by an external login provider or a trusted issuer (workload
//! identity) logs in the way it does on Vault itself, so
//! `vault login -method=jwt`, `hashicorp/vault-action` with
//! `method: jwt` and Vault Agent's `jwt` auto-auth work unchanged
//! against Cicada, with the platform token of a CI job or a
//! Kubernetes service account and no stored credential.
//!
//! The login is the RFC 8693 exchange of the auth server's
//! `POST /auth/token` (which verifies the token against the
//! providers / issuers, and rate limits failures by ip), and the
//! `client_token` it returns is the Cicada jwt the exchange
//! issues: the same one the auth api hands a user, accepted as
//! `X-Vault-Token` like the api tokens. The token is not renewable
//! and cannot be revoked: it lives for the rule's (or the app's)
//! ttl, and a workload exchanges its next platform token when it
//! needs a new one.

use axum::{http::StatusCode, response::Response};
use mogh_auth_client::api::token::TokenExchangeRequest;
use mogh_auth_server::{
  api::token::{
    ExchangedLogin, RoleNotFound, TokenExchangeOptions,
    exchange_token, token_exchange_error,
  },
  request_ip::RequestIp,
};
use serde::Deserialize;
use serde_json::json;

use crate::{
  auth::{CicadaAuthImpl, audit},
  db::query::user::get_user_entity,
};

use super::{VaultError, respond_auth};

#[derive(Deserialize)]
struct LoginBody {
  jwt: String,
  /// The role to log in with, like Vault's: the workload identity
  /// rule (by name or id) the token has to match, or for a user's
  /// token the login provider (by name or id) it comes from.
  /// Optional, unlike on Vault, since the rules and providers are
  /// matched from the token: given, that rule alone is evaluated.
  #[serde(default)]
  role: Option<String>,
}

pub(super) async fn login(
  RequestIp(ip): RequestIp,
  // Bytes, not Json: Vault clients do not send a json content
  // type header.
  body: axum::body::Bytes,
) -> Result<Response, VaultError> {
  let LoginBody { jwt, role } = serde_json::from_slice(&body)
    .map_err(|_| {
      VaultError::bad_request("unable to parse request body")
    })?;
  if jwt.is_empty() {
    return Err(VaultError::bad_request("missing jwt"));
  }
  let role = role
    .map(|role| role.trim().to_string())
    .filter(|role| !role.is_empty());

  // The auth server's exchange, run as the request of its surface
  // it stands for, so the hooks it reaches (the rule's user
  // created, a user's groups synced) record to the audit trail.
  let exchanged = audit::scoped(
    ip,
    "TokenExchange",
    None,
    exchange_token(
      &CicadaAuthImpl,
      ip,
      TokenExchangeRequest {
        subject_token_type:
          mogh_auth_client::api::token::TOKEN_TYPE_JWT.to_string(),
        ..TokenExchangeRequest::id_token(jwt)
      },
      TokenExchangeOptions { role },
    ),
  )
  .await
  .map_err(vault_error)?;

  let user = get_user_entity(exchanged.user_id).await?;
  let role_name = match &exchanged.login {
    ExchangedLogin::Provider { provider_name, .. } => provider_name,
    ExchangedLogin::Workload { rule_name, .. } => rule_name,
  };
  let policies = if user.admin {
    vec!["default", "admin"]
  } else {
    vec!["default"]
  };
  Ok(respond_auth(json!({
    "client_token": exchanged.response.access_token,
    "accessor": "",
    "policies": policies,
    "token_policies": policies,
    "identity_policies": [],
    "metadata": { "role": role_name, "username": user.username },
    "lease_duration": exchanged.response.expires_in,
    "renewable": false,
    "entity_id": user.id.0,
    "token_type": "service",
    "orphan": true,
    "num_uses": 0,
  })))
}

/// The exchange's OAuth error in Vault's terms.
fn vault_error(e: mogh_error::Error) -> VaultError {
  // Vault's wording: the role the caller named is not one the
  // token qualifies for.
  if let Some(RoleNotFound { role }) = e.error.downcast_ref() {
    return VaultError::bad_request(format!(
      "role \"{role}\" could not be found"
    ));
  }
  let (status, error) = token_exchange_error(&e);
  let description = error.error_description.unwrap_or_default();
  match status {
    // The rate limiter's refusal is not a verdict on the token:
    // the client backs off instead of treating it as invalid.
    StatusCode::TOO_MANY_REQUESTS => VaultError::new(
      status,
      "too many failed authentication attempts",
    ),
    StatusCode::SERVICE_UNAVAILABLE => VaultError::new(
      status,
      format!("error validating token: {description}"),
    ),
    // The OAuth error codes describe the token the caller sent.
    status if status.is_client_error() => {
      VaultError::bad_request(format!(
        "error validating token: {}",
        if description.is_empty() {
          error.error
        } else {
          description
        }
      ))
    }
    // Already logged by the auth server, and not for the caller.
    _ => VaultError::new(
      StatusCode::INTERNAL_SERVER_ERROR,
      "token exchange failed",
    ),
  }
}
