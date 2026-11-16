//! The Vault JWT auth method (`auth/jwt/login`): a token issued
//! by an external login provider or a trusted issuer (workload
//! identity) logs in the way it does on Vault itself, so
//! `vault login -method=jwt`, `hashicorp/vault-action` with
//! `method: jwt` and Vault Agent's `jwt` auto-auth work unchanged
//! against Cicada, with the platform token of a CI job or a
//! Kubernetes service account and no stored credential.
//!
//! The same handler serves `auth/kubernetes/login`, Vault's
//! Kubernetes auth method, which its clients (External Secrets
//! Operator's `kubernetes` auth, Vault Agent's and the Vault CSI
//! provider's `kubernetes` auto-auth) post a pod's service account
//! token to as `{jwt, role}`, the body of the JWT login. The token
//! is verified by the trusted issuer of the cluster: by its keys
//! (discovery or static keys), or by the cluster's TokenReview API
//! for a token review issuer, exactly as `POST /auth/token`
//! verifies it. The Cicada token the login returns lives for the
//! rule's ttl, however the pod fares, so the projected token and
//! the rule's ttl should stay short. `role` names the issuer's
//! rule, as it names a role on Vault.
//!
//! The login is the RFC 8693 exchange of the auth server's
//! `POST /auth/token` (which verifies the token against the
//! providers / issuers, and rate limits failures by ip), and the
//! `client_token` it returns is the Cicada jwt the exchange
//! issues: the same one the auth api hands a user, accepted as
//! `X-Vault-Token` like the api tokens. The token is not renewable
//! and cannot be revoked: it lives for the rule's (or the app's)
//! ttl, and a workload exchanges its next platform token when it
//! needs a new one. That is a `batch` token in Vault's terms, which
//! the login's envelope and `lookup-self` report it as, so clients
//! that revoke their token after use (External Secrets Operator)
//! leave it alone instead of failing the revocation.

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

use crate::{auth::CicadaAuthImpl, db::query::user::get_user};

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

/// The login's `jwt` and `role` (trimmed, a blank one as none).
fn parse_login(
  body: &[u8],
) -> Result<(String, Option<String>), VaultError> {
  let LoginBody { jwt, role } = serde_json::from_slice(body)
    .map_err(|_| {
      VaultError::bad_request("unable to parse request body")
    })?;
  if jwt.is_empty() {
    return Err(VaultError::bad_request("missing jwt"));
  }
  let role = role
    .map(|role| role.trim().to_string())
    .filter(|role| !role.is_empty());
  Ok((jwt, role))
}

pub(super) async fn login(
  RequestIp(ip): RequestIp,
  headers: axum::http::HeaderMap,
  // Bytes, not Json: Vault clients do not send a json content
  // type header.
  body: axum::body::Bytes,
) -> Result<Response, VaultError> {
  // Before anything is parsed or counted (see
  // refuse_cross_site_login): the exchange below counts a refused
  // token on the limiter of every request.
  super::refuse_cross_site_login(&headers)?;
  let (jwt, role) = parse_login(&body)?;

  // The auth server's exchange, run as the request of its surface
  // it stands for, so the hooks it reaches (the rule's user
  // created, a user's groups synced) record to the audit trail.
  let exchanged = mogh_auth_server::scope_request_context(
    mogh_auth_server::RequestContext::new(ip, "VaultJwtLogin", None),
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

  let user = get_user(&exchanged.user_id).await?;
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
    "token_type": "batch",
    "orphan": true,
    "num_uses": 0,
  })))
}

/// The exchange's OAuth error in Vault's terms.
fn vault_error(e: mogh_error::Error) -> VaultError {
  // Vault's wording: the role the caller named is not one the
  // token qualifies for. The exchange's failure rate limiter keeps
  // the refusal underneath its note, so its type is still found.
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

#[cfg(test)]
pub(super) mod tests {
  use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
  };

  use axum::body::Bytes;
  use data_encoding::BASE64URL_NOPAD;
  use mogh_auth_client::config::{
    TrustedIssuer, TrustedIssuerKeys, WorkloadClaim, WorkloadRule,
  };
  use mogh_error::anyhow::anyhow;
  use rustls::{
    SignatureScheme, crypto::aws_lc_rs::sign::any_eddsa_type,
    pki_types::PrivatePkcs8KeyDer, sign::SigningKey,
  };
  use serde_json::Value;

  use super::*;
  use crate::{
    api::vault::{VaultSession, client_for_request},
    auth::trusted_issuer as ti,
  };

  fn error(status: StatusCode, message: &str) -> mogh_error::Error {
    mogh_error::Error {
      status,
      headers: None,
      error: anyhow!(message.to_string()),
    }
  }

  fn vault(e: mogh_error::Error) -> (StatusCode, Vec<String>) {
    let e = vault_error(e);
    (e.status, e.errors)
  }

  /// The exchange's refusals in Vault's words and statuses: the
  /// rate limiter's 429 and an unreachable issuer's 503 pass
  /// through (the client backs off / retries instead of dropping a
  /// valid token), the token's rejection is a 400, and an internal
  /// failure never reaches the caller.
  #[test]
  fn exchange_errors_map_to_vault_errors() {
    assert_eq!(
      vault(mogh_error::Error {
        status: StatusCode::BAD_REQUEST,
        headers: None,
        error: mogh_error::anyhow::Error::new(RoleNotFound {
          role: String::from("ci"),
        })
        .context("No login provider or workload rule 'ci'"),
      }),
      (
        StatusCode::BAD_REQUEST,
        vec![String::from(r#"role "ci" could not be found"#)]
      )
    );
    assert_eq!(
      vault(error(
        StatusCode::TOO_MANY_REQUESTS,
        "Too many attempts"
      )),
      (
        StatusCode::TOO_MANY_REQUESTS,
        vec![String::from("too many failed authentication attempts")]
      )
    );
    assert_eq!(
      vault(error(
        StatusCode::SERVICE_UNAVAILABLE,
        "Trusted issuer 'CI' is not available"
      )),
      (
        StatusCode::SERVICE_UNAVAILABLE,
        vec![String::from(
          "error validating token: Trusted issuer 'CI' is not available"
        )]
      )
    );
    for status in [StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN] {
      assert_eq!(
        vault(error(status, "User is disabled")),
        (
          StatusCode::BAD_REQUEST,
          vec![String::from(
            "error validating token: User is disabled"
          )]
        ),
        "{status}"
      );
    }
    assert_eq!(
      vault(error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "connection to db at 10.0.0.5 refused"
      )),
      (
        StatusCode::INTERNAL_SERVER_ERROR,
        vec![String::from("token exchange failed")]
      )
    );
  }

  /// A refusal the exchange's failure rate limiter counted keeps
  /// its type underneath the limiter's note: the named role's
  /// refusal is still Vault's `role could not be found`, and any
  /// other rejection reads once, with the attempts remaining.
  #[tokio::test]
  async fn rate_limited_exchange_errors_keep_their_type() {
    use mogh_rate_limit::{RateLimiter, WithFailureRateLimit as _};
    let limiter =
      RateLimiter::new(false, 5, std::time::Duration::from_secs(60));
    let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
    let refused = |error: mogh_error::anyhow::Error| async move {
      Result::<(), _>::Err(mogh_error::Error {
        status: StatusCode::BAD_REQUEST,
        headers: None,
        error,
      })
    };
    let e = refused(
      mogh_error::anyhow::Error::new(RoleNotFound {
        role: String::from("ci"),
      })
      .context("No login provider or workload rule 'ci'"),
    )
    .with_failure_rate_limit_using_ip(&limiter, &ip)
    .await
    .unwrap_err();
    assert_eq!(
      vault(e),
      (
        StatusCode::BAD_REQUEST,
        vec![String::from(r#"role "ci" could not be found"#)]
      )
    );
    let e = refused(anyhow!("Token is expired"))
      .with_failure_rate_limit_using_ip(&limiter, &ip)
      .await
      .unwrap_err();
    assert_eq!(
      crate::audit::error_text(&e.error),
      "Token is expired | You have 3 attempts remaining"
    );
    let (status, errors) = vault(e);
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
      errors[0].starts_with("error validating token: "),
      "{errors:?}"
    );
  }

  #[test]
  fn login_bodies_parse() {
    let parse = |body: &str| {
      parse_login(body.as_bytes()).map_err(|e| (e.status, e.errors))
    };
    let bad = |message: &str| {
      Err((StatusCode::BAD_REQUEST, vec![String::from(message)]))
    };
    assert_eq!(
      parse("not json"),
      bad("unable to parse request body")
    );
    assert_eq!(
      parse(r#"{"role": "r"}"#),
      bad("unable to parse request body")
    );
    assert_eq!(parse(r#"{"jwt": ""}"#), bad("missing jwt"));
    assert_eq!(
      parse(r#"{"jwt": "x"}"#),
      Ok((String::from("x"), None))
    );
    // A blank role is no role; a given one is trimmed.
    assert_eq!(
      parse(r#"{"jwt": "x", "role": "  "}"#),
      Ok((String::from("x"), None))
    );
    assert_eq!(
      parse(r#"{"jwt": "x", "role": " r "}"#),
      Ok((String::from("x"), Some(String::from("r"))))
    );
  }

  const ISSUER: &str = "https://vault-suite.example.com";
  const AUDIENCE: &str = "https://cicada.example.com";
  const KID: &str = "vault-suite";

  /// An Ed25519 key signing test tokens (EdDSA, which trusted
  /// issuers accept like the other asymmetric algorithms), from a
  /// fixed seed.
  struct TokenSigner {
    key: Arc<dyn SigningKey>,
    public: Vec<u8>,
  }

  impl TokenSigner {
    fn new(seed: u8) -> TokenSigner {
      // PKCS#8 v1 of an Ed25519 private key: the fixed header,
      // then the 32 byte seed.
      let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b,
        0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
      ];
      der.extend_from_slice(&[seed; 32]);
      let key =
        any_eddsa_type(&PrivatePkcs8KeyDer::from(der)).unwrap();
      // The raw public key ends the SubjectPublicKeyInfo.
      let spki = key.public_key().unwrap();
      let public = spki.as_ref()[spki.as_ref().len() - 32..].to_vec();
      TokenSigner { key, public }
    }

    /// The key set publishing the key, as json.
    fn jwks(&self) -> String {
      serde_json::json!({ "keys": [{
        "kty": "OKP",
        "crv": "Ed25519",
        "use": "sig",
        "alg": "EdDSA",
        "kid": KID,
        "x": BASE64URL_NOPAD.encode(&self.public),
      }]})
      .to_string()
    }

    /// A token of [ISSUER] for [AUDIENCE], fresh, with the given
    /// `repository_id` claim (what the rules match).
    fn token(&self, issuer: &str, repository_id: &str) -> String {
      let now = chrono::Utc::now().timestamp();
      let encode = |value: Value| {
        BASE64URL_NOPAD.encode(value.to_string().as_bytes())
      };
      let input = format!(
        "{}.{}",
        encode(json!({ "alg": "EdDSA", "typ": "JWT", "kid": KID })),
        encode(json!({
          "iss": issuer,
          "sub": "repo:org/app:ref:refs/heads/main",
          "aud": AUDIENCE,
          "iat": now,
          "exp": now + 300,
          "repository_id": repository_id,
        })),
      );
      let signature = self
        .key
        .choose_scheme(&[SignatureScheme::ED25519])
        .unwrap()
        .sign(input.as_bytes())
        .unwrap();
      format!("{input}.{}", BASE64URL_NOPAD.encode(&signature))
    }
  }

  fn rule(id: &str, name: &str, repository_id: &str) -> WorkloadRule {
    WorkloadRule {
      id: String::from(id),
      name: String::from(name),
      enabled: true,
      claims: vec![WorkloadClaim {
        claim: String::from("repository_id"),
        pattern: String::from(repository_id),
      }],
      groups: vec![String::from("vault-suite")],
      admin: false,
      token_ttl_secs: 600,
    }
  }

  /// `auth/jwt/login` end to end against a stored trusted issuer
  /// with a static key set: a token matching a rule logs in as the
  /// rule's user (Vault's auth envelope, `policies` naming `default`
  /// alone as a workload user is never an admin, not renewable),
  /// and its `client_token` is accepted as `X-Vault-Token`. A named
  /// role must be one the issuer has; a token the issuer did not
  /// sign, or of an issuer nothing trusts, is a 400; failures are
  /// rate limited per ip.
  /// Called from the Vault auth suite (db-backed).
  pub(in crate::api::vault) async fn jwt_login_suite() {
    const JWT_IP: IpAddr =
      IpAddr::V4(Ipv4Addr::new(198, 51, 100, 21));
    let signer = TokenSigner::new(7);
    let issuer = TrustedIssuer {
      id: String::from("vaultSuiteIssuer"),
      name: String::from("Vault Suite CI"),
      enabled: true,
      issuer: String::from(ISSUER),
      keys: TrustedIssuerKeys::Static(signer.jwks()),
      audiences: vec![String::from(AUDIENCE)],
      max_token_age_secs: 300,
      rules: vec![
        rule("vaultSuiteDeploy", "Vault Deploy", "1234"),
        rule("vaultSuiteOps000", "Vault Ops", "9999"),
      ],
    };
    ti::create_issuer(issuer.clone()).await.unwrap();

    let login_body = |jwt: &str, role: Option<&str>| {
      Bytes::from(json!({ "jwt": jwt, "role": role }).to_string())
    };
    let login_as = |ip: IpAddr, body: Bytes| {
      login(RequestIp(ip), axum::http::HeaderMap::new(), body)
    };
    let auth = |response: Response| async move {
      let body = axum::body::to_bytes(response.into_body(), 1 << 16)
        .await
        .unwrap();
      serde_json::from_slice::<Value>(&body).unwrap()["auth"].clone()
    };
    let refused = |result: Result<Response, VaultError>| match result
    {
      Ok(response) => {
        panic!("expected a refusal, got {}", response.status())
      }
      Err(e) => (e.status, e.errors),
    };

    // The rules are matched from the token, or the named one alone.
    for role in [None, Some("Vault Deploy"), Some("vaultSuiteDeploy")]
    {
      let Ok(response) = login_as(
        JWT_IP,
        login_body(&signer.token(ISSUER, "1234"), role),
      )
      .await
      else {
        panic!("jwt login as {role:?}");
      };
      let auth = auth(response).await;
      assert_eq!(auth["policies"], json!(["default"]));
      assert_eq!(auth["renewable"], false);
      // A batch token: the clients that revoke their token after
      // use leave it alone.
      assert_eq!(auth["token_type"], "batch");
      assert_eq!(auth["metadata"]["role"], "Vault Deploy");
      assert_eq!(
        auth["metadata"]["username"],
        "workload-vault-deploy"
      );
      let lease = auth["lease_duration"].as_i64().unwrap();
      assert!((1..=600).contains(&lease), "{lease}");
      let mut headers = axum::http::HeaderMap::new();
      headers.insert(
        "x-vault-token",
        auth["client_token"].as_str().unwrap().parse().unwrap(),
      );
      let (client, session) =
        client_for_request(&headers, JWT_IP).await.unwrap();
      assert_eq!(
        client.as_user().unwrap().username,
        "workload-vault-deploy"
      );
      assert!(matches!(session, VaultSession::Jwt { .. }));
    }
    let Ok(response) = login_as(
      JWT_IP,
      login_body(&signer.token(ISSUER, "9999"), None),
    )
    .await
    else {
      panic!("jwt login as the ops rule");
    };
    let ops = auth(response).await;
    assert_eq!(ops["metadata"]["role"], "Vault Ops");
    assert_eq!(ops["policies"], json!(["default"]));

    // A role the issuer does not have: Vault's wording.
    assert_eq!(
      refused(
        login_as(
          JWT_IP,
          login_body(&signer.token(ISSUER, "1234"), Some("nope"))
        )
        .await
      ),
      (
        StatusCode::BAD_REQUEST,
        vec![String::from(r#"role "nope" could not be found"#)]
      )
    );
    // Signed by another key, or of an untrusted issuer.
    for jwt in [
      TokenSigner::new(8).token(ISSUER, "1234"),
      signer.token("https://elsewhere.example.com", "1234"),
    ] {
      let (status, errors) =
        refused(login_as(JWT_IP, login_body(&jwt, None)).await);
      assert_eq!(status, StatusCode::BAD_REQUEST);
      assert!(
        errors[0].starts_with("error validating token: "),
        "{errors:?}"
      );
    }
    assert_eq!(
      refused(login_as(JWT_IP, login_body("", None)).await),
      (StatusCode::BAD_REQUEST, vec![String::from("missing jwt")])
    );
    // Past the attempts, the rate limiter's 429 (backing off), even
    // for a valid token.
    let config = crate::config::core_config();
    if !config.auth_rate_limit_disabled {
      const JWT_GUESSER: IpAddr =
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 22));
      let forged = TokenSigner::new(8).token(ISSUER, "1234");
      for attempt in 0..config.auth_rate_limit_max_attempts {
        assert_eq!(
          refused(
            login_as(JWT_GUESSER, login_body(&forged, None)).await
          )
          .0,
          StatusCode::BAD_REQUEST,
          "attempt {attempt}"
        );
      }
      assert_eq!(
        refused(
          login_as(
            JWT_GUESSER,
            login_body(&signer.token(ISSUER, "1234"), None)
          )
          .await
        ),
        (
          StatusCode::TOO_MANY_REQUESTS,
          vec![String::from(
            "too many failed authentication attempts"
          )]
        )
      );
    }

    // The issuer takes its rules' users with it.
    ti::delete_issuer(issuer.id).await.unwrap();
  }
}
