//! Onboarding with a platform token: `X-API-TYPE: OnboardingKey`
//! with a bearer token (`Authorization: Bearer`) in place of a
//! request signed with an onboarding key pair. The token, a
//! Kubernetes pod's service account token or a CI job's, is
//! verified by the trusted issuers the way a token exchange
//! verifies one, among the rules an enabled onboarding key is bound
//! to (`issuer_id` / `rule_id`), and the request is that key's: a
//! [Client::OnboardingKey], which creates the device with the key's
//! groups, whitelist and lifetimes and may do nothing else. The
//! device's own key, generated on the device, is what it
//! authenticates with from then on: the token proves who asks,
//! once, and never has to be distributed.

use std::net::IpAddr;

use mogh_auth_server::{
  api::token::verify_workload_token, middleware::check_cidr_whitelist,
};
use mogh_error::{
  AddStatusCode as _, AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use tracing::info;

use super::{
  CicadaAuthImpl,
  middleware::{Authenticated, Client, ensure_onboarding_key_usable},
};
use crate::db::query;

/// The longest subject repeated in the log line.
const MAX_SUBJECT_LOG_CHARS: usize = 128;

/// The onboarding key the token presents, see the module docs. A
/// token no bound rule accepts is refused as the exchange refuses
/// one (400, 503 for an issuer whose keys could not be loaded),
/// counted against the token exchange failure rate limit of the ip;
/// a key disabled, expired or presented from outside its whitelist
/// as a key pair's request would be (401 / 403).
pub async fn authenticate(
  token: &str,
  ip: IpAddr,
) -> mogh_error::Result<Authenticated> {
  let bound = query::onboarding_key::list_bound_rules().await?;
  if bound.is_empty() {
    return Err(
      anyhow!("No onboarding key is bound to a trusted issuer rule")
        .context("Invalid client credentials")
        .status_code(StatusCode::UNAUTHORIZED),
    );
  }
  let verified = verify_workload_token(
    &CicadaAuthImpl,
    ip,
    token,
    |issuer, rule| {
      bound.iter().any(|(issuer_id, rule_id)| {
        *issuer_id == issuer.id && *rule_id == rule.id
      })
    },
  )
  .await
  .map_err(|mut e| {
    e.error = e.error.context("Onboarding token refused");
    // Counted once: the exchange limiter inside
    // `verify_workload_token` took this refusal already (same
    // limiter, same ip by default), and the authentication
    // middleware around this function counts every non-uncounted
    // 4xx again — which would burn 2 of the budget's attempts per
    // try and under-report the "attempts remaining" note.
    e.uncounted()
  })?;
  // Bound when listed above: gone or rebound since is a refusal.
  let key = query::onboarding_key::find_onboarding_key_for_rule(
    &verified.issuer.id,
    &verified.rule.id,
  )
  .await?
  .context("Invalid client credentials")
  .status_code(StatusCode::UNAUTHORIZED)?;
  // FORBIDDEN, like a device outside its whitelist.
  check_cidr_whitelist(ip, &key.cidr_whitelist)?;
  ensure_onboarding_key_usable(&key)?;
  let subject = verified
    .claims
    .get("sub")
    .and_then(|sub| sub.as_str())
    .unwrap_or_default()
    .chars()
    .take(MAX_SUBJECT_LOG_CHARS)
    .collect::<String>();
  // Escaped: the subject is the token's to choose, and stored names
  // are logged escaped too (see middleware).
  info!(
    onboarding_key = %key.name.escape_debug(),
    issuer = %verified.issuer.name.escape_debug(),
    rule = %verified.rule.name.escape_debug(),
    subject = %subject.escape_debug(),
    "Onboarding token accepted"
  );
  Ok(Authenticated::client(Client::OnboardingKey(key)))
}
