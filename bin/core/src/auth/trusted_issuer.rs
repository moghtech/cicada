//! Workload identity behind [CicadaAuthImpl](super::CicadaAuthImpl):
//! machines (CI jobs, Kubernetes service accounts, ...) exchange
//! the token their platform issues them for a short lived Cicada
//! token at `POST /auth/token` (RFC 8693), instead of holding an
//! api key. The auth server verifies the token against a trusted
//! issuer and matches it to one of the issuer's rules; Cicada
//! stores the issuers, and keeps one user per rule.
//!
//! Like the login providers, the issuers have two sources, merged
//! by the auth server (static first): the `trusted_issuers` of the
//! Core config (read only over the api), and the `trusted_issuers`
//! table, managed by super admins over the auth api. Nothing about
//! an issuer is secret, so unlike a login provider it is stored as
//! it arrives.
//!
//! The user of a rule ([get_or_create_workload_user]) is an
//! ordinary user to the rest of Cicada: policies grant its groups
//! access, the audit trail names it. What sets it apart is that
//! the rule alone defines it, see
//! [UserWorkload](cicada_client::entities::user::UserWorkload).

use std::time::Duration;

use cicada_client::entities::{
  log::LogTargetKind, trusted_issuer::TrustedIssuerId,
  user::UserRecord,
};
use mogh_auth_client::config::{TrustedIssuer, TrustedIssuerKeys};
use mogh_auth_server::provider::workload::WorkloadIdentity;

use crate::{
  api::audit::AuditTarget,
  auth::load_cache::LoadCache,
  clients::ensure_url_no_userinfo,
  config::core_config,
  db::query::{
    trusted_issuer as query,
    user::{
      WorkloadUser, apply_workload_rules,
      get_or_create_workload_user as get_or_create,
      prune_workload_users,
    },
  },
};

/// The auth server asks for the stored issuers on every
/// (unauthenticated) token exchange.
static CACHE: LoadCache<Vec<TrustedIssuer>> =
  LoadCache::new(Duration::from_secs(30));

/// The trusted issuers of the Core config.
pub fn static_issuers() -> Vec<TrustedIssuer> {
  core_config().trusted_issuers.clone()
}

pub async fn list_issuers() -> mogh_error::Result<Vec<TrustedIssuer>>
{
  CACHE
    .read_or_load(query::list_trusted_issuers, Vec::clone)
    .await
}

/// The audit target of a workload's login through the issuer with
/// the auth id: a stored issuer by its row's id, one from the Core
/// config by name, like
/// [login_provider::audit_target](super::login_provider::audit_target).
pub async fn audit_target(
  issuer_id: &str,
  issuer_name: &str,
) -> Option<AuditTarget> {
  let by_name =
    || AuditTarget::name(LogTargetKind::TrustedIssuer, issuer_name);
  if static_issuers().iter().any(|issuer| issuer.id == issuer_id) {
    return by_name();
  }
  match query::find_trusted_issuer_id(issuer_id).await {
    Ok(Some(id)) => {
      AuditTarget::id(LogTargetKind::TrustedIssuer, &id)
    }
    Ok(None) => by_name(),
    Err(e) => {
      warn!(
        "Failed to look up trusted issuer '{issuer_id}' for the \
        record of a login | {:#}",
        e.error
      );
      by_name()
    }
  }
}

/// Refuses (400) an issuer whose urls carry credentials: the
/// `issuer` (discovery is fetched below it) and a `JwksUri` key
/// set. The auth server refuses them before calling in here; this
/// is the backstop, so Cicada never stores one either way. A
/// `Static` key set is json, not a url.
pub fn ensure_issuer_urls(
  issuer: &TrustedIssuer,
) -> mogh_error::Result<()> {
  ensure_url_no_userinfo("issuer", &issuer.issuer)?;
  if let TrustedIssuerKeys::JwksUri(url) = &issuer.keys {
    ensure_url_no_userinfo("keys", url)?;
  }
  Ok(())
}

/// Refuses a Core config whose `trusted_issuers` carry credentials
/// in a url, like [ensure_issuer_urls] refuses a stored one. Run at
/// startup before the config is logged (the startup log prints the
/// issuers as they are): the error names the issuer and the field,
/// never the url.
pub fn ensure_static_issuer_urls() -> mogh_error::Result<()> {
  for issuer in &core_config().trusted_issuers {
    ensure_issuer_urls(issuer).map_err(|e| {
      e.error.context(format!(
        "Invalid 'trusted_issuers' config: issuer '{}'",
        issuer.id
      ))
    })?;
  }
  Ok(())
}

pub async fn create_issuer(
  issuer: TrustedIssuer,
) -> mogh_error::Result<TrustedIssuerId> {
  ensure_issuer_urls(&issuer)?;
  let created = query::create_trusted_issuer(&issuer).await;
  CACHE.invalidate();
  created
}

/// Replaces the stored issuer. The write takes the users of its
/// rules along: deleted with a removed rule, stripped with a
/// disabled one, see
/// [update_trusted_issuer](query::update_trusted_issuer).
pub async fn update_issuer(
  issuer: TrustedIssuer,
) -> mogh_error::Result<TrustedIssuerId> {
  ensure_issuer_urls(&issuer)?;
  let updated = query::update_trusted_issuer(&issuer).await;
  CACHE.invalidate();
  let (id, deleted) = updated?;
  if deleted > 0 {
    info!(
      "Deleted {deleted} user(s) of rules removed from trusted \
      issuer '{}' ({})",
      issuer.name, issuer.id
    );
  }
  Ok(id)
}

/// Deletes the stored issuer and the users of its rules.
/// Returns the deleted row's id and name (for its record).
pub async fn delete_issuer(
  issuer_id: String,
) -> mogh_error::Result<(TrustedIssuerId, String)> {
  let deleted = query::delete_trusted_issuer(&issuer_id).await;
  CACHE.invalidate();
  let (id, name, deleted) = deleted?;
  if deleted > 0 {
    info!(
      "Deleted {deleted} user(s) of trusted issuer '{issuer_id}'"
    );
  }
  Ok((id, name))
}

/// The user a verified workload acts as (and whether this exchange
/// created it), see
/// [get_or_create_workload_user](crate::db::query::user::get_or_create_workload_user).
pub async fn get_or_create_workload_user(
  identity: WorkloadIdentity,
) -> mogh_error::Result<(UserRecord, bool)> {
  let subject = identity
    .claims
    .get("sub")
    .and_then(|subject| subject.as_str())
    .unwrap_or_default()
    .to_string();
  get_or_create(WorkloadUser {
    issuer_id: identity.issuer_id,
    rule_id: identity.rule_id,
    rule_name: identity.rule_name,
    groups: identity.groups,
    admin: identity.admin,
    subject,
  })
  .await
}

/// Brings the workload users in line with the Core config, whose
/// changes are only seen at startup (stored issuers do this with
/// their own writes): the users of rules taken out of it are
/// deleted, and the ones of the rules still there get the rule's
/// groups and admin flag as they are now, or nothing while the
/// rule is disabled. With a fixed `jwt_secret` the tokens issued
/// before the restart are still valid, and must not keep what the
/// rule no longer grants. Spawned once at Core startup; a failure
/// is logged, and the next exchange applies the rule either way.
pub async fn sync_static_workload_users() {
  for issuer in static_issuers() {
    match apply_workload_rules(
      crate::db::pool(),
      &issuer.id,
      &query::rule_grants(&issuer),
    )
    .await
    {
      Ok(0) => {}
      Ok(changed) => info!(
        "Applied the rules of trusted issuer '{}' ({}) to {changed} \
        user(s)",
        issuer.name, issuer.id
      ),
      Err(e) => warn!(
        "Failed to apply the rules of trusted issuer '{}' ({}) | {:#}",
        issuer.name, issuer.id, e.error
      ),
    }
  }
  let static_rules = static_issuers()
    .into_iter()
    .flat_map(|issuer| {
      issuer
        .rules
        .into_iter()
        .map(move |rule| (issuer.id.clone(), rule.id))
    })
    .collect::<Vec<_>>();
  match prune_workload_users(&static_rules).await {
    Ok(0) => {}
    Ok(pruned) => info!(
      "Deleted {pruned} workload user(s) whose rule no longer exists"
    ),
    Err(e) => {
      warn!("Failed to prune stale workload users | {:#}", e.error)
    }
  }
}
