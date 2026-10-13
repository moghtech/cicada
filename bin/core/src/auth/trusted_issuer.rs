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
//! ordinary user to the rest of Cicada: its groups grant it access
//! (their policies, and implied access), the audit trail names it. What sets it apart is that
//! the rule alone defines it, see
//! [UserWorkload](cicada_client::entities::user::UserWorkload).

use std::time::Duration;

use cicada_client::entities::{
  log::{LogOperation, LogTargetKind},
  trusted_issuer::TrustedIssuerId,
};
use mogh_auth_client::config::{TrustedIssuer, TrustedIssuerKeys};
use mogh_auth_server::provider::workload::{
  LiveIssuer, WorkloadAccess, WorkloadIdentity,
  sync_all_workload_users, validate_trusted_issuer,
};
use mogh_cache::LoadCache;
use mogh_error::{
  AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};

use crate::{
  audit::AuditTarget,
  auth::audit,
  clients::ensure_url_no_userinfo,
  config::core_config,
  db::{
    query::{
      trusted_issuer as query,
      user::{
        WorkloadRuleGrant, WorkloadSync, WorkloadUser,
        WorkloadUserChange,
        get_or_create_workload_user as get_or_create,
        prune_workload_users,
      },
    },
    records::UserRecord,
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

/// Refuses (400, naming what is missing) a trusted issuer rule
/// which is not among the issuers in force, the Core config's and
/// the stored ones as the auth server lists them: what an
/// onboarding key is bound to. A disabled issuer or rule counts: the
/// binding stands, the rule simply takes no token meanwhile.
pub async fn ensure_rule(
  issuer_id: &str,
  rule_id: &str,
) -> mogh_error::Result<()> {
  let issuers =
    mogh_auth_server::provider::workload::list_trusted_issuers(
      &super::CicadaAuthImpl,
    )
    .await?;
  let Some(issuer) = issuers
    .iter()
    .find(|resolved| resolved.issuer.id == issuer_id)
  else {
    return Err(
      anyhow!("No trusted issuer has the id {issuer_id:?}")
        .status_code(StatusCode::BAD_REQUEST),
    );
  };
  if !issuer.issuer.rules.iter().any(|rule| rule.id == rule_id) {
    return Err(
      anyhow!(
        "The trusted issuer {issuer_id:?} has no rule with the id {rule_id:?}"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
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

/// Refuses (Core does not start) a Core config whose
/// `trusted_issuers` the auth api would refuse: a url carrying
/// credentials ([ensure_issuer_urls]), and everything the auth
/// server's [validate_trusted_issuer] checks (no audience, a rule
/// matching only `iss` / `aud` / times, or every subject, too many
/// rules ...). The auth server itself skips such a static issuer
/// (it would accept everybody's tokens): refused here, the operator
/// learns it from the start failing rather than from a log line,
/// as Core fails closed on its other config. Run at startup before
/// the config is logged (the startup log prints the issuers as they
/// are): the error names the issuer and the field, never the url.
pub fn ensure_static_issuers() -> mogh_error::Result<()> {
  validate_static_issuers(&core_config().trusted_issuers)
}

fn validate_static_issuers(
  issuers: &[TrustedIssuer],
) -> mogh_error::Result<()> {
  for issuer in issuers {
    let invalid = || {
      format!(
        "Invalid 'trusted_issuers' config: issuer '{}'",
        issuer.id
      )
    };
    ensure_issuer_urls(issuer)
      .map_err(|e| e.error.context(invalid()))?;
    validate_trusted_issuer(issuer).context(invalid())?;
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
/// rules along, in its transaction: deleted with a removed rule,
/// disabled with a disabled one, see
/// [update_trusted_issuer](query::update_trusted_issuer). Each user
/// it disabled, enabled again or deleted is a record of the save
/// ([record_workload_sync]). The auth server then calls
/// [sync_workload_users] (under the same in-process issuer lock),
/// which finds them in line already.
pub async fn update_issuer(
  issuer: TrustedIssuer,
) -> mogh_error::Result<TrustedIssuerId> {
  ensure_issuer_urls(&issuer)?;
  let updated = query::update_trusted_issuer(&issuer).await;
  CACHE.invalidate();
  let (id, sync) = updated?;
  record_workload_sync(&sync);
  log_workload_sync(
    &format!("'{}' ({})", issuer.name, issuer.id),
    &sync,
  );
  Ok(id)
}

/// Deletes the stored issuer and the users of its rules, each a
/// record of the delete. Returns the deleted row's id and name (for
/// its record).
pub async fn delete_issuer(
  issuer_id: String,
) -> mogh_error::Result<(TrustedIssuerId, String)> {
  let deleted = query::delete_trusted_issuer(&issuer_id).await;
  CACHE.invalidate();
  let (id, name, deleted) = deleted?;
  if !deleted.is_empty() {
    info!(
      "Deleted {} user(s) of trusted issuer '{issuer_id}'",
      deleted.len()
    );
  }
  audit::record_targets(LogOperation::Delete, user_targets(&deleted));
  Ok((id, name))
}

/// The users as records' targets, named as they were (a deleted
/// one is gone by the time its record is written).
fn user_targets(users: &[WorkloadUserChange]) -> Vec<AuditTarget> {
  users
    .iter()
    .filter_map(|user| {
      AuditTarget::id(LogTargetKind::User, &user.id)
        .map(|target| target.named(&user.username))
    })
    .collect()
}

/// One record per workload user a sync disabled or enabled again
/// (`Update`) or deleted (`Delete`), for the request (the issuer's
/// save, by its caller) or Core's startup sync (the `System`
/// actor) it runs in. A change of groups or admin flag alone is
/// not recorded. Each change is reported only by the statement
/// which made it (see [WorkloadSync]), after its commit: the
/// re-sync following a save, or a second Core instance's startup
/// sync, finds nothing left to record.
pub fn record_workload_sync(sync: &WorkloadSync) {
  let mut updated = user_targets(&sync.disabled);
  updated.extend(user_targets(&sync.enabled));
  audit::record_targets(LogOperation::Update, updated);
  audit::record_targets(
    LogOperation::Delete,
    user_targets(&sync.deleted),
  );
}

fn log_workload_sync(issuer: &str, sync: &WorkloadSync) {
  if sync.is_empty() {
    return;
  }
  info!(
    "Synced the users of trusted issuer {issuer} with its rules | \
    deleted {}, disabled {}, enabled {}, regranted {}",
    sync.deleted.len(),
    sync.disabled.len(),
    sync.enabled.len(),
    sync.regranted
  );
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
  // The Core config's issuers win over a stored one of the same id
  // (the auth server merges them static first).
  let stored_issuer = !static_issuers()
    .iter()
    .any(|issuer| issuer.id == identity.issuer_id);
  get_or_create(WorkloadUser {
    stored_issuer,
    issuer_id: identity.issuer_id,
    rule_id: identity.rule_id,
    rule_name: identity.rule_name,
    groups: identity.groups,
    admin: identity.admin,
    subject,
  })
  .await
}

/// The auth server's `sync_workload_users`: brings the users of
/// the issuer's rules in line with them, see
/// [sync_workload_users](query::sync_workload_users). Called after
/// an update of a stored issuer (which already synced in its own
/// transaction, see [update_issuer]: nothing is left to do), and
/// for every issuer at startup ([sync_workload_users_on_startup]).
/// The rules of the Core config's issuers are applied as given, a
/// stored issuer's as it is stored.
pub async fn sync_workload_users(
  issuer_id: String,
  rules: Vec<WorkloadAccess>,
) -> mogh_error::Result<()> {
  // The Core config's issuers win over a stored one of the same id
  // (the auth server merges them static first).
  let static_grants = static_issuers()
    .iter()
    .any(|issuer| issuer.id == issuer_id)
    .then(|| rules.iter().map(WorkloadRuleGrant::from).collect());
  let sync =
    query::sync_workload_users(&issuer_id, static_grants).await?;
  record_workload_sync(&sync);
  log_workload_sync(&format!("'{issuer_id}'"), &sync);
  Ok(())
}

/// Brings the workload users in line with the trusted issuers when
/// Core starts: the auth server's [sync_all_workload_users] (each
/// issuer under its lock, read again under it, every issuer tried).
/// The Core config's issuers change only with it: the users of
/// rules taken out of it are deleted, and the ones of the rules
/// still there get the rule's groups, admin flag and enabled state
/// as they are now (disabled while the rule is). With a fixed
/// `jwt_secret` the tokens issued before the restart are still
/// valid, and must not keep what the rule no longer grants. Stored
/// issuers sync with their own writes, and are included to bring
/// users in line which were written before (by an earlier version).
/// Last, the auth server hands the issuers and rules in effect to
/// [remove_workload_users_except], which deletes the users of any
/// other. Spawned once at Core startup; a failure is logged: the
/// next exchange of a rule still applies its groups and admin flag,
/// but its user's enabled state waits for the next start (or, for a
/// stored issuer, its next save).
///
/// ⚠️ It enables the users of every enabled rule of an enabled
/// issuer, including any disabled on the user itself before
/// `enabled` became the rule's: disable their rules instead.
pub async fn sync_workload_users_on_startup() {
  // Core's own work: each user it changes is a record of the
  // `System` actor (method `SyncWorkloadUsers`).
  audit::system_scoped("SyncWorkloadUsers", async {
    if let Err(e) =
      sync_all_workload_users(&super::CicadaAuthImpl).await
    {
      warn!(
        "Failed to sync the users of the trusted issuers | {:#}",
        e.error
      );
    }
  })
  .await
}

/// The auth server's `remove_workload_users_except`, at the end of
/// its sync of every issuer: deletes the workload users whose rule
/// is none of `live` (the issuers in effect, the Core config's and
/// the stored ones, with the rules which can have a user), nor of a
/// stored issuer saved since the auth server listed them. Such a
/// user can do nothing (no rule issues it tokens), it is clutter,
/// and its tokens stop working. Each deletion is a record of the
/// work it runs in (the startup sync's `System`).
pub async fn remove_workload_users_except(
  live: Vec<LiveIssuer>,
) -> mogh_error::Result<()> {
  let rules = live
    .into_iter()
    .flat_map(|issuer| {
      issuer
        .rule_ids
        .into_iter()
        .map(move |rule| (issuer.issuer_id.clone(), rule))
    })
    .collect::<Vec<_>>();
  let pruned = prune_workload_users(&rules).await?;
  if !pruned.is_empty() {
    info!(
      "Deleted {} workload user(s) whose rule no longer exists",
      pruned.len()
    );
    audit::record_targets(
      LogOperation::Delete,
      user_targets(&pruned),
    );
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use mogh_auth_client::config::{WorkloadClaim, WorkloadRule};

  use super::*;

  fn issuer(rules: Vec<WorkloadRule>) -> TrustedIssuer {
    TrustedIssuer {
      id: String::from("ci"),
      name: String::from("CI"),
      enabled: true,
      issuer: String::from("https://ci.example.com"),
      keys: TrustedIssuerKeys::Discovery {},
      audiences: vec![String::from("cicada")],
      max_token_age_secs: 0,
      rules,
    }
  }

  /// The Core config's issuers are held to what the auth api
  /// accepts: a rule matching every token of the issuer (only on its
  /// audience), or a url carrying credentials, stops the start,
  /// naming the issuer, never the credential.
  #[test]
  fn invalid_static_issuers_stop_the_start() {
    let rule = |claims: Vec<WorkloadClaim>| WorkloadRule {
      id: String::from("deploy"),
      name: String::from("Deploy"),
      enabled: true,
      claims,
      ..Default::default()
    };
    let subject = WorkloadClaim {
      claim: String::from("sub"),
      pattern: String::from("repo:org/app:*"),
    };
    validate_static_issuers(&[issuer(vec![rule(vec![subject])])])
      .unwrap();
    let audience_only = WorkloadClaim {
      claim: String::from("aud"),
      pattern: String::from("cicada"),
    };
    let e = validate_static_issuers(&[issuer(vec![rule(vec![
      audience_only,
    ])])])
    .unwrap_err();
    assert!(format!("{:#}", e.error).contains("issuer 'ci'"));
    let with_credentials = TrustedIssuer {
      issuer: String::from("https://ci:hunter2@ci.example.com"),
      ..issuer(Vec::new())
    };
    let e = validate_static_issuers(&[with_credentials]).unwrap_err();
    let e = format!("{:#}", e.error);
    assert!(e.contains("issuer 'ci'"), "{e}");
    assert!(!e.contains("hunter2"), "{e}");
  }
}
