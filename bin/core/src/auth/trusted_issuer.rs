//! Workload identity behind [CicadaAuthImpl](super::CicadaAuthImpl):
//! machines (CI jobs, Kubernetes service accounts, ...) exchange
//! the token their platform issues them for a short lived Cicada
//! token at `POST /auth/token` (RFC 8693), instead of holding an
//! api key. The auth server verifies the token against a trusted
//! issuer and matches it to one of the issuer's rules; Cicada
//! stores the issuers, and keeps one user per rule.
//!
//! The issuers live in the `trusted_issuers` table, managed by
//! admins over the auth api (unlike the login providers, none
//! come from the Core config). Nothing about an issuer is secret,
//! so unlike a login provider it is stored as it arrives.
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
  sync_all_workload_users,
};
use mogh_cache::LoadCache;
use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};

use crate::{
  audit::AuditTarget,
  auth::audit,
  clients::ensure_url_no_userinfo,
  db::{
    query::{
      trusted_issuer as query,
      user::{
        WorkloadSync, WorkloadUser, WorkloadUserChange,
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

/// Drops the cached issuers, for the suites which write the table
/// behind the api.
#[cfg(test)]
pub(crate) fn invalidate_cache() {
  CACHE.invalidate();
}

pub async fn list_issuers() -> mogh_error::Result<Vec<TrustedIssuer>>
{
  CACHE
    .read_or_load(query::list_trusted_issuers, Vec::clone)
    .await
}

/// The trusted issuer rule an onboarding key is bound to, among the
/// issuers in force (as the auth server lists them): the issuer's
/// id, as given or taken from the rule. Refuses (400, naming what
/// is missing) a rule the given issuer does not have, a rule no
/// issuer has, and, with no issuer given, a rule id several issuers
/// have (the generated ids never collide; it names them, so the
/// caller gives `issuer_id`). A disabled issuer or rule counts: the
/// binding stands, the rule simply takes no token meanwhile.
pub async fn resolve_rule(
  issuer_id: Option<&str>,
  rule_id: &str,
) -> mogh_error::Result<String> {
  let issuers =
    mogh_auth_server::provider::workload::list_trusted_issuers(
      &super::CicadaAuthImpl,
    )
    .await?;
  let bad_request = |message: String| {
    anyhow!(message).status_code(StatusCode::BAD_REQUEST)
  };
  if let Some(issuer_id) = issuer_id {
    let issuer = issuers
      .iter()
      .find(|resolved| resolved.issuer.id == issuer_id)
      .ok_or_else(|| {
        bad_request(format!(
          "No trusted issuer has the id {issuer_id:?}"
        ))
      })?;
    if !issuer.issuer.rules.iter().any(|rule| rule.id == rule_id) {
      return Err(bad_request(format!(
        "The trusted issuer {issuer_id:?} has no rule with the id {rule_id:?}"
      )));
    }
    return Ok(issuer_id.to_string());
  }
  let having = issuers
    .iter()
    .filter(|resolved| {
      resolved.issuer.rules.iter().any(|rule| rule.id == rule_id)
    })
    .map(|resolved| resolved.issuer.id.as_str())
    .collect::<Vec<_>>();
  match having.as_slice() {
    [] => Err(bad_request(format!(
      "No trusted issuer has a rule with the id {rule_id:?}"
    ))),
    [issuer_id] => Ok(issuer_id.to_string()),
    several => Err(bad_request(format!(
      "The rule id {rule_id:?} is on several trusted issuers ({}): give issuer_id",
      several.join(", ")
    ))),
  }
}

/// The audit target of a workload's login through the issuer with
/// the auth id: the issuer by its row's id, or by name when no row
/// has the id any more (deleted since the token was verified), like
/// [login_provider::audit_target](super::login_provider::audit_target).
pub async fn audit_target(
  issuer_id: &str,
  issuer_name: &str,
) -> Option<AuditTarget> {
  let by_name =
    || AuditTarget::name(LogTargetKind::TrustedIssuer, issuer_name);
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

/// Refuses (400) an issuer with a rule setting `admin`: a rule
/// grants its workloads the access of its groups, through the
/// policies naming them, and never makes an admin. The auth
/// server's rules carry the flag for the apps that use it.
pub fn ensure_no_admin_rules(
  issuer: &TrustedIssuer,
) -> mogh_error::Result<()> {
  if let Some(rule) = issuer.rules.iter().find(|rule| rule.admin) {
    return Err(
      anyhow!(
        "The rule '{}' sets 'admin': a trusted issuer rule makes no \
        admin. Give the rule groups, and grant them access with a \
        policy",
        rule.name
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// Refuses (400) an issuer with a rule naming a group no principal
/// may be named: the rule's groups become its workload users'
/// ([principal_groups](crate::names::principal_groups)).
pub fn ensure_rule_groups(
  issuer: &TrustedIssuer,
) -> mogh_error::Result<()> {
  for rule in &issuer.rules {
    if let Err(e) =
      crate::names::principal_groups(rule.groups.clone())
    {
      return Err(
        anyhow!("The rule '{}': {:#}", rule.name, e.error)
          .status_code(e.status),
      );
    }
  }
  Ok(())
}

pub async fn create_issuer(
  issuer: TrustedIssuer,
) -> mogh_error::Result<TrustedIssuerId> {
  ensure_issuer_urls(&issuer)?;
  ensure_no_admin_rules(&issuer)?;
  ensure_rule_groups(&issuer)?;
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
  ensure_no_admin_rules(&issuer)?;
  ensure_rule_groups(&issuer)?;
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
/// actor) it runs in. A change of groups alone is not recorded. Each change is reported only by the statement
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
  // The rule's groups are applied as stored, under the issuer's
  // lock, not as the auth server matched them.
  get_or_create(WorkloadUser {
    issuer_id: identity.issuer_id,
    rule_id: identity.rule_id,
    rule_name: identity.rule_name,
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
/// The rules are applied as stored, not as the auth server listed
/// them (`_rules`), which may be stale by now.
pub async fn sync_workload_users(
  issuer_id: String,
  _rules: Vec<WorkloadAccess>,
) -> mogh_error::Result<()> {
  let sync = query::sync_workload_users(&issuer_id).await?;
  record_workload_sync(&sync);
  log_workload_sync(&format!("'{issuer_id}'"), &sync);
  Ok(())
}

/// Brings the workload users in line with the trusted issuers when
/// Core starts: the auth server's [sync_all_workload_users] (each
/// issuer under its lock, read again under it, every issuer tried).
/// Issuers sync with their own writes already; the start brings
/// users in line which a failed sync left behind (a save is stored
/// before its sync), or which an earlier version wrote.
/// Last, the auth server hands the issuers and rules in effect to
/// [remove_workload_users_except], which deletes the users of any
/// other. Spawned once at Core startup; a failure is logged: the
/// next exchange of a rule still applies its groups, but its
/// user's enabled state waits for the next start (or the
/// issuer's next save).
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
/// is none of `live` (the issuers in effect, with the rules which
/// can have a user), nor of an issuer saved since the auth server
/// listed them. Such a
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
