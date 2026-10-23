//! The base policy. Users find their way through what every user
//! may list: the providers and encryption keys a filesystem or a
//! mapping names, other users' names, search, the dashboard counts
//! and the archive overview. Those come from the built-in `base`
//! role, which a new install grants to every user through a policy
//! named `base` (`groups = ["*"]`, every provider, key and group in
//! scope). Core creates it at startup on a new install: no policy and
//! no user yet. It is a regular policy afterwards: narrow it, disable
//! it, delete it. Deleted, it stays deleted, as users exist then.
//! `skip_base_policy_creation` opts out.

use cicada_client::{
  api::write::CreatePolicy,
  entities::{
    log::{LogOperation, LogTargetKind},
    policy::{PolicyRecord, SCOPE_ALL},
  },
};
use mogh_error::StatusCode;
use tracing::{info, warn};

use crate::{
  audit::AuditTarget,
  auth::audit,
  config::core_config,
  db::{query, sql::conflict_on_unique_violation},
};

/// The name of the policy Core creates for a new install, and of the
/// built-in role it grants.
pub const BASE_POLICY_NAME: &str = "base";

/// The audit method the creation is recorded under, by the
/// `System` actor.
const METHOD: &str = "CreateBasePolicy";

/// Gives a new install its base policy (see the module docs), from
/// the config: nothing when `skip_base_policy_creation` is set, or
/// once a policy or a user exists. Never fails the startup.
pub async fn create_base_policy_on_startup() {
  if core_config().skip_base_policy_creation {
    return;
  }
  match create_base_policy().await {
    Ok(Some(policy)) => info!(
      "Created the base policy '{}': every user lists the providers, \
      encryption keys and users, and searches",
      policy.name
    ),
    Ok(None) => {}
    Err(e) => warn!(
      "Failed to create the base policy: users without other grants \
      cannot search or list providers, keys or users until an admin \
      grants them. Set 'skip_base_policy_creation' \
      (CICADA_SKIP_BASE_POLICY_CREATION) to turn this off | {:#}",
      e.error
    ),
  }
}

/// Creates the base policy on a new install: no policy, and no user
/// who can sign in (the startup runs this before `init_admin` creates
/// the first one). `None` otherwise, or when another Core created it
/// in between (the name is unique).
pub async fn create_base_policy()
-> mogh_error::Result<Option<PolicyRecord>> {
  if query::policy::any_policy().await?
    || !query::user::no_users_exist().await?
  {
    return Ok(None);
  }
  audit::system_scoped(METHOD, async {
    let all = || Some(vec![String::from(SCOPE_ALL)]);
    let created = query::policy::create_policy(CreatePolicy {
      name: String::from(BASE_POLICY_NAME),
      enabled: true,
      groups: all(),
      roles: Some(vec![String::from(BASE_POLICY_NAME)]),
      capabilities: None,
      environments: None,
      filesystems: None,
      encryption_keys: all(),
      providers: all(),
      managed_groups: all(),
    })
    .await
    .map_err(conflict_on_unique_violation);
    let policy = match created {
      Ok(policy) => policy,
      Err(e) if e.status == StatusCode::CONFLICT => {
        info!(
          "Another Core created the base policy meanwhile | {:#}",
          e.error
        );
        return Ok(None);
      }
      Err(e) => return Err(e),
    };
    if let Some(target) =
      AuditTarget::id(LogTargetKind::Policy, &policy.id)
    {
      audit::record_targets(
        LogOperation::Create,
        vec![target.named(&policy.name)],
      );
    }
    Ok(Some(policy))
  })
  .await
}
