use std::collections::{BTreeMap, HashMap};

use cicada_client::entities::{
  device::DeviceId, environment::EnvironmentId,
  filesystem::FilesystemId, group::GroupEntity,
  onboarding_key::OnboardingKeyId, policy::PolicyId, user::UserId,
};
use mogh_error::anyhow::Context as _;

use crate::db::{
  pool,
  sql::{Page, terms_match},
};
use cicada_client::entities::typeid::ResourceId as _;
use uuid::Uuid;

/// [list_groups_within] every group: the fixture for tests.
#[cfg(test)]
pub async fn list_groups(
  terms: &[String],
  page: Page,
  implied: bool,
) -> mogh_error::Result<Vec<GroupEntity>> {
  list_groups_within(terms, &[], page, implied, None).await
}

/// `implied` fills each group's implied targets (see
/// [ImpliedGrants]): off when the Core config turns implied group
/// access off for users and devices alike. `names` keeps the groups
/// of those names (empty for every name), and `within` those groups
/// alone (None for every group; a prefix entry `<prefix>/*` keeps
/// the groups below it), before the page is cut.
pub async fn list_groups_within(
  terms: &[String],
  names: &[String],
  page: Page,
  implied: bool,
  within: Option<&std::collections::HashSet<String>>,
) -> mogh_error::Result<Vec<GroupEntity>> {
  // All four member kinds in one statement: one round trip, and
  // one snapshot — four separate reads could show a group renamed
  // mid-read with members torn across the kinds. Ids in creation
  // order (UUIDv7 sorts by time), like the per-kind inserts
  // produced before.
  let rows = sqlx::query_as::<_, (String, String, Vec<Uuid>)>(
    "SELECT name, kind, array_agg(id ORDER BY id) FROM (
       SELECT id, 'users' AS kind, unnest(groups) AS name
       FROM users
       UNION ALL
       SELECT id, 'devices', unnest(groups) FROM devices
       UNION ALL
       SELECT id, 'policies', g.name
       FROM policies, unnest(groups) AS g(name)
       -- `*` stands for every user, no group of that name.
       WHERE g.name <> '*'
       UNION ALL
       SELECT id, 'onboarding_keys', unnest(groups)
       FROM onboarding_keys
     ) members
     GROUP BY name, kind",
  )
  .fetch_all(pool())
  .await
  .context("Failed to query groups")?;

  // BTreeMap for deterministic ordering by group name.
  let mut groups: BTreeMap<String, GroupEntity> = BTreeMap::new();

  for (name, kind, ids) in rows {
    let entry = group_entry(&mut groups, name);
    match kind.as_str() {
      "users" => {
        entry.users = ids
          .iter()
          .map(|id| UserId::from_u128(id.as_u128()))
          .collect()
      }
      "devices" => {
        entry.devices = ids
          .iter()
          .map(|id| DeviceId::from_u128(id.as_u128()))
          .collect()
      }
      "policies" => {
        entry.policies = ids
          .iter()
          .map(|id| PolicyId::from_u128(id.as_u128()))
          .collect()
      }
      "onboarding_keys" => {
        entry.onboarding_keys = ids
          .iter()
          .map(|id| OnboardingKeyId::from_u128(id.as_u128()))
          .collect()
      }
      kind => {
        return Err(
          mogh_error::anyhow::anyhow!(
            "Unexpected group member kind '{kind}'"
          )
          .into(),
        );
      }
    }
  }

  let mut groups = page.slice(
    groups
      .into_values()
      .filter(|group| terms_match(&group.name, terms))
      .filter(|group| names.is_empty() || names.contains(&group.name))
      .filter(|group| {
        within.is_none_or(|within| {
          crate::permission::reaches_group(within, &group.name)
        })
      })
      .collect(),
  );
  if implied {
    fill_implied_targets(&mut groups).await?;
  }
  Ok(groups)
}

fn group_entry(
  groups: &mut BTreeMap<String, GroupEntity>,
  name: String,
) -> &mut GroupEntity {
  groups.entry(name).or_insert_with_key(|name| GroupEntity {
    name: name.clone(),
    users: Vec::new(),
    devices: Vec::new(),
    policies: Vec::new(),
    onboarding_keys: Vec::new(),
    environment: None,
    filesystem: None,
  })
}

/// Sets each listed group's implied environment / filesystem (see
/// [ImpliedGrants]), in one statement for the page.
async fn fill_implied_targets(
  groups: &mut [GroupEntity],
) -> mogh_error::Result<()> {
  if groups.is_empty() {
    return Ok(());
  }
  let names = groups
    .iter()
    .map(|group| group.name.clone())
    .collect::<Vec<_>>();
  let targets =
    sqlx::query_as::<_, (String, Option<Uuid>, Option<Uuid>)>(
      "SELECT g,
       (SELECT id FROM environments
        WHERE path = g AND archived IS NULL),
       (SELECT id FROM filesystems
        WHERE name = g AND archived IS NULL)
     FROM unnest($1::text[]) g",
    )
    .bind(names)
    .fetch_all(pool())
    .await
    .context("Failed to query the access implied by groups")?
    .into_iter()
    .map(|(name, environment, filesystem)| {
      (name, (environment, filesystem))
    })
    .collect::<HashMap<_, _>>();
  for group in groups {
    if let Some((environment, filesystem)) = targets.get(&group.name)
    {
      group.environment =
        environment.map(|id| EnvironmentId::from_u128(id.as_u128()));
      group.filesystem =
        filesystem.map(|id| FilesystemId::from_u128(id.as_u128()));
    }
  }
  Ok(())
}

/// The read access a client's groups imply, policy or not: secret
/// reads in the active environment whose path is a group's name,
/// and reads of the active filesystem of a group's name (see
/// [crate::permission]). Exact, case sensitive matches: a group is
/// never resolved like a reference (no id lookup, no trimmed
/// slashes), so `app/prod` reads `app/prod` (and, through it, what
/// it inherits), `app` reads `app` alone, and a group spelling an
/// id reads nothing. Archived rows are not covered: their names
/// are free for the living. Looked up with the policies, see
/// [list_grants_for_groups](super::policy::list_grants_for_groups).
#[derive(Debug, Clone, Default)]
pub struct ImpliedGrants {
  pub environments: Vec<EnvironmentId>,
  pub filesystems: Vec<FilesystemId>,
}
