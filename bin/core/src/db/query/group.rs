use std::collections::BTreeMap;

use cicada_client::entities::{
  device::DeviceId, group::GroupEntity,
  onboarding_key::OnboardingKeyId, policy::PolicyId, user::UserId,
};
use mogh_error::anyhow::Context as _;

use crate::db::pool;

pub async fn list_groups() -> mogh_error::Result<Vec<GroupEntity>> {
  let users = sqlx::query_as::<_, (String, Vec<String>)>(
    "SELECT id, groups FROM users WHERE cardinality(groups) > 0",
  )
  .fetch_all(pool())
  .await
  .context("Failed to query users for Groups")?;
  let devices = sqlx::query_as::<_, (String, Vec<String>)>(
    "SELECT id, groups FROM devices WHERE cardinality(groups) > 0",
  )
  .fetch_all(pool())
  .await
  .context("Failed to query devices for Groups")?;
  let policies = sqlx::query_as::<_, (String, Vec<String>)>(
    "SELECT id, groups FROM policies WHERE cardinality(groups) > 0",
  )
  .fetch_all(pool())
  .await
  .context("Failed to query policies for Groups")?;
  let onboarding_keys = sqlx::query_as::<_, (String, Vec<String>)>(
    "SELECT id, groups FROM onboarding_keys WHERE cardinality(groups) > 0",
  )
  .fetch_all(pool())
  .await
  .context("Failed to query onboarding keys for Groups")?;

  // BTreeMap for deterministic ordering by group name.
  let mut groups: BTreeMap<String, GroupEntity> = BTreeMap::new();

  for (id, names) in users {
    for name in names {
      group_entry(&mut groups, name)
        .users
        .push(UserId(id.clone()));
    }
  }
  for (id, names) in devices {
    for name in names {
      group_entry(&mut groups, name)
        .devices
        .push(DeviceId(id.clone()));
    }
  }
  for (id, names) in policies {
    for name in names {
      group_entry(&mut groups, name)
        .policies
        .push(PolicyId(id.clone()));
    }
  }
  for (id, names) in onboarding_keys {
    for name in names {
      group_entry(&mut groups, name)
        .onboarding_keys
        .push(OnboardingKeyId(id.clone()));
    }
  }

  Ok(groups.into_values().collect())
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
  })
}
