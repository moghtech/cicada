use std::collections::BTreeMap;

use cicada_client::entities::{
  device::DeviceId, group::GroupEntity,
  onboarding_key::OnboardingKeyId, policy::PolicyId, user::UserId,
};
use mogh_error::anyhow::Context as _;

use crate::db::{
  pool,
  sql::{Page, terms_match},
};
use cicada_client::entities::typeid::ResourceId as _;
use uuid::Uuid;

pub async fn list_groups(
  terms: &[String],
  page: Page,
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
       SELECT id, 'policies', unnest(groups) FROM policies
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

  Ok(
    page.slice(
      groups
        .into_values()
        .filter(|group| terms_match(&group.name, terms))
        .collect(),
    ),
  )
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
