use std::collections::HashSet;

use cicada_client::api::write::{
  BatchDeletePolicies, CreatePolicy, DeletePolicy, UpdatePolicy,
};
use cicada_client::entities::{
  capability::Capability,
  policy::{PolicyId, PolicyRecord, SCOPE_ALL, SUBTREE_SUFFIX},
  typeid::ResourceId as _,
};
use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};
use mogh_resolver::Resolve;

use crate::{
  api::write::{WriteArgs, in_request_order},
  db::{query, sql::ids_uuid},
  names::{normalize_groups, validate_label},
  permission::{Access, Grants, outside},
  ws::events::AccessChange,
};

/// The roles a policy write gives, trimmed and without repeats
/// (first occurrence kept). The write resolves them, a built-in
/// role by name and a custom one by id (400 for an unknown one, see
/// [query::role::replace_policy_roles]).
fn normalize_roles(roles: Vec<String>) -> Vec<String> {
  let mut normalized = Vec::<String>::with_capacity(roles.len());
  for role in roles {
    let role = role.trim();
    if !normalized.iter().any(|known| known == role) {
      normalized.push(role.to_string());
    }
  }
  normalized
}

/// The capabilities a policy write gives, without repeats (first
/// occurrence kept).
fn normalize_capabilities(
  capabilities: Vec<Capability>,
) -> Vec<Capability> {
  let mut normalized = Vec::with_capacity(capabilities.len());
  for capability in capabilities {
    if !normalized.contains(&capability) {
      normalized.push(capability);
    }
  }
  normalized
}

/// A group list a policy write gives (`groups`, `managed_groups`),
/// normalized like every group list, where `"*"` stands for every
/// group and alone (400 next to names). The managed groups take
/// prefix entries too (`<prefix>/*`, every group below the prefix),
/// `groups` names the groups the policy applies to and takes none
/// (400), as no principal is named like one.
fn normalize_group_scope(
  field: &str,
  groups: Vec<String>,
) -> mogh_error::Result<Vec<String>> {
  let groups = normalize_groups(field, groups)?;
  if groups.len() > 1 && groups.iter().any(|group| group == SCOPE_ALL)
  {
    return Err(
      anyhow!(
        "'{SCOPE_ALL}' in '{field}' stands for every group, alone: \
        drop the other entries"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  if let Some(entry) = groups
    .iter()
    .filter(|group| *group != SCOPE_ALL)
    .find(|group| group.ends_with(SUBTREE_SUFFIX))
  {
    let prefix = &entry[..entry.len() - SUBTREE_SUFFIX.len()];
    if field != "managed_groups" {
      return Err(
        anyhow!(
          "'{entry}' in '{field}' is no group name: a prefix entry \
          ('<prefix>{SUBTREE_SUFFIX}') goes in managed_groups"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    if prefix.is_empty() {
      return Err(
        anyhow!(
          "'{entry}' in '{field}' names no prefix: a prefix entry is \
          '<prefix>{SUBTREE_SUFFIX}', every group below the prefix, \
          or '{SCOPE_ALL}' for every group"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
  }
  Ok(groups)
}

/// What the policy grants (none while it is disabled), for the
/// subset rule.
pub(super) fn grants(policy: &PolicyRecord) -> Access {
  if !policy.enabled {
    return Access::Granted(Default::default());
  }
  Grants::of_policies(vec![policy.clone()]).access()
}

/// The policies of `ids` whose stored groups the policy
/// `capability` does not reach (see [Access::reaches]), read without
/// a lock: the cheap half of a policy or role write's reach, run
/// before [AccessChange::before] resolves the connected devices the
/// write concerns, so a request the reach refuses costs this one
/// query instead of a grant resolution per device of the policies'
/// groups (every device, for a policy for everyone). The write
/// checks the locked rows again. Nothing to read for a client
/// holding `capability` on every group; an id of no policy is left
/// for the write to answer.
pub(super) async fn out_of_reach(
  access: &Access,
  capability: Capability,
  ids: &[PolicyId],
) -> mogh_error::Result<Vec<PolicyId>> {
  if ids.is_empty() || access.everywhere(capability) {
    return Ok(Vec::new());
  }
  Ok(
    query::policy::groups_of(&ids_uuid(ids)?)
      .await?
      .into_iter()
      .filter(|(_, groups)| !access.reaches(capability, groups))
      .map(|(id, _)| id)
      .collect(),
  )
}

/// [out_of_reach] for a write of the one policy `id`: FORBIDDEN
/// ([outside], naming none of its groups) when the client does not
/// reach it.
async fn ensure_reaches_stored(
  access: &Access,
  capability: Capability,
  id: &PolicyId,
) -> mogh_error::Result<()> {
  if out_of_reach(access, capability, std::slice::from_ref(id))
    .await?
    .is_empty()
  {
    Ok(())
  } else {
    Err(outside())
  }
}

/// The subset rule on an update: what it adds, unless it adds
/// groups (or enables the policy), which gives the whole policy to
/// new principals.
fn ensure_may_update(
  access: &Access,
  before: &PolicyRecord,
  after: &PolicyRecord,
) -> mogh_error::Result<()> {
  let new_groups = after
    .groups
    .iter()
    .any(|group| !before.groups.contains(group));
  if new_groups || (after.enabled && !before.enabled) {
    access.ensure_covers(&grants(after))
  } else {
    access.ensure_covers(&grants(after).added_over(&grants(before)))
  }
}

//

impl Resolve<WriteArgs> for CreatePolicy {
  #[instrument(
    "CreatePolicy",
    skip_all,
    fields(
      operator = %client,
      policy = super::span::text(&self.name),
      enabled = self.enabled,
      groups = super::span::debug(&self.groups),
      roles = super::span::debug(&self.roles),
      capabilities = super::span::debug(&self.capabilities),
      environments = super::span::debug(&self.environments),
      filesystems = super::span::debug(&self.filesystems),
      encryption_keys = super::span::debug(&self.encryption_keys),
      providers = super::span::debug(&self.providers),
      managed_groups = super::span::debug(&self.managed_groups),
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::PolicyCreate)?;
    self.name = validate_label("policy", &self.name)?;
    self.roles = self.roles.take().map(normalize_roles);
    self.capabilities =
      self.capabilities.take().map(normalize_capabilities);
    self.managed_groups = self
      .managed_groups
      .take()
      .map(|groups| normalize_group_scope("managed_groups", groups))
      .transpose()?;
    // Before the change events are targeted at them.
    self.groups = self
      .groups
      .take()
      .map(|groups| normalize_group_scope("groups", groups))
      .transpose()?;
    // The reach of the groups it gives, before the devices of
    // those groups are resolved (every device, for a policy for
    // everyone): a refused request resolves none.
    access.ensure_reaches_policy(
      Capability::PolicyCreate,
      self.groups.as_deref().unwrap_or_default(),
    )?;
    // Policy writes target their change events themselves, see
    // AccessChange.
    let change = AccessChange::before(
      &[],
      self.groups.as_deref().unwrap_or_default(),
    )
    .await;
    // A policy of the caller's managed groups, granting nothing the
    // caller does not hold.
    let policy =
      query::policy::create_policy_checked(self, |policy| {
        access.ensure_reaches_policy(
          Capability::PolicyCreate,
          &policy.groups,
        )?;
        access.ensure_covers(&grants(policy))
      })
      .await?;
    change.publish();
    Ok(policy)
  }
}

//

impl Resolve<WriteArgs> for UpdatePolicy {
  #[instrument(
    "UpdatePolicy",
    skip_all,
    fields(
      operator = %client,
      policy = super::span::id(&self.id),
      name = super::span::opt_text(&self.name),
      enabled = self.enabled,
      groups = super::span::debug(&self.groups),
      roles = super::span::debug(&self.roles),
      capabilities = super::span::debug(&self.capabilities),
      environments = super::span::debug(&self.environments),
      filesystems = super::span::debug(&self.filesystems),
      encryption_keys = super::span::debug(&self.encryption_keys),
      providers = super::span::debug(&self.providers),
      managed_groups = super::span::debug(&self.managed_groups),
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::PolicyUpdate)?;
    if let Some(name) = self.name.as_deref() {
      self.name = Some(validate_label("policy", name)?);
    }
    self.roles = self.roles.take().map(normalize_roles);
    self.capabilities =
      self.capabilities.take().map(normalize_capabilities);
    self.managed_groups = self
      .managed_groups
      .take()
      .map(|groups| normalize_group_scope("managed_groups", groups))
      .transpose()?;
    self.groups = self
      .groups
      .take()
      .map(|groups| normalize_group_scope("groups", groups))
      .transpose()?;
    // The reach of the stored groups and of the ones it gives,
    // before the devices of both are resolved: a refused request
    // resolves none.
    ensure_reaches_stored(
      &access,
      Capability::PolicyUpdate,
      &self.id,
    )
    .await?;
    if let Some(groups) = &self.groups {
      access
        .ensure_reaches_policy(Capability::PolicyUpdate, groups)?;
    }
    let change = AccessChange::before(
      std::slice::from_ref(&self.id),
      self.groups.as_deref().unwrap_or_default(),
    )
    .await;
    // A policy of the caller's managed groups before and after,
    // granting nothing the caller does not hold: checked on the
    // locked row against what the update adds.
    let policy =
      query::policy::update_policy_checked(self, |before, after| {
        // The stored policy first, refused without naming its
        // groups; then the groups the update leaves it, which are
        // the request's when the stored ones are reached.
        access.ensure_reaches_target(
          Capability::PolicyUpdate,
          &before.groups,
        )?;
        access.ensure_reaches_policy(
          Capability::PolicyUpdate,
          &after.groups,
        )?;
        ensure_may_update(&access, before, after)
      })
      .await?;
    change.publish();
    Ok(policy)
  }
}

//

impl Resolve<WriteArgs> for DeletePolicy {
  #[instrument(
    "DeletePolicy",
    skip_all,
    fields(
      operator = %client,
      policy = super::span::id(&self.id),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::PolicyDelete)?;
    // The reach, before the devices of the policy's groups are
    // resolved: a refused request resolves none.
    ensure_reaches_stored(
      &access,
      Capability::PolicyDelete,
      &self.id,
    )
    .await?;
    let change =
      AccessChange::before(std::slice::from_ref(&self.id), &[]).await;
    // A policy of the caller's managed groups, on the locked row.
    let policy =
      query::policy::delete_policy_checked(self.id, |policy| {
        access.ensure_reaches_target(
          Capability::PolicyDelete,
          &policy.groups,
        )
      })
      .await?;
    change.publish();
    Ok(policy)
  }
}

//

impl Resolve<WriteArgs> for BatchDeletePolicies {
  #[instrument(
    "BatchDeletePolicies",
    skip_all,
    fields(
      operator = %client,
      ids = super::span::ids(&self.ids),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::PolicyDelete)?;
    // The policies out of the caller's managed groups are left out
    // (the batch rule): those read out of reach now, before the
    // devices of the others are resolved (the ones out of reach
    // resolve none), and those the locked rows show out of reach.
    let unreached =
      out_of_reach(&access, Capability::PolicyDelete, &self.ids)
        .await?
        .into_iter()
        .map(|id| {
          // The batch leaves it out: its record says why.
          crate::audit::refused_in_batch(&id);
          id.0
        })
        .collect::<HashSet<_>>();
    // Read back canonical, while a request may spell an id in
    // another letter case.
    let reached = self
      .ids
      .iter()
      .filter(|id| {
        id.to_u128().is_ok_and(|id| {
          !unreached.contains(&PolicyId::from_u128(id).0)
        })
      })
      .cloned()
      .collect::<Vec<_>>();
    let change = AccessChange::before(&reached, &[]).await;
    let mut policies = query::policy::batch_delete_policies_with(
      self.ids.clone(),
      |policy| {
        let reached = !unreached.contains(&policy.id.0)
          && access.reaches(Capability::PolicyDelete, &policy.groups);
        if !reached {
          crate::audit::refused_in_batch(&policy.id);
        }
        reached
      },
    )
    .await?;
    change.publish();
    in_request_order(&mut policies, &self.ids, |policy| &policy.id);
    Ok(policies)
  }
}
