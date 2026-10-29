use cicada_client::api::write::{
  BatchDeletePolicies, CreatePolicy, DeletePolicy, UpdatePolicy,
};
use cicada_client::entities::{
  capability::Capability,
  policy::{PolicyRecord, SCOPE_ALL, SUBTREE_SUFFIX},
};
use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};
use mogh_resolver::Resolve;

use crate::{
  api::write::{WriteArgs, in_request_order},
  db::query,
  names::{normalize_groups, validate_label},
  permission::{Access, Grants},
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
  let groups = normalize_groups(groups);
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
      policy = self.name,
      enabled = self.enabled,
      groups = ?self.groups,
      roles = ?self.roles,
      capabilities = ?self.capabilities,
      environments = ?self.environments,
      filesystems = ?self.filesystems,
      encryption_keys = ?self.encryption_keys,
      providers = ?self.providers,
      managed_groups = ?self.managed_groups,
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
      policy = self.id.0,
      name = self.name,
      enabled = self.enabled,
      groups = ?self.groups,
      roles = ?self.roles,
      capabilities = ?self.capabilities,
      environments = ?self.environments,
      filesystems = ?self.filesystems,
      encryption_keys = ?self.encryption_keys,
      providers = ?self.providers,
      managed_groups = ?self.managed_groups,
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
        for policy in [before, after] {
          access.ensure_reaches_policy(
            Capability::PolicyUpdate,
            &policy.groups,
          )?;
        }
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
      policy = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::PolicyDelete)?;
    let change =
      AccessChange::before(std::slice::from_ref(&self.id), &[]).await;
    // A policy of the caller's managed groups, on the locked row.
    let policy =
      query::policy::delete_policy_checked(self.id, |policy| {
        access.ensure_reaches_policy(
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
    let change = AccessChange::before(&self.ids, &[]).await;
    // The policies out of the caller's managed groups are left out,
    // decided on the locked rows (the batch rule).
    let mut policies = query::policy::batch_delete_policies_with(
      self.ids.clone(),
      |policy| {
        access.reaches(Capability::PolicyDelete, &policy.groups)
      },
    )
    .await?;
    change.publish();
    in_request_order(&mut policies, &self.ids, |policy| &policy.id);
    Ok(policies)
  }
}
