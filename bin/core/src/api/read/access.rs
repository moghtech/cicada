use std::collections::{HashMap, HashSet};

use cicada_client::{
  api::read::{
    ExplainAccess, ExplainAccessResponse, GetEffectiveAccess,
    GetEffectiveAccessResponse, GetMyAccess, GetMyAccessResponse,
  },
  entities::{
    access::{
      AccessDenial, AccessPrincipal, AccessSource, AccessSourceKind,
      AccessTarget, EffectiveCapability,
    },
    capability::{Capability, ScopeKind},
    node::NodeId,
    policy::PolicyRecord,
    provider::ProviderId,
    typeid::ResourceId as _,
    user::UserEntity,
  },
};
use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};
use mogh_resolver::Resolve;
use strum::IntoEnumIterator as _;

use crate::{
  api::read::ReadArgs,
  auth::middleware::{Client, MINTS_CREDENTIALS},
  db::{query, sql::parse_id},
  permission::{
    Access, GrantSource, Scope, SourcedGrant, find_target,
    implied_group_access, outside, permitted_encryption_key,
    permitted_environment, permitted_filesystem, sourced_grants_of,
    within,
  },
};

/// The client's own access, for the UI to offer what it may do:
/// nothing to hold for it. Onboarding and recovery keys hold no
/// groups, so they get the 403 of [Access::of].
impl Resolve<ReadArgs> for GetMyAccess {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    Ok(GetMyAccessResponse {
      admin: matches!(access, Access::Admin),
      grants: access.grants(),
    })
  }
}

/// A principal's access with where it comes from. The grants are
/// resolved like a request of the principal would resolve them
/// ([Grants::sourced](crate::permission::Grants::sourced)), so what
/// is shown is what Core enforces.
impl Resolve<ReadArgs> for GetEffectiveAccess {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    let principal =
      principal(&access, client, &self.principal).await?;
    let implied_access = principal.implied_access();
    let capabilities = if principal.admin {
      Vec::new()
    } else {
      let grants = PrincipalGrants::of(&principal).await?;
      Capability::iter()
        .filter_map(|capability| {
          let grants = grants.of_capability(capability);
          if grants.is_empty() {
            return None;
          }
          let mut scope = Scope::Ids(HashSet::new());
          for grant in grants.iter() {
            scope.extend(&grant.scope);
          }
          let named = grants.named(capability.scope_kind(), &scope);
          Some(EffectiveCapability {
            capability,
            all: named.all,
            ids: named.ids,
            names: named.names,
            subtrees: named.subtrees,
            subtree_names: named.subtree_names,
            paths: named.paths,
            path_names: named.path_names,
            all_kinds: scope.all_kinds(),
            sources: grants.sources(&grants.grants),
          })
        })
        .collect()
    };
    Ok(GetEffectiveAccessResponse {
      id: principal.id,
      name: principal.name,
      enabled: principal.enabled,
      admin: principal.admin,
      groups: principal.groups,
      implied_access,
      capabilities,
    })
  }
}

/// One capability of a principal on one target, decided like the
/// handlers decide it: an admin holds everything, a device the
/// secret and file capabilities alone, an identity capability
/// reaches a principal whose groups all fall within the managed
/// groups of its grants (never an admin, but for `user:list`:
/// GetUsername names an admin too, as admins show as the actors of
/// the audit log), a disabled principal is refused whatever its
/// grants give, and so is a workload user a capability minting
/// credentials ([MINTS_CREDENTIALS]).
impl Resolve<ReadArgs> for ExplainAccess {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    let principal =
      principal(&access, client, &self.principal).await?;
    let target =
      target(&access, client, self.capability, self.target).await?;
    let mut response = ExplainAccessResponse {
      allowed: false,
      denial: None,
      admin: principal.admin,
      enabled: principal.enabled,
      matched: Vec::new(),
      elsewhere: Vec::new(),
      outside_groups: Vec::new(),
    };
    let granted = if principal.admin {
      true
    } else if !principal.user && !self.capability.applies_to_devices()
    {
      response.denial = Some(AccessDenial::DeviceCapability);
      false
    } else if matches!(target, Target::Principal { admin: true, .. })
      && self.capability != Capability::UserList
    {
      response.denial = Some(AccessDenial::AdminTarget);
      false
    } else {
      let grants = PrincipalGrants::of(&principal).await?;
      let held = grants.of_capability(self.capability);
      // `user:assign` reaches any user for its managed groups: every
      // grant of it matches a user, whatever the user's groups.
      let assigns = self.capability == Capability::UserAssign
        && matches!(target, Target::Principal { .. });
      let (matched, elsewhere): (Vec<_>, Vec<_>) =
        held.iter().copied().partition(|grant| {
          assigns || target.covered_by(&grant.scope)
        });
      let granted = match &target {
        Target::Principal { .. } if assigns => !matched.is_empty(),
        Target::Principal { groups, .. } => {
          let mut reached = Scope::Ids(HashSet::new());
          for grant in held.iter() {
            reached.extend(&grant.scope);
          }
          response.outside_groups = groups
            .iter()
            .filter(|group| !reached.contains_group(group))
            .cloned()
            .collect();
          within(&reached, groups)
        }
        _ => !matched.is_empty(),
      };
      response.matched = held.sources(&matched);
      response.elsewhere = held.sources(&elsewhere);
      if !granted {
        response.denial = Some(AccessDenial::NotGranted);
      }
      granted
    };
    // Refused after the grants matched, whatever they give: a
    // disabled principal by the authentication itself, a workload
    // user by every write minting a credential.
    let mints = principal.workload
      && MINTS_CREDENTIALS.contains(&self.capability);
    response.allowed = granted && principal.enabled && !mints;
    if granted && !principal.enabled {
      response.denial = Some(AccessDenial::Disabled);
    } else if granted && mints {
      response.denial = Some(AccessDenial::WorkloadCredential);
    }
    Ok(response)
  }
}

/// A user or device as the inspection reads see it.
struct Principal {
  id: String,
  name: String,
  enabled: bool,
  /// An admin user.
  admin: bool,
  groups: Vec<String>,
  /// A user, else a device.
  user: bool,
  /// The user of a workload identity rule.
  workload: bool,
}

impl Principal {
  /// Whether implied group access applies to the principal's kind.
  fn implied_access(&self) -> bool {
    let implied = implied_group_access();
    if self.user {
      implied.users
    } else {
      implied.devices
    }
  }
}

/// The principal, FORBIDDEN unless the caller inspects it:
/// `policy:read` and `user:read` / `device:read` reaching its
/// groups, the capabilities required before the lookup (a caller
/// without them cannot tell which principals exist). The caller's
/// own user needs neither, like `GetMyAccess` (see [visible_user]).
/// An admin user is an admin's to inspect, like `GetUser`.
async fn principal(
  access: &Access,
  client: &Client,
  principal: &AccessPrincipal,
) -> mogh_error::Result<Principal> {
  match principal {
    AccessPrincipal::User(reference) => {
      let own = is_caller(client, reference);
      if !own {
        access.require(Capability::PolicyRead)?;
      }
      let user = visible_user(access, client, reference).await?;
      if !own && !access.reaches(Capability::PolicyRead, &user.groups)
      {
        return Err(outside());
      }
      Ok(Principal {
        id: user.id.0,
        name: user.username,
        enabled: user.enabled,
        admin: user.admin,
        workload: user.workload.is_some(),
        groups: user.groups,
        user: true,
      })
    }
    AccessPrincipal::Device(id) => {
      access.require(Capability::PolicyRead)?;
      access.require(Capability::DeviceRead)?;
      let device = query::device::get_device(id).await?;
      if !access.reaches(Capability::DeviceRead, &device.groups)
        || !access.reaches(Capability::PolicyRead, &device.groups)
      {
        return Err(outside());
      }
      Ok(Principal {
        id: device.id.0,
        name: device.name,
        enabled: device.enabled,
        admin: false,
        workload: false,
        groups: device.groups,
        user: false,
      })
    }
  }
}

/// The user `reference` names (an id or username), FORBIDDEN unless
/// the caller reads it ([sees_user]). The caller's own user needs
/// nothing, and is read by the caller's id: a username spelling
/// another user's id still names the caller. Anyone else needs
/// `user:read` before the lookup, so a caller without it cannot
/// tell which users exist.
async fn visible_user(
  access: &Access,
  client: &Client,
  reference: &str,
) -> mogh_error::Result<UserEntity> {
  if is_caller(client, reference) {
    let caller = client.as_user()?;
    return query::user::find_user_entity(caller.id.0.clone()).await;
  }
  access.require(Capability::UserRead)?;
  // A caller of limited scope cannot probe which usernames exist
  // outside its managed groups, as with GetUser.
  let user = find_target(
    access,
    Capability::UserRead,
    query::user::find_user_entity(reference.to_string()),
  )
  .await?;
  if !sees_user(access, user.admin, &user.groups) {
    return Err(outside());
  }
  Ok(user)
}

/// Whether `reference` (an id or username) names the caller's own
/// user.
fn is_caller(client: &Client, reference: &str) -> bool {
  client.as_user().is_ok_and(|caller| {
    caller.id.0 == reference || caller.username == reference
  })
}

/// Whether the caller reads a user of `groups`: an admin is an
/// admin's alone (see `GetUser`).
fn sees_user(
  access: &Access,
  admin: bool,
  groups: &[String],
) -> bool {
  matches!(access, Access::Admin)
    || (!admin && access.reaches(Capability::UserRead, groups))
}

/// What [ExplainAccess] checks the capability on, resolved.
enum Target {
  /// None, for a global capability.
  Global,
  /// The id of a resource of the capability's scope kind.
  Resource(String),
  /// A node, by its path in its filesystem: covered by the
  /// filesystem whole, its own path entry, or a folder entry above
  /// it.
  Node { filesystem: String, path: String },
  /// The principal an identity capability would act on.
  Principal { groups: Vec<String>, admin: bool },
}

impl Target {
  /// Whether a grant on `scope` applies to the target: for a
  /// principal, when it covers any of its groups (one of no group
  /// by a grant on every group alone, see [within]).
  fn covered_by(&self, scope: &Scope) -> bool {
    match self {
      Target::Global => true,
      Target::Resource(id) => scope.contains(id),
      Target::Node { filesystem, path } => {
        scope.covers_path(filesystem, path)
      }
      Target::Principal { groups, .. } => {
        groups.iter().any(|group| scope.contains_group(group))
          || matches!(scope, Scope::All)
      }
    }
  }
}

/// Resolves the target of `capability`, BAD_REQUEST unless it fits
/// the capability's scope kind, FORBIDDEN unless the caller sees it:
/// the list of a resource, the read of a principal (the caller's own
/// user aside).
async fn target(
  access: &Access,
  client: &Client,
  capability: Capability,
  target: Option<AccessTarget>,
) -> mogh_error::Result<Target> {
  use AccessTarget as T;
  let kind = capability.scope_kind();
  let policy_area = capability.area() == "policy";
  let Some(target) = target else {
    if kind == ScopeKind::Global {
      return Ok(Target::Global);
    }
    return Err(
      anyhow!(
        "'{capability}' applies to {}: send its target",
        kind_noun(capability)
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  };
  match (kind, target) {
    (ScopeKind::Global, _) => Err(
      anyhow!("'{capability}' is global: send no target")
        .status_code(StatusCode::BAD_REQUEST),
    ),
    (
      ScopeKind::Environment | ScopeKind::Container,
      T::Environment(reference),
    ) => {
      let environment = permitted_environment(
        access,
        Capability::EnvironmentList,
        &reference,
      )
      .await?;
      Ok(Target::Resource(environment.id.0))
    }
    (
      ScopeKind::Filesystem | ScopeKind::Container,
      T::Filesystem(reference),
    ) => {
      let filesystem = permitted_filesystem(
        access,
        Capability::FilesystemList,
        &reference,
      )
      .await?;
      Ok(Target::Resource(filesystem.id.0))
    }
    // A node, in sight like GetNodeInfo: `file:list` on it, or on
    // the way down to a path the caller holds.
    (ScopeKind::Filesystem | ScopeKind::Container, T::Node(id)) => {
      let id = NodeId::from_u128(parse_id::<NodeId>(&id)?.as_u128());
      let node = query::node::get_node_list_item(id).await?;
      access
        .ensure_touches(Capability::FileList, &node.filesystem)?;
      let path =
        query::node::node_path(&node.filesystem, node.inode).await?;
      if !access.allows_path(
        Capability::FileList,
        &node.filesystem,
        &path,
      ) && !access.on_way_to(
        Capability::FileList,
        &node.filesystem,
        &path,
      ) {
        return Err(outside());
      }
      Ok(Target::Node {
        filesystem: node.filesystem.0,
        path,
      })
    }
    (ScopeKind::EncryptionKey, T::EncryptionKey(reference)) => {
      let key = permitted_encryption_key(
        access,
        Capability::EncryptionKeyList,
        &reference,
      )
      .await?;
      Ok(Target::Resource(key.id.0))
    }
    (ScopeKind::Provider, T::Provider(id)) => {
      // By id alone: checked before the lookup, so a provider out
      // of sight is the same 403 whether it exists.
      let id =
        ProviderId::from_u128(parse_id::<ProviderId>(&id)?.as_u128());
      access.ensure(Capability::ProviderList, &id)?;
      let provider = query::provider::get_provider(&id.0).await?;
      Ok(Target::Resource(provider.id.0))
    }
    // A policy capability reaches a policy like a principal: by
    // its groups. In sight with `policy:read` reaching it, checked
    // after the lookup like a user's read.
    (ScopeKind::ManagedGroup, T::Policy(reference))
      if policy_area =>
    {
      access.require(Capability::PolicyRead)?;
      // Nor policy names, as with GetPolicy.
      let policy = find_target(
        access,
        Capability::PolicyRead,
        query::policy::get_policy(reference),
      )
      .await?;
      if !access.reaches(Capability::PolicyRead, &policy.groups) {
        return Err(outside());
      }
      Ok(Target::Principal {
        groups: policy.groups,
        admin: false,
      })
    }
    // `user:assign` reaches groups, not users: a user is a target
    // for it without the read, within the membership tier.
    (ScopeKind::ManagedGroup, T::User(reference))
      if capability == Capability::UserAssign =>
    {
      access.require(Capability::UserAssign)?;
      let user =
        query::user::find_user_entity(reference.to_string()).await?;
      Ok(Target::Principal {
        groups: user.groups,
        admin: user.admin,
      })
    }
    (ScopeKind::ManagedGroup, T::User(reference)) if !policy_area => {
      let user = visible_user(access, client, &reference).await?;
      Ok(Target::Principal {
        groups: user.groups,
        admin: user.admin,
      })
    }
    (ScopeKind::ManagedGroup, T::Device(id)) if !policy_area => {
      access.require(Capability::DeviceRead)?;
      let device = query::device::get_device(&id).await?;
      if !access.reaches(Capability::DeviceRead, &device.groups) {
        return Err(outside());
      }
      Ok(Target::Principal {
        groups: device.groups,
        admin: false,
      })
    }
    (ScopeKind::ManagedGroup, T::OnboardingKey(id))
      if !policy_area =>
    {
      access.require(Capability::OnboardingKeyRead)?;
      let key =
        query::onboarding_key::get_onboarding_key(&id).await?;
      if !access.reaches(Capability::OnboardingKeyRead, &key.groups) {
        return Err(outside());
      }
      Ok(Target::Principal {
        groups: key.groups,
        admin: false,
      })
    }
    (_, target) => Err(
      anyhow!(
        "'{capability}' applies to {}, not to {}",
        kind_noun(capability),
        target_noun(&target)
      )
      .status_code(StatusCode::BAD_REQUEST),
    ),
  }
}

/// What `capability` applies to, for the 400s.
fn kind_noun(capability: Capability) -> &'static str {
  if capability.area() == "policy" {
    return "a policy";
  }
  match capability.scope_kind() {
    ScopeKind::Environment => "an environment",
    ScopeKind::Filesystem => "a filesystem",
    ScopeKind::Container => "an environment or a filesystem",
    ScopeKind::EncryptionKey => "an encryption key",
    ScopeKind::Provider => "a provider",
    ScopeKind::ManagedGroup => "a user, device or onboarding key",
    ScopeKind::Global => "nothing",
  }
}

fn target_noun(target: &AccessTarget) -> &'static str {
  match target {
    AccessTarget::Environment(_) => "an environment",
    AccessTarget::Filesystem(_) => "a filesystem",
    AccessTarget::EncryptionKey(_) => "an encryption key",
    AccessTarget::Provider(_) => "a provider",
    AccessTarget::User(_) => "a user",
    AccessTarget::Device(_) => "a device",
    AccessTarget::OnboardingKey(_) => "an onboarding key",
    AccessTarget::Policy(_) => "a policy",
    AccessTarget::Node(_) => "a file or folder",
  }
}

/// A non admin principal's grants with where each comes from, and
/// the names of what they apply to.
struct PrincipalGrants {
  policies: Vec<PolicyRecord>,
  grants: Vec<SourcedGrant>,
  names: HashMap<String, String>,
}

impl PrincipalGrants {
  async fn of(principal: &Principal) -> mogh_error::Result<Self> {
    let (grants, roles) = sourced_grants_of(
      &principal.groups,
      principal.implied_access(),
      principal.user,
    )
    .await?;
    let sourced = grants.sourced(&roles);
    let ids = sourced
      .iter()
      .filter(|grant| {
        grant.capability.scope_kind() != ScopeKind::ManagedGroup
      })
      .flat_map(|grant| {
        let mut ids = grant.scope.resource_ids();
        ids.extend(grant.scope.subtrees());
        // A path entry is named by its filesystem's name.
        ids.extend(
          grant
            .scope
            .path_entries()
            .map(|entry| entry.filesystem.to_string()),
        );
        ids
      })
      .collect::<HashSet<_>>()
      .into_iter()
      .collect::<Vec<_>>();
    let names = query::policy::grant_target_names(&ids).await?;
    Ok(PrincipalGrants {
      policies: grants.policies().to_vec(),
      grants: sourced,
      names,
    })
  }

  /// The grants of `capability`.
  fn of_capability(&self, capability: Capability) -> GrantsOf<'_> {
    GrantsOf {
      of: self,
      grants: self
        .grants
        .iter()
        .filter(|grant| grant.capability == capability)
        .collect(),
    }
  }
}

/// Some grants of a [PrincipalGrants].
struct GrantsOf<'a> {
  of: &'a PrincipalGrants,
  grants: Vec<&'a SourcedGrant>,
}

impl<'a> std::ops::Deref for GrantsOf<'a> {
  type Target = Vec<&'a SourcedGrant>;

  fn deref(&self) -> &Self::Target {
    &self.grants
  }
}

/// A scope as the api serves it, see [GrantsOf::named].
#[derive(Default)]
struct Named {
  all: bool,
  ids: Vec<String>,
  names: Vec<String>,
  subtrees: Vec<String>,
  subtree_names: Vec<String>,
  paths: Vec<String>,
  path_names: Vec<String>,
}

impl GrantsOf<'_> {
  /// `scope` of a capability of `kind` as the api serves it: all,
  /// or the ids with their names, and the anchors of its subtree
  /// entries with theirs, each sorted by name.
  fn named(&self, kind: ScopeKind, scope: &Scope) -> Named {
    if matches!(scope, Scope::All) {
      return Named {
        all: true,
        ..Default::default()
      };
    }
    // The managed groups are group names and prefix entries as
    // written, whatever they look like (a group may be named like a
    // resource id, a subtree or a path entry): each one an id named
    // by itself.
    if kind == ScopeKind::ManagedGroup {
      let ids = scope.explicit_ids();
      return Named {
        names: ids.clone(),
        ids,
        ..Default::default()
      };
    }
    // A resource gone since the grant was resolved names itself.
    let name = |id: String| {
      let name = self
        .of
        .names
        .get(&id)
        .cloned()
        .unwrap_or_else(|| id.clone());
      (id, name)
    };
    let sorted = |ids: Vec<String>| {
      let mut named = ids.into_iter().map(name).collect::<Vec<_>>();
      named.sort_by(|(a_id, a), (b_id, b)| (a, a_id).cmp(&(b, b_id)));
      named.into_iter().unzip::<_, _, Vec<_>, Vec<_>>()
    };
    let (ids, names) = sorted(scope.resource_ids());
    let (subtrees, subtree_names) = sorted(scope.subtrees());
    // A path entry is named by its filesystem's name followed by
    // the entry's own path and suffix.
    let mut paths = scope
      .paths()
      .into_iter()
      .map(|entry| {
        let named = crate::permission::path_entry(&entry)
          .map(|parsed| {
            let (_, rest) = entry.split_once('/').unwrap_or_default();
            let filesystem = self
              .of
              .names
              .get(parsed.filesystem)
              .cloned()
              .unwrap_or_else(|| parsed.filesystem.to_string());
            format!("{filesystem}/{rest}")
          })
          .unwrap_or_else(|| entry.clone());
        (entry, named)
      })
      .collect::<Vec<_>>();
    paths.sort_by(|(a_id, a), (b_id, b)| (a, a_id).cmp(&(b, b_id)));
    let (paths, path_names) = paths.into_iter().unzip();
    Named {
      all: false,
      ids,
      names,
      subtrees,
      subtree_names,
      paths,
      path_names,
    }
  }

  /// `grants` as the api serves them.
  fn sources(&self, grants: &[&SourcedGrant]) -> Vec<AccessSource> {
    grants
      .iter()
      .map(|grant| {
        let (kind, policy, role) = match grant.source {
          GrantSource::Policy(policy) => {
            (AccessSourceKind::Policy, Some(policy), None)
          }
          GrantSource::Role { policy, role } => {
            (AccessSourceKind::Role, Some(policy), Some(role))
          }
          GrantSource::Implied => {
            (AccessSourceKind::Implied, None, None)
          }
        };
        let policy = policy.map(|policy| &self.of.policies[policy]);
        let named =
          self.named(grant.capability.scope_kind(), &grant.scope);
        AccessSource {
          kind,
          policy: policy.map(|policy| policy.id.clone()),
          policy_name: policy.map(|policy| policy.name.clone()),
          role: policy.zip(role).and_then(|(policy, role)| {
            policy.roles.get(role).cloned()
          }),
          role_name: policy.zip(role).and_then(|(policy, role)| {
            policy.role_names.get(role).cloned()
          }),
          all: named.all,
          ids: named.ids,
          names: named.names,
          subtrees: named.subtrees,
          subtree_names: named.subtree_names,
          paths: named.paths,
          path_names: named.path_names,
          all_kinds: grant.scope.all_kinds(),
        }
      })
      .collect()
  }
}
