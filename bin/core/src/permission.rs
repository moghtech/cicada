use std::collections::{HashMap, HashSet};

use axum::http::StatusCode;
use cicada_client::entities::{
  capability::{Capability, CapabilityGrant, ScopeKind},
  checkpoint::CheckpointTarget,
  config::core::CoreConfig,
  encryption_key::{EncryptionKeyId, EncryptionKeyRecord},
  environment::{EnvironmentId, EnvironmentRecord},
  filesystem::{FilesystemId, FilesystemRecord, FilesystemSortBy},
  policy::{PolicyRecord, SCOPE_ALL, SUBTREE_SUFFIX},
  provider::ProviderId,
  role::builtin_role,
  typeid::ResourceId,
};
use mogh_error::AddStatusCodeError as _;
use strum::IntoEnumIterator as _;

use crate::{
  auth::middleware::Client,
  config::core_config,
  db::{
    query::{
      filesystem::list_all_filesystems,
      group::ImpliedGrants,
      policy::{
        list_grant_sources_for_groups, list_grants_for_groups,
      },
      search::Principals,
    },
    sql::{Allowance, Page, Purge, Sort},
  },
  encryption::Interpolation,
};

#[cfg(test)]
tokio::task_local! {
  /// Counts the grant resolutions ([grants_of]) of the task it
  /// scopes (a spawned task does not inherit it), for the suites
  /// pinning how often a request resolves the client's grants.
  pub(crate) static GRANT_RESOLUTIONS: std::cell::Cell<usize>;
}

/// Whether a group reads the environment whose path is its name and
/// the filesystem of its name without a policy (see
/// [ImpliedGrants]), by client kind: on unless the Core config sets
/// `disable_implied_group_access`, which
/// `disable_user_implied_group_access` /
/// `disable_device_implied_group_access` override for their kind
/// (`true` off, `false` on, unset following the first).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImpliedGroupAccess {
  pub users: bool,
  pub devices: bool,
}

impl ImpliedGroupAccess {
  pub fn of(config: &CoreConfig) -> ImpliedGroupAccess {
    let off = config.disable_implied_group_access;
    ImpliedGroupAccess {
      users: !config.disable_user_implied_group_access.unwrap_or(off),
      devices: !config
        .disable_device_implied_group_access
        .unwrap_or(off),
    }
  }

  /// On for users or devices: whether a group's implied targets
  /// grant anyone anything (the `ListGroups` listing carries them).
  pub fn any(self) -> bool {
    self.users || self.devices
  }

  /// On for the client's kind. Onboarding and recovery key clients
  /// hold no groups ([client_groups]), so never for them.
  pub fn for_client(self, client: &Client) -> bool {
    match client {
      Client::User(_) => self.users,
      Client::Device(_) => self.devices,
      Client::OnboardingKey(_) | Client::RecoveryKey(..) => false,
    }
  }
}

/// The [ImpliedGroupAccess] of the Core config.
pub fn implied_group_access() -> ImpliedGroupAccess {
  ImpliedGroupAccess::of(core_config())
}

/// Where a client holds a capability: on everything, or on the
/// resources of these ids (group names, for the identity
/// capabilities).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
  All,
  Ids(HashSet<String>),
  /// A checkpoint capability's ([ScopeKind::Container]): the
  /// environments and the filesystems, each on its own scope (`All`
  /// or `Ids`), so holding it on every environment reaches no
  /// filesystem. Held on everything of both, it is `All`.
  Containers {
    environments: Box<Scope>,
    filesystems: Box<Scope>,
  },
}

/// The container kind of an id, by its prefix: None for an id of
/// neither (or a bare one, as the unit tests use).
fn container_kind(id: &str) -> Option<ScopeKind> {
  let prefix = id.split_once('_').map(|(prefix, _)| prefix)?;
  if prefix == EnvironmentId::PREFIX {
    Some(ScopeKind::Environment)
  } else if prefix == FilesystemId::PREFIX {
    Some(ScopeKind::Filesystem)
  } else {
    None
  }
}

/// The suffix of the marker an expansion adds for each environment
/// below a subtree entry ([Grants::expanded]): `<id>/**` says the
/// environment's own subtree is covered too, so a holder of a
/// subtree covers the subtree entries below it (the subset rule).
/// Never served, never stored.
const COVERED_SUFFIX: &str = "/**";

/// The anchor of an environment scope's subtree entry: `<id>/*` as a
/// policy states it ([SUBTREE_SUFFIX]), or `<id>/**`
/// ([COVERED_SUFFIX]). None for any other entry: an id, or a group
/// name of the managed groups.
fn subtree_anchor(entry: &str) -> Option<&str> {
  let anchor = entry
    .strip_suffix(COVERED_SUFFIX)
    .or_else(|| entry.strip_suffix(SUBTREE_SUFFIX))?;
  crate::db::sql::maybe_id::<EnvironmentId>(anchor)
    .is_some()
    .then_some(anchor)
}

/// The anchor of a subtree entry as a policy states it (`<id>/*`).
fn stated_subtree(entry: &str) -> Option<&str> {
  entry
    .strip_suffix(SUBTREE_SUFFIX)
    .filter(|_| subtree_anchor(entry).is_some())
}

/// A path entry of a filesystem scope (`<filesystem id>/<path>`,
/// `<filesystem id>/<path>/*`): the node at `path` of the
/// filesystem, or with `descendants` everything below the folder
/// there, never the folder itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PathEntry<'a> {
  pub filesystem: &'a str,
  pub path: &'a str,
  pub descendants: bool,
}

/// The path entry `entry` states: None for any other entry (an id,
/// an environment subtree entry, a group name).
pub(crate) fn path_entry(entry: &str) -> Option<PathEntry<'_>> {
  let (filesystem, rest) = entry.split_once('/')?;
  crate::db::sql::maybe_id::<FilesystemId>(filesystem)?;
  let (path, descendants) = match rest.strip_suffix(SUBTREE_SUFFIX) {
    Some(path) => (path, true),
    None => (rest, false),
  };
  (!path.is_empty()).then_some(PathEntry {
    filesystem,
    path,
    descendants,
  })
}

/// Whether `path` is below `folder` (`certs/ca.pem` below `certs`,
/// `certs2/x` and `certs` itself are not; everything is below the
/// root, `""`).
fn below(path: &str, folder: &str) -> bool {
  if folder.is_empty() {
    return !path.is_empty();
  }
  path.len() > folder.len()
    && path.starts_with(folder)
    && path.as_bytes()[folder.len()] == b'/'
}

/// The anchor of a group prefix entry of the managed groups:
/// `<prefix>/*` ([SUBTREE_SUFFIX]) stands for every group named
/// `<prefix>/...`, at any depth, current and future, never the
/// group `<prefix>` itself (named on its own, like an environment
/// next to its subtree entry). None for a group name, or `/*`
/// alone. An environment subtree entry and a path entry end the
/// same way: they are told apart by their ids, so a scope of
/// another kind never reads one as a prefix ([subtree_anchor],
/// [path_entry]).
pub(crate) fn group_prefix(entry: &str) -> Option<&str> {
  entry
    .strip_suffix(SUBTREE_SUFFIX)
    .filter(|anchor| !anchor.is_empty())
}

/// Whether the managed group entries `entries` reach the group
/// `group`: named, or below a prefix entry (`team/*` reaches
/// `team/eu`, not `team` or `teams`).
pub(crate) fn reaches_group(
  entries: &HashSet<String>,
  group: &str,
) -> bool {
  entries.contains(group)
    || entries.iter().any(|entry| {
      group_prefix(entry).is_some_and(|anchor| below(group, anchor))
    })
}

/// Where a client holds a file capability (see [Access::file_scope]).
pub struct FileScope {
  /// The filesystems held whole, None for every filesystem.
  pub filesystems: Option<Vec<FilesystemId>>,
  /// The path entries, by filesystem, in the filesystems not held
  /// whole: `(path, descendants)`.
  pub paths: HashMap<FilesystemId, Vec<(String, bool)>>,
}

impl FileScope {
  /// Whether `filesystem` is held whole.
  pub fn whole(&self, filesystem: &FilesystemId) -> bool {
    self
      .filesystems
      .as_ref()
      .is_none_or(|filesystems| filesystems.contains(filesystem))
  }

  /// Whether the node at `path` of `filesystem` is held.
  pub fn covers(
    &self,
    filesystem: &FilesystemId,
    path: &str,
  ) -> bool {
    self.whole(filesystem)
      || self.paths.get(filesystem).is_some_and(|entries| {
        entries.iter().any(|(folder, descendants)| {
          if *descendants {
            below(path, folder)
          } else {
            folder == path
          }
        })
      })
  }

  /// The ids of the nodes held through path entries (the listings'
  /// `OR id = ANY(..)`), archived ones included, from the nodes each
  /// filesystem's entries lead to (a walk below the entries, never
  /// the whole filesystem), decided by [FileScope::covers]' rule in
  /// the database: only the ids reach Core, never the paths. The
  /// filesystems of `paths` are never held whole.
  pub async fn covered_nodes(
    &self,
  ) -> mogh_error::Result<Vec<uuid::Uuid>> {
    let mut covered = Vec::new();
    for (filesystem, entries) in &self.paths {
      covered.extend(
        crate::db::query::node::covered_node_ids(filesystem, entries)
          .await?,
      );
    }
    Ok(covered)
  }
}

/// What a filesystem scope says of the children of a folder (see
/// [Scope::names_under]).
pub(crate) enum Listed {
  /// Every child: the folder is covered as a subtree.
  All,
  /// These children alone: the ones covered themselves, and those
  /// on the way down to a covered path.
  Names(HashSet<String>),
  /// None: nothing covered at or below the folder.
  Nothing,
}

impl Scope {
  /// `all`, or the `ids`.
  fn of(all: bool, ids: &[String]) -> Scope {
    if all {
      Scope::All
    } else {
      Scope::Ids(ids.iter().cloned().collect())
    }
  }

  fn ids<Id: ResourceId>(ids: &[Id]) -> Scope {
    Scope::Ids(ids.iter().map(|id| id.id_str().to_string()).collect())
  }

  /// A checkpoint capability's scope over `environments` and
  /// `filesystems`: `All` when both are.
  fn containers(environments: Scope, filesystems: Scope) -> Scope {
    match (environments, filesystems) {
      (Scope::All, Scope::All) => Scope::All,
      (environments, filesystems) => Scope::Containers {
        environments: Box::new(environments),
        filesystems: Box::new(filesystems),
      },
    }
  }

  /// The scope's view of each container kind: (environments,
  /// filesystems). Ids go to the kind of their prefix (an id of
  /// neither kind to both).
  fn container_parts(&self) -> (Scope, Scope) {
    match self {
      Scope::All => (Scope::All, Scope::All),
      Scope::Ids(ids) => {
        let of = |kind| {
          Scope::Ids(
            ids
              .iter()
              .filter(|id| {
                container_kind(id).is_none_or(|of| of == kind)
              })
              .cloned()
              .collect(),
          )
        };
        (of(ScopeKind::Environment), of(ScopeKind::Filesystem))
      }
      Scope::Containers {
        environments,
        filesystems,
      } => ((**environments).clone(), (**filesystems).clone()),
    }
  }

  pub(crate) fn contains(&self, id: &str) -> bool {
    match self {
      Scope::All => true,
      Scope::Ids(ids) => ids.contains(id),
      Scope::Containers {
        environments,
        filesystems,
      } => match container_kind(id) {
        Some(ScopeKind::Environment) => environments.contains(id),
        Some(_) => filesystems.contains(id),
        // Of neither kind: never covered by a kind held on
        // everything.
        None => [environments, filesystems]
          .iter()
          .any(|part| matches!(&***part, Scope::Ids(ids) if ids.contains(id))),
      },
    }
  }

  /// Whether the scope of an identity capability reaches the group
  /// `group`: every group, or named, or below a prefix entry
  /// ([reaches_group]).
  pub(crate) fn contains_group(&self, group: &str) -> bool {
    match self {
      Scope::All => true,
      Scope::Ids(ids) => reaches_group(ids, group),
      Scope::Containers { .. } => false,
    }
  }

  pub(crate) fn is_empty(&self) -> bool {
    match self {
      Scope::All => false,
      Scope::Ids(ids) => ids.is_empty(),
      Scope::Containers {
        environments,
        filesystems,
      } => environments.is_empty() && filesystems.is_empty(),
    }
  }

  /// Whether the scope covers `entry` as the subset rule asks it,
  /// read with the spellings of `kind`'s scope: of the managed
  /// groups ([Scope::covers_group]) group names and prefix entries
  /// alone, whatever they look like; of the resource scopes
  /// ([Scope::covers_resource]) ids, subtree and path entries.
  fn covers(&self, kind: ScopeKind, entry: &str) -> bool {
    if kind == ScopeKind::ManagedGroup {
      self.covers_group(entry)
    } else {
      self.covers_resource(entry)
    }
  }

  /// [Scope::covers] for a resource scope: an id it holds, a
  /// subtree entry (`<id>/*`) at or below a subtree it holds, a
  /// path entry on a filesystem it holds whole, held itself, or
  /// below a folder entry it holds.
  fn covers_resource(&self, entry: &str) -> bool {
    if let Some(anchor) = subtree_anchor(entry) {
      return self.contains(&format!("{anchor}{SUBTREE_SUFFIX}"))
        || self.contains(&format!("{anchor}{COVERED_SUFFIX}"));
    }
    if let Some(wanted) = path_entry(entry) {
      return self.contains(entry)
        || self.contains(wanted.filesystem)
        || self.path_entries().any(|held| {
          held.filesystem == wanted.filesystem
            && held.descendants
            && below(wanted.path, held.path)
        });
    }
    self.contains(entry)
  }

  /// [Scope::covers] for the managed groups: a group it names or
  /// below a prefix entry it holds ([Scope::contains_group]), and a
  /// prefix entry (`<prefix>/*`) at or below one it holds (never by
  /// the group of its name). A group may be named like a resource
  /// id, a subtree or a path entry: it is a group all the same
  /// (see [Access::group_entries]).
  fn covers_group(&self, entry: &str) -> bool {
    let Some(anchor) = group_prefix(entry) else {
      return self.contains_group(entry);
    };
    match self {
      Scope::All => true,
      Scope::Ids(ids) => ids.iter().any(|held| {
        group_prefix(held)
          .is_some_and(|held| held == anchor || below(anchor, held))
      }),
      Scope::Containers { .. } => false,
    }
  }

  /// The path entries the scope holds.
  pub(crate) fn path_entries(
    &self,
  ) -> impl Iterator<Item = PathEntry<'_>> {
    let ids: Box<dyn Iterator<Item = &String>> = match self {
      Scope::All => Box::new(std::iter::empty()),
      Scope::Ids(ids) => Box::new(ids.iter()),
      Scope::Containers { filesystems, .. } => match &**filesystems {
        Scope::Ids(ids) => Box::new(ids.iter()),
        _ => Box::new(std::iter::empty()),
      },
    };
    ids.filter_map(|id| path_entry(id))
  }

  /// Whether the scope reaches into `filesystem` at all: whole, or
  /// through a path entry (the interest of a device).
  pub(crate) fn touches(&self, filesystem: &str) -> bool {
    self.contains(filesystem)
      || self
        .path_entries()
        .any(|entry| entry.filesystem == filesystem)
  }

  /// Whether the scope covers the node at `path` of `filesystem`:
  /// the filesystem whole, the node's own entry, or a folder entry
  /// above it.
  pub(crate) fn covers_path(
    &self,
    filesystem: &str,
    path: &str,
  ) -> bool {
    self.contains(filesystem)
      || self.path_entries().any(|entry| {
        entry.filesystem == filesystem
          && if entry.descendants {
            below(path, entry.path)
          } else {
            entry.path == path
          }
      })
  }

  /// Whether the scope covers everything below the folder at `path`
  /// of `filesystem`, current and future: the filesystem whole, or
  /// a folder entry at or above the folder.
  pub(crate) fn covers_below(
    &self,
    filesystem: &str,
    path: &str,
  ) -> bool {
    self.contains(filesystem)
      || self.path_entries().any(|entry| {
        entry.filesystem == filesystem
          && entry.descendants
          && (entry.path == path || below(path, entry.path))
      })
  }

  /// Whether the node at `path` of `filesystem` is on the way down
  /// to a path entry: an ancestor of one, or the folder a folder
  /// entry is anchored at, listed by its name alone.
  pub(crate) fn on_way_to(
    &self,
    filesystem: &str,
    path: &str,
  ) -> bool {
    self.path_entries().any(|entry| {
      entry.filesystem == filesystem
        && (below(entry.path, path)
          || (entry.descendants && entry.path == path))
    })
  }

  /// The children of the folder at `parent` of `filesystem` the
  /// scope lists.
  pub(crate) fn names_under(
    &self,
    filesystem: &str,
    parent: &str,
  ) -> Listed {
    if self.covers_below(filesystem, parent) {
      return Listed::All;
    }
    let names = self
      .path_entries()
      .filter(|entry| entry.filesystem == filesystem)
      .filter_map(|entry| {
        let rest = if parent.is_empty() {
          entry.path
        } else {
          entry.path.strip_prefix(parent)?.strip_prefix('/')?
        };
        rest.split('/').next().map(str::to_string)
      })
      .collect::<HashSet<_>>();
    if names.is_empty() {
      Listed::Nothing
    } else {
      Listed::Names(names)
    }
  }

  /// [Scope::explicit_ids] without the subtree and path entries:
  /// the resources it holds whole now, the environments below its
  /// subtrees included.
  pub(crate) fn resource_ids(&self) -> Vec<String> {
    self
      .explicit_ids()
      .into_iter()
      .filter(|id| {
        subtree_anchor(id).is_none() && path_entry(id).is_none()
      })
      .collect()
  }

  /// The path entries the scope holds, as written, sorted.
  pub(crate) fn paths(&self) -> Vec<String> {
    self
      .explicit_ids()
      .into_iter()
      .filter(|id| path_entry(id).is_some())
      .collect()
  }

  /// The scope with each path entry replaced by its filesystem: what
  /// `filesystem:list` applies to, a path entry's holder listing the
  /// filesystem.
  fn containers_listed(&self) -> Scope {
    match self {
      Scope::Ids(ids) => Scope::Ids(
        ids
          .iter()
          .map(|id| match path_entry(id) {
            Some(entry) => entry.filesystem.to_string(),
            None => id.clone(),
          })
          .collect(),
      ),
      other => other.clone(),
    }
  }

  /// The anchors of the subtree entries (`<id>/*`) the scope holds,
  /// sorted: it covers every environment below each.
  pub(crate) fn subtrees(&self) -> Vec<String> {
    self
      .explicit_ids()
      .iter()
      .filter_map(|entry| stated_subtree(entry))
      .map(str::to_string)
      .collect()
  }

  /// The ids the scope names itself, sorted: a kind it covers
  /// whole names none (see [Scope::all_kinds]). An environment
  /// scope's subtree entries are among them (see
  /// [Scope::resource_ids]).
  pub(crate) fn explicit_ids(&self) -> Vec<String> {
    let mut ids = match self {
      Scope::All => Vec::new(),
      Scope::Ids(ids) => ids.iter().cloned().collect(),
      Scope::Containers {
        environments,
        filesystems,
      } => [environments, filesystems]
        .iter()
        .flat_map(|part| part.explicit_ids())
        .collect(),
    };
    ids.sort();
    ids
  }

  /// The container kinds a checkpoint capability's scope covers
  /// whole, while it does not cover both (then it is `All`).
  pub(crate) fn all_kinds(&self) -> Vec<ScopeKind> {
    match self {
      Scope::Containers {
        environments,
        filesystems,
      } => [
        (environments, ScopeKind::Environment),
        (filesystems, ScopeKind::Filesystem),
      ]
      .into_iter()
      .filter(|(part, _)| matches!(&***part, Scope::All))
      .map(|(_, kind)| kind)
      .collect(),
      _ => Vec::new(),
    }
  }

  /// Widens the scope by `other`. Everything absorbs any ids, and a
  /// checkpoint capability's scope widens each kind on its own.
  pub(crate) fn extend(&mut self, other: &Scope) {
    match (&mut *self, other) {
      (Scope::All, _) => {}
      (_, Scope::All) => *self = Scope::All,
      (Scope::Ids(ids), Scope::Ids(other)) => {
        ids.extend(other.iter().cloned())
      }
      (this, other) => {
        let (mut environments, mut filesystems) =
          this.container_parts();
        let (other_environments, other_filesystems) =
          other.container_parts();
        environments.extend(&other_environments);
        filesystems.extend(&other_filesystems);
        *this = Scope::containers(environments, filesystems);
      }
    }
  }
}

/// Whether a principal of `groups` falls within `managed`, the
/// managed groups of an identity capability: each of its groups is
/// among them, named or below a prefix entry ([reaches_group]), and
/// it has one. A principal of no group falls within every group
/// alone.
pub(crate) fn within(managed: &Scope, groups: &[String]) -> bool {
  match managed {
    Scope::All => true,
    managed => {
      !groups.is_empty()
        && groups.iter().all(|group| managed.contains_group(group))
    }
  }
}

/// What a client may do: for each capability, where it holds it.
/// Resolved once per request ([Access::of]). The request-level gate
/// asks [Access::require], single resources [Access::allows] /
/// [Access::ensure], and the SQL filters of the listings take
/// [Access::granted].
#[derive(Debug, Clone)]
pub enum Access {
  /// An admin: every capability on everything, and the powers only
  /// an admin holds, which no capability grants.
  Admin,
  /// What the client's enabled policies and implied access grant
  /// (see [Grants::access]).
  Granted(HashMap<Capability, Scope>),
}

static ALL: Scope = Scope::All;

impl Access {
  /// The access of `client`: from its flags, else from its groups'
  /// grants, implied access following the Core config for its kind
  /// ([implied_group_access]). Onboarding and recovery key clients
  /// hold no groups (FORBIDDEN, see [client_groups]).
  pub async fn of(client: &Client) -> mogh_error::Result<Access> {
    if let Some(access) = Access::of_flags(client) {
      return Ok(access);
    }
    Ok(client_grants(client).await?.access())
  }

  /// The access the admin flag gives alone, without a policy
  /// query: None for everyone the policies decide for.
  fn of_flags(client: &Client) -> Option<Access> {
    client.is_admin_user().then_some(Access::Admin)
  }

  /// Where the client holds `capability`. None when it holds it
  /// nowhere.
  pub fn scope(&self, capability: Capability) -> Option<&Scope> {
    match self {
      Access::Admin => Some(&ALL),
      Access::Granted(grants) => {
        grants.get(&capability).filter(|scope| !scope.is_empty())
      }
    }
  }

  /// Whether the client holds `capability` on anything.
  pub fn holds(&self, capability: Capability) -> bool {
    self.scope(capability).is_some()
  }

  /// Every capability the client holds, with where, in catalog
  /// order (see `GetMyAccess`). The managed groups are served as
  /// written, each one in `ids` (a group may be named like a
  /// resource id, a subtree or a path entry: see
  /// [Access::group_entries]).
  pub fn grants(&self) -> Vec<CapabilityGrant> {
    Capability::iter()
      .filter_map(|capability| {
        let scope = self.scope(capability)?;
        let groups =
          capability.scope_kind() == ScopeKind::ManagedGroup;
        Some(CapabilityGrant {
          capability,
          all: matches!(scope, Scope::All),
          ids: if groups {
            scope.explicit_ids()
          } else {
            scope.resource_ids()
          },
          subtrees: if groups {
            Vec::new()
          } else {
            scope.subtrees()
          },
          paths: if groups { Vec::new() } else { scope.paths() },
          all_kinds: scope.all_kinds(),
        })
      })
      .collect()
  }

  /// Whether the client holds `capability` on everything.
  pub fn everywhere(&self, capability: Capability) -> bool {
    matches!(self.scope(capability), Some(Scope::All))
  }

  /// Whether the client holds `capability` on every resource of
  /// `kind` (an environment or a filesystem kind), current and
  /// future: everything, or that kind of a checkpoint capability's
  /// scope held whole ([Scope::all_kinds]). What holding it on a
  /// resource not created yet takes when nothing narrower can name
  /// it (a new filesystem, a new top level environment).
  pub fn every(
    &self,
    capability: Capability,
    kind: ScopeKind,
  ) -> bool {
    self.scope(capability).is_some_and(|scope| {
      matches!(scope, Scope::All) || scope.all_kinds().contains(&kind)
    })
  }

  /// Whether the client holds `capability` on every environment
  /// below `parent`, current and future (a subtree entry at or above
  /// it, `<id>/*`), or on every environment: what holding it on an
  /// environment a create puts under `parent` takes, the new id
  /// being in no scope yet. A top level one (`None`) takes every
  /// environment ([Access::every]).
  pub fn allows_new_environment(
    &self,
    capability: Capability,
    parent: Option<&EnvironmentId>,
  ) -> bool {
    match parent {
      None => self.every(capability, ScopeKind::Environment),
      Some(parent) => {
        self.every(capability, ScopeKind::Environment)
          || self.scope(capability).is_some_and(|scope| {
            scope.covers_resource(&format!(
              "{}{SUBTREE_SUFFIX}",
              parent.id_str()
            ))
          })
      }
    }
  }

  /// Whether the client holds `capability` somewhere in `filesystem`:
  /// whole, or on a path inside it (see [Scope::touches]). The gate
  /// of the node requests before the node is known: a filesystem the
  /// client reaches nothing in is the same 403 whether or not it
  /// exists.
  pub fn touches(
    &self,
    capability: Capability,
    filesystem: &FilesystemId,
  ) -> bool {
    self
      .scope(capability)
      .is_some_and(|scope| scope.touches(filesystem.id_str()))
  }

  /// How far `capability` reaches into `filesystem`, as entries to
  /// compare: the filesystem's id when it is held whole, else the
  /// path entries held in it as the policies state them
  /// (`<id>/<path>`, `<id>/<path>/*`), sorted. Empty when nothing of
  /// it is held. What a device's mounts of the filesystem are served
  /// follows it (see `ws::registry::Interest::file_reach`).
  pub fn reach_into(
    &self,
    capability: Capability,
    filesystem: &FilesystemId,
  ) -> Vec<String> {
    let Some(scope) = self.scope(capability) else {
      return Vec::new();
    };
    let id = filesystem.id_str();
    if scope.contains(id) {
      return vec![id.to_string()];
    }
    scope
      .paths()
      .into_iter()
      .filter(|entry| {
        path_entry(entry).is_some_and(|entry| entry.filesystem == id)
      })
      .collect()
  }

  /// FORBIDDEN unless [Access::touches].
  pub fn ensure_touches(
    &self,
    capability: Capability,
    filesystem: &FilesystemId,
  ) -> mogh_error::Result<()> {
    if self.touches(capability, filesystem) {
      return Ok(());
    }
    Err(denied(capability))
  }

  /// Whether the client holds `capability` on the node at `path` of
  /// `filesystem` (see [Scope::covers_path]).
  pub fn allows_path(
    &self,
    capability: Capability,
    filesystem: &FilesystemId,
    path: &str,
  ) -> bool {
    self.scope(capability).is_some_and(|scope| {
      scope.covers_path(filesystem.id_str(), path)
    })
  }

  /// FORBIDDEN unless [Access::allows_path].
  pub fn ensure_path(
    &self,
    capability: Capability,
    filesystem: &FilesystemId,
    path: &str,
  ) -> mogh_error::Result<()> {
    if self.allows_path(capability, filesystem, path) {
      return Ok(());
    }
    Err(denied(capability))
  }

  /// Whether the client holds `capability` on the node at `path` of
  /// `filesystem` and, for a folder (`folder`), on everything below
  /// it, current and future: what changing a whole folder (a rename,
  /// a move, an archive, a purge, a restore) takes.
  pub fn allows_tree(
    &self,
    capability: Capability,
    filesystem: &FilesystemId,
    path: &str,
    folder: bool,
  ) -> bool {
    self.scope(capability).is_some_and(|scope| {
      let filesystem = filesystem.id_str();
      scope.covers_path(filesystem, path)
        && (!folder || scope.covers_below(filesystem, path))
    })
  }

  /// FORBIDDEN unless [Access::allows_tree].
  pub fn ensure_tree(
    &self,
    capability: Capability,
    filesystem: &FilesystemId,
    path: &str,
    folder: bool,
  ) -> mogh_error::Result<()> {
    if self.allows_tree(capability, filesystem, path, folder) {
      return Ok(());
    }
    Err(denied(capability))
  }

  /// Whether the client holds `capability` on everything below the
  /// folder at `path` of `filesystem`, current and future (see
  /// [Scope::covers_below]): what a sync into the folder takes.
  pub fn allows_below(
    &self,
    capability: Capability,
    filesystem: &FilesystemId,
    path: &str,
  ) -> bool {
    self.scope(capability).is_some_and(|scope| {
      scope.covers_below(filesystem.id_str(), path)
    })
  }

  /// FORBIDDEN unless [Access::allows_below].
  pub fn ensure_below(
    &self,
    capability: Capability,
    filesystem: &FilesystemId,
    path: &str,
  ) -> mogh_error::Result<()> {
    if self.allows_below(capability, filesystem, path) {
      return Ok(());
    }
    Err(denied(capability))
  }

  /// Whether the client lists the node at `path` of `filesystem` as
  /// the way down to a path it holds `capability` on, without
  /// holding it on the node (see [Scope::on_way_to]).
  pub fn on_way_to(
    &self,
    capability: Capability,
    filesystem: &FilesystemId,
    path: &str,
  ) -> bool {
    self
      .scope(capability)
      .is_some_and(|scope| scope.on_way_to(filesystem.id_str(), path))
  }

  /// The children of the folder at `parent` of `filesystem` the
  /// client lists with `capability` (see [Scope::names_under]).
  pub fn names_under(
    &self,
    capability: Capability,
    filesystem: &FilesystemId,
    parent: &str,
  ) -> Listed {
    match self.scope(capability) {
      None => Listed::Nothing,
      Some(scope) => scope.names_under(filesystem.id_str(), parent),
    }
  }

  /// Where the client holds `capability` on files, for the SQL
  /// filters of the listings: the filesystems held whole (None for
  /// every filesystem), and the path entries by filesystem.
  pub fn file_scope(&self, capability: Capability) -> FileScope {
    let Some(scope) = self.scope(capability) else {
      return FileScope {
        filesystems: Some(Vec::new()),
        paths: HashMap::new(),
      };
    };
    if matches!(scope, Scope::All) {
      return FileScope {
        filesystems: None,
        paths: HashMap::new(),
      };
    }
    let mut paths =
      HashMap::<FilesystemId, Vec<(String, bool)>>::new();
    for entry in scope.path_entries() {
      paths
        .entry(FilesystemId(entry.filesystem.to_string()))
        .or_default()
        .push((entry.path.to_string(), entry.descendants));
    }
    let filesystems = scope
      .resource_ids()
      .into_iter()
      .map(FilesystemId)
      .collect::<Vec<_>>();
    for filesystem in &filesystems {
      paths.remove(filesystem);
    }
    FileScope {
      filesystems: Some(filesystems),
      paths,
    }
  }

  /// Whether the client holds `capability` on the resource `id`.
  pub fn allows<Id: ResourceId>(
    &self,
    capability: Capability,
    id: &Id,
  ) -> bool {
    self
      .scope(capability)
      .is_some_and(|scope| scope.contains(id.id_str()))
  }

  /// The ids the client holds `capability` on: None when it holds it
  /// on everything, an empty set when it holds it nowhere. Of a
  /// checkpoint capability, a container kind held whole is left out
  /// ([Scope::Containers]): its checks go through [Access::allows].
  pub fn ids(
    &self,
    capability: Capability,
  ) -> Option<HashSet<String>> {
    match self.scope(capability) {
      Some(Scope::All) => None,
      Some(scope) => Some(scope.resource_ids().into_iter().collect()),
      None => Some(HashSet::new()),
    }
  }

  /// [Access::ids] for a capability scoped by managed groups:
  /// every entry as written. A group may legally be named like a
  /// resource id or an id-prefixed path, and a `<prefix>/*` entry
  /// goes to SQL's `within_groups` as it is — the subtree / path
  /// spellings dropped by [Scope::resource_ids] are resource-scope
  /// syntax, not the group scopes'.
  pub fn group_entries(
    &self,
    capability: Capability,
  ) -> Option<HashSet<String>> {
    match self.scope(capability) {
      Some(Scope::All) => None,
      Some(scope) => Some(scope.explicit_ids().into_iter().collect()),
      None => Some(HashSet::new()),
    }
  }

  /// [Access::ids] as typed ids, for the listings' SQL filters.
  pub fn granted<Id: ResourceId>(
    &self,
    capability: Capability,
  ) -> Option<Vec<Id>> {
    self
      .ids(capability)
      .map(|ids| ids.into_iter().map(Id::from_id_string).collect())
  }

  /// The request-level gate: FORBIDDEN unless the client holds
  /// `capability` on something. Which resources it reaches is the
  /// handler's check.
  pub fn require(
    &self,
    capability: Capability,
  ) -> mogh_error::Result<()> {
    if self.holds(capability) {
      return Ok(());
    }
    Err(denied(capability))
  }

  /// The ids of `ids` the client holds `capability` on, in their
  /// order: the batch rule, which skips only permission failures.
  /// The granted ids are canonical, so an id is checked as it
  /// decodes (see `same_id`), and one that does not decode is a
  /// 400.
  pub fn permitted<Id: ResourceId>(
    &self,
    capability: Capability,
    ids: Vec<Id>,
  ) -> mogh_error::Result<Vec<Id>> {
    let mut permitted = Vec::with_capacity(ids.len());
    for id in ids {
      let canonical =
        Id::from_u128(crate::db::sql::id_uuid(&id)?.as_u128());
      if self.allows(capability, &canonical) {
        permitted.push(id);
      } else {
        // A batch leaves it out: its record says why.
        crate::audit::refused_in_batch(&canonical);
      }
    }
    Ok(permitted)
  }

  /// FORBIDDEN unless the client holds one of `capabilities` on
  /// something: the gate of a request whose parts take different
  /// capabilities (a rename, a move, the other fields), checked
  /// before its lookup.
  pub fn require_any(
    &self,
    capabilities: &[Capability],
  ) -> mogh_error::Result<()> {
    if capabilities
      .iter()
      .any(|capability| self.holds(*capability))
    {
      return Ok(());
    }
    Err(denied_any(capabilities))
  }

  /// FORBIDDEN unless the client holds one of `capabilities` on
  /// `id`.
  pub fn ensure_any<Id: ResourceId>(
    &self,
    capabilities: &[Capability],
    id: &Id,
  ) -> mogh_error::Result<()> {
    if capabilities
      .iter()
      .any(|capability| self.allows(*capability, id))
    {
      return Ok(());
    }
    Err(denied_any(capabilities))
  }

  /// [Access::permitted] for a request whose ids take one of
  /// `capabilities` (a delete: `:delete` on an active row, `:purge`
  /// on an archived one).
  pub fn permitted_any<Id: ResourceId>(
    &self,
    capabilities: &[Capability],
    ids: Vec<Id>,
  ) -> mogh_error::Result<Vec<Id>> {
    let mut permitted = Vec::with_capacity(ids.len());
    for id in ids {
      let canonical =
        Id::from_u128(crate::db::sql::id_uuid(&id)?.as_u128());
      if capabilities
        .iter()
        .any(|capability| self.allows(*capability, &canonical))
      {
        permitted.push(id);
      } else {
        // A batch leaves it out: its record says why.
        crate::audit::refused_in_batch(&canonical);
      }
    }
    Ok(permitted)
  }

  /// FORBIDDEN unless the client holds `capability` on `id`.
  pub fn ensure<Id: ResourceId>(
    &self,
    capability: Capability,
    id: &Id,
  ) -> mogh_error::Result<()> {
    if self.allows(capability, id) {
      return Ok(());
    }
    Err(denied(capability))
  }

  /// Whether a reference (id or name) resolving to no active
  /// resource is refused FORBIDDEN rather than NOT_FOUND (see
  /// [permitted_environment]): to a client holding `capability` on
  /// specific resources alone, unless it is the id of one it holds
  /// it on (archived since: a purge drops the grant), which tells
  /// it nothing it does not already know. Only a policy grant
  /// outlives the archive: implied access covers active resources
  /// alone, so an archived one is FORBIDDEN to a client only
  /// implied it.
  pub fn hides_missing<Id: ResourceId>(
    &self,
    capability: Capability,
    reference: &str,
  ) -> bool {
    !matches!(self.scope(capability), Some(Scope::All))
      && !crate::db::sql::maybe_id::<Id>(reference).is_some_and(
        |id| self.allows(capability, &Id::from_u128(id.as_u128())),
      )
  }

  /// [Access::hides_missing] for a capability scoped by managed
  /// groups (`user:read`, `policy:read`, ...): whether a user or
  /// policy reference naming nothing is refused [outside] rather
  /// than NOT_FOUND, to a client holding `capability` on named
  /// groups alone. A holder on every group reaches every such
  /// target anyway (an admin user aside, which is no secret to it)
  /// and gets the real 404.
  pub fn hides_missing_target(&self, capability: Capability) -> bool {
    self
      .scope(capability)
      .is_some_and(|scope| !matches!(scope, Scope::All))
  }

  /// The capabilities of `kinds` the client holds on `id`, in
  /// catalog order: what an environment or filesystem record tells
  /// the client it may do there.
  pub fn capabilities_on<Id: ResourceId>(
    &self,
    id: &Id,
    kinds: &[ScopeKind],
  ) -> Vec<Capability> {
    Capability::iter()
      .filter(|capability| kinds.contains(&capability.scope_kind()))
      .filter(|capability| self.allows(*capability, id))
      .collect()
  }

  /// Fills the per-client capabilities of environment records.
  pub fn mark_environments<'a>(
    &self,
    environments: impl IntoIterator<Item = &'a mut EnvironmentRecord>,
  ) {
    for environment in environments {
      environment.capabilities = self.capabilities_on(
        &environment.id,
        &[ScopeKind::Environment, ScopeKind::Container],
      );
    }
  }

  /// Fills the per-client capabilities of filesystem records.
  pub fn mark_filesystems<'a>(
    &self,
    filesystems: impl IntoIterator<Item = &'a mut FilesystemRecord>,
  ) {
    for filesystem in filesystems {
      filesystem.capabilities = self.capabilities_on(
        &filesystem.id,
        &[ScopeKind::Filesystem, ScopeKind::Container],
      );
    }
  }
}

/// What a request needs of its client, declared for every request
/// (`WriteRequest::requirement`, `ReadRequest::requirement`): a new
/// request does not compile until it says. The handlers check it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Requirement {
  /// The capability, on the request's target. Fields reaching into
  /// another area need that area's capability as well, which the
  /// handler checks.
  Capability(Capability),
  /// The list of a checkpoint's target: `file:list` for a file's
  /// checkpoint, `secret:list` for a secret's.
  CheckpointList,
  /// The read of a checkpoint's target: `file:read` for a file's
  /// checkpoint, `secret:read` for a secret's.
  CheckpointRead,
  /// Nothing on the client's own user (its sessions, its keys), the
  /// capability on another user's.
  OwnOr(Capability),
  /// Any capability scoped by managed groups (`user:*`, `device:*`,
  /// `onboarding_key:*`, `policy:*`, `user:assign`, ...): the
  /// client lists the groups it manages through any of them.
  ManagedGroups,
  /// An admin alone.
  Admin,
  /// No capability: the client's own session and credentials (a
  /// device's keys, a recovery, api tokens, its own keys).
  SelfService,
  /// No capability: what every client may read (the version, the
  /// Core's info and the capability catalog).
  Open,
}

/// The identity capabilities (`device:*`, `onboarding_key:*`,
/// `user:*`) reach a principal whose groups all fall within the
/// caller's managed groups. A principal of no group is reached by
/// the capability on every group alone: managing one group never
/// reaches the principals outside every group. The subset rule
/// compares two accesses.
impl Access {
  /// Whether the identity `capability` reaches a principal of
  /// `groups`.
  pub fn reaches(
    &self,
    capability: Capability,
    groups: &[String],
  ) -> bool {
    self
      .scope(capability)
      .is_some_and(|managed| within(managed, groups))
  }

  /// FORBIDDEN unless the identity `capability` reaches a principal
  /// of `groups` (see [Access::reaches]): the groups a REQUEST
  /// gives (a new principal's, the groups an update sets, a group
  /// it names), which the refusal names, the client having sent
  /// them. The groups of a principal that exists go through
  /// [Access::ensure_reaches_target].
  pub fn ensure_reaches(
    &self,
    capability: Capability,
    groups: &[String],
  ) -> mogh_error::Result<()> {
    if self.reaches(capability, groups) {
      return Ok(());
    }
    if !self.holds(capability) {
      return Err(denied(capability));
    }
    if groups.is_empty() {
      return Err(
        mogh_error::anyhow::anyhow!(
          "Permission denied: a principal of no group takes \
          '{capability}' on every group"
        )
        .status_code(StatusCode::FORBIDDEN),
      );
    }
    Err(
      mogh_error::anyhow::anyhow!(
        "Permission denied: '{capability}' reaches the principals of \
        your managed groups alone, and these groups are not all \
        among them: {}",
        groups.join(", ")
      )
      .status_code(StatusCode::FORBIDDEN),
    )
  }

  /// FORBIDDEN unless the identity or policy `capability` reaches
  /// the existing principal or policy of `groups` (see
  /// [Access::reaches]): a user, a device, an onboarding key, the
  /// device of a recovery key, a stored policy. The refusal is the
  /// fixed [outside], whatever the groups (a policy for everyone or
  /// of no group included): a client outside them is not to learn
  /// which groups the target is in, which the scoped reads
  /// (ListGroups, ListPolicies, GetUser) keep from it, nor tell an
  /// existing target from a missing one by the answer's text. The
  /// groups a request gives go through [Access::ensure_reaches] /
  /// [Access::ensure_reaches_policy], which name them.
  pub fn ensure_reaches_target(
    &self,
    capability: Capability,
    groups: &[String],
  ) -> mogh_error::Result<()> {
    if self.reaches(capability, groups) {
      return Ok(());
    }
    if !self.holds(capability) {
      return Err(denied(capability));
    }
    Err(outside())
  }

  /// FORBIDDEN unless the policy `capability` reaches a policy of
  /// `groups`: they all fall within the client's managed groups, as
  /// a principal's do (see [Access::reaches]). A policy for everyone
  /// (`*`) or of no group takes the capability on every group. For
  /// the groups a REQUEST gives the policy, which the refusal names;
  /// a stored policy's go through [Access::ensure_reaches_target].
  pub fn ensure_reaches_policy(
    &self,
    capability: Capability,
    groups: &[String],
  ) -> mogh_error::Result<()> {
    if self.reaches(capability, groups) {
      return Ok(());
    }
    if !self.holds(capability) {
      return Err(denied(capability));
    }
    if groups.is_empty()
      || groups.iter().any(|group| group == SCOPE_ALL)
    {
      return Err(
        mogh_error::anyhow::anyhow!(
          "Permission denied: a policy of no group, or for \
          everyone, takes '{capability}' on every group"
        )
        .status_code(StatusCode::FORBIDDEN),
      );
    }
    Err(
      mogh_error::anyhow::anyhow!(
        "Permission denied: '{capability}' reaches the policies of \
        your managed groups alone, and these groups are not all \
        among them: {}",
        groups.join(", ")
      )
      .status_code(StatusCode::FORBIDDEN),
    )
  }

  /// The principals the identity `capability` reaches (see
  /// [Access::reaches]), None when it holds it nowhere.
  pub fn principals_reached(
    &self,
    capability: Capability,
  ) -> Option<Principals> {
    let groups = match self.scope(capability)? {
      Scope::All => None,
      scope => Some(scope.explicit_ids()),
    };
    Some(Principals {
      groups,
      admins: matches!(self, Access::Admin),
    })
  }

  /// The groups the client manages through its identity and
  /// policy capabilities (the `:list` ones aside, which show
  /// records alone): None when it holds none of them, `Some(None)`
  /// for every group.
  pub fn managed_groups(&self) -> Option<Option<HashSet<String>>> {
    let mut managed: Option<Option<HashSet<String>>> = None;
    for capability in Capability::iter().filter(|capability| {
      capability.scope_kind() == ScopeKind::ManagedGroup
        && capability.verb() != "list"
    }) {
      match (self.scope(capability), &mut managed) {
        (None, _) => {}
        (Some(Scope::All), _) => return Some(None),
        (Some(scope), Some(Some(groups))) => {
          groups.extend(scope.explicit_ids())
        }
        (Some(scope), managed) => {
          *managed =
            Some(Some(scope.explicit_ids().into_iter().collect()))
        }
      }
    }
    managed
  }

  /// Whether the client holds any capability of `area` on `id`:
  /// what the Vault api's refusals go by, which never tell an
  /// environment the client holds nothing on from a missing one.
  pub fn allows_area<Id: ResourceId>(
    &self,
    area: &str,
    id: &Id,
  ) -> bool {
    Capability::iter()
      .filter(|capability| capability.area() == area)
      .any(|capability| self.allows(capability, id))
  }

  /// Whether the client holds a capability of `area` on everything
  /// of its kind.
  pub fn everywhere_in_area(&self, area: &str) -> bool {
    Capability::iter()
      .filter(|capability| capability.area() == area)
      .any(|capability| self.everywhere(capability))
  }

  /// The subset rule: FORBIDDEN unless the client holds everything
  /// `granted` grants, naming what it lacks. Granting is never
  /// more than holding: a policy, a role or a group assignment
  /// written by the client.
  pub fn ensure_covers(
    &self,
    granted: &Access,
  ) -> mogh_error::Result<()> {
    let Access::Granted(grants) = granted else {
      return match self {
        Access::Admin => Ok(()),
        _ => Err(
          mogh_error::anyhow::anyhow!(
            "Permission denied: only an admin grants everything"
          )
          .status_code(StatusCode::FORBIDDEN),
        ),
      };
    };
    let mut missing = grants
      .iter()
      .filter_map(|(capability, scope)| {
        let held = self.scope(*capability);
        let lacking = lacking(capability.scope_kind(), held, scope)?;
        Some(if held.is_none() && matches!(scope, Scope::Ids(_)) {
          format!("'{capability}'")
        } else {
          format!("'{capability}' on {}", lacking.join(", "))
        })
      })
      .collect::<Vec<_>>();
    if missing.is_empty() {
      return Ok(());
    }
    missing.sort();
    Err(
      mogh_error::anyhow::anyhow!(
        "Permission denied: this grants what you do not hold: {}",
        missing.join("; ")
      )
      .status_code(StatusCode::FORBIDDEN),
    )
  }

  /// What this access grants beyond `before`: the subset rule's view
  /// of a policy update, which is checked on what it adds.
  pub fn added_over(&self, before: &Access) -> Access {
    let Access::Granted(grants) = self else {
      return self.clone();
    };
    Access::Granted(
      grants
        .iter()
        .filter_map(|(capability, scope)| {
          let added = beyond(
            capability.scope_kind(),
            before.scope(*capability),
            scope,
          );
          (!added.is_empty()).then_some((*capability, added))
        })
        .collect(),
    )
  }
}

/// What of `wanted` a holder of `held` lacks: the ids, `everything`,
/// or for a checkpoint capability (compared kind by kind) `every
/// environment` / `every filesystem`. None when it holds all of it.
/// The entries are read with the spellings of `kind`'s scope (see
/// [Scope::covers]).
fn lacking(
  kind: ScopeKind,
  held: Option<&Scope>,
  wanted: &Scope,
) -> Option<Vec<String>> {
  let lacking = match (held, wanted) {
    _ if wanted.is_empty() => Vec::new(),
    (Some(Scope::All), _) => Vec::new(),
    (_, Scope::Containers { .. })
    | (Some(Scope::Containers { .. }), Scope::All) => {
      let held = held.map(Scope::container_parts);
      let (environments, filesystems) = wanted.container_parts();
      let mut lacking = Vec::new();
      for (held, wanted, every) in [
        (
          held.as_ref().map(|(e, _)| e),
          environments,
          "every environment",
        ),
        (
          held.as_ref().map(|(_, f)| f),
          filesystems,
          "every filesystem",
        ),
      ] {
        match (held, wanted) {
          (Some(Scope::All), _) => {}
          (_, Scope::All) => lacking.push(String::from(every)),
          (held, wanted) => {
            lacking.extend(wanted.explicit_ids().into_iter().filter(
              |id| !held.is_some_and(|held| held.covers(kind, id)),
            ))
          }
        }
      }
      lacking
    }
    (_, Scope::All) => vec![String::from("everything")],
    (held, wanted) => wanted
      .explicit_ids()
      .into_iter()
      .filter(|id| !held.is_some_and(|held| held.covers(kind, id)))
      .collect(),
  };
  (!lacking.is_empty()).then_some(lacking)
}

/// What `scope` covers beyond `before`: the subset rule's view of an
/// update. A checkpoint capability's scope is compared kind by kind,
/// the entries read with the spellings of `kind`'s scope (see
/// [Scope::covers]).
fn beyond(
  kind: ScopeKind,
  before: Option<&Scope>,
  scope: &Scope,
) -> Scope {
  match (before, scope) {
    (Some(Scope::All), _) => Scope::Ids(HashSet::new()),
    (None, scope) => scope.clone(),
    (Some(before), Scope::Containers { .. })
    | (Some(before @ Scope::Containers { .. }), Scope::All) => {
      let (before_environments, before_filesystems) =
        before.container_parts();
      let (environments, filesystems) = scope.container_parts();
      Scope::containers(
        beyond(kind, Some(&before_environments), &environments),
        beyond(kind, Some(&before_filesystems), &filesystems),
      )
    }
    (Some(_), Scope::All) => Scope::All,
    (Some(before), Scope::Ids(ids)) => Scope::Ids(
      ids
        .iter()
        .filter(|id| !before.covers(kind, id))
        .cloned()
        .collect(),
    ),
  }
}

/// The subset rule on a group assignment: FORBIDDEN unless the
/// client holds what the groups `added` to a principal grant it
/// (their policies', and their implied access; for a device, its
/// secret and file capabilities alone). The policies for everyone
/// (`groups = ["*"]`) apply whatever the groups, so they are left
/// out.
pub async fn ensure_may_assign_groups(
  access: &Access,
  added: &[String],
  user: bool,
) -> mogh_error::Result<()> {
  if added.is_empty() || matches!(access, Access::Admin) {
    return Ok(());
  }
  let implied = implied_group_access();
  let implied = if user { implied.users } else { implied.devices };
  // Archived resources count: a restore gives them back to the
  // group's members of the day.
  let (policies, implied) =
    crate::db::query::policy::list_assignment_grants_for_groups(
      added, implied,
    )
    .await?;
  // A subtree entry stands for itself: holding it, or one above it,
  // covers what it covers now.
  let granted = Grants {
    policies,
    implied,
    user,
    subtrees: HashMap::new(),
  }
  .access();
  access.ensure_covers(&granted)
}

/// The naming rule. Implied access gives the principals of a group
/// the `reader` role's capabilities on the resource of the group's
/// name ([Grants::visit]): on the environment of that path
/// `secret:list`, `secret:read`, `environment:list` and
/// `mapping:list`, on the filesystem of that name `file:list`,
/// `file:read` and `filesystem:list` (a device the ones applying to
/// devices: the secret and file ones, and `filesystem:list`). So a
/// name a write gives (or gives back) to a resource must not grant
/// more than the client holds there: the client must hold every
/// capability implied access hands out on the resource `id`
/// ([implied_capabilities]: none while implied access is off for
/// users and devices), not only the value read. A rename, a move or
/// a restore checks the resource itself. A new environment under a
/// parent is checked on the parent, whose secrets it serves. A new
/// root environment or filesystem holds nothing a name could
/// grant, so a create needs no check.
///
/// `capability` is the value read of the resource's kind
/// (`secret:read` on an environment, `file:read` on a filesystem):
/// it picks the kind whose capabilities the rule takes.
pub fn may_name<Id: ResourceId>(
  access: &Access,
  capability: Capability,
  id: &Id,
) -> bool {
  lacks_for_name(access, implied_group_access(), capability, id)
    .is_empty()
}

/// FORBIDDEN unless the naming rule lets the client give a name to
/// the resource `id` (see [may_name]), naming what implied access
/// hands out there and what of it the client lacks.
pub fn ensure_naming<Id: ResourceId>(
  access: &Access,
  capability: Capability,
  id: &Id,
) -> mogh_error::Result<()> {
  naming_refusal(access, implied_group_access(), capability, id)
}

/// [ensure_naming] with the implied access as a parameter, so tests
/// can switch it per kind.
fn naming_refusal<Id: ResourceId>(
  access: &Access,
  implied: ImpliedGroupAccess,
  capability: Capability,
  id: &Id,
) -> mogh_error::Result<()> {
  let lacking = lacks_for_name(access, implied, capability, id);
  if lacking.is_empty() {
    return Ok(());
  }
  let quoted = |capabilities: &[Capability]| {
    capabilities
      .iter()
      .map(|capability| format!("'{capability}'"))
      .collect::<Vec<_>>()
      .join(", ")
  };
  Err(
    mogh_error::anyhow::anyhow!(
      "Permission denied: a group of this name gets {} here through \
      implied group access, so the name needs each of them here. \
      You lack {}",
      quoted(&implied_capabilities(implied, capability.scope_kind())),
      quoted(&lacking)
    )
    .status_code(StatusCode::FORBIDDEN),
  )
}

/// What of [implied_capabilities] the client lacks on the resource
/// `id`, of the kind `capability` picks (see [may_name]).
fn lacks_for_name<Id: ResourceId>(
  access: &Access,
  implied: ImpliedGroupAccess,
  capability: Capability,
  id: &Id,
) -> Vec<Capability> {
  implied_capabilities(implied, capability.scope_kind())
    .into_iter()
    .filter(|capability| !access.allows(*capability, id))
    .collect()
}

/// The capabilities implied access hands the principals of a group
/// on the resource of `kind` named like the group, as [Grants::visit]
/// grants them: the `reader` role's of that kind while it is on for
/// users, the ones applying to devices
/// ([Capability::applies_to_devices]) while it is on for devices
/// alone, none while it is off for both.
fn implied_capabilities(
  implied: ImpliedGroupAccess,
  kind: ScopeKind,
) -> Vec<Capability> {
  reader_capabilities()
    .iter()
    .copied()
    .filter(|capability| capability.scope_kind() == kind)
    .filter(|capability| {
      implied.users
        || (implied.devices && capability.applies_to_devices())
    })
    .collect()
}

/// The FORBIDDEN of a request whose parts the client holds none of
/// (see [Access::require_any]).
pub fn denied_any(capabilities: &[Capability]) -> mogh_error::Error {
  match capabilities {
    [capability] => denied(*capability),
    capabilities => mogh_error::anyhow::anyhow!(
      "Permission denied: this needs one of the capabilities {}",
      capabilities
        .iter()
        .map(|capability| format!("'{capability}'"))
        .collect::<Vec<_>>()
        .join(", ")
    )
    .status_code(StatusCode::FORBIDDEN),
  }
}

/// The FORBIDDEN of a principal or policy outside the client's
/// managed groups (see [Access::ensure_reaches_target]), and of a
/// missing one where a client of limited scope must not tell the
/// two apart (GetUser, GetPolicy, the inspection reads): one text,
/// naming no group.
pub fn outside() -> mogh_error::Error {
  mogh_error::anyhow::anyhow!(
    "Permission denied: outside your managed groups"
  )
  .status_code(StatusCode::FORBIDDEN)
}

/// The FORBIDDEN of a capability the client does not hold where it
/// needs it.
pub fn denied(capability: Capability) -> mogh_error::Error {
  mogh_error::anyhow::anyhow!(
    "Permission denied: this needs the '{capability}' capability"
  )
  .status_code(StatusCode::FORBIDDEN)
}

/// A policy's scope lists, ids (group names for `managed_groups`)
/// or `["*"]`.
pub struct PolicyScopes<'a> {
  pub environments: &'a [String],
  pub filesystems: &'a [String],
  pub encryption_keys: &'a [String],
  pub providers: &'a [String],
  pub managed_groups: &'a [String],
}

impl PolicyScopes<'_> {
  /// The scope list of `kind`: None for the global capabilities,
  /// and for a checkpoint's (either container list).
  fn of(&self, kind: ScopeKind) -> Option<&[String]> {
    match kind {
      ScopeKind::Environment => Some(self.environments),
      ScopeKind::Filesystem => Some(self.filesystems),
      ScopeKind::EncryptionKey => Some(self.encryption_keys),
      ScopeKind::Provider => Some(self.providers),
      ScopeKind::ManagedGroup => Some(self.managed_groups),
      ScopeKind::Container | ScopeKind::Global => None,
    }
  }

  /// Whether the policy holds a scope of `kind`.
  pub fn holds(&self, kind: ScopeKind) -> bool {
    match kind {
      ScopeKind::Container => {
        !self.environments.is_empty() || !self.filesystems.is_empty()
      }
      ScopeKind::Global => true,
      kind => self.of(kind).is_some_and(|ids| !ids.is_empty()),
    }
  }
}

/// What a policy grants: its capabilities and its roles'
/// (`role_capabilities`, as the role rows hold them), deduped, in
/// catalog order, leaving out each capability whose kind the policy
/// holds no scope of.
pub fn effective_capabilities(
  role_capabilities: &[Capability],
  capabilities: &[Capability],
  scopes: &PolicyScopes,
) -> Vec<Capability> {
  let mut effective = role_capabilities
    .iter()
    .copied()
    .chain(capabilities.iter().copied())
    .filter(|capability| scopes.holds(capability.scope_kind()))
    .collect::<Vec<_>>();
  effective.sort();
  effective.dedup();
  effective
}

/// What `lookup` finds of a user or policy by id or name, for a
/// read gated by `capability` (scoped by managed groups): to a
/// client holding it on named groups alone, a reference naming
/// nothing is the same FORBIDDEN ([outside]) as a target outside
/// its managed groups, so it cannot probe which usernames or policy
/// names exist outside them (see [Access::hides_missing_target]).
/// The caller checks the reach of what is found. One helper for
/// every such lookup (GetUser, GetPolicy, the inspection reads), so
/// the next one does not drift.
pub async fn find_target<T>(
  access: &Access,
  capability: Capability,
  lookup: impl Future<Output = mogh_error::Result<T>>,
) -> mogh_error::Result<T> {
  match lookup.await {
    Err(e)
      if e.status == StatusCode::NOT_FOUND
        && access.hides_missing_target(capability) =>
    {
      Err(outside())
    }
    found => found,
  }
}

/// An active filesystem by id or name (see
/// [crate::db::query::filesystem::get_filesystem]) the client holds
/// `capability` on, else FORBIDDEN. To a client holding it on
/// specific filesystems alone, a filesystem that does not exist is
/// the same FORBIDDEN as one it is not granted, so it cannot probe
/// which names exist outside its grants. An id a policy grants it
/// stays a 404 once archived (see [Access::hides_missing]), and
/// clients holding it everywhere see everything anyway and get the
/// 404. Like [permitted_environment].
pub async fn permitted_filesystem(
  access: &Access,
  capability: Capability,
  reference: &str,
) -> mogh_error::Result<FilesystemRecord> {
  match crate::db::query::filesystem::get_filesystem(
    reference.to_string(),
  )
  .await
  {
    Ok(filesystem) if access.allows(capability, &filesystem.id) => {
      Ok(filesystem)
    }
    Ok(_) => Err(denied(capability)),
    Err(e)
      if e.status == StatusCode::NOT_FOUND
        && access
          .hides_missing::<FilesystemId>(capability, reference) =>
    {
      Err(denied(capability))
    }
    Err(e) => Err(e),
  }
}

/// The encryption key by id, or active key by name (see
/// [crate::db::query::encryption_key::find_encryption_key]), the
/// client may use through the WrapKey / UnwrapKey api
/// (`encryption_key:wrap`), else FORBIDDEN. To a client holding it
/// on specific keys alone, a key that does not exist is the same
/// FORBIDDEN as one it is not granted, so it cannot probe which keys
/// exist, or hold the kms flag, outside its grants (an archived
/// key's name included; its id is found, and answers 409 to its
/// grantees). Clients holding it on every key get the 404. Like
/// [permitted_filesystem].
pub async fn usable_kms_key(
  access: &Access,
  reference: &str,
) -> mogh_error::Result<EncryptionKeyRecord> {
  permitted_encryption_key(
    access,
    Capability::EncryptionKeyWrap,
    reference,
  )
  .await
}

/// [usable_kms_key] for any key capability: the encryption key by
/// id, or active key by name, the client holds `capability` on, else
/// FORBIDDEN (one that does not exist too, to a client holding it on
/// specific keys alone).
pub async fn permitted_encryption_key(
  access: &Access,
  capability: Capability,
  reference: &str,
) -> mogh_error::Result<EncryptionKeyRecord> {
  match crate::db::query::encryption_key::find_encryption_key(
    reference,
  )
  .await
  {
    Ok(key) if access.allows(capability, &key.id) => Ok(key),
    Ok(_) => Err(denied(capability)),
    Err(e)
      if e.status == StatusCode::NOT_FOUND
        && access.hides_missing::<EncryptionKeyId>(
          capability, reference,
        ) =>
    {
      Err(denied(capability))
    }
    Err(e) => Err(e),
  }
}

/// What a non admin client's groups grant: the enabled policies
/// naming them (a user's, those of every user too), and the read
/// access they imply ([ImpliedGrants]).
pub(crate) struct Grants {
  policies: Vec<PolicyRecord>,
  implied: ImpliedGrants,
  /// For a user: else a device, which holds the secret and file
  /// capabilities alone.
  user: bool,
  /// The environments below the subtree entries (`<id>/*`) of the
  /// policies, by anchor id ([subtrees_of]). Empty for a look at
  /// what policies grant (the subset rule's), where a subtree entry
  /// stands for itself.
  subtrees: HashMap<String, Vec<String>>,
}

impl Grants {
  /// The grants of `policies` alone, for the subset rule's look at
  /// what a policy grants.
  pub(crate) fn of_policies(policies: Vec<PolicyRecord>) -> Grants {
    Grants {
      policies,
      implied: ImpliedGrants::default(),
      user: true,
      subtrees: HashMap::new(),
    }
  }

  /// `scope`, an environment scope, with each subtree entry
  /// (`<id>/*`) widened by the environments below its anchor
  /// ([Grants::subtrees]): their ids, and the marker telling their
  /// own subtrees are covered ([COVERED_SUFFIX]).
  fn expanded(&self, scope: Scope) -> Scope {
    let Scope::Ids(mut ids) = scope else {
      return scope;
    };
    let anchors = ids
      .iter()
      .filter_map(|entry| stated_subtree(entry))
      .map(str::to_string)
      .collect::<Vec<_>>();
    for anchor in anchors {
      for below in self.subtrees.get(&anchor).into_iter().flatten() {
        ids.insert(below.clone());
        ids.insert(format!("{below}{COVERED_SUFFIX}"));
      }
    }
    Scope::Ids(ids)
  }

  /// The [Access] the grants give: every grant [Grants::visit]
  /// reports, unioned per capability.
  pub(crate) fn access(&self) -> Access {
    let mut grants = HashMap::<Capability, Scope>::new();
    self.visit(|capability, scope, _| {
      grant(&mut grants, &[capability], scope)
    });
    Access::Granted(grants)
  }

  /// Every grant, with where it comes from. Each policy grants its
  /// effective capabilities (its own and its roles', see
  /// [effective_capabilities]) on the scope of each one's kind: an
  /// environment capability on the environments, a filesystem one
  /// on the filesystems, a checkpoint one on both (each kind on its
  /// own, so every environment reaches no filesystem), and
  /// `filesystem:list` on the filesystem of each path entry as well
  /// (a path entry's holder lists the filesystem). Implied access
  /// grants the `reader` role's capabilities on the environment
  /// whose path is a group's name and on the filesystem of its name.
  /// A device holds the capabilities that apply to it alone
  /// ([Capability::applies_to_devices]).
  fn visit(&self, mut sink: impl FnMut(Capability, &Scope, Origin)) {
    let implied = Origin { policy: None };
    let implied_environments = Scope::ids(&self.implied.environments);
    let implied_filesystems = Scope::ids(&self.implied.filesystems);
    for capability in reader_capabilities() {
      if !self.user && !capability.applies_to_devices() {
        continue;
      }
      let scope = match capability.scope_kind() {
        ScopeKind::Environment => &implied_environments,
        ScopeKind::Filesystem => &implied_filesystems,
        _ => continue,
      };
      sink(*capability, scope, implied);
    }
    for (index, policy) in self.policies.iter().enumerate() {
      let scope = |ids: &[String]| {
        Scope::of(ids.iter().any(|id| id == SCOPE_ALL), ids)
      };
      let environments = self.expanded(scope(&policy.environments));
      let filesystems = scope(&policy.filesystems);
      let listed_filesystems = filesystems.containers_listed();
      let encryption_keys = scope(&policy.encryption_keys);
      let providers = scope(&policy.providers);
      let managed_groups = scope(&policy.managed_groups);
      let containers =
        Scope::containers(environments.clone(), filesystems.clone());
      let origin = Origin {
        policy: Some(index),
      };
      for capability in &policy.effective_capabilities {
        if !self.user && !capability.applies_to_devices() {
          continue;
        }
        let scope = match capability.scope_kind() {
          ScopeKind::Environment => &environments,
          ScopeKind::Filesystem
            if *capability == Capability::FilesystemList =>
          {
            &listed_filesystems
          }
          ScopeKind::Filesystem => &filesystems,
          ScopeKind::Container => &containers,
          ScopeKind::EncryptionKey => &encryption_keys,
          ScopeKind::Provider => &providers,
          ScopeKind::ManagedGroup => &managed_groups,
          ScopeKind::Global => &ALL,
        };
        sink(*capability, scope, origin);
      }
    }
  }

  /// Every grant [Grants::access] unions, each policy's split by
  /// where the policy takes the capability from: its own list, and
  /// each role holding it. `roles` holds each policy's roles'
  /// capabilities, index aligned with the policies, then with each
  /// one's `roles`.
  pub(crate) fn sourced(
    &self,
    roles: &[Vec<Vec<Capability>>],
  ) -> Vec<SourcedGrant> {
    let mut sourced = Vec::<SourcedGrant>::new();
    self.visit(|capability, scope, origin| {
      if scope.is_empty() {
        return;
      }
      let sources = match origin.policy {
        None => vec![GrantSource::Implied],
        Some(policy) => {
          let mut sources = Vec::new();
          if self.policies[policy].capabilities.contains(&capability)
          {
            sources.push(GrantSource::Policy(policy));
          }
          for (role, held) in
            roles.get(policy).into_iter().flatten().enumerate()
          {
            if held.contains(&capability) {
              sources.push(GrantSource::Role { policy, role });
            }
          }
          // Without its roles' capabilities, the policy as a whole.
          if sources.is_empty() {
            sources.push(GrantSource::Policy(policy));
          }
          sources
        }
      };
      for source in sources {
        let listed = sourced.iter().any(|grant| {
          grant.capability == capability
            && grant.source == source
            && grant.scope == *scope
        });
        if !listed {
          sourced.push(SourcedGrant {
            capability,
            scope: scope.clone(),
            source,
          });
        }
      }
    });
    sourced
  }

  /// The policies the grants come from.
  pub(crate) fn policies(&self) -> &[PolicyRecord] {
    &self.policies
  }
}

/// Where a grant [Grants::visit] reports comes from.
#[derive(Debug, Clone, Copy)]
struct Origin {
  /// The index of the granting policy in [Grants::policies], None
  /// for implied group access.
  policy: Option<usize>,
}

/// The `reader` role's capabilities: what implied group access
/// grants (see [Grants::visit]).
fn reader_capabilities() -> &'static [Capability] {
  builtin_role("reader")
    .map(|role| role.flattened())
    .unwrap_or_default()
}

/// One grant of [Grants::sourced]: a capability on a scope, from a
/// policy's own capabilities, one of its roles, or implied group
/// access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SourcedGrant {
  pub capability: Capability,
  pub scope: Scope,
  pub source: GrantSource,
}

/// Where a [SourcedGrant] comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GrantSource {
  /// The policy at this index of the grants' policies: a capability
  /// it names itself.
  Policy(usize),
  /// The role at `role` of the policy at `policy` (index aligned
  /// with the policy's `roles`).
  Role { policy: usize, role: usize },
  /// Implied group access.
  Implied,
}

/// Widens each of `capabilities` in `grants` by `scope`.
fn grant(
  grants: &mut HashMap<Capability, Scope>,
  capabilities: &[Capability],
  scope: &Scope,
) {
  for capability in capabilities {
    grants
      .entry(*capability)
      .or_insert_with(|| Scope::Ids(HashSet::new()))
      .extend(scope);
  }
}

/// The groups a client's access derives from (see [Grants]).
/// Onboarding and recovery key clients have none (FORBIDDEN): they
/// only onboard / recover a device.
fn client_groups(client: &Client) -> mogh_error::Result<&[String]> {
  match client {
    Client::User(user) => Ok(&user.groups),
    Client::Device(device) => Ok(&device.groups),
    Client::OnboardingKey(_) => Err(
      mogh_error::anyhow::anyhow!(
        "OnboardingKey clients do not have policies"
      )
      .status_code(StatusCode::FORBIDDEN),
    ),
    Client::RecoveryKey(..) => Err(
      mogh_error::anyhow::anyhow!(
        "RecoveryKey clients do not have policies"
      )
      .status_code(StatusCode::FORBIDDEN),
    ),
  }
}

/// The [Grants] of a non admin client, implied access following the
/// Core config for the client's kind ([implied_group_access]).
async fn client_grants(
  client: &Client,
) -> mogh_error::Result<Grants> {
  client_grants_with(client, implied_group_access()).await
}

/// [client_grants] with the implied access as a parameter, so tests
/// can switch it per kind.
pub(crate) async fn client_grants_with(
  client: &Client,
  implied: ImpliedGroupAccess,
) -> mogh_error::Result<Grants> {
  grants_of(
    client_groups(client)?,
    implied.for_client(client),
    matches!(client, Client::User(_)),
  )
  .await
}

/// The [Grants] of `groups` for a `user` (else a device), the
/// implied half only with `implied`: [client_grants] with the
/// config flag as a parameter.
pub(crate) async fn grants_of(
  groups: &[String],
  implied: bool,
  user: bool,
) -> mogh_error::Result<Grants> {
  #[cfg(test)]
  let _ =
    GRANT_RESOLUTIONS.try_with(|count| count.set(count.get() + 1));
  let (policies, implied) =
    list_grants_for_groups(groups, implied).await?;
  let subtrees = subtrees_of(&policies).await?;
  Ok(Grants {
    policies,
    implied,
    user,
    subtrees,
  })
}

/// The environments below the subtree entries (`<id>/*`) of
/// `policies`, by anchor id: one query, none without a subtree
/// entry. Archived ones are included, like the ids a policy names:
/// a grant outlives the archive, and a restore asks for it.
async fn subtrees_of(
  policies: &[PolicyRecord],
) -> mogh_error::Result<HashMap<String, Vec<String>>> {
  let anchors = policies
    .iter()
    .flat_map(|policy| &policy.environments)
    .filter_map(|entry| stated_subtree(entry))
    .filter_map(crate::db::sql::maybe_id::<EnvironmentId>)
    .collect::<HashSet<_>>()
    .into_iter()
    .collect::<Vec<_>>();
  let mut subtrees = HashMap::<String, Vec<String>>::new();
  for (anchor, below) in
    crate::db::query::environment::descendants_of(&anchors).await?
  {
    subtrees
      .entry(EnvironmentId::from_u128(anchor.as_u128()).0)
      .or_default()
      .push(EnvironmentId::from_u128(below.as_u128()).0);
  }
  Ok(subtrees)
}

/// [grants_of] with each policy's roles' capabilities (index
/// aligned with the policies, then with each one's `roles`), for the
/// inspection reads ([Grants::sourced]).
pub(crate) async fn sourced_grants_of(
  groups: &[String],
  implied: bool,
  user: bool,
) -> mogh_error::Result<(Grants, Vec<Vec<Vec<Capability>>>)> {
  let (policies, implied) =
    list_grant_sources_for_groups(groups, implied).await?;
  let (policies, roles): (Vec<_>, _) = policies.into_iter().unzip();
  let subtrees = subtrees_of(&policies).await?;
  Ok((
    Grants {
      policies,
      implied,
      user,
      subtrees,
    },
    roles,
  ))
}

/// The filesystems the client lists (`filesystem:list`, implied by
/// any capability on one), each with the client's capabilities on
/// it (see [Access::mark_filesystems]).
pub async fn list_filesystems_for_client(
  client: &Client,
  terms: &[String],
  page: Page,
  sort: Sort<FilesystemSortBy>,
  provider: Option<&ProviderId>,
) -> mogh_error::Result<Vec<FilesystemRecord>> {
  let access = Access::of(client).await?;
  let mut filesystems = match access
    .granted::<FilesystemId>(Capability::FilesystemList)
  {
    None => list_all_filesystems(terms, page, sort, provider).await?,
    Some(filesystems) => {
      crate::db::query::filesystem::list_filesystems_by_ids(
        crate::db::sql::ids_uuid(&filesystems)?,
        terms,
        page,
        sort,
        provider,
      )
      .await?
    }
  };
  access.mark_filesystems(&mut filesystems);
  Ok(filesystems)
}

/// FORBIDDEN unless the client holds `capability` on the resource
/// `id`: [Access::ensure] on the client's access.
pub async fn ensure_permission<Id: ResourceId>(
  client: &Client,
  capability: Capability,
  id: &Id,
) -> mogh_error::Result<()> {
  Access::of(client).await?.ensure(capability, id)
}

/// What a delete by the client may do in `id` (the row, or its
/// container) (see [Purge]): archive an active row with `delete`
/// (`secret:delete`, `file:delete`, `environment:delete`, ...),
/// purge an archived one with `purge` (`secret:purge`,
/// `file:purge`, ...), each on its own. What it lacks, a single
/// delete refuses (403) and a batch leaves as it is.
pub fn delete_mode<Id: ResourceId>(
  access: &Access,
  delete: Capability,
  purge: Capability,
  id: &Id,
  batch: bool,
) -> Purge {
  delete_mode_by(
    access.allows(delete, id),
    access.allows(purge, id),
    batch,
  )
}

/// [delete_mode] from the decisions themselves: whether the client
/// may archive, and may purge (a node's, decided on its path).
pub fn delete_mode_by(
  may_archive: bool,
  may_purge: bool,
  batch: bool,
) -> Purge {
  let allowance = |allowed| {
    if allowed {
      Allowance::Allowed
    } else if batch {
      Allowance::Skipped
    } else {
      Allowance::Refused
    }
  };
  Purge {
    archive: allowance(may_archive),
    purge: allowance(may_purge),
  }
}

/// [client_interpolation_with] resolving the client's access
/// itself: the tests' entry.
#[cfg(test)]
pub async fn client_interpolation(
  client: &Client,
  interpolated: bool,
  environments: Vec<String>,
) -> mogh_error::Result<Interpolation> {
  if let Some(settled) =
    settled_interpolation(interpolated, &environments)
  {
    return Ok(settled);
  }
  let access = Access::of(client).await?;
  client_interpolation_with(&access, interpolated, environments).await
}

/// The interpolation a request asks for when it takes no lookup:
/// none, or interpolating with no environments.
fn settled_interpolation(
  interpolated: bool,
  environments: &[String],
) -> Option<Interpolation> {
  if !interpolated {
    return Some(Interpolation::Disabled);
  }
  environments.is_empty().then(|| Interpolation::Enabled {
    environments: Vec::new(),
  })
}

/// Resolves the interpolation settings on a request into the
/// [Interpolation] to decrypt nodes with: the requested
/// environments (by id or path, see
/// [crate::db::query::environment::resolve_environment_refs])
/// resolve to active environment ids (request order kept), the
/// client must hold `secret:read` on every requested environment
/// (by policy, or implied by a group of its path), and each is then
/// expanded to its ancestor chain (root first, see
/// [crate::db::query::environment::expand_ids_with_ancestors]) so a
/// child inherits its parents beneath its own secrets.
///
/// The check only applies when interpolating, and to the
/// *requested* environments: grants flow up (a client granted
/// `app/prod` reads what it inherits from `app`), never down. For
/// clients reading every environment (admins, `environments =
/// ["*"]`), references with no active environment simply resolve to
/// nothing; for other clients they are denied (no policy can grant
/// them).
pub async fn client_interpolation_with(
  access: &Access,
  interpolated: bool,
  environments: Vec<String>,
) -> mogh_error::Result<Interpolation> {
  if let Some(settled) =
    settled_interpolation(interpolated, &environments)
  {
    return Ok(settled);
  }
  let resolved =
    crate::db::query::environment::resolve_environment_refs(
      &environments,
    )
    .await?
    .into_iter()
    .map(|environment| environment.map(|environment| environment.id))
    .collect::<Vec<_>>();

  // Clients reading every environment skip the check.
  if access.ids(Capability::SecretRead).is_some() {
    // Each refused reference named once (the read dispatch bounds
    // how many a request names, and how long each is).
    let mut named = HashSet::new();
    let denied = environments
      .iter()
      .zip(&resolved)
      .filter(|(_, id)| {
        !id
          .as_ref()
          .is_some_and(|id| access.allows(Capability::SecretRead, id))
      })
      .map(|(reference, _)| reference.as_str())
      .filter(|reference| named.insert(*reference))
      .collect::<Vec<_>>();
    if !denied.is_empty() {
      return Err(
        mogh_error::anyhow::anyhow!(
          "Permission denied for environments: {}",
          denied.join(", ")
        )
        .status_code(StatusCode::FORBIDDEN),
      );
    }
  }

  let requested = resolved.into_iter().flatten().collect::<Vec<_>>();
  Ok(Interpolation::Enabled {
    environments:
      crate::db::query::environment::expand_ids_with_ancestors(
        &requested,
      )
      .await?,
  })
}

/// An active environment by id or path (see
/// [crate::db::query::environment::get_environment]) the client
/// holds `capability` on, else FORBIDDEN. To a client holding it on
/// specific environments alone, an environment that does not exist
/// is the same FORBIDDEN as one it is not granted, so it cannot
/// probe which paths exist outside its grants (as ListEnvironments'
/// `parent` does not let it). An id a policy grants it stays a 404
/// once archived (see [Access::hides_missing]), and clients holding
/// it everywhere see everything anyway and get the 404.
pub async fn permitted_environment(
  access: &Access,
  capability: Capability,
  reference: &str,
) -> mogh_error::Result<EnvironmentRecord> {
  match crate::db::query::environment::get_environment(reference)
    .await
  {
    Ok(environment) if access.allows(capability, &environment.id) => {
      Ok(environment)
    }
    Ok(_) => Err(denied(capability)),
    Err(e)
      if e.status == StatusCode::NOT_FOUND
        && access
          .hides_missing::<EnvironmentId>(capability, reference) =>
    {
      Err(denied(capability))
    }
    Err(e) => Err(e),
  }
}

/// The checkpoint reads' gate on their target: the client holds
/// the list (`content` false: the history, a checkpoint's info) or
/// the read (`content`: a checkpoint's contents) of the file's
/// filesystem / the secret's environment (403), and an archived
/// target (see [hide_archived]: a node on an archived filesystem, a
/// secret in an archived environment included) is served to admins
/// only, `missing` (the read's own not found message) to everyone
/// else.
pub async fn ensure_client_checkpoint_target_permission(
  client: &Client,
  target: &CheckpointTarget,
  content: bool,
  missing: &str,
) -> mogh_error::Result<()> {
  // The target's row without its contents: the gate needs its
  // filesystem / environment and archive stamp alone, and a file's
  // row holds its whole ciphertext.
  match target {
    CheckpointTarget::Node(id) => {
      let node =
        crate::db::query::node::get_node_list_item(id.clone())
          .await?;
      // Don't know filesystem id for perm check until node query.
      let capability = if content {
        Capability::FileRead
      } else {
        Capability::FileList
      };
      let access = Access::of(client).await?;
      let path = crate::db::query::node::node_path(
        &node.filesystem,
        node.inode,
      )
      .await?;
      access.ensure_path(capability, &node.filesystem, &path)?;
      hide_archived_node(
        client,
        node.archived.is_some(),
        &node.filesystem,
        missing,
      )
      .await
    }
    CheckpointTarget::Secret(id) => {
      let secret =
        crate::db::query::secret::get_secret_list_item(&id.0).await?;
      let capability = if content {
        Capability::SecretRead
      } else {
        Capability::SecretList
      };
      ensure_permission(client, capability, &secret.environment)
        .await?;
      hide_archived_in_environment(
        client,
        secret.archived.is_some(),
        &secret.environment,
        missing,
      )
      .await
    }
  }
}

/// Archived rows are served by id to admins only: a by-id read of
/// one (its contents, its metadata, its checkpoints, over the Vault
/// api a soft deleted secret's versions and metadata) answers every
/// other client the 404 of a row that does not exist, `missing`
/// being the lookup's own not found message. The scoped archive
/// listings (ListArchive, ListArchived*, devices included) and the
/// restores stay open to the granted clients. The reads call it
/// after their permission check, so a client the row is not
/// granted to still gets the 403 it would for an active row.
pub fn hide_archived(
  client: &Client,
  archived: bool,
  missing: &str,
) -> mogh_error::Result<()> {
  if archived && !client.is_admin_user() {
    return Err(
      mogh_error::anyhow::anyhow!("{missing}")
        .status_code(StatusCode::NOT_FOUND),
    );
  }
  Ok(())
}

/// [hide_archived] for a secret or secret mapping in `environment`:
/// archived itself (`archived`), or carried by its archived
/// environment.
pub async fn hide_archived_in_environment(
  client: &Client,
  archived: bool,
  environment: &EnvironmentId,
  missing: &str,
) -> mogh_error::Result<()> {
  if client.is_admin_user() {
    return Ok(());
  }
  let archived = archived
    || crate::db::query::environment::is_archived(environment)
      .await?;
  hide_archived(client, archived, missing)
}

/// [hide_archived] for a node on `filesystem`: archived itself
/// (`archived`), or carried by its archived filesystem.
pub async fn hide_archived_node(
  client: &Client,
  archived: bool,
  filesystem: &FilesystemId,
  missing: &str,
) -> mogh_error::Result<()> {
  if client.is_admin_user() {
    return Ok(());
  }
  let archived = archived
    || crate::db::query::filesystem::is_archived(filesystem).await?;
  hide_archived(client, archived, missing)
}

#[cfg(test)]
mod tests {
  use std::collections::HashSet;

  use cicada_client::entities::{
    capability::{Capability, ScopeKind},
    config::core::CoreConfig,
    environment::EnvironmentId,
    filesystem::FilesystemId,
    policy::{PolicyId, PolicyRecord},
    role::builtin_role,
    typeid::ResourceId as _,
    user::{UserEntity, UserId},
  };
  use strum::IntoEnumIterator as _;

  use super::{
    Access, Grants, ImpliedGroupAccess, PolicyScopes,
    effective_capabilities,
  };
  use crate::{
    auth::middleware::Client, db::query::group::ImpliedGrants,
  };

  /// A policy granting `roles` and `capabilities` on the scopes, as
  /// a policy read builds it (its effective capabilities derived).
  fn policy(
    roles: &[&str],
    capabilities: &[Capability],
    environments: &[&str],
    filesystems: &[&str],
    encryption_keys: &[&str],
  ) -> PolicyRecord {
    scoped(
      roles,
      capabilities,
      environments,
      filesystems,
      encryption_keys,
      &[],
      &[],
    )
  }

  /// The capabilities of the built-in `roles`, at their built-in
  /// definitions (an unknown one holds none).
  fn role_capabilities(roles: &[String]) -> Vec<Capability> {
    roles
      .iter()
      .filter_map(|role| builtin_role(role))
      .flat_map(|role| role.flattened().iter().copied())
      .collect()
  }

  /// [policy] with the provider and managed group scopes too.
  fn scoped(
    roles: &[&str],
    capabilities: &[Capability],
    environments: &[&str],
    filesystems: &[&str],
    encryption_keys: &[&str],
    providers: &[&str],
    managed_groups: &[&str],
  ) -> PolicyRecord {
    let strings = |list: &[&str]| {
      list
        .iter()
        .map(|entry| entry.to_string())
        .collect::<Vec<_>>()
    };
    let roles = strings(roles);
    let (environments, filesystems, encryption_keys) = (
      strings(environments),
      strings(filesystems),
      strings(encryption_keys),
    );
    let (providers, managed_groups) =
      (strings(providers), strings(managed_groups));
    PolicyRecord {
      id: PolicyId(String::from("policy")),
      name: String::from("policy"),
      enabled: true,
      groups: vec![String::from("group")],
      role_names: roles.clone(),
      effective_capabilities: effective_capabilities(
        &role_capabilities(&roles),
        capabilities,
        &PolicyScopes {
          environments: &environments,
          filesystems: &filesystems,
          encryption_keys: &encryption_keys,
          providers: &providers,
          managed_groups: &managed_groups,
        },
      ),
      roles,
      capabilities: capabilities.to_vec(),
      environment_names: environments.clone(),
      environments,
      filesystem_names: filesystems.clone(),
      filesystems,
      encryption_key_names: encryption_keys.clone(),
      encryption_keys,
      provider_names: providers.clone(),
      providers,
      managed_groups,
      created_at: Default::default(),
      updated_at: Default::default(),
    }
  }

  fn ids(ids: &[&str]) -> Option<HashSet<String>> {
    Some(ids.iter().map(|id| id.to_string()).collect())
  }

  fn user(enabled: bool, admin: bool) -> Client {
    Client::User(UserEntity {
      id: UserId(String::from("user")),
      username: String::from("access-user"),
      avatar: String::new(),
      enabled,
      password: false,
      external_logins: Vec::new(),
      passkey: false,
      totp: false,
      external_skip_2fa: false,
      groups: Vec::new(),
      admin,
      cidr_whitelist: Vec::new(),
      workload: None,
      created_at: Default::default(),
      updated_at: Default::default(),
    })
  }

  /// The grants of `policies` alone, as a device holds them.
  fn device_access(policies: Vec<PolicyRecord>) -> Access {
    Grants {
      policies,
      implied: ImpliedGrants::default(),
      user: false,
      subtrees: Default::default(),
    }
    .access()
  }

  /// The grants of `policies` alone, as a user holds them.
  fn user_access(policies: Vec<PolicyRecord>) -> Access {
    Grants {
      policies,
      implied: ImpliedGrants::default(),
      user: true,
      subtrees: Default::default(),
    }
    .access()
  }

  /// What a client holds anywhere.
  fn held(access: &Access) -> HashSet<Capability> {
    Capability::iter()
      .filter(|capability| access.holds(*capability))
      .collect()
  }

  /// A policy's roles and capabilities apply to the scope of each
  /// one's kind, and nothing else.
  #[test]
  fn policies_grant_on_their_scopes() {
    let access = user_access(vec![
      policy(&["reader"], &[], &["e1"], &["f1"], &[]),
      policy(&[], &[Capability::SecretCreate], &["e2"], &[], &[]),
      policy(
        &[],
        &[Capability::EncryptionKeyWrap],
        &[],
        &[],
        &["k1"],
      ),
    ]);
    assert_eq!(access.ids(Capability::SecretRead), ids(&["e1"]));
    assert_eq!(access.ids(Capability::FileRead), ids(&["f1"]));
    assert_eq!(access.ids(Capability::SecretCreate), ids(&["e2"]));
    assert_eq!(
      access.ids(Capability::EncryptionKeyWrap),
      ids(&["k1"])
    );
    // The lists come with the `reader` role alone: `secret:create`
    // and the wrap grant none.
    for (list, granted) in [
      (Capability::SecretList, ids(&["e1"])),
      (Capability::EnvironmentList, ids(&["e1"])),
      (Capability::MappingList, ids(&["e1"])),
      (Capability::FileList, ids(&["f1"])),
      (Capability::FilesystemList, ids(&["f1"])),
      (Capability::EncryptionKeyList, ids(&[])),
    ] {
      assert_eq!(access.ids(list), granted, "{list}");
    }
    assert_eq!(
      held(&access),
      HashSet::from([
        Capability::SecretRead,
        Capability::SecretCreate,
        Capability::SecretList,
        Capability::EnvironmentList,
        Capability::MappingList,
        Capability::FileRead,
        Capability::FileList,
        Capability::FilesystemList,
        Capability::EncryptionKeyWrap,
      ])
    );
    assert!(access.require(Capability::UserCreate).is_err());
    assert!(
      access
        .ensure(
          Capability::SecretCreate,
          &EnvironmentId(String::from("e2"))
        )
        .is_ok()
    );
    assert!(
      access
        .ensure(
          Capability::SecretCreate,
          &EnvironmentId(String::from("e1"))
        )
        .is_err()
    );
  }

  /// Write implies neither read nor list: a write-only grant
  /// reaches no name and no value.
  #[test]
  fn write_only() {
    let access = device_access(vec![policy(
      &[],
      &[Capability::SecretUpdate, Capability::FileCreate],
      &["e1"],
      &["f1"],
      &[],
    )]);
    let e1 = EnvironmentId(String::from("e1"));
    let f1 = FilesystemId(String::from("f1"));
    assert!(access.allows(Capability::SecretUpdate, &e1));
    assert!(!access.allows(Capability::SecretList, &e1));
    assert!(!access.allows(Capability::SecretRead, &e1));
    assert!(access.allows(Capability::FileCreate, &f1));
    assert!(!access.allows(Capability::FileList, &f1));
    assert!(!access.allows(Capability::FileRead, &f1));
  }

  /// A role's capability whose kind the policy does not scope
  /// reaches nothing; the policy's effective capabilities leave it
  /// out.
  #[test]
  fn role_capabilities_need_their_scope() {
    let reader = policy(&["reader"], &[], &["e1"], &[], &[]);
    assert_eq!(
      reader.effective_capabilities,
      [
        Capability::SecretList,
        Capability::SecretRead,
        Capability::EnvironmentList,
        Capability::MappingList,
      ]
    );
    let access = device_access(vec![reader]);
    assert!(!access.holds(Capability::FileRead));
    assert!(!access.holds(Capability::FileList));
    assert!(!access.holds(Capability::FilesystemList));
  }

  /// The effective capabilities union the roles' (includes
  /// flattened) with the explicit ones, deduped, in catalog order.
  #[test]
  fn effective_capabilities_union_roles() {
    let (e1, f1) = ([String::from("e1")], [String::from("f1")]);
    let effective = effective_capabilities(
      &role_capabilities(&[
        String::from("editor"),
        String::from("reader"),
      ]),
      &[Capability::SecretPurge, Capability::SecretRead],
      &PolicyScopes {
        environments: &e1,
        filesystems: &f1,
        encryption_keys: &[],
        providers: &[],
        managed_groups: &[],
      },
    );
    assert_eq!(
      effective,
      [
        Capability::SecretList,
        Capability::SecretRead,
        Capability::SecretUpdate,
        Capability::SecretPurge,
        Capability::FileList,
        Capability::FileRead,
        Capability::FileUpdate,
        Capability::EnvironmentList,
        Capability::MappingList,
        Capability::FilesystemList,
      ]
    );
    assert!(
      effective_capabilities(
        &role_capabilities(&[String::from("no-such-role")]),
        &[],
        &PolicyScopes {
          environments: &e1,
          filesystems: &[],
          encryption_keys: &[],
          providers: &[],
          managed_groups: &[],
        },
      )
      .is_empty()
    );
  }

  /// `"*"` covers everything of its kind, absorbing the ids
  /// anything else grants.
  #[test]
  fn star_absorbs_ids() {
    let access = Grants {
      policies: vec![
        policy(&["reader"], &[], &["e1"], &[], &[]),
        policy(&["writer"], &[], &["*"], &[], &["*"]),
      ],
      implied: ImpliedGrants {
        environments: vec![EnvironmentId(String::from("e2"))],
        filesystems: Vec::new(),
      },
      user: false,
      subtrees: Default::default(),
    }
    .access();
    for capability in [
      Capability::SecretRead,
      Capability::SecretCreate,
      Capability::SecretList,
    ] {
      assert_eq!(access.ids(capability), None, "{capability}");
    }
    // Neither role holds a key capability.
    assert!(!access.holds(Capability::EncryptionKeyWrap));
    assert_eq!(access.ids(Capability::FileRead), ids(&[]));
  }

  /// A checkpoint capability applies to the environments and the
  /// filesystems alike.
  #[test]
  fn containers() {
    let access = user_access(vec![policy(
      &[],
      &[Capability::CheckpointUpdate],
      &["e1"],
      &["f1"],
      &[],
    )]);
    assert_eq!(
      access.ids(Capability::CheckpointUpdate),
      ids(&["e1", "f1"])
    );
    // No list comes with it.
    assert_eq!(access.ids(Capability::EnvironmentList), ids(&[]));
    assert_eq!(access.ids(Capability::FilesystemList), ids(&[]));
  }

  /// Each container kind of a checkpoint capability is a scope of
  /// its own: every environment reaches no filesystem, and the
  /// reverse. Every one of both is everything.
  #[test]
  fn container_kinds_stay_apart() {
    use cicada_client::entities::typeid::ResourceId as _;
    let env = || EnvironmentId::from_u128(1);
    let fs = || FilesystemId::from_u128(2);
    let other_fs = || FilesystemId::from_u128(3);
    let capability = Capability::CheckpointDelete;
    let checkpoints = |environments: &[&str],
                       filesystems: &[&str]| {
      user_access(vec![policy(
        &[],
        &[capability],
        environments,
        filesystems,
        &[],
      )])
    };

    let environments_only = checkpoints(&["*"], &[]);
    assert!(environments_only.allows(capability, &env()));
    assert!(!environments_only.allows(capability, &fs()));
    assert!(!environments_only.everywhere(capability));
    let listed = environments_only.grants();
    let grant = listed
      .iter()
      .find(|grant| grant.capability == capability)
      .unwrap();
    assert!(!grant.all && grant.ids.is_empty());
    assert_eq!(grant.all_kinds, [ScopeKind::Environment]);

    let one_filesystem = checkpoints(&["*"], &[fs().0.as_str()]);
    assert!(one_filesystem.allows(capability, &fs()));
    assert!(!one_filesystem.allows(capability, &other_fs()));

    let filesystems_only = checkpoints(&[], &["*"]);
    assert!(filesystems_only.allows(capability, &other_fs()));
    assert!(!filesystems_only.allows(capability, &env()));

    let both = checkpoints(&["*"], &["*"]);
    assert!(both.everywhere(capability));

    // The kinds union across policies, each on its own.
    let union = user_access(vec![
      policy(&[], &[capability], &["*"], &[], &[]),
      policy(&[], &[capability], &[], &["*"], &[]),
    ]);
    assert!(union.everywhere(capability));

    // The subset rule compares kind by kind: every environment
    // covers no filesystem.
    let err = environments_only
      .ensure_covers(&one_filesystem)
      .unwrap_err();
    assert!(
      format!("{:#}", err.error)
        .contains(&format!("'{capability}' on {}", fs().0)),
      "{:#}",
      err.error
    );
    environments_only
      .ensure_covers(&checkpoints(&[env().0.as_str()], &[]))
      .unwrap();
    let err = one_filesystem.ensure_covers(&both).unwrap_err();
    assert!(
      format!("{:#}", err.error)
        .contains(&format!("'{capability}' on every filesystem")),
      "{:#}",
      err.error
    );
    // An update adding a filesystem adds that filesystem alone.
    let added = one_filesystem.added_over(&environments_only);
    assert!(added.allows(capability, &fs()));
    assert!(!added.allows(capability, &env()));
    environments_only.ensure_covers(&added).unwrap_err();
  }

  /// A user lists the secret mappings where it reads secrets, and
  /// holds the other capabilities its policies grant. A device holds
  /// neither: the secret and file capabilities alone.
  #[test]
  fn users_list_more() {
    let policies = vec![
      policy(&["reader"], &[], &["e1"], &[], &[]),
      scoped(&["base"], &[], &[], &[], &["*"], &["*"], &["*"]),
    ];
    let implied = ImpliedGrants {
      environments: vec![EnvironmentId(String::from("e2"))],
      filesystems: Vec::new(),
    };
    let user = Grants {
      policies: policies.clone(),
      implied: implied.clone(),
      user: true,
      subtrees: Default::default(),
    }
    .access();
    assert_eq!(user.ids(Capability::MappingList), ids(&["e1", "e2"]));
    assert_eq!(user.ids(Capability::SearchRead), None);
    // `base` lists nothing by itself: the records name the keys and
    // providers they point at.
    for capability in [
      Capability::ProviderList,
      Capability::EncryptionKeyList,
      Capability::UserList,
    ] {
      assert!(!user.holds(capability), "{capability}");
    }
    let device = Grants {
      policies,
      implied,
      user: false,
      subtrees: Default::default(),
    }
    .access();
    assert!(!device.holds(Capability::MappingList));
    for capability in [
      Capability::ProviderList,
      Capability::EncryptionKeyList,
      Capability::UserList,
      Capability::SearchRead,
      Capability::CountRead,
      Capability::HealthRead,
      Capability::ArchiveList,
    ] {
      assert!(!device.holds(capability), "{capability}");
    }
    // Nor an environment's list: no environment capability applies
    // to a device.
    assert_eq!(device.ids(Capability::EnvironmentList), ids(&[]));
  }

  /// Implied access grants the `reader` role's capabilities on what
  /// the groups name, never a write; a device holds those that
  /// apply to it.
  #[test]
  fn implied_access_reads_only() {
    let grants = |user| Grants {
      policies: Vec::new(),
      implied: ImpliedGrants {
        environments: vec![EnvironmentId(String::from("e1"))],
        filesystems: vec![FilesystemId(String::from("f1"))],
      },
      user,
      subtrees: Default::default(),
    };
    let access = grants(true).access();
    assert_eq!(access.ids(Capability::SecretRead), ids(&["e1"]));
    assert_eq!(access.ids(Capability::FileRead), ids(&["f1"]));
    assert_eq!(
      held(&access),
      HashSet::from([
        Capability::SecretRead,
        Capability::SecretList,
        Capability::EnvironmentList,
        Capability::MappingList,
        Capability::FileRead,
        Capability::FileList,
        Capability::FilesystemList,
      ])
    );
    // A device holds no environment or mapping capability.
    assert_eq!(
      held(&grants(false).access()),
      HashSet::from([
        Capability::SecretRead,
        Capability::SecretList,
        Capability::FileRead,
        Capability::FileList,
        Capability::FilesystemList,
      ])
    );
  }

  /// Each grant keeps its source: a policy's own capability, each
  /// role holding it, implied access. The sources' scopes union to
  /// the access.
  #[test]
  fn sourced_grants() {
    use super::{GrantSource, Scope, SourcedGrant};
    let policies = vec![
      // `reader` holds `secret:read`, which the policy names itself
      // too: two sources.
      policy(
        &["reader"],
        &[Capability::SecretRead, Capability::EnvironmentList],
        &["e1"],
        &[],
        &[],
      ),
      policy(
        &[],
        &[Capability::EncryptionKeyWrap],
        &[],
        &[],
        &["k1"],
      ),
    ];
    let roles = policies
      .iter()
      .map(|policy| {
        policy
          .roles
          .iter()
          .map(|role| role_capabilities(std::slice::from_ref(role)))
          .collect::<Vec<_>>()
      })
      .collect::<Vec<_>>();
    let grants = Grants {
      policies,
      implied: ImpliedGrants {
        environments: vec![EnvironmentId(String::from("e2"))],
        filesystems: Vec::new(),
      },
      user: true,
      subtrees: Default::default(),
    };
    let sourced = grants.sourced(&roles);
    let of = |capability: Capability| {
      sourced
        .iter()
        .filter(|grant| grant.capability == capability)
        .cloned()
        .collect::<Vec<_>>()
    };
    let on = |ids: &[&str]| {
      Scope::Ids(ids.iter().map(|id| id.to_string()).collect())
    };
    let grant = |capability, scope, source| SourcedGrant {
      capability,
      scope,
      source,
    };
    assert_eq!(
      of(Capability::SecretRead),
      [
        grant(
          Capability::SecretRead,
          on(&["e2"]),
          GrantSource::Implied
        ),
        grant(
          Capability::SecretRead,
          on(&["e1"]),
          GrantSource::Policy(0)
        ),
        grant(
          Capability::SecretRead,
          on(&["e1"]),
          GrantSource::Role { policy: 0, role: 0 },
        ),
      ]
    );
    // Named by the policy, held by its `reader` role, and granted by
    // implied access (the `reader` role's capabilities).
    let lists = of(Capability::EnvironmentList);
    assert!(lists.contains(&grant(
      Capability::EnvironmentList,
      on(&["e1"]),
      GrantSource::Policy(0),
    )));
    assert!(lists.contains(&grant(
      Capability::EnvironmentList,
      on(&["e1"]),
      GrantSource::Role { policy: 0, role: 0 },
    )));
    assert!(lists.contains(&grant(
      Capability::EnvironmentList,
      on(&["e2"]),
      GrantSource::Implied,
    )));
    assert_eq!(lists.len(), 3, "{lists:#?}");
    // `encryption_key:wrap` grants no list.
    assert!(of(Capability::EncryptionKeyList).is_empty());
    // The sources union to the access, capability by capability.
    let access = grants.access();
    for capability in Capability::iter() {
      let mut union = Scope::Ids(HashSet::new());
      for grant in of(capability) {
        union.extend(&grant.scope);
      }
      let union = (!union.is_empty()).then_some(union);
      assert_eq!(
        access.scope(capability),
        union.as_ref(),
        "{capability}"
      );
    }
  }

  /// A device holds the secret and file capabilities alone, however
  /// a policy grants the rest: WrapKey / UnwrapKey and everything
  /// else serve users.
  #[test]
  fn devices_hold_secrets_and_files() {
    let access = device_access(vec![scoped(
      &["manager"],
      &[],
      &["*"],
      &["*"],
      &["*"],
      &["*"],
      &["*"],
    )]);
    for capability in held(&access) {
      assert!(
        capability.applies_to_devices()
          || [
            Capability::EnvironmentList,
            Capability::FilesystemList
          ]
          .contains(&capability),
        "{capability}"
      );
    }
    assert!(access.holds(Capability::SecretPurge));
    assert!(!access.holds(Capability::EncryptionKeyWrap));
    assert!(!access.holds(Capability::MappingList));
  }

  /// A policy without capabilities or roles grants nothing, and an
  /// empty scope is held nowhere.
  #[test]
  fn nothing_granted() {
    let access = user_access(vec![
      policy(&[], &[], &["e1"], &["f1"], &["k1"]),
      policy(&["writer"], &[], &[], &[], &[]),
    ]);
    for capability in Capability::iter() {
      assert!(!access.holds(capability), "{capability}");
      assert_eq!(access.ids(capability), ids(&[]), "{capability}");
    }
  }

  /// The admin flag: every capability on everything, key
  /// custody included, without a policy query. A disabled admin is
  /// no admin.
  #[test]
  fn flags() {
    assert!(matches!(
      Access::of_flags(&user(true, true)),
      Some(Access::Admin)
    ));
    assert!(Access::of_flags(&user(false, true)).is_none());
    assert!(Access::of_flags(&user(true, false)).is_none());
    for capability in Capability::iter() {
      assert_eq!(Access::Admin.ids(capability), None, "{capability}");
      assert!(
        Access::Admin.require(capability).is_ok(),
        "{capability}"
      );
    }
    assert_eq!(
      Access::Admin.grants().len(),
      Capability::iter().count()
    );
    assert!(
      Access::Admin
        .grants()
        .iter()
        .all(|grant| grant.all && grant.ids.is_empty())
    );
  }

  /// The identity capabilities reach a principal whose groups all
  /// fall within the managed groups. A groupless one takes every
  /// group.
  #[test]
  fn identity_scope() {
    let access = user_access(vec![
      scoped(&["device-manager"], &[], &[], &[], &[], &[], &["ops"]),
      scoped(&["base"], &[], &[], &[], &["*"], &["*"], &["*"]),
      // Names alone, over every group.
      scoped(
        &[],
        &[Capability::UserList],
        &[],
        &[],
        &[],
        &[],
        &["*"],
      ),
    ]);
    let groups = |names: &[&str]| {
      names
        .iter()
        .map(|name| name.to_string())
        .collect::<Vec<_>>()
    };
    assert!(
      access.reaches(Capability::DeviceUpdate, &groups(&["ops"]))
    );
    assert!(!access.reaches(Capability::DeviceUpdate, &groups(&[])));
    let err = access
      .ensure_reaches(Capability::DeviceUpdate, &groups(&[]))
      .unwrap_err();
    assert!(
      format!("{:#}", err.error).contains("a principal of no group"),
      "{:#}",
      err.error
    );
    // `user:list` on every group reaches a groupless user too.
    assert!(access.reaches(Capability::UserList, &groups(&[])));
    assert!(
      !access
        .reaches(Capability::DeviceUpdate, &groups(&["ops", "dev"]))
    );
    assert!(
      access
        .ensure_reaches(Capability::DeviceUpdate, &groups(&["dev"]))
        .is_err()
    );
    // A target's groups are refused in one text, naming none of
    // them, a groupless or everyone target's included; a capability
    // held nowhere keeps its own refusal.
    for target in [&["ops", "dev"][..], &[], &["*"]] {
      let err = access
        .ensure_reaches_target(
          Capability::DeviceUpdate,
          &groups(target),
        )
        .unwrap_err();
      assert_eq!(
        format!("{:#}", err.error),
        "Permission denied: outside your managed groups",
        "{target:?}"
      );
    }
    access
      .ensure_reaches_target(
        Capability::DeviceUpdate,
        &groups(&["ops"]),
      )
      .unwrap();
    assert_eq!(
      format!(
        "{:#}",
        access
          .ensure_reaches_target(
            Capability::UserRead,
            &groups(&["ops"])
          )
          .unwrap_err()
          .error
      ),
      "Permission denied: this needs the 'user:read' capability"
    );
    // `user:list` (names alone) reaches every
    // user, but manages none.
    assert!(access.reaches(Capability::UserList, &groups(&["dev"])));
    assert!(!access.holds(Capability::UserRead));
    assert_eq!(access.managed_groups(), Some(ids(&["ops"])));
    assert!(
      access.principals_reached(Capability::UserRead).is_none()
    );
    // A prefix entry reaches the groups below the prefix, at any
    // depth, not the prefix's own group or a name sharing it.
    let lead = user_access(vec![scoped(
      &["device-manager"],
      &[],
      &[],
      &[],
      &[],
      &[],
      &["team/*"],
    )]);
    for reached in
      [&["team/eu"][..], &["team/eu/west"], &["team/eu", "team/us"]]
    {
      assert!(
        lead.reaches(Capability::DeviceUpdate, &groups(reached)),
        "{reached:?}"
      );
    }
    for outside in [&["team"][..], &["teams"], &["team/eu", "ops"]] {
      assert!(
        !lead.reaches(Capability::DeviceUpdate, &groups(outside)),
        "{outside:?}"
      );
    }
    assert_eq!(lead.managed_groups(), Some(ids(&["team/*"])));
    // Next to the group of its name, both are reached.
    let both = user_access(vec![scoped(
      &["device-manager"],
      &[],
      &[],
      &[],
      &[],
      &[],
      &["team", "team/*"],
    )]);
    assert!(both.reaches(
      Capability::DeviceUpdate,
      &groups(&["team", "team/eu"])
    ));

    // The subset rule reads the managed groups as groups, whatever
    // they look like: a group named like a filesystem id covers no
    // group below it (it is no filesystem held whole), nor does one
    // named like an environment id cover the prefix of its name; a
    // prefix entry under such a name covers the groups and prefix
    // entries below it.
    let fs_group = FilesystemId::from_u128(5).0;
    let env_group = EnvironmentId::from_u128(6).0;
    let managing = |managed: &[&str]| {
      vec![scoped(
        &[],
        &[Capability::UserUpdate],
        &[],
        &[],
        &[],
        &[],
        managed,
      )]
    };
    let granting = |managed: &[&str]| {
      Grants::of_policies(managing(managed)).access()
    };
    let named = user_access(managing(&[&fs_group, &env_group]));
    let fs_prefix = format!("{fs_group}/*");
    let env_prefix = format!("{env_group}/*");
    named
      .ensure_covers(&granting(&[&fs_group, &env_group]))
      .unwrap();
    for wanted in [
      format!("{fs_group}/admins"),
      fs_prefix.clone(),
      env_prefix.clone(),
    ] {
      assert!(
        named.ensure_covers(&granting(&[&wanted])).is_err(),
        "{wanted}"
      );
    }
    let prefixed = user_access(managing(&[&fs_prefix, &env_prefix]));
    for wanted in [
      format!("{fs_group}/eu"),
      format!("{fs_group}/eu/*"),
      fs_prefix.clone(),
      format!("{env_group}/eu"),
      format!("{env_group}/eu/*"),
      env_prefix.clone(),
    ] {
      prefixed
        .ensure_covers(&granting(&[&wanted]))
        .unwrap_or_else(|e| panic!("{wanted}: {:#}", e.error));
    }
    assert!(prefixed.ensure_covers(&granting(&[&fs_group])).is_err());
    // An update adding a group below a prefix entry it holds adds
    // nothing.
    let below = format!("{fs_group}/eu");
    assert!(
      !granting(&[&fs_prefix, &below])
        .added_over(&granting(&[&fs_prefix]))
        .holds(Capability::UserUpdate)
    );
    // And the entries are served as written (GetMyAccess).
    let grant = prefixed
      .grants()
      .into_iter()
      .find(|grant| grant.capability == Capability::UserUpdate)
      .unwrap();
    let mut written = vec![env_prefix.clone(), fs_prefix.clone()];
    written.sort();
    assert_eq!(grant.ids, written);
    assert!(grant.subtrees.is_empty() && grant.paths.is_empty());

    // The base policy alone manages nothing.
    let base = user_access(vec![scoped(
      &["base"],
      &[],
      &[],
      &[],
      &["*"],
      &["*"],
      &["*"],
    )]);
    assert_eq!(base.managed_groups(), None);
  }

  /// The subset rule: a grant is never more than what is held, and
  /// an update is checked on what it adds alone.
  #[test]
  fn subset_rule() {
    let holder =
      user_access(vec![policy(&["editor"], &[], &["e1"], &[], &[])]);
    let within =
      user_access(vec![policy(&["reader"], &[], &["e1"], &[], &[])]);
    assert!(holder.ensure_covers(&within).is_ok());
    let wider =
      user_access(vec![policy(&["reader"], &[], &["*"], &[], &[])]);
    assert!(holder.ensure_covers(&wider).is_err());
    let other =
      user_access(vec![policy(&["reader"], &[], &["e2"], &[], &[])]);
    assert!(holder.ensure_covers(&other).is_err());
    let purge = user_access(vec![policy(
      &[],
      &[Capability::SecretPurge],
      &["e1"],
      &[],
      &[],
    )]);
    assert!(holder.ensure_covers(&purge).is_err());
    // Only root grants root's everything.
    assert!(Access::Admin.ensure_covers(&Access::Admin).is_ok());
    assert!(holder.ensure_covers(&Access::Admin).is_err());
    // Custody is granted like any capability: root covers it, a
    // holder without it does not.
    let custody = user_access(vec![policy(
      &[],
      &[Capability::EncryptionKeyCustody],
      &[],
      &[],
      &["k1"],
    )]);
    assert!(holder.ensure_covers(&custody).is_err());
    assert!(Access::Admin.ensure_covers(&custody).is_ok());
    // An update adding e2 to a reader grant is checked on e2 alone.
    let before = within;
    let after = user_access(vec![policy(
      &["reader"],
      &[],
      &["e1", "e2"],
      &[],
      &[],
    )]);
    let added = after.added_over(&before);
    assert_eq!(added.ids(Capability::SecretRead), ids(&["e2"]));
    assert!(!added.allows(
      Capability::SecretRead,
      &EnvironmentId(String::from("e1"))
    ));
    assert!(holder.ensure_covers(&added).is_err());
    assert!(
      user_access(vec![policy(&["reader"], &[], &["e2"], &[], &[])])
        .ensure_covers(&added)
        .is_ok()
    );
  }

  /// GetMyAccess lists each held capability once, ids sorted.
  #[test]
  fn grants_listing() {
    let access = user_access(vec![
      policy(&[], &[Capability::SecretRead], &["e2", "e1"], &[], &[]),
      scoped(
        &[],
        &[Capability::ProviderAttach],
        &[],
        &[],
        &[],
        &["*"],
        &[],
      ),
    ]);
    let grants = access.grants();
    let read = grants
      .iter()
      .find(|grant| grant.capability == Capability::SecretRead)
      .unwrap();
    assert!(!read.all);
    assert_eq!(read.ids, ["e1", "e2"]);
    let attach = grants
      .iter()
      .find(|grant| grant.capability == Capability::ProviderAttach)
      .unwrap();
    assert!(attach.all && attach.ids.is_empty());
    assert!(
      !grants
        .iter()
        .any(|grant| grant.capability == Capability::SecretCreate)
    );
  }

  /// The per kind settings override `disable_implied_group_access`
  /// for their kind alone, and follow it when unset.
  #[test]
  fn implied_group_access_by_kind() {
    let of = |all, users, devices| {
      ImpliedGroupAccess::of(&CoreConfig {
        disable_implied_group_access: all,
        disable_user_implied_group_access: users,
        disable_device_implied_group_access: devices,
        ..CoreConfig::default()
      })
    };
    let on = |users, devices| ImpliedGroupAccess { users, devices };
    assert_eq!(of(false, None, None), on(true, true));
    assert_eq!(of(true, None, None), on(false, false));
    // Off for one kind alone: an OIDC provider naming the users'
    // groups, say, while an onboarding key names the devices'.
    assert_eq!(of(false, Some(true), None), on(false, true));
    assert_eq!(of(false, None, Some(true)), on(true, false));
    assert_eq!(of(false, Some(true), Some(true)), on(false, false));
    // Kept on for one kind while off for everyone else.
    assert_eq!(of(true, Some(false), None), on(true, false));
    assert_eq!(of(true, None, Some(false)), on(false, true));
    assert_eq!(of(true, Some(false), Some(false)), on(true, true));
    // Explicit settings matching the global one change nothing.
    assert_eq!(of(true, Some(true), Some(true)), on(false, false));
    assert_eq!(of(false, Some(false), Some(false)), on(true, true));

    assert!(on(true, false).any());
    assert!(on(false, true).any());
    assert!(!on(false, false).any());
  }

  /// The naming rule takes every capability implied access hands
  /// out on the resource of a group's name, exactly what the implied
  /// grants give (the `reader` role's of its kind for users, the
  /// device subset while implied access is on for devices alone,
  /// nothing while it is off), not only the value read, and names
  /// what the client lacks.
  #[test]
  fn naming_rule_takes_every_implied_capability() {
    use super::{
      implied_capabilities, lacks_for_name, naming_refusal,
    };
    use Capability::*;
    let on = |users, devices| ImpliedGroupAccess { users, devices };
    let env = EnvironmentId(String::from("e1"));
    let fs = FilesystemId(String::from("f1"));

    // What the rule takes is what the implied grants give, by kind.
    let implied = |user| {
      Grants {
        policies: Vec::new(),
        implied: ImpliedGrants {
          environments: vec![env.clone()],
          filesystems: vec![fs.clone()],
        },
        user,
        subtrees: Default::default(),
      }
      .access()
    };
    for (kinds, user) in
      [(on(true, true), true), (on(false, true), false)]
    {
      let given = held(&implied(user));
      let taken = [ScopeKind::Environment, ScopeKind::Filesystem]
        .into_iter()
        .flat_map(|kind| implied_capabilities(kinds, kind))
        .collect::<HashSet<_>>();
      assert_eq!(taken, given, "{kinds:?}");
    }
    assert!(
      implied_capabilities(on(false, false), ScopeKind::Environment)
        .is_empty()
    );

    // The value reads alone: refused, naming what is missing.
    let reads = user_access(vec![policy(
      &[],
      &[SecretRead, FileRead],
      &["e1"],
      &["f1"],
      &[],
    )]);
    let refused =
      naming_refusal(&reads, on(true, true), SecretRead, &env)
        .unwrap_err();
    assert_eq!(refused.status, super::StatusCode::FORBIDDEN);
    assert_eq!(
      format!("{:#}", refused.error),
      "Permission denied: a group of this name gets 'secret:list', \
      'secret:read', 'environment:list', 'mapping:list' here through \
      implied group access, so the name needs each of them here. \
      You lack 'secret:list', 'environment:list', 'mapping:list'"
    );
    assert_eq!(
      lacks_for_name(&reads, on(true, true), FileRead, &fs),
      [FileList, FilesystemList]
    );
    // The reader role there: allowed.
    let readers = user_access(vec![policy(
      &["reader"],
      &[],
      &["e1"],
      &["f1"],
      &[],
    )]);
    naming_refusal(&readers, on(true, true), SecretRead, &env)
      .unwrap();
    naming_refusal(&readers, on(true, true), FileRead, &fs).unwrap();
    // Implied access on for devices alone hands out the device
    // subset, which is enough then, and not while it is on for users.
    let device_subset = user_access(vec![policy(
      &[],
      &[SecretList, SecretRead, FileList, FileRead, FilesystemList],
      &["e1"],
      &["f1"],
      &[],
    )]);
    naming_refusal(&device_subset, on(false, true), SecretRead, &env)
      .unwrap();
    naming_refusal(&device_subset, on(false, true), FileRead, &fs)
      .unwrap();
    assert_eq!(
      lacks_for_name(
        &device_subset,
        on(true, false),
        SecretRead,
        &env
      ),
      [EnvironmentList, MappingList]
    );
    // Off for both: a name grants nothing, nothing is taken.
    naming_refusal(
      &user_access(Vec::new()),
      on(false, false),
      SecretRead,
      &env,
    )
    .unwrap();
  }

  /// A subtree entry (`<id>/*`) covers the environments below its
  /// anchor as the resolution expanded them, never the anchor
  /// itself, and serves as its anchor alone. Held, it covers the
  /// subtree entries at or below it (the subset rule); explicit
  /// grants on every environment below cover none.
  #[test]
  fn subtree_entries() {
    let env = |n: u128| EnvironmentId::from_u128(n).0;
    let (app, prod, eu, other) = (env(1), env(2), env(3), env(4));
    let subtree = |id: &str| format!("{id}/*");
    let with_subtrees = |policies: Vec<PolicyRecord>| Grants {
      policies,
      implied: ImpliedGrants::default(),
      user: true,
      // `prod` below `app`, `eu` below `prod`.
      subtrees: [(app.clone(), vec![prod.clone(), eu.clone()])]
        .into_iter()
        .collect(),
    };
    let held = with_subtrees(vec![policy(
      &[],
      &[Capability::SecretRead],
      &[&subtree(&app)],
      &[],
      &[],
    )])
    .access();
    let read = |id: &str| {
      held.allows(
        Capability::SecretRead,
        &EnvironmentId(id.to_string()),
      )
    };
    assert!(read(&prod) && read(&eu));
    assert!(!read(&app) && !read(&other));
    // The listings' filters see environments, never an entry.
    assert_eq!(held.ids(Capability::SecretRead), ids(&[&prod, &eu]));
    let grant = held
      .grants()
      .into_iter()
      .find(|grant| grant.capability == Capability::SecretRead)
      .unwrap();
    let mut below = vec![prod.clone(), eu.clone()];
    below.sort();
    assert_eq!(grant.ids, below);
    assert_eq!(grant.subtrees, std::slice::from_ref(&app));

    // The subset rule: what a policy writes, its entries unexpanded.
    let wants = |environments: &[&str]| {
      Grants::of_policies(vec![policy(
        &[],
        &[Capability::SecretRead],
        environments,
        &[],
        &[],
      )])
      .access()
    };
    for covered in [
      vec![subtree(&app)],
      vec![subtree(&prod)],
      vec![prod.clone(), subtree(&eu)],
    ] {
      let covered =
        covered.iter().map(String::as_str).collect::<Vec<_>>();
      held
        .ensure_covers(&wants(&covered))
        .unwrap_or_else(|e| panic!("{covered:?}: {:#}", e.error));
    }
    for lacking in [vec![app.clone()], vec![subtree(&other)]] {
      let lacking =
        lacking.iter().map(String::as_str).collect::<Vec<_>>();
      assert!(
        held.ensure_covers(&wants(&lacking)).is_err(),
        "{lacking:?}"
      );
    }
    let explicit = with_subtrees(vec![policy(
      &[],
      &[Capability::SecretRead],
      &[&prod, &eu],
      &[],
      &[],
    )])
    .access();
    assert!(
      explicit.ensure_covers(&wants(&[&subtree(&prod)])).is_err()
    );
    assert!(explicit.ensure_covers(&wants(&[&eu])).is_ok());

    // A prefix entry of the managed groups is no subtree entry: it
    // stays among the ids (the listings' filters read it), and the
    // subset rule covers by it the groups below the prefix and the
    // prefix entries at or below it, never the prefix's own group.
    let managed = Grants::of_policies(vec![scoped(
      &[],
      &[Capability::DeviceRead],
      &[],
      &[],
      &[],
      &[],
      &["team/*"],
    )])
    .access();
    assert_eq!(managed.ids(Capability::DeviceRead), ids(&["team/*"]));
    let wants = |groups: &[&str]| {
      Grants::of_policies(vec![scoped(
        &[],
        &[Capability::DeviceRead],
        &[],
        &[],
        &[],
        &[],
        groups,
      )])
      .access()
    };
    for covered in [
      &["team/eu"][..],
      &["team/eu/west"],
      &["team/*"],
      &["team/eu/*"],
      &["team/eu", "team/eu/*"],
    ] {
      assert!(
        managed.ensure_covers(&wants(covered)).is_ok(),
        "{covered:?}"
      );
    }
    for lacking in [
      &["team"][..],
      &["teams"],
      &["teams/*"],
      &["other/eu"],
      &["*"],
    ] {
      assert!(
        managed.ensure_covers(&wants(lacking)).is_err(),
        "{lacking:?}"
      );
    }
    // The group of the prefix's name covers that group alone.
    let named = wants(&["team"]);
    assert!(named.ensure_covers(&wants(&["team"])).is_ok());
    assert!(named.ensure_covers(&wants(&["team/*"])).is_err());
    assert!(named.ensure_covers(&wants(&["team/eu"])).is_err());
  }

  /// A path entry (`<fs id>/<path>`, `<fs id>/<path>/*`) covers the
  /// node at the path, or everything below the folder there, never
  /// the folder itself or a sibling sharing the prefix; it lists the
  /// filesystem (`filesystem:list` through the entry) and the way
  /// down to it; the subset rule covers a path entry by the
  /// filesystem, the same entry or a folder entry above it, never
  /// by the children.
  #[test]
  fn path_entries() {
    let fs = FilesystemId::from_u128(1);
    let other = FilesystemId::from_u128(2);
    let entry = |path: &str| format!("{}/{path}", fs.0);
    let held = Grants::of_policies(vec![policy(
      &[],
      &[
        Capability::FileList,
        Capability::FileRead,
        Capability::FilesystemList,
      ],
      &[],
      &[&entry("certs/*"), &entry("notes/readme.md")],
      &[],
    )])
    .access();
    let read = Capability::FileRead;
    assert!(held.allows_path(read, &fs, "certs/ca.pem"));
    assert!(held.allows_path(read, &fs, "certs/sub/leaf.pem"));
    assert!(held.allows_path(read, &fs, "notes/readme.md"));
    assert!(
      !held.allows_path(read, &fs, "certs"),
      "the folder itself"
    );
    assert!(
      !held.allows_path(read, &fs, "certs2/x"),
      "a prefix sibling"
    );
    assert!(!held.allows_path(read, &fs, "notes"));
    assert!(!held.allows_path(read, &fs, "notes/other.md"));
    assert!(!held.allows_path(read, &other, "certs/ca.pem"));
    assert!(!held.allows(read, &fs), "never the filesystem whole");
    assert!(held.touches(read, &fs) && !held.touches(read, &other));
    // A folder's subtree: at or below a folder entry.
    assert!(held.allows_below(read, &fs, "certs"));
    assert!(held.allows_below(read, &fs, "certs/sub"));
    assert!(!held.allows_below(read, &fs, "notes"));
    assert!(held.allows_tree(read, &fs, "certs/sub", true));
    assert!(
      !held.allows_tree(read, &fs, "certs", true),
      "the anchor"
    );
    assert!(held.allows_tree(read, &fs, "notes/readme.md", false));
    // The way down, and the children listed at each level.
    assert!(
      held.on_way_to(read, &fs, "notes")
        && held.on_way_to(read, &fs, "")
    );
    // The anchor folder is the way into its contents, listed by name,
    // never read itself.
    assert!(held.on_way_to(read, &fs, "certs"));
    assert!(!held.on_way_to(read, &fs, "certs/ca.pem"));
    let names =
      |parent: &str| match held.names_under(read, &fs, parent) {
        super::Listed::All => None,
        super::Listed::Names(names) => {
          let mut names = names.into_iter().collect::<Vec<_>>();
          names.sort();
          Some(names)
        }
        super::Listed::Nothing => Some(Vec::new()),
      };
    assert_eq!(
      names(""),
      Some(vec![String::from("certs"), String::from("notes")])
    );
    assert_eq!(names("certs"), None, "everything below the folder");
    assert_eq!(names("notes"), Some(vec![String::from("readme.md")]));
    assert_eq!(names("creds"), Some(Vec::new()));
    // The filesystem is listed, through the entries; nothing whole.
    assert_eq!(held.ids(Capability::FilesystemList), ids(&[&fs.0]));
    assert_eq!(held.ids(read), ids(&[]));
    assert!(held.allows_path(
      Capability::FileList,
      &fs,
      "certs/ca.pem"
    ));
    let grant = held
      .grants()
      .into_iter()
      .find(|grant| grant.capability == read)
      .unwrap();
    assert!(grant.ids.is_empty());
    assert_eq!(
      grant.paths,
      [entry("certs/*"), entry("notes/readme.md")]
    );
    let files = held.file_scope(read);
    assert_eq!(files.filesystems, Some(Vec::new()));
    assert!(
      files.covers(&fs, "certs/ca.pem")
        && !files.covers(&fs, "certs")
    );
    assert_eq!(files.paths.keys().collect::<Vec<_>>(), [&fs]);
    // How far the reads reach into a filesystem, for a device's
    // interest: its path entries there, or its id once held whole.
    assert_eq!(
      held.reach_into(read, &fs),
      [entry("certs/*"), entry("notes/readme.md")]
    );
    assert!(held.reach_into(read, &other).is_empty());
    assert!(held.reach_into(Capability::FileUpdate, &fs).is_empty());

    // The subset rule.
    let wants = |filesystems: &[&str]| {
      Grants::of_policies(vec![policy(
        &[],
        &[read],
        &[],
        filesystems,
        &[],
      )])
      .access()
    };
    for covered in [
      entry("certs/*"),
      entry("certs/sub/*"),
      entry("certs/ca.pem"),
      entry("notes/readme.md"),
    ] {
      held
        .ensure_covers(&wants(&[&covered]))
        .unwrap_or_else(|e| panic!("{covered}: {:#}", e.error));
    }
    for lacking in [
      fs.0.clone(),
      entry("certs"),
      entry("creds/*"),
      entry("notes/*"),
      format!("{}/certs/*", other.0),
    ] {
      assert!(
        held.ensure_covers(&wants(&[&lacking])).is_err(),
        "{lacking}"
      );
    }
    let whole = wants(&[&fs.0]);
    whole
      .ensure_covers(&wants(&[&entry("certs"), &entry("creds/*")]))
      .unwrap();
    // Held whole, a path entry beside it adds nothing.
    assert_eq!(whole.reach_into(read, &fs), [fs.0.as_str()]);
    assert_eq!(
      wants(&[&fs.0, &entry("certs/*")]).reach_into(read, &fs),
      [fs.0.as_str()]
    );
    let children =
      wants(&[&entry("certs/ca.pem"), &entry("certs/sub/*")]);
    assert!(
      children
        .ensure_covers(&wants(&[&entry("certs/*")]))
        .is_err()
    );
  }
}
