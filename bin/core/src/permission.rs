use std::collections::HashSet;

use axum::http::StatusCode;
use cicada_client::entities::{
  checkpoint::CheckpointTarget,
  config::core::CoreConfig,
  encryption_key::{EncryptionKeyId, EncryptionKeyRecord},
  environment::{EnvironmentId, EnvironmentRecord},
  filesystem::{FilesystemId, FilesystemRecord, FilesystemSortBy},
  filesystem_provider::FilesystemProviderId,
  policy::PolicyRecord,
  typeid::ResourceId,
};
use mogh_error::AddStatusCodeError as _;

use crate::{
  auth::middleware::Client,
  config::core_config,
  db::{
    query::{
      filesystem::list_all_filesystems, group::ImpliedGrants,
      policy::list_grants_for_groups,
    },
    sql::{Page, Purge, Sort},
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

/// The filesystems a client can read / write. `None` means every
/// filesystem: admins, or an enabled policy with `all_filesystems`
/// (and, for `write`, `filesystem_write` too). Otherwise `read`
/// holds what the enabled policies grant and what the client's
/// groups imply ([ImpliedGrants]), `write` what the policies with
/// `filesystem_write` grant (implied access is read only).
pub struct FilesystemAccess {
  pub read: Option<HashSet<String>>,
  pub write: Option<HashSet<String>>,
}

impl FilesystemAccess {
  pub fn can_read(&self, filesystem: &FilesystemId) -> bool {
    self
      .read
      .as_ref()
      .is_none_or(|read| read.contains(&filesystem.0))
  }
  pub fn can_write(&self, filesystem: &FilesystemId) -> bool {
    self
      .write
      .as_ref()
      .is_none_or(|write| write.contains(&filesystem.0))
  }
  /// Fills the per-client write flag of filesystem records served
  /// to the client (see [FilesystemRecord::write]): every read and
  /// listing of them sets it.
  pub fn mark<'a>(
    &self,
    filesystems: impl IntoIterator<Item = &'a mut FilesystemRecord>,
  ) {
    for filesystem in filesystems {
      filesystem.write = self.can_write(&filesystem.id);
    }
  }
  /// The permission check on this access: FORBIDDEN unless the
  /// client may read (with `write`, write) the filesystem. See
  /// [ensure_client_filesystem_permission].
  pub fn ensure(
    &self,
    filesystem: &FilesystemId,
    write: bool,
  ) -> mogh_error::Result<()> {
    let permitted = if write {
      self.can_write(filesystem)
    } else {
      self.can_read(filesystem)
    };
    if permitted {
      return Ok(());
    }
    Err(
      mogh_error::anyhow::anyhow!("Permission denied")
        .status_code(StatusCode::FORBIDDEN),
    )
  }
  /// The readable filesystems as ids, for the scoped list surfaces
  /// (see [granted_filesystems]): `None` when unscoped.
  pub fn granted(&self) -> Option<Vec<FilesystemId>> {
    self
      .read
      .as_ref()
      .map(|read| read.iter().cloned().map(FilesystemId).collect())
  }
  /// Whether a reference (id or name) resolving to no active
  /// filesystem is refused FORBIDDEN rather than NOT_FOUND (see
  /// [readable_filesystem]): to a client scoped to specific
  /// filesystems, unless it is the id of one the client is granted
  /// (archived since: a purge drops the grant), which tells it
  /// nothing it does not already know. Only a policy grant outlives
  /// the archive: implied access covers active filesystems alone,
  /// so an archived one is FORBIDDEN to a client only implied it.
  pub fn hides_missing(&self, reference: &str) -> bool {
    self.read.is_some()
      && !crate::db::sql::maybe_id::<FilesystemId>(reference)
        .is_some_and(|id| {
          self.can_read(&FilesystemId::from_u128(id.as_u128()))
        })
  }
}

/// An active filesystem by id or name (see
/// [crate::db::query::filesystem::get_filesystem]) the client may
/// read, else FORBIDDEN. To a client scoped to specific
/// filesystems, a filesystem that does not exist is the same
/// FORBIDDEN as one it is not granted, so it cannot probe which
/// names exist outside its grants. An id a policy grants it stays a
/// 404 once archived (see [FilesystemAccess::hides_missing]), and
/// unscoped clients (admins, `all_filesystems`) see everything
/// anyway and get the 404. Like [readable_environment].
pub async fn readable_filesystem(
  access: &FilesystemAccess,
  reference: &str,
) -> mogh_error::Result<FilesystemRecord> {
  let denied = || {
    mogh_error::anyhow::anyhow!("Permission denied")
      .status_code(StatusCode::FORBIDDEN)
  };
  match crate::db::query::filesystem::get_filesystem(
    reference.to_string(),
  )
  .await
  {
    Ok(filesystem) if access.can_read(&filesystem.id) => {
      Ok(filesystem)
    }
    Ok(_) => Err(denied()),
    Err(e)
      if e.status == StatusCode::NOT_FOUND
        && access.hides_missing(reference) =>
    {
      Err(denied())
    }
    Err(e) => Err(e),
  }
}

/// What a client may use through the WrapKey / UnwrapKey api (see
/// [client_kms_access]): the encryption keys a policy grants it or
/// its groups imply, `None` when unscoped (admin /
/// `all_encryption_keys`). The key's own gates (the kms flag, the
/// archive, its loading) come after this one, in the api.
pub struct KmsAccess {
  pub keys: Option<HashSet<String>>,
}

impl KmsAccess {
  pub fn can_use(&self, key: &EncryptionKeyId) -> bool {
    self.keys.as_ref().is_none_or(|keys| keys.contains(&key.0))
  }
  /// [FilesystemAccess::hides_missing] for the kms keys: a
  /// reference resolving to no key is FORBIDDEN rather than
  /// NOT_FOUND to a client scoped to specific keys, unless it is
  /// the id of one it is granted. Keys are found by id while
  /// archived (the api answers 409 then), so that only happens when
  /// the key was purged between the grant resolution and the
  /// lookup: the purge drops the grant.
  pub fn hides_missing(&self, reference: &str) -> bool {
    self.keys.is_some()
      && !crate::db::sql::maybe_id::<EncryptionKeyId>(reference)
        .is_some_and(|id| {
          self.can_use(&EncryptionKeyId::from_u128(id.as_u128()))
        })
  }
}

/// The encryption key by id, or active key by name (see
/// [crate::db::query::encryption_key::find_encryption_key]), the
/// client may use through the WrapKey / UnwrapKey api, else
/// FORBIDDEN. To a client scoped to specific keys, a key that does
/// not exist is the same FORBIDDEN as one it is not granted, so it
/// cannot probe which keys exist, or hold the kms flag, outside its
/// grants (an archived key's name included; its id is found, and
/// answers 409 to its grantees). Unscoped clients (admins,
/// `all_encryption_keys`) get the 404. Like [readable_filesystem].
pub async fn usable_kms_key(
  access: &KmsAccess,
  reference: &str,
) -> mogh_error::Result<EncryptionKeyRecord> {
  let denied = || {
    mogh_error::anyhow::anyhow!("Permission denied")
      .status_code(StatusCode::FORBIDDEN)
  };
  match crate::db::query::encryption_key::find_encryption_key(
    reference,
  )
  .await
  {
    Ok(key) if access.can_use(&key.id) => Ok(key),
    Ok(_) => Err(denied()),
    Err(e)
      if e.status == StatusCode::NOT_FOUND
        && access.hides_missing(reference) =>
    {
      Err(denied())
    }
    Err(e) => Err(e),
  }
}

/// Use of the WrapKey / UnwrapKey api is granted per encryption
/// key. Admins have all access. Otherwise using a key needs an
/// enabled policy granting it (by list, or `all_encryption_keys`)
/// or a group of its name ([ImpliedGrants]). The key must hold the
/// kms flag besides: that is the key's side of the grant, a super
/// admin's, checked by the api itself.
pub async fn client_kms_access(
  client: &Client,
) -> mogh_error::Result<KmsAccess> {
  if let Client::User(user) = client
    && user.admin
  {
    return Ok(KmsAccess { keys: None });
  }
  Ok(client_grants(client).await?.kms_access())
}

/// Filesystem access is granted per filesystem. Admins have all
/// access. Otherwise, reading a filesystem needs an enabled policy
/// granting it (by list, or `all_filesystems`) or a group of its
/// name ([ImpliedGrants]), and writing needs a policy with
/// `filesystem_write` as well.
pub async fn client_filesystem_access(
  client: &Client,
) -> mogh_error::Result<FilesystemAccess> {
  if let Client::User(user) = client
    && user.admin
  {
    return Ok(FilesystemAccess {
      read: None,
      write: None,
    });
  }
  Ok(client_grants(client).await?.filesystem_access())
}

/// Both accesses from one resolution of the client's grants, for
/// callers needing filesystem and secret scopes at once (ws
/// interest resolution, the node content reads, Search, GetCounts,
/// ListArchive): resolving each on its own runs the same policy
/// query twice.
pub async fn client_access(
  client: &Client,
) -> mogh_error::Result<(FilesystemAccess, SecretAccess)> {
  if let Client::User(user) = client
    && user.admin
  {
    return Ok((
      FilesystemAccess {
        read: None,
        write: None,
      },
      SecretAccess {
        read: None,
        write: None,
      },
    ));
  }
  let grants = client_grants(client).await?;
  Ok((grants.filesystem_access(), grants.secret_access()))
}

/// What a non admin client's groups grant: the enabled policies
/// naming them, and the read access they imply ([ImpliedGrants]).
pub(crate) struct Grants {
  policies: Vec<PolicyRecord>,
  implied: ImpliedGrants,
}

impl Grants {
  pub(crate) fn filesystem_access(&self) -> FilesystemAccess {
    FilesystemAccess {
      read: granted_set(
        self.policies.iter(),
        |p| &p.filesystems,
        |p| p.all_filesystems,
        &self.implied.filesystems,
      ),
      // Implied access is read only.
      write: granted_set(
        self.policies.iter().filter(|p| p.filesystem_write),
        |p| &p.filesystems,
        |p| p.all_filesystems,
        &[],
      ),
    }
  }

  pub(crate) fn secret_access(&self) -> SecretAccess {
    SecretAccess {
      read: granted_set(
        self.policies.iter(),
        |p| &p.environments,
        |p| p.all_environments,
        &self.implied.environments,
      ),
      // Implied access is read only.
      write: granted_set(
        self.policies.iter().filter(|p| p.secret_write),
        |p| &p.environments,
        |p| p.all_environments,
        &[],
      ),
    }
  }

  pub(crate) fn kms_access(&self) -> KmsAccess {
    KmsAccess {
      keys: granted_set(
        self.policies.iter(),
        |p| &p.encryption_keys,
        |p| p.all_encryption_keys,
        &self.implied.encryption_keys,
      ),
    }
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
  grants_of(client_groups(client)?, implied.for_client(client)).await
}

/// The [Grants] of `groups`, the implied half only with `implied`:
/// [client_grants] with the config flag as a parameter.
pub(crate) async fn grants_of(
  groups: &[String],
  implied: bool,
) -> mogh_error::Result<Grants> {
  #[cfg(test)]
  let _ =
    GRANT_RESOLUTIONS.try_with(|count| count.set(count.get() + 1));
  let (policies, implied) =
    list_grants_for_groups(groups, implied).await?;
  Ok(Grants { policies, implied })
}

/// Unions the ids the policies grant and the `implied` ones, `None`
/// as soon as one of the policies grants everything.
fn granted_set<'a, Id: ResourceId + 'a>(
  policies: impl Iterator<Item = &'a PolicyRecord>,
  ids: impl Fn(&'a PolicyRecord) -> &'a Vec<Id>,
  all: impl Fn(&PolicyRecord) -> bool,
  implied: &[Id],
) -> Option<HashSet<String>> {
  let mut granted = implied
    .iter()
    .map(|id| id.id_str().to_string())
    .collect::<HashSet<_>>();
  for policy in policies {
    if all(policy) {
      return None;
    }
    granted
      .extend(ids(policy).iter().map(|id| id.id_str().to_string()));
  }
  Some(granted)
}

/// The filesystems the client may read (by policy, or implied by
/// its groups), for the surfaces scoped in SQL (the filesystem
/// listing, archived listings, counts, search): `None` when
/// unscoped (admin / `all_filesystems`). A shortcut for
/// [FilesystemAccess::granted] when nothing else about the access
/// is needed — otherwise load it once with
/// [client_filesystem_access].
pub async fn granted_filesystems(
  client: &Client,
) -> mogh_error::Result<Option<Vec<FilesystemId>>> {
  Ok(client_filesystem_access(client).await?.granted())
}

/// The environments the client may read secrets in (by policy, or
/// implied by its groups), for the surfaces scoped in SQL (archived
/// listings, secret mapping listing, counts): `None` when unscoped
/// (admin / `all_environments`). A shortcut for [SecretAccess::granted]
/// when nothing else about the access is needed — otherwise load
/// it once with [client_secret_access].
pub async fn granted_environments(
  client: &Client,
) -> mogh_error::Result<Option<Vec<EnvironmentId>>> {
  Ok(client_secret_access(client).await?.granted())
}

/// The filesystems the client may read, with its write flag on each
/// (see [FilesystemAccess::mark]).
pub async fn list_filesystems_for_client(
  client: &Client,
  terms: &[String],
  page: Page,
  sort: Sort<FilesystemSortBy>,
  provider: Option<&FilesystemProviderId>,
) -> mogh_error::Result<Vec<FilesystemRecord>> {
  let access = client_filesystem_access(client).await?;
  let mut filesystems = match access.granted() {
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
  access.mark(&mut filesystems);
  Ok(filesystems)
}

pub async fn ensure_client_filesystem_permission(
  client: &Client,
  filesystem: FilesystemId,
  write_required: bool,
) -> mogh_error::Result<()> {
  client_filesystem_access(client)
    .await?
    .ensure(&filesystem, write_required)
}

/// What a delete by the client may do with what is already archived
/// (see [Purge]): admins purge it; every other client archives and
/// restores only, a single delete of an archived row refused (403),
/// a batch delete leaving it as it is.
pub fn purge_mode(client: &Client, batch: bool) -> Purge {
  if client.is_admin_user() {
    Purge::Allowed
  } else if batch {
    Purge::Skipped
  } else {
    Purge::Refused
  }
}

/// Resolves the interpolation settings on a request into the
/// [Interpolation] to decrypt nodes with: the requested
/// environments (by id or path, see
/// [crate::db::query::environment::resolve_environment_refs])
/// resolve to active environment ids (request order kept), the
/// client must be granted every requested environment (by policy,
/// or implied by a group of its path), and each is then expanded to its ancestor chain (root first,
/// see [crate::db::query::environment::expand_ids_with_ancestors])
/// so a child inherits its parents beneath its own secrets.
///
/// The check only applies when interpolating, and to the
/// *requested* environments: grants flow up (a client granted
/// `app/prod` reads what it inherits from `app`), never down. For
/// clients granted every environment (admins, `all_environments`),
/// references with no active environment simply resolve to
/// nothing; for other clients they are denied (no policy can grant
/// them).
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
  let access = client_secret_access(client).await?;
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

/// [client_interpolation] with the client's secret access already
/// resolved, for a read resolving the client's grants once for its
/// filesystem and its interpolation (see [client_access]).
pub async fn client_interpolation_with(
  access: &SecretAccess,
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

  // Unscoped (admin / `all_environments`) clients skip the check.
  if let Some(allowed) = &access.read {
    // Each refused reference named once (the read dispatch bounds
    // how many a request names, and how long each is).
    let mut named = HashSet::new();
    let denied = environments
      .iter()
      .zip(&resolved)
      .filter(|(_, id)| {
        !id.as_ref().is_some_and(|id| allowed.contains(&id.0))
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

/// The environments a client can read / write secrets in. `None`
/// means every environment: admins, or an enabled policy with
/// `all_environments` (and, for `write`, `secret_write` too).
/// Otherwise `read` holds what the enabled policies grant and what
/// the client's groups imply ([ImpliedGrants]), `write` what the
/// policies with `secret_write` grant (implied access is read
/// only).
pub struct SecretAccess {
  pub read: Option<HashSet<String>>,
  pub write: Option<HashSet<String>>,
}

impl SecretAccess {
  pub fn can_read(&self, environment: &EnvironmentId) -> bool {
    self
      .read
      .as_ref()
      .is_none_or(|read| read.contains(&environment.0))
  }
  pub fn can_write(&self, environment: &EnvironmentId) -> bool {
    self
      .write
      .as_ref()
      .is_none_or(|write| write.contains(&environment.0))
  }
  /// The readable environments as ids, for the scoped list
  /// surfaces (see [granted_environments]): `None` when unscoped.
  pub fn granted(&self) -> Option<Vec<EnvironmentId>> {
    self
      .read
      .as_ref()
      .map(|read| read.iter().cloned().map(EnvironmentId).collect())
  }
  /// Whether a reference (id or path) resolving to no active
  /// environment is refused FORBIDDEN rather than NOT_FOUND (see
  /// [readable_environment]): to a client scoped to specific
  /// environments, unless it is the id of one the client is
  /// granted (archived since: a purge drops the grant), which
  /// tells it nothing it does not already know. Only a policy grant
  /// outlives the archive: implied access covers active
  /// environments alone, so an archived one is FORBIDDEN to a
  /// client only implied it.
  pub fn hides_missing(&self, reference: &str) -> bool {
    self.read.is_some()
      && !crate::db::sql::maybe_id::<EnvironmentId>(reference)
        .is_some_and(|id| {
          self.can_read(&EnvironmentId::from_u128(id.as_u128()))
        })
  }
}

/// An active environment by id or path (see
/// [crate::db::query::environment::get_environment]) the client
/// may read secrets in, else FORBIDDEN. To a client scoped to
/// specific environments, an environment that does not exist is
/// the same FORBIDDEN as one it is not granted, so it cannot probe
/// which paths exist outside its grants (as ListEnvironments'
/// `parent` does not let it). An id a policy grants it stays a 404
/// once archived (see [SecretAccess::hides_missing]), and unscoped
/// clients (admins, `all_environments`) see everything anyway and
/// get the 404.
pub async fn readable_environment(
  access: &SecretAccess,
  reference: &str,
) -> mogh_error::Result<EnvironmentRecord> {
  permitted_environment(access, reference, false).await
}

/// [readable_environment] for writing secrets: an active
/// environment by id or path the client may write secrets in, else
/// FORBIDDEN, a missing one to a client scoped to specific
/// environments included.
pub async fn writable_environment(
  access: &SecretAccess,
  reference: &str,
) -> mogh_error::Result<EnvironmentRecord> {
  permitted_environment(access, reference, true).await
}

async fn permitted_environment(
  access: &SecretAccess,
  reference: &str,
  write: bool,
) -> mogh_error::Result<EnvironmentRecord> {
  let denied = || {
    mogh_error::anyhow::anyhow!("Permission denied")
      .status_code(StatusCode::FORBIDDEN)
  };
  let permitted = |environment: &EnvironmentId| {
    if write {
      access.can_write(environment)
    } else {
      access.can_read(environment)
    }
  };
  match crate::db::query::environment::get_environment(reference)
    .await
  {
    Ok(environment) if permitted(&environment.id) => Ok(environment),
    Ok(_) => Err(denied()),
    Err(e)
      if e.status == StatusCode::NOT_FOUND
        && access.hides_missing(reference) =>
    {
      Err(denied())
    }
    Err(e) => Err(e),
  }
}

/// Secret access is granted per environment. Admins have all access.
/// Otherwise, reading a secret needs an enabled policy granting the
/// environment (by list, or `all_environments`) or a group of the
/// environment's path ([ImpliedGrants]), and writing (create /
/// update / delete) needs a policy with `secret_write` as well.
pub async fn client_secret_access(
  client: &Client,
) -> mogh_error::Result<SecretAccess> {
  if let Client::User(user) = client
    && user.admin
  {
    return Ok(SecretAccess {
      read: None,
      write: None,
    });
  }
  Ok(client_grants(client).await?.secret_access())
}

/// Ensures the client can read (or write, with `write = true`)
/// secrets in the environment. See [client_secret_access].
pub async fn ensure_client_secret_permission(
  client: &Client,
  environment: &EnvironmentId,
  write: bool,
) -> mogh_error::Result<()> {
  ensure_client_secret_permissions(
    client,
    std::slice::from_ref(environment),
    write,
  )
  .await
}

/// [ensure_client_secret_permission] for many environments at once,
/// eg. when moving a secret between environments.
pub async fn ensure_client_secret_permissions(
  client: &Client,
  environments: &[EnvironmentId],
  write: bool,
) -> mogh_error::Result<()> {
  let access = client_secret_access(client).await?;
  let allowed = match if write { access.write } else { access.read } {
    // Unscoped: admin / `all_environments`.
    None => return Ok(()),
    Some(allowed) => allowed,
  };

  let denied = environments
    .iter()
    .filter(|environment| !allowed.contains(&environment.0))
    .map(|environment| environment.0.clone())
    .collect::<Vec<_>>();

  if denied.is_empty() {
    return Ok(());
  }

  Err(
    mogh_error::anyhow::anyhow!(
      "Permission denied for secret {} in environments: {}",
      if write { "write" } else { "read" },
      denied.join(", ")
    )
    .status_code(StatusCode::FORBIDDEN),
  )
}

/// The checkpoint reads' gate on their target: the client may read
/// the file's filesystem / the secret's environment (403), and an
/// archived target (see [hide_archived]: a node on an archived
/// filesystem, a secret in an archived environment included) is
/// served to admins only, `missing` (the read's own not found
/// message) to everyone else.
pub async fn ensure_client_checkpoint_target_permission(
  client: &Client,
  target: &CheckpointTarget,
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
      ensure_client_filesystem_permission(
        client,
        node.filesystem.clone(),
        false,
      )
      .await?;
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
      ensure_client_secret_permission(
        client,
        &secret.environment,
        false,
      )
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
  use cicada_client::entities::config::core::CoreConfig;

  use super::ImpliedGroupAccess;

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
}
