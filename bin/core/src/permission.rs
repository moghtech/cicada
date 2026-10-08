use std::collections::HashSet;

use axum::http::StatusCode;
use cicada_client::entities::{
  checkpoint::CheckpointTarget,
  environment::{EnvironmentId, EnvironmentRecord},
  filesystem::{FilesystemId, FilesystemRecord, FilesystemSortBy},
  filesystem_provider::FilesystemProviderId,
  policy::PolicyRecord,
  typeid::ResourceId,
};
use futures_util::StreamExt as _;
use mogh_error::AddStatusCodeError as _;

use crate::{
  auth::middleware::Client,
  db::{
    query::{
      filesystem::list_all_filesystems,
      policy::list_policies_for_client,
    },
    sql::{Page, Purge, Sort},
  },
  encryption::Interpolation,
};

/// The filesystems a client can read / write. `None` means every
/// filesystem: admins, or an enabled policy with `all_filesystems`
/// (and, for `write`, `filesystem_write` too).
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
  /// nothing it does not already know.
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
/// names exist outside its grants. An id it is granted stays a 404
/// once archived (see [FilesystemAccess::hides_missing]), and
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

/// Filesystem access is granted per filesystem. Admins have all
/// access. Otherwise, reading a filesystem needs an enabled policy
/// granting it (by list, or `all_filesystems`), and writing needs
/// one with `filesystem_write` as well.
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
  let policies = list_policies_for_client(client).await?;
  Ok(filesystem_access_from(&policies))
}

/// Both accesses from one policy listing, for callers needing
/// filesystem and secret scopes at once (eg. ws interest
/// resolution).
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
  let policies = list_policies_for_client(client).await?;
  Ok((
    filesystem_access_from(&policies),
    secret_access_from(&policies),
  ))
}

fn filesystem_access_from(
  policies: &[PolicyRecord],
) -> FilesystemAccess {
  FilesystemAccess {
    read: granted_set(
      policies.iter(),
      |p| &p.filesystems,
      |p| p.all_filesystems,
    ),
    write: granted_set(
      policies.iter().filter(|p| p.filesystem_write),
      |p| &p.filesystems,
      |p| p.all_filesystems,
    ),
  }
}

fn secret_access_from(policies: &[PolicyRecord]) -> SecretAccess {
  SecretAccess {
    read: granted_set(
      policies.iter(),
      |p| &p.environments,
      |p| p.all_environments,
    ),
    write: granted_set(
      policies.iter().filter(|p| p.secret_write),
      |p| &p.environments,
      |p| p.all_environments,
    ),
  }
}

/// Unions the ids the policies grant, `None` as soon as one of
/// them grants everything.
fn granted_set<'a, Id: ResourceId + 'a>(
  policies: impl Iterator<Item = &'a PolicyRecord>,
  ids: impl Fn(&'a PolicyRecord) -> &'a Vec<Id>,
  all: impl Fn(&PolicyRecord) -> bool,
) -> Option<HashSet<String>> {
  let mut granted = HashSet::new();
  for policy in policies {
    if all(policy) {
      return None;
    }
    granted
      .extend(ids(policy).iter().map(|id| id.id_str().to_string()));
  }
  Some(granted)
}

/// The filesystems the client's policies grant reads on, for the
/// surfaces scoped in SQL (the filesystem listing, archived
/// listings, counts, search): `None` when unscoped (admin /
/// `all_filesystems`). A shortcut for
/// [FilesystemAccess::granted] when nothing else about the access
/// is needed — otherwise load it once with
/// [client_filesystem_access].
pub async fn granted_filesystems(
  client: &Client,
) -> mogh_error::Result<Option<Vec<FilesystemId>>> {
  Ok(client_filesystem_access(client).await?.granted())
}

/// The environments the client's policies grant secret reads in,
/// for the surfaces scoped in SQL (archived listings, secret
/// mapping listing, counts): `None` when unscoped (admin /
/// `all_environments`). A shortcut for [SecretAccess::granted]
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
  let access = client_filesystem_access(client).await?;
  let permitted = if write_required {
    access.can_write(&filesystem)
  } else {
    access.can_read(&filesystem)
  };
  if permitted {
    return Ok(());
  }
  Err(
    mogh_error::anyhow::anyhow!("Permission denied")
      .status_code(StatusCode::FORBIDDEN),
  )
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

/// Gates evaluated at once by [filter_permitted]: each does two or
/// three queries against a ten-connection pool.
const BATCH_GATE_CONCURRENCY: usize = 4;

/// The non-admin batch filter: runs `gate` over every id
/// concurrently and keeps what it permits, in request order. Only
/// FORBIDDEN is swallowed — the batch write APIs filter out the
/// ids a client lacks permission for rather than refusing the
/// whole request — while every other failure (unknown id, managed
/// filesystem, database error) propagates, exactly as the single
/// id request would fail. Admins are never denied, so for them
/// the gate is a pure validation pass.
pub async fn filter_permitted<I, T, Fut>(
  ids: Vec<I>,
  gate: impl Fn(I) -> Fut,
) -> mogh_error::Result<Vec<T>>
where
  Fut: Future<Output = mogh_error::Result<T>>,
{
  // Bounded: a large batch must not hold every pooled database
  // connection at once. Ordered, so the result keeps request order.
  let results: Vec<_> =
    futures_util::stream::iter(ids.into_iter().map(gate))
      .buffered(BATCH_GATE_CONCURRENCY)
      .collect()
      .await;
  let mut permitted = Vec::with_capacity(results.len());
  for result in results {
    match result {
      Ok(item) => permitted.push(item),
      Err(e) if e.status == StatusCode::FORBIDDEN => {}
      Err(e) => return Err(e),
    }
  }
  Ok(permitted)
}

/// Resolves the interpolation settings on a request into the
/// [Interpolation] to decrypt nodes with: the requested
/// environments (by id or path, see
/// [crate::db::query::environment::resolve_environment_refs])
/// resolve to active environment ids (request order kept), the
/// client must be granted every requested environment by policy,
/// and each is then expanded to its ancestor chain (root first,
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
  if !interpolated {
    return Ok(Interpolation::Disabled);
  }
  if environments.is_empty() {
    return Ok(Interpolation::Enabled {
      environments: Vec::new(),
    });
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
  if let Some(allowed) = client_secret_access(client).await?.read {
    let denied = environments
      .iter()
      .zip(&resolved)
      .filter(|(_, id)| {
        !id.as_ref().is_some_and(|id| allowed.contains(&id.0))
      })
      .map(|(reference, _)| reference.clone())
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
  /// tells it nothing it does not already know.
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
/// `parent` does not let it). An id it is granted stays a 404 once
/// archived (see [SecretAccess::hides_missing]), and unscoped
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
/// environment (by list, or `all_environments`), and writing
/// (create / update / delete) needs one with `secret_write` as well.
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
  let policies = list_policies_for_client(client).await?;
  Ok(secret_access_from(&policies))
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
  match target {
    CheckpointTarget::Node(id) => {
      let node = crate::db::query::node::get_node(&id.0).await?;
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
        crate::db::query::secret::get_secret(&id.0).await?;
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

/// Archived rows belong to the archive, which only admins browse
/// (and restore from): a by-id read of one answers every other
/// client the 404 of a row that does not exist, `missing` being
/// the lookup's own not found message. The reads call it after
/// their permission check, so a client the row is not granted to
/// still gets the 403 it would for an active row.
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
