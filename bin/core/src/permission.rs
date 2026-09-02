use std::collections::{HashMap, HashSet};

use axum::http::StatusCode;
use cicada_client::entities::{
  checkpoint::CheckpointTarget,
  environment::EnvironmentId,
  filesystem::{FilesystemId, FilesystemRecord, FilesystemSortBy},
  filesystem_provider::FilesystemProviderId,
};
use mogh_error::{AddStatusCodeError as _, anyhow::Context as _};

use crate::{
  auth::middleware::Client,
  db::{
    pool,
    query::{
      filesystem::list_all_filesystems,
      policy::list_policies_for_client,
    },
    row::filesystem_record,
    sql::{Page, Sort, bind_terms, query_dyn, terms_clause},
  },
  encryption::Interpolation,
};

pub async fn list_filesystems_for_client(
  client: &Client,
  terms: &[String],
  page: Page,
  sort: Sort<FilesystemSortBy>,
  provider: Option<&FilesystemProviderId>,
) -> mogh_error::Result<Vec<FilesystemRecord>> {
  if let Client::User(user) = client
    && user.admin
  {
    return list_all_filesystems(terms, page, sort, provider).await;
  }

  let filesystem_ids = list_policies_for_client(client)
    .await?
    .into_iter()
    .flat_map(|p| p.filesystems)
    .map(|id| crate::db::sql::id_uuid(&id))
    .collect::<mogh_error::Result<HashSet<_>>>()?;

  let (limit, offset) = page.binds();
  let terms_sql = terms_clause("name", 5, terms);
  let endpoint = crate::db::query::filesystem::provider_endpoint_col(
    "filesystems",
  );
  let order = sort.order();
  bind_terms(
    query_dyn(format!(
      "SELECT *, {endpoint} FROM filesystems
       WHERE id = ANY($1) AND archived IS NULL
         AND ($4::uuid IS NULL OR provider = $4){terms_sql}
       ORDER BY {order}
       LIMIT NULLIF($2, 0) OFFSET $3"
    ))
    .bind(filesystem_ids.into_iter().collect::<Vec<_>>())
    .bind(limit)
    .bind(offset)
    .bind(provider.map(crate::db::sql::id_uuid).transpose()?),
    terms,
  )
  .fetch_all(pool())
  .await
  .context("Failed to query database for filesystems")?
  .iter()
  .map(filesystem_record)
  .collect()
}

pub async fn ensure_client_filesystem_permission(
  client: &Client,
  filesystem: FilesystemId,
  write_required: bool,
) -> mogh_error::Result<()> {
  if let Client::User(user) = client
    && user.admin
  {
    return Ok(());
  }

  let policies = list_policies_for_client(client).await?;

  // Check if any policy grants access to the whole filesystem
  if policies.iter().any(|policy| {
    let fs_access =
      policy.filesystems.iter().any(|fs| fs.0 == filesystem.0);
    if write_required {
      fs_access && policy.filesystem_write
    } else {
      fs_access
    }
  }) {
    return Ok(());
  }

  Err(
    mogh_error::anyhow::anyhow!("Permission denied")
      .status_code(StatusCode::FORBIDDEN),
  )
}

/// Resolves the interpolation settings on a request into the
/// [Interpolation] to decrypt nodes with: the requested
/// environment names resolve to active environment ids (request
/// order kept), and the client must be granted every requested
/// environment by policy.
///
/// The check only applies when interpolating. For admins, names
/// with no active environment simply resolve to nothing; for other
/// clients they are denied (no policy can grant them).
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
  let by_name: HashMap<String, EnvironmentId> =
    crate::db::query::environment::resolve_environment_names(
      &environments,
    )
    .await?
    .into_iter()
    .map(|environment| (environment.name, environment.id))
    .collect();

  let admin = matches!(client, Client::User(user) if user.admin);
  if !admin {
    let allowed = list_policies_for_client(client)
      .await?
      .into_iter()
      .flat_map(|p| p.environments)
      .map(|id| id.0)
      .collect::<HashSet<_>>();
    let denied = environments
      .iter()
      .filter(|name| {
        !by_name.get(*name).is_some_and(|id| allowed.contains(&id.0))
      })
      .cloned()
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

  Ok(Interpolation::Enabled {
    environments: environments
      .iter()
      .filter_map(|name| by_name.get(name).cloned())
      .collect(),
  })
}

/// The environments a client can read / write secrets in.
/// `None` means all environments (admin).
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
}

/// Secret access is granted per environment. Admins have all access.
/// Otherwise, reading a secret needs an enabled policy granting the
/// environment, and writing (create / update / delete) needs one
/// with `secret_write` as well.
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
  let read = policies
    .iter()
    .flat_map(|p| p.environments.iter())
    .map(|id| id.0.clone())
    .collect::<HashSet<_>>();
  let write = policies
    .into_iter()
    .filter(|p| p.secret_write)
    .flat_map(|p| p.environments)
    .map(|id| id.0)
    .collect::<HashSet<_>>();
  Ok(SecretAccess {
    read: Some(read),
    write: Some(write),
  })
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
    // Admin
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

pub async fn ensure_client_checkpoint_target_permission(
  client: &Client,
  target: &CheckpointTarget,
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
      .await
    }
  }
}
