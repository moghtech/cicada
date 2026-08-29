use std::collections::HashSet;

use axum::http::StatusCode;
use cicada_client::entities::{
  checkpoint::CheckpointTarget,
  filesystem::{FilesystemId, FilesystemRecord},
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
    sql::{Page, bind_terms, query_dyn, terms_clause},
  },
  encryption::Interpolation,
};

pub async fn list_filesystems_for_client(
  client: &Client,
  terms: &[String],
  page: Page,
  provider: Option<&FilesystemProviderId>,
) -> mogh_error::Result<Vec<FilesystemRecord>> {
  if let Client::User(user) = client
    && user.admin
  {
    return list_all_filesystems(terms, page, provider).await;
  }

  let filesystem_ids = list_policies_for_client(client)
    .await?
    .into_iter()
    .flat_map(|p| p.filesystems)
    .map(|id| crate::db::sql::id_uuid(&id))
    .collect::<mogh_error::Result<HashSet<_>>>()?;

  let (limit, offset) = page.binds();
  let terms_sql = terms_clause("name", 5, terms);
  let endpoint =
    crate::db::query::filesystem::provider_endpoint_col(
      "filesystems",
    );
  bind_terms(
    query_dyn(format!(
      "SELECT *, {endpoint} FROM filesystems
       WHERE id = ANY($1) AND archived IS NULL
         AND ($4::uuid IS NULL OR provider = $4){terms_sql}
       ORDER BY LOWER(name), name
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

/// Resolves the interpolation settings on a request into
/// the [Interpolation] to decrypt nodes with, checking the client
/// is granted every requested environment by policy.
///
/// The environment check only applies when interpolating.
pub async fn client_interpolation(
  client: &Client,
  interpolated: bool,
  environments: Vec<String>,
) -> mogh_error::Result<Interpolation> {
  if !interpolated {
    return Ok(Interpolation::Disabled);
  }
  ensure_client_environments_permission(client, &environments)
    .await?;
  Ok(Interpolation::Enabled { environments })
}

/// Every requested environment must be granted by some enabled
/// policy applying to the client. Admins bypass this.
pub async fn ensure_client_environments_permission(
  client: &Client,
  environments: &[String],
) -> mogh_error::Result<()> {
  if environments.is_empty() {
    return Ok(());
  }
  if let Client::User(user) = client
    && user.admin
  {
    return Ok(());
  }

  let allowed = list_policies_for_client(client)
    .await?
    .into_iter()
    .flat_map(|p| p.environments)
    .collect::<HashSet<_>>();

  let denied = environments
    .iter()
    .filter(|environment| !allowed.contains(*environment))
    .cloned()
    .collect::<Vec<_>>();

  if denied.is_empty() {
    return Ok(());
  }

  Err(
    mogh_error::anyhow::anyhow!(
      "Permission denied for environments: {}",
      denied.join(", ")
    )
    .status_code(StatusCode::FORBIDDEN),
  )
}

/// The environments a client can read / write secrets in.
/// `None` means all environments (admin).
pub struct SecretAccess {
  pub read: Option<HashSet<String>>,
  pub write: Option<HashSet<String>>,
}

impl SecretAccess {
  pub fn can_read(&self, environment: &str) -> bool {
    self
      .read
      .as_ref()
      .is_none_or(|read| read.contains(environment))
  }
  pub fn can_write(&self, environment: &str) -> bool {
    self
      .write
      .as_ref()
      .is_none_or(|write| write.contains(environment))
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
    .flat_map(|p| p.environments.iter().cloned())
    .collect::<HashSet<_>>();
  let write = policies
    .into_iter()
    .filter(|p| p.secret_write)
    .flat_map(|p| p.environments)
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
  environment: &str,
  write: bool,
) -> mogh_error::Result<()> {
  ensure_client_secret_permissions(client, &[environment], write)
    .await
}

/// [ensure_client_secret_permission] for many environments at once,
/// eg. when moving a secret between environments.
pub async fn ensure_client_secret_permissions(
  client: &Client,
  environments: &[&str],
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
    .filter(|environment| !allowed.contains(**environment))
    .map(|environment| environment.to_string())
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
