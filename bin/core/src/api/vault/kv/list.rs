//! LIST: the mount root's environments and an environment's
//! folders (child environments, secret name folders) and names.

use std::collections::BTreeSet;

use axum::{
  Extension,
  http::{Method, StatusCode},
  response::Response,
};
use cicada_client::entities::environment::EnvironmentRecord;
use serde_json::json;

use crate::{
  auth::middleware::Client,
  db::query,
  permission::{SecretAccess, client_secret_access},
};

use super::{
  super::{VaultError, VaultQuery, respond},
  KvQuery, denied, folders_below, granted_paths, is_list,
};

/// LIST under an environment: its child environments the client
/// can read (as folders), plus its own active secret names, folded
/// at `/` the way Vault lists folders (`app/db` lists as `app/`,
/// then `db` under `metadata/<environment>/app`). The two never
/// collide: a child environment and a secret name (or folder) may
/// not share a name (see
/// query::secret::ensure_no_child_environment_collision). Inherited
/// names are not listed: the listing is what the environment
/// itself holds, like the native secret listings.
///
/// An environment the client cannot read still lists the folders
/// leading down to the environments it is granted beneath it
/// (nothing of its own), so a grant on `app/prod` alone can be
/// browsed from the root; with nothing granted below, 403.
/// `granted` is the client's granted paths ([granted_paths]).
pub(super) async fn list_names(
  access: &SecretAccess,
  granted: &Option<Vec<String>>,
  environment: &EnvironmentRecord,
  prefix: Option<String>,
) -> Result<Response, VaultError> {
  let below = folders_below(granted, &environment.path);
  let mut keys = BTreeSet::new();
  if !access.can_read(&environment.id) {
    if below.is_empty() || prefix.is_some() {
      return Err(VaultError::from(denied()));
    }
    keys.extend(below.into_iter().map(|name| format!("{name}/")));
    return Ok(respond(json!({ "keys": keys })));
  }
  if prefix.is_none() {
    keys.extend(
      query::environment::list_child_environments(&environment.id)
        .await?
        .into_iter()
        .filter(|(id, name)| {
          access.can_read(id) || below.contains(name)
        })
        .map(|(_, name)| format!("{name}/")),
    );
  }
  let prefix = prefix
    .map(|prefix| format!("{prefix}/"))
    .unwrap_or_default();
  keys.extend(
    query::secret::list_secret_names(&environment.id)
      .await?
      .into_iter()
      .filter_map(|name| {
        let rest = name.strip_prefix(&prefix)?;
        Some(match rest.split_once('/') {
          Some((folder, _)) => format!("{folder}/"),
          None => rest.to_string(),
        })
      }),
  );
  if keys.is_empty() {
    return Err(VaultError::not_found());
  }
  Ok(respond(json!({ "keys": keys })))
}

/// LIST on the mount root: the root environments (as folders) the
/// client can read, or has a granted environment beneath.
pub async fn metadata_root(
  method: Method,
  Extension(client): Extension<Client>,
  VaultQuery(query): VaultQuery<KvQuery>,
) -> Result<Response, VaultError> {
  if !is_list(&method, &query) {
    return Err(VaultError::new(
      StatusCode::METHOD_NOT_ALLOWED,
      "unsupported operation",
    ));
  }
  let access = client_secret_access(&client)
    .await
    .map_err(VaultError::from)?;
  let granted = granted_paths(&access).await?;
  // The root names of the granted paths.
  let roots = granted
    .iter()
    .flatten()
    .filter_map(|path| path.split('/').next())
    .map(str::to_string)
    .collect::<BTreeSet<_>>();
  let keys = query::environment::list_root_environments()
    .await?
    .into_iter()
    .filter(|(id, name)| access.can_read(id) || roots.contains(name))
    .map(|(_, name)| format!("{name}/"))
    .collect::<Vec<_>>();
  if keys.is_empty() {
    return Err(VaultError::not_found());
  }
  Ok(respond(json!({ "keys": keys })))
}
