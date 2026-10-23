//! LIST: the mount root's environments and an environment's
//! folders (child environments, secret name folders) and names.

use std::collections::BTreeSet;

use axum::{
  Extension,
  http::{Method, StatusCode},
  response::Response,
};
use cicada_client::entities::{
  capability::Capability, environment::EnvironmentRecord,
};
use serde_json::json;

use crate::{
  auth::middleware::Client, db::query, permission::Access,
};

use super::{
  super::{VaultError, VaultQuery, respond},
  KvQuery, denied,
  effective::mapping_failure,
  folders_below, granted_paths, is_list,
};

/// LIST under an environment: its child environments the client
/// can read (as folders), plus its own active secret names and the
/// names its own secret mappings hold, folded at `/` the way Vault
/// lists folders (`app/db` lists as `app/`, then `db` under
/// `metadata/<environment>/app`). A child environment and a stored
/// name (or folder) never collide, Core refuses whichever comes
/// second (see query::secret::ensure_no_child_environment_collision);
/// a mapping's name that collides with a child the client can read
/// is left out, since its path reads the child. Inherited names
/// are not listed: the listing is what the environment itself
/// holds, its mappings included, like the native secret listings.
/// A mapping that cannot enumerate its names fails the LIST with
/// the failure's status, like the env file export: a listing
/// silently short of a mapping's names would read downstream as
/// deleted secrets.
///
/// An environment the client cannot read still lists the folders
/// leading down to the environments it is granted beneath it
/// (nothing of its own), so a grant on `app/prod` alone can be
/// browsed from the root; with nothing granted below, 403.
/// `granted` is the client's granted paths ([granted_paths]).
pub(super) async fn list_names(
  access: &Access,
  granted: &Option<Vec<String>>,
  environment: &EnvironmentRecord,
  prefix: Option<String>,
) -> Result<Response, VaultError> {
  let below = folders_below(granted, &environment.path);
  let mut keys = BTreeSet::new();
  if !access.allows(Capability::SecretList, &environment.id) {
    if below.is_empty() || prefix.is_some() {
      return Err(VaultError::from(denied()));
    }
    keys.extend(below.into_iter().map(|name| format!("{name}/")));
    return Ok(respond(json!({ "keys": keys })));
  }
  let children =
    query::environment::list_child_environments(&environment.id)
      .await?;
  if prefix.is_none() {
    keys.extend(
      children
        .iter()
        .filter(|(id, name)| {
          access.allows(Capability::SecretList, id)
            || below.contains(name)
        })
        .map(|(_, name)| format!("{name}/")),
    );
  }
  // The children whose paths win over a mapped name of theirs (a
  // path resolves to the longest environment the client can read,
  // see [super::resolve_path]). A folder prefix is never one.
  let shadowing = children
    .iter()
    .filter(|(id, _)| {
      prefix.is_none() && access.allows(Capability::SecretList, id)
    })
    .map(|(_, name)| name.as_str())
    .collect::<BTreeSet<_>>();
  let prefix = prefix
    .map(|prefix| format!("{prefix}/"))
    .unwrap_or_default();
  // The names under the prefix, folded at the next `/`.
  let fold = |name: String| -> Option<String> {
    let rest = name.strip_prefix(&prefix)?;
    Some(match rest.split_once('/') {
      Some((folder, _)) => format!("{folder}/"),
      None => rest.to_string(),
    })
  };
  keys.extend(
    query::secret::list_secret_names(&environment.id)
      .await?
      .into_iter()
      .filter_map(&fold),
  );
  // The environment's own mappings' names: the ones the env file
  // export carries (`representable_env_name`), like its reads.
  let chains = query::secret_mapping::mappings_for_environments(
    std::slice::from_ref(&environment.id),
  )
  .await?;
  if let Some(mappings) = chains.get(&environment.id.0) {
    for (mapping, provider) in mappings {
      let names =
        crate::secret_providers::mapping_names(mapping, provider)
          .await
          .map_err(|e| mapping_failure(e, mapping, "enumerate"))?;
      keys.extend(
        names
          .into_iter()
          .filter(|name| {
            crate::env_file::representable_env_name(name)
              && !shadowing
                .contains(name.split('/').next().unwrap_or(name))
          })
          .filter_map(&fold),
      );
    }
  }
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
  let access = Access::of(&client).await.map_err(VaultError::from)?;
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
    .filter(|(id, name)| {
      access.allows(Capability::SecretList, id)
        || roots.contains(name)
    })
    .map(|(_, name)| format!("{name}/"))
    .collect::<Vec<_>>();
  if keys.is_empty() {
    return Err(VaultError::not_found());
  }
  Ok(respond(json!({ "keys": keys })))
}
