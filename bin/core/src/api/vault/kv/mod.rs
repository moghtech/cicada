//! The KV v2 secrets engine handlers. Paths map as
//! `<environment path>` or `<environment path>/<name>`: the
//! longest prefix that is an active environment (`app/prod`) is
//! the environment, the rest the secret name (which may itself
//! contain `/`). Reads see the environment's effective secrets
//! exactly as its env file export resolves them: its own stored
//! secrets, then the values of its secret mappings, then its
//! ancestors' the same way (see [effective]); writes, deletes and
//! destroys are local to the addressed environment, so an
//! inherited or mapped name is not found by them (a `cas` write
//! compares against the version the path reads, see
//! [write::write_secret]). Versions are the secret's checkpoint
//! chain (a mapped value has one version, derived from its
//! mapping's remote state, and an environment itself one derived
//! from its fingerprint, see [effective]); delete / undelete /
//! destroy map onto archive / restore / destroying checkpoints
//! (their data cleared, a tombstone kept, see
//! [query::checkpoint::destroy_versions]).
//! Content reads and every write are audited like their native
//! api counterparts.
//!
//! This module holds the path resolution and the routing glue of
//! the two multi-method routes (`data/`, `metadata/`); the
//! handlers live in [read], [mod@write], [delete] and [list].

use std::{collections::BTreeSet, net::IpAddr};

use axum::{
  Extension,
  body::Bytes,
  http::{Method, StatusCode},
  response::{IntoResponse, Response},
};
use cicada_client::entities::{
  Iso8601Timestamp,
  capability::Capability,
  checkpoint::CheckpointTarget,
  environment::{EnvironmentId, EnvironmentRecord},
  secret::SecretId,
};
use mogh_auth_server::request_ip::RequestIp;
use mogh_error::{AddStatusCodeError as _, anyhow::anyhow};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
  api::write::WriteArgs, auth::middleware::Client, db::query,
  permission::Access,
};

use super::{VaultError, VaultPath, VaultQuery};

mod delete;
mod effective;
mod list;
mod read;
mod write;

#[cfg(test)]
mod tests;

pub use delete::{delete_versions, destroy, undelete};
pub use list::metadata_root;

/// Db-backed handler suite, see [tests].
#[cfg(test)]
pub(crate) use tests::{
  vault_capability_suite, vault_kv_suite, vault_retention_suite,
};

/// The checkpoint version queries are keyed by [CheckpointTarget].
fn target(secret: &SecretId) -> CheckpointTarget {
  CheckpointTarget::Secret(secret.clone())
}

#[derive(Deserialize, Default)]
pub struct KvQuery {
  version: Option<i64>,
  list: Option<String>,
}

/// The longest path a KV request may address under `data/` etc.,
/// in bytes: comfortably more than the longest secret name (1,024
/// bytes, `names::MAX_SECRET_NAME_BYTES`) under a deep environment
/// path. Hyper takes request targets of up to 64 KiB, and the path
/// resolution looks up every prefix of the path (see
/// [query::environment::find_path_prefixes]), so the path is
/// bounded before anything else is done with it.
const MAX_PATH_BYTES: usize = 4096;

/// The `/`-separated segments of the path under `data/` etc.,
/// which must name at least an environment. A path longer than
/// [MAX_PATH_BYTES] is a 400 before it is split or looked up, and so
/// is one holding a NUL (`%00` decodes to one): no environment or
/// secret name has one, and Postgres text cannot hold it, so the
/// prefix lookup would only fail in the database (whose error the
/// answer would then carry).
fn path_segments(path: &str) -> Result<Vec<&str>, VaultError> {
  if path.len() > MAX_PATH_BYTES {
    return Err(VaultError::bad_request(format!(
      "path too long: at most {MAX_PATH_BYTES} bytes"
    )));
  }
  if path.contains('\0') {
    return Err(VaultError::bad_request(
      "invalid path: NUL is not allowed",
    ));
  }
  let path = path.trim_matches('/');
  if path.is_empty() {
    return Err(VaultError::bad_request(
      "missing path: expected <environment> or <environment>/<name>",
    ));
  }
  Ok(path.split('/').collect())
}

/// What a path under `data/` etc. resolved to: the addressed
/// environment, the rest of the path as the secret name, and the
/// client's access (loaded once for the whole request).
type Resolved = (EnvironmentRecord, Option<String>, Access);

/// The active environment at the longest prefix of the path under
/// `data/` etc., and the rest as the secret name (which may itself
/// contain `/`). The Vault surface never creates environments
/// implicitly: a path under no active environment is a 404
/// (create the environment over the native api first) — for an
/// unscoped client. A scoped one gets the same 403 as for an
/// environment it is not granted, so the answers never tell an
/// existing environment from a missing one (no existence oracle).
async fn resolve_path(
  client: &Client,
  path: &str,
) -> Result<Resolved, VaultError> {
  let segments = path_segments(path)?;
  let access = Access::of(client).await.map_err(VaultError::from)?;
  let candidates =
    query::environment::find_path_prefixes(&segments).await?;
  // The longest prefix the client holds a secret capability on
  // wins: an environment the client is not granted never changes
  // how a path it can use resolves (a secret named after an
  // ungranted child cannot exist in the parent, so the fallback
  // finds nothing there, the same as for a child that does not
  // exist). With no granted prefix, the longest, refused by the
  // permission check like before.
  let (environment, consumed) = candidates
    .iter()
    .find(|(environment, _)| {
      access.allows_area("secret", &environment.id)
    })
    .or_else(|| candidates.first())
    .cloned()
    .ok_or_else(|| no_environment(&access))?;
  let resolved = split_name(&segments, environment, consumed, access);
  refuse_untrimmed_name(&resolved)?;
  Ok(resolved)
}

/// A secret name with surrounding whitespace is a 400 on every
/// method addressing one secret: Cicada trims a name when it
/// stores it (`names::validate_secret_name`), so no secret has one
/// to read, delete or restore, and a write would store the trimmed
/// name, which the path never reads back (or answer 409 on an
/// existing one). Checked on an environment the client can read
/// only: an ungranted one answers the permission check's 403 first,
/// whatever the name (see [visible]), so the answer never tells
/// where an environment's path ends. A LIST's folder prefix is not
/// a name and keeps its whitespace (`db /x` is a valid name).
fn refuse_untrimmed_name(
  resolved: &Resolved,
) -> Result<(), VaultError> {
  let (environment, name, access) = resolved;
  match name {
    Some(name)
      if name.trim() != name.as_str()
        && access.allows(Capability::SecretList, &environment.id) =>
    {
      Err(VaultError::bad_request(
        "invalid secret name: secret names never begin or end with \
         whitespace",
      ))
    }
    _ => Ok(()),
  }
}

/// [resolve_path] for a LIST, which may also stop at an
/// environment the client cannot read but browses through: the
/// whole path naming one with a granted environment below it
/// (`LIST app/prod` with `app` and `app/prod/x` granted, but not
/// `app/prod`, lists `x/`). The whole path is taken when the
/// client can read it, or when it is an environment the client
/// browses through (granted environments below), ahead of a
/// shorter readable prefix; paths going on into secret folders
/// resolve like the other requests. Also returns the granted paths
/// the LIST shows the way down to.
async fn resolve_list_path(
  client: &Client,
  path: &str,
) -> Result<(Resolved, Option<Vec<String>>), VaultError> {
  let segments = path_segments(path)?;
  let access = Access::of(client).await.map_err(VaultError::from)?;
  let granted = granted_paths(&access).await?;
  let candidates =
    query::environment::find_path_prefixes(&segments).await?;
  let (environment, consumed) = candidates
    .iter()
    .find(|(environment, consumed)| {
      access.allows(Capability::SecretList, &environment.id)
        || (*consumed == segments.len()
          && !folders_below(&granted, &environment.path).is_empty())
    })
    .or_else(|| candidates.first())
    .cloned()
    .ok_or_else(|| no_environment(&access))?;
  Ok((
    split_name(&segments, environment, consumed, access),
    granted,
  ))
}

/// The resolved environment, the rest of the path as the name.
fn split_name(
  segments: &[&str],
  environment: EnvironmentRecord,
  consumed: usize,
  access: Access,
) -> Resolved {
  let name = segments[consumed..].join("/");
  (environment, (!name.is_empty()).then_some(name), access)
}

/// The answer for a path under no active environment: a 404 for
/// an unscoped client (admin / `environments = ["*"]`, which sees
/// every environment anyway), and for a scoped one exactly the
/// refusal of an environment it is not granted.
fn no_environment(access: &Access) -> VaultError {
  if access.everywhere_in_area("secret") {
    VaultError::not_found()
  } else {
    VaultError::from(denied())
  }
}

/// The permission refusal, the same whatever was refused, see
/// [permit].
fn denied() -> mogh_error::Error {
  anyhow!("Permission denied").status_code(StatusCode::FORBIDDEN)
}

/// The permission check of every handler, on the access
/// [resolve_path] loaded: one of `capabilities` on the addressed
/// environment (a grant covers what the environment inherits).
fn permit(
  access: &Access,
  environment: &EnvironmentId,
  capabilities: &[Capability],
) -> mogh_error::Result<()> {
  if capabilities
    .iter()
    .any(|capability| access.allows(*capability, environment))
  {
    Ok(())
  } else {
    Err(denied())
  }
}

/// Any secret capability on the environment, checked before a
/// handler looks at the rest of the request (a missing name, the
/// body): an environment the client holds nothing on answers the
/// 403 a missing one does (see [no_environment]), never a 400 /
/// 404 / 405 disclosing that it exists. The handler then checks
/// the capability it needs ([permit]).
fn visible(
  access: &Access,
  environment: &EnvironmentRecord,
) -> Result<(), VaultError> {
  if access.allows_area("secret", &environment.id) {
    Ok(())
  } else {
    Err(VaultError::from(denied()))
  }
}

/// The paths of the environments a scoped client lists secrets of,
/// `None` for an unscoped one (admin / `environments = ["*"]`):
/// what the LISTs descend towards through environments the client
/// cannot list themselves.
async fn granted_paths(
  access: &Access,
) -> mogh_error::Result<Option<Vec<String>>> {
  match access.granted::<EnvironmentId>(Capability::SecretList) {
    None => Ok(None),
    Some(ids) => Ok(Some(query::environment::paths_of(&ids).await?)),
  }
}

/// The child names under `path` on the way to a granted
/// environment: the folders a LIST of an environment shows for
/// the granted descendants below it. Empty for an unscoped client,
/// whose every child is readable anyway.
fn folders_below(
  granted: &Option<Vec<String>>,
  path: &str,
) -> BTreeSet<String> {
  let prefix = format!("{path}/");
  granted
    .iter()
    .flatten()
    .filter_map(|granted| granted.strip_prefix(&prefix))
    .filter_map(|rest| rest.split('/').next())
    .map(str::to_string)
    .collect()
}

/// The ancestor chain (root first, the environment last) a read
/// of the environment resolves through.
async fn chain(
  environment: &EnvironmentRecord,
) -> mogh_error::Result<Vec<EnvironmentId>> {
  query::environment::expand_ids_with_ancestors(std::slice::from_ref(
    &environment.id,
  ))
  .await
}

fn ts(t: &Iso8601Timestamp) -> String {
  t.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

/// The `metadata` object of data reads and the data of write
/// responses.
fn version_metadata(
  version: i32,
  created_time: String,
  deletion_time: String,
  destroyed: bool,
) -> Value {
  json!({
    "created_time": created_time,
    "custom_metadata": null,
    "deletion_time": deletion_time,
    "destroyed": destroyed,
    "version": version,
  })
}

/// The Vault surface runs the native write resolvers as the
/// request's client (it has no api key / token / device key of
/// its own to pass). It reaches the secret writes only, none of
/// which asks for a recent login (WriteArgs::require_recent_login),
/// so no login time is carried.
fn write_args(client: &Client, ip: IpAddr) -> WriteArgs {
  WriteArgs {
    client: client.clone(),
    ip,
    api_key: None,
    token: None,
    device_key: None,
    authenticated_at: None,
  }
}

/// The Vault surface mutates secrets through the resolvers
/// directly, bypassing the write dispatch's change-event hook:
/// publish the device notification explicitly.
fn publish_environment_changed(id: EnvironmentId) {
  crate::ws::events::publish(
    cicada_client::api::ws::ChangeEvent::EnvironmentsChanged {
      ids: vec![id],
    },
  );
}

fn no_content() -> Response {
  StatusCode::NO_CONTENT.into_response()
}

/// Whether the request is a LIST (the custom method Vault clients
/// send, or its `GET ?list=true` equivalent).
fn is_list(method: &Method, query: &KvQuery) -> bool {
  method.as_str() == "LIST"
    || query.list.as_deref().is_some_and(|list| list == "true")
}

// ========
// = DATA =
// ========

pub async fn data(
  method: Method,
  Extension(client): Extension<Client>,
  RequestIp(ip): RequestIp,
  VaultPath(path): VaultPath,
  VaultQuery(query): VaultQuery<KvQuery>,
  body: Bytes,
) -> Result<Response, VaultError> {
  let (environment, name, access) =
    resolve_path(&client, &path).await?;
  // The reads check (and audit) the permission themselves; every
  // other method is refused on an ungranted environment before
  // its request is looked at.
  if method != Method::GET {
    visible(&access, &environment)?;
  }
  match method {
    Method::GET => match name {
      Some(name) => {
        read::read_secret(
          client,
          &access,
          ip,
          &environment,
          name,
          query.version,
        )
        .await
      }
      None => {
        read::read_environment(client, &access, ip, &environment)
          .await
      }
    },
    // KV v2 PATCH is a merge; with single value secrets it
    // degenerates to a write.
    Method::POST | Method::PUT | Method::PATCH => {
      let Some(name) = name else {
        return Err(VaultError::bad_request(
          "the environment map is read only; write to \
           data/<environment>/<name>",
        ));
      };
      write::write_secret(
        client,
        &access,
        ip,
        &environment,
        name,
        &body,
      )
      .await
    }
    Method::DELETE => {
      let Some(name) = name else {
        return Err(VaultError::bad_request(
          "delete targets data/<environment>/<name>",
        ));
      };
      delete::archive_secret(
        client,
        &access,
        ip,
        &environment,
        name,
        true,
        "VaultKvDelete",
      )
      .await
    }
    _ => Err(VaultError::new(
      StatusCode::METHOD_NOT_ALLOWED,
      "unsupported operation",
    )),
  }
}

// ============
// = METADATA =
// ============

pub async fn metadata(
  method: Method,
  Extension(client): Extension<Client>,
  RequestIp(ip): RequestIp,
  VaultPath(path): VaultPath,
  VaultQuery(query): VaultQuery<KvQuery>,
) -> Result<Response, VaultError> {
  if is_list(&method, &query) {
    let ((environment, name, access), granted) =
      resolve_list_path(&client, &path).await?;
    return list::list_names(&access, &granted, &environment, name)
      .await;
  }
  let (environment, name, access) =
    resolve_path(&client, &path).await?;
  visible(&access, &environment)?;
  match method {
    Method::GET => match name {
      // The environment level: the environment's own version
      // (see [read::read_environment_metadata]).
      None => {
        read::read_environment_metadata(&access, &environment).await
      }
      Some(name) => {
        read::read_metadata(&client, &access, &environment, name)
          .await
      }
    },
    // Full removal: archives the active secret, permanently
    // removes an already archived one — cicada's two stage delete,
    // so completing the removal takes a second call.
    Method::DELETE => {
      let Some(name) = name else {
        return Err(VaultError::bad_request(
          "delete targets metadata/<environment>/<name>",
        ));
      };
      delete::archive_secret(
        client,
        &access,
        ip,
        &environment,
        name,
        false,
        "VaultKvDeleteMetadata",
      )
      .await
    }
    // The metadata is read only (fixed settings, no custom
    // metadata): `vault kv metadata put / patch` is refused.
    _ => Err(VaultError::new(
      StatusCode::METHOD_NOT_ALLOWED,
      "unsupported operation",
    )),
  }
}
