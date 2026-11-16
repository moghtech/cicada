//! Soft delete, undelete and destroy: `DELETE data/`,
//! `POST delete/`, `POST undelete/`, `POST destroy/` and the two
//! stage `DELETE metadata/`.

use std::net::IpAddr;

use axum::{
  Extension,
  body::Bytes,
  http::{Method, StatusCode},
  response::Response,
};
use cicada_client::{
  api::write::{DeleteSecret, RestoreSecret},
  entities::{
    capability::Capability,
    checkpoint::CheckpointTarget,
    environment::{EnvironmentId, EnvironmentRecord},
    log::{LogOperation, LogTargetKind},
  },
};
use mogh_auth_server::request_ip::RequestIp;
use mogh_resolver::Resolve as _;
use serde::Deserialize;
use serde_json::Value;

use crate::{
  audit::{self, AuditTarget},
  auth::middleware::Client,
  db::{query, records::SecretRecord},
  permission::Access,
};

use super::{
  super::{VaultError, VaultPath, kv_err, respond_with_warnings},
  no_content, permit, publish_environment_changed, resolve_path,
  target, visible, write_args,
};

/// Soft delete: archives the active secret (restorable via
/// undelete). Shared by `DELETE data/` and `POST delete/` with the
/// current version, and by `DELETE metadata/` where a second call
/// on the archived secret removes it permanently (cicada's two
/// stage delete).
pub(super) async fn archive_secret(
  client: Client,
  access: &Access,
  ip: IpAddr,
  environment: &EnvironmentRecord,
  name: String,
  active_only: bool,
  method: &'static str,
) -> Result<Response, VaultError> {
  let (environment_id, secret) =
    find_any(access, environment, &name, active_only).await?;
  archive_found_secret(client, ip, environment_id, secret, method)
    .await
}

/// [archive_secret] for a secret already resolved by [find_any]
/// (environment resolved, write permission checked): archives it,
/// audits under `method` and publishes the environment's change
/// event. `POST delete/` resolves the secret itself to check the
/// requested versions first, then hands it here.
async fn archive_found_secret(
  client: Client,
  ip: IpAddr,
  environment_id: EnvironmentId,
  secret: SecretRecord,
  method: &'static str,
) -> Result<Response, VaultError> {
  let res = DeleteSecret {
    id: secret.id.clone(),
  }
  .resolve(&write_args(&client, ip))
  .await;
  // The Delete operation is refined to Archive at record time when
  // the target ends up archived, exactly like the native api.
  audit::record(
    LogOperation::Delete,
    method,
    &client,
    ip,
    AuditTarget::id(LogTargetKind::Secret, &secret.id)
      .into_iter()
      .collect(),
    res.as_ref().err(),
  );
  res.map_err(kv_err)?;
  publish_environment_changed(environment_id);
  Ok(no_content())
}

/// The addressed secret, local to the addressed environment (an
/// inherited name is not found: deletes never reach an ancestor):
/// only the active row for data deletes (`active_only`), the
/// archived one as well for metadata deletes. The `secret:delete`
/// check runs before the secret lookup can disclose existence (the
/// delete itself checks `secret:purge` for an archived one).
async fn find_any(
  access: &Access,
  environment: &EnvironmentRecord,
  name: &str,
  active_only: bool,
) -> Result<(EnvironmentId, SecretRecord), VaultError> {
  permit(access, &environment.id, &[Capability::SecretDelete])
    .map_err(VaultError::from)?;
  let secret = if active_only {
    query::secret::find_active_secret(&environment.id, name).await?
  } else {
    query::secret::find_secret_any(&environment.id, name).await?
  };
  secret
    .map(|secret| (environment.id.clone(), secret))
    .ok_or_else(VaultError::not_found)
}

#[derive(Deserialize)]
struct VersionsBody {
  #[serde(default)]
  versions: Vec<VersionNumber>,
}

/// The Vault CLI sends version numbers as strings
/// (`{"versions": ["1"]}`), the API docs as integers — accept
/// both. Unparseable strings become 0, matching no version.
#[derive(Deserialize)]
#[serde(untagged)]
enum VersionNumber {
  Int(i64),
  Str(String),
}

impl VersionNumber {
  fn value(&self) -> i64 {
    match self {
      VersionNumber::Int(version) => *version,
      VersionNumber::Str(version) => {
        version.trim().parse().unwrap_or(0)
      }
    }
  }
}

/// The `{"versions": [...]}` body of `delete/` and `destroy/`,
/// which must name at least one.
fn versions_body(body: &[u8]) -> Result<VersionsBody, VaultError> {
  let body: VersionsBody =
    serde_json::from_slice(body).map_err(|_| {
      VaultError::bad_request("unable to parse request body")
    })?;
  if body.versions.is_empty() {
    return Err(VaultError::bad_request(
      "no version number provided",
    ));
  }
  Ok(body)
}

/// `POST delete/<path>`: Vault soft deletes specific versions;
/// cicada archives the whole secret, so only the current version
/// can be targeted.
pub async fn delete_versions(
  Extension(client): Extension<Client>,
  RequestIp(ip): RequestIp,
  VaultPath(path): VaultPath,
  body: Bytes,
) -> Result<Response, VaultError> {
  let (environment, name, access) =
    resolve_path(&client, &path).await?;
  visible(&access, &environment)?;
  let Some(name) = name else {
    return Err(VaultError::bad_request(
      "delete targets delete/<environment>/<name>",
    ));
  };
  let body = versions_body(&body)?;
  let (environment_id, secret) =
    find_any(&access, &environment, &name, true).await?;
  let (current, _) =
    query::checkpoint::current_version(&target(&secret.id)).await?;
  if !body
    .versions
    .iter()
    .all(|version| version.value() == current as i64)
  {
    return Err(VaultError::bad_request(
      "cicada archives the whole secret on delete: only the \
       current version can be soft deleted (use destroy to remove \
       old versions permanently)",
    ));
  }
  archive_found_secret(
    client,
    ip,
    environment_id,
    secret,
    "VaultKvDelete",
  )
  .await
}

/// `POST undelete/<path>`: restores the archived secret. If an
/// active secret took the name in the meantime the restore renames
/// with a ` (restored)` suffix, reported as a warning.
pub async fn undelete(
  Extension(client): Extension<Client>,
  RequestIp(ip): RequestIp,
  VaultPath(path): VaultPath,
) -> Result<Response, VaultError> {
  let (environment, name, access) =
    resolve_path(&client, &path).await?;
  visible(&access, &environment)?;
  let Some(name) = name else {
    return Err(VaultError::bad_request(
      "undelete targets undelete/<environment>/<name>",
    ));
  };
  permit(&access, &environment.id, &[Capability::SecretRestore])
    .map_err(VaultError::from)?;
  let secret =
    query::secret::find_archived_secret(&environment.id, &name)
      .await?
      .ok_or_else(VaultError::not_found)?;
  let res = RestoreSecret {
    id: secret.id.clone(),
  }
  .resolve(&write_args(&client, ip))
  .await;
  audit::record(
    LogOperation::Update,
    "VaultKvUndelete",
    &client,
    ip,
    AuditTarget::id(LogTargetKind::Secret, &secret.id)
      .into_iter()
      .collect(),
    res.as_ref().err(),
  );
  let restored = res.map_err(kv_err)?;
  publish_environment_changed(environment.id);
  if restored.name != name {
    return Ok(respond_with_warnings(
      Value::Null,
      vec![format!(
        "restored as '{}': an active secret took the name '{name}' \
         in the meantime",
        restored.name,
      )],
    ));
  }
  Ok(no_content())
}

/// `POST/PUT destroy/<path>`: permanently removes the given
/// versions' data, each checkpoint kept as a tombstone, so the
/// version shows in the metadata as destroyed and reads back as
/// Vault answers a destroyed version (404, its metadata only);
/// an undelete restores the secret, never destroyed data. The
/// current version is refused — the current value lives on the
/// secret itself, so destroying its checkpoint would not remove
/// it; delete the secret instead. It removes checkpoints' data,
/// so it takes what the native removal (DeleteCheckpoint) takes,
/// through the same gate (`ensure_on_container`):
/// `checkpoint:delete` on the secret's environment (a secret writer
/// without it gets Vault's 403, and soft deletes / undeletes
/// instead), and an archived secret's checkpoints are the
/// archive's (Vault's 404 to a non-admin, 400 "restore it first"
/// to an admin).
pub async fn destroy(
  method: Method,
  Extension(client): Extension<Client>,
  RequestIp(ip): RequestIp,
  VaultPath(path): VaultPath,
  body: Bytes,
) -> Result<Response, VaultError> {
  if method != Method::POST && method != Method::PUT {
    return Err(VaultError::new(
      StatusCode::METHOD_NOT_ALLOWED,
      "unsupported operation",
    ));
  }
  let (environment, name, access) =
    resolve_path(&client, &path).await?;
  visible(&access, &environment)?;
  let Some(name) = name else {
    return Err(VaultError::bad_request(
      "destroy targets destroy/<environment>/<name>",
    ));
  };
  let body = versions_body(&body)?;
  // Before the lookup, like every Vault gate: a client without it
  // cannot tell which names exist.
  if !access.allows(Capability::CheckpointDelete, &environment.id) {
    return Err(VaultError::new(
      StatusCode::FORBIDDEN,
      "permission denied: destroying versions removes their data \
       for good, which takes checkpoint:delete (delete/ archives the \
       secret instead)",
    ));
  }
  let secret = query::secret::find_secret_any(&environment.id, &name)
    .await?
    .ok_or_else(VaultError::not_found)?;
  crate::api::write::checkpoint::ensure_on_container(
    &client,
    &access,
    &CheckpointTarget::Secret(secret.id.clone()),
    Capability::CheckpointDelete,
  )
  .await
  .map_err(kv_err)?;
  let (current, _) =
    query::checkpoint::current_version(&target(&secret.id)).await?;
  if body
    .versions
    .iter()
    .any(|version| version.value() == current as i64)
  {
    return Err(VaultError::bad_request(
      "refusing to destroy the current version: the current value \
       lives on the secret itself — delete the secret instead",
    ));
  }
  let versions = body
    .versions
    .iter()
    .filter_map(|version| i32::try_from(version.value()).ok())
    .collect::<Vec<_>>();
  let res = query::checkpoint::destroy_versions(
    &target(&secret.id),
    &versions,
  )
  .await;
  audit::record(
    LogOperation::Delete,
    "VaultKvDestroy",
    &client,
    ip,
    res
      .as_ref()
      .map(|ids| AuditTarget::ids(LogTargetKind::Checkpoint, ids))
      .unwrap_or_default(),
    res.as_ref().err(),
  );
  res?;
  Ok(no_content())
}
