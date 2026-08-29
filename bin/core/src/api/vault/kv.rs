//! The KV v2 secrets engine handlers. Paths map as
//! `<environment>` or `<environment>/<name>` (the name may contain
//! `/`); versions are the secret's checkpoint chain; delete /
//! undelete / destroy map onto archive / restore / checkpoint
//! deletion. Content reads and every write are audited like their
//! native api counterparts.

use std::collections::BTreeSet;

use axum::{
  Extension,
  body::Bytes,
  extract::{Path, Query},
  http::{Method, StatusCode},
  response::{IntoResponse, Response},
};
use cicada_client::{
  api::{
    read::FindSecret,
    write::{
      CreateSecret, DeleteSecret, RestoreSecret, UpdateSecretData,
    },
  },
  entities::{
    Iso8601Timestamp,
    checkpoint::CheckpointTarget,
    environment::{EnvironmentId, EnvironmentRecord},
    log::{LogOperation, LogTargetKind},
    secret::{SecretId, SecretRecord},
  },
};
use mogh_error::{
  AddStatusCode as _, AddStatusCodeError as _,
  anyhow::{Context as _, anyhow},
};
use mogh_resolver::Resolve as _;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
  api::{
    audit::{self, AuditTarget},
    read::ReadArgs,
    write::WriteArgs,
  },
  auth::middleware::Client,
  db::query,
  encryption::{decrypt_checkpoint, decrypt_secrets},
  permission::{
    client_secret_access, ensure_client_secret_permission,
  },
  providers::DEFAULT_VAULT_FIELD,
};

use super::{VaultError, kv_err, respond, respond_with_warnings};

/// The checkpoint version queries are keyed by [CheckpointTarget].
fn target(secret: &SecretId) -> CheckpointTarget {
  CheckpointTarget::Secret(secret.clone())
}

#[derive(Deserialize, Default)]
pub struct KvQuery {
  version: Option<i64>,
  list: Option<String>,
}

/// `<environment>` or `<environment>/<name>` from the path under
/// `data/` etc. The name may itself contain `/`.
fn parse_path(
  path: &str,
) -> Result<(String, Option<String>), VaultError> {
  let path = path.trim_matches('/');
  if path.is_empty() {
    return Err(VaultError::bad_request(
      "missing path: expected <environment> or <environment>/<name>",
    ));
  }
  Ok(match path.split_once('/') {
    Some((environment, name)) => {
      (environment.to_string(), Some(name.to_string()))
    }
    None => (path.to_string(), None),
  })
}

fn ts(t: &Iso8601Timestamp) -> String {
  t.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

/// The active environment at the path's first segment. The Vault
/// surface never creates environments implicitly: unknown names
/// 404 (create the environment over the native api first).
async fn resolve_environment(
  environment: &str,
) -> mogh_error::Result<EnvironmentRecord> {
  query::environment::find_environment_by_name(environment)
    .await?
    .with_context(|| format!("No environment named '{environment}'"))
    .status_code(StatusCode::NOT_FOUND)
}

/// The `metadata` object of data reads and the data of write
/// responses.
fn version_metadata(
  version: i32,
  created_time: String,
  deletion_time: String,
) -> Value {
  json!({
    "created_time": created_time,
    "custom_metadata": null,
    "deletion_time": deletion_time,
    "destroyed": false,
    "version": version,
  })
}

/// Audit targets for by-name secret content operations, mirroring
/// the native FindSecret / CreateSecret arms.
fn name_targets(environment: &str, name: &str) -> Vec<AuditTarget> {
  [
    AuditTarget::name(LogTargetKind::Secret, name),
    AuditTarget::name(LogTargetKind::Environment, environment),
  ]
  .into_iter()
  .flatten()
  .collect()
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
  Path(path): Path<String>,
  Query(query): Query<KvQuery>,
  body: Bytes,
) -> Result<Response, VaultError> {
  let (environment, name) = parse_path(&path)?;
  match method {
    Method::GET => match name {
      Some(name) => {
        read_secret(client, environment, name, query.version).await
      }
      None => read_environment(client, environment).await,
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
      write_secret(client, environment, name, &body).await
    }
    Method::DELETE => {
      let Some(name) = name else {
        return Err(VaultError::bad_request(
          "delete targets data/<environment>/<name>",
        ));
      };
      archive_secret(client, environment, name, true, "VaultKvDelete")
        .await
    }
    _ => Err(VaultError::new(
      StatusCode::METHOD_NOT_ALLOWED,
      "unsupported operation",
    )),
  }
}

/// Path mode read: the secret's value under the `value` field (the
/// default field of cicada's own Vault provider client, so a
/// cicada -> cicada roundtrip needs no configuration).
async fn read_secret(
  client: Client,
  environment: String,
  name: String,
  version: Option<i64>,
) -> Result<Response, VaultError> {
  let res = match version {
    None => read_current(&client, &environment, &name).await,
    Some(version) => {
      read_version(&client, &environment, &name, version).await
    }
  };
  audit::record(
    LogOperation::Read,
    "VaultKvRead",
    &client,
    name_targets(&environment, &name),
    res.as_ref().err(),
  );
  let (value, version, created_time) = res.map_err(kv_err)?;
  Ok(respond(json!({
    "data": { DEFAULT_VAULT_FIELD: value },
    "metadata": version_metadata(
      version,
      created_time,
      String::new(),
    ),
  })))
}

async fn read_current(
  client: &Client,
  environment: &str,
  name: &str,
) -> mogh_error::Result<(String, i32, String)> {
  let secret = FindSecret {
    name: name.to_string(),
    environment: environment.to_string(),
  }
  .resolve(&ReadArgs {
    client: client.clone(),
  })
  .await?;
  let (version, created_at) =
    query::checkpoint::current_version(&target(&secret.id)).await?;
  Ok((
    secret.data.unwrap_or_default(),
    version,
    ts(&created_at.unwrap_or(secret.updated_at)),
  ))
}

async fn read_version(
  client: &Client,
  environment: &str,
  name: &str,
  version: i64,
) -> mogh_error::Result<(String, i32, String)> {
  let environment = resolve_environment(environment).await?;
  ensure_client_secret_permission(client, &environment.id, false)
    .await?;
  // Old versions of an archived (soft deleted) secret stay
  // readable, like on Vault.
  let secret = query::secret::find_secret_any(&environment.id, name)
    .await?
    .context("Failed to find Secret with given parameters.")
    .status_code(StatusCode::NOT_FOUND)?;
  let version = i32::try_from(version)
    .ok()
    .filter(|version| *version > 0)
    .context("Invalid version")
    .status_code(StatusCode::NOT_FOUND)?;
  let checkpoint = query::checkpoint::checkpoint_at_version(
    &target(&secret.id),
    version,
  )
  .await?
  .context("No such version")
  .status_code(StatusCode::NOT_FOUND)?;
  let checkpoint = decrypt_checkpoint(checkpoint).await?;
  Ok((
    checkpoint.data.unwrap_or_default(),
    version,
    ts(&checkpoint.created_at),
  ))
}

/// Map mode read: every secret in the environment as one
/// name -> value map, matching cicada's own Map mode provider
/// expectations. Read only.
async fn read_environment(
  client: Client,
  environment: String,
) -> Result<Response, VaultError> {
  let res = read_environment_map(&client, &environment).await;
  audit::record(
    LogOperation::Read,
    "VaultKvRead",
    &client,
    AuditTarget::name(LogTargetKind::Environment, &environment)
      .into_iter()
      .collect(),
    res.as_ref().err(),
  );
  let (map, updated_at) = res.map_err(kv_err)?;
  Ok(respond(json!({
    "data": map,
    "metadata": version_metadata(1, ts(&updated_at), String::new()),
  })))
}

async fn read_environment_map(
  client: &Client,
  environment: &str,
) -> mogh_error::Result<(
  serde_json::Map<String, Value>,
  Iso8601Timestamp,
)> {
  let environment = resolve_environment(environment).await?;
  ensure_client_secret_permission(client, &environment.id, false)
    .await?;
  let secrets =
    query::secret::list_environment_secrets(&environment.id).await?;
  if secrets.is_empty() {
    return Err(
      anyhow!("No secrets in environment {}", environment.name)
        .status_code(StatusCode::NOT_FOUND),
    );
  }
  let secrets = decrypt_secrets(secrets).await;
  let updated_at = secrets
    .iter()
    .map(|secret| secret.updated_at)
    .max()
    .context("No secrets in environment")
    .status_code(StatusCode::NOT_FOUND)?;
  let map = secrets
    .into_iter()
    .map(|secret| {
      (secret.name, Value::String(secret.data.unwrap_or_default()))
    })
    .collect();
  Ok((map, updated_at))
}

// =========
// = WRITE =
// =========

#[derive(Deserialize)]
struct WriteBody {
  data: Option<serde_json::Map<String, Value>>,
  options: Option<WriteOptions>,
}

#[derive(Deserialize)]
struct WriteOptions {
  cas: Option<i64>,
}

/// A KV write maps onto create / update of the (environment, name)
/// secret. Cicada secrets hold a single value, so the payload must
/// be `{"value": ...}` (the canonical field) or any single entry
/// map; non-string values are stored as compact JSON.
async fn write_secret(
  client: Client,
  environment: String,
  name: String,
  body: &[u8],
) -> Result<Response, VaultError> {
  let body: WriteBody =
    serde_json::from_slice(body).map_err(|_| {
      VaultError::bad_request("unable to parse request body")
    })?;
  let Some(data) = body.data else {
    return Err(VaultError::bad_request("no data provided"));
  };
  let value = match data.get(DEFAULT_VAULT_FIELD) {
    Some(value) => value.clone(),
    None if data.len() == 1 => {
      data.into_iter().next().map(|(_, value)| value).unwrap()
    }
    _ => {
      return Err(VaultError::bad_request(format!(
        "cicada secrets hold a single value: send \
         {{\"data\": {{\"{DEFAULT_VAULT_FIELD}\": ...}}}} or a \
         single entry map",
      )));
    }
  };
  let value = match value {
    Value::String(value) => value,
    value => value.to_string(),
  };

  // Writes never create environments implicitly: the environment
  // is config (it carries the encryption key), created over the
  // native api first.
  let environment_record =
    resolve_environment(&environment).await.map_err(kv_err)?;
  ensure_client_secret_permission(
    &client,
    &environment_record.id,
    true,
  )
  .await
  .map_err(VaultError::from)?;
  let current =
    query::secret::find_active_secret(&environment_record.id, &name)
      .await?;

  if let Some(cas) = body.options.and_then(|options| options.cas) {
    let current_version = match &current {
      Some(secret) => {
        query::checkpoint::current_version(&target(&secret.id))
          .await?
          .0
      }
      None => 0,
    };
    if cas != current_version as i64 {
      return Err(VaultError::bad_request(
        "check-and-set parameter did not match the current version",
      ));
    }
  }

  let secret_id = match current {
    None => {
      let res = CreateSecret {
        name: name.clone(),
        environment: environment_record.id.clone(),
        description: String::new(),
        data: Some(value),
        checkpoint_name: None,
        checkpoint_description: None,
      }
      .resolve(&WriteArgs {
        client: client.clone(),
      })
      .await;
      audit::record(
        LogOperation::Create,
        "VaultKvWrite",
        &client,
        name_targets(&environment, &name),
        res.as_ref().err(),
      );
      res?.id
    }
    Some(secret) => {
      let res = UpdateSecretData {
        id: secret.id,
        data: value,
        checkpoint_name: None,
        checkpoint_description: None,
      }
      .resolve(&WriteArgs {
        client: client.clone(),
      })
      .await;
      audit::record(
        LogOperation::Update,
        "VaultKvWrite",
        &client,
        res
          .as_ref()
          .ok()
          .and_then(|secret| {
            AuditTarget::id(LogTargetKind::Secret, &secret.id)
          })
          .into_iter()
          .collect(),
        res.as_ref().err(),
      );
      res?.id
    }
  };

  let (version, created_at) =
    query::checkpoint::current_version(&target(&secret_id)).await?;
  Ok(respond(version_metadata(
    version,
    created_at.as_ref().map(ts).unwrap_or_default(),
    String::new(),
  )))
}

// ==========
// = DELETE =
// ==========

/// Soft delete: archives the active secret (restorable via
/// undelete). Shared by `DELETE data/` and `POST delete/` with the
/// current version, and by `DELETE metadata/` where a second call
/// on the archived secret removes it permanently (cicada's two
/// stage delete).
async fn archive_secret(
  client: Client,
  environment: String,
  name: String,
  active_only: bool,
  method: &'static str,
) -> Result<Response, VaultError> {
  let (_, secret) =
    find_any(&environment, &name, active_only).await?;
  let res = DeleteSecret {
    id: secret.id.clone(),
  }
  .resolve(&WriteArgs {
    client: client.clone(),
  })
  .await;
  // The Delete operation is refined to Archive at record time when
  // the target ends up archived, exactly like the native api.
  audit::record(
    LogOperation::Delete,
    method,
    &client,
    AuditTarget::id(LogTargetKind::Secret, &secret.id)
      .into_iter()
      .collect(),
    res.as_ref().err(),
  );
  res.map_err(kv_err)?;
  Ok(no_content())
}

/// The addressed secret: only the active row for data deletes
/// (`active_only`), the archived one as well for metadata deletes.
async fn find_any(
  environment: &str,
  name: &str,
  active_only: bool,
) -> Result<(EnvironmentId, SecretRecord), VaultError> {
  let environment =
    resolve_environment(environment).await.map_err(kv_err)?;
  let secret = if active_only {
    query::secret::find_active_secret(&environment.id, name).await?
  } else {
    query::secret::find_secret_any(&environment.id, name).await?
  };
  secret
    .map(|secret| (environment.id, secret))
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

/// `POST delete/<path>`: Vault soft deletes specific versions;
/// cicada archives the whole secret, so only the current version
/// can be targeted.
pub async fn delete_versions(
  Extension(client): Extension<Client>,
  Path(path): Path<String>,
  body: Bytes,
) -> Result<Response, VaultError> {
  let (environment, name) = parse_path(&path)?;
  let Some(name) = name else {
    return Err(VaultError::bad_request(
      "delete targets delete/<environment>/<name>",
    ));
  };
  let body: VersionsBody =
    serde_json::from_slice(&body).map_err(|_| {
      VaultError::bad_request("unable to parse request body")
    })?;
  if body.versions.is_empty() {
    return Err(VaultError::bad_request(
      "no version number provided",
    ));
  }
  let (_, secret) = find_any(&environment, &name, true).await?;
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
  archive_secret(client, environment, name, true, "VaultKvDelete")
    .await
}

/// `POST undelete/<path>`: restores the archived secret. If an
/// active secret took the name in the meantime the restore renames
/// with a ` (restored)` suffix, reported as a warning.
pub async fn undelete(
  Extension(client): Extension<Client>,
  Path(path): Path<String>,
) -> Result<Response, VaultError> {
  let (environment, name) = parse_path(&path)?;
  let Some(name) = name else {
    return Err(VaultError::bad_request(
      "undelete targets undelete/<environment>/<name>",
    ));
  };
  let environment =
    resolve_environment(&environment).await.map_err(kv_err)?;
  let secret =
    query::secret::find_archived_secret(&environment.id, &name)
      .await?
      .ok_or_else(VaultError::not_found)?;
  let res = RestoreSecret {
    id: secret.id.clone(),
  }
  .resolve(&WriteArgs {
    client: client.clone(),
  })
  .await;
  audit::record(
    LogOperation::Update,
    "VaultKvUndelete",
    &client,
    AuditTarget::id(LogTargetKind::Secret, &secret.id)
      .into_iter()
      .collect(),
    res.as_ref().err(),
  );
  let restored = res.map_err(kv_err)?;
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
/// versions (deletes the checkpoints). The current version is
/// refused — the current value lives on the secret itself, so
/// destroying its checkpoint would not remove it; delete the
/// secret instead.
pub async fn destroy(
  method: Method,
  Extension(client): Extension<Client>,
  Path(path): Path<String>,
  body: Bytes,
) -> Result<Response, VaultError> {
  if method != Method::POST && method != Method::PUT {
    return Err(VaultError::new(
      StatusCode::METHOD_NOT_ALLOWED,
      "unsupported operation",
    ));
  }
  let (environment, name) = parse_path(&path)?;
  let Some(name) = name else {
    return Err(VaultError::bad_request(
      "destroy targets destroy/<environment>/<name>",
    ));
  };
  let body: VersionsBody =
    serde_json::from_slice(&body).map_err(|_| {
      VaultError::bad_request("unable to parse request body")
    })?;
  if body.versions.is_empty() {
    return Err(VaultError::bad_request(
      "no version number provided",
    ));
  }
  let environment =
    resolve_environment(&environment).await.map_err(kv_err)?;
  ensure_client_secret_permission(&client, &environment.id, true)
    .await
    .map_err(VaultError::from)?;
  let secret = query::secret::find_secret_any(&environment.id, &name)
    .await?
    .ok_or_else(VaultError::not_found)?;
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
    res
      .as_ref()
      .map(|ids| AuditTarget::ids(LogTargetKind::Checkpoint, ids))
      .unwrap_or_default(),
    res.as_ref().err(),
  );
  res?;
  Ok(no_content())
}

// ============
// = METADATA =
// ============

pub async fn metadata(
  method: Method,
  Extension(client): Extension<Client>,
  Path(path): Path<String>,
  Query(query): Query<KvQuery>,
) -> Result<Response, VaultError> {
  let (environment, name) = parse_path(&path)?;
  if is_list(&method, &query) {
    return list_names(client, environment, name).await;
  }
  match method {
    Method::GET => match name {
      // Folders (the environment level) hold no metadata.
      None => Err(VaultError::not_found()),
      Some(name) => read_metadata(client, environment, name).await,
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
      archive_secret(
        client,
        environment,
        name,
        false,
        "VaultKvDeleteMetadata",
      )
      .await
    }
    _ => Err(VaultError::new(
      StatusCode::METHOD_NOT_ALLOWED,
      "unsupported operation",
    )),
  }
}

async fn read_metadata(
  client: Client,
  environment: String,
  name: String,
) -> Result<Response, VaultError> {
  let environment =
    resolve_environment(&environment).await.map_err(kv_err)?;
  ensure_client_secret_permission(&client, &environment.id, false)
    .await
    .map_err(VaultError::from)?;
  let secret = query::secret::find_secret_any(&environment.id, &name)
    .await?
    .ok_or_else(VaultError::not_found)?;
  let versions =
    query::checkpoint::list_versions(&target(&secret.id)).await?;
  let current =
    versions.last().map(|(version, _)| *version).unwrap_or(0);
  let oldest =
    versions.first().map(|(version, _)| *version).unwrap_or(0);
  let versions = versions
    .into_iter()
    .map(|(version, created_at)| {
      let deletion_time = secret
        .archived
        .filter(|_| version == current)
        .as_ref()
        .map(ts)
        .unwrap_or_default();
      (
        version.to_string(),
        json!({
          "created_time": ts(&created_at),
          "deletion_time": deletion_time,
          "destroyed": false,
        }),
      )
    })
    .collect::<serde_json::Map<_, _>>();
  Ok(respond(json!({
    "cas_required": false,
    "created_time": ts(&secret.created_at),
    "current_version": current,
    "custom_metadata": null,
    "delete_version_after": "0s",
    "max_versions": 0,
    "oldest_version": oldest,
    "updated_time": ts(&secret.updated_at),
    "versions": versions,
  })))
}

/// LIST under an environment: the active secret names, folded at
/// `/` the way Vault lists folders (`app/db` lists as `app/`, then
/// `db` under `metadata/<environment>/app`).
async fn list_names(
  client: Client,
  environment: String,
  prefix: Option<String>,
) -> Result<Response, VaultError> {
  let environment =
    resolve_environment(&environment).await.map_err(kv_err)?;
  ensure_client_secret_permission(&client, &environment.id, false)
    .await
    .map_err(VaultError::from)?;
  let prefix = prefix
    .map(|prefix| format!("{prefix}/"))
    .unwrap_or_default();
  let keys = query::secret::list_secret_names(&environment.id)
    .await?
    .into_iter()
    .filter_map(|name| {
      let rest = name.strip_prefix(&prefix)?;
      Some(match rest.split_once('/') {
        Some((folder, _)) => format!("{folder}/"),
        None => rest.to_string(),
      })
    })
    .collect::<BTreeSet<_>>();
  if keys.is_empty() {
    return Err(VaultError::not_found());
  }
  Ok(respond(json!({ "keys": keys })))
}

/// LIST on the mount root: the environments (as folders) the
/// client can read.
pub async fn metadata_root(
  method: Method,
  Extension(client): Extension<Client>,
  Query(query): Query<KvQuery>,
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
  let keys = query::environment::list_environment_names()
    .await?
    .into_iter()
    .filter(|(id, _)| access.can_read(id))
    .map(|(_, name)| format!("{name}/"))
    .collect::<Vec<_>>();
  if keys.is_empty() {
    return Err(VaultError::not_found());
  }
  Ok(respond(json!({ "keys": keys })))
}
