//! The KV v2 secrets engine handlers. Paths map as
//! `<environment>` or `<environment>/<name>` (the name may contain
//! `/`); versions are the secret's checkpoint chain; delete /
//! undelete / destroy map onto archive / restore / checkpoint
//! deletion. Content reads and every write are audited like their
//! native api counterparts.

use std::{
  collections::BTreeSet,
  net::IpAddr,
  sync::{Arc, LazyLock},
};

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
use dashmap::DashMap;
use mogh_auth_server::request_ip::RequestIp;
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
  encryption::{decrypt_checkpoint, decrypt_secret},
  permission::{
    client_secret_access, ensure_client_secret_permission,
  },
  secret_providers::DEFAULT_VAULT_FIELD,
};

use super::{VaultError, kv_err, respond, respond_with_warnings};

/// The checkpoint version queries are keyed by [CheckpointTarget].
fn target(secret: &SecretId) -> CheckpointTarget {
  CheckpointTarget::Secret(secret.clone())
}

/// The per secret locks serializing `cas` writes, see [cas_guard].
static CAS_LOCKS: LazyLock<
  DashMap<String, Arc<tokio::sync::Mutex<()>>>,
> = LazyLock::new(Default::default);

/// Hold the (environment, name) lock for the whole of a `cas`
/// write. KV v2 `cas` is a compare-and-set, so the version check
/// and the write that follows it must not interleave with another
/// `cas` writer of the same secret. Two `cas=0` creates would
/// otherwise both pass the check, one failing on the unique
/// index with a 409 instead of Vault's check-and-set message.
///
/// Done in process, HA blocker: a Vault client talks to one
/// Core, and the alternative (a database advisory lock) would buy
/// cross-instance ordering that the rest of this surface does not
/// promise either. With two Core instances each serializes its own
/// `cas` writers, and a lost race still fails on the unique
/// index (409) for a create, or with the next version for an
/// update. Writes without `cas` take no lock, as they carry no
/// expectation to violate.
async fn cas_guard(
  environment: &EnvironmentId,
  name: &str,
) -> CasGuard {
  let key = format!("{}/{name}", environment.0);
  let lock = CAS_LOCKS.entry(key.clone()).or_default().clone();
  CasGuard {
    key,
    guard: Some(lock.lock_owned().await),
  }
}

/// The [cas_guard] lock, released on drop — along with its table
/// entry when nothing else holds the lock. The keys come from user
/// supplied names: the table must not grow with every secret ever
/// written.
struct CasGuard {
  key: String,
  guard: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl Drop for CasGuard {
  fn drop(&mut self) {
    // The guard owns an Arc of the lock: drop it first, so one
    // reference left means the table holds the only one (a waiter
    // holds its own clone, and takes it under the same shard lock
    // this removal takes).
    drop(self.guard.take());
    CAS_LOCKS
      .remove_if(&self.key, |_, lock| Arc::strong_count(lock) == 1);
  }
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

/// The served value of a decrypted secret / checkpoint. Strict,
/// like the env file export: an uninitialized encryption key (data
/// None) is a 409, never a blank — a 200 with "" would propagate
/// into downstream consumers (eg. External Secrets Operator) as an
/// empty value. Shared by the Path mode reads and the Map mode read.
fn strict_value(
  data: Option<String>,
  name: &str,
  environment: &str,
) -> mogh_error::Result<String> {
  data
    .with_context(|| {
      format!(
        "Encryption key not initialized for secret '{name}' in environment '{environment}'"
      )
    })
    .status_code(StatusCode::CONFLICT)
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
  RequestIp(ip): RequestIp,
  Path(path): Path<String>,
  Query(query): Query<KvQuery>,
  body: Bytes,
) -> Result<Response, VaultError> {
  let (environment, name) = parse_path(&path)?;
  match method {
    Method::GET => match name {
      Some(name) => {
        read_secret(client, ip, environment, name, query.version)
          .await
      }
      None => read_environment(client, ip, environment).await,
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
      write_secret(client, ip, environment, name, &body).await
    }
    Method::DELETE => {
      let Some(name) = name else {
        return Err(VaultError::bad_request(
          "delete targets data/<environment>/<name>",
        ));
      };
      archive_secret(
        client,
        ip,
        environment,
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

/// Path mode read: the secret's value under the `value` field (the
/// default field of cicada's own Vault provider client, so a
/// cicada -> cicada roundtrip needs no configuration).
async fn read_secret(
  client: Client,
  ip: IpAddr,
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
    ip,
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
    token: None,
    device_key: None,
  })
  .await?;
  let (version, created_at) =
    query::checkpoint::current_version(&target(&secret.id)).await?;
  let value = strict_value(
    secret.data,
    &secret.name,
    &secret.environment_name,
  )?;
  Ok((value, version, ts(&created_at.unwrap_or(secret.updated_at))))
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
  let value = strict_value(checkpoint.data, name, &environment.name)?;
  Ok((value, version, ts(&checkpoint.created_at)))
}

/// Map mode read: every secret in the environment as one
/// name -> value map, matching cicada's own Map mode provider
/// expectations. Read only.
async fn read_environment(
  client: Client,
  ip: IpAddr,
  environment: String,
) -> Result<Response, VaultError> {
  let res = read_environment_map(&client, &environment).await;
  audit::record(
    LogOperation::Read,
    "VaultKvRead",
    &client,
    ip,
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
  // Decrypt strictly (see [strict_value]): a 200 with a secret
  // silently omitted (unreachable KMS) or blanked (uninitialized
  // key) would read downstream as a delete or an empty value.
  let mut updated_at = None;
  let mut map = serde_json::Map::with_capacity(secrets.len());
  for secret in secrets {
    let secret = decrypt_secret(secret).await?;
    let value =
      strict_value(secret.data, &secret.name, &environment.name)?;
    updated_at = updated_at.max(Some(secret.updated_at));
    map.insert(secret.name, Value::String(value));
  }
  let updated_at = updated_at
    .context("No secrets in environment")
    .status_code(StatusCode::NOT_FOUND)?;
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
  ip: IpAddr,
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

  // A `cas` write holds the secret's lock from the version check
  // through the write, so no other `cas` writer of the same secret
  // can slip between them (see [cas_guard]).
  let cas = body.options.and_then(|options| options.cas);
  let _cas_guard = match cas {
    Some(_) => Some(cas_guard(&environment_record.id, &name).await),
    None => None,
  };

  let current =
    query::secret::find_active_secret(&environment_record.id, &name)
      .await?;

  if let Some(cas) = cas {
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
        ip,
        api_key: None,
        token: None,
        device_key: None,
      })
      .await;
      // Target the created id when the create succeeded, like the
      // native dispatch lifting created ids, so the log links to
      // the secret; a failed create only has the names.
      audit::record(
        LogOperation::Create,
        "VaultKvWrite",
        &client,
        ip,
        match res.as_ref().ok() {
          Some(secret) => {
            AuditTarget::id(LogTargetKind::Secret, &secret.id)
              .into_iter()
              .collect()
          }
          None => name_targets(&environment, &name),
        },
        res.as_ref().err(),
      );
      res?.id
    }
    Some(secret) => {
      let secret_id = secret.id.clone();
      let res = UpdateSecretData {
        id: secret.id,
        data: value,
        checkpoint_name: None,
        checkpoint_description: None,
      }
      .resolve(&WriteArgs {
        client: client.clone(),
        ip,
        api_key: None,
        token: None,
        device_key: None,
      })
      .await;
      // The target id is known before the call: record it whether
      // or not the update succeeded.
      audit::record(
        LogOperation::Update,
        "VaultKvWrite",
        &client,
        ip,
        AuditTarget::id(LogTargetKind::Secret, &secret_id)
          .into_iter()
          .collect(),
        res.as_ref().err(),
      );
      res?.id
    }
  };

  publish_environment_changed(environment_record.id);

  let (version, created_at) =
    query::checkpoint::current_version(&target(&secret_id)).await?;
  Ok(respond(version_metadata(
    version,
    created_at.as_ref().map(ts).unwrap_or_default(),
    String::new(),
  )))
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
  ip: IpAddr,
  environment: String,
  name: String,
  active_only: bool,
  method: &'static str,
) -> Result<Response, VaultError> {
  let (environment_id, secret) =
    find_any(&client, &environment, &name, active_only).await?;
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
  .resolve(&WriteArgs {
    client: client.clone(),
    ip,
    api_key: None,
    token: None,
    device_key: None,
  })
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

/// The addressed secret: only the active row for data deletes
/// (`active_only`), the archived one as well for metadata deletes.
/// The write permission check runs before the secret lookup can
/// disclose existence.
async fn find_any(
  client: &Client,
  environment: &str,
  name: &str,
  active_only: bool,
) -> Result<(EnvironmentId, SecretRecord), VaultError> {
  let environment =
    resolve_environment(environment).await.map_err(kv_err)?;
  ensure_client_secret_permission(client, &environment.id, true)
    .await
    .map_err(VaultError::from)?;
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
  RequestIp(ip): RequestIp,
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
  let (environment_id, secret) =
    find_any(&client, &environment, &name, true).await?;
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
  ensure_client_secret_permission(&client, &environment.id, true)
    .await
    .map_err(VaultError::from)?;
  let secret =
    query::secret::find_archived_secret(&environment.id, &name)
      .await?
      .ok_or_else(VaultError::not_found)?;
  let res = RestoreSecret {
    id: secret.id.clone(),
  }
  .resolve(&WriteArgs {
    client: client.clone(),
    ip,
    api_key: None,
    token: None,
    device_key: None,
  })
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
/// versions (deletes the checkpoints). The current version is
/// refused — the current value lives on the secret itself, so
/// destroying its checkpoint would not remove it; delete the
/// secret instead.
pub async fn destroy(
  method: Method,
  Extension(client): Extension<Client>,
  RequestIp(ip): RequestIp,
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

// ============
// = METADATA =
// ============

pub async fn metadata(
  method: Method,
  Extension(client): Extension<Client>,
  RequestIp(ip): RequestIp,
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
        ip,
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

#[cfg(test)]
pub(crate) use test_suite::vault_kv_suite;

/// Db-backed handler tests, called from `crate::db::tests`'
/// `full_db_suite` (the query layer runs on the process-global
/// pool that suite installs). Lives here because the `kv` module
/// is private to `api::vault`.
#[cfg(test)]
mod test_suite {
  use axum::{body::to_bytes, http::HeaderMap};

  use crate::db::tests::TEST_IP;
  use cicada_client::api::write::{CreateEnvironment, CreateUser};
  use serde_json::Value;

  use super::*;

  async fn client(username: &str, admin: bool) -> Client {
    let user = query::user::create_user(CreateUser {
      username: String::from(username),
      password: None,
      avatar: None,
      enabled: true,
      groups: None,
      admin: Some(admin),
      super_admin: None,
      cidr_whitelist: None,
    })
    .await
    .unwrap();
    Client::User(
      query::user::get_user_entity(user.id.0).await.unwrap(),
    )
  }

  /// [VaultError] carries no Debug: unwrap the handler results by
  /// hand.
  fn ok(res: Result<Response, VaultError>) -> Response {
    match res {
      Ok(res) => res,
      Err(e) => {
        panic!("expected success, got {} {:?}", e.status, e.errors)
      }
    }
  }

  fn err_status(res: Result<Response, VaultError>) -> StatusCode {
    match res {
      Ok(res) => panic!("expected error, got {}", res.status()),
      Err(e) => e.status,
    }
  }

  async fn body_json(res: Result<Response, VaultError>) -> Value {
    let bytes =
      to_bytes(ok(res).into_body(), usize::MAX).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
  }

  fn write_body(value: &str) -> Bytes {
    Bytes::from(json!({"data": {"value": value}}).to_string())
  }

  fn cas_body(value: &str, cas: i64) -> Bytes {
    Bytes::from(
      json!({"data": {"value": value}, "options": {"cas": cas}})
        .to_string(),
    )
  }

  async fn put(
    client: &Client,
    path: &str,
    body: Bytes,
  ) -> Result<Response, VaultError> {
    data(
      Method::PUT,
      Extension(client.clone()),
      RequestIp(TEST_IP),
      Path(String::from(path)),
      Query(KvQuery::default()),
      body,
    )
    .await
  }

  async fn get(
    client: &Client,
    path: &str,
    version: Option<i64>,
  ) -> Result<Response, VaultError> {
    data(
      Method::GET,
      Extension(client.clone()),
      RequestIp(TEST_IP),
      Path(String::from(path)),
      Query(KvQuery {
        version,
        list: None,
      }),
      Bytes::new(),
    )
    .await
  }

  async fn delete(
    client: &Client,
    path: &str,
  ) -> Result<Response, VaultError> {
    data(
      Method::DELETE,
      Extension(client.clone()),
      RequestIp(TEST_IP),
      Path(String::from(path)),
      Query(KvQuery::default()),
      Bytes::new(),
    )
    .await
  }

  async fn delete_metadata(
    client: &Client,
    path: &str,
  ) -> Result<Response, VaultError> {
    metadata(
      Method::DELETE,
      Extension(client.clone()),
      RequestIp(TEST_IP),
      Path(String::from(path)),
      Query(KvQuery::default()),
    )
    .await
  }

  /// The KV v2 surface end to end over the db: versioned writes,
  /// CAS, version reads, LIST folding, the archive / undelete /
  /// two-stage-metadata-delete flow, unknown environments never
  /// created implicitly — and the permission check hoisted before
  /// every secret lookup (no existence oracle for ungranted
  /// clients).
  pub(crate) async fn vault_kv_suite() {
    // A Memory key seeded straight into the process key map, and
    // the environment carrying it.
    let key = query::encryption_key::create_encryption_key(
      query::encryption_key::CreateEncryptionKeyQuery {
        name: String::from("kv-key"),
        kind:
          cicada_client::entities::encryption_key::EncryptionKeyKind::Memory,
        key: None,
        path: None,
        provider: None,
        key_id: None,
        verification: String::from("verification"),
        verification_encrypted: String::from(
          "verification-encrypted",
        ),
        verification_nonce: String::from("verification-nonce"),
        cipher: Default::default(),
        default: false,
      },
    )
    .await
    .unwrap();
    crate::encryption::encryption_keys().insert(
      key.id.0.clone(),
      mogh_encryption::Key::from_bytes(&mut [77; 32]),
      Default::default(),
    );
    let env =
      query::environment::create_environment(CreateEnvironment {
        name: String::from("kv-env"),
        description: String::new(),
        encryption_key: Some(key.id.clone()),
      })
      .await
      .unwrap();
    let admin = client("kv-admin", true).await;
    // No policies grant the outsider anything.
    let outsider = client("kv-outsider", false).await;

    // Write → version 1 (the secret's first checkpoint), rewrite
    // → version 2.
    let body = body_json(
      put(&admin, "kv-env/app/db", write_body("one")).await,
    )
    .await;
    assert_eq!(body["data"]["version"], 1);
    let body = body_json(
      put(&admin, "kv-env/app/db", write_body("two")).await,
    )
    .await;
    assert_eq!(body["data"]["version"], 2);

    // The current read carries the value and version metadata;
    // `?version=1` reads the old value from the checkpoint chain.
    let body =
      body_json(get(&admin, "kv-env/app/db", None).await).await;
    assert_eq!(body["data"]["data"]["value"], "two");
    assert_eq!(body["data"]["metadata"]["version"], 2);
    let body =
      body_json(get(&admin, "kv-env/app/db", Some(1)).await).await;
    assert_eq!(body["data"]["data"]["value"], "one");
    assert_eq!(body["data"]["metadata"]["version"], 1);
    // A destroyed / never-written version is a 404.
    assert_eq!(
      err_status(get(&admin, "kv-env/app/db", Some(9)).await),
      StatusCode::NOT_FOUND,
    );

    // CAS: a mismatch is 400, and cas=0 means "only create" — 400
    // on an existing secret. A matching cas writes.
    assert_eq!(
      err_status(
        put(&admin, "kv-env/app/db", cas_body("three", 5)).await,
      ),
      StatusCode::BAD_REQUEST,
    );
    assert_eq!(
      err_status(
        put(&admin, "kv-env/app/db", cas_body("three", 0)).await,
      ),
      StatusCode::BAD_REQUEST,
    );
    let body = body_json(
      put(&admin, "kv-env/app/db", cas_body("three", 2)).await,
    )
    .await;
    assert_eq!(body["data"]["version"], 3);

    // Cicada secrets hold one value: multi entry maps are refused.
    assert_eq!(
      err_status(
        put(
          &admin,
          "kv-env/app/db",
          Bytes::from(json!({"data": {"a": 1, "b": 2}}).to_string()),
        )
        .await,
      ),
      StatusCode::BAD_REQUEST,
    );

    // Unknown environments 404 and are never created implicitly.
    assert_eq!(
      err_status(
        put(&admin, "kv-nope/app/db", write_body("x")).await
      ),
      StatusCode::NOT_FOUND,
    );
    assert_eq!(
      err_status(get(&admin, "kv-nope/app/db", None).await),
      StatusCode::NOT_FOUND,
    );
    assert!(
      query::environment::find_environment_by_name("kv-nope")
        .await
        .unwrap()
        .is_none(),
      "the Vault surface must not create environments",
    );

    // LIST folds names at '/' the way Vault lists folders, both as
    // the custom LIST method and as GET ?list=true.
    let body = body_json(
      metadata(
        Method::from_bytes(b"LIST").unwrap(),
        Extension(admin.clone()),
        RequestIp(TEST_IP),
        Path(String::from("kv-env")),
        Query(KvQuery::default()),
      )
      .await,
    )
    .await;
    assert_eq!(body["data"]["keys"], json!(["app/"]));
    let body = body_json(
      metadata(
        Method::GET,
        Extension(admin.clone()),
        RequestIp(TEST_IP),
        Path(String::from("kv-env/app")),
        Query(KvQuery {
          version: None,
          list: Some(String::from("true")),
        }),
      )
      .await,
    )
    .await;
    assert_eq!(body["data"]["keys"], json!(["db"]));

    // The write permission check runs before the secret lookup: an
    // ungranted client gets 403 for existing and missing names
    // alike (no existence oracle), on every content path.
    for path in ["kv-env/app/db", "kv-env/no-such-secret"] {
      assert_eq!(
        err_status(delete(&outsider, path).await),
        StatusCode::FORBIDDEN,
        "{path}"
      );
      assert_eq!(
        err_status(
          delete_versions(
            Extension(outsider.clone()),
            RequestIp(TEST_IP),
            Path(String::from(path)),
            Bytes::from(r#"{"versions": ["1"]}"#),
          )
          .await,
        ),
        StatusCode::FORBIDDEN,
        "{path}"
      );
      assert_eq!(
        err_status(
          undelete(
            Extension(outsider.clone()),
            RequestIp(TEST_IP),
            Path(String::from(path)),
          )
          .await,
        ),
        StatusCode::FORBIDDEN,
        "{path}"
      );
      assert_eq!(
        err_status(
          destroy(
            Method::POST,
            Extension(outsider.clone()),
            RequestIp(TEST_IP),
            Path(String::from(path)),
            Bytes::from(r#"{"versions": ["1"]}"#),
          )
          .await,
        ),
        StatusCode::FORBIDDEN,
        "{path}"
      );
      assert_eq!(
        err_status(delete_metadata(&outsider, path).await),
        StatusCode::FORBIDDEN,
        "{path}"
      );
      assert_eq!(
        err_status(get(&outsider, path, None).await),
        StatusCode::FORBIDDEN,
        "{path}"
      );
      assert_eq!(
        err_status(get(&outsider, path, Some(1)).await),
        StatusCode::FORBIDDEN,
        "{path}"
      );
    }
    // For the granted (admin) client a missing name is an honest
    // 404.
    assert_eq!(
      err_status(delete(&admin, "kv-env/no-such-secret").await),
      StatusCode::NOT_FOUND,
    );

    // DELETE data/ archives, restorable via undelete.
    let res = ok(delete(&admin, "kv-env/app/db").await);
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    assert_eq!(
      err_status(get(&admin, "kv-env/app/db", None).await),
      StatusCode::NOT_FOUND,
    );
    // Old versions of the archived secret stay readable, like on
    // Vault.
    let body =
      body_json(get(&admin, "kv-env/app/db", Some(1)).await).await;
    assert_eq!(body["data"]["data"]["value"], "one");
    let res = ok(
      undelete(
        Extension(admin.clone()),
        RequestIp(TEST_IP),
        Path(String::from("kv-env/app/db")),
      )
      .await,
    );
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    let body =
      body_json(get(&admin, "kv-env/app/db", None).await).await;
    assert_eq!(body["data"]["data"]["value"], "three");

    // DELETE metadata/ twice completes the two stage delete: the
    // first call archives, the second removes for real.
    let res = ok(delete_metadata(&admin, "kv-env/app/db").await);
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    let res = ok(delete_metadata(&admin, "kv-env/app/db").await);
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    let env_id =
      query::environment::find_environment_by_name("kv-env")
        .await
        .unwrap()
        .unwrap()
        .id;
    assert!(
      query::secret::find_secret_any(&env_id, "app/db")
        .await
        .unwrap()
        .is_none(),
      "the second metadata delete must purge the secret",
    );
    assert_eq!(
      err_status(delete_metadata(&admin, "kv-env/app/db").await),
      StatusCode::NOT_FOUND,
    );

    // delete/ (soft delete) only accepts the current version — an
    // old version is refused — and archives the whole secret;
    // destroy/ removes old versions permanently and refuses the
    // current one.
    for value in ["v1", "v2", "v3"] {
      body_json(
        put(&admin, "kv-env/app/token", write_body(value)).await,
      )
      .await;
    }
    let versions = |versions: &str| {
      Bytes::from(format!(r#"{{"versions": {versions}}}"#))
    };
    assert_eq!(
      err_status(
        delete_versions(
          Extension(admin.clone()),
          RequestIp(TEST_IP),
          Path(String::from("kv-env/app/token")),
          versions("[1]"),
        )
        .await,
      ),
      StatusCode::BAD_REQUEST,
    );
    assert_eq!(
      err_status(
        destroy(
          Method::POST,
          Extension(admin.clone()),
          RequestIp(TEST_IP),
          Path(String::from("kv-env/app/token")),
          versions("[3]"),
        )
        .await,
      ),
      StatusCode::BAD_REQUEST,
    );
    let res = ok(
      destroy(
        Method::POST,
        Extension(admin.clone()),
        RequestIp(TEST_IP),
        Path(String::from("kv-env/app/token")),
        versions(r#"[1, "2"]"#),
      )
      .await,
    );
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    for version in [1, 2] {
      assert_eq!(
        err_status(
          get(&admin, "kv-env/app/token", Some(version)).await
        ),
        StatusCode::NOT_FOUND,
        "destroyed version {version}",
      );
    }
    let body =
      body_json(get(&admin, "kv-env/app/token", Some(3)).await).await;
    assert_eq!(body["data"]["data"]["value"], "v3");
    let res = ok(
      delete_versions(
        Extension(admin.clone()),
        RequestIp(TEST_IP),
        Path(String::from("kv-env/app/token")),
        versions(r#"["3"]"#),
      )
      .await,
    );
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    assert_eq!(
      err_status(get(&admin, "kv-env/app/token", None).await),
      StatusCode::NOT_FOUND,
    );
    assert!(
      query::secret::find_secret_any(&env.id, "app/token")
        .await
        .unwrap()
        .unwrap()
        .archived
        .is_some(),
      "delete/ archives the secret",
    );

    // Concurrent `cas` writers of one secret are serialized inside
    // Core: two `cas=0` ("only create") writes cannot both pass
    // the version check, so exactly one lands and the loser gets
    // Vault's check-and-set message (not a 409 from the unique
    // index, and never two versions).
    let (first, second) = tokio::join!(
      put(&admin, "kv-env/app/cas-race", cas_body("one", 0)),
      put(&admin, "kv-env/app/cas-race", cas_body("two", 0)),
    );
    let (landed, refused) = match (first, second) {
      (Ok(landed), Err(refused)) | (Err(refused), Ok(landed)) => {
        (landed, refused)
      }
      (Ok(_), Ok(_)) => {
        panic!("both cas=0 creates landed")
      }
      (Err(a), Err(b)) => {
        panic!(
          "both cas=0 creates failed: {:?} / {:?}",
          a.errors, b.errors
        )
      }
    };
    assert_eq!(landed.status(), StatusCode::OK);
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert!(
      refused.errors.iter().any(|error| error
        .contains("check-and-set parameter did not match")),
      "{:?}",
      refused.errors,
    );
    let body =
      body_json(get(&admin, "kv-env/app/cas-race", None).await).await;
    assert_eq!(body["data"]["metadata"]["version"], 1);
    // Two stage delete, so the race secret leaves no trace.
    ok(delete_metadata(&admin, "kv-env/app/cas-race").await);
    ok(delete_metadata(&admin, "kv-env/app/cas-race").await);

    // The mount root lists the environments the client can read,
    // as folders; nothing readable is a 404, like an empty folder.
    let root = |client: &Client| {
      metadata_root(
        Method::from_bytes(b"LIST").unwrap(),
        Extension(client.clone()),
        Query(KvQuery::default()),
      )
    };
    let body = body_json(root(&admin).await).await;
    assert!(
      body["data"]["keys"]
        .as_array()
        .unwrap()
        .contains(&json!("kv-env/")),
      "{body}",
    );
    assert_eq!(
      err_status(root(&outsider).await),
      StatusCode::NOT_FOUND
    );
    assert_eq!(
      err_status(
        metadata_root(
          Method::GET,
          Extension(admin.clone()),
          Query(KvQuery::default()),
        )
        .await,
      ),
      StatusCode::METHOD_NOT_ALLOWED,
    );

    // Token self ops. A short lived token (AppRole login mints
    // one from an api key; the mint is exercised here directly,
    // the login handler itself needs the process rate limiter)
    // reports its ttl and renews / revokes itself; static api key
    // credentials report a non-expiring token and have no lease
    // to renew or revoke.
    let admin_user = match &admin {
      Client::User(user) => user.clone(),
      _ => unreachable!(),
    };
    let api_key = query::api_key::create_api_key(
      query::api_key::CreateApiKeyQuery {
        user: admin_user.id.clone(),
        name: String::from("kv-key"),
        key: String::from("K_kv_key_K"),
        secret: bcrypt::hash("kv-secret", 4).unwrap(),
        enabled: true,
        expires_at: None,
        cidr_whitelist: Vec::new(),
      },
    )
    .await
    .unwrap();
    let minted = crate::auth::token::mint_api_token(
      api_key.key.clone(),
      String::from("kv-secret"),
      TEST_IP,
      String::from("approle login"),
      None,
    )
    .await
    .unwrap();
    let (token_client, session) =
      crate::auth::token::resolve_api_token(
        &minted.token,
        TEST_IP,
        true,
      )
      .await
      .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert("x-vault-token", minted.token.parse().unwrap());
    let body = body_json(
      crate::api::vault::lookup_self(
        Extension(token_client.clone()),
        Extension(crate::api::vault::VaultSession::ApiToken(
          session.clone(),
        )),
        headers.clone(),
      )
      .await,
    )
    .await;
    assert_eq!(body["data"]["id"], minted.token);
    assert_eq!(body["data"]["renewable"], true);
    assert_eq!(body["data"]["entity_id"], admin_user.id.0);
    assert!(body["data"]["ttl"].as_i64().unwrap() > 0, "{body}");
    let body = body_json(
      crate::api::vault::lookup_self(
        Extension(admin.clone()),
        Extension(crate::api::vault::VaultSession::Static),
        HeaderMap::new(),
      )
      .await,
    )
    .await;
    assert_eq!(body["data"]["id"], "");
    assert_eq!(body["data"]["renewable"], false);
    assert_eq!(body["data"]["ttl"], 0);
    assert_eq!(body["data"]["expire_time"], Value::Null);
    // Renew with a Go style increment; the lease reports the new
    // ttl and the token keeps resolving.
    let body = body_json(
      crate::api::vault::renew_self(
        Extension(crate::api::vault::VaultSession::ApiToken(
          session.clone(),
        )),
        headers.clone(),
        Bytes::from(r#"{"increment": "90m"}"#),
      )
      .await,
    )
    .await;
    assert_eq!(body["auth"]["client_token"], minted.token);
    let lease = body["auth"]["lease_duration"].as_i64().unwrap();
    assert!((5300..=5400).contains(&lease), "{lease}");
    assert_eq!(
      err_status(
        crate::api::vault::renew_self(
          Extension(crate::api::vault::VaultSession::Static),
          HeaderMap::new(),
          Bytes::new()
        )
        .await
      ),
      StatusCode::BAD_REQUEST,
    );
    assert_eq!(
      err_status(
        crate::api::vault::revoke_self(Extension(
          crate::api::vault::VaultSession::Static
        ))
        .await
      ),
      StatusCode::BAD_REQUEST,
    );
    let res = ok(
      crate::api::vault::revoke_self(Extension(
        crate::api::vault::VaultSession::ApiToken(session),
      ))
      .await,
    );
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    assert!(
      crate::auth::token::resolve_api_token(
        &minted.token,
        TEST_IP,
        true
      )
      .await
      .is_err(),
      "a revoked token must not resolve",
    );
    query::api_key::delete_api_key_with_key(api_key.key.clone())
      .await
      .unwrap();

    // Purge the fixtures so nothing leaks out of the suite.
    query::environment::delete_environment(env.id.clone())
      .await
      .unwrap();
    query::environment::delete_environment(env.id)
      .await
      .unwrap();
    query::encryption_key::delete_encryption_key(key.id.0.clone())
      .await
      .unwrap();
    query::encryption_key::delete_encryption_key(key.id.0.clone())
      .await
      .unwrap();
    crate::encryption::encryption_keys().remove(&key.id.0);
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn parsed(path: &str) -> (String, Option<String>) {
    parse_path(path).map_err(|e| e.status).unwrap()
  }

  #[test]
  fn paths_split_into_environment_and_name() {
    assert_eq!(parsed("prod"), (String::from("prod"), None));
    // Surrounding slashes are trimmed.
    assert_eq!(parsed("/prod/"), (String::from("prod"), None));
    assert_eq!(
      parsed("prod/db"),
      (String::from("prod"), Some(String::from("db"))),
    );
    // The name may itself contain '/'.
    assert_eq!(
      parsed("prod/app/db/password"),
      (String::from("prod"), Some(String::from("app/db/password"))),
    );
    assert!(parse_path("").is_err());
    assert!(parse_path("///").is_err());
  }

  #[test]
  fn list_requests_by_method_or_query() {
    let query = |list: &str| KvQuery {
      version: None,
      list: Some(String::from(list)),
    };
    assert!(is_list(
      &Method::from_bytes(b"LIST").unwrap(),
      &KvQuery::default(),
    ));
    assert!(is_list(&Method::GET, &query("true")));
    assert!(!is_list(&Method::GET, &query("false")));
    assert!(!is_list(&Method::GET, &KvQuery::default()));
    assert!(!is_list(&Method::DELETE, &KvQuery::default()));
  }
}
