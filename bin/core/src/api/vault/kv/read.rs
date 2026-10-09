//! The content reads (`GET data/`, Path and Map mode) and the
//! secret metadata read (`GET metadata/`).

use std::net::IpAddr;

use axum::{http::StatusCode, response::Response};
use cicada_client::entities::{
  Iso8601Timestamp,
  environment::EnvironmentRecord,
  log::{LogOperation, LogTargetKind},
};
use mogh_error::{
  AddStatusCode as _, AddStatusCodeError as _,
  anyhow::{Context as _, anyhow},
};
use serde_json::{Value, json};

use crate::{
  audit::{self, AuditTarget},
  auth::middleware::Client,
  clients::vault::DEFAULT_FIELD,
  db::{
    query::{self, checkpoint::CheckpointVersion},
    records::SecretRecord,
  },
  encryption::{
    decrypt_checkpoint, decrypt_secret, strict_secret_value,
  },
  permission::{SecretAccess, hide_archived},
};

use super::{
  super::{VaultError, kv_err, respond},
  chain, permit, target, ts, version_metadata,
};

/// What a Path mode read serves.
enum SecretRead {
  /// The value at a version.
  Value {
    value: String,
    version: i32,
    created_time: String,
  },
  /// A soft deleted version (the current version of an archived
  /// secret): no value, only the version's metadata, the way Vault
  /// answers a deleted version.
  Deleted {
    version: i32,
    created_time: String,
    deletion_time: String,
  },
  /// A destroyed version (its checkpoint's tombstone): no value,
  /// only the version's metadata with `destroyed: true`, the way
  /// Vault answers a destroyed version.
  Destroyed { version: i32, created_time: String },
}

/// Path mode read: the secret's value under the `value` field (the
/// default field of cicada's own Vault provider client, so a
/// cicada -> cicada roundtrip needs no configuration). `?version=N`
/// reads an old version back, `?version=0` is the current one, like
/// on Vault. A soft deleted (archived) secret's versions are the
/// archive's, served to admins only like its checkpoints on the
/// native api ([hide_archived]): everyone else gets the 404 of a
/// missing secret.
pub(super) async fn read_secret(
  client: Client,
  access: &SecretAccess,
  ip: IpAddr,
  environment: &EnvironmentRecord,
  name: String,
  version: Option<i64>,
) -> Result<Response, VaultError> {
  let version = version.filter(|version| *version != 0);
  let (secret, res) =
    match find_secret(access, environment, &name, version.is_some())
      .await
    {
      Ok(secret) => {
        let id = secret.id.clone();
        let res = match (
          hide_archived(&client, secret.archived.is_some(), MISSING),
          version,
        ) {
          (Err(e), _) => Err(e),
          (Ok(()), None) => read_current(secret).await,
          (Ok(()), Some(version)) => {
            read_version(secret, version).await
          }
        };
        (Some(id), res)
      }
      Err(e) => (None, Err(e)),
    };
  // A deleted or destroyed version reveals no content: recorded as
  // the failed read it is to the client.
  let deleted = match &res {
    Ok(SecretRead::Deleted { version, .. }) => Some(
      anyhow!("Version {version} of the secret is deleted")
        .status_code(StatusCode::NOT_FOUND),
    ),
    Ok(SecretRead::Destroyed { version, .. }) => Some(
      anyhow!("Version {version} of the secret is destroyed")
        .status_code(StatusCode::NOT_FOUND),
    ),
    _ => None,
  };
  // The resolved secret by id, so the record lands on the
  // secret's trail and, through the secret's own environment, on
  // that environment's (an ancestor's, for an inherited read). A
  // read failing before it found one has the name in the addressed
  // environment, like the native FindSecret.
  let audit_target = match &secret {
    Some(secret) => AuditTarget::id(LogTargetKind::Secret, secret),
    None => AuditTarget::name(LogTargetKind::Secret, &name)
      .map(|target| target.in_environment(&environment.id)),
  };
  audit::record(
    LogOperation::Read,
    "VaultKvRead",
    &client,
    ip,
    audit_target.into_iter().collect(),
    res.as_ref().err().or(deleted.as_ref()),
  );
  match res.map_err(kv_err)? {
    SecretRead::Value {
      value,
      version,
      created_time,
    } => Ok(respond(json!({
      "data": { DEFAULT_FIELD: value },
      "metadata": version_metadata(
        version,
        created_time,
        String::new(),
        false,
      ),
    }))),
    SecretRead::Deleted {
      version,
      created_time,
      deletion_time,
    } => Ok(version_not_found(version_metadata(
      version,
      created_time,
      deletion_time,
      false,
    ))),
    SecretRead::Destroyed {
      version,
      created_time,
    } => Ok(version_not_found(version_metadata(
      version,
      created_time,
      String::new(),
      true,
    ))),
  }
}

/// Vault's answer for a version without a value (deleted or
/// destroyed): a 404 carrying the version's metadata, `data` null.
fn version_not_found(metadata: Value) -> Response {
  let mut response = respond(json!({
    "data": null,
    "metadata": metadata,
  }));
  *response.status_mut() = StatusCode::NOT_FOUND;
  response
}

/// The not found message of the KV secret lookups (answered as
/// Vault's 404 with empty errors, see [kv_err]).
const MISSING: &str = "Failed to find Secret with given parameters.";

/// The secret a Path mode read serves, after the read permission
/// check: the effective one, the nearest active one along the
/// environment's ancestor chain (the grant on the addressed
/// environment covers what it inherits). A versioned read also
/// finds the addressed environment's own archived (soft deleted)
/// one, whose old versions stay readable to admins like on Vault
/// (see [read_secret]); an ancestor's archived secret is not
/// inherited (see [query::secret::find_secret_any_in_chain]).
async fn find_secret(
  access: &SecretAccess,
  environment: &EnvironmentRecord,
  name: &str,
  versioned: bool,
) -> mogh_error::Result<SecretRecord> {
  permit(access, &environment.id, false)?;
  let chain = chain(environment).await?;
  let secret = if versioned {
    query::secret::find_secret_any_in_chain(&chain, name).await?
  } else {
    query::secret::find_active_secret_in_chain(&chain, name).await?
  };
  secret.context(MISSING).status_code(StatusCode::NOT_FOUND)
}

/// The current value of the active secret.
async fn read_current(
  secret: SecretRecord,
) -> mogh_error::Result<SecretRead> {
  let secret = decrypt_secret(secret).await?;
  let (version, created_at) =
    query::checkpoint::current_version(&target(&secret.id)).await?;
  let value = strict_secret_value(
    secret.data,
    &secret.name,
    &secret.environment_name,
  )?;
  Ok(SecretRead::Value {
    value,
    version,
    created_time: ts(&created_at.unwrap_or(secret.updated_at)),
  })
}

/// The value at `version` of the secret, from its checkpoint
/// chain. The current version of an archived secret is the soft
/// deleted one, and a destroyed version keeps a tombstone: their
/// metadata only.
async fn read_version(
  secret: SecretRecord,
  version: i64,
) -> mogh_error::Result<SecretRead> {
  let version = i32::try_from(version)
    .ok()
    .filter(|version| *version > 0)
    .context("Invalid version")
    .status_code(StatusCode::NOT_FOUND)?;
  let checkpoint = match query::checkpoint::checkpoint_at_version(
    &target(&secret.id),
    version,
  )
  .await?
  .context("No such version")
  .status_code(StatusCode::NOT_FOUND)?
  {
    CheckpointVersion::Live(checkpoint) => *checkpoint,
    CheckpointVersion::Destroyed { created_at } => {
      return Ok(SecretRead::Destroyed {
        version,
        created_time: ts(&created_at),
      });
    }
  };
  if let Some(archived) = &secret.archived {
    let (current, _) =
      query::checkpoint::current_version(&target(&secret.id)).await?;
    if version == current {
      return Ok(SecretRead::Deleted {
        version,
        created_time: ts(&checkpoint.created_at),
        deletion_time: ts(archived),
      });
    }
  }
  let checkpoint = decrypt_checkpoint(checkpoint).await?;
  let value = strict_secret_value(
    checkpoint.data,
    &secret.name,
    &secret.environment_name,
  )?;
  Ok(SecretRead::Value {
    value,
    version,
    created_time: ts(&checkpoint.created_at),
  })
}

/// Map mode read: every effective secret of the environment
/// (its ancestors' included) as one name -> value map, matching
/// cicada's own Map mode provider expectations. Read only.
pub(super) async fn read_environment(
  client: Client,
  access: &SecretAccess,
  ip: IpAddr,
  environment: &EnvironmentRecord,
) -> Result<Response, VaultError> {
  let res = read_environment_map(access, environment).await;
  // By id, like the native environment exports, so the record
  // lands on the environment's trail — and, since the map carries
  // what it inherits, on its ancestors' (see
  // [AuditTarget::inheriting]).
  audit::record(
    LogOperation::Read,
    "VaultKvRead",
    &client,
    ip,
    AuditTarget::id(LogTargetKind::Environment, &environment.id)
      .map(|target| target.inheriting(true))
      .into_iter()
      .collect(),
    res.as_ref().err(),
  );
  let (map, updated_at) = res.map_err(kv_err)?;
  Ok(respond(json!({
    "data": map,
    "metadata": version_metadata(
      1,
      ts(&updated_at),
      String::new(),
      false,
    ),
  })))
}

async fn read_environment_map(
  access: &SecretAccess,
  environment: &EnvironmentRecord,
) -> mogh_error::Result<(
  serde_json::Map<String, Value>,
  Iso8601Timestamp,
)> {
  permit(access, &environment.id, false)?;
  let secrets =
    query::secret::list_effective_secrets(&chain(environment).await?)
      .await?;
  if secrets.is_empty() {
    return Err(
      anyhow!("No secrets in environment {}", environment.path)
        .status_code(StatusCode::NOT_FOUND),
    );
  }
  // Decrypt strictly (see strict_secret_value): a 200 with a
  // secret silently omitted (unreachable KMS) or blanked
  // (uninitialized key) would read downstream as a delete or an
  // empty value.
  let mut updated_at = None;
  let mut map = serde_json::Map::with_capacity(secrets.len());
  for secret in secrets {
    let secret = decrypt_secret(secret).await?;
    let value = strict_secret_value(
      secret.data,
      &secret.name,
      &secret.environment_name,
    )?;
    updated_at = updated_at.max(Some(secret.updated_at));
    map.insert(secret.name, Value::String(value));
  }
  let updated_at = updated_at
    .context("No secrets in environment")
    .status_code(StatusCode::NOT_FOUND)?;
  Ok((map, updated_at))
}

/// The metadata of the effective secret (the nearest active one
/// along the ancestor chain, like the reads; the addressed
/// environment's own archived one when none is active, its current
/// version reported deleted — never an ancestor's archived one).
/// An archived secret's metadata is the archive's, like its
/// versions: admins only, everyone else gets the 404 of a missing
/// secret (see [read_secret]).
pub(super) async fn read_metadata(
  client: &Client,
  access: &SecretAccess,
  environment: &EnvironmentRecord,
  name: String,
) -> Result<Response, VaultError> {
  permit(access, &environment.id, false).map_err(VaultError::from)?;
  let secret = query::secret::find_secret_any_in_chain(
    &chain(environment).await?,
    &name,
  )
  .await?
  .ok_or_else(VaultError::not_found)?;
  hide_archived(client, secret.archived.is_some(), MISSING)
    .map_err(kv_err)?;
  // Destroyed versions stay listed, `destroyed: true`, like on
  // Vault.
  let versions =
    query::checkpoint::list_versions(&target(&secret.id)).await?;
  let current =
    versions.last().map(|(version, ..)| *version).unwrap_or(0);
  let oldest =
    versions.first().map(|(version, ..)| *version).unwrap_or(0);
  let versions = versions
    .into_iter()
    .map(|(version, created_at, destroyed)| {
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
          "destroyed": destroyed,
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
