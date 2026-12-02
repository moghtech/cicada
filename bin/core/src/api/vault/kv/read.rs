//! The content reads (`GET data/`, Path and Map mode) and the
//! metadata reads (`GET metadata/`), serving what the
//! environment's env file export resolves (see
//! [resolved_environment_entries]): a stored secret with its
//! checkpoint chain, a value a secret mapping resolves as one
//! version, an environment versioned by its fingerprint (see
//! [super::effective]).

use std::net::IpAddr;

use axum::{http::StatusCode, response::Response};
use cicada_client::entities::{
  Iso8601Timestamp,
  capability::Capability,
  environment::EnvironmentRecord,
  log::{LogOperation, LogTargetKind},
  secret::SecretId,
};
use mogh_error::{
  AddStatusCode as _, AddStatusCodeError as _,
  anyhow::{Context as _, anyhow},
};
use serde_json::{Value, json};

use crate::{
  api::read::secret::resolved_environment_entries,
  audit::{self, AuditTarget},
  auth::middleware::Client,
  clients::vault::DEFAULT_FIELD,
  db::{
    query::{self, checkpoint::CheckpointVersion},
    records::SecretRecord,
  },
  encryption::{
    decrypt_checkpoint, decrypt_secret, into_plain,
    strict_secret_value,
  },
  permission::{Access, hide_archived},
};

use super::{
  super::{VaultError, kv_err, respond},
  chain,
  effective::{
    Effective, EnvironmentState, Mapped, environment_state,
    find_effective,
  },
  permit, target, ts, version_metadata,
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
/// cicada -> cicada roundtrip needs no configuration), resolved
/// like the environment's env file export resolves the name (see
/// [find_effective]). `?version=N` reads an old version back,
/// `?version=0` is the current one, like on Vault; a value a
/// mapping resolves has one version, derived from the mapping's
/// remote state ([Mapped::version]). A soft deleted (archived)
/// secret's versions are the archive's, served to admins only like
/// its checkpoints on the native api ([hide_archived]): everyone
/// else gets the 404 of a missing secret.
pub(super) async fn read_secret(
  client: Client,
  access: &Access,
  ip: IpAddr,
  environment: &EnvironmentRecord,
  name: String,
  version: Option<i64>,
) -> Result<Response, VaultError> {
  let version = version.filter(|version| *version != 0);
  let (secret, res) =
    resolve_read(&client, access, environment, &name, version).await;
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
  // read served by a mapping, or failing before it found a secret,
  // has the name in the addressed environment, like the native
  // FindSecret.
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

fn missing() -> mogh_error::Error {
  anyhow!(MISSING).status_code(StatusCode::NOT_FOUND)
}

/// What the read serves, after the read permission check, with
/// the stored secret it served (by id, for the audit record): what
/// the path reads ([find_effective]) at the version asked for. A
/// value a mapping resolves is its one version and nothing else.
/// With nothing active or mapped, a versioned read still finds the
/// addressed environment's own archived (soft deleted) secret,
/// whose old versions stay readable to admins like on Vault (see
/// [read_secret]); an ancestor's archived secret is not inherited
/// (see [query::secret::find_secret_any_in_chain]).
async fn resolve_read(
  client: &Client,
  access: &Access,
  environment: &EnvironmentRecord,
  name: &str,
  version: Option<i64>,
) -> (Option<SecretId>, mogh_error::Result<SecretRead>) {
  if let Err(e) =
    permit(access, &environment.id, &[Capability::SecretRead])
  {
    return (None, Err(e));
  }
  let secret = match find_effective(environment, name).await {
    Err(e) => return (None, Err(e)),
    Ok(Some(Effective::Mapped(mapped))) => {
      return (None, read_mapped(mapped, version));
    }
    Ok(Some(Effective::Stored(secret))) => *secret,
    Ok(None) => {
      // Nothing active or mapped serves the name: the addressed
      // environment's own archived (soft deleted) secret, if any.
      // To admins its current version reads as deleted, a 404
      // carrying its metadata whether or not the read names the
      // version, as Vault answers a deleted secret, and its old
      // versions stay readable.
      let archived = match chain(environment).await {
        Ok(chain) => {
          query::secret::find_secret_any_in_chain(&chain, name).await
        }
        Err(e) => Err(e),
      };
      return match archived {
        Err(e) => (None, Err(e)),
        Ok(None) => (None, Err(missing())),
        Ok(Some(secret)) => {
          let id = secret.id.clone();
          let res = match hide_archived(
            client,
            secret.archived.is_some(),
            MISSING,
          ) {
            Err(e) => Err(e),
            Ok(()) => match version {
              Some(version) => read_version(secret, version).await,
              None => read_deleted_current(secret).await,
            },
          };
          (Some(id), res)
        }
      };
    }
  };
  let id = secret.id.clone();
  let res = match version {
    None => read_current(secret).await,
    Some(version) => {
      match inherited_current(
        access,
        environment,
        &secret,
        Capability::SecretRead,
      )
      .await
      {
        Err(e) => Err(e),
        // Any other version than the current one is Vault's 404,
        // as for a mapped value.
        Ok(Some((current, _))) if i64::from(current) != version => {
          Err(
            anyhow!("No such version")
              .status_code(StatusCode::NOT_FOUND),
          )
        }
        Ok(_) => read_version(secret, version).await,
      }
    }
  };
  (Some(id), res)
}

/// The inheritance rule of the version reads. A stored secret the
/// path serves from an ancestor of the addressed environment is an
/// inherited value: a client granted the child alone reads what the
/// child serves, the current value, as the native export does. The
/// secret's history is the ancestor's, which the native checkpoint
/// reads gate on the secret's own environment (`secret:read` for a
/// version, GetCheckpoint; `secret:list` for the version list,
/// ListCheckpoints): without `capability` there, the current
/// version (and when it was written) is all the path serves,
/// Some. None: the secret is the addressed environment's own, or
/// the client holds `capability` on its environment, and the whole
/// chain is served.
async fn inherited_current(
  access: &Access,
  environment: &EnvironmentRecord,
  secret: &SecretRecord,
  capability: Capability,
) -> mogh_error::Result<Option<(i32, Option<Iso8601Timestamp>)>> {
  if secret.environment.0 == environment.id.0
    || access.allows(capability, &secret.environment)
  {
    return Ok(None);
  }
  Ok(Some(
    query::checkpoint::current_version(&target(&secret.id)).await?,
  ))
}

/// A mapped value at the version asked for: the one it has (or the
/// current one), with the mapping's configuration time as the
/// version's, since the remote value carries none. Any other
/// version is Vault's 404.
fn read_mapped(
  mapped: Mapped,
  version: Option<i64>,
) -> mogh_error::Result<SecretRead> {
  if version
    .is_some_and(|version| version != i64::from(mapped.version))
  {
    return Err(
      anyhow!("No such version").status_code(StatusCode::NOT_FOUND),
    );
  }
  Ok(SecretRead::Value {
    value: into_plain(mapped.value),
    version: mapped.version,
    created_time: ts(&mapped.updated_at),
  })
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

/// A plain read of an archived secret: its current version, the
/// soft deleted one, so its metadata only (see [read_version]).
async fn read_deleted_current(
  secret: SecretRecord,
) -> mogh_error::Result<SecretRead> {
  let (current, _) =
    query::checkpoint::current_version(&target(&secret.id)).await?;
  read_version(secret, i64::from(current)).await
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

/// Map mode read: every secret the environment sees as one name ->
/// value map, exactly the entries its env file export serves (its
/// ancestors' included, the values of its secret mappings too),
/// matching cicada's own Map mode provider expectations. Read
/// only.
pub(super) async fn read_environment(
  client: Client,
  access: &Access,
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
  let (map, state) = res.map_err(kv_err)?;
  Ok(respond(json!({
    "data": map,
    "metadata": version_metadata(
      state.version,
      ts(&state.updated_at),
      String::new(),
      false,
    ),
  })))
}

/// The map, and the environment's version and time
/// ([environment_state]), the same `GET metadata/<environment>`
/// reports.
async fn read_environment_map(
  access: &Access,
  environment: &EnvironmentRecord,
) -> mogh_error::Result<(
  serde_json::Map<String, Value>,
  EnvironmentState,
)> {
  permit(access, &environment.id, &[Capability::SecretRead])?;
  // The export's own resolution, strict like it (a stored secret
  // decrypts or fails the read, a mapping resolves or fails it): a
  // 200 with a secret silently omitted (an unreachable KMS or
  // store) or blanked (an uninitialized key) would read downstream
  // as a delete or an empty value.
  let entries = resolved_environment_entries(
    vec![environment.clone()],
    false,
    &[],
  )
  .await?;
  if entries.is_empty() {
    return Err(
      anyhow!("No secrets in environment {}", environment.path)
        .status_code(StatusCode::NOT_FOUND),
    );
  }
  let map = entries
    .into_iter()
    .map(|entry| (entry.name, Value::String(entry.value)))
    .collect();
  Ok((map, environment_state(environment).await?))
}

/// The metadata of the environment itself (`GET
/// metadata/<environment>`): the one version it is served as,
/// derived from its fingerprint ([environment_state]), so a Vault
/// provider on another Core reading the environment in Map mode
/// detects its changes through this metadata the way it does on a
/// Vault, where the map is one secret. Vault's 404 while nothing
/// serves the environment, like the map read. Not a content read:
/// nothing is decrypted or fetched for it, so it is not audited,
/// like the metadata reads of secrets and the native fingerprint.
pub(super) async fn read_environment_metadata(
  access: &Access,
  environment: &EnvironmentRecord,
) -> Result<Response, VaultError> {
  permit(access, &environment.id, &[Capability::SecretList])
    .map_err(VaultError::from)?;
  let state = environment_state(environment).await?;
  if !state.populated {
    return Err(VaultError::not_found());
  }
  Ok(respond(one_version_metadata(
    state.version,
    &state.updated_at,
  )))
}

/// The metadata of what the path reads (see [find_effective]): a
/// stored secret's version map, or for a value a mapping resolves
/// the one version it is served as ([mapped_metadata]). With
/// nothing active or mapped, the addressed environment's own
/// archived secret, its current version reported deleted (never an
/// ancestor's archived one). An archived secret's metadata is the
/// archive's, like its versions: admins only, everyone else gets
/// the 404 of a missing secret (see [read_secret]). An ancestor's
/// secret is reported as its one current version to a client
/// without `secret:list` on the ancestor ([inherited_current]).
pub(super) async fn read_metadata(
  client: &Client,
  access: &Access,
  environment: &EnvironmentRecord,
  name: String,
) -> Result<Response, VaultError> {
  permit(access, &environment.id, &[Capability::SecretList])
    .map_err(VaultError::from)?;
  let secret =
    match find_effective(environment, &name).await.map_err(kv_err)? {
      Some(Effective::Mapped(mapped)) => {
        return Ok(respond(mapped_metadata(&mapped)));
      }
      Some(Effective::Stored(secret)) => *secret,
      None => query::secret::find_secret_any_in_chain(
        &chain(environment).await?,
        &name,
      )
      .await?
      .ok_or_else(VaultError::not_found)?,
    };
  hide_archived(client, secret.archived.is_some(), MISSING)
    .map_err(kv_err)?;
  if let Some((current, written)) = inherited_current(
    access,
    environment,
    &secret,
    Capability::SecretList,
  )
  .await?
  {
    return Ok(respond(one_version_metadata(
      current,
      &written.unwrap_or(secret.updated_at),
    )));
  }
  // Destroyed versions stay listed, `destroyed: true`, like on
  // Vault.
  let versions =
    query::checkpoint::list_versions(&target(&secret.id)).await?;
  let current =
    versions.last().map(|(version, ..)| *version).unwrap_or(0);
  let oldest =
    versions.first().map(|(version, ..)| *version).unwrap_or(0);
  // Vault's `max_versions`: the retention the secret's next write
  // applies (0 keeps every version, as on Vault).
  let max_versions =
    query::checkpoint::resolved_retention(&target(&secret.id))
      .await?
      .unwrap_or_default();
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
    "max_versions": max_versions,
    "oldest_version": oldest,
    "updated_time": ts(&secret.updated_at),
    "versions": versions,
  })))
}

/// The metadata of a mapped value: the one version it is served
/// as, timed by the mapping's configuration, with the fixed
/// settings every secret reports.
fn mapped_metadata(mapped: &Mapped) -> Value {
  one_version_metadata(mapped.version, &mapped.updated_at)
}

/// The metadata of something served as one version, `version` at
/// `time`: a mapped value, or an environment.
fn one_version_metadata(
  version: i32,
  time: &Iso8601Timestamp,
) -> Value {
  let time = ts(time);
  json!({
    "cas_required": false,
    "created_time": time,
    "current_version": version,
    "custom_metadata": null,
    "delete_version_after": "0s",
    "max_versions": 0,
    "oldest_version": version,
    "updated_time": time,
    "versions": {
      version.to_string(): {
        "created_time": time,
        "deletion_time": "",
        "destroyed": false,
      },
    },
  })
}
