//! KV writes (`POST / PUT / PATCH data/`): create / update of the
//! addressed environment's own secret, check-and-set included.

use std::{
  net::IpAddr,
  sync::{Arc, LazyLock},
};

use axum::response::Response;
use cicada_client::{
  api::write::{CreateSecret, UpdateSecretData},
  entities::{
    capability::Capability,
    environment::{EnvironmentId, EnvironmentRecord},
    log::{LogOperation, LogTargetKind},
  },
};
use dashmap::DashMap;
use mogh_resolver::Resolve as _;
use serde::Deserialize;
use serde_json::Value;

use crate::{
  audit::{self, AuditTarget},
  auth::middleware::Client,
  clients::vault::DEFAULT_FIELD,
  db::query,
  permission::Access,
};

use super::{
  super::{VaultError, respond},
  chain,
  effective::{Effective, find_effective},
  permit, publish_environment_changed, target, ts, version_metadata,
  write_args,
};

/// The per secret locks serializing the writes, see [write_guard].
static WRITE_LOCKS: LazyLock<
  DashMap<String, Arc<tokio::sync::Mutex<()>>>,
> = LazyLock::new(Default::default);

/// Hold the (environment, name) lock for the whole of a write,
/// from the lookup of the current secret through the create /
/// update. KV v2 writes are upserts: two unlocked first writes of
/// a name would both find nothing and both create, the loser
/// failing on the unique index with a 409 where Vault takes both
/// (last write wins), and two `cas=0` creates would both pass the
/// version check, the loser failing the same way rather than with
/// Vault's check-and-set error.
///
/// An update's `cas` does not rest on this lock: the version is
/// checked again on the secret's locked row at the write
/// ([query::secret::update_secret_data_checkpointed]), so it holds
/// against every writer of the secret, the native api's included,
/// which never take this lock.
///
/// Done in process: one Core serves a database (several would each
/// run their own provider syncs, see the docsite's Database
/// section), so every writer of the Vault API is here; a lost create
/// race still fails on the unique index (409).
async fn write_guard(
  environment: &EnvironmentId,
  name: &str,
) -> WriteGuard {
  let key = format!("{}/{name}", environment.0);
  let lock = WRITE_LOCKS.entry(key.clone()).or_default().clone();
  WriteGuard {
    key,
    guard: Some(lock.lock_owned().await),
  }
}

/// The [write_guard] lock, released on drop — along with its table
/// entry when nothing else holds the lock. The keys come from user
/// supplied names: the table must not grow with every secret ever
/// written.
struct WriteGuard {
  key: String,
  guard: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl Drop for WriteGuard {
  fn drop(&mut self) {
    // The guard owns an Arc of the lock: drop it first, so one
    // reference left means the table holds the only one (a waiter
    // holds its own clone, and takes it under the same shard lock
    // this removal takes).
    drop(self.guard.take());
    WRITE_LOCKS
      .remove_if(&self.key, |_, lock| Arc::strong_count(lock) == 1);
  }
}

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
/// be a map of exactly one entry, canonically `{"value": ...}`;
/// non-string values are stored as compact JSON.
pub(super) async fn write_secret(
  client: Client,
  access: &Access,
  ip: IpAddr,
  environment: &EnvironmentRecord,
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
  // Exactly one entry: taking `value` out of a larger map would
  // drop the other fields while answering 200.
  let mut entries = data.into_iter();
  let (Some((_, value)), None) = (entries.next(), entries.next())
  else {
    return Err(VaultError::bad_request(format!(
      "cicada secrets hold a single value: send \
       {{\"data\": {{\"{DEFAULT_FIELD}\": ...}}}} or a \
       single entry map",
    )));
  };
  let value = match value {
    Value::String(value) => value,
    value => value.to_string(),
  };

  // Writes land on the addressed environment itself, never on an
  // ancestor holding the name: writing an inherited or mapped name
  // creates the environment's own override, which outranks its
  // mappings.
  // The create or update the write turns into checks its own
  // capability (`secret:create` / `secret:update`); either one
  // lets the request this far.
  permit(
    access,
    &environment.id,
    &[Capability::SecretCreate, Capability::SecretUpdate],
  )
  .map_err(VaultError::from)?;

  // Every write holds the secret's lock from the lookup through
  // the write, so no other writer of the same secret can slip
  // between them (see [write_guard]).
  let _write_guard = write_guard(&environment.id, &name).await;

  let current =
    query::secret::find_active_secret(&environment.id, &name).await?;

  // The version `cas` names, for the update to check again under
  // the secret's lock (see [write_guard]).
  let mut expected_version = None;
  if let Some(cas) = body.options.and_then(|options| options.cas) {
    // The version the path reads and reports: the environment's
    // own secret's, else what it reads the way its env file
    // resolves the name (see [find_effective]: a value one of its
    // mappings or an ancestor's resolves has its one version, an
    // inherited active secret its own), else its own soft deleted
    // one (an ancestor's soft deleted one is not inherited), 0 only
    // when there is none — so `cas=0` (create only) is refused on a
    // path that reads as existing. Consulting the mappings may call
    // their stores (cached per mapping), under this name's lock:
    // only writers of the same name wait, and only a `cas` write of
    // a name the environment holds no secret of gets there. What the
    // path reads beyond its own secret (an ancestor's, a mapping's)
    // is the read's to tell: a writer without `secret:read` here
    // checks against the environment's own versions alone.
    let reads =
      access.allows(Capability::SecretRead, &environment.id);
    let current_version = match &current {
      Some(secret) => {
        query::checkpoint::current_version(&target(&secret.id))
          .await?
          .0
      }
      None if !reads => {
        match query::secret::find_secret_any_in_chain(
          std::slice::from_ref(&environment.id),
          &name,
        )
        .await?
        {
          Some(secret) => {
            query::checkpoint::current_version(&target(&secret.id))
              .await?
              .0
          }
          None => 0,
        }
      }
      None => match find_effective(environment, &name).await? {
        Some(Effective::Stored(secret)) => {
          query::checkpoint::current_version(&target(&secret.id))
            .await?
            .0
        }
        Some(Effective::Mapped(mapped)) => mapped.version,
        None => match query::secret::find_secret_any_in_chain(
          &chain(environment).await?,
          &name,
        )
        .await?
        {
          Some(secret) => {
            query::checkpoint::current_version(&target(&secret.id))
              .await?
              .0
          }
          None => 0,
        },
      },
    };
    if cas != current_version as i64 {
      return Err(VaultError::bad_request(
        "check-and-set parameter did not match the current version",
      ));
    }
    expected_version = Some(current_version);
  }

  let secret_id = match current {
    // No secret of its own (an inherited name creates the
    // environment's override, a soft deleted one a new secret):
    // its versions start at 1.
    None => {
      let res = CreateSecret {
        name: name.clone(),
        environment: environment.id.clone(),
        description: String::new(),
        data: Some(value),
        checkpoint_name: None,
        checkpoint_description: None,
        checkpoint_retention: None,
      }
      .resolve(&write_args(&client, ip))
      .await;
      // Target the created id when the create succeeded, like the
      // native dispatch lifting created ids, so the log links to
      // the secret; a failed create only has the name, in the
      // addressed environment like the native CreateSecret.
      audit::record(
        LogOperation::Create,
        "VaultKvWrite",
        &client,
        ip,
        match res.as_ref().ok() {
          Some(secret) => {
            AuditTarget::id(LogTargetKind::Secret, &secret.id)
          }
          None => AuditTarget::name(LogTargetKind::Secret, &name)
            .map(|target| target.in_environment(&environment.id)),
        }
        .into_iter()
        .collect(),
        res.as_ref().err(),
      );
      res?.id
    }
    Some(secret) => {
      let secret_id = secret.id.clone();
      let (res, pruned) = query::checkpoint::collect_pruned(
        crate::api::write::secret::update_secret_data(
          &client,
          UpdateSecretData {
            id: secret.id,
            data: value,
            checkpoint_name: None,
            checkpoint_description: None,
          },
          expected_version,
        ),
      )
      .await;
      audit::record_pruned_checkpoints(
        "VaultKvWrite",
        &client,
        ip,
        pruned,
      );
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

  publish_environment_changed(environment.id.clone());

  let (version, created_at) =
    query::checkpoint::current_version(&target(&secret_id)).await?;
  Ok(respond(version_metadata(
    version,
    created_at.as_ref().map(ts).unwrap_or_default(),
    String::new(),
    false,
  )))
}
