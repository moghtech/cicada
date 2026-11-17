use std::collections::{HashMap, HashSet};

use cicada_client::{
  api::write::{
    BatchDeleteSecrets, BatchRestoreSecrets, CreateSecret,
    DeleteSecret, RestoreSecret, RotateSecretEnvelopeKey,
    UpdateEnvironmentEnvFile, UpdateEnvironmentEnvFileResponse,
    UpdateSecret, UpdateSecretData,
  },
  entities::{
    EncryptedData,
    capability::Capability,
    checkpoint::CheckpointTarget,
    encryption_key::EncryptionKeyId,
    environment::{EnvironmentId, EnvironmentRecord},
    log::LogTargetKind,
    secret::{SecretEntity, SecretId},
    typeid::ResourceId as _,
  },
};
use mogh_env_parser::normalize_env_description;
use mogh_error::{
  AddStatusCode as _, StatusCode, anyhow::Context as _,
};
use mogh_resolver::Resolve;

use crate::{
  api::{
    requirement::secret_update,
    write::{
      KeyedContainer, WriteArgs, WriteRequestMethod,
      checkpoint::{
        checked_retention, checked_retention_update,
        created_retention_removes, retention_refused,
        retention_removes,
      },
      container_write_key, in_request_order, restore_all_in_tx,
      same_id,
    },
  },
  audit::{self, AuditTarget},
  auth::middleware::Client,
  db::{
    query::{
      self,
      checkpoint::CreateCheckpointQuery,
      secret::{CreateSecretData, CreateSecretQuery},
    },
    records::SecretRecord,
    sql::{id_uuid, new_id},
  },
  encryption::{
    decrypt_secret, decrypt_secrets_lossy, encrypt_checkpoint,
    encrypt_data, rotate_envelope_key, rotate_secret_onto_key,
    strict_secret_value, usable_encryption_key,
  },
  env_file,
  names::{refuse_nul, refuse_nul_in, validate_secret_name},
  permission::{Access, delete_mode, permitted_environment},
};

/// A secret write's value as stored: `bytes` encrypted under
/// `encryption_key`, bound to the secret `id` (the envelope's
/// associated data), and the checkpoint recording them (every
/// secret write checkpoints), named `name` / `description` and
/// encrypted on its own (see [encrypt_checkpoint]). Shared by every
/// secret write, like the files' [file_data](super::node::file_data).
/// The label is the request's `checkpoint_name` /
/// `checkpoint_description` where it sends one: a NUL in it is
/// refused (400) before anything is written.
async fn secret_data(
  id: &SecretId,
  encryption_key: &EncryptionKeyId,
  bytes: &[u8],
  name: Option<String>,
  description: Option<String>,
) -> mogh_error::Result<(EncryptedData, CreateCheckpointQuery)> {
  refuse_nul_in("checkpoint_name", name.as_deref())?;
  refuse_nul_in("checkpoint_description", description.as_deref())?;
  let data = encrypt_data(&encryption_key.0, bytes, &id.0).await?;
  let checkpoint = encrypt_checkpoint(
    CheckpointTarget::Secret(id.clone()),
    name,
    description,
    encryption_key.clone(),
    bytes,
  )
  .await?;
  Ok((data, checkpoint))
}

/// The key a secret write in the environment encrypts under: the
/// environment-wide key (see [container_write_key]).
async fn environment_write_key(
  environment: &EnvironmentRecord,
) -> mogh_error::Result<EncryptionKeyId> {
  container_write_key(KeyedContainer::Environment(environment)).await
}

/// The secret a write acts on, once the client holds `capability`
/// in its environment (403 otherwise, 404 for an unknown id).
async fn writable_secret(
  access: &Access,
  capabilities: &[Capability],
  id: &SecretId,
) -> mogh_error::Result<SecretRecord> {
  // Before the lookup: a client holding none of them anywhere gets
  // 403, never a 404 telling the ids apart.
  access.require_any(capabilities)?;
  let secret = query::secret::get_secret(&id.0).await?;
  access.ensure_any(capabilities, &secret.environment)?;
  Ok(secret)
}

/// A write's answer: the secret with its value when the client
/// holds `secret:read` in its environment, else without one (`data`
/// null). Writing a secret does not grant reading it.
async fn served_secret(
  access: &Access,
  secret: SecretRecord,
) -> mogh_error::Result<SecretEntity> {
  if access.allows(Capability::SecretRead, &secret.environment) {
    decrypt_secret(secret).await
  } else {
    Ok(secret.into_entity(None))
  }
}

/// [served_secret] for a batch's answer, decrypting lossily (see
/// [decrypt_secrets_lossy]).
async fn served_secrets_lossy(
  access: &Access,
  secrets: Vec<SecretRecord>,
) -> Vec<SecretEntity> {
  let (readable, unreadable): (Vec<_>, Vec<_>) =
    secrets.into_iter().partition(|secret| {
      access.allows(Capability::SecretRead, &secret.environment)
    });
  let mut served = decrypt_secrets_lossy(readable).await;
  served.extend(
    unreadable
      .into_iter()
      .map(|secret| secret.into_entity(None)),
  );
  served
}

impl Resolve<WriteArgs> for CreateSecret {
  #[instrument(
    "CreateSecret",
    skip_all,
    fields(
      operator = %client,
      secret = super::span::text(&self.name),
      environment = super::span::id(&self.environment),
      description = super::span::text(&self.description),
      checkpoint_name = super::span::opt_text(&self.checkpoint_name),
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    self.name = validate_secret_name(&self.name)?;
    refuse_nul("description", &self.description)?;
    // Stored as the env file export writes it (see
    // normalize_env_description), so an export imported back
    // unedited registers no change.
    self.description = normalize_env_description(&self.description);
    let checkpoint_retention =
      checked_retention(self.checkpoint_retention)?;

    let access = Access::of(client).await?;
    access.ensure(Capability::SecretCreate, &self.environment)?;
    // A finite retention removes checkpoints: where a secret's are
    // deleted (see retention_removes).
    if created_retention_removes(checkpoint_retention)
      && !access
        .allows(Capability::CheckpointDelete, &self.environment)
    {
      return Err(retention_refused("the secret's environment"));
    }

    // The environment must exist and be active — and it carries
    // the environment-wide encryption key. Resolve and load the
    // key before inserting, so a missing or unusable key
    // (uninitialized Memory key, unreachable KMS) cannot leave
    // behind a secret without data. The name is checked against
    // the environment's children first, so a collision is refused
    // as such whatever the key's state (the insert checks again
    // under the environment's lock, see
    // query::secret::create_secret).
    let environment =
      query::environment::get_environment(&self.environment.0)
        .await?;
    query::secret::ensure_no_child_environment_collision(
      crate::db::pool(),
      &environment.id,
      &[&self.name],
      StatusCode::BAD_REQUEST,
    )
    .await?;
    let encryption_key = environment_write_key(&environment).await?;
    usable_encryption_key(&encryption_key.0).await?;

    // The value goes in with the row (see
    // query::secret::create_secret): the id is generated up front,
    // as the data's associated data. The checkpoint recording it
    // encrypts the value on its own.
    let id = SecretId::from_u128(new_id().as_u128());
    let plaintext = self.data.unwrap_or_default();
    // Named only when the request names it: a named checkpoint is
    // kept beyond the retention, so a name Cicada made up would keep
    // every secret's first value forever.
    let (data, checkpoint) = secret_data(
      &id,
      &encryption_key,
      plaintext.as_bytes(),
      self.checkpoint_name,
      self.checkpoint_description,
    )
    .await?;
    let secret = query::secret::create_secret(
      CreateSecretQuery {
        name: self.name,
        environment: self.environment,
        description: self.description,
        checkpoint_retention,
      },
      CreateSecretData {
        id,
        encryption_key,
        data,
        checkpoint,
      },
    )
    .await?;

    served_secret(&access, secret).await
  }
}

//

impl Resolve<WriteArgs> for UpdateSecret {
  #[instrument(
    "UpdateSecret",
    skip_all,
    fields(
      operator = %client,
      secret = super::span::id(&self.id),
      name = super::span::opt_text(&self.name),
      environment = super::span::opt_id(&self.environment),
      description = super::span::opt_text(&self.description),
      checkpoint_retention = self.checkpoint_retention,
      clear_checkpoint_retention = self.clear_checkpoint_retention,
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let retention = checked_retention_update(
      self.checkpoint_retention,
      self.clear_checkpoint_retention,
    )?;
    refuse_nul_in("description", self.description.as_deref())?;
    // As CreateSecret stores it.
    if let Some(description) = &self.description {
      self.description = Some(normalize_env_description(description));
    }
    // A rename takes `secret:rename`, the description
    // `secret:update` (the request opens with one, see
    // secret_update), and a move between environments `secret:move`
    // and `secret:read` here and `secret:create` in the new one —
    // checked before the destination is looked up, so a client
    // cannot tell a missing destination from one it is not granted.
    // A move hands the value to the destination's readers, so it
    // takes the read of it: without it, a client could move a
    // secret it cannot read into an environment it reads.
    let access = Access::of(client).await?;
    let current =
      writable_secret(&access, &secret_update(&self), &self.id)
        .await?;
    // A name equal to the stored one is no rename, and is not
    // validated: a secret named before a name rule (a control
    // character, say) keeps its name through a move or a description
    // edit re-sending it. A new name is.
    if let Some(name) = &self.name
      && *name != current.name
    {
      self.name = Some(validate_secret_name(name)?);
    }
    if self.description.is_some() || retention {
      access
        .ensure(Capability::SecretUpdate, &current.environment)?;
    }
    // A name sent unchanged is no rename.
    if self.name.as_ref().is_some_and(|name| *name != current.name) {
      access
        .ensure(Capability::SecretRename, &current.environment)?;
    }
    let moving = self.environment.as_ref().filter(|environment| {
      !same_id(*environment, &current.environment)
    });
    if let Some(destination) = moving {
      access.ensure(Capability::SecretMove, &current.environment)?;
      access.ensure(Capability::SecretRead, &current.environment)?;
      access.ensure(Capability::SecretCreate, destination)?;
    }
    // A finite retention, or a clear, removes checkpoints: where the
    // secret's are deleted, in the environment it ends up in (see
    // retention_removes).
    if retention_removes(
      current.checkpoint_retention,
      self.checkpoint_retention,
      self.clear_checkpoint_retention,
    ) && !access.allows(
      Capability::CheckpointDelete,
      moving.unwrap_or(&current.environment),
    ) {
      return Err(retention_refused("the secret's environment"));
    }
    // Archived (or in an archived environment): restore it first.
    query::secret::ensure_writable(
      &current.name,
      current.archived.is_some(),
      &current.environment,
    )
    .await?;
    // The destination must exist and be active.
    let destination = match moving {
      Some(environment) => Some(
        query::environment::get_environment(&environment.0).await?,
      ),
      None => None,
    };
    // A new name or environment must not collide with a child
    // environment there: checked by the update itself (see
    // query::secret::update_secret), which also refuses (409) a
    // secret moved off the environment checked here meanwhile.
    let mut secret =
      query::secret::update_secret(self, &current.environment)
        .await?;
    // Committed: announced even when the rotation below fails.
    super::committed();
    // A moved secret adopts the destination's environment-wide key:
    // rotate the data envelope (checkpoints first) so the secret
    // cannot stay pinned to the source environment's key.
    if let Some(environment) = destination {
      let new_key = environment_write_key(&environment).await?;
      if secret
        .encryption_key
        .as_ref()
        .is_some_and(|key| key.0 != new_key.0)
      {
        let id = secret.id.clone();
        rotate_secret_onto_key(secret, &new_key).await.map_err(
          |e| {
            e.error.context(
              "Secret moved to the new environment but could not \
              be rotated onto its encryption key; fix the cause and \
              save the environment's encryption key again to rotate \
              the remainder",
            )
          },
        )?;
        secret = query::secret::get_secret(&id.0).await?;
      }
    }
    served_secret(&access, secret).await
  }
}

//

impl Resolve<WriteArgs> for UpdateSecretData {
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    update_secret_data(client, self, None).await
  }
}

/// [UpdateSecretData], which the Vault KV api's update of a secret
/// runs too: its `cas` makes the write a check-and-set, landing
/// only while the secret's newest version is `expected_version`,
/// checked under the secret's lock with the rest
/// ([query::secret::update_secret_data_checkpointed]).
#[instrument(
  "UpdateSecretData",
  skip_all,
  fields(
    operator = %client,
    secret = super::span::id(&request.id),
    checkpoint_name = super::span::opt_text(&request.checkpoint_name),
  )
)]
pub(crate) async fn update_secret_data(
  client: &Client,
  request: UpdateSecretData,
  expected_version: Option<i32>,
) -> mogh_error::Result<SecretEntity> {
  let access = Access::of(client).await?;
  let current = writable_secret(
    &access,
    &[Capability::SecretUpdate],
    &request.id,
  )
  .await?;
  // Archived (or in an archived environment): restore it first.
  query::secret::ensure_writable(
    &current.name,
    current.archived.is_some(),
    &current.environment,
  )
  .await?;

  // The secret's current key (only differing from the
  // environment's mid rotation), or the environment-wide key for a
  // secret without data yet.
  let encryption_key = match current.encryption_key {
    Some(id) => id,
    None => {
      let environment =
        query::environment::fetch_any(&current.environment).await?;
      environment_write_key(&environment).await?
    }
  };

  let (data, checkpoint) = secret_data(
    &request.id,
    &encryption_key,
    request.data.as_bytes(),
    request.checkpoint_name,
    request.checkpoint_description,
  )
  .await?;

  // Re-checked under the secret's lock: still in the environment
  // checked above, still taking this key (409 otherwise), still at
  // the expected version (400).
  let secret = query::secret::update_secret_data_checkpointed(
    request.id,
    &current.environment,
    encryption_key,
    data,
    checkpoint,
    expected_version,
  )
  .await?;

  served_secret(&access, secret).await
}

//

impl Resolve<WriteArgs> for UpdateEnvironmentEnvFile {
  #[instrument(
    "UpdateEnvironmentEnvFile",
    skip_all,
    fields(
      operator = %client,
      environment = super::span::id(&self.environment),
      delete_unlisted = self.delete_unlisted,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, ip, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let entries = env_file::parse(&self.env_file)?;

    // The environment must exist and be active, by id or path,
    // resolved once: every write below goes to its id. The import
    // diffs the file against the current values and reports the
    // unchanged ones, which would tell a client that cannot read
    // them whether a guess matches: it needs `secret:read` there,
    // and the capabilities of the changes it makes (checked below,
    // once they are known).
    let access = Access::of(client).await?;
    let environment = permitted_environment(
      &access,
      Capability::SecretRead,
      &self.environment.0,
    )
    .await?;

    // The environment's current secrets, decrypted strictly: a
    // value that cannot be decrypted cannot be diffed, and a
    // failure here must not fall through to a spurious rewrite.
    // That includes data: None (uninitialized key), which would
    // otherwise diff as an empty string — either keeping a hidden
    // old value ("unchanged") or failing mid-apply as an update.
    let mut current = Vec::new();
    for secret in
      query::secret::list_environment_secrets(&environment.id).await?
    {
      let mut secret = decrypt_secret(secret).await?;
      secret.data = Some(strict_secret_value(
        secret.data.take(),
        &secret.name,
        &environment.path,
      )?);
      current.push(secret);
    }

    // Diff the file against the environment. Only actual changes
    // turn into writes (and audit records) below.
    let by_name: HashMap<&str, &SecretEntity> = current
      .iter()
      .map(|secret| (secret.name.as_str(), secret))
      .collect();
    let mut creates = Vec::new();
    let mut updates = Vec::new();
    let mut unchanged = Vec::new();
    for entry in &entries {
      match by_name.get(entry.name.as_str()) {
        None => creates.push(entry),
        Some(secret) => {
          let value_changed =
            secret.data.as_deref().unwrap_or_default() != entry.value;
          // The file's descriptions are normalized by the parse; a
          // row stored before descriptions were (trailing
          // whitespace, a CR) reads the same as its export.
          let description_changed =
            normalize_env_description(&secret.description)
              != entry.description;
          if value_changed || description_changed {
            updates.push((
              entry,
              *secret,
              value_changed,
              description_changed,
            ));
          } else {
            unchanged.push(entry.name.clone());
          }
        }
      }
    }
    let deletes: Vec<&SecretEntity> = if self.delete_unlisted {
      let listed: HashSet<&str> =
        entries.iter().map(|entry| entry.name.as_str()).collect();
      current
        .iter()
        .filter(|secret| !listed.contains(secret.name.as_str()))
        .collect()
    } else {
      Vec::new()
    };

    let mut response = UpdateEnvironmentEnvFileResponse {
      created: Vec::new(),
      updated: Vec::new(),
      deleted: Vec::new(),
      unchanged,
    };
    if creates.is_empty() && updates.is_empty() && deletes.is_empty()
    {
      return Ok(response);
    }
    for (needed, capability) in [
      (!creates.is_empty(), Capability::SecretCreate),
      (!updates.is_empty(), Capability::SecretUpdate),
      (!deletes.is_empty(), Capability::SecretDelete),
    ] {
      if needed {
        access.ensure(capability, &environment.id)?;
      }
    }

    // A created name is held to the whole secret name rule: the
    // parse only checked what env syntax needs, and a `:` name
    // parses fine but could never be interpolated. Names already
    // in the environment are left alone, so a secret named before
    // the rule keeps round tripping (renaming it is the way out).
    for entry in &creates {
      validate_secret_name(&entry.name)?;
    }

    // A created name must not collide with a child environment
    // (see ensure_no_child_environment_collision), checked up
    // front so the request fails before any write (each create
    // checks again under the environment's lock).
    query::secret::ensure_no_child_environment_collision(
      crate::db::pool(),
      &environment.id,
      &creates
        .iter()
        .map(|entry| entry.name.as_str())
        .collect::<Vec<_>>(),
      StatusCode::BAD_REQUEST,
    )
    .await?;

    // Creates (and value updates on secrets without data yet)
    // encrypt under the environment-wide key: resolve and load it
    // up front, like CreateSecret, so an unusable key fails the
    // request before any write.
    let environment_key = if !creates.is_empty()
      || updates.iter().any(|(_, secret, value_changed, _)| {
        *value_changed && secret.encryption_key.is_none()
      }) {
      let key = environment_write_key(&environment).await?;
      usable_encryption_key(&key.0).await?;
      Some(key)
    } else {
      None
    };

    // Apply the changes one secret at a time, collecting the audit
    // targets of what actually happened: a failure part way leaves
    // the earlier changes applied, recorded and announced to the
    // devices (each write commits on its own, see committed), and
    // the error on the request-level (environment targeted)
    // record.
    let mut create_targets = Vec::new();
    let mut update_targets = Vec::new();
    let mut delete_targets = Vec::new();
    let res = async {
      for entry in creates {
        let key = environment_key
          .clone()
          .context("Environment encryption key not resolved")?;
        // Created with its value, like CreateSecret, its checkpoint
        // unnamed (pruned by the retention like any other).
        let id = SecretId::from_u128(new_id().as_u128());
        let (data, checkpoint) =
          secret_data(&id, &key, entry.value.as_bytes(), None, None)
            .await?;
        let secret = query::secret::create_secret(
          CreateSecretQuery {
            name: entry.name.clone(),
            environment: environment.id.clone(),
            description: entry.description.clone(),
            checkpoint_retention: None,
          },
          CreateSecretData {
            id,
            encryption_key: key,
            data,
            checkpoint,
          },
        )
        .await?;
        super::committed();
        create_targets
          .extend(AuditTarget::id(LogTargetKind::Secret, &secret.id));
        response.created.push(entry.name.clone());
      }

      for (entry, secret, value_changed, description_changed) in
        updates
      {
        if description_changed {
          query::secret::update_secret(
            UpdateSecret {
              id: secret.id.clone(),
              name: None,
              environment: None,
              description: Some(entry.description.clone()),
              checkpoint_retention: None,
              clear_checkpoint_retention: None,
            },
            &environment.id,
          )
          .await?;
          super::committed();
        }
        if value_changed {
          // The secret's current key (only differing from the
          // environment's mid rotation), or the environment-wide
          // key for a secret without data yet.
          let key = match secret.encryption_key.clone() {
            Some(key) => key,
            None => environment_key
              .clone()
              .context("Environment encryption key not resolved")?,
          };
          let (data, checkpoint) = secret_data(
            &secret.id,
            &key,
            entry.value.as_bytes(),
            None,
            None,
          )
          .await?;
          query::secret::update_secret_data_checkpointed(
            secret.id.clone(),
            &environment.id,
            key,
            data,
            checkpoint,
            None,
          )
          .await?;
          super::committed();
        }
        update_targets
          .extend(AuditTarget::id(LogTargetKind::Secret, &secret.id));
        response.updated.push(entry.name.clone());
      }

      for secret in deletes {
        // Archive only: a secret another request archived since the
        // listing stays in the archive, never purged by this.
        if query::secret::archive_secret_in(
          secret.id.clone(),
          &environment.id,
        )
        .await?
        .is_none()
        {
          continue;
        }
        super::committed();
        delete_targets
          .extend(AuditTarget::id(LogTargetKind::Secret, &secret.id));
        response.deleted.push(secret.name.clone());
      }

      Ok::<_, mogh_error::Error>(())
    }
    .await;

    // One audit record per secret actually changed, alongside the
    // request-level record on the environment.
    audit::record_changes(
      WriteRequestMethod::UpdateEnvironmentEnvFile,
      client,
      *ip,
      create_targets,
      update_targets,
      delete_targets,
    );

    res?;
    Ok(response)
  }
}

//

impl Resolve<WriteArgs> for RotateSecretEnvelopeKey {
  #[instrument(
    "RotateSecretEnvelopeKey",
    skip_all,
    fields(
      operator = %client,
      secret = super::span::id(&self.id),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    let mut secret =
      writable_secret(&access, &[Capability::SecretUpdate], &self.id)
        .await?;
    // Archived (or in an archived environment): restore it first.
    query::secret::ensure_writable(
      &secret.name,
      secret.archived.is_some(),
      &secret.environment,
    )
    .await?;

    let Some(data) = secret.data.take() else {
      return Ok(secret.into_entity(None));
    };

    let encryption_key = secret
      .encryption_key
      .context("Secret has data but no encryption key")?;

    // Re encrypt data with new envelope key, written back guarded
    // on the envelope read: a write in between is a 409, never
    // reverted.
    let expected_key = data.key.clone();
    let data =
      rotate_envelope_key(&encryption_key.0, data, &secret.id.0)
        .await?;

    let secret = query::secret::update_secret_envelope(
      self.id,
      encryption_key,
      data,
      &expected_key,
    )
    .await?;

    served_secret(&access, secret).await
  }
}

//

impl Resolve<WriteArgs> for DeleteSecret {
  #[instrument(
    "DeleteSecret",
    skip_all,
    fields(
      operator = %client,
      secret = super::span::id(&self.id),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    let secret = writable_secret(
      &access,
      &[Capability::SecretDelete, Capability::SecretPurge],
      &self.id,
    )
    .await?;
    // Archived by the delete's lock, it is purged by a client
    // holding `secret:purge` there only (403 otherwise, see
    // delete_mode).
    let deleted = query::secret::delete_secret_in_with(
      self.id,
      &secret.environment,
      delete_mode(
        &access,
        Capability::SecretDelete,
        Capability::SecretPurge,
        &secret.environment,
        false,
      ),
    )
    .await?;
    served_secret(&access, deleted).await
  }
}

//

impl Resolve<WriteArgs> for BatchDeleteSecrets {
  #[instrument(
    "BatchDeleteSecrets",
    skip_all,
    fields(
      operator = %client,
      ids = super::span::ids(&self.ids),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    let secrets = permitted_secrets(
      &access,
      &[Capability::SecretDelete, Capability::SecretPurge],
      self.ids,
    )
    .await?;
    if secrets.is_empty() {
      return Ok(Vec::new());
    }
    let requested =
      secrets.iter().map(|(id, _)| id.clone()).collect::<Vec<_>>();
    // Archived secrets are purged where the client holds
    // `secret:purge` only: elsewhere they are left out like the ids
    // the client may not delete (see delete_mode).
    let deleted = query::secret::batch_delete_secrets_in_with(
      secrets
        .into_iter()
        .map(|(id, environment)| {
          let purge = delete_mode(
            &access,
            Capability::SecretDelete,
            Capability::SecretPurge,
            &environment,
            true,
          );
          (id, environment, purge)
        })
        .collect(),
    )
    .await?;
    let mut deleted = served_secrets_lossy(&access, deleted).await;
    in_request_order(&mut deleted, &requested, |secret| &secret.id);
    Ok(deleted)
  }
}

/// The secret ids (request order kept) whose environment the client
/// holds `capability` in, each with the environment it was
/// authorized on (which the batch delete / restore re-check under
/// the row locks), for the batch delete / restore: one listing of
/// the batch's secrets, ids in environments the client lacks it in
/// dropped (the batch rule: only permission failures are skipped),
/// while an unknown id fails the batch (404, as the single id
/// request would).
async fn permitted_secrets(
  access: &Access,
  capabilities: &[Capability],
  ids: Vec<SecretId>,
) -> mogh_error::Result<Vec<(SecretId, EnvironmentId)>> {
  // The batch's gate first: a client holding none of them anywhere
  // gets 403, before any lookup.
  access.require_any(capabilities)?;
  // The gate only needs each secret's environment. Keyed by the
  // decoded id: a request's id may differ in case (see same_id).
  let environments = query::secret::list_secrets_by_ids(&ids)
    .await?
    .into_iter()
    .map(|secret| Ok((id_uuid(&secret.id)?, secret.environment)))
    .collect::<mogh_error::Result<HashMap<_, _>>>()?;
  let mut permitted = Vec::with_capacity(ids.len());
  for id in ids {
    let environment = environments
      .get(&id_uuid(&id)?)
      .context("Secret not found")
      .status_code(StatusCode::NOT_FOUND)?;
    if capabilities
      .iter()
      .any(|capability| access.allows(*capability, environment))
    {
      permitted.push((id, environment.clone()));
    } else {
      // The batch leaves it out: its record says why.
      crate::audit::refused_in_batch(&id);
    }
  }
  Ok(permitted)
}

//

impl Resolve<WriteArgs> for RestoreSecret {
  #[instrument(
    "RestoreSecret",
    skip_all,
    fields(
      operator = %client,
      secret = super::span::id(&self.id),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    let secret = writable_secret(
      &access,
      &[Capability::SecretRestore],
      &self.id,
    )
    .await?;
    let restored =
      query::secret::restore_secret_in(self.id, &secret.environment)
        .await?;
    served_secret(&access, restored).await
  }
}

//

impl Resolve<WriteArgs> for BatchRestoreSecrets {
  #[instrument(
    "BatchRestoreSecrets",
    skip_all,
    fields(
      operator = %client,
      ids = super::span::ids(&self.ids),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    let secrets = permitted_secrets(
      &access,
      &[Capability::SecretRestore],
      self.ids,
    )
    .await?;
    let requested =
      secrets.iter().map(|(id, _)| id.clone()).collect::<Vec<_>>();
    let restored =
      restore_all_in_tx(secrets, |tx, (id, environment)| {
        Box::pin(query::secret::restore_secret_on(
          tx,
          id,
          environment,
        ))
      })
      .await?;
    let mut restored = served_secrets_lossy(&access, restored).await;
    in_request_order(&mut restored, &requested, |secret| &secret.id);
    Ok(restored)
  }
}
