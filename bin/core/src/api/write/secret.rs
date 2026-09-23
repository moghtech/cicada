use std::collections::{HashMap, HashSet};

use cicada_client::{
  api::write::{
    BatchDeleteSecrets, BatchRestoreSecrets, CreateSecret,
    DeleteSecret, RestoreSecret, RotateSecretEnvelopeKey,
    UpdateEnvironmentEnvFile, UpdateEnvironmentEnvFileResponse,
    UpdateSecret, UpdateSecretData,
  },
  entities::{
    checkpoint::CheckpointTarget,
    encryption_key::EncryptionKeyId,
    environment::EnvironmentRecord,
    log::{LogOperation, LogTargetKind},
    secret::{SecretEntity, SecretId},
  },
};
use mogh_error::{
  AddStatusCode as _, AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use mogh_resolver::Resolve;

use crate::{
  api::{
    audit::{self, AuditTarget},
    write::{
      WriteArgs, WriteRequestMethod, names::validate_secret_name,
      restore_all_in_tx,
    },
  },
  auth::middleware::Client,
  db::query::{
    self, checkpoint::CreateCheckpointQuery,
    secret::CreateSecretQuery,
  },
  encryption::{
    decrypt_secret, decrypt_secrets_lossy, encrypt_data,
    encryption_keys, rotate_envelope_key, rotate_secret_onto_key,
  },
  env_file,
  permission::{
    ensure_client_secret_permission,
    ensure_client_secret_permissions, filter_permitted,
  },
};

/// The key a secret write in the environment encrypts under: the
/// environment-wide key, pinned to the current default when the
/// environment predates every encryption key.
async fn environment_write_key(
  environment: &EnvironmentRecord,
) -> mogh_error::Result<EncryptionKeyId> {
  if let Some(id) = environment.encryption_key.clone() {
    return Ok(id);
  }
  let id = query::encryption_key::default_encryption_key().await?.id;
  query::environment::pin_encryption_key(&environment.id, &id)
    .await?;
  Ok(id)
}

impl Resolve<WriteArgs> for CreateSecret {
  #[instrument(
    "CreateSecret",
    skip_all,
    fields(
      operator = %client,
      secret = self.name,
      environment = self.environment.0,
      description = self.description,
      checkpoint_name = self.checkpoint_name,
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    self.name = validate_secret_name(&self.name)?;

    ensure_client_secret_permission(client, &self.environment, true)
      .await?;

    // The environment must exist and be active — and it carries
    // the environment-wide encryption key. Resolve and load the
    // key before inserting, so a missing or unusable key
    // (uninitialized Memory key, unreachable KMS) cannot leave
    // behind a secret without data.
    let environment =
      query::environment::get_environment(&self.environment.0)
        .await?;
    query::secret::ensure_no_child_environment_collision(
      &environment.id,
      &[&self.name],
    )
    .await?;
    let encryption_key = environment_write_key(&environment).await?;
    encryption_keys()
      .get_or_insert(&encryption_key.0)
      .await
      .map_err(|e| e.error.context("Encryption key is not usable"))?;

    let secret = query::secret::create_secret(CreateSecretQuery {
      name: self.name,
      environment: self.environment,
      description: self.description,
    })
    .await?;

    let data = encrypt_data(
      &encryption_key.0,
      self.data.unwrap_or_default().as_bytes(),
      &secret.id.0,
    )
    .await?;

    let secret = query::secret::update_secret_data_checkpointed(
      secret.id.clone(),
      encryption_key.clone(),
      data.clone(),
      CreateCheckpointQuery {
        target: CheckpointTarget::Secret(secret.id),
        name: self
          .checkpoint_name
          .unwrap_or_else(|| String::from("Create secret"))
          .into(),
        description: self.checkpoint_description,
        encryption_key,
        data,
      },
    )
    .await?;

    decrypt_secret(secret).await
  }
}

//

impl Resolve<WriteArgs> for UpdateSecret {
  #[instrument(
    "UpdateSecret",
    skip_all,
    fields(
      operator = %client,
      secret = self.id.0,
      name = self.name,
      environment = super::span::id(&self.environment),
      description = self.description,
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    if let Some(name) = &self.name {
      self.name = Some(validate_secret_name(name)?);
    }
    // Needs access to the current environment, and the new one
    // when moving the secret between environments.
    let current = query::secret::get_secret(&self.id.0).await?;
    let mut environments = vec![current.environment.clone()];
    let mut destination = None;
    if let Some(environment) = &self.environment
      && *environment != current.environment
    {
      // The destination must exist and be active.
      destination = Some(
        query::environment::get_environment(&environment.0).await?,
      );
      environments.push(environment.clone());
    }
    ensure_client_secret_permissions(client, &environments, true)
      .await?;
    // A new name or environment must not collide with a child
    // environment there (see ensure_no_child_environment_collision).
    if self.name.is_some() || destination.is_some() {
      let environment = destination
        .as_ref()
        .map(|environment| &environment.id)
        .unwrap_or(&current.environment);
      let name = self.name.as_deref().unwrap_or(&current.name);
      query::secret::ensure_no_child_environment_collision(
        environment,
        &[name],
      )
      .await?;
    }
    let mut secret = query::secret::update_secret(self).await?;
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
    decrypt_secret(secret).await
  }
}

//

impl Resolve<WriteArgs> for UpdateSecretData {
  #[instrument(
    "UpdateSecretData",
    skip_all,
    fields(
      operator = %client,
      secret = self.id.0,
      checkpoint_name = self.checkpoint_name,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let current = query::secret::get_secret(&self.id.0).await?;
    ensure_client_secret_permission(
      client,
      &current.environment,
      true,
    )
    .await?;

    // The secret's current key (only differing from the
    // environment's mid rotation), or the environment-wide key
    // for a secret without data yet.
    let encryption_key = match current.encryption_key {
      Some(id) => id,
      None => {
        let environment =
          query::environment::fetch_any(&current.environment).await?;
        environment_write_key(&environment).await?
      }
    };

    let data = encrypt_data(
      &encryption_key.0,
      self.data.as_bytes(),
      &self.id.0,
    )
    .await?;

    let secret = query::secret::update_secret_data_checkpointed(
      self.id.clone(),
      encryption_key.clone(),
      data.clone(),
      CreateCheckpointQuery {
        target: CheckpointTarget::Secret(self.id),
        name: self.checkpoint_name,
        description: self.checkpoint_description,
        encryption_key,
        data,
      },
    )
    .await?;

    decrypt_secret(secret).await
  }
}

//

impl Resolve<WriteArgs> for UpdateEnvironmentEnvFile {
  #[instrument(
    "UpdateEnvironmentEnvFile",
    skip_all,
    fields(
      operator = %client,
      environment = self.environment.0,
      delete_unlisted = self.delete_unlisted,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, ip, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let entries = env_file::parse(&self.env_file)?;

    ensure_client_secret_permission(client, &self.environment, true)
      .await?;

    // The environment must exist and be active.
    let environment =
      query::environment::get_environment(&self.environment.0)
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
      let secret = decrypt_secret(secret).await?;
      if secret.data.is_none() {
        return Err(
          anyhow!(
            "Encryption key not initialized for secret '{}' in environment '{}'",
            secret.name,
            environment.name
          )
          .status_code(StatusCode::CONFLICT),
        );
      }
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
          let description_changed =
            secret.description != entry.description;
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

    // A created name must not collide with a child environment
    // (see ensure_no_child_environment_collision), checked up
    // front so the request fails before any write.
    query::secret::ensure_no_child_environment_collision(
      &environment.id,
      &creates
        .iter()
        .map(|entry| entry.name.as_str())
        .collect::<Vec<_>>(),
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
      encryption_keys().get_or_insert(&key.0).await.map_err(|e| {
        e.error.context("Encryption key is not usable")
      })?;
      Some(key)
    } else {
      None
    };

    // Apply the changes one secret at a time, collecting the audit
    // targets of what actually happened: a failure part way leaves
    // the earlier changes applied and recorded, and the error on
    // the request-level (environment targeted) record.
    let mut create_targets = Vec::new();
    let mut update_targets = Vec::new();
    let mut delete_targets = Vec::new();
    let res = async {
      for entry in creates {
        let key = environment_key
          .clone()
          .context("Environment encryption key not resolved")?;
        let secret =
          query::secret::create_secret(CreateSecretQuery {
            name: entry.name.clone(),
            environment: self.environment.clone(),
            description: entry.description.clone(),
          })
          .await?;
        create_targets
          .extend(AuditTarget::id(LogTargetKind::Secret, &secret.id));
        let data =
          encrypt_data(&key.0, entry.value.as_bytes(), &secret.id.0)
            .await?;
        query::secret::update_secret_data_checkpointed(
          secret.id.clone(),
          key.clone(),
          data.clone(),
          CreateCheckpointQuery {
            target: CheckpointTarget::Secret(secret.id),
            name: Some(String::from("Create secret")),
            description: None,
            encryption_key: key,
            data,
          },
        )
        .await?;
        response.created.push(entry.name.clone());
      }

      for (entry, secret, value_changed, description_changed) in
        updates
      {
        if description_changed {
          query::secret::update_secret(UpdateSecret {
            id: secret.id.clone(),
            name: None,
            environment: None,
            description: Some(entry.description.clone()),
          })
          .await?;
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
          let data = encrypt_data(
            &key.0,
            entry.value.as_bytes(),
            &secret.id.0,
          )
          .await?;
          query::secret::update_secret_data_checkpointed(
            secret.id.clone(),
            key.clone(),
            data.clone(),
            CreateCheckpointQuery {
              target: CheckpointTarget::Secret(secret.id.clone()),
              name: None,
              description: None,
              encryption_key: key,
              data,
            },
          )
          .await?;
        }
        update_targets
          .extend(AuditTarget::id(LogTargetKind::Secret, &secret.id));
        response.updated.push(entry.name.clone());
      }

      for secret in deletes {
        query::secret::delete_secret(secret.id.0.clone()).await?;
        delete_targets
          .extend(AuditTarget::id(LogTargetKind::Secret, &secret.id));
        response.deleted.push(secret.name.clone());
      }

      Ok::<_, mogh_error::Error>(())
    }
    .await;

    // One audit record per secret actually changed, alongside the
    // request-level record the write dispatch adds on the
    // environment. Deletes are refined to Archive at record time
    // like everywhere else.
    let method = WriteRequestMethod::UpdateEnvironmentEnvFile;
    if !create_targets.is_empty() {
      audit::record(
        LogOperation::Create,
        method,
        client,
        *ip,
        create_targets,
        None,
      );
    }
    if !update_targets.is_empty() {
      audit::record(
        LogOperation::Update,
        method,
        client,
        *ip,
        update_targets,
        None,
      );
    }
    if !delete_targets.is_empty() {
      audit::record(
        LogOperation::Delete,
        method,
        client,
        *ip,
        delete_targets,
        None,
      );
    }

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
      secret = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let mut secret = query::secret::get_secret(&self.id.0).await?;
    ensure_client_secret_permission(
      client,
      &secret.environment,
      true,
    )
    .await?;

    let Some(data) = secret.data.take() else {
      return Ok(secret.into_entity(None));
    };

    let encryption_key = secret
      .encryption_key
      .context("Secret has data but no encryption key")?;

    // Re encrypt data with new envelope key
    let data =
      rotate_envelope_key(&encryption_key.0, data, &secret.id.0)
        .await?;

    let secret = query::secret::update_secret_data(
      self.id,
      encryption_key,
      data,
    )
    .await?;

    decrypt_secret(secret).await
  }
}

//

impl Resolve<WriteArgs> for DeleteSecret {
  #[instrument(
    "DeleteSecret",
    skip_all,
    fields(
      operator = %client,
      secret = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let secret = query::secret::get_secret(&self.id.0).await?;
    ensure_client_secret_permission(
      client,
      &secret.environment,
      true,
    )
    .await?;
    let deleted = query::secret::delete_secret(self.id.0).await?;
    decrypt_secret(deleted).await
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
    let ids = permitted_secret_ids(client, self.ids).await?;
    if ids.is_empty() {
      return Ok(Vec::new());
    }
    let deleted = query::secret::batch_delete_secrets(ids).await?;
    Ok(decrypt_secrets_lossy(deleted).await)
  }
}

/// The secret ids (request order kept) the client can write, for
/// the batch delete / restore: ids in environments the client
/// cannot write are filtered out, while an unknown id fails the
/// batch (as the single id request would) — see
/// [filter_permitted].
async fn permitted_secret_ids(
  client: &Client,
  ids: Vec<SecretId>,
) -> mogh_error::Result<Vec<SecretId>> {
  // One listing for the whole batch: the gate only needs each
  // secret's environment.
  let environments = query::secret::list_secrets_by_ids(&ids)
    .await?
    .into_iter()
    .map(|secret| (secret.id.0, secret.environment))
    .collect::<HashMap<_, _>>();
  filter_permitted(ids, |id| {
    let environments = &environments;
    async move {
      let environment = environments
        .get(&id.0)
        .context("Secret not found")
        .status_code(StatusCode::NOT_FOUND)?;
      ensure_client_secret_permission(client, environment, true)
        .await?;
      Ok(id)
    }
  })
  .await
}

//

impl Resolve<WriteArgs> for RestoreSecret {
  #[instrument(
    "RestoreSecret",
    skip_all,
    fields(
      operator = %client,
      secret = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let secret = query::secret::get_secret(&self.id.0).await?;
    ensure_client_secret_permission(
      client,
      &secret.environment,
      true,
    )
    .await?;
    let restored = query::secret::restore_secret(self.id).await?;
    decrypt_secret(restored).await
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
    let ids = permitted_secret_ids(client, self.ids).await?;
    let restored = restore_all_in_tx(ids, |tx, id| {
      Box::pin(query::secret::restore_secret_on(tx, id))
    })
    .await?;
    Ok(decrypt_secrets_lossy(restored).await)
  }
}
