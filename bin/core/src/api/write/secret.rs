use cicada_client::{
  api::write::{
    BatchDeleteSecrets, CreateSecret, DeleteSecret, RestoreSecret,
    RotateSecretEnvelopeKey, UpdateSecret, UpdateSecretData,
  },
  entities::{
    checkpoint::CheckpointTarget,
    encryption_key::EncryptionKeyId,
    environment::{EnvironmentId, EnvironmentRecord},
  },
};
use mogh_error::{
  AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use mogh_resolver::Resolve;

use crate::{
  api::write::WriteArgs,
  db::query::{
    self, checkpoint::CreateCheckpointQuery,
    secret::CreateSecretQuery,
  },
  encryption::{
    decrypt_secret, decrypt_secrets, encrypt_data, encryption_keys,
    rotate_envelope_key, rotate_secret_onto_key,
  },
  permission::{
    ensure_client_secret_permission, ensure_client_secret_permissions,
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
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    if self.name.trim().is_empty() {
      return Err(
        anyhow!("Secret name cannot be empty")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }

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
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    if self
      .name
      .as_deref()
      .is_some_and(|name| name.trim().is_empty())
    {
      return Err(
        anyhow!("Secret name cannot be empty")
          .status_code(StatusCode::BAD_REQUEST),
      );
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

impl Resolve<WriteArgs> for RotateSecretEnvelopeKey {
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
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let secrets =
      query::secret::list_secrets_by_ids(&self.ids).await?;
    let environments = secrets
      .iter()
      .map(|s| s.environment.clone())
      .collect::<std::collections::HashSet<EnvironmentId>>()
      .into_iter()
      .collect::<Vec<_>>();
    ensure_client_secret_permissions(client, &environments, true)
      .await?;
    let deleted =
      query::secret::batch_delete_secrets(self.ids).await?;
    Ok(decrypt_secrets(deleted).await)
  }
}

//

impl Resolve<WriteArgs> for RestoreSecret {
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
