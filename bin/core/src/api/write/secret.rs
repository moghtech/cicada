use cicada_client::{
  api::write::{
    BatchDeleteSecrets, CreateSecret, DeleteSecret, RestoreSecret,
    RotateSecretEnvelopeKey, UpdateSecret, UpdateSecretData,
    UpdateSecretEncryptionKey,
  },
  entities::{checkpoint::CheckpointTarget, secret::SecretEntity},
};
use mogh_error::{
  AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use mogh_resolver::Resolve;

use crate::{
  api::write::WriteArgs,
  db::{
    query::{
      self, checkpoint::CreateCheckpointQuery,
      secret::CreateSecretQuery,
    },
    sql::Page,
  },
  encryption::{
    decrypt_secret, decrypt_secrets, encrypt_data,
    rotate_checkpoint_encryption_keys, rotate_encryption_key,
    rotate_envelope_key,
  },
  permission::{
    ensure_client_secret_permission, ensure_client_secret_permissions,
  },
};

impl Resolve<WriteArgs> for CreateSecret {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    if self.name.trim().is_empty() {
      return Err(
        anyhow!("Secret name cannot be empty")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }
    if self.environment.trim().is_empty() {
      return Err(
        anyhow!("Secret environment cannot be empty")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }

    ensure_client_secret_permission(client, &self.environment, true)
      .await?;

    // Resolve the encryption key before inserting, so a missing
    // key does not leave behind a secret without data.
    let encryption_key = if let Some(id) = self.encryption_key {
      id
    } else {
      query::encryption_key::list_all_encryption_keys(&[], Page::ALL)
        .await?
        .pop()
        .context("No encryption keys")?
        .id
    };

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

    let (secret, _) = tokio::try_join!(
      query::secret::update_secret_data(
        secret.id.clone(),
        encryption_key.clone(),
        data.clone(),
      ),
      query::checkpoint::create_checkpoint(CreateCheckpointQuery {
        target: CheckpointTarget::Secret(secret.id),
        name: self
          .checkpoint_name
          .unwrap_or_else(|| String::from("Create secret"))
          .into(),
        description: self.checkpoint_description,
        encryption_key,
        data,
      })
    )?;

    decrypt_secret(secret).await
  }
}

//

impl Resolve<WriteArgs> for UpdateSecret {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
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
    if self
      .environment
      .as_deref()
      .is_some_and(|environment| environment.trim().is_empty())
    {
      return Err(
        anyhow!("Secret environment cannot be empty")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }
    // Needs access to the current environment, and the new one
    // when moving the secret between environments.
    let current = query::secret::get_secret(&self.id.0).await?;
    let mut environments = vec![current.environment.as_str()];
    if let Some(environment) = &self.environment
      && *environment != current.environment
    {
      environments.push(environment);
    }
    ensure_client_secret_permissions(client, &environments, true)
      .await?;
    let secret = query::secret::update_secret(self).await?;
    decrypt_secret(secret).await
  }
}

//

impl Resolve<WriteArgs> for UpdateSecretData {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let current = query::secret::get_secret(&self.id.0).await?;
    ensure_client_secret_permission(
      client,
      &current.environment,
      true,
    )
    .await?;

    let encryption_key = if let Some(id) = self.encryption_key {
      id
    } else if let Some(id) = current.encryption_key {
      id
    } else {
      // Takes the first available encryption key
      query::encryption_key::list_all_encryption_keys(&[], Page::ALL)
        .await?
        .pop()
        .context("No encryption keys")?
        .id
    };

    let data = encrypt_data(
      &encryption_key.0,
      self.data.as_bytes(),
      &self.id.0,
    )
    .await?;

    let (secret, _) = tokio::try_join!(
      query::secret::update_secret_data(
        self.id.clone(),
        encryption_key.clone(),
        data.clone(),
      ),
      query::checkpoint::create_checkpoint(CreateCheckpointQuery {
        target: CheckpointTarget::Secret(self.id),
        name: self.checkpoint_name,
        description: self.checkpoint_description,
        encryption_key,
        data,
      })
    )?;

    decrypt_secret(secret).await
  }
}

//

impl Resolve<WriteArgs> for UpdateSecretEncryptionKey {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let secret = query::secret::get_secret(&self.id.0).await?;
    ensure_client_secret_permission(
      client,
      &secret.environment,
      true,
    )
    .await?;

    let Some(data) = secret.data else {
      return Ok(SecretEntity {
        id: secret.id,
        name: secret.name,
        environment: secret.environment,
        description: secret.description,
        encryption_key: secret.encryption_key,
        data: None,
        archived: secret.archived,
        created_at: secret.created_at,
        updated_at: secret.updated_at,
      });
    };

    let encryption_key = secret
      .encryption_key
      .context("Secret has data but no encryption key")?;

    // Re encrypt the envelope keys with new master key
    let data = rotate_encryption_key(
      &encryption_key.0,
      data,
      &secret.id.0,
      &self.encryption_key.0,
    )
    .await?;

    // Also rotate the secret's checkpoints, so the old key
    // is not pinned by (and required to restore) them.
    rotate_checkpoint_encryption_keys(
      CheckpointTarget::Secret(secret.id.clone()),
      &secret.id.0,
      &self.encryption_key,
    )
    .await?;

    let secret = query::secret::update_secret_data(
      self.id,
      self.encryption_key,
      data,
    )
    .await?;

    decrypt_secret(secret).await
  }
}

//

impl Resolve<WriteArgs> for RotateSecretEnvelopeKey {
  async fn resolve(
    self,
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let secret = query::secret::get_secret(&self.id.0).await?;
    ensure_client_secret_permission(
      client,
      &secret.environment,
      true,
    )
    .await?;

    let Some(data) = secret.data else {
      return Ok(SecretEntity {
        id: secret.id,
        name: secret.name,
        environment: secret.environment,
        description: secret.description,
        encryption_key: secret.encryption_key,
        data: None,
        archived: secret.archived,
        created_at: secret.created_at,
        updated_at: secret.updated_at,
      });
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
    WriteArgs { client }: &WriteArgs,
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
    WriteArgs { client }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let secrets =
      query::secret::list_secrets_by_ids(&self.ids).await?;
    let environments = secrets
      .iter()
      .map(|s| s.environment.as_str())
      .collect::<std::collections::HashSet<_>>()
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
    WriteArgs { client }: &WriteArgs,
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
