use std::collections::HashMap;

use cicada_client::api::read::{
  FindSecret, GetEnvironmentEnvFile, GetEnvironmentEnvFileResponse,
  GetSecret, GetSecretInfo, ListArchivedSecrets, ListSecrets,
};
use cicada_client::entities::environment::EnvironmentId;
use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::{query, sql::Page, sql::parse_id},
  encryption::decrypt_secret,
  permission::{
    client_secret_access, ensure_client_secret_permission,
    ensure_client_secret_permissions,
  },
};

impl Resolve<ReadArgs> for ListSecrets {
  async fn resolve(
    self,
    ReadArgs { .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    query::secret::list_secrets(
      &self.environments,
      &self.terms,
      Page::api(self.limit, self.page),
    )
    .await
  }
}

impl Resolve<ReadArgs> for GetSecretInfo {
  async fn resolve(
    self,
    ReadArgs { .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Secret metadata (no data envelope) is visible to any
    // authenticated client, matching ListSecrets.
    query::secret::get_secret_list_item(&self.id.0).await
  }
}

impl Resolve<ReadArgs> for GetSecret {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let secret = query::secret::get_secret(&self.id.0).await?;
    ensure_client_secret_permission(
      client,
      &secret.environment,
      false,
    )
    .await?;
    decrypt_secret(secret).await
  }
}

impl Resolve<ReadArgs> for FindSecret {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Resolve the environment first so the permission check runs
    // before the secret lookup can disclose existence.
    let environment =
      query::environment::get_environment(&self.environment).await?;
    ensure_client_secret_permission(client, &environment.id, false)
      .await?;
    let secret = query::secret::find_secret(&self).await?;
    decrypt_secret(secret).await
  }
}

impl Resolve<ReadArgs> for GetEnvironmentEnvFile {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    if self.environments.is_empty() {
      return Err(
        anyhow!("No environments given")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }
    // Each environment must exist and be active. Resolved in the
    // given order: later environments win on name collisions.
    let mut environments =
      Vec::with_capacity(self.environments.len());
    for environment in &self.environments {
      environments.push(
        query::environment::get_environment(environment).await?,
      );
    }
    ensure_client_secret_permissions(
      client,
      &environments
        .iter()
        .map(|environment| environment.id.clone())
        .collect::<Vec<_>>(),
      false,
    )
    .await?;
    // Merge by secret name, a later environment's entry (value and
    // description) replacing an earlier one's. Decrypt strictly:
    // silently exporting a secret without its value would corrupt
    // a later import round trip.
    let mut merged = HashMap::new();
    for environment in &environments {
      let secrets =
        query::secret::list_environment_secrets(&environment.id)
          .await?;
      for secret in secrets {
        let secret = decrypt_secret(secret).await?;
        merged.insert(
          secret.name.clone(),
          crate::env_file::EnvFileEntry {
            name: secret.name,
            value: secret.data.unwrap_or_default(),
            description: secret.description,
          },
        );
      }
    }
    // The same (LOWER(name), name) order a single environment's
    // secrets list uses.
    let mut entries = merged.into_values().collect::<Vec<_>>();
    entries.sort_by(|a, b| {
      a.name
        .to_lowercase()
        .cmp(&b.name.to_lowercase())
        .then_with(|| a.name.cmp(&b.name))
    });
    Ok(GetEnvironmentEnvFileResponse {
      env_file: crate::env_file::serialize(entries)?,
    })
  }
}

impl Resolve<ReadArgs> for ListArchivedSecrets {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Non admin clients only see archived secrets in environments
    // their policies grant them.
    let access = client_secret_access(client).await?;
    let environments = access
      .read
      .map(|environments| {
        environments
          .iter()
          .map(|id| parse_id::<EnvironmentId>(id))
          .collect::<mogh_error::Result<Vec<_>>>()
      })
      .transpose()?;
    query::secret::list_archived_secrets(
      environments,
      &self.terms,
      Page::api(self.limit, self.page),
    )
    .await
  }
}
