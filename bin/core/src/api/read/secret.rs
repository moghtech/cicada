use cicada_client::api::read::{
  FindSecret, GetSecret, ListArchivedSecrets, ListEnvironments,
  ListSecrets,
};
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  db::query,
  encryption::decrypt_secret,
  permission::{
    client_secret_access, ensure_client_secret_permission,
  },
};

impl Resolve<ReadArgs> for ListSecrets {
  async fn resolve(
    self,
    ReadArgs { client: _client }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    query::secret::list_secrets(&self.environments).await
  }
}

impl Resolve<ReadArgs> for ListEnvironments {
  async fn resolve(
    self,
    ReadArgs { client }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = client_secret_access(client).await?;
    let mut environments = query::secret::list_environments().await?;
    for environment in &mut environments {
      environment.read = access.can_read(&environment.name);
      environment.write = access.can_write(&environment.name);
    }
    Ok(environments)
  }
}

impl Resolve<ReadArgs> for GetSecret {
  async fn resolve(
    self,
    ReadArgs { client }: &ReadArgs,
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
    ReadArgs { client }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    ensure_client_secret_permission(client, &self.environment, false)
      .await?;
    let secret = query::secret::find_secret(self).await?;
    decrypt_secret(secret).await
  }
}

impl Resolve<ReadArgs> for ListArchivedSecrets {
  async fn resolve(
    self,
    ReadArgs { client }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Non admin clients only see archived secrets in environments
    // their policies grant them.
    let access = client_secret_access(client).await?;
    let environments =
      access.read.map(|envs| envs.into_iter().collect());
    query::secret::list_archived_secrets(environments).await
  }
}
