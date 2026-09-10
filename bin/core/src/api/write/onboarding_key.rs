use cicada_client::{
  api::write::{
    BatchDeleteOnboardingKeys, CreateOnboardingKey,
    CreateOnboardingKeyResponse, DeleteOnboardingKey,
    UpdateOnboardingKey,
  },
  entities::Iso8601Timestamp,
};
use mogh_auth_server::rand::random_string;
use mogh_error::{
  AddStatusCode as _, StatusCode, anyhow::Context as _,
};
use mogh_pki::EncodedKeyPair;
use mogh_resolver::Resolve;

use crate::{
  api::write::WriteArgs,
  auth::normalize_cidr_whitelist,
  db::query::{self, onboarding_key::CreateOnboardingKeyQuery},
};

impl Resolve<WriteArgs> for CreateOnboardingKey {
  #[instrument(
    "CreateOnboardingKey",
    skip_all,
    fields(
      operator = %client,
      onboarding_key = self.name,
      enabled = self.enabled,
      expires = self.expires,
      groups = ?self.groups,
      cidr_whitelist = ?self.cidr_whitelist,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;

    let private_key = if let Some(private_key) = self.private_key
      && !private_key.trim().is_empty()
    {
      private_key
    } else {
      format!("O_{}_O", random_string(28))
    };

    let public_key = EncodedKeyPair::from_private_key(
      mogh_pki::PkiKind::OneWay,
      &private_key,
    )?
    .public
    .into_inner();

    let expires = if self.expires == 0 {
      None
    } else {
      Some(
        i64::try_from(self.expires)
          .ok()
          .and_then(|millis| {
            Iso8601Timestamp::from_timestamp(millis / 1_000, 0)
          })
          // A millisecond value outside chrono's range would wrap
          // negative and land as "never expires". Refuse it instead.
          .context(
            "Invalid 'expires': not a representable unix \
            millisecond timestamp",
          )
          .status_code(StatusCode::BAD_REQUEST)?,
      )
    };

    let created = query::onboarding_key::create_onboarding_key(
      CreateOnboardingKeyQuery {
        name: self.name,
        enabled: self.enabled,
        groups: self.groups,
        public_key,
        expires_at: expires,
        cidr_whitelist: normalize_cidr_whitelist(
          self.cidr_whitelist.unwrap_or_default(),
        )?,
      },
    )
    .await?;

    Ok(CreateOnboardingKeyResponse {
      private_key,
      created,
    })
  }
}

//

impl Resolve<WriteArgs> for UpdateOnboardingKey {
  #[instrument(
    "UpdateOnboardingKey",
    skip_all,
    fields(
      operator = %client,
      onboarding_key = self.id.0,
      name = self.name,
      enabled = self.enabled,
      groups = ?self.groups,
      cidr_whitelist = ?self.cidr_whitelist,
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    if let Some(cidr_whitelist) = self.cidr_whitelist.take() {
      self.cidr_whitelist =
        Some(normalize_cidr_whitelist(cidr_whitelist)?);
    }
    query::onboarding_key::update_onboarding_key(self).await
  }
}

//

impl Resolve<WriteArgs> for DeleteOnboardingKey {
  #[instrument(
    "DeleteOnboardingKey",
    skip_all,
    fields(
      operator = %client,
      onboarding_key = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    query::onboarding_key::delete_onboarding_key(self.id.0).await
  }
}

impl Resolve<WriteArgs> for BatchDeleteOnboardingKeys {
  #[instrument(
    "BatchDeleteOnboardingKeys",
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
    client.admin_only()?;
    query::onboarding_key::batch_delete_onboarding_keys(self.ids)
      .await
  }
}
