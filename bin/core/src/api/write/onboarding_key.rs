use cicada_client::api::write::{
  BatchDeleteOnboardingKeys, CreateOnboardingKey,
  CreateOnboardingKeyResponse, DeleteOnboardingKey,
  UpdateOnboardingKey,
};
use mogh_auth_server::rand::random_string;
use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::Context as _,
};
use mogh_pki::EncodedKeyPair;
use mogh_resolver::Resolve;

use crate::{
  api::write::WriteArgs,
  auth::{normalize_cidr_whitelist, normalize_opt_cidr_whitelist},
  db::{
    query::{self, onboarding_key::CreateOnboardingKeyQuery},
    sql::expires_at_from_millis,
  },
  names::{normalize_groups, validate_label},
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
    let name = validate_label("onboarding key", &self.name)?;

    let (private_key, chosen) = if let Some(private_key) =
      self.private_key
      && !private_key.trim().is_empty()
    {
      (private_key, true)
    } else {
      (format!("O_{}_O", random_string(28)), false)
    };

    // A chosen key mogh_pki refuses (eg. the all-zero key, whose
    // public key is known to everyone, or an X25519 key from before
    // requests were signed with Ed25519) is the caller's to fix:
    // 400.
    let public_key = EncodedKeyPair::from_private_key(
      mogh_pki::PkiKind::Signature,
      &private_key,
    )
    .context("Invalid onboarding private key")
    .map_err(|e| {
      if chosen {
        e.status_code(StatusCode::BAD_REQUEST)
      } else {
        e.into()
      }
    })?
    .public
    .into_inner();

    let expires = expires_at_from_millis(self.expires)?;

    let created = query::onboarding_key::create_onboarding_key(
      CreateOnboardingKeyQuery {
        name,
        enabled: self.enabled,
        groups: self.groups.map(normalize_groups),
        public_key,
        expires_at: expires,
        cidr_whitelist: normalize_cidr_whitelist(
          self.cidr_whitelist.unwrap_or_default(),
        )?,
        device_key_max_age_secs: query::device::validate_key_max_age(
          self.device_key_max_age_secs,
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
    if let Some(name) = self.name.as_deref() {
      self.name = Some(validate_label("onboarding key", name)?);
    }
    self.groups = self.groups.take().map(normalize_groups);
    self.cidr_whitelist =
      normalize_opt_cidr_whitelist(self.cidr_whitelist.take())?;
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
