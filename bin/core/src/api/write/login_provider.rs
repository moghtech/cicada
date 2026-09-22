use axum::http::StatusCode;
use cicada_client::{
  api::write::*,
  entities::{
    EncryptedData,
    encryption_key::EncryptionKeyId,
    login_provider::{LoginProviderId, LoginProviderRecord},
  },
};
use mogh_error::AddStatusCodeError;
use mogh_error::anyhow::{Context as _, anyhow};
use mogh_resolver::Resolve;

use crate::{
  api::write::WriteArgs,
  auth::middleware::Client,
  db::query,
  encryption::{rotate_encryption_key, rotate_envelope_key},
};

/// Login providers and trusted issuers are managed by super admins
/// only, over the auth api (see `AuthUser::is_admin`): a provider
/// can mint admins, an issuer hands out tokens. Holds the providers'
/// listing, and where a provider's client secret rests, to that bar.
pub(crate) fn super_admin_only(
  client: &Client,
) -> mogh_error::Result<()> {
  client.admin_only()?;
  if client.as_user()?.super_admin {
    Ok(())
  } else {
    Err(
      anyhow!(
        "Only a super admin can manage login providers and trusted issuers"
      )
      .status_code(StatusCode::FORBIDDEN),
    )
  }
}

/// Write a re-wrapped client secret back, compare-and-swap on the
/// envelope it was read from (`expected_key`, the wrapped DEK),
/// like `secret_provider::store_moved_credential`: an update of
/// the provider storing a fresh secret in between is never
/// reverted to the old one.
async fn store_moved_credential(
  id: &LoginProviderId,
  encryption_key: &EncryptionKeyId,
  data: EncryptedData,
  expected_key: &str,
) -> mogh_error::Result<LoginProviderRecord> {
  if !query::login_provider::update_login_provider_credential_if(
    id,
    encryption_key,
    data,
    expected_key,
  )
  .await?
  {
    return Err(
      anyhow!(
        "Login provider client secret changed concurrently, retry"
      )
      .status_code(StatusCode::CONFLICT),
    );
  }
  query::login_provider::get_login_provider(&id.0).await
}

impl Resolve<WriteArgs> for UpdateLoginProviderEncryptionKey {
  #[instrument(
    "UpdateLoginProviderEncryptionKey",
    skip_all,
    fields(
      operator = %client,
      login_provider = self.id.0,
      encryption_key = self.encryption_key.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    super_admin_only(client)?;
    let provider =
      query::login_provider::get_login_provider(&self.id.0).await?;
    let Some(data) =
      query::login_provider::get_login_provider_credential(
        &provider.id,
      )
      .await?
    else {
      // Nothing stored to move: providers without a secret no-op.
      return Ok(provider);
    };
    let encryption_key = provider.encryption_key.as_ref().context(
      "Login provider has a client secret but no encryption key",
    )?;
    // An archived key guards no new data.
    let target = super::credential_encryption_key(
      Some(self.encryption_key),
      None,
    )
    .await?;
    let expected_key = data.key.clone();

    // Re encrypt the envelope key with the new master key.
    let data = rotate_encryption_key(
      &encryption_key.0,
      data,
      &provider.id.0,
      &target.0,
    )
    .await?;

    store_moved_credential(&provider.id, &target, data, &expected_key)
      .await
  }
}

//

impl Resolve<WriteArgs> for RotateLoginProviderEnvelopeKey {
  #[instrument(
    "RotateLoginProviderEnvelopeKey",
    skip_all,
    fields(
      operator = %client,
      login_provider = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    super_admin_only(client)?;
    let provider =
      query::login_provider::get_login_provider(&self.id.0).await?;
    let Some(data) =
      query::login_provider::get_login_provider_credential(
        &provider.id,
      )
      .await?
    else {
      // Nothing stored to rotate: providers without a secret no-op.
      return Ok(provider);
    };
    let encryption_key = provider.encryption_key.as_ref().context(
      "Login provider has a client secret but no encryption key",
    )?;
    let expected_key = data.key.clone();

    // Re encrypt the client secret with a fresh envelope key.
    let data =
      rotate_envelope_key(&encryption_key.0, data, &provider.id.0)
        .await?;

    store_moved_credential(
      &provider.id,
      encryption_key,
      data,
      &expected_key,
    )
    .await
  }
}
