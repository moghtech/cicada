use cicada_client::api::write::{
  BatchDeleteRecoveryKeys, CreateRecoveryKey,
  CreateRecoveryKeyResponse, DeleteRecoveryKey, RecoverDevice,
};
use cicada_client::entities::capability::Capability;
use mogh_auth_server::rand::random_string;
use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};
use mogh_pki::EncodedKeyPair;
use mogh_resolver::Resolve;

use crate::{
  api::write::{WriteArgs, in_request_order},
  auth::{
    middleware::Client,
    trusted_issuer::{
      ensure_recovery_minted_since, ensure_review_device_admin,
    },
  },
  db::{
    query::{self, recovery_key::CreateRecoveryKeyQuery},
    sql::{expires_at_from_millis, id_uuid},
  },
  permission::{Access, ensure_may_assign_groups},
  ws::registry,
};

impl Resolve<WriteArgs> for CreateRecoveryKey {
  #[instrument(
    "CreateRecoveryKey",
    skip_all,
    fields(
      operator = %client,
      device = super::span::id(&self.device),
      expires = self.expires,
    )
  )]
  async fn resolve(
    self,
    args @ WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::DeviceCredential)?;
    client.can_mint_credentials()?;
    // A credential outliving the session: from a session, a recent
    // login (D16).
    args.require_recent_login()?;
    // 404 on an unknown device, before a key is minted for it.
    let device = query::device::get_device(&self.device.0).await?;
    access.ensure_reaches_target(
      Capability::DeviceCredential,
      &device.groups,
    )?;
    // A review device vouches for every rule of its issuer: a key
    // recovering it is an admin's to mint.
    ensure_review_device_admin(
      client,
      &device.id.0,
      "mint a recovery key for it",
    )
    .await?;
    // Whoever holds the key recovers the device, and everything its
    // groups grant it: they grant nothing the caller does not hold
    // (the subset rule, as at create).
    ensure_may_assign_groups(&access, &device.groups, false).await?;
    let private_key = format!("R_{}_R", random_string(28));
    // Enrolled from its creation: Periphery and cicada_loader sign
    // the recovery with both keys.
    let (public_key, post_quantum) =
      super::onboarding_key::enrolled_public_key(
        &EncodedKeyPair::from_private_key(
          mogh_pki::PkiKind::Signature,
          &private_key,
        )?,
      )?;
    let expires_at = expires_at_from_millis(self.expires)?;
    let created = query::recovery_key::create_recovery_key(
      CreateRecoveryKeyQuery {
        device_id: id_uuid(&device.id)?,
        public_key,
        post_quantum,
        expires_at,
      },
    )
    .await?;
    Ok(CreateRecoveryKeyResponse {
      private_key,
      created,
    })
  }
}

impl Resolve<WriteArgs> for DeleteRecoveryKey {
  #[instrument(
    "DeleteRecoveryKey",
    skip_all,
    fields(operator = %client, recovery_key = super::span::id(&self.id))
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::DeviceCredential)?;
    // A key of a device outside the caller's reach is refused (403),
    // as the delete of the device is: a 404 would read as "already
    // gone" while the key still recovers the device.
    query::recovery_key::delete_recovery_key_checked(
      &self.id,
      |groups| {
        access
          .ensure_reaches_target(Capability::DeviceCredential, groups)
      },
    )
    .await
  }
}

impl Resolve<WriteArgs> for BatchDeleteRecoveryKeys {
  #[instrument(
    "BatchDeleteRecoveryKeys",
    skip_all,
    fields(operator = %client, recovery_keys = super::span::debug(&self.ids))
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::DeviceCredential)?;
    let mut deleted =
      query::recovery_key::batch_delete_recovery_keys(
        &self.ids,
        access.group_entries(Capability::DeviceCredential),
      )
      .await?;
    in_request_order(&mut deleted, &self.ids, |key| &key.id);
    Ok(deleted)
  }
}

impl Resolve<WriteArgs> for RecoverDevice {
  #[instrument(
    "RecoverDevice",
    skip_all,
    fields(operator = %client)
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let Client::RecoveryKey(key, _) = client else {
      return Err(
        anyhow!(
          "This method is only for recovery key clients (admins set \
          a device's public keys with UpdateDevice)"
        )
        .status_code(StatusCode::FORBIDDEN),
      );
    };
    // A review device takes a recovery key an admin minted, which
    // is one minted since the device became one.
    ensure_recovery_minted_since(&key.device, key.created_at).await?;
    let device = query::device::recover_device(
      id_uuid(&key.id)?,
      &self.public_key,
    )
    .await?;
    // Every session was opened with a key that is gone now.
    registry::kick(&device.id.0, "device recovered");
    Ok(device)
  }
}
