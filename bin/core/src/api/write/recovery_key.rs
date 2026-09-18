use cicada_client::api::write::{
  BatchDeleteRecoveryKeys, CreateRecoveryKey,
  CreateRecoveryKeyResponse, DeleteRecoveryKey, RecoverDevice,
};
use mogh_auth_server::rand::random_string;
use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};
use mogh_pki::EncodedKeyPair;
use mogh_resolver::Resolve;

use crate::{
  api::write::{WriteArgs, expires_at_from_millis},
  auth::middleware::Client,
  db::{
    query::{self, recovery_key::CreateRecoveryKeyQuery},
    sql::id_uuid,
  },
  ws::registry,
};

impl Resolve<WriteArgs> for CreateRecoveryKey {
  #[instrument(
    "CreateRecoveryKey",
    skip_all,
    fields(
      operator = %client,
      device = self.device.0,
      expires = self.expires,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    // 404 on an unknown device, before a key is minted for it.
    let device = query::device::get_device(&self.device.0).await?;
    let private_key = format!("R_{}_R", random_string(28));
    let public_key = EncodedKeyPair::from_private_key(
      mogh_pki::PkiKind::OneWay,
      &private_key,
    )?
    .public
    .into_inner();
    let expires_at = expires_at_from_millis(self.expires)?;
    let created = query::recovery_key::create_recovery_key(
      CreateRecoveryKeyQuery {
        device_id: id_uuid(&device.id)?,
        public_key,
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
    fields(operator = %client, recovery_key = self.id.0)
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    query::recovery_key::delete_recovery_key(&self.id).await
  }
}

impl Resolve<WriteArgs> for BatchDeleteRecoveryKeys {
  #[instrument(
    "BatchDeleteRecoveryKeys",
    skip_all,
    fields(operator = %client, recovery_keys = ?self.ids)
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    query::recovery_key::batch_delete_recovery_keys(&self.ids).await
  }
}

impl Resolve<WriteArgs> for RecoverDevice {
  #[instrument(
    "RecoverDevice",
    skip_all,
    fields(operator = %client, public_key = self.public_key)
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
