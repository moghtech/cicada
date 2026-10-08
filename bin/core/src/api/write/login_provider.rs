use cicada_client::api::write::*;
use mogh_resolver::Resolve;

use crate::{
  api::write::WriteArgs, db::query,
  encryption::move_provider_credential,
};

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
    client.super_admin_only()?;
    let provider =
      query::login_provider::get_login_provider(&self.id.0).await?;
    // A fresh data key under the same key (providers without a
    // secret no-op).
    move_provider_credential(provider, None).await?;
    query::login_provider::get_login_provider(&self.id.0).await
  }
}
