use cicada_client::api::write::*;
use mogh_resolver::Resolve;

use crate::api::write::{
  WriteArgs, provider_rules::rotate_credential_envelope,
};

impl Resolve<WriteArgs> for RotateLoginProviderEnvelopeKey {
  #[instrument(
    "RotateLoginProviderEnvelopeKey",
    skip_all,
    fields(
      operator = %client,
      login_provider = super::span::id(&self.id),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    // A fresh data key under the same key (providers without a
    // secret no-op).
    rotate_credential_envelope(&self.id.0).await
  }
}
