use cicada_client::api::write::*;
use mogh_resolver::Resolve;

use crate::{api::write::WriteArgs, db::query};

impl Resolve<WriteArgs> for RotateTrustedIssuerEnvelopeKey {
  #[instrument(
    "RotateTrustedIssuerEnvelopeKey",
    skip_all,
    fields(
      operator = %client,
      trusted_issuer = super::span::id(&self.id),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    // A fresh data key under the same key (issuers without a
    // reviewer credential no-op).
    let stored =
      query::trusted_issuer::get_stored_trusted_issuer(&self.id.0)
        .await?;
    crate::encryption::move_provider_credential(stored, None).await?;
    crate::auth::trusted_issuer::invalidate_cache();
    query::trusted_issuer::get_trusted_issuer_record(&self.id.0).await
  }
}
