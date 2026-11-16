use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::write::CicadaWriteRequest,
  entities::trusted_issuer::{TrustedIssuerId, TrustedIssuerRecord},
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/RotateTrustedIssuerEnvelopeKey",
  description = "Rotate the envelope key of a trusted issuer's reviewer credential",
  request_body(content = RotateTrustedIssuerEnvelopeKey),
  responses(
    (status = 200, description = "The updated trusted issuer", body = RotateTrustedIssuerEnvelopeKeyResponse),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 409, description = "A fresh credential was stored in between: read it again and retry", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn rotate_trusted_issuer_envelope_key() {}

/// Re-encrypt a trusted issuer's stored TokenReview reviewer
/// credential with a freshly generated envelope key, under the key
/// it rests on. No-op for issuers without a reviewer credential.
/// Admin only. (Which key a credential rests under is not a per
/// issuer choice: every reviewer credential follows the app key,
/// see [UpdateEncryptionKey](crate::api::write::UpdateEncryptionKey).)
///
/// Compare-and-swap on the credential it read: an update of the
/// issuer storing a fresh credential in between makes this fail
/// with 409 rather than reverting it. Just retry in this case.
/// Response: [RotateTrustedIssuerEnvelopeKeyResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(RotateTrustedIssuerEnvelopeKeyResponse)]
#[error(mogh_error::Error)]
pub struct RotateTrustedIssuerEnvelopeKey {
  /// The trusted issuer ID (the stored row's, not the auth api's)
  pub id: TrustedIssuerId,
}

/// Response for [RotateTrustedIssuerEnvelopeKey].
#[typeshare]
pub type RotateTrustedIssuerEnvelopeKeyResponse = TrustedIssuerRecord;
