use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::write::CicadaWriteRequest,
  entities::login_provider::{LoginProviderId, LoginProviderRecord},
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/RotateLoginProviderEnvelopeKey",
  description = "Rotate the envelope key of a login provider's client secret",
  request_body(content = RotateLoginProviderEnvelopeKey),
  responses(
    (status = 200, description = "The updated login provider", body = RotateLoginProviderEnvelopeKeyResponse),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 409, description = "A fresh client secret was stored in between: read it again and retry", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn rotate_login_provider_envelope_key() {}

/// Re-encrypt a login provider's stored client secret with a
/// freshly generated envelope key, under the key it rests on. No-op
/// for providers without a client secret. Admin only. (Which
/// key a secret rests under is not a per-provider choice: every
/// client secret follows the app key, see
/// [UpdateEncryptionKey](crate::api::write::UpdateEncryptionKey).)
///
/// Compare-and-swap on the secret it read: an update of the
/// provider storing a fresh client secret in between makes this
/// fail with 409 rather than reverting it.
/// Just retry in this case.
/// Response: [RotateLoginProviderEnvelopeKeyResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(RotateLoginProviderEnvelopeKeyResponse)]
#[error(mogh_error::Error)]
pub struct RotateLoginProviderEnvelopeKey {
  /// The login provider ID
  pub id: LoginProviderId,
}

/// Response for [RotateLoginProviderEnvelopeKey].
#[typeshare]
pub type RotateLoginProviderEnvelopeKeyResponse = LoginProviderRecord;
