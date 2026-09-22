use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::write::CicadaWriteRequest,
  entities::{
    encryption_key::EncryptionKeyId,
    login_provider::{LoginProviderId, LoginProviderRecord},
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdateLoginProviderEncryptionKey",
  description = "Move a login provider's client secret to another encryption key",
  request_body(content = UpdateLoginProviderEncryptionKey),
  responses(
    (status = 200, description = "The updated login provider", body = UpdateLoginProviderEncryptionKeyResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_login_provider_encryption_key() {}

/// Move a login provider's stored client secret to another
/// encryption key, by re-encrypting its envelope key with the new
/// master key. No-op for providers without a client secret.
/// Super admin only, like the providers' management over the auth
/// api.
///
/// Compare-and-swap on the secret it read: an update of the
/// provider storing a fresh client secret in between makes this
/// fail with 409 rather than reverting it.
/// Just retry in this case.
/// Response: [UpdateLoginProviderEncryptionKeyResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateLoginProviderEncryptionKeyResponse)]
#[error(mogh_error::Error)]
pub struct UpdateLoginProviderEncryptionKey {
  /// The login provider ID
  pub id: LoginProviderId,
  /// The new encryption key ID
  pub encryption_key: EncryptionKeyId,
}

/// Response for [UpdateLoginProviderEncryptionKey].
#[typeshare]
pub type UpdateLoginProviderEncryptionKeyResponse =
  LoginProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/RotateLoginProviderEnvelopeKey",
  description = "Rotate the envelope key of a login provider's client secret",
  request_body(content = RotateLoginProviderEnvelopeKey),
  responses(
    (status = 200, description = "The updated login provider", body = RotateLoginProviderEnvelopeKeyResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn rotate_login_provider_envelope_key() {}

/// Re-encrypt a login provider's stored client secret with a
/// freshly generated envelope key. No-op for providers without a
/// client secret. Super admin only.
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
