use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::write::CicadaWriteRequest,
  entities::signing_key::{SigningKeyId, SigningKeyRecord},
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdateSigningKey",
  description = "Update a signing key",
  request_body(content = UpdateSigningKey),
  responses(
    (status = 200, description = "The updated signing key", body = UpdateSigningKeyResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_signing_key() {}

/// Update a signing key. Response: [UpdateSigningKeyResponse].
///
/// The caller must own the signing key, or be an admin. A
/// non-admin updating another user's key is refused (403
/// Forbidden). A super admin's key is a super admin's to update
/// (it can manage login providers and trusted issuers): another
/// admin may only disable it (`enabled: false` alone) or delete it,
/// 403 otherwise. The public key can't change: create another key.
///
/// Enabling the key again, or letting a network into its whitelist
/// the stored one does not, needs, from a session, a login within
/// `reauthentication_window_seconds` (403 "Reauthentication
/// required" otherwise); an api key, its tokens and a signing key
/// pass, and narrowing never asks.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateSigningKeyResponse)]
#[error(mogh_error::Error)]
pub struct UpdateSigningKey {
  /// The signing key ID
  pub id: SigningKeyId,
  /// Rename the signing key. Validated like the name the auth
  /// api's `CreateSigningKey` takes: not empty, at most 200
  /// characters, and unique among the owner's signing keys (400 /
  /// 409 otherwise).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  /// Whether the signing key is enabled (can authenticate).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub enabled: Option<bool>,
  /// Source ip whitelist: CIDR ranges (`10.0.0.0/8`) or bare ips
  /// from which requests signed with this key are accepted, on top
  /// of the owning user's whitelist. Empty means all ips allowed.
  /// Invalid entries are refused (400 Bad Request).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub cidr_whitelist: Option<Vec<String>>,
}

/// Response for [UpdateSigningKey].
#[typeshare]
pub type UpdateSigningKeyResponse = SigningKeyRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/BatchDeleteSigningKeys",
  description = "Batch delete signing keys",
  request_body(content = BatchDeleteSigningKeys),
  responses(
    (status = 200, description = "The deleted signing keys", body = [SigningKeyRecord]),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_delete_signing_keys() {}

/// Batch delete signing keys. Response:
/// [BatchDeleteSigningKeysResponse].
///
/// Signing keys are deleted by their owner or by an admin (a super
/// admin's included: removal never grants anything). Ids the
/// caller may not manage are dropped from the batch rather than
/// failing it, so the response holds only the keys deleted. The
/// owner can also delete a key by its public key with the auth
/// api's `DeleteSigningKey`.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchDeleteSigningKeysResponse)]
#[error(mogh_error::Error)]
pub struct BatchDeleteSigningKeys {
  /// The signing key IDs
  pub ids: Vec<SigningKeyId>,
}

/// Response for [BatchDeleteSigningKeys].
#[typeshare]
pub type BatchDeleteSigningKeysResponse = Vec<SigningKeyRecord>;
