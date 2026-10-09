use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::write::CicadaWriteRequest,
  entities::api_key::{ApiKeyId, ApiKeyRecord},
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdateApiKey",
  description = "Update an api key",
  request_body(content = UpdateApiKey),
  responses(
    (status = 200, description = "The updated api key", body = UpdateApiKeyResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_api_key() {}

/// Update an api key. Response: [UpdateApiKeyResponse].
///
/// The caller must own the api key, or be an admin. A non-admin
/// updating another user's key is refused (403 Forbidden). A
/// super admin's key is a super admin's to update (it can manage
/// login providers and trusted issuers): another admin may only
/// disable it (`enabled: false` alone) or delete it, 403 otherwise.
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
#[response(UpdateApiKeyResponse)]
#[error(mogh_error::Error)]
pub struct UpdateApiKey {
  /// The api_key ID
  pub id: ApiKeyId,
  /// Rename the api key. Validated like the name the auth api's
  /// `CreateApiKey` takes: not empty, at most 200 characters, and
  /// unique among the owner's api keys (400 / 409 otherwise).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  /// Whether the api key is enabled / can onboard.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub enabled: Option<bool>,
  /// Source ip whitelist: CIDR ranges (`10.0.0.0/8`) or bare ips
  /// from which requests using this key are accepted, on top of
  /// the owning user's whitelist. Empty means all ips allowed.
  /// Invalid entries are refused (400 Bad Request).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub cidr_whitelist: Option<Vec<String>>,
}

/// Response for [UpdateApiKey].
#[typeshare]
pub type UpdateApiKeyResponse = ApiKeyRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/BatchDeleteApiKeys",
  description = "Batch delete api keys",
  request_body(content = BatchDeleteApiKeys),
  responses(
    (status = 200, description = "The deleted api keys", body = [ApiKeyRecord]),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_delete_api_keys() {}

/// Batch delete api keys. Response: [BatchDeleteApiKeysResponse].
///
/// Api keys are deleted by their owner or by an admin (a super
/// admin's included: removal never grants anything). Ids the
/// caller may not manage are dropped from the batch rather than
/// failing it, so the response holds only the keys deleted.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchDeleteApiKeysResponse)]
#[error(mogh_error::Error)]
pub struct BatchDeleteApiKeys {
  /// The api key IDs
  pub ids: Vec<ApiKeyId>,
}

/// Response for [BatchDeleteApiKeys].
#[typeshare]
pub type BatchDeleteApiKeysResponse = Vec<ApiKeyRecord>;
