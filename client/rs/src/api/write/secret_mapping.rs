use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::write::CicadaWriteRequest,
  entities::{
    U64,
    environment::EnvironmentId,
    provider::ProviderId,
    secret_mapping::{
      SecretMappingId, SecretMappingMode, SecretMappingRecord,
    },
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/CreateSecretMapping",
  description = "Create a new secret mapping",
  request_body(content = CreateSecretMapping),
  responses(
    (status = 200, description = "The created secret mapping", body = CreateSecretMappingResponse),
    (status = 400, description = "An invalid name, position, path or field, or a location the remote store refuses", body = mogh_error::Serror),
    (status = 403, description = "Needs mapping:create on the environment, and provider:attach on the provider", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn create_secret_mapping() {}

/// Create a secret mapping: one resolution rule on a secret
/// provider — which remote location (mode + path) serves the
/// environment. The mapping is verified against the remote store
/// before it is created. Needs `mapping:create` on the environment,
/// and `provider:attach` on the provider.
/// Response: [CreateSecretMappingResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(CreateSecretMappingResponse)]
#[error(mogh_error::Error)]
pub struct CreateSecretMapping {
  /// The name of the secret mapping.
  /// Must be unique within its environment. Trimmed; empty or
  /// longer than 255 bytes is refused (400).
  pub name: String,
  /// The environment this mapping serves.
  pub environment: EnvironmentId,
  /// The provider the mapping resolves through, one serving secrets.
  pub provider: ProviderId,
  /// The mapping's place in the environment's fallback chain:
  /// local secrets first, then mappings by ascending position
  /// (creation order breaks ties), first match wins. Default: `0`.
  /// At most `9223372036854775807` (the largest signed 64 bit
  /// integer), else 400.
  pub position: Option<U64>,
  /// How variable names map onto the remote store.
  /// Default: `Map`.
  pub mode: Option<SecretMappingMode>,
  /// For Vault providers (required), the KV v2 location:
  /// `mount/sub/path` (Map mode requires the full location of
  /// the map secret, Path mode may pass just the mount).
  /// For Barbican providers, the name of the secret holding the
  /// map (Map mode, required), or the prefix prepended to each
  /// name (Path mode, may be empty).
  pub path: Option<String>,
  /// Path mode, Vault providers only (optional). The key within
  /// each fetched KV secret holding the value. Default: `value`.
  pub field: Option<String>,
}

/// Response for [CreateSecretMapping].
#[typeshare]
pub type CreateSecretMappingResponse = SecretMappingRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdateSecretMapping",
  description = "Update a secret mapping",
  request_body(content = UpdateSecretMapping),
  responses(
    (status = 200, description = "The updated secret mapping", body = UpdateSecretMappingResponse),
    (status = 400, description = "An invalid name, position, path or field, or a location the remote store refuses", body = mogh_error::Serror),
    (status = 403, description = "Needs mapping:update on the environment (a move: mapping:move there and mapping:create on the new one; a change of provider, mode, path, field or environment: provider:attach on the provider)", body = mogh_error::Serror),
    (status = 409, description = "A mapping of the name exists in the environment, or the mapping moved (for a change of what it fetches: changed its provider, mode, path or field) while the update ran: nothing changed, retry", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_secret_mapping() {}

/// Update a secret mapping. Fields left null are unchanged.
/// Changing the provider, mode or path verifies the result against
/// the remote store before it is stored, exactly as
/// [CreateSecretMapping] does (a failure is a 400 and changes
/// nothing); the other fields, and those three left null or sent
/// with their current value, never reach the remote. Updating drops
/// the mapping's cached values. The fields need `mapping:update` on
/// the mapping's environment. A move to another environment needs
/// `mapping:move` on it instead, and `mapping:create` on the new
/// one. The request needs one of its parts' capabilities (403
/// otherwise); an environment sent unchanged needs nothing more.
/// Changing what the mapping fetches or
/// where it serves it (its provider, mode, path, field or
/// environment) references the provider anew, which needs
/// `provider:attach` on it (the new one, for a new provider).
/// The update applies only while the mapping is as checked: moved
/// to another environment meanwhile (or, for such a change, given
/// another provider, mode, path or field), it is a 409 and changes
/// nothing; read it again and retry.
/// Response: [UpdateSecretMappingResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateSecretMappingResponse)]
#[error(mogh_error::Error)]
pub struct UpdateSecretMapping {
  /// The secret mapping ID
  pub id: SecretMappingId,
  /// Rename the secret mapping. Trimmed; empty or longer than 255
  /// bytes is refused (400).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  /// Move the mapping into another environment, by id or path
  /// (`app/prod`). The mapping stores its id. Needs `mapping:move`
  /// on the current environment and `mapping:create` on the new
  /// one.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub environment: Option<EnvironmentId>,
  /// Move the mapping onto another provider serving secrets.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub provider: Option<ProviderId>,
  /// Update the mapping's place in the environment's fallback
  /// chain. At most `9223372036854775807` (the largest signed 64
  /// bit integer), else 400.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub position: Option<U64>,
  /// Update how variable names map onto the remote store.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub mode: Option<SecretMappingMode>,
  /// Update the remote location names resolve under.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub path: Option<String>,
  /// Path mode, Vault providers only. Update the key within each
  /// fetched KV secret holding the value. An empty string clears
  /// it (back to the `value` default).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub field: Option<String>,
}

/// Response for [UpdateSecretMapping].
#[typeshare]
pub type UpdateSecretMappingResponse = SecretMappingRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/TestSecretMapping",
  description = "Test a secret mapping against its remote store",
  request_body(content = TestSecretMapping),
  responses(
    (status = 200, description = "The test result", body = TestSecretMappingResponse),
    (status = 400, description = "The verification failed: the remote refused, or could not be reached", body = mogh_error::Serror),
    (status = 403, description = "Needs mapping:update on the environment and provider:attach on the provider", body = mogh_error::Serror),
    (status = 409, description = "The stored credential rests under an encryption key awaiting initialization", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn test_secret_mapping() {}

/// Test a secret mapping against its provider's remote store,
/// bypassing the cache. Map mode fetches the map and returns the
/// names it holds; Path mode verifies authentication. A failed
/// verification is a 400 (the remote refused, or could not be
/// reached), a provider credential under an encryption key
/// awaiting initialization a 409. Needs `mapping:update` on the
/// mapping's environment, and `provider:attach` on its provider:
/// the test answers the names the provider serves.
/// Response: [TestSecretMappingResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(TestSecretMappingResponse)]
#[error(mogh_error::Error)]
pub struct TestSecretMapping {
  /// The secret mapping ID
  pub id: SecretMappingId,
}

/// Response for [TestSecretMapping].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TestSecretMappingResponse {
  /// Map mode: the names held by the remote map.
  /// Path mode: empty (only authentication is verified).
  pub names: Vec<String>,
}

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/DeleteSecretMapping",
  description = "Delete a secret mapping",
  request_body(content = DeleteSecretMapping),
  responses(
    (status = 200, description = "The deleted secret mapping", body = DeleteSecretMappingResponse),
    (status = 403, description = "Needs mapping:delete on the environment", body = mogh_error::Serror),
    (status = 404, description = "Secret mapping not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn delete_secret_mapping() {}

/// Delete a secret mapping (its environment falls back to the
/// remaining chain). Mappings are configuration and delete
/// directly, without an archive stop. Needs `mapping:delete` on the
/// mapping's environment.
/// Response: [DeleteSecretMappingResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(DeleteSecretMappingResponse)]
#[error(mogh_error::Error)]
pub struct DeleteSecretMapping {
  /// The secret mapping id
  pub id: SecretMappingId,
}

/// Response for [DeleteSecretMapping].
#[typeshare]
pub type DeleteSecretMappingResponse = SecretMappingRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/BatchDeleteSecretMappings",
  description = "Batch delete many secret mappings.",
  request_body(content = BatchDeleteSecretMappings),
  responses(
    (status = 200, description = "The deleted secret mappings", body = [SecretMappingRecord]),
    (status = 403, description = "Needs mapping:delete", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_delete_secret_mappings() {}

/// Batch delete secret mappings. Needs `mapping:delete`: the
/// mappings of environments it is not held on are left out.
/// Response: [BatchDeleteSecretMappingsResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchDeleteSecretMappingsResponse)]
#[error(mogh_error::Error)]
pub struct BatchDeleteSecretMappings {
  /// The secret mapping IDs
  pub ids: Vec<SecretMappingId>,
}

/// Response for [BatchDeleteSecretMappings].
#[typeshare]
pub type BatchDeleteSecretMappingsResponse = Vec<SecretMappingRecord>;
