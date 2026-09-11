use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::write::CicadaWriteRequest,
  entities::{
    U64,
    environment::EnvironmentId,
    secret_mapping::{
      SecretMappingId, SecretMappingMode, SecretMappingRecord,
    },
    secret_provider::SecretProviderId,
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
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn create_secret_mapping() {}

/// Create a secret mapping: one resolution rule on a secret
/// provider — which remote location (mode + path) serves the
/// environment. The mapping is verified against the remote store
/// before it is created. Admin only.
/// Response: [CreateSecretMappingResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(CreateSecretMappingResponse)]
#[error(mogh_error::Error)]
pub struct CreateSecretMapping {
  /// The name of the secret mapping.
  /// Must be unique within its environment.
  pub name: String,
  /// The environment this mapping serves.
  pub environment: EnvironmentId,
  /// The secret provider the mapping resolves through.
  pub provider: SecretProviderId,
  /// The mapping's place in the environment's fallback chain:
  /// local secrets first, then mappings by ascending position
  /// (creation order breaks ties), first match wins. Default: `0`.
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
  /// For Bitwarden providers, the vault item holding the map (Map
  /// mode, required: its exact name, or `id:<uuid>`), or the
  /// folder / collection names are looked up in as item names
  /// (Path mode: its exact full name, prefixed `folder:` /
  /// `collection:` when both exist; empty for the whole vault).
  pub path: Option<String>,
  /// Path mode, Vault providers (optional): the key within each
  /// fetched KV secret holding the value. Default: `value`.
  /// Bitwarden providers (optional): in Map mode the map source,
  /// `fields` (the item's custom fields, default) or `notes` (the
  /// item's notes as a JSON object or `KEY=VALUE` lines); in Path
  /// mode the item attribute holding the value, `password`
  /// (default), `username`, `totp`, `notes`, `uri` or
  /// `field:<custom field name>`. Not used by Barbican providers.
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
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_secret_mapping() {}

/// Update a secret mapping. Fields left null are unchanged.
/// Updating drops the mapping's cached values. Admin only.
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
  /// The name of the secret mapping
  #[serde(skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  /// Move the mapping into another environment.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub environment: Option<EnvironmentId>,
  /// Move the mapping onto another secret provider.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub provider: Option<SecretProviderId>,
  /// Update the mapping's place in the environment's fallback
  /// chain.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub position: Option<U64>,
  /// Update how variable names map onto the remote store.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub mode: Option<SecretMappingMode>,
  /// Update the remote location names resolve under.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub path: Option<String>,
  /// Vault (Path mode) / Bitwarden providers. Update the key
  /// within each fetched KV secret holding the value, or the
  /// Bitwarden map source / item attribute. An empty string clears
  /// it (back to the default).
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
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn test_secret_mapping() {}

/// Test a secret mapping against its provider's remote store,
/// bypassing the cache. Map mode fetches the map and returns the
/// names it holds; Path mode verifies authentication (and, on
/// Bitwarden, that the folder / collection exists, returning its
/// item names). Admin only.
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
  /// Path mode: the item names in the folder / collection for
  /// Bitwarden providers; empty for the other kinds (only
  /// authentication is verified).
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
    (status = 404, description = "Secret mapping not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn delete_secret_mapping() {}

/// Delete a secret mapping (its environment falls back to the
/// remaining chain). Mappings are configuration and delete
/// directly, without an archive stop. Admin only.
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
    (status = 200, description = "The deleted secret mappings", body = BatchDeleteSecretMappingsResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_delete_secret_mappings() {}

/// Batch delete secret mappings. Admin only.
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
