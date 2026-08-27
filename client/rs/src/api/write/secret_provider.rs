use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::write::CicadaWriteRequest,
  entities::{
    U64,
    secret_provider::{
      SecretProviderId, SecretProviderKind, SecretProviderMode,
      SecretProviderRecord,
    },
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/CreateSecretProvider",
  description = "Create a new secret provider",
  request_body(content = CreateSecretProvider),
  responses(
    (status = 200, description = "The created secret provider", body = CreateSecretProviderResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn create_secret_provider() {}

/// Create a secret provider. The provider config / credentials
/// are verified against the remote store before the provider is
/// created. Admin only. Response: [CreateSecretProviderResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(CreateSecretProviderResponse)]
#[error(mogh_error::Error)]
pub struct CreateSecretProvider {
  /// The name of the secret provider
  pub name: String,
  /// The kind of secret provider
  pub kind: SecretProviderKind,
  /// How variable names map onto the remote store.
  /// Default: `Map`.
  pub mode: Option<SecretProviderMode>,
  /// The secret environments this provider serves. An environment
  /// can be claimed by at most one active provider.
  #[serde(default)]
  pub environments: Vec<String>,
  /// For Vault kind (required), the server address,
  /// eg. `https://vault.example.com:8200`.
  /// For Barbican kind (required), the Key Manager endpoint,
  /// eg. `https://keymanager.example.com:9311`.
  pub endpoint: String,
  /// Barbican kind only (required). The Keystone identity endpoint
  /// used to authenticate, eg. `https://keystone.example.com:5000`.
  pub auth_endpoint: Option<String>,
  /// For Vault kind (optional), the AppRole role id — the
  /// provider then logs in through `auth/approle/login` and
  /// `token_path` holds the secret id.
  /// For Barbican kind (required), the Keystone application
  /// credential id (UUID).
  pub credential_id: Option<String>,
  /// For Vault kind (required), path to a file on the Core host
  /// containing the Vault token — or the AppRole secret id when
  /// `credential_id` is set.
  /// For Barbican kind (required), path to a file on the Core
  /// host containing the application credential secret.
  pub token_path: String,
  /// For Vault kind, the KV v2 location: `mount/sub/path`
  /// (Map mode requires the full location of the map secret,
  /// Path mode may pass just the mount).
  /// For Barbican kind, the name of the secret holding the map
  /// (Map mode, required), or the prefix prepended to each name
  /// (Path mode, may be empty).
  pub path: Option<String>,
  /// Path mode, Vault kind only (optional). The key within each
  /// fetched KV secret holding the value. Default: `value`.
  pub field: Option<String>,
  /// How long fetched values are served from the Core memory
  /// cache before being fetched again, in seconds.
  /// Default: `120`.
  pub cache_ttl_secs: Option<U64>,
}

/// Response for [CreateSecretProvider].
#[typeshare]
pub type CreateSecretProviderResponse = SecretProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdateSecretProvider",
  description = "Update a secret provider",
  request_body(content = UpdateSecretProvider),
  responses(
    (status = 200, description = "The updated secret provider", body = UpdateSecretProviderResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_secret_provider() {}

/// Update a secret provider. Fields left null are unchanged.
/// Updating drops the provider's cached values. Admin only.
/// Response: [UpdateSecretProviderResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateSecretProviderResponse)]
#[error(mogh_error::Error)]
pub struct UpdateSecretProvider {
  /// The secret provider ID
  pub id: SecretProviderId,
  /// The name of the secret provider
  #[serde(skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  /// Update how variable names map onto the remote store.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub mode: Option<SecretProviderMode>,
  /// Replace the secret environments this provider serves.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub environments: Option<Vec<String>>,
  /// Update the remote store endpoint.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub endpoint: Option<String>,
  /// Barbican kind only. Update the Keystone identity endpoint.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub auth_endpoint: Option<String>,
  /// Update the Vault AppRole role id / Keystone application
  /// credential id.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub credential_id: Option<String>,
  /// Update the path to the credential file on the Core host.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub token_path: Option<String>,
  /// Update the remote location names resolve under.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub path: Option<String>,
  /// Path mode, Vault kind only. Update the key within each
  /// fetched KV secret holding the value.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub field: Option<String>,
  /// Update how long fetched values are served from the Core
  /// memory cache, in seconds.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub cache_ttl_secs: Option<U64>,
}

/// Response for [UpdateSecretProvider].
#[typeshare]
pub type UpdateSecretProviderResponse = SecretProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/TestSecretProvider",
  description = "Test a secret provider against its remote store",
  request_body(content = TestSecretProvider),
  responses(
    (status = 200, description = "The test result", body = TestSecretProviderResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn test_secret_provider() {}

/// Test a secret provider against its remote store, bypassing the
/// cache. Map mode fetches the map and returns the names it holds;
/// Path mode verifies authentication. Admin only.
/// Response: [TestSecretProviderResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(TestSecretProviderResponse)]
#[error(mogh_error::Error)]
pub struct TestSecretProvider {
  /// The secret provider ID
  pub id: SecretProviderId,
}

/// Response for [TestSecretProvider].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TestSecretProviderResponse {
  /// Map mode: the names held by the remote map.
  /// Path mode: empty (only authentication is verified).
  pub names: Vec<String>,
}

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/DeleteSecretProvider",
  description = "Delete a secret provider",
  request_body(content = DeleteSecretProvider),
  responses(
    (status = 200, description = "The deleted secret provider", body = DeleteSecretProviderResponse),
    (status = 404, description = "Secret provider not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn delete_secret_provider() {}

/// Delete a secret provider. Response: [DeleteSecretProviderResponse].
///
/// An active secret provider is moved to the archive, releasing
/// its environment claims, from which it can be restored
/// ([RestoreSecretProvider]) or deleted again. Deleting an already
/// archived provider removes it permanently. Admin only.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(DeleteSecretProviderResponse)]
#[error(mogh_error::Error)]
pub struct DeleteSecretProvider {
  /// The secret provider id
  pub id: SecretProviderId,
}

/// Response for [DeleteSecretProvider].
#[typeshare]
pub type DeleteSecretProviderResponse = SecretProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/BatchDeleteSecretProviders",
  description = "Batch delete many secret providers.",
  request_body(content = BatchDeleteSecretProviders),
  responses(
    (status = 200, description = "The deleted secret providers", body = BatchDeleteSecretProvidersResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_delete_secret_providers() {}

/// Batch delete secret providers, with the same
/// archive-before-delete semantics as [DeleteSecretProvider]
/// applied to each provider. Admin only.
/// Response: [BatchDeleteSecretProvidersResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchDeleteSecretProvidersResponse)]
#[error(mogh_error::Error)]
pub struct BatchDeleteSecretProviders {
  /// The secret provider IDs
  pub ids: Vec<SecretProviderId>,
}

/// Response for [BatchDeleteSecretProviders].
#[typeshare]
pub type BatchDeleteSecretProvidersResponse =
  Vec<SecretProviderRecord>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/RestoreSecretProvider",
  description = "Restore an archived secret provider",
  request_body(content = RestoreSecretProvider),
  responses(
    (status = 200, description = "The restored secret provider", body = RestoreSecretProviderResponse),
    (status = 404, description = "Secret provider not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn restore_secret_provider() {}

/// Restore an archived secret provider, re-claiming its
/// environments. The restore fails if another provider claimed
/// any of them in the meantime — edit that provider's
/// environments first. If an active provider took the name, the
/// restored provider is renamed with a ` (restored)` suffix.
/// Admin only. Response: [RestoreSecretProviderResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(RestoreSecretProviderResponse)]
#[error(mogh_error::Error)]
pub struct RestoreSecretProvider {
  /// The secret provider id
  pub id: SecretProviderId,
}

/// Response for [RestoreSecretProvider].
#[typeshare]
pub type RestoreSecretProviderResponse = SecretProviderRecord;
