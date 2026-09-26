use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::write::CicadaWriteRequest,
  entities::{
    environment::EnvironmentId,
    secret::{SecretEntity, SecretId},
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/CreateSecret",
  description = "Create a new secret",
  request_body(content = CreateSecret),
  responses(
    (status = 200, description = "The created secret", body = CreateSecretResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn create_secret() {}

/// Create secret. Response: [CreateSecretResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(CreateSecretResponse)]
#[error(mogh_error::Error)]
pub struct CreateSecret {
  /// The name of the secret. It must survive env file syntax.
  /// So not empty, no `=` or line breaks, and not starting with `#` or
  /// `export ` (400). No `:` either: it separates the name from the
  /// missing value behaviour in interpolation references
  /// (`[[NAME:-default]]`), so such a secret could never be
  /// interpolated (400). At most 1024 bytes (400).
  pub name: String,
  /// The environment the secret belongs to, by id (the
  /// environment name is not accepted here). A secret name must
  /// be unique within an environment.
  pub environment: EnvironmentId,
  /// An optional description for the secret
  #[serde(default)]
  pub description: String,
  /// The secret data.
  pub data: Option<String>,
  /// Save the checkpoint with this name.
  pub checkpoint_name: Option<String>,
  /// Save the checkpoint with this description
  pub checkpoint_description: Option<String>,
}

/// Response for [CreateSecret].
#[typeshare]
pub type CreateSecretResponse = SecretEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdateSecret",
  description = "Update a secret",
  request_body(content = UpdateSecret),
  responses(
    (status = 200, description = "The updated secret", body = UpdateSecretResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_secret() {}

/// Update a secret. Response: [UpdateSecretResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateSecretResponse)]
#[error(mogh_error::Error)]
pub struct UpdateSecret {
  /// The secret id
  pub id: SecretId,
  /// The name of the secret. Trimmed, and it must survive env
  /// file syntax: not empty, no `=` or line breaks, and not
  /// starting with `#` or `export ` (400). No `:` either: it
  /// separates the name from the missing value behaviour in
  /// interpolation references (`[[NAME:-default]]`) (400). At
  /// most 1024 bytes (400).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  /// Move the secret into this environment, by id (the
  /// environment name is not accepted here).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub environment: Option<EnvironmentId>,
  /// A description for the secret
  #[serde(skip_serializing_if = "Option::is_none")]
  pub description: Option<String>,
}

/// Response for [UpdateSecret].
#[typeshare]
pub type UpdateSecretResponse = SecretEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdateSecretData",
  description = "Update a secret's data",
  request_body(content = UpdateSecretData),
  responses(
    (status = 200, description = "The updated secret", body = UpdateSecretDataResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_secret_data() {}

/// Update a secret's encrypted data. Response: [UpdateSecretDataResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateSecretDataResponse)]
#[error(mogh_error::Error)]
pub struct UpdateSecretData {
  /// The secret id
  pub id: SecretId,
  /// The secret data
  pub data: String,
  /// Save the checkpoint with this name.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub checkpoint_name: Option<String>,
  /// Save the checkpoint with this description
  #[serde(skip_serializing_if = "Option::is_none")]
  pub checkpoint_description: Option<String>,
}

/// Response for [UpdateSecretData].
#[typeshare]
pub type UpdateSecretDataResponse = SecretEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdateEnvironmentEnvFile",
  description = "Batch edit an environment's local secrets using .env file syntax",
  request_body(content = UpdateEnvironmentEnvFile),
  responses(
    (status = 200, description = "The applied changes", body = UpdateEnvironmentEnvFileResponse),
    (status = 400, description = "Invalid env file", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_environment_env_file() {}

/// Batch edit an environment's local secrets using `.env` file
/// syntax. Response: [UpdateEnvironmentEnvFileResponse].
///
/// Each `NAME=value` line is one secret; `#` comment lines directly
/// above it are its description (one comment line per description
/// line, reset by blank lines). Secrets new to the environment are
/// created, held to the [CreateSecret] name rule (400), existing
/// ones only written — and audited — when their value or
/// description actually changed. Secrets missing from the
/// file are left alone unless `delete_unlisted` is set, which
/// deletes them with the usual archive-before-delete semantics.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateEnvironmentEnvFileResponse)]
#[error(mogh_error::Error)]
pub struct UpdateEnvironmentEnvFile {
  /// The environment the env file applies to.
  pub environment: EnvironmentId,
  /// The environment's local secrets in .env syntax.
  pub env_file: String,
  /// Also delete the environment's secrets missing from the file
  /// (archive-before-delete). Default: `false`, unlisted secrets
  /// are left alone.
  #[serde(default)]
  pub delete_unlisted: bool,
}

/// Response for [UpdateEnvironmentEnvFile]: the names of the
/// secrets each part of the edit touched.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpdateEnvironmentEnvFileResponse {
  /// Secrets created by this edit.
  pub created: Vec<String>,
  /// Secrets whose value and/or description changed.
  pub updated: Vec<String>,
  /// Secrets deleted (or archived) via `delete_unlisted`.
  pub deleted: Vec<String>,
  /// Secrets in the file left untouched: nothing changed.
  pub unchanged: Vec<String>,
}

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/RotateSecretEnvelopeKey",
  description = "Rotate a secret's envelope key",
  request_body(content = RotateSecretEnvelopeKey),
  responses(
    (status = 200, description = "The updated secret", body = RotateSecretEnvelopeKeyResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn rotate_secret_envelope_key() {}

/// Rotate a secret's envelope encryption key. Compare-and-swap on
/// the envelope it read: a value write (or re-key) committed in
/// between makes this fail with 409 rather than reverting it; retry.
/// Response: [RotateSecretEnvelopeKeyResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(RotateSecretEnvelopeKeyResponse)]
#[error(mogh_error::Error)]
pub struct RotateSecretEnvelopeKey {
  /// The secret id
  pub id: SecretId,
}

/// Response for [RotateSecretEnvelopeKey].
#[typeshare]
pub type RotateSecretEnvelopeKeyResponse = SecretEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/DeleteSecret",
  description = "Delete a secret",
  request_body(content = DeleteSecret),
  responses(
    (status = 200, description = "The deleted secret", body = SecretEntity),
    (status = 404, description = "Secret not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn delete_secret() {}

/// Delete a secret. Response: [DeleteSecretResponse].
///
/// An active secret is moved to the archive, from which it can be
/// restored ([RestoreSecret]) or deleted again. Deleting an already
/// archived secret removes it permanently.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(DeleteSecretResponse)]
#[error(mogh_error::Error)]
pub struct DeleteSecret {
  /// The secret id
  pub id: SecretId,
}

/// Response for [DeleteSecret].
#[typeshare]
pub type DeleteSecretResponse = SecretEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/BatchDeleteSecrets",
  description = "Batch delete many secrets.",
  request_body(content = BatchDeleteSecrets),
  responses(
    (status = 200, description = "The deleted secrets", body = BatchDeleteSecretsResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_delete_secrets() {}

/// Batch delete secrets, with the same archive-before-delete
/// semantics as [DeleteSecret] applied to each secret.
/// Response: [BatchDeleteSecretsResponse].
///
/// Secrets in environments the client cannot write are filtered
/// out of the batch rather than refusing it (the response only
/// holds what was deleted). An id matching no secret fails the
/// whole request (404), like [DeleteSecret] would.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchDeleteSecretsResponse)]
#[error(mogh_error::Error)]
pub struct BatchDeleteSecrets {
  /// The secret IDs
  pub ids: Vec<SecretId>,
}

/// Response for [BatchDeleteSecrets].
#[typeshare]
pub type BatchDeleteSecretsResponse = Vec<SecretEntity>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/RestoreSecret",
  description = "Restore an archived secret",
  request_body(content = RestoreSecret),
  responses(
    (status = 200, description = "The restored secret", body = RestoreSecretResponse),
    (status = 404, description = "Secret not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn restore_secret() {}

/// Restore an archived secret. Response: [RestoreSecretResponse].
///
/// If an active secret took the name in the environment in the
/// meantime, the restored secret is renamed with a ` (restored)`
/// suffix.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(RestoreSecretResponse)]
#[error(mogh_error::Error)]
pub struct RestoreSecret {
  /// The secret id
  pub id: SecretId,
}

/// Response for [RestoreSecret].
#[typeshare]
pub type RestoreSecretResponse = SecretEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/BatchRestoreSecrets",
  description = "Batch restore many archived secrets.",
  request_body(content = BatchRestoreSecrets),
  responses(
    (status = 200, description = "The restored secrets", body = BatchRestoreSecretsResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_restore_secrets() {}

/// Batch restore archived secrets.
/// Response: [BatchRestoreSecretsResponse].
///
/// Secrets in environments the client cannot write are filtered
/// out of the batch rather than refusing it; an unknown id fails
/// the whole request (404) before anything is restored. Restores
/// then apply per id in order (see [RestoreSecret]), all or
/// nothing: any failure — eg. an id that is not archived — rolls
/// back the whole batch.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchRestoreSecretsResponse)]
#[error(mogh_error::Error)]
pub struct BatchRestoreSecrets {
  /// The secret IDs
  pub ids: Vec<SecretId>,
}

/// Response for [BatchRestoreSecrets].
#[typeshare]
pub type BatchRestoreSecretsResponse = Vec<SecretEntity>;
