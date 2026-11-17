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
    (status = 400, description = "An invalid name or retention", body = mogh_error::Serror),
    (status = 403, description = "Needs secret:create on the environment (a checkpoint retention other than 0: checkpoint:delete there too)", body = mogh_error::Serror),
    (status = 409, description = "The encryption key is archived or awaits initialization", body = mogh_error::Serror),
    (status = 503, description = "The encryption key fails to load (its KMS / provider cannot be reached)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn create_secret() {}

/// Create secret. Its value encrypts under the environment's key,
/// which must be usable first, so no secret is left without data:
/// 409 for an archived key or one awaiting initialization, 503 for
/// one failing to load (its KMS / provider cannot be reached),
/// the reason in the message. Response: [CreateSecretResponse].
#[typeshare]
#[derive(Clone, Serialize, Deserialize, Resolve)]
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
  /// Save the create's checkpoint with this name: a named
  /// checkpoint is kept beyond the retention and does not count.
  /// Unset, it is unnamed, and the retention removes it like any
  /// other once newer ones replace it.
  pub checkpoint_name: Option<String>,
  /// Save the checkpoint with this description
  pub checkpoint_description: Option<String>,
  /// How many unnamed checkpoints the secret keeps (see
  /// [crate::entities::secret::SecretEntity::checkpoint_retention]). Unset
  /// inherits the environment's, else Cicada's
  /// `default_checkpoint_retention`. `0` keeps every checkpoint. At most
  /// `100000` (400). A value other than `0` removes checkpoints, so
  /// it also needs `checkpoint:delete` on the environment (403).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub checkpoint_retention: Option<u32>,
}

crate::redact::debug_redacting!(CreateSecret {
  name,
  environment,
  description,
  data: secret,
  checkpoint_name,
  checkpoint_description,
  checkpoint_retention,
});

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
    (status = 400, description = "The secret is archived, or in an archived environment: restore it first", body = mogh_error::Serror),
    (status = 403, description = "Needs secret:update on the environment (a new name: secret:rename; a move: secret:move and secret:read there, secret:create in the new one; a checkpoint retention other than 0, or its clear: checkpoint:delete too)", body = mogh_error::Serror),
    (status = 409, description = "The secret moved to another environment meanwhile: retry", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_secret() {}

/// Update a secret. Response: [UpdateSecretResponse].
///
/// Each part needs its capability on the secret's environment: the
/// description `secret:update`, a new name `secret:rename`, a move
/// `secret:move` (see `environment`). The request needs one of its
/// parts' capabilities (403 otherwise); a name or environment sent
/// unchanged needs nothing more.
///
/// A secret moved to another environment while the update runs
/// makes it fail with 409; retry. An archived secret, or a secret
/// in an archived environment, is a 400: restore it first.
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
  /// environment name is not accepted here). Needs `secret:move`
  /// and `secret:read` on the current environment and
  /// `secret:create` on the new one: the move hands the value to the
  /// new environment's readers.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub environment: Option<EnvironmentId>,
  /// A description for the secret
  #[serde(skip_serializing_if = "Option::is_none")]
  pub description: Option<String>,
  /// Set how many unnamed checkpoints the secret keeps (see
  /// [crate::entities::secret::SecretEntity::checkpoint_retention]). `0`
  /// keeps every checkpoint. At most `100000` (400). A lowered value
  /// removes checkpoints at the next checkpoint of each secret or
  /// file it applies to, not at once. Needs `secret:update`; a
  /// value other than `0` the secret does not hold yet also needs
  /// `checkpoint:delete` on its environment (403), `0` does not.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub checkpoint_retention: Option<u32>,
  /// Clear the own `checkpoint_retention`, back to inheriting
  /// the environment's, else Cicada's
  /// `default_checkpoint_retention`. Cannot be combined with
  /// `checkpoint_retention` (400). Needs `secret:update`, and
  /// `checkpoint:delete` on its environment while the secret holds a
  /// value (403): the inherited one may be lower.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub clear_checkpoint_retention: Option<bool>,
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
    (status = 400, description = "The secret is archived, or in an archived environment: restore it first", body = mogh_error::Serror),
    (status = 403, description = "Needs secret:update on the secret's environment", body = mogh_error::Serror),
    (status = 409, description = "The secret moved to another environment or onto another key meanwhile: retry", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_secret_data() {}

/// Update a secret's encrypted data. Response: [UpdateSecretDataResponse].
///
/// A secret moved to another environment, or rotated onto another
/// encryption key, while the write runs makes it fail with 409;
/// retry. An archived secret, or a secret in an archived
/// environment, is a 400: restore it first.
#[typeshare]
#[derive(Clone, Serialize, Deserialize, Resolve)]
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

crate::redact::debug_redacting!(UpdateSecretData {
  id,
  data: secret,
  checkpoint_name,
  checkpoint_description,
});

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
    (status = 403, description = "Needs the secret writes it makes in the environment", body = mogh_error::Serror),
    (status = 409, description = "The environment's encryption key is archived or awaits initialization", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
    (status = 503, description = "The environment's encryption key fails to load (its KMS / provider cannot be reached)", body = mogh_error::Serror),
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
/// Creates (and value updates of secrets without data yet)
/// encrypt under the environment's key, which must be usable
/// before any write (409 / 503, as at [CreateSecret]).
#[typeshare]
#[derive(Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateEnvironmentEnvFileResponse)]
#[error(mogh_error::Error)]
pub struct UpdateEnvironmentEnvFile {
  /// The environment the env file applies to, by id or path
  /// (`app/prod`). To a client scoped to specific environments, one
  /// that does not exist is the same 403 as one it may not write.
  pub environment: EnvironmentId,
  /// The environment's local secrets in .env syntax.
  pub env_file: String,
  /// Also delete the environment's secrets missing from the file
  /// (archive-before-delete). Default: `false`, unlisted secrets
  /// are left alone.
  #[serde(default)]
  pub delete_unlisted: bool,
}

crate::redact::debug_redacting!(UpdateEnvironmentEnvFile {
  environment,
  env_file: secret,
  delete_unlisted,
});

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
    (status = 400, description = "The secret is archived, or in an archived environment: restore it first", body = mogh_error::Serror),
    (status = 403, description = "Needs secret:update on the secret's environment", body = mogh_error::Serror),
    (status = 409, description = "A write committed in between: read it again and retry", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn rotate_secret_envelope_key() {}

/// Rotate a secret's envelope encryption key. Compare-and-swap on
/// the envelope it read: a value write (or re-key) committed in
/// between makes this fail with 409 rather than reverting it; retry.
/// An archived secret, or a secret in an archived environment, is a
/// 400: restore it first. Response: [RotateSecretEnvelopeKeyResponse].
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
    (status = 403, description = "Needs secret:delete on the environment (an archived secret: secret:purge)", body = mogh_error::Serror),
    (status = 404, description = "Secret not found", body = mogh_error::Serror),
    (status = 409, description = "The secret moved to another environment meanwhile: retry", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn delete_secret() {}

/// Delete a secret. Needs `secret:delete` on the environment of an
/// active one. Response: [DeleteSecretResponse].
///
/// An active secret is moved to the archive, from which it can be
/// restored ([RestoreSecret]) or deleted again. Deleting an already
/// archived secret removes it permanently, which needs
/// `secret:purge` on its environment (403 otherwise). A secret
/// moved to another environment while the delete runs makes it
/// fail with 409; retry.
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
    (status = 200, description = "The deleted secrets", body = [SecretEntity]),
    (status = 403, description = "Needs secret:delete or secret:purge", body = mogh_error::Serror),
    (status = 404, description = "An id matches no secret: nothing deleted", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_delete_secrets() {}

/// Batch delete secrets, with the same archive-before-delete
/// semantics as [DeleteSecret] applied to each secret.
/// Response: [BatchDeleteSecretsResponse].
///
/// Needs `secret:delete` or `secret:purge` (403 when neither is
/// held anywhere). Active secrets in environments the client holds
/// no `secret:delete` on are left out of the batch rather than
/// refusing it (the response only holds what was deleted), and so
/// are archived secrets in environments it holds no `secret:purge`
/// on. An id matching no
/// secret fails the whole request (404), like [DeleteSecret] would.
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
    (status = 403, description = "Needs secret:restore on the secret's environment", body = mogh_error::Serror),
    (status = 404, description = "Secret not found", body = mogh_error::Serror),
    (status = 409, description = "The secret moved to another environment meanwhile: retry", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn restore_secret() {}

/// Restore an archived secret. Response: [RestoreSecretResponse].
///
/// If an active secret took the name in the environment in the
/// meantime, the restored secret is renamed with a ` (restored)`
/// suffix. A secret moved to another environment while the restore
/// runs makes it fail with 409; retry.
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
    (status = 200, description = "The restored secrets", body = [SecretEntity]),
    (status = 403, description = "Needs secret:restore", body = mogh_error::Serror),
    (status = 404, description = "An id matches no secret: nothing restored", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_restore_secrets() {}

/// Batch restore archived secrets.
/// Response: [BatchRestoreSecretsResponse].
///
/// Needs `secret:restore` (403 when it is held nowhere). Secrets in
/// environments the client holds no `secret:restore` on are left
/// out of the batch rather than refusing it; an unknown id
/// fails the whole request (404) before anything is restored. Restores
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
