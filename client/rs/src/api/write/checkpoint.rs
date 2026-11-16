use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::write::CicadaWriteRequest,
  entities::{
    checkpoint::{CheckpointEntity, CheckpointId},
    encryption_key::EncryptionKeyId,
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdateCheckpoint",
  description = "Update a checkpoint",
  request_body(content = UpdateCheckpoint),
  responses(
    (status = 200, description = "The updated checkpoint", body = UpdateCheckpointResponse),
    (status = 403, description = "Needs checkpoint:update on the target's filesystem or environment", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_checkpoint() {}

/// Update a checkpoint. Needs `checkpoint:update` on the target's
/// filesystem or environment. Like every checkpoint write, the
/// answer carries the contents only with `file:read` /
/// `secret:read` there.
/// Response: [UpdateCheckpointResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateCheckpointResponse)]
#[error(mogh_error::Error)]
pub struct UpdateCheckpoint {
  /// The checkpoint ID
  pub id: CheckpointId,
  /// The name of the checkpoint
  #[serde(skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  /// The description for the checkpoint
  #[serde(skip_serializing_if = "Option::is_none")]
  pub description: Option<String>,
}

/// Response for [UpdateCheckpoint].
#[typeshare]
pub type UpdateCheckpointResponse = CheckpointEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdateCheckpointEncryptionKey",
  description = "Update a checkpoint's encryption key",
  request_body(content = UpdateCheckpointEncryptionKey),
  responses(
    (status = 200, description = "The updated checkpoint", body = UpdateCheckpointEncryptionKeyResponse),
    (status = 403, description = "Needs checkpoint:update on the target's filesystem or environment, and encryption_key:attach on the key", body = mogh_error::Serror),
    (status = 409, description = "A rotation committed in between: read it again and retry", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_checkpoint_encryption_key() {}

/// Update a checkpoint's encryption key. Compare-and-swap on the
/// envelope it read: a rotation committed in between makes this fail
/// with 409 rather than reverting it; retry. Needs
/// `checkpoint:update` on the target's filesystem or environment,
/// and `encryption_key:attach` on the new key.
/// Response: [UpdateCheckpointEncryptionKeyResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateCheckpointEncryptionKeyResponse)]
#[error(mogh_error::Error)]
pub struct UpdateCheckpointEncryptionKey {
  /// The checkpoint id
  pub id: CheckpointId,
  /// Update the encryption key used as master in the envelope encryption.
  pub encryption_key: EncryptionKeyId,
}

/// Response for [UpdateCheckpointEncryptionKey].
#[typeshare]
pub type UpdateCheckpointEncryptionKeyResponse = CheckpointEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/RotateCheckpointEnvelopeKey",
  description = "Rotate a checkpoint's envelope key",
  request_body(content = RotateCheckpointEnvelopeKey),
  responses(
    (status = 200, description = "The updated checkpoint", body = RotateCheckpointEnvelopeKeyResponse),
    (status = 403, description = "Needs checkpoint:update on the target's filesystem or environment", body = mogh_error::Serror),
    (status = 409, description = "A rotation committed in between: read it again and retry", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn rotate_checkpoint_envelope_key() {}

/// Rotate a checkpoint's envelope encryption key. Compare-and-swap
/// on the envelope it read: a rotation committed in between (eg. a
/// key-wide one) makes this fail with 409 rather than reverting it;
/// retry. Needs `checkpoint:update` on the target's filesystem or
/// environment.
/// Response: [RotateCheckpointEnvelopeKeyResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(RotateCheckpointEnvelopeKeyResponse)]
#[error(mogh_error::Error)]
pub struct RotateCheckpointEnvelopeKey {
  /// The checkpoint id
  pub id: CheckpointId,
}

/// Response for [RotateCheckpointEnvelopeKey].
#[typeshare]
pub type RotateCheckpointEnvelopeKeyResponse = CheckpointEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/DeleteCheckpoint",
  description = "Delete a checkpoint",
  request_body(content = DeleteCheckpoint),
  responses(
    (status = 200, description = "The deleted checkpoint", body = DeleteCheckpointResponse),
    (status = 400, description = "The checkpoint is its target's newest", body = mogh_error::Serror),
    (status = 403, description = "Needs checkpoint:delete on the target's filesystem or environment", body = mogh_error::Serror),
    (status = 404, description = "Checkpoint not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn delete_checkpoint() {}

/// Delete a checkpoint. Needs `checkpoint:delete` on the target's
/// filesystem or environment.
/// Response: [DeleteCheckpointResponse].
///
/// A target's newest checkpoint cannot be deleted (400): its value
/// is the target's current contents, and for secrets its number is
/// the current Vault version, which must never be reused. Older
/// checkpoints can be pruned freely; deleting the target removes
/// them all.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(DeleteCheckpointResponse)]
#[error(mogh_error::Error)]
pub struct DeleteCheckpoint {
  /// The checkpoint ID
  pub id: CheckpointId,
}

/// Response for [DeleteCheckpoint].
#[typeshare]
pub type DeleteCheckpointResponse = CheckpointEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/BatchDeleteCheckpoints",
  description = "Batch delete many checkpoints.",
  request_body(content = BatchDeleteCheckpoints),
  responses(
    (status = 200, description = "The deleted checkpoints", body = [CheckpointEntity]),
    (status = 400, description = "A checkpoint in the batch is its target's newest", body = mogh_error::Serror),
    (status = 403, description = "Needs checkpoint:delete", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_delete_checkpoints() {}

/// Batch delete checkpoints. Needs `checkpoint:delete`: the
/// checkpoints whose target's filesystem or environment it does not
/// hold it on are left out.
/// Response: [BatchDeleteCheckpointsResponse].
///
/// Refused as a whole (400, naming it) if any checkpoint in the
/// batch is its target's newest, see [DeleteCheckpoint].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchDeleteCheckpointsResponse)]
#[error(mogh_error::Error)]
pub struct BatchDeleteCheckpoints {
  /// The checkpoint IDs
  pub ids: Vec<CheckpointId>,
}

/// Response for [BatchDeleteCheckpoints].
#[typeshare]
pub type BatchDeleteCheckpointsResponse = Vec<CheckpointEntity>;
