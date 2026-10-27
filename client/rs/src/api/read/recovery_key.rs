use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::{device::DeviceId, recovery_key::RecoveryKeyRecord},
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListRecoveryKeys",
  description = "List a device's recovery keys",
  request_body(content = ListRecoveryKeys),
  responses(
    (status = 200, description = "The device's recovery keys", body = [RecoveryKeyRecord]),
    (status = 403, description = "Needs device:read on the device", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_recovery_keys() {}

/// List a device's recovery keys, newest first (consumed and
/// expired ones included). Needs `device:read` on the device
/// (within the caller's managed groups): the keys are the record's
/// read, like its public keys.
/// Response: [ListRecoveryKeysResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListRecoveryKeysResponse)]
#[error(mogh_error::Error)]
pub struct ListRecoveryKeys {
  /// The device ID
  pub device: DeviceId,
}

/// Response for [ListRecoveryKeys].
#[typeshare]
pub type ListRecoveryKeysResponse = Vec<RecoveryKeyRecord>;
