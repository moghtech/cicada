use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::{Iso8601Timestamp, U64},
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetHealth",
  description = "Get what needs attention: uninitialized encryption keys, failed syncs, unfinished rotations and expiring onboarding keys",
  request_body(content = GetHealth),
  responses(
    (status = 200, description = "The issues, critical first", body = GetHealthResponse),
    (status = 403, description = "Needs health:read (users only)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn get_health() {}

/// Get what needs attention, for dashboards: encryption keys
/// waiting to be initialized, filesystems whose last sync failed,
/// unfinished key moves, cipher conversions and rotations, and
/// enabled onboarding keys expired or expiring within 7 days.
/// Needs `health:read`, users only (devices are refused). Each issue
/// is within what the client's listings show it: the keys of
/// `encryption_key:list` (an unfinished move or conversion takes
/// `encryption_key:read` on the key, like the counts on its
/// record), the filesystems of `filesystem:list`, the environments
/// of `environment:list`, the onboarding keys of its onboarding key
/// capabilities.
/// Response: [GetHealthResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetHealthResponse)]
#[error(mogh_error::Error)]
pub struct GetHealth {}

/// Response for [GetHealth]: the issues, the critical ones first,
/// then by kind and name. Empty when nothing needs attention.
#[typeshare]
pub type GetHealthResponse = Vec<HealthIssue>;

/// One thing needing attention ([GetHealth]).
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct HealthIssue {
  /// What needs attention.
  pub kind: HealthIssueKind,
  /// How urgent it is.
  pub severity: HealthSeverity,
  /// The id of the entity it is about: an encryption key, a
  /// filesystem, an environment or an onboarding key, as `kind`
  /// says.
  pub id: String,
  /// The entity's name (an environment's path).
  pub name: String,
  /// What is left, for an unfinished move, conversion or rotation:
  /// the app secrets, the items or the files and secrets still under
  /// another key or cipher.
  #[serde(default)]
  pub remaining: Option<U64>,
  /// The error of the last sync, for [HealthIssueKind::SyncFailed].
  #[serde(default)]
  pub error: Option<String>,
  /// When the onboarding key expires, or expired, for the
  /// onboarding key kinds.
  #[serde(default)]
  #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
  pub expires_at: Option<Iso8601Timestamp>,
}

/// What a [HealthIssue] is about.
#[typeshare]
#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  PartialOrd,
  Ord,
  Serialize,
  Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum HealthIssueKind {
  /// An encryption key whose material is not loaded. Data under it
  /// cannot be read until it is initialized.
  KeyUninitialized,
  /// A filesystem whose last sync from its source failed. Its files
  /// stay as the last good sync left them.
  SyncFailed,
  /// The app key, with app secrets still under another key. Setting
  /// the app flag on it again moves them.
  AppKeyMoveIncomplete,
  /// An encryption key whose cipher change left items on the old
  /// cipher. Setting the cipher again converts them.
  CipherConversionIncomplete,
  /// A filesystem with files still under its previous key. Saving
  /// its key again rotates them.
  FilesystemRotationIncomplete,
  /// An environment with secrets still under its previous key.
  /// Saving its key again rotates them.
  EnvironmentRotationIncomplete,
  /// An enabled onboarding key past its expiry. Devices can no
  /// longer onboard with it.
  OnboardingKeyExpired,
  /// An enabled onboarding key expiring within 7 days.
  OnboardingKeyExpiring,
}

/// How urgent a [HealthIssue] is.
#[typeshare]
#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  PartialOrd,
  Ord,
  Serialize,
  Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum HealthSeverity {
  /// Something does not work: data under an uninitialized key, the
  /// files of a failed sync.
  Critical,
  /// Something is unfinished or about to stop working.
  Warning,
}

impl HealthIssueKind {
  /// The severity of an issue of this kind.
  pub fn severity(self) -> HealthSeverity {
    match self {
      HealthIssueKind::KeyUninitialized
      | HealthIssueKind::SyncFailed => HealthSeverity::Critical,
      HealthIssueKind::AppKeyMoveIncomplete
      | HealthIssueKind::CipherConversionIncomplete
      | HealthIssueKind::FilesystemRotationIncomplete
      | HealthIssueKind::EnvironmentRotationIncomplete
      | HealthIssueKind::OnboardingKeyExpired
      | HealthIssueKind::OnboardingKeyExpiring => {
        HealthSeverity::Warning
      }
    }
  }
}
