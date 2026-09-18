use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::entities::{Iso8601Timestamp, U64};

#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct OnboardingKeyRecord {
  /// The unique onboarding key id
  pub id: OnboardingKeyId,
  /// The name of the onboarding key
  pub name: String,
  /// The onboarding public key.
  /// This is used to authenticate onboarding requests.
  pub public_key: String,
  /// Whether onboarding key is enabled.
  /// Disabled onboarding keys cannot onboard devices.
  pub enabled: bool,
  /// Devices which onboard using this key will automatically
  /// get these groups.
  pub groups: Vec<String>,
  /// Devices which onboard using this key get this
  /// [key_max_age_secs](crate::entities::device::DeviceRecord::key_max_age_secs).
  /// 0: their keys never expire.
  #[serde(default)]
  pub device_key_max_age_secs: U64,
  /// Expiry timestamp, or null for no expiry.
  #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
  pub expires_at: Option<Iso8601Timestamp>,
  /// Source ip whitelist: CIDR ranges (`10.0.0.0/8`) or bare ips
  /// from which requests presenting this key (device onboarding)
  /// are accepted. Empty means all ips allowed.
  #[serde(default)]
  pub cidr_whitelist: Vec<String>,
  /// Created at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub created_at: Iso8601Timestamp,
  /// Updated at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub updated_at: Iso8601Timestamp,
}

impl OnboardingKeyRecord {
  pub fn sanitize(&mut self) {}
}

#[typeshare(serialized_as = "string")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct OnboardingKeyId(pub String);

crate::resource_id!(OnboardingKeyId, "onbkey");

/// The sortable [crate::api::read::ListOnboardingKeys] columns. The
/// serialized variant names double as the UI table's column ids.
#[typeshare]
#[derive(
  Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum OnboardingKeySortBy {
  /// Sort by name (case insensitive), A to Z. Default.
  #[default]
  Name,
  /// Sort by expiry, soonest first with never-expiring
  /// keys last.
  ExpiresAt,
  /// Sort by creation time, newest first.
  CreatedAt,
  /// Sort by last update time, most recent first.
  UpdatedAt,
}
