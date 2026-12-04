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
  /// The onboarding public key, which onboarding requests signed
  /// with the key pair are verified with. Empty for a key bound to
  /// a trusted issuer rule (`issuer_id` / `rule_id`), which is
  /// presented with a platform token instead.
  pub public_key: String,
  /// The fingerprint of the ML-DSA-65 key that goes with
  /// `public_key`, when the key is enrolled: a key Core generated, or
  /// derived from a given private key, from its creation; a public
  /// key set as `<public key>.<fingerprint>`; else from its first
  /// request signed with both keys. Core then takes onboarding
  /// requests signed with both keys alone
  /// (`signed_request_post_quantum_signatures`). Null for a key which
  /// is not enrolled, and for a key bound to a trusted issuer rule.
  #[serde(default)]
  pub post_quantum: Option<String>,
  /// For a key bound to a trusted issuer rule: the id of the
  /// trusted issuer whose rule `rule_id` a platform token has to be
  /// verified by and match to onboard with this key. Empty for a
  /// key pair.
  #[serde(default)]
  pub issuer_id: String,
  /// The id of the rule of `issuer_id`, see there. Empty for a key
  /// pair.
  #[serde(default)]
  pub rule_id: String,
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
  /// Devices which onboard using this key get this
  /// [delete_after_disconnect_secs](crate::entities::device::DeviceRecord::delete_after_disconnect_secs).
  /// 0: they are kept however long they are gone.
  #[serde(default)]
  pub device_delete_after_disconnect_secs: U64,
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
  /// Strips what `onboarding_key:read` serves: the public key and
  /// the fingerprint of its post-quantum key. The rest (name,
  /// status, groups, rule, settings) is what `onboarding_key:list`
  /// shows. A key bound to a trusted issuer rule holds no public key
  /// to begin with: `rule_id` tells the two apart. New fields must
  /// be classified here deliberately.
  pub fn redact_keys(&mut self) {
    self.public_key.clear();
    self.post_quantum = None;
  }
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
