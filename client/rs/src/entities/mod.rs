use std::str::FromStr as _;

use mogh_error::anyhow::{self, Context as _};
use serde::{Deserialize, Serialize};
use strum::{AsRefStr, Display, EnumString};
use typeshare::typeshare;

/// Who holds a capability where, and through what: the inspection
/// of a principal's access.
pub mod access;
/// Call the Cicada API using API keys.
pub mod api_key;
/// Short lived api tokens that api keys and signing keys make.
pub mod api_token;
/// What policies grant: `area:verb` capabilities over scopes.
pub mod capability;
/// Restorable history of changes to files
pub mod checkpoint;
/// Configuration for Cicada
pub mod config;
/// A device mounting Cicada files
pub mod device;
/// Master encryption keys.
pub mod encryption_key;
/// Secret environments: the containers secrets live in, holding
/// the environment-wide encryption key and secret mappings.
pub mod environment;
/// Login methods for users.
pub mod external_login;
/// Represents virtual filesystems which can be mounted to clients.
pub mod filesystem;
/// Assign groups to users and devices for access
pub mod group;
/// The hook runs devices report, for the device page's hook log.
pub mod hook_run;
/// The audit trail of read / write api requests.
pub mod log;
/// External login providers (OIDC / Github / Google) stored on
/// the database.
pub mod login_provider;
/// Nodes represent entries in a filesystem.
/// They represent either Files or Folders.
pub mod node;
/// Onboard device access.
pub mod onboarding_key;
/// Give users and devices access to files
pub mod policy;
/// Providers: the connections to external systems (KMS, secret
/// managers, git hosts, other Cicada Cores) that encryption keys,
/// secret mappings and filesystems are served through.
pub mod provider;
pub mod recovery_key;
/// Named sets of capabilities policies grant.
pub mod role;
/// Store encrypted secret information
/// which can be interpolated into files.
pub mod secret;
pub mod secret_mapping;
/// Key pairs users sign requests with.
pub mod signing_key;
/// Token issuers trusted for workload identity (audit log ids only).
pub mod trusted_issuer;
pub mod typeid;
/// Cicada users.
pub mod user;

#[typeshare(serialized_as = "number")]
pub type U64 = u64;
#[typeshare(serialized_as = "number")]
pub type I64 = i64;
#[typeshare(serialized_as = "string")]
pub type Iso8601Timestamp = chrono::DateTime<chrono::Utc>;
#[typeshare(serialized_as = "any")]
pub type JsonValue = serde_json::Value;

/// Represents an empty json object: `{}`
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct NoData {}

/// Stored as nested record field for data that requires application level encryption.
/// Implements envelope encryption, ensuring encryption master key rotation
/// doesn't require re-encrypting the data itself.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct EncryptedData {
  /// The field key, encrypted with encryption key,
  /// and base64 encoded.
  pub key: String,
  /// Unencrypted, base64 encoded random nonce used to
  /// encrypt the 'key' with the encryption key.
  /// May be empty string when using external KMS.
  pub key_nonce: String,
  /// Encrypted using the (decrypted) field key + data_nonce,
  /// and base64 encoded.
  pub data: String,
  /// Unencrypted, base64 encoded random nonce used to
  /// encrypt the 'data' with this [EncryptedData::key]
  pub data_nonce: String,
}

/// The types of clients which can authenticate with the Cicada
/// API, as a signed request names them in `X-API-TYPE`, and the
/// actors of the audit trail.
#[typeshare]
#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  Hash,
  Default,
  Serialize,
  Deserialize,
  Display,
  EnumString,
  AsRefStr,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum ClientType {
  /// A user: a session jwt, api key or api token, or a request
  /// signed with one of the user's signing keys (`X-API-TYPE:
  /// User`, the default when a signed request names no type).
  #[default]
  User,
  /// A device, signing with one of its device keys.
  Device,
  /// An onboarding key, signing the device registration.
  OnboardingKey,
  /// A recovery key, signing a device's recovery.
  RecoveryKey,
  /// Core itself, in the audit trail only: work done outside any
  /// request (the startup sync of the workload users). Never a
  /// credential, a signed request naming it is refused.
  System,
}

/// Set the checkpointing mode for files
#[typeshare]
#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  Hash,
  Default,
  Serialize,
  Deserialize,
  Display,
  EnumString,
  AsRefStr,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum CheckpointingMode {
  #[default]
  /// Checkpointing is enabled.
  Enabled,
  /// Inherit the mode from the filesystem. This is the default for files.
  ///
  /// Note. This is only valid mode for files, not filesystems themselves.
  Inherit,
  /// Checkpointing is disabled.
  Disabled,
}

impl CheckpointingMode {
  pub fn maybe_inherit(
    self,
    inherit: CheckpointingMode,
  ) -> CheckpointingMode {
    if let CheckpointingMode::Inherit = self {
      inherit
    } else {
      self
    }
  }

  pub fn enabled(self) -> bool {
    matches!(self, CheckpointingMode::Enabled)
  }
}

/// Set the interpolation mode for files
#[typeshare]
#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  Hash,
  Default,
  Serialize,
  Deserialize,
  Display,
  EnumString,
  AsRefStr,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum InterpolationMode {
  #[default]
  /// - Example: `[[SECRET_NAME]]`
  /// - Escaped: `[[[SECRET_NAME]]]` (tripled)
  Brackets,
  /// - Example: `{{SECRET_NAME}}`
  /// - Escaped: `{{{SECRET_NAME}}}` (tripled)
  CurlyBrackets,
  /// - Example: `${SECRET_NAME}`
  /// - Escaped: `$${SECRET_NAME}`
  ///
  /// Note. Does NOT support $SECRET_NAME
  EnvVar,
  /// Inherit the mode from the filesystem. This is the default for files.
  ///
  /// Note. This is only valid mode for files, not filesystems themselves.
  Inherit,
  /// Interpolation is disabled.
  Disabled,
}

#[typeshare]
#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  Hash,
  Default,
  Serialize,
  Deserialize,
  Display,
  EnumString,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum Timelength {
  /// `1-sec`
  #[serde(rename = "1-sec")]
  #[strum(serialize = "1-sec")]
  OneSecond,
  /// `2-sec`
  #[serde(rename = "2-sec")]
  #[strum(serialize = "2-sec")]
  TwoSeconds,
  /// `3-sec`
  #[serde(rename = "3-sec")]
  #[strum(serialize = "3-sec")]
  ThreeSeconds,
  /// `5-sec`
  #[serde(rename = "5-sec")]
  #[strum(serialize = "5-sec")]
  FiveSeconds,
  /// `10-sec`
  #[serde(rename = "10-sec")]
  #[strum(serialize = "10-sec")]
  TenSeconds,
  /// `15-sec`
  #[serde(rename = "15-sec")]
  #[strum(serialize = "15-sec")]
  FifteenSeconds,
  /// `30-sec`
  #[serde(rename = "30-sec")]
  #[strum(serialize = "30-sec")]
  ThirtySeconds,
  #[default]
  /// `1-min`
  #[serde(rename = "1-min")]
  #[strum(serialize = "1-min")]
  OneMinute,
  /// `2-min`
  #[serde(rename = "2-min")]
  #[strum(serialize = "2-min")]
  TwoMinutes,
  /// `3-min`
  #[serde(rename = "3-min")]
  #[strum(serialize = "3-min")]
  ThreeMinutes,
  /// `5-min`
  #[serde(rename = "5-min")]
  #[strum(serialize = "5-min")]
  FiveMinutes,
  /// `10-min`
  #[serde(rename = "10-min")]
  #[strum(serialize = "10-min")]
  TenMinutes,
  /// `15-min`
  #[serde(rename = "15-min")]
  #[strum(serialize = "15-min")]
  FifteenMinutes,
  /// `30-min`
  #[serde(rename = "30-min")]
  #[strum(serialize = "30-min")]
  ThirtyMinutes,
  /// `1-hr`
  #[serde(rename = "1-hr")]
  #[strum(serialize = "1-hr")]
  OneHour,
  /// `2-hr`
  #[serde(rename = "2-hr")]
  #[strum(serialize = "2-hr")]
  TwoHours,
  /// `3-hr`
  #[serde(rename = "3-hr")]
  #[strum(serialize = "3-hr")]
  ThreeHours,
  /// `6-hr`
  #[serde(rename = "6-hr")]
  #[strum(serialize = "6-hr")]
  SixHours,
  /// `8-hr`
  #[serde(rename = "8-hr")]
  #[strum(serialize = "8-hr")]
  EightHours,
  /// `12-hr`
  #[serde(rename = "12-hr")]
  #[strum(serialize = "12-hr")]
  TwelveHours,
  /// `1-day`
  #[serde(rename = "1-day")]
  #[strum(serialize = "1-day")]
  OneDay,
  /// `2-day`
  #[serde(rename = "2-day")]
  #[strum(serialize = "2-day")]
  TwoDays,
  /// `3-day`
  #[serde(rename = "3-day")]
  #[strum(serialize = "3-day")]
  ThreeDays,
  /// `1-wk`
  #[serde(rename = "1-wk")]
  #[strum(serialize = "1-wk")]
  OneWeek,
  /// `2-wk`
  #[serde(rename = "2-wk")]
  #[strum(serialize = "2-wk")]
  TwoWeeks,
  /// `30-day`
  #[serde(rename = "30-day")]
  #[strum(serialize = "30-day")]
  ThirtyDays,
}

impl TryInto<async_timing_util::Timelength> for Timelength {
  type Error = anyhow::Error;
  fn try_into(
    self,
  ) -> Result<async_timing_util::Timelength, Self::Error> {
    async_timing_util::Timelength::from_str(&self.to_string())
      .context("Failed to parse timelength?")
  }
}

/// Implements common conveniences for resource id newtypes, and
/// [typeid::ResourceId] with the given type prefix.
#[macro_export]
macro_rules! resource_id {
  ($typ:ident, $prefix:literal) => {
    impl $crate::entities::typeid::ResourceId for $typ {
      const PREFIX: &'static str = $prefix;

      fn from_id_string(id: String) -> Self {
        Self(id)
      }

      fn id_str(&self) -> &str {
        &self.0
      }
    }

    impl std::fmt::Display for $typ {
      fn fmt(
        &self,
        f: &mut std::fmt::Formatter<'_>,
      ) -> std::fmt::Result {
        self.0.fmt(f)
      }
    }

    impl From<String> for $typ {
      fn from(id: String) -> Self {
        Self(id)
      }
    }

    impl AsRef<str> for $typ {
      fn as_ref(&self) -> &str {
        &self.0
      }
    }
  };
}
