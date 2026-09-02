use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::entities::{Iso8601Timestamp, user::UserId};

/// Call the Cicada API using API keys.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ApiKeyRecord {
  /// The unique user login id
  pub id: ApiKeyId,
  /// The user which this api key is for
  pub user: UserId,
  /// Name of the api key
  pub name: String,
  /// Unique key associated with secret
  pub key: String,
  /// Hash of the secret
  pub secret: Option<String>,
  /// Whether api key is enabled.
  /// Disabled api keys cannot access the api.
  pub enabled: bool,
  /// Expiry timestamp, or null for no expiry.
  #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
  pub expires_at: Option<Iso8601Timestamp>,
  // ===============
  // = TIMESTAMPS =
  // ===============
  /// Created at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub created_at: Iso8601Timestamp,
  /// Updated at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub updated_at: Iso8601Timestamp,
}

#[typeshare(serialized_as = "string")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ApiKeyId(pub String);

crate::resource_id!(ApiKeyId, "apikey");

/// The sortable [crate::api::read::ListApiKeys] columns. The
/// serialized variant names double as the UI table's column ids.
#[typeshare]
#[derive(
  Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum ApiKeySortBy {
  /// Sort by name (case insensitive), A to Z. Default.
  #[default]
  Name,
  /// Sort by the key string, A to Z.
  Key,
  /// Sort by enabled, enabled keys first.
  Enabled,
  /// Sort by expiry, soonest first with never-expiring
  /// keys last.
  ExpiresAt,
  /// Sort by creation time, newest first.
  CreatedAt,
  /// Sort by last update time, most recent first.
  UpdatedAt,
}
