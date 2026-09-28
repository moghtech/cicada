use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::entities::{Iso8601Timestamp, api_key::ApiKeyId};

/// A short lived `T_.._T` api token minted from an api key
/// ([crate::api::write::CreateApiToken]). The token string itself
/// is returned exactly once at mint time and never stored: the
/// record carries the metadata alone.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ApiTokenRecord {
  pub id: ApiTokenId,
  /// The api key the token was minted from. The token acts as the
  /// key's user, with the key holder's permissions.
  pub api_key: ApiKeyId,
  /// The parent api key's name.
  pub api_key_name: String,
  /// The optional label given at mint time.
  pub name: String,
  /// When the token expires ([crate::api::write::RenewApiToken]
  /// extends it).
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub expires_at: Iso8601Timestamp,
  /// Renewals cannot push `expires_at` past this.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub max_expires_at: Iso8601Timestamp,
  /// Created at (mint time) as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub created_at: Iso8601Timestamp,
  /// Updated at as ISO8601 timestamp (renewals bump it).
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub updated_at: Iso8601Timestamp,
}

#[typeshare(serialized_as = "string")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ApiTokenId(pub String);

crate::resource_id!(ApiTokenId, "apitoken");

/// The sortable [crate::api::read::ListApiTokens] columns. The
/// serialized variant names double as the UI table's column ids.
#[typeshare]
#[derive(
  Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum ApiTokenSortBy {
  /// Sort by name (case insensitive), A to Z.
  Name,
  /// Sort by the parent api key's name (case insensitive), A to Z.
  ApiKey,
  /// Sort by expiry, soonest first.
  ExpiresAt,
  /// Sort by mint time, newest first. Default.
  #[default]
  CreatedAt,
  /// Sort by last update (renewal) time, most recent first.
  UpdatedAt,
}
