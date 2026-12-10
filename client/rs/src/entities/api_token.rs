use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::entities::{
  Iso8601Timestamp, api_key::ApiKeyId, signing_key::SigningKeyId,
};

/// A short lived `T_.._T` api token minted from an api key or a
/// signing key ([crate::api::write::CreateApiToken]). The token
/// string itself is returned exactly once at mint time and never
/// stored: the record carries the metadata alone.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ApiTokenRecord {
  pub id: ApiTokenId,
  /// The API key that made the token. Null for a token that a
  /// signing key made. The token operates as the user of the key,
  /// with the permissions of that user.
  pub api_key: Option<ApiKeyId>,
  /// The signing key that made the token. Null for a token that an
  /// API key made. The token operates as the user of the key, with
  /// the permissions of that user.
  pub signing_key: Option<SigningKeyId>,
  /// The name of the key that made the token: the API key or the
  /// signing key.
  pub key_name: String,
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
  /// Sort by the name of the key that made the token (case
  /// insensitive), A to Z.
  Key,
  /// Sort by expiry, soonest first.
  ExpiresAt,
  /// Sort by mint time, newest first. Default.
  #[default]
  CreatedAt,
  /// Sort by last update (renewal) time, most recent first.
  UpdatedAt,
}
