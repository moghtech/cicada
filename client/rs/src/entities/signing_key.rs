use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::entities::{Iso8601Timestamp, user::UserId};

/// A key pair a user signs requests with (the auth api's
/// `CreateSigningKey`), an Ed25519 pair, with the ML-DSA-65 key
/// derived from its private key. The user keeps the private key and
/// signs each request with it (`X-API-PUBLIC-KEY` /
/// `X-API-PQ-PUBLIC-KEY` / `X-API-HOST` / `X-API-TIMESTAMP` /
/// `X-API-NONCE` / `X-API-SIGNATURE`); Core keeps the public key
/// (and the fingerprint of the ML-DSA-65 key, once enrolled) only,
/// verifies the signature with it, and recognizes the signer by
/// it.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SigningKeyRecord {
  /// The unique signing key id
  pub id: SigningKeyId,
  /// The user which this signing key is for
  pub user: UserId,
  /// Name of the signing key: not empty, at most 200 characters,
  /// and unique among the owner's signing keys.
  pub name: String,
  /// The public key requests are signed with (base64 spki der).
  /// Unique among every credential's public key (signing keys,
  /// device keys, onboarding and recovery keys).
  pub public_key: String,
  /// The fingerprint of the ML-DSA-65 key that goes with
  /// `public_key` (the base64 of the sha256 of its spki der), when
  /// the key is enrolled: Core then takes the key's requests signed
  /// with both keys alone (the Core config's
  /// `signed_request_post_quantum_signatures`, `enrolled` by default)
  /// and refuses one signed with another ML-DSA-65 key whatever that
  /// says. Null for a key which is not enrolled: its first request
  /// signed with both keys enrolls it. Set at creation when the
  /// public key is given as `<public key>.<fingerprint>`.
  #[serde(default)]
  pub post_quantum: Option<String>,
  /// Whether the signing key is enabled.
  /// Disabled signing keys cannot access the api.
  pub enabled: bool,
  /// Expiry timestamp, or null for no expiry.
  #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
  pub expires_at: Option<Iso8601Timestamp>,
  /// Source ip whitelist: CIDR ranges (`10.0.0.0/8`) or bare ips
  /// from which requests signed with this key are accepted, on top
  /// of the owning user's whitelist. Empty means all ips allowed.
  #[serde(default)]
  pub cidr_whitelist: Vec<String>,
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
pub struct SigningKeyId(pub String);

crate::resource_id!(SigningKeyId, "sigkey");

/// The sortable [crate::api::read::ListSigningKeys] columns. The
/// serialized variant names double as the UI table's column ids.
#[typeshare]
#[derive(
  Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum SigningKeySortBy {
  /// Sort by name (case insensitive), A to Z. Default.
  #[default]
  Name,
  /// Sort by the public key, A to Z.
  PublicKey,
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
