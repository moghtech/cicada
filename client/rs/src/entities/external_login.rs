use serde::{Deserialize, Serialize};
use strum::{AsRefStr, Display, EnumString};
use typeshare::typeshare;

use crate::entities::{Iso8601Timestamp, user::UserId};

/// Stores external user logins
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ExternalLoginRecord {
  /// The unique user login id
  pub id: ExternalLoginId,
  /// The user which this method logs in
  pub user: UserId,
  /// The auth id of the login provider the user is linked to: the
  /// `provider_id` of a stored
  /// [LoginProviderRecord](crate::entities::login_provider::LoginProviderRecord),
  /// or the reserved id (`oidc` / `github` / `google`) of a
  /// provider from the Core config. This is the id the auth api's
  /// `UnlinkExternalLogin` takes.
  pub provider_id: String,
  /// The kind of the provider when the login was linked.
  /// - **Oidc**
  /// - **Github**
  /// - **Google**
  pub kind: ExternalLoginKind,
  /// The user's id at the provider. Only unique per provider.
  /// - **Oidc**: The OIDC user subject identifier
  /// - **Github**: The Github user id
  /// - **Google**: The Google user id
  pub external_id: String,
  /// The groups this login mapped onto the user (OIDC group
  /// mapping): the groups the provider reported which the user did
  /// not already hold otherwise. They are part of the user's
  /// `groups` until the provider stops reporting them, the login
  /// is unlinked, or its provider is deleted.
  pub groups: Vec<String>,
  /// Whether the provider had the user in its admin groups on the
  /// latest login. The user's admin flag then rests on this login:
  /// it is taken away with it (unlink, provider deletion), unless
  /// another login says the same or the user is a super admin.
  pub admin: bool,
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
pub struct ExternalLoginId(pub String);

crate::resource_id!(ExternalLoginId, "login");

/// The available kinds external of user logins.
#[typeshare]
#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  Hash,
  Serialize,
  Deserialize,
  Display,
  EnumString,
  AsRefStr,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum ExternalLoginKind {
  Oidc,
  Github,
  Google,
}
