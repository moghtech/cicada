use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use mogh_auth_client::config::{
  ExternalLoginProviderConfig, TokenExchangeConfig,
};

use crate::entities::{
  Iso8601Timestamp, encryption_key::EncryptionKeyId,
  external_login::ExternalLoginKind,
};

/// An external login provider (OIDC / Github / Google) stored on
/// the database, as Cicada sees it: its identity, status and the
/// encryption key its client secret rests under.
///
/// The providers themselves — name, configuration, client secret —
/// are managed by super admins over the auth api
/// (`/auth/manage/{List, Create, Update, Delete}ExternalLoginProvider`),
/// which owns the shape of their configuration; any number can
/// exist next to the ones from the Core config (`oidc`,
/// `github_oauth`, `google_oauth`), which are never stored and do
/// not appear here.
///
/// The client secret is envelope encrypted under the **app key**,
/// write-only over the api. It is an app secret: it follows the app
/// key (choosing another app key moves every client secret onto
/// it), so it has no per-provider key choice. See
/// [UpdateEncryptionKey](crate::api::write::UpdateEncryptionKey).
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct LoginProviderRecord {
  /// The unique login provider id
  pub id: LoginProviderId,
  /// The id of the provider on the auth api: the one its login /
  /// callback urls (`/auth/external/{provider_id}/login`) and the
  /// `ExternalLoginProvider` management requests use, and the one
  /// stored on the users' external logins.
  pub provider_id: String,
  /// The display name, eg. shown on the login button.
  pub name: String,
  /// The slug naming the provider in its login / callback urls
  /// (`/auth/external/{slug}/callback`). Unique among the providers.
  pub slug: String,
  /// The kind of login provider.
  /// - **Oidc**
  /// - **Github**
  /// - **Google**
  pub kind: ExternalLoginKind,
  /// Whether users can log in with the provider.
  pub enabled: bool,
  /// Whether new user registration using the provider is disabled.
  pub registration_disabled: bool,
  /// Whether, and whose, tokens issued by the provider can be
  /// exchanged for a Cicada token at `POST /auth/token` (RFC 8693
  /// Token Exchange), as the auth api's `token_exchange`.
  pub token_exchange: TokenExchangeConfig,
  /// The provider's configuration as the auth api holds it (the
  /// kind's parameters), with the client secret blanked:
  /// `secret_set` says whether one is stored. For super admins, who
  /// manage the providers; null where an admin sees the record
  /// (an encryption key's usage).
  pub config: Option<ExternalLoginProviderConfig>,
  /// The redirect / callback URI to register at the provider
  /// (`{host}/auth/external/{slug}/callback`).
  pub redirect_uri: String,
  /// Whether a client secret is stored (encrypted) on the
  /// database. The secret itself is write-only and never returned.
  pub secret_set: bool,
  /// The encryption key the client secret is encrypted under: the
  /// app key, unless a move onto the current app key has not
  /// finished yet (see `unrotated_app_secrets` on the app key).
  /// Null when the provider has no client secret.
  pub encryption_key: Option<EncryptionKeyId>,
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
pub struct LoginProviderId(pub String);

crate::resource_id!(LoginProviderId, "loginprov");
