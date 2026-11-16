use mogh_resolver::{HasResponse, Resolve};
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

#[cfg(feature = "utoipa")]
pub mod openapi;

mod access;
mod api_key;
mod api_token;
mod archive;
mod checkpoint;
mod counts;
mod device;
mod encryption_key;
mod environment;
mod filesystem;
mod group;
mod health;
mod log;
mod login_provider;
mod node;
mod onboarding_key;
mod policy;
mod provider;
mod recovery_key;
mod role;
mod search;
mod secret;
mod secret_mapping;
mod signing_key;
mod trusted_issuer;
mod user;

pub use access::*;
pub use api_key::*;
pub use api_token::*;
pub use archive::*;
pub use checkpoint::*;
pub use counts::*;
pub use device::*;
pub use encryption_key::*;
pub use environment::*;
pub use filesystem::*;
pub use group::*;
pub use health::*;
pub use log::*;
pub use login_provider::*;
pub use node::*;
pub use onboarding_key::*;
pub use policy::*;
pub use provider::*;
pub use recovery_key::*;
pub use role::*;
pub use search::*;
pub use secret::*;
pub use secret_mapping::*;
pub use signing_key::*;
pub use trusted_issuer::*;
pub use user::*;

//

pub trait CicadaReadRequest: HasResponse {}

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetVersion",
  description = "Get the version of Cicada Core.",
  request_body(content = GetVersion),
  responses(
    (status = 200, description = "Cicada Core version", body = GetVersionResponse),
  ),
)]
pub fn get_version() {}

/// Get the version of Cicada Core.
/// Response: [GetVersionResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetVersionResponse)]
#[error(mogh_error::Error)]
pub struct GetVersion {}

/// Response for [GetVersion].
#[typeshare]
#[derive(Serialize, Deserialize, Debug, Clone)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct GetVersionResponse {
  /// The version of the core api.
  pub version: String,
}

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetCoreInfo",
  description = "Get info about the configuration of the Cicada Core.",
  request_body(content = GetCoreInfo),
  responses(
    (status = 200, description = "Cicada Core configuration info", body = GetCoreInfoResponse),
  ),
)]
pub fn get_core_info() {}

/// Get info about the configuration of the Cicada Core.
/// Response: [GetCoreInfoResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetCoreInfoResponse)]
#[error(mogh_error::Error)]
pub struct GetCoreInfo {}

/// Response for [GetCoreInfo].
#[typeshare]
#[derive(Serialize, Deserialize, Debug, Clone)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct GetCoreInfoResponse {
  /// The title assigned to this core api.
  pub title: String,
  /// Core's id. It only tells one Core from another (a Core using
  /// this one as a provider checks it is not itself): derived from
  /// Core's database, so it survives restarts. No client needs it.
  pub id: String,
  /// Whether a group reads the environment and the filesystem named
  /// like it without a policy (implied group access), for users or
  /// devices: false when the Core config turns it off for both
  /// (`disable_implied_group_access`, unless a per kind setting
  /// keeps it on).
  pub implied_group_access: bool,
  /// Implied group access for users: `disable_implied_group_access`
  /// turns it off, and `disable_user_implied_group_access`
  /// overrides that for users (`true` off, `false` on).
  pub user_implied_group_access: bool,
  /// Implied group access for devices: `disable_implied_group_access`
  /// turns it off, and `disable_device_implied_group_access`
  /// overrides that for devices (`true` off, `false` on).
  pub device_implied_group_access: bool,
  /// The checkpoint retention a secret or file keeps when nothing
  /// on its way sets one (secret -> environment, file -> folders ->
  /// filesystem): the Core config's `default_checkpoint_retention`.
  /// How many unnamed checkpoints of each are kept; `0` keeps every
  /// checkpoint.
  #[serde(default)]
  pub default_checkpoint_retention: u32,
}

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetUsername",
  description = "Get a user's username and avatar by ID.",
  request_body(content = GetUsername),
  responses(
    (status = 200, description = "The user's username and avatar", body = GetUsernameResponse),
    (status = 400, description = "Malformed user id", body = mogh_error::Serror),
    (status = 403, description = "Users only, with user:list on another user's groups", body = mogh_error::Serror),
    (status = 404, description = "User not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn get_username() {}

/// Gets the username and avatar of a user, for user clients
/// (devices are refused, 403). The caller's own needs nothing,
/// another user's `user:list` on its groups, an admin's included:
/// admins show as the actors of the audit log. `user:list` is required
/// before the lookup: a caller holding it nowhere gets 403 for any
/// other id. Else a malformed id is a 400, an id matching no user a
/// 404.
/// Response: [GetUsernameResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetUsernameResponse)]
#[error(mogh_error::Error)]
pub struct GetUsername {
  /// The id of the user
  pub user_id: String,
}

/// Response for [GetUsername].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct GetUsernameResponse {
  /// The username of the user.
  pub username: String,
  /// The link to the user's avatar, null when the user has none.
  pub avatar: Option<String>,
}
