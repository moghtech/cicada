use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::{
    device::DeviceRecord, encryption_key::EncryptionKeyEntity,
    environment::EnvironmentRecord, filesystem::FilesystemRecord,
    node::NodeListItem, onboarding_key::OnboardingKeyRecord,
    policy::PolicyRecord, provider::ProviderRecord,
    secret::SecretListItem, secret_mapping::SecretMappingRecord,
    user::UserListItem,
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/Search",
  description = "Search resources matching a keyword",
  request_body(content = Search),
  responses(
    (status = 200, description = "List of search results", body = SearchResponse),
    (status = 400, description = "The query is longer than 256 characters", body = mogh_error::Serror),
    (status = 403, description = "Needs search:read (users only)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn search() {}

/// Search resources. Needs `search:read`, users only (devices are
/// refused). Each category holds what its listing shows the client.
/// Response: [SearchResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(SearchResponse)]
#[error(mogh_error::Error)]
pub struct Search {
  /// The search keyword to match resources by name. Its whitespace
  /// separated terms shorter than 3 characters are ignored (no name
  /// index can serve them), and a keyword without a longer term
  /// matches nothing: every category comes back empty.
  /// At most 256 characters: a longer one is a 400.
  pub keyword: String,
}

/// Response for [Search].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SearchResponse {
  /// Encryption keys whose name matches, narrowed to those the
  /// client lists. Connection config is redacted without
  /// `encryption_key:read` on the key.
  pub encryption_keys: Vec<EncryptionKeyEntity>,
  /// Providers whose name matches, narrowed to those the client
  /// lists. Connection config is redacted without `provider:read`
  /// on the provider.
  pub providers: Vec<ProviderRecord>,
  /// Secret environments whose path matches, narrowed to granted
  /// environments. The client's capabilities on each are filled
  /// in, as in ListEnvironments.
  pub environments: Vec<EnvironmentRecord>,
  /// Secrets whose name matches, narrowed to granted environments
  /// (secrets of archived environments excluded).
  pub secrets: Vec<SecretListItem>,
  /// Secret mappings whose name matches, narrowed to granted
  /// environments (mappings of archived environments excluded).
  pub secret_mappings: Vec<SecretMappingRecord>,
  /// Filesystems whose name matches, narrowed to granted
  /// filesystems.
  pub filesystems: Vec<FilesystemRecord>,
  /// Nodes whose name matches, narrowed to granted filesystems
  /// (nodes of archived filesystems excluded).
  pub nodes: Vec<NodeListItem>,
  /// Policies whose name matches, within the groups the client's
  /// `policy:read` reaches (empty without it).
  pub policies: Vec<PolicyRecord>,
  /// Devices whose name matches, within the groups the client's
  /// `device:list` reaches (empty without it), their public keys
  /// cleared where `device:read` does not.
  pub devices: Vec<DeviceRecord>,
  /// Onboarding keys whose name matches, within the groups the
  /// client's `onboarding_key:list` reaches (empty without it),
  /// their public key cleared where `onboarding_key:read` does not.
  pub onboarding_keys: Vec<OnboardingKeyRecord>,
  /// Users whose username matches, within the groups the client's
  /// `user:read` reaches (empty without it). Admins show to admins
  /// alone.
  pub users: Vec<UserListItem>,
}
