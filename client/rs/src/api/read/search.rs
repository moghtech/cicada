use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::{
    device::DeviceRecord, encryption_key::EncryptionKeyEntity,
    environment::EnvironmentRecord, filesystem::FilesystemRecord,
    filesystem_provider::FilesystemProviderRecord,
    key_provider::KeyProviderRecord, node::NodeListItem,
    onboarding_key::OnboardingKeyRecord, policy::PolicyRecord,
    secret::SecretListItem, secret_mapping::SecretMappingRecord,
    secret_provider::SecretProviderRecord, user::UserListItem,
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
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn search() {}

/// Search resources. Response: [SearchResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(SearchResponse)]
#[error(mogh_error::Error)]
pub struct Search {
  /// The search keyword to match resources by name
  pub keyword: String,
}

/// Response for [Search].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SearchResponse {
  pub encryption_keys: Vec<EncryptionKeyEntity>,
  /// Key providers whose name matches.
  pub key_providers: Vec<KeyProviderRecord>,
  /// Secret environments whose name matches. Access flags are not
  /// stamped in search results.
  pub environments: Vec<EnvironmentRecord>,
  pub secrets: Vec<SecretListItem>,
  pub secret_providers: Vec<SecretProviderRecord>,
  /// Filesystem providers whose name matches. Claims are not
  /// hydrated in search results.
  pub filesystem_providers: Vec<FilesystemProviderRecord>,
  /// Secret mappings whose name matches.
  pub secret_mappings: Vec<SecretMappingRecord>,
  pub filesystems: Vec<FilesystemRecord>,
  pub nodes: Vec<NodeListItem>,
  /// Policies whose name matches. Admin users only, empty for
  /// everyone else.
  pub policies: Vec<PolicyRecord>,
  /// Devices whose name matches. Admin users only, empty for
  /// everyone else.
  pub devices: Vec<DeviceRecord>,
  /// Onboarding keys whose name matches. Admin users only, empty
  /// for everyone else.
  pub onboarding_keys: Vec<OnboardingKeyRecord>,
  /// Users whose username matches. Admin users only, empty for
  /// everyone else.
  pub users: Vec<UserListItem>,
}
