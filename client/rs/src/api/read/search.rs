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
    (status = 403, description = "Users only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn search() {}

/// Search resources. Users only (devices are refused).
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
  /// Encryption keys whose name matches. Connection config is
  /// redacted for non-admin users.
  pub encryption_keys: Vec<EncryptionKeyEntity>,
  /// Key providers whose name matches. Connection config is
  /// redacted for non-admin users.
  pub key_providers: Vec<KeyProviderRecord>,
  /// Secret environments whose path matches, narrowed to granted
  /// environments. The read / write access flags are stamped per
  /// client, as in ListEnvironments.
  pub environments: Vec<EnvironmentRecord>,
  /// Secrets whose name matches, narrowed to granted environments
  /// (secrets of archived environments excluded).
  pub secrets: Vec<SecretListItem>,
  /// Secret providers whose name matches. Connection config is
  /// redacted for non-admin users.
  pub secret_providers: Vec<SecretProviderRecord>,
  /// Filesystem providers whose name matches. Claims are not
  /// hydrated in search results, and connection config is redacted
  /// for non-admin users.
  pub filesystem_providers: Vec<FilesystemProviderRecord>,
  /// Secret mappings whose name matches, narrowed to granted
  /// environments (mappings of archived environments excluded).
  pub secret_mappings: Vec<SecretMappingRecord>,
  /// Filesystems whose name matches, narrowed to granted
  /// filesystems.
  pub filesystems: Vec<FilesystemRecord>,
  /// Nodes whose name matches, narrowed to granted filesystems
  /// (nodes of archived filesystems excluded).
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
