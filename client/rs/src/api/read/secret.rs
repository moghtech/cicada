use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::secret::{
    EnvironmentEntity, SecretEntity, SecretId, SecretListItem,
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListSecrets",
  description = "List available secrets.",
  request_body(content = ListSecrets),
  responses(
    (status = 200, description = "List of secrets", body = ListSecretsResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_secrets() {}

/// List secrets. Response: [ListSecretsResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListSecretsResponse)]
#[error(mogh_error::Error)]
pub struct ListSecrets {
  /// Only list secrets in these environments.
  /// If empty, returns all available secrets.
  #[serde(default)]
  pub environments: Vec<String>,
  /// Only list entries whose name contains every term as a
  /// case insensitive substring. Empty: no name filter.
  #[serde(default)]
  pub terms: Vec<String>,
  /// Paginate, with `limit` items per page. Default: `50`.
  /// An explicit `0` disables pagination, returning all items.
  pub limit: Option<u32>,
  /// The zero-indexed page to fetch. Default: `0` (the first page).
  pub page: Option<u32>,
}

/// Response for [ListSecrets].
#[typeshare]
pub type ListSecretsResponse = Vec<SecretListItem>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetSecret",
  description = "Get a secret by id",
  request_body(content = GetSecret),
  responses(
    (status = 200, description = "The secret", body = GetSecretResponse),
    (status = 404, description = "Failed to find secret with given id", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn get_secret() {}

/// Get a secret. Response: [SecretEntity].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetSecretResponse)]
#[error(mogh_error::Error)]
pub struct GetSecret {
  /// The secret id
  pub id: SecretId,
}

/// Response for [GetSecret].
#[typeshare]
pub type GetSecretResponse = SecretEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetSecretInfo",
  description = "Get a secret's list info by id, without its data",
  request_body(content = GetSecretInfo),
  responses(
    (status = 200, description = "The secret info", body = GetSecretInfoResponse),
    (status = 404, description = "Failed to find secret with given id", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn get_secret_info() {}

/// Get a secret's list info (name, environment, encryption key) by
/// id, without fetching or decrypting its data — for rendering
/// references cheaply. Visible to any authenticated client, like
/// [ListSecrets]. Response: [GetSecretInfoResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetSecretInfoResponse)]
#[error(mogh_error::Error)]
pub struct GetSecretInfo {
  /// The secret id
  pub id: SecretId,
}

/// Response for [GetSecretInfo].
#[typeshare]
pub type GetSecretInfoResponse = SecretListItem;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/FindSecret",
  description = "Find a secret by name and environment",
  request_body(content = FindSecret),
  responses(
    (status = 200, description = "The secret", body = FindSecretResponse),
    (status = 404, description = "Failed to find secret with given parameters", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn find_secret() {}

/// Find a secret by name and environment. Response: [SecretEntity].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(FindSecretResponse)]
#[error(mogh_error::Error)]
pub struct FindSecret {
  /// secret name
  pub name: String,
  /// secret environment
  pub environment: String,
}

impl FindSecret {
  pub fn with_name(
    name: impl Into<String>,
    environment: impl Into<String>,
  ) -> FindSecret {
    FindSecret {
      name: name.into(),
      environment: environment.into(),
    }
  }
}

/// Response for [FindSecret].
#[typeshare]
pub type FindSecretResponse = SecretEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListEnvironments",
  description = "List the secret environments in use.",
  request_body(content = ListEnvironments),
  responses(
    (status = 200, description = "List of environments", body = ListEnvironmentsResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_environments() {}

/// List the secret environments in use, across secrets and policies.
/// Response: [ListEnvironmentsResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListEnvironmentsResponse)]
#[error(mogh_error::Error)]
pub struct ListEnvironments {
  /// Only list entries whose name contains every term as a
  /// case insensitive substring. Empty: no name filter.
  #[serde(default)]
  pub terms: Vec<String>,
  /// Paginate, with `limit` items per page. Default: `50`.
  /// An explicit `0` disables pagination, returning all items.
  pub limit: Option<u32>,
  /// The zero-indexed page to fetch. Default: `0` (the first page).
  pub page: Option<u32>,
}

/// Response for [ListEnvironments].
#[typeshare]
pub type ListEnvironmentsResponse = Vec<EnvironmentEntity>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetEnvironment",
  description = "Get a secret environment by name",
  request_body(content = GetEnvironment),
  responses(
    (status = 200, description = "The environment", body = GetEnvironmentResponse),
    (status = 404, description = "No environment with given name in use", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn get_environment() {}

/// Get a single secret environment by name, including the calling
/// client's read / write access to it — cheaper than
/// [ListEnvironments] when only one environment matters.
/// Response: [GetEnvironmentResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetEnvironmentResponse)]
#[error(mogh_error::Error)]
pub struct GetEnvironment {
  /// The environment name
  pub name: String,
}

/// Response for [GetEnvironment].
#[typeshare]
pub type GetEnvironmentResponse = EnvironmentEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListArchivedSecrets",
  description = "List archived secrets",
  request_body(content = ListArchivedSecrets),
  responses(
    (status = 200, description = "List of archived secrets", body = ListArchivedSecretsResponse),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_archived_secrets() {}

/// List secrets in the archive (deleted once, not yet restored or
/// fully deleted). Response: [ListArchivedSecretsResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListArchivedSecretsResponse)]
#[error(mogh_error::Error)]
pub struct ListArchivedSecrets {
  /// Only list entries whose name contains every term as a
  /// case insensitive substring. Empty: no name filter.
  #[serde(default)]
  pub terms: Vec<String>,
  /// Paginate, with `limit` items per page. Default: `50`.
  /// An explicit `0` disables pagination, returning all items.
  pub limit: Option<u32>,
  /// The zero-indexed page to fetch. Default: `0` (the first page).
  pub page: Option<u32>,
}

/// Response for [ListArchivedSecrets].
#[typeshare]
pub type ListArchivedSecretsResponse = Vec<SecretListItem>;
