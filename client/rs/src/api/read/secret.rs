use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::{
    environment::EnvironmentId,
    secret::{SecretEntity, SecretId, SecretListItem},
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
  /// Only list secrets in these environments (by id).
  /// If empty, returns all available secrets.
  #[serde(default)]
  pub environments: Vec<EnvironmentId>,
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
/// id, without fetching or decrypting its data, for rendering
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
  /// The secret's environment, by id or name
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
  path = "/read/GetEnvironmentEnvFile",
  description = "Export local secrets of one or more environments as a merged .env file",
  request_body(content = GetEnvironmentEnvFile),
  responses(
    (status = 200, description = "The env file", body = GetEnvironmentEnvFileResponse),
    (status = 404, description = "Failed to find an environment", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn get_environment_env_file() {}

/// Export the local secrets of one or more environments as a
/// merged `.env` file, one `NAME=value` line per secret, ordered
/// by name. The environments are applied in order: when several
/// hold the same secret name, the later environment's entry (value
/// and description) wins. A secret's description is written as `#`
/// comment lines directly above its entry (one line per
/// description line). Values needing it are double quoted, with
/// `\n` style escapes. A single environment's file round trips
/// through [UpdateEnvironmentEnvFile](crate::api::write::UpdateEnvironmentEnvFile)
/// without changes. Response: [GetEnvironmentEnvFileResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetEnvironmentEnvFileResponse)]
#[error(mogh_error::Error)]
pub struct GetEnvironmentEnvFile {
  /// The environments to export, each by id or name, applied in
  /// order: later environments win on secret name collisions.
  /// Must not be empty.
  pub environments: Vec<String>,
}

/// Response for [GetEnvironmentEnvFile].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct GetEnvironmentEnvFileResponse {
  /// The environments' local secrets in .env syntax.
  pub env_file: String,
}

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
