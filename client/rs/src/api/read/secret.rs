use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::{
    environment::EnvironmentId,
    secret::{SecretEntity, SecretId, SecretListItem, SecretSortBy},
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
    (status = 200, description = "List of secrets", body = [SecretListItem]),
    (status = 403, description = "Users only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_secrets() {}

/// List secrets. Response: [ListSecretsResponse].
/// Users only (devices are refused). Non admin users only see the
/// environments they are granted: `environments` is narrowed
/// to the granted ones, and an empty `environments` lists the
/// granted ones.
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
  /// At most 10 terms of at most 256 characters each: more is a
  /// 400.
  #[serde(default)]
  pub terms: Vec<String>,
  /// Paginate, with `limit` items per page. Default: `30`.
  /// An explicit `0` disables pagination, returning all items.
  pub limit: Option<u32>,
  /// The zero-indexed page to fetch. Default: `0` (the first page).
  pub page: Option<u32>,
  /// Sort the results by this column, so ordering stays accurate
  /// across pages. Default: [SecretSortBy::Name].
  #[serde(default)]
  pub sort_by: SecretSortBy,
  /// Sort descending (`true`) or ascending (`false`).
  /// Default: the sort column's natural direction
  /// (see [SecretSortBy]).
  pub sort_desc: Option<bool>,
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
    (status = 403, description = "The secret's environment is not granted", body = mogh_error::Serror),
    (status = 404, description = "Failed to find secret with given id (or it is archived, to a non admin)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn get_secret() {}

/// Get a secret, with its decrypted data. FORBIDDEN unless the
/// client may read secrets in the secret's environment. An archived
/// secret, or one in an archived environment, is served to admins
/// only: to anyone else it is the 404 of a missing one.
/// Response: [SecretEntity].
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
    (status = 403, description = "Not a user client, or the environment is not granted", body = mogh_error::Serror),
    (status = 404, description = "Failed to find secret with given id (or it is archived, to a non admin)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn get_secret_info() {}

/// Get a secret's list info (name, environment, encryption key) by
/// id, without fetching or decrypting its data, for rendering
/// references cheaply. Users only (devices are refused), like
/// [ListSecrets]; FORBIDDEN unless the client may read secrets in
/// the secret's environment. Archived secrets are admins only, as
/// on [GetSecret]. Response: [GetSecretInfoResponse].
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
  /// The secret's environment, by id or path (`app/prod`). Looks
  /// in this environment only: a secret it inherits from an
  /// ancestor is not found here.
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
  description = "Export the secrets of one or more environments as a merged .env file",
  request_body(content = GetEnvironmentEnvFile),
  responses(
    (status = 200, description = "The env file", body = GetEnvironmentEnvFileResponse),
    (status = 404, description = "Failed to find an environment", body = mogh_error::Serror),
    (status = 409, description = "A secret, or the credential of a secret mapping's provider, rests under an encryption key awaiting initialization", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn get_environment_env_file() {}

/// Export the secrets of one or more environments as a merged
/// `.env` file, one `NAME=value` line per secret, ordered by
/// name. Each requested environment is expanded to its ancestor
/// chain (root first) beneath it, so a child carries what it
/// inherits, and entries resolved through the environments'
/// secret mappings are included (see `local_only`), with
/// interpolation's priority: within an environment local secrets
/// outrank the mapping chain (in position order), and the
/// expanded environments are applied in order — when several hold
/// the same secret name, the later environment's entry (value and
/// description) wins. The expansion keeps each environment once,
/// where it first appears, so a child always wins over its
/// ancestors, even one listed after it. A secret's description is written as `#`
/// comment lines directly above its entry (one line per
/// description line); mapping entries carry the mapping's name as
/// description, and inherited entries are annotated
/// `via environment '<path>'` above their own description. A value
/// containing `$` is single quoted, which Compose, systemd and
/// dotenv libraries read literally (no `$NAME` substitution),
/// unless it holds a `'` or a line break; other values needing it
/// are double quoted, with `\n` style escapes. A
/// single environment's `local_only` file round trips through
/// [UpdateEnvironmentEnvFile](crate::api::write::UpdateEnvironmentEnvFile)
/// without changes. Response: [GetEnvironmentEnvFileResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetEnvironmentEnvFileResponse)]
#[error(mogh_error::Error)]
pub struct GetEnvironmentEnvFile {
  /// The environments to export, each by id or path (`app/prod`),
  /// applied in order: later environments win on secret name
  /// collisions. Each is expanded to its ancestor chain (root
  /// first) beneath it, each environment kept once, where it first
  /// appears: a child always wins over its ancestors, even one
  /// listed after it. Must not be empty.
  /// At most 64, of at most 4096 bytes each: more is a 400.
  pub environments: Vec<String>,
  /// Only export the requested environments' own local secrets,
  /// leaving out entries resolved through secret mappings and
  /// entries inherited from ancestor environments. For flows
  /// that edit local secrets and round trip through
  /// UpdateEnvironmentEnvFile (the API env editor, the terraform
  /// environment env file resource). Default: `false`.
  #[serde(default)]
  pub local_only: bool,
}

/// Response for [GetEnvironmentEnvFile].
#[typeshare]
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct GetEnvironmentEnvFileResponse {
  /// The environments' secrets in .env syntax.
  pub env_file: String,
}

crate::redact::debug_redacting!(GetEnvironmentEnvFileResponse {
  env_file: secret,
});

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetEnvironmentSecrets",
  description = "Export the merged secrets of one or more environments as structured entries",
  request_body(content = GetEnvironmentSecrets),
  responses(
    (status = 200, description = "The merged entries", body = [EnvironmentSecretEntry]),
    (status = 404, description = "Failed to find an environment", body = mogh_error::Serror),
    (status = 409, description = "A secret, or the credential of a secret mapping's provider, rests under an encryption key awaiting initialization", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn get_environment_secrets() {}

/// Export the merged secrets of one or more environments as
/// structured entries, one per secret name, ordered by name: the
/// same merge as [GetEnvironmentEnvFile] (each environment
/// expanded to its ancestor chain, mapping entries included, local
/// secrets outranking them, later environments winning
/// collisions, a child always over its ancestors) without the `.env` rendering, so values
/// arrive verbatim. For consumers that deliver secrets as
/// individual files (the periphery secret directory mount) or
/// otherwise need name / value pairs rather than a dotenv file.
/// Audited as a content read of every listed environment, like
/// the env file export. Response: [GetEnvironmentSecretsResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetEnvironmentSecretsResponse)]
#[error(mogh_error::Error)]
pub struct GetEnvironmentSecrets {
  /// The environments to export, each by id or path (`app/prod`),
  /// applied in order: later environments win on secret name
  /// collisions. Each is expanded to its ancestor chain (root
  /// first) beneath it, each environment kept once, where it first
  /// appears: a child always wins over its ancestors, even one
  /// listed after it. Must not be empty.
  /// At most 64, of at most 4096 bytes each: more is a 400.
  pub environments: Vec<String>,
  /// Only export the requested environments' own local secrets,
  /// leaving out entries resolved through secret mappings and
  /// entries inherited from ancestor environments.
  /// Default: `false`.
  #[serde(default)]
  pub local_only: bool,
}

/// Response for [GetEnvironmentSecrets].
#[typeshare]
pub type GetEnvironmentSecretsResponse = Vec<EnvironmentSecretEntry>;

/// One merged entry of [GetEnvironmentSecrets].
#[typeshare]
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct EnvironmentSecretEntry {
  /// The secret name.
  pub name: String,
  /// The secret value, verbatim.
  pub value: String,
  /// The secret's description, or for a mapping resolved entry a
  /// note naming the mapping.
  pub description: String,
}

crate::redact::debug_redacting!(EnvironmentSecretEntry {
  name,
  value: secret,
  description,
});

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetEnvironmentsFingerprint",
  description = "Cheap change detection over environments' secret material, remote mappings included",
  request_body(content = GetEnvironmentsFingerprint),
  responses(
    (status = 200, description = "The fingerprint", body = GetEnvironmentsFingerprintResponse),
    (status = 404, description = "Failed to find an environment", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn get_environments_fingerprint() {}

/// An opaque fingerprint over everything the environments' secret
/// material depends on: the resolved environment ids and their
/// ancestors (in order), every active local secret, the secret
/// mapping chains, and the mappings' remote store state (metadata
/// only — no secret value is read, and the read is not audited as
/// a content read). Any change that can alter what
/// GetEnvironmentEnvFile or interpolation would serve moves the
/// fingerprint, so pollers (periphery mounts) skip content reads
/// while it holds still.
/// Remote state is cached per mapping for the provider's
/// `cache_ttl_secs`, the same freshness content reads have.
/// Response: [GetEnvironmentsFingerprintResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetEnvironmentsFingerprintResponse)]
#[error(mogh_error::Error)]
pub struct GetEnvironmentsFingerprint {
  /// The environments, each by id or path (`app/prod`), in the
  /// order the consumer applies them. Each is expanded to its
  /// ancestor chain, whose secrets it inherits. May be empty.
  /// At most 64, of at most 4096 bytes each: more is a 400.
  #[serde(default)]
  pub environments: Vec<String>,
}

/// Response for [GetEnvironmentsFingerprint].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct GetEnvironmentsFingerprintResponse {
  /// Opaque hash of the environments' secret material. Compare
  /// for equality only.
  pub fingerprint: String,
  /// True when some mapping's remote state could not be
  /// fingerprinted (the store does not expose metadata to the
  /// configured credential, or the call failed): served values
  /// may then change without the fingerprint moving, so pollers
  /// must fall back to full reads.
  pub volatile: bool,
}

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListArchivedSecrets",
  description = "List archived secrets",
  request_body(content = ListArchivedSecrets),
  responses(
    (status = 200, description = "List of archived secrets", body = [SecretListItem]),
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
  /// At most 10 terms of at most 256 characters each: more is a
  /// 400.
  #[serde(default)]
  pub terms: Vec<String>,
  /// Paginate, with `limit` items per page. Default: `30`.
  /// An explicit `0` disables pagination, returning all items.
  pub limit: Option<u32>,
  /// The zero-indexed page to fetch. Default: `0` (the first page).
  pub page: Option<u32>,
}

/// Response for [ListArchivedSecrets].
#[typeshare]
pub type ListArchivedSecretsResponse = Vec<SecretListItem>;
