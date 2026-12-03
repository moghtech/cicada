use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::{
    environment::EnvironmentId,
    secret::{SecretEntity, SecretId, SecretListItem, SecretSortBy},
    secret_mapping::SecretMappingId,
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
    (status = 200, description = "The page of secrets (stored, and the names the environments' secret mappings serve), and the mappings that could not be read", body = ListSecretsResponse),
    (status = 400, description = "Too many or too long terms", body = mogh_error::Serror),
    (status = 403, description = "Users only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_secrets() {}

/// List secrets. Response: [ListSecretsResponse].
/// Users only (devices are refused). Clients only see the
/// environments they hold `secret:list` on: `environments` is
/// narrowed to those, and an empty `environments` lists them all.
///
/// Besides the stored secrets, each environment lists the names its
/// own secret mappings serve (`mapped`, read-only, with the mapping
/// serving each), as the env file export and the Vault API's LIST
/// carry them: `secret:list` material like the stored names. They
/// are read as the Vault API's LIST reads them (the provider
/// cache, else the remote store: a Map mode mapping fetches its
/// whole map, values included; a Path mode one its enumeration),
/// with the names an env file cannot carry left out. A stored
/// secret outranks a mapped name it shares (listed once, stored),
/// and the lowest mapping position holding a name serves it. Mapped
/// names are rows like the others: `terms` filter them by name,
/// every sort orders them with the stored ones (by the environment
/// path; by created / updated time the mapping's), and the page
/// counts them. A mapping that cannot be read (its provider down or
/// refusing, a key awaiting initialization) fails nothing: its
/// names are missing and `unread_mappings` names it. Inherited
/// names are not listed, as for stored secrets. `local_only` lists
/// the stored secrets alone, reading no provider.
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
  /// Only the stored secrets: leave out the names the
  /// environments' secret mappings serve, and read no provider (as
  /// the env file export's `local_only`). Default: `false`, mapped
  /// names included.
  #[serde(default)]
  pub local_only: bool,
}

/// Response for [ListSecrets].
#[typeshare]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ListSecretsResponse {
  /// The page: stored secrets, and the names the environments'
  /// secret mappings serve (`mapped`), in one order.
  pub secrets: Vec<SecretListItem>,
  /// The secret mappings of the listed environments that could not
  /// be read: their names are missing from `secrets` (on every
  /// page). Empty when every mapping was read, and with
  /// `local_only`.
  #[serde(default)]
  pub unread_mappings: Vec<UnreadSecretMapping>,
}

/// A secret mapping [ListSecrets] could not read, and why.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UnreadSecretMapping {
  /// The mapping.
  pub mapping: SecretMappingId,
  /// The mapping's name.
  pub mapping_name: String,
  /// The environment it serves.
  pub environment: EnvironmentId,
  /// The environment's path (`app/prod`).
  pub environment_name: String,
  /// The status the failure carries, as the Vault API's LIST
  /// answers it: 409 for a provider credential under a key awaiting
  /// initialization, 503 for a key's KMS out of reach, 400 for a
  /// refusal of the remote store, 508 for the Cicada provider hop
  /// limit, 500 otherwise.
  pub status: u16,
  /// The failure, as the Vault API's LIST reports it.
  pub error: String,
}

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
    (status = 409, description = "The secret's encryption key awaits initialization: its value cannot be read until it is initialized", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn get_secret() {}

/// Get a secret, with its decrypted data. FORBIDDEN without
/// `secret:read` on the secret's environment. An archived
/// secret, or one in an archived environment, is served to admins
/// only: to anyone else it is the 404 of a missing one. A secret
/// whose encryption key awaits initialization is a 409 naming the
/// key and the secret, never `data: null`, which a client could
/// take for an empty value (as [GetNode](super::GetNode) answers
/// a file). Response: [SecretEntity].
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
    (status = 400, description = "Not a secret id (a mapped name has none)", body = mogh_error::Serror),
    (status = 403, description = "Not a user client, or the environment is not granted", body = mogh_error::Serror),
    (status = 404, description = "Failed to find secret with given id (or it is archived, to a non admin)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn get_secret_info() {}

/// Get a secret's list info (name, environment, encryption key) by
/// id, without fetching or decrypting its data, for rendering
/// references cheaply. Users only (devices are refused), like
/// [ListSecrets]; FORBIDDEN without `secret:list` on the secret's
/// environment. Archived secrets are admins only, as on
/// [GetSecret]. A stored secret only, never `mapped`: a name a
/// secret mapping serves has no id ([ListSecrets] lists it with an
/// empty one, and an empty or unknown id is the 400 / 404 of any
/// other); its value is read through the env file exports or the
/// Vault API. Response: [GetSecretInfoResponse].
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
    (status = 403, description = "Needs secret:read on the environment", body = mogh_error::Serror),
    (status = 404, description = "Failed to find secret with given parameters", body = mogh_error::Serror),
    (status = 409, description = "The secret's encryption key awaits initialization: its value cannot be read until it is initialized", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn find_secret() {}

/// Find a secret by name and environment. Like [GetSecret], a
/// secret whose encryption key awaits initialization is a 409
/// naming the key and the secret, never `data: null`.
/// Response: [SecretEntity].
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

/// The most names that the `keys` of an environment read can have
/// ([GetEnvironmentEnvFile], [GetEnvironmentSecrets],
/// [GetEnvironmentsFingerprint]). Core answers `400` for more
/// ([check_keys]).
pub const MAX_KEYS: usize = 1024;

/// The longest name that the `keys` of an environment read can
/// have, in bytes. No secret has a longer name, and Core answers
/// `400` for one ([check_keys]).
pub const MAX_KEY_BYTES: usize = 1024;

/// The rule of [check_keys] that the `keys` of an environment read
/// break. It holds no name: each caller writes the error in its own
/// words, and a name can be too long for a line of a log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeysRefusal {
  /// More than [MAX_KEYS] names. The value is the number of names.
  TooMany(usize),
  /// A name of more than [MAX_KEY_BYTES] bytes. The value is the
  /// length of the first such name.
  TooLong(usize),
  /// A name with a NUL character. No secret has one, and the
  /// database of Core cannot compare such a name.
  Nul,
}

/// Examines the `keys` of an environment read with the rules of
/// Core: at most [MAX_KEYS] names, each of at most [MAX_KEY_BYTES]
/// bytes and with no NUL character. The result is the first rule
/// that `keys` breaks, in that sequence.
///
/// Core refuses a read that breaks one with `400`. Periphery (the
/// `keys=` of a mount spec) and the application loader (the `keys=`
/// of a `cicada://.env` path) examine the names of their
/// configuration with this function too. A selection that Core
/// cannot serve is then an error of the configuration, and not a
/// read that stops with an error at each try. The three examine one
/// set of rules, which cannot change in one place only.
pub fn check_keys<S: AsRef<str>>(
  keys: &[S],
) -> Result<(), KeysRefusal> {
  if keys.len() > MAX_KEYS {
    return Err(KeysRefusal::TooMany(keys.len()));
  }
  if let Some(key) =
    keys.iter().find(|key| key.as_ref().len() > MAX_KEY_BYTES)
  {
    return Err(KeysRefusal::TooLong(key.as_ref().len()));
  }
  if keys.iter().any(|key| key.as_ref().contains('\0')) {
    return Err(KeysRefusal::Nul);
  }
  Ok(())
}

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetEnvironmentEnvFile",
  description = "Export the secrets of one or more environments as a merged .env file",
  request_body(content = GetEnvironmentEnvFile),
  responses(
    (status = 200, description = "The env file", body = GetEnvironmentEnvFileResponse),
    (status = 400, description = "More than 64 environments, or one over 4096 bytes. More than 1024 keys, or one over 1024 bytes", body = mogh_error::Serror),
    (status = 403, description = "Needs secret:read on every environment (a client scoped to some sees a name it is not granted refused alike, whether or not it exists)", body = mogh_error::Serror),
    (status = 404, description = "Failed to find an environment", body = mogh_error::Serror),
    (status = 409, description = "A secret, or the credential of a secret mapping's provider, rests under an encryption key awaiting initialization. With keys, only a secret that the keys name", body = mogh_error::Serror),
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
  /// The names of the secrets to export. A name that the
  /// environments do not have gives no line, and no error. If the
  /// list is empty, the file has each secret. Default: empty.
  /// At most 1024 names, of at most 1024 bytes each: more is a 400.
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub keys: Vec<String>,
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
    (status = 400, description = "More than 64 environments, or one over 4096 bytes. More than 1024 keys, or one over 1024 bytes", body = mogh_error::Serror),
    (status = 403, description = "Needs secret:read on every environment (a client scoped to some sees a name it is not granted refused alike, whether or not it exists)", body = mogh_error::Serror),
    (status = 404, description = "Failed to find an environment", body = mogh_error::Serror),
    (status = 409, description = "A secret, or the credential of a secret mapping's provider, rests under an encryption key awaiting initialization. With keys, only a secret that the keys name", body = mogh_error::Serror),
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
  /// The names of the secrets to export. A name that the
  /// environments do not have gives no entry, and no error. If the
  /// list is empty, the result has each secret. Default: empty.
  /// At most 1024 names, of at most 1024 bytes each: more is a 400.
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub keys: Vec<String>,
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
    (status = 400, description = "More than 64 environments, or one over 4096 bytes. More than 1024 keys, or one over 1024 bytes", body = mogh_error::Serror),
    (status = 403, description = "Needs secret:read on every environment (a client scoped to some sees a name it is not granted refused alike, whether or not it exists)", body = mogh_error::Serror),
    (status = 404, description = "Failed to find an environment", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn get_environments_fingerprint() {}

/// An opaque fingerprint over everything the environments' secret
/// material depends on: the resolved environment ids and their
/// ancestors (in order), every active local secret, the secret
/// mapping chains, and the mappings' remote store state (no secret
/// value is returned, and the read is not audited as a content
/// read). Any change that can alter what
/// GetEnvironmentEnvFile or interpolation would serve moves the
/// fingerprint, so pollers (periphery mounts) skip content reads
/// while it holds still. With `keys`, the fingerprint is only for
/// an export with the same `keys`.
/// The remote state is read from metadata only. The exception is a
/// request with `keys` for a Map mode mapping, whose metadata cannot
/// tell which name changed: Core then reads the mapped secret once
/// for each change of it.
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
  /// The names of the secrets that are a part of the fingerprint.
  /// The fingerprint is then for an export with the same `keys`: a
  /// change of a different secret does not move it, also when a
  /// secret mapping gives that secret. A change of the mapping
  /// itself or of its provider moves each fingerprint. If the list
  /// is empty, each secret is a part of the fingerprint. Default:
  /// empty.
  /// At most 1024 names, of at most 1024 bytes each: more is a 400.
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub keys: Vec<String>,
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
    (status = 400, description = "Too many or too long search terms", body = mogh_error::Serror),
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

#[cfg(test)]
mod tests {
  use super::{KeysRefusal, MAX_KEY_BYTES, MAX_KEYS, check_keys};

  /// The rules of Core for the `keys` of an environment read, which
  /// Periphery and the loader examine with the same function: the
  /// number of names, the length of a name, and a NUL character, in
  /// that sequence. A name with no secret is no error.
  #[test]
  fn keys_follow_the_rules_of_core() {
    let names = |count: usize| {
      (0..count)
        .map(|index| format!("K{index}"))
        .collect::<Vec<_>>()
    };
    assert_eq!(check_keys::<&str>(&[]), Ok(()));
    assert_eq!(check_keys(&names(MAX_KEYS)), Ok(()));
    assert_eq!(
      check_keys(&names(MAX_KEYS + 1)),
      Err(KeysRefusal::TooMany(MAX_KEYS + 1))
    );
    assert_eq!(check_keys(&["n".repeat(MAX_KEY_BYTES)]), Ok(()));
    assert_eq!(
      check_keys(&["A".to_string(), "n".repeat(MAX_KEY_BYTES + 1)]),
      Err(KeysRefusal::TooLong(MAX_KEY_BYTES + 1))
    );
    for name in ["A\0B", "\0", "DB_PASSWORD\0"] {
      assert_eq!(
        check_keys(&["A", name]),
        Err(KeysRefusal::Nul),
        "{name:?}"
      );
    }
    // The first rule that the names break.
    let mut many = names(MAX_KEYS + 1);
    many[0] = "A\0B".to_string();
    assert_eq!(
      check_keys(&many),
      Err(KeysRefusal::TooMany(MAX_KEYS + 1))
    );
    assert_eq!(
      check_keys(&[
        "A\0B".to_string(),
        "n".repeat(MAX_KEY_BYTES + 1)
      ]),
      Err(KeysRefusal::TooLong(MAX_KEY_BYTES + 1))
    );
  }
}
