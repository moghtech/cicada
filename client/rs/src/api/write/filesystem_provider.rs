use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::write::CicadaWriteRequest,
  entities::{
    U64,
    encryption_key::EncryptionKeyId,
    filesystem_provider::{
      FilesystemProviderId, FilesystemProviderKind,
      FilesystemProviderRecord,
    },
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/CreateFilesystemProvider",
  description = "Create a new filesystem provider",
  request_body(content = CreateFilesystemProvider),
  responses(
    (status = 200, description = "The created filesystem provider", body = CreateFilesystemProviderResponse),
    (status = 403, description = "Admin only (the host path fields, `jwt_path` included, take a super admin)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn create_filesystem_provider() {}

/// Create a filesystem provider: a git host or another Cicada Core
/// (endpoint + credential) filesystems source their content from.
/// Point filesystems at its repositories / remote filesystems
/// afterwards with [crate::api::write::CreateFilesystem] /
/// [crate::api::write::UpdateFilesystem] `source`.
/// Admin only; the fields naming a path on the Core host
/// (`token_path`, an endpoint that is not an https URL) take a
/// super admin.
///
/// A `Cicada` provider is verified against the remote Core at
/// create (the credential must authenticate as an enabled remote
/// user, and the endpoint must not be this Core itself), else 400.
/// Response: [CreateFilesystemProviderResponse].
#[typeshare]
#[derive(Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(CreateFilesystemProviderResponse)]
#[error(mogh_error::Error)]
pub struct CreateFilesystemProvider {
  /// The name of the filesystem provider: trimmed, and not empty (400).
  pub name: String,
  /// The kind of filesystem provider. Default: `Git`.
  pub kind: Option<FilesystemProviderKind>,
  /// Git: the base https URL repository paths are appended to,
  /// eg. `https://github.com`. Cicada: the remote Core's address,
  /// eg. `https://cicada.example.com` (`http://` is allowed, but
  /// then the file contents travel unencrypted, and in api key mode
  /// the api secret too; never a local path, even for a super
  /// admin).
  ///
  /// Git: cleartext `http://` is refused (the token would go out
  /// unencrypted). URL userinfo is refused for every kind. The
  /// `https://<token>@github.com` shortcut is a 400, because the
  /// endpoint is served on to every client that can read a
  /// filesystem sourced from the provider (as its `link`). Put
  /// the token in `credential` / `token_path` instead.
  ///
  /// Git: an endpoint that is not an https URL (a local path or a
  /// `file://` URL, which git clones straight off the Core host)
  /// is super admin only (403 for other admins): it names a
  /// location on the Core host.
  pub endpoint: String,
  /// Cicada kind only (400 for Git): the remote api key
  /// (`K_…_K`), selecting api key auth — the credential then holds
  /// its secret (`S_…_S`), exchanged for short-lived api tokens.
  /// Omit it to authenticate with a signing key: the credential
  /// then holds the private key of a signing key of the remote user
  /// (base64 PKCS#8 or PEM), and every request is signed.
  pub credential_id: Option<String>,
  /// Seconds between automatic syncs of the filesystems sourced
  /// from this provider; `0` syncs only on
  /// [RefreshFilesystemProvider] /
  /// [crate::api::write::RefreshFilesystem]. Default: `300`.
  /// At most `3153600000` (100 years), else 400.
  pub poll_interval_secs: Option<U64>,
  /// The credential, stored on the database encrypted under
  /// `encryption_key`. Write-only: never returned by reads. At
  /// most one of `credential` / `token_path`. Git: the https
  /// token; omit both for public repositories. Cicada: the api
  /// secret (with `credential_id`) or the signing key's private
  /// key; one of the two is required.
  pub credential: Option<String>,
  /// The encryption key for `credential`. Defaults to the instance
  /// default key. Only valid with `credential`.
  pub encryption_key: Option<EncryptionKeyId>,
  /// Path to a file on the Core host holding the credential,
  /// read on use (so the file can be rotated externally). At most
  /// one of `credential` / `token_path`.
  ///
  /// Super admin only (403 for other admins): Core reads the file
  /// and sends its contents to `endpoint` (as the git basic auth
  /// password, or the remote Cicada api secret), so the path could
  /// otherwise pass on any file Core can read, such as its own JWT
  /// secret, database password or Disk key files.
  pub token_path: Option<String>,
  /// Cicada kind only. Authenticate with a workload identity
  /// instead of a credential: the path of a file on the Core host
  /// holding a JWT the platform issues and rotates (a projected
  /// Kubernetes service account token), read on use and exchanged
  /// at the remote Core's `/auth/token`, where a trusted issuer
  /// rule names the workload user. `credential_id` must be absent,
  /// and `credential` / `token_path` cannot be combined with it.
  /// Super admin only (403), like `token_path`: Core sends the
  /// file's contents to the endpoint.
  pub jwt_path: Option<String>,
}

crate::redact::debug_redacting!(CreateFilesystemProvider {
  name,
  kind,
  endpoint,
  credential_id,
  poll_interval_secs,
  credential: secret,
  encryption_key,
  token_path,
  jwt_path,
});

/// Response for [CreateFilesystemProvider].
#[typeshare]
pub type CreateFilesystemProviderResponse = FilesystemProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdateFilesystemProvider",
  description = "Update a filesystem provider",
  request_body(content = UpdateFilesystemProvider),
  responses(
    (status = 200, description = "The updated filesystem provider", body = UpdateFilesystemProviderResponse),
    (status = 403, description = "Admin only (some changes take a super admin)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_filesystem_provider() {}

/// Update a filesystem provider. Fields left null are unchanged.
/// Changes affecting how the repositories are reached (endpoint,
/// credential) trigger an immediate sync of the sourced
/// filesystems. Admin only; setting or changing a field that
/// names a path on the Core host (`token_path`, an endpoint that
/// is not an https URL) takes a super admin, clearing one does
/// not.
///
/// Changing `endpoint` on a provider holding a credential needs
/// it again in the same request, since the stored one is never
/// sent to a new endpoint (it could otherwise be pointed at a
/// server that collects it): a non-empty `credential`, or from a
/// super admin `token_path`, even unchanged, or dropping it with
/// `clear_credential: true` (nothing stored then reaches the new
/// endpoint). Otherwise the update is refused (400). A plain admin
/// cannot send a path (the stored one sent back is no change, but
/// does not count), so re-enters the token inline. Sending the
/// stored endpoint back is no change and needs nothing. A provider
/// holding no credential (public repositories) changes its
/// endpoint freely.
///
/// Cicada providers: changing `credential_id` (another remote api
/// key, or the auth mode: setting it on a signing key provider,
/// clearing it with `""` on an api key provider) needs the
/// credential again in the same request (a non-empty `credential`,
/// or from a super admin `token_path`), else 400: the stored
/// credential belongs to the old key or mode. A Cicada provider
/// whose endpoint or credential changes is verified against the
/// remote before the update is stored, like at create.
/// Response: [UpdateFilesystemProviderResponse].
#[typeshare]
#[derive(Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateFilesystemProviderResponse)]
#[error(mogh_error::Error)]
pub struct UpdateFilesystemProvider {
  /// The filesystem provider ID
  pub id: FilesystemProviderId,
  /// The name of the filesystem provider
  #[serde(skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  /// Update the base URL. URL userinfo
  /// (`https://<token>@github.com`) is refused with 400, like at
  /// create: the token belongs in `credential` / `token_path`.
  /// Git: cleartext `http://` is refused with 400, and an endpoint
  /// that is not an https URL (a local path or a `file://` URL) is
  /// super admin only (403), like at create. Cicada: `http://` or
  /// `https://`, never a local path.
  ///
  /// A new value (compared trimmed, without a trailing `/`; the
  /// stored value sent back is no change) on a provider holding a
  /// credential needs `credential`, from a super admin
  /// `token_path` (even unchanged), or `clear_credential: true` in
  /// the same request, else 400: the stored credential is never
  /// sent to a new endpoint.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub endpoint: Option<String>,
  /// Cicada kind only (400 for Git, where only `""` is accepted,
  /// as a no-op): update the remote api key (`K_…_K`). An empty
  /// string clears it, switching the provider to signing key
  /// auth. See the auth mode rule above.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub credential_id: Option<String>,
  /// Update the automatic sync interval, in seconds
  /// (`0` = manual Refresh only). At most `3153600000`
  /// (100 years), else 400.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub poll_interval_secs: Option<U64>,
  /// Store an inline credential on the database (encrypted under
  /// `encryption_key` when given, else the provider's current
  /// key, else the instance default key), switching the
  /// provider off `token_path`. Cannot be combined with
  /// `token_path`.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub credential: Option<String>,
  /// The encryption key for `credential`. Only valid alongside
  /// `credential`; use [UpdateFilesystemProviderEncryptionKey] to
  /// move a stored credential to another key.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub encryption_key: Option<EncryptionKeyId>,
  /// Update the path to the credential file on the Core host,
  /// switching the provider off (and clearing) any stored inline
  /// credential. Cannot be combined with `credential`. Super
  /// admin only (403 for other admins), like at create.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub token_path: Option<String>,
  /// Cicada kind only. Switch the provider to a workload identity
  /// (see [CreateFilesystemProvider::jwt_path]), clearing a stored
  /// inline credential, `token_path` and `credential_id`. An empty
  /// string clears
  /// it: the request must then carry a credential. Setting or
  /// changing it takes a super admin (403); any admin may clear
  /// it. A new endpoint on a provider holding one needs it sent
  /// again, like a credential.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub jwt_path: Option<String>,
  /// Git only (400 for Cicada, which always needs one): clear the
  /// credential entirely (public repositories): drops any stored
  /// inline credential and `token_path` (any admin). Accepted
  /// alongside a new `endpoint` in place of the credential, since
  /// nothing stored is left to reach it. Cannot be combined with
  /// `credential` / `token_path` (400).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub clear_credential: Option<bool>,
}

crate::redact::debug_redacting!(UpdateFilesystemProvider {
  id,
  name,
  endpoint,
  credential_id,
  poll_interval_secs,
  credential: secret,
  encryption_key,
  token_path,
  jwt_path,
  clear_credential,
});

/// Response for [UpdateFilesystemProvider].
#[typeshare]
pub type UpdateFilesystemProviderResponse = FilesystemProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdateFilesystemProviderEncryptionKey",
  description = "Update the encryption key of a filesystem provider's inline credential",
  request_body(content = UpdateFilesystemProviderEncryptionKey),
  responses(
    (status = 200, description = "The updated filesystem provider", body = UpdateFilesystemProviderEncryptionKeyResponse),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_filesystem_provider_encryption_key() {}

/// Move a filesystem provider's stored inline credential onto
/// another encryption key, re-encrypting its envelope key with
/// the new master key. No-op for providers without a stored
/// credential. The key must exist and be active (400 for an
/// archived one). Admin only.
///
/// Compare-and-swap on the credential it read. An
/// [UpdateFilesystemProvider] storing a fresh credential in
/// between makes this fail with 409 rather than reverting it.
/// Just retry in this case.
/// Response: [UpdateFilesystemProviderEncryptionKeyResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateFilesystemProviderEncryptionKeyResponse)]
#[error(mogh_error::Error)]
pub struct UpdateFilesystemProviderEncryptionKey {
  /// The filesystem provider ID
  pub id: FilesystemProviderId,
  /// The new encryption key ID
  pub encryption_key: EncryptionKeyId,
}

/// Response for [UpdateFilesystemProviderEncryptionKey].
#[typeshare]
pub type UpdateFilesystemProviderEncryptionKeyResponse =
  FilesystemProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/RotateFilesystemProviderEnvelopeKey",
  description = "Rotate the envelope key of a filesystem provider's inline credential",
  request_body(content = RotateFilesystemProviderEnvelopeKey),
  responses(
    (status = 200, description = "The updated filesystem provider", body = RotateFilesystemProviderEnvelopeKeyResponse),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn rotate_filesystem_provider_envelope_key() {}

/// Re-encrypt a filesystem provider's stored inline credential
/// with a freshly generated envelope key. No-op for providers
/// without a stored credential. Admin only.
///
/// Compare-and-swap on the credential it read: an
/// [UpdateFilesystemProvider] storing a fresh credential in
/// between makes this fail with 409 rather than reverting it.
/// Just retry in this case.
/// Response: [RotateFilesystemProviderEnvelopeKeyResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(RotateFilesystemProviderEnvelopeKeyResponse)]
#[error(mogh_error::Error)]
pub struct RotateFilesystemProviderEnvelopeKey {
  /// The filesystem provider ID
  pub id: FilesystemProviderId,
}

/// Response for [RotateFilesystemProviderEnvelopeKey].
#[typeshare]
pub type RotateFilesystemProviderEnvelopeKeyResponse =
  FilesystemProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/RefreshFilesystemProvider",
  description = "Sync a filesystem provider's claims now",
  request_body(content = RefreshFilesystemProvider),
  responses(
    (status = 200, description = "The refreshed filesystem provider", body = RefreshFilesystemProviderResponse),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn refresh_filesystem_provider() {}

/// Fetch the provider's repositories and sync every filesystem
/// sourced from it now, instead of waiting for the next poll.
/// Per-filesystem failures land in the sources' status and
/// summarize into the returned error. Admin only.
/// Response: [RefreshFilesystemProviderResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(RefreshFilesystemProviderResponse)]
#[error(mogh_error::Error)]
pub struct RefreshFilesystemProvider {
  /// The filesystem provider id
  pub id: FilesystemProviderId,
}

/// Response for [RefreshFilesystemProvider].
#[typeshare]
pub type RefreshFilesystemProviderResponse = FilesystemProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/TestFilesystemProvider",
  description = "Test a filesystem provider against its repository",
  request_body(content = TestFilesystemProvider),
  responses(
    (status = 200, description = "The test result", body = TestFilesystemProviderResponse),
    (status = 400, description = "The verification failed: the remote refused, or could not be reached", body = mogh_error::Serror),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 409, description = "The stored credential rests under an encryption key awaiting initialization", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn test_filesystem_provider() {}

/// Test a filesystem provider against one of its sources.
/// Git: lists the remote's branches and tags, verifying the
/// endpoint, credentials and repository. Cicada: verifies the
/// endpoint and the credential against the remote Core, and, when
/// `repo` is given, that the remote filesystem is readable
/// (`refs` is then empty). A failed verification is a 400 (the
/// remote refused, or could not be reached), a stored credential
/// under an encryption key awaiting initialization a 409. Admin
/// only.
/// Response: [TestFilesystemProviderResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(TestFilesystemProviderResponse)]
#[error(mogh_error::Error)]
pub struct TestFilesystemProvider {
  /// The filesystem provider ID
  pub id: FilesystemProviderId,
  /// The source to test. Git: the repository path, appended to
  /// the provider's endpoint, eg. `org/configs` (required).
  /// Cicada: a remote filesystem id or name, or empty to test only
  /// the connection and the credential.
  #[serde(default)]
  pub repo: String,
}

/// Response for [TestFilesystemProvider].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TestFilesystemProviderResponse {
  /// The remote's refs (`HEAD`, `refs/heads/...`,
  /// `refs/tags/...`). Git only: always empty for Cicada.
  pub refs: Vec<String>,
}

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/DeleteFilesystemProvider",
  description = "Delete a filesystem provider",
  request_body(content = DeleteFilesystemProvider),
  responses(
    (status = 200, description = "The deleted filesystem provider", body = DeleteFilesystemProviderResponse),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 404, description = "Filesystem provider not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn delete_filesystem_provider() {}

/// Delete a filesystem provider.
/// Response: [DeleteFilesystemProviderResponse].
///
/// An active provider is moved to the archive, where syncing
/// stops but the filesystem sources pointing at it are kept (the
/// filesystems stay read-only with their last synced content),
/// and from which it can be restored
/// ([RestoreFilesystemProvider]) or deleted again. Deleting an
/// already archived provider removes it permanently, releasing
/// the sources (the filesystems become ordinary writable
/// filesystems with their current content). Either way, a sync of
/// the provider in flight finishes first. Admin only.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(DeleteFilesystemProviderResponse)]
#[error(mogh_error::Error)]
pub struct DeleteFilesystemProvider {
  /// The filesystem provider id
  pub id: FilesystemProviderId,
}

/// Response for [DeleteFilesystemProvider].
#[typeshare]
pub type DeleteFilesystemProviderResponse = FilesystemProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/BatchDeleteFilesystemProviders",
  description = "Batch delete many filesystem providers.",
  request_body(content = BatchDeleteFilesystemProviders),
  responses(
    (status = 200, description = "The deleted filesystem providers", body = [FilesystemProviderRecord]),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_delete_filesystem_providers() {}

/// Batch delete filesystem providers, with the same
/// archive-before-delete semantics as [DeleteFilesystemProvider]
/// applied to each provider. Admin only.
/// Response: [BatchDeleteFilesystemProvidersResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchDeleteFilesystemProvidersResponse)]
#[error(mogh_error::Error)]
pub struct BatchDeleteFilesystemProviders {
  /// The filesystem provider IDs
  pub ids: Vec<FilesystemProviderId>,
}

/// Response for [BatchDeleteFilesystemProviders].
#[typeshare]
pub type BatchDeleteFilesystemProvidersResponse =
  Vec<FilesystemProviderRecord>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/RestoreFilesystemProvider",
  description = "Restore an archived filesystem provider",
  request_body(content = RestoreFilesystemProvider),
  responses(
    (status = 200, description = "The restored filesystem provider", body = RestoreFilesystemProviderResponse),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 404, description = "Filesystem provider not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn restore_filesystem_provider() {}

/// Restore an archived filesystem provider, resuming its syncs
/// (the filesystem sources were kept through the archive). If an
/// active provider took the name, the restored provider is
/// renamed with a ` (restored)` suffix. Admin only.
/// Response: [RestoreFilesystemProviderResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(RestoreFilesystemProviderResponse)]
#[error(mogh_error::Error)]
pub struct RestoreFilesystemProvider {
  /// The filesystem provider id
  pub id: FilesystemProviderId,
}

/// Response for [RestoreFilesystemProvider].
#[typeshare]
pub type RestoreFilesystemProviderResponse = FilesystemProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/BatchRestoreFilesystemProviders",
  description = "Batch restore many archived filesystem providers.",
  request_body(content = BatchRestoreFilesystemProviders),
  responses(
    (status = 200, description = "The restored filesystem providers", body = [FilesystemProviderRecord]),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_restore_filesystem_providers() {}

/// Batch restore archived filesystem providers. Admin only.
/// Response: [BatchRestoreFilesystemProvidersResponse].
///
/// Restores apply per id in order (see
/// [RestoreFilesystemProvider]), all or nothing: any failure rolls
/// back the whole batch.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchRestoreFilesystemProvidersResponse)]
#[error(mogh_error::Error)]
pub struct BatchRestoreFilesystemProviders {
  /// The filesystem provider IDs
  pub ids: Vec<FilesystemProviderId>,
}

/// Response for [BatchRestoreFilesystemProviders].
#[typeshare]
pub type BatchRestoreFilesystemProvidersResponse =
  Vec<FilesystemProviderRecord>;
