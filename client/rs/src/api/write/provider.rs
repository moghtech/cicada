use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::write::CicadaWriteRequest,
  entities::{
    U64,
    encryption_key::EncryptionKeyId,
    provider::{ProviderId, ProviderKind, ProviderRecord},
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/CreateProvider",
  description = "Create a new provider",
  request_body(content = CreateProvider),
  responses(
    (status = 200, description = "The created provider", body = CreateProviderResponse),
    (status = 400, description = "Invalid config (eg. a field the kind does not take, a Vault namespace / mount written with surrounding slashes, a workload identity `jwt_path` combined with a credential or without its kind's companions), or the verification failed", body = mogh_error::Serror),
    (status = 403, description = "Needs provider:create, and encryption_key:attach on a chosen key (the credential file paths, `jwt_path` and a Git endpoint that is not an https URL take an admin)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn create_provider() {}

/// Create a provider: the connection (endpoint + credential) to an
/// external system, whose `kind` decides what it serves (see
/// [ProviderRecord]). Vault / Barbican / Cicada credentials are
/// verified against the remote before the provider is created
/// (OvhKms has no permission-free probe: creating the first key
/// exercises the KMS; a Git host is verified per repository, see
/// [TestRepository]; a Cicada endpoint must be another Core, not
/// this one). Link resources to it afterwards: encryption keys with
/// [crate::api::write::CreateEncryptionKey], secret mappings with
/// [crate::api::write::CreateSecretMapping], filesystems with
/// [crate::api::write::CreateFilesystem].
/// Needs `provider:create`, and `encryption_key:attach` on a chosen
/// `encryption_key`. The fields naming a path on the Core host
/// (`token_path`, `certificate_path`, `certificate_key_path`,
/// `jwt_path`, a Git endpoint that is not an https URL) take an
/// admin.
/// Response: [CreateProviderResponse].
#[typeshare]
#[derive(Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(CreateProviderResponse)]
#[error(mogh_error::Error)]
pub struct CreateProvider {
  /// The name of the provider: trimmed, and not empty (400).
  pub name: String,
  /// The kind of provider.
  pub kind: ProviderKind,
  /// For OvhKms kind (required), the regional KMS REST endpoint,
  /// eg. `https://eu-west-rbx.okms.ovh.net`.
  /// For Barbican kind (required), the Key Manager endpoint,
  /// eg. `https://keymanager.example.com:9311`.
  /// For Vault kind (required), the server address,
  /// eg. `https://vault.example.com:8200`.
  /// For Cicada kind (required), the remote Core's address,
  /// eg. `https://cicada.example.com` (`http://` is allowed, but
  /// then the secret values, file contents and key material travel
  /// unencrypted; never a local path, even for an admin).
  /// For Git kind (required), the base https URL repository paths
  /// are appended to, eg. `https://github.com`.
  ///
  /// Endpoints must not carry URL userinfo
  /// (`scheme://user:password@host`): 400. The credential belongs
  /// in `credential` / `token_path`. An endpoint is far less
  /// guarded (it reaches error messages and `provider:read` reads).
  ///
  /// Git: cleartext `http://` is refused (the token would go out
  /// unencrypted), and an endpoint that is not an https URL (a
  /// local path or a `file://` URL, which git clones straight off
  /// the Core host) is admin only (403 otherwise): it
  /// names a location on the Core host. The other kinds allow
  /// `http://` (an in-cluster OpenBao over plain http is a common
  /// and contained deployment), warned on.
  pub endpoint: String,
  /// Barbican kind (required): the Keystone identity endpoint
  /// used to authenticate, eg. `https://keystone.example.com:5000`.
  /// OvhKms kind (optional, with `credential_id`): the OAuth2 token
  /// endpoint the service account logs in at, by default
  /// `https://www.ovh.com/auth/oauth2/token` (the EU region).
  /// No URL userinfo, like `endpoint`. 400 on other kinds.
  pub auth_endpoint: Option<String>,
  /// OvhKms kind only (required). The KMS (okms) domain id (UUID).
  /// Fixed at creation: the wrapped keys are bound to the domain.
  pub kms_id: Option<String>,
  /// For Barbican kind (required), the Keystone application
  /// credential id (UUID).
  /// For Vault kind (optional), the AppRole role id. The provider
  /// then logs in through `auth/approle/login` and the credential
  /// holds the secret id.
  /// For OvhKms kind (optional), the OAuth2 client id of a service
  /// account: the credential then holds its client secret, which
  /// Core exchanges at `auth_endpoint` for short-lived access
  /// tokens (a certificate cannot be combined with it).
  /// For Cicada kind (optional), the remote api key (`K_…_K`),
  /// selecting api key auth: the credential then holds its secret
  /// (`S_…_S`), exchanged for short-lived api tokens. Omit it to
  /// authenticate with a signing key: the credential then holds
  /// the private key of a signing key of the remote user (base64
  /// PKCS#8 or PEM), and every request is signed.
  /// 400 on Git kind.
  pub credential_id: Option<String>,
  /// Vault kind only (optional; 400 on other kinds): the Vault
  /// namespace the provider works in, sent as `X-Vault-Namespace`
  /// with every request, the login included: eg. `admin` on HCP
  /// Vault Dedicated, or `admin/team-a`. Absent or empty: the root
  /// namespace.
  ///
  /// Like `kv_mount` and `auth_mount`: written without
  /// surrounding slashes or whitespace, each segment plain (no `.`,
  /// `..` or empty segment, no `%`, `?`, `#`, `\` or control
  /// characters; the namespace in printable ASCII), else 400.
  pub namespace: Option<String>,
  /// Vault kind only (optional): the path the KV v2 secrets engine
  /// is mounted at, for a mount at a nested path, eg. `teams/a`:
  /// the `path` of each key and mapping on the provider is then
  /// the location under it. Absent or empty: the first segment of
  /// the `path` names the mount (`secret/cicada/key`).
  pub kv_mount: Option<String>,
  /// Vault kind only (optional): the path the auth method is
  /// mounted at, starting with `auth/` (400 otherwise), of the
  /// AppRole login (with `credential_id`) or the JWT login (with
  /// `jwt_path`): Core logs in at `{auth_mount}/login`, eg.
  /// `auth/team-approle`. Absent or empty: `auth/approle` for
  /// AppRole, `auth/kubernetes` for a JWT.
  pub auth_mount: Option<String>,
  /// Vault kind only, with `jwt_path` (required then, 400
  /// otherwise): the role of the JWT login.
  pub role: Option<String>,
  /// The provider credential, stored on the database encrypted
  /// under `encryption_key`: for OvhKms, the bearer token, or the
  /// service account's client secret when `credential_id` is set;
  /// for Barbican, the application credential secret; for Vault,
  /// the token, or the AppRole secret id when `credential_id` is
  /// set; for Cicada, the api secret or the signing key's private
  /// key; for Git, the https token (optional: public repositories
  /// need none). Write-only: never returned by reads. Cannot be
  /// combined with the credential file path fields, nor with
  /// `jwt_path`.
  pub credential: Option<String>,
  /// OvhKms kind only: the mTLS access certificate PEM, stored on
  /// the database encrypted under `encryption_key`. May also hold
  /// the private key (combined PEM) when `certificate_key` is not
  /// passed. Write-only. Cannot be combined with the credential
  /// file path fields.
  pub certificate: Option<String>,
  /// OvhKms kind only: the private key PEM for `certificate`,
  /// when it is not combined into it. Write-only.
  pub certificate_key: Option<String>,
  /// The bootstrap key the inline credential is encrypted under,
  /// any kind (an External one chains this provider behind its
  /// provider). Omitted: the default key, as for environments and
  /// filesystems. Only valid alongside `credential` /
  /// `certificate` (400 otherwise).
  pub encryption_key: Option<EncryptionKeyId>,
  /// Path to a file on the Core host containing the credential
  /// `credential` would hold inline, read on use (so the file can
  /// be rotated externally): for OvhKms a bearer token (one of
  /// this / `certificate_path` required), for Barbican the
  /// application credential secret, for Vault the Vault token or
  /// AppRole secret id, for Cicada the api secret or the signing
  /// key's private key, for Git the https token. Alternatively
  /// store the credential inline: see `credential`.
  ///
  /// The credential file path fields (this, `certificate_path`,
  /// `certificate_key_path`) are admin only (403 otherwise): Core
  /// reads the files and sends their contents to `endpoint` /
  /// `auth_endpoint`, so a path could otherwise pass on any file
  /// Core can read, such as its own JWT secret, database password
  /// or Disk key files.
  pub token_path: Option<String>,
  /// OvhKms kind only (one of `token_path` / `certificate_path`
  /// required). Path to a PEM file on the Core host containing the
  /// mTLS access certificate. May also hold the private key
  /// (combined PEM) when `certificate_key_path` is not set.
  /// Admin only (403), like `token_path`.
  pub certificate_path: Option<String>,
  /// OvhKms kind only (optional). Path to a PEM file on the Core
  /// host containing the private key for the mTLS access
  /// certificate, when it is not combined into `certificate_path`.
  /// Admin only (403), like `token_path`.
  pub certificate_key_path: Option<String>,
  /// Barbican kind only, with `jwt_path` (required then): the
  /// identity provider id of Keystone's federated login.
  pub federation_idp: Option<String>,
  /// Barbican kind only, with `jwt_path`: the federation protocol
  /// id. Absent or empty: `openid`.
  pub federation_protocol: Option<String>,
  /// Barbican kind only, with `jwt_path` (required then): the
  /// project id the Keystone token is scoped to.
  pub project_id: Option<String>,
  /// Authenticate with a workload identity instead of a
  /// credential: the path of a file on the Core host holding a JWT
  /// the platform issues and rotates (a projected Kubernetes
  /// service account token, a SPIFFE JWT-SVID), read on use.
  /// Vault kind: the provider logs in at `auth_mount`
  /// (`auth/kubernetes` by default) as `role` (required). Cicada
  /// kind: the token is exchanged at the remote Core's
  /// `/auth/token`, where a trusted issuer rule names the workload
  /// user (`credential_id` must be absent). Barbican kind: the
  /// token is presented to Keystone's federated login
  /// (`federation_idp` and `project_id` required, `credential_id`
  /// absent). 400 on OvhKms and Git. Cannot be combined with
  /// `credential` / `certificate` or the credential file paths:
  /// the provider holds no credential. Admin only (403),
  /// like the credential file paths: Core sends the file's
  /// contents to the endpoint.
  pub jwt_path: Option<String>,
  /// Secrets served through the provider (Vault, Barbican, Cicada
  /// kinds): how long fetched values are served from the Core
  /// memory cache before being fetched again, in seconds.
  /// Default: `120`. At most `9223372036854775807` (the largest
  /// signed 64 bit integer), else 400. Refused (400) on a kind
  /// serving no secrets (OvhKms, Git).
  pub cache_ttl_secs: Option<U64>,
  /// Filesystems synced from the provider (Git, Cicada kinds):
  /// seconds between automatic syncs; `0` syncs only on
  /// [RefreshProvider] / [crate::api::write::RefreshFilesystem].
  /// Default: `300`. At most `3153600000` (100 years), else 400.
  /// Refused (400) on a kind serving no filesystems (OvhKms,
  /// Barbican, Vault).
  pub poll_interval_secs: Option<U64>,
}

crate::redact::debug_redacting!(CreateProvider {
  name,
  kind,
  endpoint,
  auth_endpoint,
  kms_id,
  credential_id,
  namespace,
  kv_mount,
  auth_mount,
  role,
  credential: secret,
  certificate: secret,
  certificate_key: secret,
  encryption_key,
  token_path,
  certificate_path,
  certificate_key_path,
  federation_idp,
  federation_protocol,
  project_id,
  jwt_path,
  cache_ttl_secs,
  poll_interval_secs,
});

/// Response for [CreateProvider].
#[typeshare]
pub type CreateProviderResponse = ProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdateProvider",
  description = "Update a provider",
  request_body(content = UpdateProvider),
  responses(
    (status = 200, description = "The updated provider", body = UpdateProviderResponse),
    (status = 400, description = "Invalid config (eg. a field the kind does not take, a Vault namespace / mount written with surrounding slashes, a workload identity `jwt_path` combined with a credential, or cleared without one), or a new endpoint without the credential", body = mogh_error::Serror),
    (status = 403, description = "Needs provider:update; a connection change provider:connect instead, and encryption_key:custody on every key living on the provider (path fields, and a provider the app secrets load through, take an admin)", body = mogh_error::Serror),
    (status = 409, description = "The stored credential or endpoint changed since it was read: retry", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_provider() {}

/// Update a provider. Fields left null are unchanged; an empty
/// string clears the fields documented so (the credential id, the
/// credential file paths and the inline credential parts). The
/// result must still hold a usable credential for the kind (a Git
/// provider may hold none), or the update is refused (400), also
/// when concurrent updates together would leave none. An update
/// keeping a stored inline credential part is refused (409, retry)
/// when the stored credential changed since it was read, or, when
/// it sends `endpoint` / `auth_endpoint`, the endpoint moved since
/// it was read (the kept part would reach an endpoint it was never
/// entered for). An update by anyone but an admin re-sending a
/// connection field unchanged is refused (409, retry) when a
/// concurrent update changed that field, so the stale value never
/// reverts it. Changes apply the next time a key on the provider
/// loads (keys already loaded stay cached; Uninitialize one to force
/// a reload), drop the cached values of the provider's mappings,
/// and sync the filesystems sourced from it when they change how
/// the repositories are reached.
///
/// Each part needs its capability on the provider: the name, the
/// cache and poll intervals and the bootstrap `encryption_key`
/// `provider:update`, a change of its connection or credential
/// `provider:connect`. The connection is `endpoint`,
/// `auth_endpoint`, `credential_id`, the Vault `namespace`,
/// `kv_mount` and `auth_mount`, the login settings (`role`,
/// `federation_idp`, `federation_protocol`, `project_id`), the
/// inline `credential` / `certificate` / `certificate_key` (any
/// sent, cleared included), the credential file paths, `jwt_path`
/// and `clear_credential`. The request needs one of its parts'
/// capabilities (403 otherwise). While any encryption key lives on
/// the provider (archived ones included), a connection change also
/// needs `encryption_key:custody` on each of them (403): every load
/// of those keys goes through its endpoint, which is handed their
/// location on the KMS (a Cicada provider: the wrapped key blob).
/// A new bootstrap `encryption_key` needs `encryption_key:attach`
/// on it. A rename and the cache and poll intervals need nothing
/// more.
///
/// Setting or changing a field that names a path on the Core host
/// (a credential file path, `jwt_path`, a Git endpoint that is not
/// an https URL) takes an admin (403); clearing one (an empty
/// string) does not. Changing anything but the name and the cache
/// and poll intervals of a provider the app key (or a key holding a
/// login provider's client secret) loads through, directly or down
/// its chain, takes an admin too (403): it decides whether the
/// login providers' client secrets can be read.
///
/// Changing `endpoint`, or a Barbican or OvhKms provider's
/// `auth_endpoint`, needs the credential again in the same
/// request, since the
/// stored one is never sent to a new endpoint (it could otherwise
/// be pointed at a server that collects it). Sending the stored
/// value back (compared trimmed, without a trailing `/`) is no
/// change and needs nothing. Either inline, as a non-empty
/// `credential` (for OvhKms, a complete credential on its own: the
/// token in `credential`, or `certificate` with its private key,
/// combined or as `certificate_key`), with `encryption_key` when
/// the provider is on files. With the endpoint moving, the stored
/// OvhKms parts are not merged in: the parts sent replace the
/// stored credential, so a token sent alone drops a stored
/// certificate. Or, from an admin, the credential file paths,
/// even unchanged: every path the provider stores (`token_path`,
/// `certificate_path`, `certificate_key_path`) sent again or
/// cleared (an empty string), since one left out would still be
/// sent to the new endpoint. Or, on a Git provider, dropping the
/// credential with `clear_credential: true` (nothing stored then
/// reaches the new endpoint). Otherwise the update is refused
/// (400, not naming a missing path). Only an admin sends a path
/// (the stored one sent back is no change, but does not count), so
/// anyone else re-enters the credential inline.
///
/// Cicada providers: changing `credential_id` (another remote api
/// key, or the auth mode: setting it on a provider in signing key
/// mode, clearing it with `""` on one in api key mode) needs the
/// credential again in the same way, else 400: the stored one
/// belongs to the old key or mode.
///
/// Connection changes store unverified, so a provider stays
/// repairable while its remote is down: run [TestProvider] after
/// one to prove the stored connection.
/// Response: [UpdateProviderResponse].
#[typeshare]
#[derive(Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateProviderResponse)]
#[error(mogh_error::Error)]
pub struct UpdateProvider {
  /// The provider ID
  pub id: ProviderId,
  /// The name of the provider
  #[serde(skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  /// Update the endpoint. No URL userinfo
  /// (`scheme://user:password@host`): 400, the credential belongs
  /// in `credential` / `token_path`. Git: cleartext `http://` is
  /// refused with 400, and an endpoint that is not an https URL
  /// (a local path or a `file://` URL) is admin only (403),
  /// like at create. Cicada: `http://` or `https://`, never a
  /// local path.
  ///
  /// A new value (compared trimmed, without a trailing `/`; the
  /// stored value sent back is no change) needs the credential
  /// again in the same request, else 400: see [UpdateProvider].
  #[serde(skip_serializing_if = "Option::is_none")]
  pub endpoint: Option<String>,
  /// Barbican kind: update the Keystone identity endpoint. OvhKms
  /// kind: update the service account's token endpoint, or clear
  /// it with an empty string (back to the EU default; refused
  /// while no `credential_id` is set). No URL userinfo, like
  /// `endpoint`. The credential is sent there, so a new value
  /// needs the credential again in the same request too, else 400.
  /// 400 on other kinds.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub auth_endpoint: Option<String>,
  /// Update the Keystone application credential id / Vault AppRole
  /// role id / OvhKms service account client id / Cicada remote
  /// api key. An empty string clears it (Vault and OvhKms, and
  /// Cicada, switching to signing key auth — Barbican requires
  /// one); an absent field leaves it unchanged. On a Cicada
  /// provider any change (set, changed or cleared) needs the
  /// credential again in the same request, like an endpoint move.
  /// 400 on Git (where only `""` is accepted, as a no-op).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub credential_id: Option<String>,
  /// Vault kind only: update the namespace (see
  /// [CreateProvider::namespace]'s rules). An empty string clears
  /// it (the root namespace); an absent field leaves it unchanged.
  /// The keys and mappings on the provider are read in the new
  /// namespace.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub namespace: Option<String>,
  /// Vault kind only: update the KV v2 mount path. An empty string
  /// clears it (the first segment of a key's or mapping's `path`
  /// names the mount); an absent field leaves it unchanged. Every
  /// key and mapping on the provider is read under the new mount:
  /// its stored `path` is not rewritten.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub kv_mount: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  /// Vault kind only: update the auth method's mount path (`auth/`
  /// included) of the AppRole or JWT login. An empty string clears
  /// it (`auth/approle` or `auth/kubernetes`); an absent field
  /// leaves it unchanged.
  pub auth_mount: Option<String>,
  /// Vault kind only: update the role of the JWT login. An empty
  /// string clears it (refused while `jwt_path` stays set); an
  /// absent field leaves it unchanged.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub role: Option<String>,
  /// Store the credential inline on the database (encrypted
  /// under `encryption_key` when given, else the provider's
  /// current bootstrap key), switching the provider off (and
  /// clearing) its credential file paths. Cannot be combined with
  /// the file path fields. Conversely, setting a file path field
  /// on a provider holding an inline credential switches it back
  /// to files, clearing the stored credential.
  ///
  /// An empty string clears the stored token, keeping an OvhKms
  /// provider's stored `certificate`; clearing the last inline
  /// credential part is refused (400) unless the kind needs no
  /// credential (Git): switch to files instead, or on a Git
  /// provider drop the credential with `clear_credential`.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub credential: Option<String>,
  /// OvhKms kind only. Store the mTLS access certificate PEM
  /// inline, alongside (or instead of) `credential`. May hold the
  /// private key combined, or pass it via `certificate_key`. A
  /// partial update (only `credential` or only `certificate`)
  /// keeps the other stored part, unless it is explicitly cleared
  /// with an empty string or the update moves `endpoint` (the
  /// parts sent then replace the stored credential).
  ///
  /// An empty string clears the stored certificate (and its
  /// private key), keeping the stored token.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub certificate: Option<String>,
  /// OvhKms kind only. The private key PEM for `certificate`.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub certificate_key: Option<String>,
  /// The bootstrap key for a new inline credential, any kind whose
  /// own load chain does not pass through this provider (400
  /// otherwise). Omitted: the provider's current bootstrap key,
  /// else the default key. Only valid alongside `credential` /
  /// `certificate`; use [UpdateProviderEncryptionKey] to move
  /// a stored credential to another bootstrap key.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub encryption_key: Option<EncryptionKeyId>,
  /// Update the path to the credential file on the Core host (the
  /// bearer token / application credential secret / Vault token /
  /// Cicada api secret or signing key / git https token). An
  /// empty string clears it: a provider on files still needs a
  /// credential file (OvhKms this or `certificate_path`, Barbican
  /// / Vault / Cicada this), else 400; a Git provider is then
  /// anonymous. Only a path being set switches a provider holding
  /// an inline credential to files; clearing one does not.
  ///
  /// Setting or changing a credential file path (this,
  /// `certificate_path`, `certificate_key_path`) is admin only
  /// (403 otherwise), like at create; clearing one is not.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub token_path: Option<String>,
  /// OvhKms kind only. Update the path to the mTLS access
  /// certificate PEM file on the Core host. An empty string clears
  /// it: `token_path` must remain, and `certificate_key_path` be
  /// cleared along with it (or unset), else 400. Setting or
  /// changing it takes an admin (403), like `token_path`.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub certificate_path: Option<String>,
  /// OvhKms kind only. Update the path to the mTLS access
  /// certificate's private key PEM file on the Core host. An empty
  /// string clears it (the certificate PEM file then holds the
  /// private key combined). Setting or changing it takes an
  /// admin (403), like `token_path`.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub certificate_key_path: Option<String>,
  /// Barbican kind only: update the federated login's identity
  /// provider id. An empty string clears it (refused while
  /// `jwt_path` stays set); an absent field leaves it unchanged.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub federation_idp: Option<String>,
  /// Barbican kind only: update the federation protocol id. An
  /// empty string clears it (`openid`); an absent field leaves it
  /// unchanged.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub federation_protocol: Option<String>,
  /// Barbican kind only: update the project the Keystone token is
  /// scoped to. An empty string clears it (refused while
  /// `jwt_path` stays set); an absent field leaves it unchanged.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub project_id: Option<String>,
  /// Switch the provider to a workload identity (see
  /// [CreateProvider::jwt_path]), clearing a stored inline
  /// credential, the credential file paths and `credential_id`;
  /// its companions (`role`, `federation_idp`, `project_id`) must
  /// be set or kept.
  /// An empty string clears it: the request must then store a
  /// credential or set a credential file path. Setting or changing
  /// it takes an admin (403); clearing it does not. A new
  /// endpoint on a provider holding one needs it sent again, like
  /// a credential.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub jwt_path: Option<String>,
  /// Git kind only (400 on the others, which always need a
  /// credential): drop the credential entirely (public
  /// repositories): clears any stored inline credential and
  /// `token_path` (no admin needed). Accepted alongside a new
  /// `endpoint` in place of the credential, since nothing stored is
  /// left to reach it. Cannot be combined with `credential` /
  /// `token_path` (400).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub clear_credential: Option<bool>,
  /// Update how long fetched values are served from the Core
  /// memory cache, in seconds (the secrets served through the
  /// provider). At most `9223372036854775807` (the largest signed
  /// 64 bit integer), else 400.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub cache_ttl_secs: Option<U64>,
  /// Update the automatic sync interval of the filesystems
  /// synced from the provider, in seconds (`0` = manual Refresh
  /// only). At most `3153600000` (100 years), else 400.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub poll_interval_secs: Option<U64>,
}

crate::redact::debug_redacting!(UpdateProvider {
  id,
  name,
  endpoint,
  auth_endpoint,
  credential_id,
  namespace,
  kv_mount,
  auth_mount,
  role,
  credential: secret,
  certificate: secret,
  certificate_key: secret,
  encryption_key,
  token_path,
  certificate_path,
  certificate_key_path,
  federation_idp,
  federation_protocol,
  project_id,
  jwt_path,
  clear_credential,
  cache_ttl_secs,
  poll_interval_secs,
});

/// Response for [UpdateProvider].
#[typeshare]
pub type UpdateProviderResponse = ProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdateProviderEncryptionKey",
  description = "Update the bootstrap key of a provider's inline credential",
  request_body(content = UpdateProviderEncryptionKey),
  responses(
    (status = 200, description = "The updated provider", body = UpdateProviderEncryptionKeyResponse),
    (status = 400, description = "The key loads through this provider", body = mogh_error::Serror),
    (status = 403, description = "Needs provider:update, and encryption_key:attach on the key (a provider the app secrets load through takes an admin)", body = mogh_error::Serror),
    (status = 409, description = "A fresh credential was stored in between: read it again and retry", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_provider_encryption_key() {}

/// Move a provider's stored inline credential onto another
/// bootstrap key, re-encrypting its envelope key with the new
/// master key. The key may be any kind whose own load chain does
/// not pass through this provider (400 otherwise: the key would
/// load through itself). No-op for providers storing no inline
/// credential. Needs `provider:update` on the provider, and
/// `encryption_key:attach` on the key. On a provider the app key,
/// or a key holding a login provider's client secret, loads
/// through, it takes an admin (403 otherwise, see [UpdateProvider]).
///
/// Compare-and-swap on the credential it read: an
/// [UpdateProvider] storing a fresh credential in between makes
/// this fail with 409 rather than reverting it. Just retry in this
/// case.
/// Response: [UpdateProviderEncryptionKeyResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateProviderEncryptionKeyResponse)]
#[error(mogh_error::Error)]
pub struct UpdateProviderEncryptionKey {
  /// The provider ID
  pub id: ProviderId,
  /// The new bootstrap key ID
  pub encryption_key: EncryptionKeyId,
}

/// Response for [UpdateProviderEncryptionKey].
#[typeshare]
pub type UpdateProviderEncryptionKeyResponse = ProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/RotateProviderEnvelopeKey",
  description = "Rotate the envelope key of a provider's inline credential",
  request_body(content = RotateProviderEnvelopeKey),
  responses(
    (status = 200, description = "The updated provider", body = RotateProviderEnvelopeKeyResponse),
    (status = 403, description = "Needs provider:update (a provider the app secrets load through takes an admin)", body = mogh_error::Serror),
    (status = 409, description = "A fresh credential was stored in between: read it again and retry", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn rotate_provider_envelope_key() {}

/// Re-encrypt a provider's stored inline credential with a
/// freshly generated envelope key. No-op for providers storing no
/// inline credential. Needs `provider:update` on the provider. On
/// a provider the app key, or a key holding a login provider's
/// client secret, loads through, it takes an admin (403 otherwise,
/// see [UpdateProvider]).
///
/// Compare-and-swap on the credential it read: an
/// [UpdateProvider] storing a fresh credential in between makes
/// this fail with 409 rather than reverting it. Just retry in this
/// case.
/// Response: [RotateProviderEnvelopeKeyResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(RotateProviderEnvelopeKeyResponse)]
#[error(mogh_error::Error)]
pub struct RotateProviderEnvelopeKey {
  /// The provider ID
  pub id: ProviderId,
}

/// Response for [RotateProviderEnvelopeKey].
#[typeshare]
pub type RotateProviderEnvelopeKeyResponse = ProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/TestProvider",
  description = "Test a provider's connection and credential",
  request_body(content = TestProvider),
  responses(
    (status = 200, description = "The test result", body = TestProviderResponse),
    (status = 400, description = "The verification failed: the remote refused, or could not be reached (a Git provider is tested per repository, see TestRepository)", body = mogh_error::Serror),
    (status = 403, description = "Needs provider:update", body = mogh_error::Serror),
    (status = 409, description = "The stored credential rests under an encryption key awaiting initialization", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn test_provider() {}

/// Test a provider against its remote: verifies the endpoint and
/// credential authenticate. Vault / Barbican probe the auth
/// endpoint; Cicada asks the remote Core for its info
/// (`GetCoreInfo`, refusing this Core's own endpoint), even right
/// after the remote refused the credential; OvhKms unwraps one of
/// the provider's keys (the call key loading makes, needing only
/// `unwrapKey`), so it requires a key on the provider. A Git host
/// names no repository to reach: test one with [TestRepository]
/// (400 here). Use [crate::api::write::TestSecretMapping] to test
/// a mapping's remote location. A failed verification is a 400
/// (the remote refused, or could not be reached), a stored
/// credential under an encryption key awaiting initialization a
/// 409. Needs `provider:update` on the provider.
/// Response: [TestProviderResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(TestProviderResponse)]
#[error(mogh_error::Error)]
pub struct TestProvider {
  /// The provider ID
  pub id: ProviderId,
}

/// Response for [TestProvider]: the probe succeeded if the
/// request did.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TestProviderResponse {}

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/TestRepository",
  description = "Test a repository or remote filesystem on a provider",
  request_body(content = TestRepository),
  responses(
    (status = 200, description = "The test result", body = TestRepositoryResponse),
    (status = 400, description = "The verification failed: the remote refused, or could not be reached; or the provider serves no filesystems", body = mogh_error::Serror),
    (status = 403, description = "Needs provider:update", body = mogh_error::Serror),
    (status = 409, description = "The stored credential rests under an encryption key awaiting initialization", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn test_repository() {}

/// Test a filesystem source on a provider serving filesystems
/// (Git, Cicada; 400 otherwise). Git: lists the remote's branches
/// and tags, verifying the endpoint, credential and repository.
/// Cicada: verifies the endpoint and the credential against the
/// remote Core, and that the remote filesystem is readable (`refs`
/// is then empty). A failed verification is a 400 (the remote
/// refused, or could not be reached), a stored credential under an
/// encryption key awaiting initialization a 409. Needs
/// `provider:update` on the provider.
/// Response: [TestRepositoryResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(TestRepositoryResponse)]
#[error(mogh_error::Error)]
pub struct TestRepository {
  /// The provider ID
  pub provider: ProviderId,
  /// The source to test. Git: the repository path, appended to
  /// the provider's endpoint, eg. `org/configs`. Cicada: a remote
  /// filesystem id or name.
  pub repo: String,
}

/// Response for [TestRepository].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TestRepositoryResponse {
  /// The remote's refs (`HEAD`, `refs/heads/...`,
  /// `refs/tags/...`). Git only: always empty for Cicada.
  pub refs: Vec<String>,
}

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/RefreshProvider",
  description = "Sync every filesystem sourced from a provider now",
  request_body(content = RefreshProvider),
  responses(
    (status = 200, description = "The provider, after the sync", body = RefreshProviderResponse),
    (status = 400, description = "The provider is archived, serves no filesystems, or a source failed to sync", body = mogh_error::Serror),
    (status = 403, description = "Needs provider:update", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn refresh_provider() {}

/// Fetch the provider's repositories and sync every filesystem
/// sourced from it now, instead of waiting for the next poll
/// (Git, Cicada kinds; 400 on a provider serving no filesystems).
/// Per-filesystem failures land in the sources' status and
/// summarize into the returned error. Needs `provider:update` on
/// the provider.
/// Response: [RefreshProviderResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(RefreshProviderResponse)]
#[error(mogh_error::Error)]
pub struct RefreshProvider {
  /// The provider id
  pub id: ProviderId,
}

/// Response for [RefreshProvider].
#[typeshare]
pub type RefreshProviderResponse = ProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/DeleteProvider",
  description = "Delete a provider",
  request_body(content = DeleteProvider),
  responses(
    (status = 200, description = "The deleted provider", body = DeleteProviderResponse),
    (status = 403, description = "Needs provider:delete (an archived one: provider:purge)", body = mogh_error::Serror),
    (status = 404, description = "Provider not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn delete_provider() {}

/// Delete a provider. Needs `provider:delete` on an active one, and
/// `provider:purge` on an archived one (403 otherwise).
/// Response: [DeleteProviderResponse].
///
/// An active provider is moved to the archive, from which it can
/// be restored ([RestoreProvider]) or deleted again. While
/// archived, its mappings stop resolving but keep their environment
/// claims, and its filesystems stop syncing but keep their sources
/// (read-only with their last synced content). Deleting an already
/// archived provider removes it permanently: its mappings are
/// deleted (freeing their environments), and its filesystems'
/// sources are released (the filesystems become ordinary writable
/// filesystems with their current content). Either way, a sync of
/// the provider in flight finishes first.
///
/// A provider can only be archived while no active encryption key
/// lives on it (delete the keys first); archived keys keep pinning
/// it, so the permanent delete is refused until they are purged
/// too.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(DeleteProviderResponse)]
#[error(mogh_error::Error)]
pub struct DeleteProvider {
  /// The provider id
  pub id: ProviderId,
}

/// Response for [DeleteProvider].
#[typeshare]
pub type DeleteProviderResponse = ProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/BatchDeleteProviders",
  description = "Batch delete many providers.",
  request_body(content = BatchDeleteProviders),
  responses(
    (status = 200, description = "The deleted providers", body = [ProviderRecord]),
    (status = 403, description = "Needs provider:delete or provider:purge", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_delete_providers() {}

/// Batch delete providers, with the same archive-before-delete
/// semantics as [DeleteProvider] applied to each provider. Needs
/// `provider:delete` or `provider:purge` (403 when neither is held
/// anywhere): active ids without `provider:delete` are left out,
/// and so are archived ones without `provider:purge`.
/// Response: [BatchDeleteProvidersResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchDeleteProvidersResponse)]
#[error(mogh_error::Error)]
pub struct BatchDeleteProviders {
  /// The provider IDs
  pub ids: Vec<ProviderId>,
}

/// Response for [BatchDeleteProviders].
#[typeshare]
pub type BatchDeleteProvidersResponse = Vec<ProviderRecord>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/RestoreProvider",
  description = "Restore an archived provider",
  request_body(content = RestoreProvider),
  responses(
    (status = 200, description = "The restored provider", body = RestoreProviderResponse),
    (status = 403, description = "Needs provider:restore", body = mogh_error::Serror),
    (status = 404, description = "Provider not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn restore_provider() {}

/// Restore an archived provider: its mappings resolve again (they
/// kept their environment claims through the archive), its
/// filesystems sync again (their sources were kept), and archived
/// keys on it can be restored afterwards. If an active provider
/// took the name, the restored provider is renamed with a
/// ` (restored)` suffix.
/// Needs `provider:restore` on it. Response: [RestoreProviderResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(RestoreProviderResponse)]
#[error(mogh_error::Error)]
pub struct RestoreProvider {
  /// The provider id
  pub id: ProviderId,
}

/// Response for [RestoreProvider].
#[typeshare]
pub type RestoreProviderResponse = ProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/BatchRestoreProviders",
  description = "Batch restore many archived providers.",
  request_body(content = BatchRestoreProviders),
  responses(
    (status = 200, description = "The restored providers", body = [ProviderRecord]),
    (status = 403, description = "Needs provider:restore", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_restore_providers() {}

/// Batch restore archived providers. Needs `provider:restore` (403
/// when it is held nowhere): the ids without it are left out.
/// Response: [BatchRestoreProvidersResponse].
///
/// Restores apply per id in order (see [RestoreProvider]), all or
/// nothing: any failure rolls back the whole batch.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchRestoreProvidersResponse)]
#[error(mogh_error::Error)]
pub struct BatchRestoreProviders {
  /// The provider IDs
  pub ids: Vec<ProviderId>,
}

/// Response for [BatchRestoreProviders].
#[typeshare]
pub type BatchRestoreProvidersResponse = Vec<ProviderRecord>;
