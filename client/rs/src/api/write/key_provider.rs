use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::write::CicadaWriteRequest,
  entities::{
    encryption_key::EncryptionKeyId,
    key_provider::{
      KeyProviderId, KeyProviderKind, KeyProviderRecord,
    },
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/CreateKeyProvider",
  description = "Create a new key provider",
  request_body(content = CreateKeyProvider),
  responses(
    (status = 200, description = "The created key provider", body = CreateKeyProviderResponse),
    (status = 400, description = "Invalid config (eg. a Vault namespace / mount on another kind, or written with surrounding slashes; a workload identity `jwt_path` combined with a credential, or without its kind's companions), or the verification failed", body = mogh_error::Serror),
    (status = 403, description = "Admin only (the credential file paths and `jwt_path` take a super admin)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn create_key_provider() {}

/// Create a key provider: the connection (endpoint + credential)
/// remote encryption keys are reached through. Vault / Barbican /
/// Cicada credentials are verified against the KMS before the
/// provider is created (OvhKms has no permission-free probe:
/// creating the first key exercises the KMS; a Cicada endpoint
/// must be another Core, not this one); create keys on it
/// afterwards with [crate::api::write::CreateEncryptionKey].
/// Admin only; the credential file path fields (`token_path`,
/// `certificate_path`, `certificate_key_path`) take a super admin.
/// Response: [CreateKeyProviderResponse].
#[typeshare]
#[derive(Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(CreateKeyProviderResponse)]
#[error(mogh_error::Error)]
pub struct CreateKeyProvider {
  /// The name of the key provider: trimmed, and not empty (400).
  pub name: String,
  /// The kind of key provider
  pub kind: KeyProviderKind,
  /// For OvhKms kind (required), the regional KMS REST endpoint,
  /// eg. `https://eu-west-rbx.okms.ovh.net`.
  /// For Barbican kind (required), the Key Manager endpoint,
  /// eg. `https://keymanager.example.com:9311`.
  /// For Vault kind (required), the server address,
  /// eg. `https://vault.example.com:8200`.
  /// For Cicada kind (required), the remote Core's address,
  /// eg. `https://cicada.example.com` (`http://` is allowed, but
  /// then the key material travels unencrypted on every wrap and
  /// unwrap).
  ///
  /// Endpoints must not carry URL userinfo
  /// (`scheme://user:password@host`): 400. The credential belongs
  /// in `credential` / `token_path`. An endpoint is far less
  /// guarded (it reaches error messages and non-admin reads).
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
  pub credential_id: Option<String>,
  /// Vault kind only (optional; 400 on other kinds): the Vault
  /// namespace the provider works in, sent as `X-Vault-Namespace`
  /// with every request, the AppRole login included: eg. `admin`
  /// on HCP Vault Dedicated, or `admin/team-a`. Absent or empty:
  /// the root namespace.
  ///
  /// Like `kv_mount` and `auth_mount`: written without
  /// surrounding slashes or whitespace, each segment plain (no `.`,
  /// `..` or empty segment, no `%`, `?`, `#`, `\` or control
  /// characters; the namespace in printable ASCII), else 400.
  pub namespace: Option<String>,
  /// Vault kind only (optional): the path the KV v2 secrets engine
  /// is mounted at, for a mount at a nested path, eg. `teams/a`:
  /// the `path` of each key on the provider is then the location
  /// under it. Absent or empty: the first segment of a key's `path`
  /// names the mount (`secret/cicada/key`).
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
  /// key. Write-only: never returned by reads. Cannot be combined
  /// with the credential file path fields, nor with `jwt_path`.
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
  /// provider). Required alongside `credential` / `certificate`:
  /// the choice of bootstrap key is a security decision, so there
  /// is no default.
  pub encryption_key: Option<EncryptionKeyId>,
  /// For OvhKms kind (one of `token_path` / `certificate_path`
  /// required), path to a file on the Core host containing a bearer
  /// token (Personal Access Token or service account access token).
  /// For Barbican kind (required), path to a file on the Core host
  /// containing the application credential secret.
  /// For Vault kind (required), path to a file on the Core host
  /// containing the Vault token, or the AppRole secret id when
  /// `credential_id` is set.
  /// For Cicada kind (one of this / `credential` required), path
  /// to a file on the Core host containing the api secret, or the
  /// signing key's private key when `credential_id` is not set.
  /// Alternatively store the credential inline: see `credential`.
  ///
  /// The credential file path fields (this, `certificate_path`,
  /// `certificate_key_path`) are super admin only (403 for other
  /// admins): Core reads the files and sends their contents to
  /// `endpoint` / `auth_endpoint`, so a path could otherwise pass
  /// on any file Core can read, such as its own JWT secret,
  /// database password or Disk key files.
  pub token_path: Option<String>,
  /// OvhKms kind only (one of `token_path` / `certificate_path`
  /// required). Path to a PEM file on the Core host containing the
  /// mTLS access certificate. May also hold the private key
  /// (combined PEM) when `certificate_key_path` is not set.
  /// Super admin only (403), like `token_path`.
  pub certificate_path: Option<String>,
  /// OvhKms kind only (optional). Path to a PEM file on the Core
  /// host containing the private key for the mTLS access
  /// certificate, when it is not combined into `certificate_path`.
  /// Super admin only (403), like `token_path`.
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
  /// absent). 400 on OvhKms. Cannot be combined with `credential`
  /// / `certificate` or the credential file paths: the provider
  /// holds no credential. Super admin only (403), like the
  /// credential file paths: Core sends the file's contents to the
  /// endpoint.
  pub jwt_path: Option<String>,
}

crate::redact::debug_redacting!(CreateKeyProvider {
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
  certificate,
  certificate_key,
  encryption_key,
  token_path,
  certificate_path,
  certificate_key_path,
  federation_idp,
  federation_protocol,
  project_id,
  jwt_path,
});

/// Response for [CreateKeyProvider].
#[typeshare]
pub type CreateKeyProviderResponse = KeyProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdateKeyProvider",
  description = "Update a key provider",
  request_body(content = UpdateKeyProvider),
  responses(
    (status = 200, description = "The updated key provider", body = UpdateKeyProviderResponse),
    (status = 400, description = "Invalid config (eg. a Vault namespace / mount on another kind, or written with surrounding slashes; a workload identity `jwt_path` combined with a credential, or cleared without one), or a new endpoint without the credential", body = mogh_error::Serror),
    (status = 403, description = "Admin only (some changes take a super admin)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_key_provider() {}

/// Update a key provider. Fields left null are unchanged; an empty
/// string clears the fields documented so (the credential id, the
/// credential file paths and the inline credential parts). The
/// result must still hold a usable credential for the kind, or the
/// update is refused (400), also when concurrent updates together
/// would leave none. An update keeping a stored inline credential
/// part is refused (409, retry) when the stored credential changed
/// since it was read, or, when it sends `endpoint` /
/// `auth_endpoint`, the endpoint moved since it was read (the kept
/// part would reach an endpoint it was never entered for). A plain
/// admin's update re-sending a connection field unchanged is refused
/// (409, retry) when a concurrent update changed that field, so the
/// stale value never reverts it. Changes
/// apply the next time a key on the provider loads (keys already
/// loaded stay cached; Uninitialize one to force a reload).
/// Admin only; setting or changing a credential file path takes
/// a super admin (403), clearing one (an empty string) does not.
/// While any encryption key lives on the provider (archived ones
/// included), changing its connection or credential takes a super
/// admin too (403): `endpoint`, `auth_endpoint`, `credential_id`,
/// the Vault `namespace`, `kv_mount` and `auth_mount`, the
/// inline `credential` / `certificate` / `certificate_key` (any
/// sent, cleared included) and the credential file paths.
/// Every load of those keys goes through its endpoint, which is
/// handed their location on the KMS (a Cicada provider: the
/// wrapped key blob). A rename, and moving the stored credential
/// to another bootstrap key ([UpdateKeyProviderEncryptionKey]),
/// stay any admin's. Changing anything but the name of a provider
/// the app key (or a key holding a login provider's client secret)
/// loads through, directly or down its chain, takes a super admin
/// too (403): it decides whether the login providers' client
/// secrets can be read.
///
/// Changing `endpoint`, or a Barbican provider's `auth_endpoint`,
/// needs the credential again in the same request, since the
/// stored one is never sent to a new endpoint (it could otherwise
/// be pointed at a server that collects it). Sending the stored
/// value back (compared trimmed) is no change and needs nothing.
/// Either inline, as a non-empty `credential` (for OvhKms, a
/// complete credential on its own: the token in `credential`, or
/// `certificate` with its private key, combined or as
/// `certificate_key`), with `encryption_key` when the provider is
/// on files. With the endpoint moving, the stored OvhKms parts are
/// not merged in: the parts sent replace the stored credential, so
/// a token sent alone drops a stored certificate. Or, from a super
/// admin, the credential file paths, even unchanged: every path
/// the provider stores (`token_path`, `certificate_path`,
/// `certificate_key_path`) sent again or cleared (an empty
/// string), since one left out would still be sent to the new
/// endpoint. Otherwise the update is refused (400, not naming a
/// missing path). A plain admin cannot send a path (the stored
/// one sent back is no change, but does not count), so re-enters
/// the credential inline.
/// Response: [UpdateKeyProviderResponse].
#[typeshare]
#[derive(Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateKeyProviderResponse)]
#[error(mogh_error::Error)]
pub struct UpdateKeyProvider {
  /// The key provider ID
  pub id: KeyProviderId,
  /// The name of the key provider
  #[serde(skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  /// Update the KMS endpoint. No URL userinfo
  /// (`scheme://user:password@host`): 400, the credential belongs
  /// in `credential` / `token_path`.
  ///
  /// A new value (compared trimmed; the stored value sent back is
  /// no change) needs the credential again in the same request,
  /// else 400: see [UpdateKeyProvider].
  #[serde(skip_serializing_if = "Option::is_none")]
  pub endpoint: Option<String>,
  /// Barbican kind: update the Keystone identity endpoint. OvhKms
  /// kind: update the service account's token endpoint, or clear
  /// it with an empty string (back to the EU default; refused
  /// while no `credential_id` is set). No URL userinfo, like
  /// `endpoint`. The credential is sent there, so a new value
  /// needs the credential again in the same request too, else 400.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub auth_endpoint: Option<String>,
  /// Update the Keystone application credential id / Vault AppRole
  /// role id / Cicada remote api key. An empty string clears it
  /// (Vault, and Cicada, switching to signing key auth — Barbican
  /// requires one); an absent field leaves it unchanged. On a
  /// Cicada provider any change (set, changed or cleared) needs
  /// the credential again in the same request, like an endpoint
  /// move, and the provider is verified against the remote before
  /// the update is stored.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub credential_id: Option<String>,
  /// Vault kind only: update the namespace (see
  /// [CreateKeyProvider::namespace]'s rules). An empty string clears
  /// it (the root namespace); an absent field leaves it unchanged.
  /// The keys on the provider are read in the new namespace.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub namespace: Option<String>,
  /// Vault kind only: update the KV v2 mount path. An empty string
  /// clears it (the first segment of a key's `path` names the
  /// mount); an absent field leaves it unchanged. Every key on the
  /// provider is read under the new mount: its stored `path` is
  /// not rewritten.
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
  /// Store the KMS credential inline on the database (encrypted
  /// under `encryption_key` when given, else the provider's
  /// current bootstrap key), switching the provider off (and
  /// clearing) its credential file paths. Cannot be combined with
  /// the file path fields. Conversely, setting a file path field
  /// on a provider holding an inline credential switches it back
  /// to files, clearing the stored credential.
  ///
  /// An empty string clears the stored token, keeping an OvhKms
  /// provider's stored `certificate`; clearing the last inline
  /// credential part is refused (400), switch to files instead.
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
  /// The bootstrap key for the inline credential, any kind whose
  /// own load chain does not pass through this provider (400
  /// otherwise). Only valid alongside `credential` /
  /// `certificate`; use [UpdateKeyProviderEncryptionKey] to move
  /// a stored credential to another bootstrap key.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub encryption_key: Option<EncryptionKeyId>,
  /// Update the path to the bearer token / application credential
  /// secret / Vault token / Cicada api secret or signing key file
  /// on the Core host. An empty string clears it: a provider on
  /// files still needs a credential file (OvhKms this or
  /// `certificate_path`, Barbican / Vault / Cicada this), else
  /// 400. Only a path being set switches a provider holding
  /// an inline credential to files; clearing one does not.
  ///
  /// Setting or changing a credential file path (this,
  /// `certificate_path`, `certificate_key_path`) is super admin
  /// only (403 for other admins), like at create; any admin may
  /// clear one.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub token_path: Option<String>,
  /// OvhKms kind only. Update the path to the mTLS access
  /// certificate PEM file on the Core host. An empty string clears
  /// it: `token_path` must remain, and `certificate_key_path` be
  /// cleared along with it (or unset), else 400. Setting or
  /// changing it takes a super admin (403), like `token_path`.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub certificate_path: Option<String>,
  /// OvhKms kind only. Update the path to the mTLS access
  /// certificate's private key PEM file on the Core host. An empty
  /// string clears it (the certificate PEM file then holds the
  /// private key combined). Setting or changing it takes a super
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
  /// [CreateKeyProvider::jwt_path]), clearing a stored inline
  /// credential, the credential file paths and `credential_id`;
  /// its companions (`role`, `federation_idp`, `project_id`) must
  /// be set or kept.
  /// An empty string clears it: the request must then store a
  /// credential or set a credential file path. Setting or changing
  /// it takes a super admin (403); any admin may clear it. A new
  /// endpoint on a provider holding one needs it sent again, like
  /// a credential.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub jwt_path: Option<String>,
}

crate::redact::debug_redacting!(UpdateKeyProvider {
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
  certificate,
  certificate_key,
  encryption_key,
  token_path,
  certificate_path,
  certificate_key_path,
  federation_idp,
  federation_protocol,
  project_id,
  jwt_path,
});

/// Response for [UpdateKeyProvider].
#[typeshare]
pub type UpdateKeyProviderResponse = KeyProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdateKeyProviderEncryptionKey",
  description = "Update the bootstrap key of a key provider's inline credential",
  request_body(content = UpdateKeyProviderEncryptionKey),
  responses(
    (status = 200, description = "The updated key provider", body = UpdateKeyProviderEncryptionKeyResponse),
    (status = 403, description = "Admin only (a provider app secrets load through takes a super admin)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_key_provider_encryption_key() {}

/// Move a key provider's stored inline credential onto another
/// bootstrap key, re-encrypting its envelope key with the new
/// master key. The key may be any kind whose own load chain does
/// not pass through this provider (400 otherwise: the key would
/// load through itself). No-op for providers using credential
/// files. Admin only; a super admin's (403) on a provider the app
/// key, or a key holding a login provider's client secret, loads
/// through (see [UpdateKeyProvider]).
///
/// Compare-and-swap on the credential it read: an
/// [UpdateKeyProvider] storing a fresh credential in between
/// makes this fail with 409 rather than reverting it.
/// Just retry in this case.
/// Response: [UpdateKeyProviderEncryptionKeyResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateKeyProviderEncryptionKeyResponse)]
#[error(mogh_error::Error)]
pub struct UpdateKeyProviderEncryptionKey {
  /// The key provider ID
  pub id: KeyProviderId,
  /// The new bootstrap key ID
  pub encryption_key: EncryptionKeyId,
}

/// Response for [UpdateKeyProviderEncryptionKey].
#[typeshare]
pub type UpdateKeyProviderEncryptionKeyResponse = KeyProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/RotateKeyProviderEnvelopeKey",
  description = "Rotate the envelope key of a key provider's inline credential",
  request_body(content = RotateKeyProviderEnvelopeKey),
  responses(
    (status = 200, description = "The updated key provider", body = RotateKeyProviderEnvelopeKeyResponse),
    (status = 403, description = "Admin only (a provider app secrets load through takes a super admin)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn rotate_key_provider_envelope_key() {}

/// Re-encrypt a key provider's stored inline credential with a
/// freshly generated envelope key. No-op for providers using
/// credential files. Admin only; a super admin's (403) on a
/// provider the app key, or a key holding a login provider's client
/// secret, loads through (see [UpdateKeyProvider]).
///
/// Compare-and-swap on the credential it read: an
/// [UpdateKeyProvider] storing a fresh credential in between
/// makes this fail with 409 rather than reverting it.
/// Just retry in this case.
/// Response: [RotateKeyProviderEnvelopeKeyResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(RotateKeyProviderEnvelopeKeyResponse)]
#[error(mogh_error::Error)]
pub struct RotateKeyProviderEnvelopeKey {
  /// The key provider ID
  pub id: KeyProviderId,
}

/// Response for [RotateKeyProviderEnvelopeKey].
#[typeshare]
pub type RotateKeyProviderEnvelopeKeyResponse = KeyProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/TestKeyProvider",
  description = "Test a key provider against its KMS",
  request_body(content = TestKeyProvider),
  responses(
    (status = 200, description = "The test result", body = TestKeyProviderResponse),
    (status = 400, description = "The verification failed: the remote refused, or could not be reached", body = mogh_error::Serror),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 409, description = "The stored credential rests under an encryption key awaiting initialization", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn test_key_provider() {}

/// Test a key provider against its KMS: verifies the endpoint and
/// credential authenticate. Vault / Barbican probe the auth
/// endpoint; Cicada asks the remote Core for its info
/// (`GetCoreInfo`, refusing this Core's own endpoint), even right
/// after the remote refused the credential; OvhKms unwraps one of
/// the provider's keys (the call key loading makes, needing only
/// `unwrapKey`), so it requires a key on the provider. A failed
/// verification is a 400 (the remote refused, or could not be
/// reached), a stored credential under an encryption key awaiting
/// initialization a 409. Admin only.
/// Response: [TestKeyProviderResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(TestKeyProviderResponse)]
#[error(mogh_error::Error)]
pub struct TestKeyProvider {
  /// The key provider ID
  pub id: KeyProviderId,
}

/// Response for [TestKeyProvider]: the probe succeeded if the
/// request did.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TestKeyProviderResponse {}

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/DeleteKeyProvider",
  description = "Delete a key provider",
  request_body(content = DeleteKeyProvider),
  responses(
    (status = 200, description = "The deleted key provider", body = DeleteKeyProviderResponse),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 404, description = "Key provider not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn delete_key_provider() {}

/// Delete a key provider. Response: [DeleteKeyProviderResponse].
///
/// An active key provider is moved to the archive, from which it
/// can be restored ([RestoreKeyProvider]) or deleted again.
/// Deleting an already archived provider removes it permanently.
///
/// A provider can only be archived while no active encryption key
/// lives on it (delete the keys first); archived keys keep pinning
/// it, so the permanent delete is refused until they are purged
/// too. Admin only.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(DeleteKeyProviderResponse)]
#[error(mogh_error::Error)]
pub struct DeleteKeyProvider {
  /// The key provider id
  pub id: KeyProviderId,
}

/// Response for [DeleteKeyProvider].
#[typeshare]
pub type DeleteKeyProviderResponse = KeyProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/BatchDeleteKeyProviders",
  description = "Batch delete many key providers.",
  request_body(content = BatchDeleteKeyProviders),
  responses(
    (status = 200, description = "The deleted key providers", body = [KeyProviderRecord]),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_delete_key_providers() {}

/// Batch delete key providers, with the same
/// archive-before-delete semantics as [DeleteKeyProvider]
/// applied to each provider. Admin only.
/// Response: [BatchDeleteKeyProvidersResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchDeleteKeyProvidersResponse)]
#[error(mogh_error::Error)]
pub struct BatchDeleteKeyProviders {
  /// The key provider IDs
  pub ids: Vec<KeyProviderId>,
}

/// Response for [BatchDeleteKeyProviders].
#[typeshare]
pub type BatchDeleteKeyProvidersResponse = Vec<KeyProviderRecord>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/RestoreKeyProvider",
  description = "Restore an archived key provider",
  request_body(content = RestoreKeyProvider),
  responses(
    (status = 200, description = "The restored key provider", body = RestoreKeyProviderResponse),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 404, description = "Key provider not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn restore_key_provider() {}

/// Restore an archived key provider (archived keys on it can be
/// restored afterwards). If an active provider took the name, the
/// restored provider is renamed with a ` (restored)` suffix.
/// Admin only. Response: [RestoreKeyProviderResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(RestoreKeyProviderResponse)]
#[error(mogh_error::Error)]
pub struct RestoreKeyProvider {
  /// The key provider id
  pub id: KeyProviderId,
}

/// Response for [RestoreKeyProvider].
#[typeshare]
pub type RestoreKeyProviderResponse = KeyProviderRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/BatchRestoreKeyProviders",
  description = "Batch restore many archived key providers.",
  request_body(content = BatchRestoreKeyProviders),
  responses(
    (status = 200, description = "The restored key providers", body = [KeyProviderRecord]),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_restore_key_providers() {}

/// Batch restore archived key providers. Admin only.
/// Response: [BatchRestoreKeyProvidersResponse].
///
/// Restores apply per id in order (see [RestoreKeyProvider]), all
/// or nothing: any failure rolls back the whole batch.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchRestoreKeyProvidersResponse)]
#[error(mogh_error::Error)]
pub struct BatchRestoreKeyProviders {
  /// The key provider IDs
  pub ids: Vec<KeyProviderId>,
}

/// Response for [BatchRestoreKeyProviders].
#[typeshare]
pub type BatchRestoreKeyProvidersResponse = Vec<KeyProviderRecord>;
