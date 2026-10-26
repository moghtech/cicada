use axum::http::StatusCode;
use cicada_client::{
  api::write::*,
  entities::{
    capability::Capability,
    encryption_key::EncryptionKeyId,
    provider::{
      ProviderId, ProviderKind, ProviderRecord, ProviderResource,
    },
    typeid::ResourceId as _,
  },
};
use mogh_error::anyhow::{Context as _, anyhow};
use mogh_error::{AddStatusCode, AddStatusCodeError};
use mogh_resolver::Resolve;
use secrecy::ExposeSecret as _;

use crate::{
  api::read::redact_unread,
  api::requirement::provider_update,
  api::write::{
    WriteArgs,
    encryption_key::admin_for,
    ensure_host_path_allowed, in_request_order,
    provider_rules::{
      CicadaCredentialPlan, Identity, IdentityLogin,
      canonical_cicada_credential, endpoint_moved,
      ensure_barbican_connection, ensure_cicada_connection,
      ensure_credential_reentered, ensure_host_paths_allowed,
      login_setting, rotate_credential_envelope, test_failed,
      validate_identity, validate_vault_settings, vault_setting,
      vault_setting_changed,
    },
    restore_all_in_tx, trimmed,
  },
  clients::{KeyCredential, cicada, ensure_endpoint_no_userinfo},
  db::{
    query::{
      self,
      provider::{
        ClearFields, CreateProviderQuery, UpdateCredential,
        validate_poll_interval,
      },
    },
    sql::{i64_field, id_uuid, new_id},
  },
  encryption::{encrypt_data, move_provider_credential},
  filesystem_providers::{self, git, sync_locks, sync_provider},
  names::validate_plain_name,
  permission::{Access, delete_mode},
  providers::{ensure_bootstrap_key, probe_provider},
  secret_providers::invalidate_provider_mappings,
};

/// The default TTL for provider value caching, in seconds.
const DEFAULT_CACHE_TTL_SECS: u64 = 120;

/// The default automatic sync interval, in seconds.
const DEFAULT_POLL_INTERVAL_SECS: u64 = 300;

/// Kind specific connection requirements, applied to the final
/// (merged) values at both create and update time, so an update
/// cannot blank fields into a broken config.
fn validate_kind_config(
  kind: ProviderKind,
  endpoint: &str,
  auth_endpoint: Option<&str>,
  kms_id: Option<&str>,
  credential_id: Option<&str>,
  federated: bool,
) -> mogh_error::Result<()> {
  match kind {
    ProviderKind::OvhKms => {
      if kms_id.is_none() {
        return Err(
          anyhow!(
            "OvhKms kind requires 'kms_id' (the KMS domain id)"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
    }
    ProviderKind::Barbican => {
      ensure_barbican_connection(
        auth_endpoint,
        credential_id,
        federated,
      )?;
    }
    ProviderKind::Vault => {}
    ProviderKind::Cicada => {
      // Another Cicada Core. http stays allowed like the other
      // kinds, warned on: the secret values, file contents and
      // wrapped key material transit.
      ensure_cicada_connection(Some(endpoint), credential_id)?;
    }
    ProviderKind::Git => {
      if credential_id.is_some() {
        return Err(
          anyhow!("'credential_id' does not apply to Git providers")
            .status_code(StatusCode::BAD_REQUEST),
        );
      }
    }
  }
  Ok(())
}

/// The endpoint rule of a provider kind: a git host refuses
/// cleartext http (the token would go out as plaintext basic auth),
/// and an endpoint that is not an https url (a local path or a
/// `file://` url, which git clones straight off the Core host;
/// `ssh://`, which authenticates with the Core host's own keys)
/// takes an admin, like the credential file paths
/// ([ensure_host_path_allowed]). The other kinds allow http (an
/// in-cluster OpenBao, say), warned on. `current`: the stored
/// endpoint, which anyone may send back unchanged as no change.
fn ensure_kind_endpoint(
  client: &crate::auth::middleware::Client,
  kind: ProviderKind,
  endpoint: &str,
  current: Option<&str>,
) -> mogh_error::Result<()> {
  ensure_endpoint_no_userinfo(endpoint)?;
  if !matches!(kind, ProviderKind::Git) {
    return Ok(());
  }
  if endpoint.to_ascii_lowercase().starts_with("http://") {
    return Err(
      anyhow!(
        "Cleartext 'http://' endpoints are not supported on Git \
        providers: the token would be sent unencrypted. Use https."
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  if endpoint.to_ascii_lowercase().starts_with("https://")
    || current == Some(endpoint)
    || client.is_admin_user()
  {
    return Ok(());
  }
  Err(
    anyhow!(
      "Only an admin can set a Git provider 'endpoint' that is \
      not an https:// url: a local path or file:// url clones from \
      the Core host's own filesystem"
    )
    .status_code(StatusCode::FORBIDDEN),
  )
}

/// What the kind does with a workload identity token (`jwt_path`).
fn identity_login(kind: ProviderKind) -> IdentityLogin {
  match kind {
    ProviderKind::Vault => IdentityLogin::Vault,
    ProviderKind::Barbican => IdentityLogin::Barbican,
    ProviderKind::Cicada => IdentityLogin::Cicada,
    ProviderKind::OvhKms | ProviderKind::Git => IdentityLogin::None,
  }
}

/// The per-resource settings only a kind serving the resource
/// takes: `cache_ttl_secs` (secrets), `poll_interval_secs`
/// (filesystems). Refused elsewhere, never silently stored: a
/// client must not mistake an ignored field for an honored one.
fn ensure_resource_settings(
  kind: ProviderKind,
  cache_ttl_secs: bool,
  poll_interval_secs: bool,
) -> mogh_error::Result<()> {
  for (sent, field, resource) in [
    (cache_ttl_secs, "cache_ttl_secs", ProviderResource::Secrets),
    (
      poll_interval_secs,
      "poll_interval_secs",
      ProviderResource::Filesystems,
    ),
  ] {
    if sent && !kind.serves_resource(resource) {
      return Err(
        anyhow!(
          "'{field}' only applies to providers serving {}: {kind} \
          providers serve none",
          resource.noun()
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
  }
  Ok(())
}

/// The service account login of an OvhKms provider: `credential_id`
/// is the OAuth2 client id, so the credential must hold its client
/// secret (a token, inline or `token_path`), with no certificate
/// alongside (one auth mode), and `auth_endpoint` (the token
/// endpoint) only applies with it. `has_token` / `has_certificate`:
/// what the provider holds after the request, as far as the request
/// tells (an update leaving a stored credential alone is checked
/// when the provider is tested or its keys load).
fn ensure_ovh_login(
  kind: ProviderKind,
  credential_id: Option<&str>,
  auth_endpoint: Option<&str>,
  has_token: bool,
  has_certificate: bool,
) -> mogh_error::Result<()> {
  if !matches!(kind, ProviderKind::OvhKms) {
    return Ok(());
  }
  let refuse = |message: &str| {
    Err(anyhow!("{message}").status_code(StatusCode::BAD_REQUEST))
  };
  if credential_id.is_none() {
    if auth_endpoint.is_some() {
      return refuse(
        "'auth_endpoint' on an OvhKms provider is the token endpoint \
        of a service account login: set 'credential_id' (the OAuth2 \
        client id)",
      );
    }
    return Ok(());
  }
  if has_certificate {
    return refuse(
      "'credential_id' (the OAuth2 client id of a service account) \
      cannot be combined with an mTLS certificate: the provider logs \
      in with the client secret, or presents the certificate",
    );
  }
  if !has_token {
    return refuse(
      "'credential_id' (the OAuth2 client id of a service account) \
      needs the client secret as the credential ('credential', or \
      'token_path')",
    );
  }
  Ok(())
}

/// The inline credential parts of a create / update request:
/// trimmed token, and the certificate PEM with a separately
/// passed private key PEM appended.
fn inline_credential(
  credential: Option<String>,
  certificate: Option<String>,
  certificate_key: Option<String>,
) -> mogh_error::Result<Option<KeyCredential>> {
  let token = trimmed(credential);
  let certificate =
    certificate.filter(|c| !c.trim().is_empty()).map(|c| {
      match certificate_key.as_ref().filter(|k| !k.trim().is_empty())
      {
        Some(key) => format!("{}\n{}", c.trim_end(), key.trim()),
        None => c.trim().to_string(),
      }
    });
  if certificate.is_none()
    && certificate_key.is_some_and(|k| !k.trim().is_empty())
  {
    return Err(
      anyhow!("'certificate_key' requires 'certificate'")
        .status_code(StatusCode::BAD_REQUEST),
    );
  }
  if token.is_none() && certificate.is_none() {
    return Ok(None);
  }
  Ok(Some(KeyCredential {
    token: token.map(secrecy::SecretString::from),
    certificate: certificate.map(secrecy::SecretString::from),
  }))
}

/// The inline-credential request checks shared by create and
/// update: `certificate` only for OvhKms, and no mixing with
/// credential file paths on the Core host.
fn validate_inline_credential(
  kind: ProviderKind,
  inline: &KeyCredential,
  has_file_paths: bool,
) -> mogh_error::Result<()> {
  if inline.certificate.is_some()
    && !matches!(kind, ProviderKind::OvhKms)
  {
    return Err(
      anyhow!(
        "'certificate' only applies to 'OvhKms' kind providers"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  if has_file_paths {
    return Err(
      anyhow!(
        "An inline 'credential' / 'certificate' cannot be combined \
        with credential file paths on the Core host"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// The credential file path checks shared by create and update:
/// certificate paths only for OvhKms, and a key path needs its
/// certificate path.
fn validate_file_paths(
  kind: ProviderKind,
  certificate_path: Option<&str>,
  certificate_key_path: Option<&str>,
) -> mogh_error::Result<()> {
  if (certificate_path.is_some() || certificate_key_path.is_some())
    && !matches!(kind, ProviderKind::OvhKms)
  {
    return Err(
      anyhow!(
        "'certificate_path' / 'certificate_key_path' only apply to 'OvhKms' kind providers"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  if certificate_key_path.is_some() && certificate_path.is_none() {
    return Err(
      anyhow!("'certificate_key_path' requires 'certificate_path'")
        .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// Whether an update field was sent as an empty (or whitespace
/// only) string: the "clear it" of the fields documented so. An
/// absent field leaves the stored value unchanged instead.
fn blank(field: &Option<String>) -> bool {
  field
    .as_deref()
    .is_some_and(|field| field.trim().is_empty())
}

/// An optional field's value after an update: cleared, replaced
/// by the (trimmed) update, or else the stored value.
fn merged<'a>(
  clear: bool,
  update: Option<&'a str>,
  stored: Option<&'a str>,
) -> Option<&'a str> {
  if clear { None } else { update.or(stored) }
}

/// A provider left on credential files by an update still needs a
/// credential to authenticate with: OvhKms a token or a certificate
/// file, Barbican / Vault / Cicada a token file; a git host may
/// hold none (public repositories). Create enforces the same
/// through its required fields; an update can only get here by
/// clearing paths.
fn validate_file_credential(
  kind: ProviderKind,
  token_path: Option<&str>,
  certificate_path: Option<&str>,
) -> mogh_error::Result<()> {
  let required = match kind {
    ProviderKind::Git => return Ok(()),
    ProviderKind::OvhKms => {
      if token_path.is_some() || certificate_path.is_some() {
        return Ok(());
      }
      "'token_path' or 'certificate_path'"
    }
    ProviderKind::Barbican
    | ProviderKind::Vault
    | ProviderKind::Cicada => {
      if token_path.is_some() {
        return Ok(());
      }
      "'token_path'"
    }
  };
  Err(
    anyhow!(
      "The update leaves the provider without a credential: it \
      needs {required}, or an inline 'credential'"
    )
    .status_code(StatusCode::BAD_REQUEST),
  )
}

/// The checks of a provider left on credential files, on the
/// merged values: a consistent path set ([validate_file_paths])
/// holding a credential to authenticate with
/// ([validate_file_credential]).
fn validate_files_left(
  kind: ProviderKind,
  token_path: Option<&str>,
  certificate_path: Option<&str>,
  certificate_key_path: Option<&str>,
) -> mogh_error::Result<()> {
  validate_file_paths(kind, certificate_path, certificate_key_path)?;
  validate_file_credential(kind, token_path, certificate_path)
}

/// [validate_files_left] on an updated row still on credential
/// files, run inside the update's transaction: two concurrent
/// updates each clearing one credential file pass against their
/// own read, not together.
pub(crate) fn validate_updated_provider(
  provider: &ProviderRecord,
) -> mogh_error::Result<()> {
  if provider.credential_set || provider.jwt_path.is_some() {
    return Ok(());
  }
  validate_files_left(
    provider.kind,
    provider.token_path.as_deref(),
    provider.certificate_path.as_deref(),
    provider.certificate_key_path.as_deref(),
  )
}

/// The stored inline credential of a provider holding one,
/// decrypted, with the wrapped credential DEK of the envelope it
/// came from. An update keeping stored parts stores its result
/// compare-and-swap on that DEK ([UpdateCredential::Inline]), so
/// a credential update committed since this read is never
/// silently reverted.
async fn stored_credential(
  provider: &ProviderRecord,
) -> mogh_error::Result<(KeyCredential, String)> {
  // Read before the decrypt (which reads the envelope again): a
  // change in between fails the swap instead of landing stale
  // parts.
  let Some(expected) =
    query::provider::get_provider_credential(&provider.id)
      .await?
      .map(|data| data.key)
  else {
    // Switched to credential files since the provider was read.
    return Err(
      anyhow!("Provider credential changed concurrently, retry")
        .status_code(StatusCode::CONFLICT),
    );
  };
  let credential = crate::providers::resolve_key_credential(provider)
    .await?
    .context("Provider has no inline credential")?;
  Ok((credential, expected))
}

/// Load and vet the bootstrap key an inline credential is
/// encrypted under ([ensure_bootstrap_key]): `provider` is the
/// provider it would bootstrap, None on a create (a new provider
/// can't be on any key's chain yet).
async fn bootstrap_key(
  id: &EncryptionKeyId,
  provider: Option<&ProviderId>,
) -> mogh_error::Result<
  cicada_client::entities::encryption_key::EncryptionKeyRecord,
> {
  let key = query::encryption_key::get_encryption_key(&id.0).await?;
  ensure_bootstrap_key(
    &key,
    provider.map(std::slice::from_ref).unwrap_or_default(),
  )
  .await?;
  Ok(key)
}

/// Encrypt the inline credential under the bootstrap key, with
/// the provider id as associated data.
async fn encrypt_credential(
  bootstrap: &EncryptionKeyId,
  inline: &KeyCredential,
  provider_id: &str,
) -> mogh_error::Result<cicada_client::entities::EncryptedData> {
  // The plaintext credential, wiped once sealed.
  let payload = mogh_encryption::Zeroizing::new(
    serde_json::to_vec(inline)
      .context("Failed to serialize provider credential")?,
  );
  encrypt_data(&bootstrap.0, &payload, &provider_id)
    .await
    .map_err(|e| {
      e.error
        .context(
          "Failed to encrypt the credential under the bootstrap key (is it initialized?)",
        )
        .into()
    })
}

/// An admin's (403 for anyone else) when the app key, or a
/// key holding a login provider's client secret, loads through the
/// provider ([query::encryption_key::provider_login_secret_guard]):
/// its connection and credential decide whether the login
/// providers' client secrets can be read after the next load, and
/// the KMS it points at is handed the credential and the key's
/// location. `verb` names the change ("update").
async fn ensure_may_change_login_secret_provider(
  client: &crate::auth::middleware::Client,
  provider: &ProviderId,
  verb: &str,
) -> mogh_error::Result<()> {
  if client.is_admin_user() {
    return Ok(());
  }
  match query::encryption_key::provider_login_secret_guard(provider)
    .await?
  {
    None => Ok(()),
    Some(of) => admin_for(
      client,
      &format!(
        "{verb} a provider the app secrets load through ('{of}' \
        loads through it)"
      ),
    ),
  }
}

/// What an update sends of the credential, for the endpoint
/// re-entry rule ([ensure_repoint_allowed]).
#[derive(Debug, Clone, Copy)]
struct Reentry {
  /// An inline credential in the request itself (a token, or an
  /// OvhKms certificate), not counting stored parts merged in.
  inline: bool,
  /// An admin's credential file paths: `token_path` /
  /// `certificate_path` set. Anyone else can only re-send the
  /// stored paths (the host path gate), which enters nothing.
  files: bool,
  /// An admin's `jwt_path`: the workload identity token is
  /// sent to the endpoint like a credential, so it is entered
  /// again the same way (and the switch clears the file paths).
  jwt: bool,
  /// A git host dropping its credential (`clear_credential`):
  /// nothing stored reaches the new endpoint either.
  drop: bool,
  /// Per path column, whether the request sets or clears it: a
  /// file re-entry must leave no stored path behind for the new
  /// endpoint.
  token_path: bool,
  certificate_path: bool,
  certificate_key_path: bool,
  jwt_path: bool,
}

/// Whether the update moves an endpoint the credential is sent to:
/// `endpoint`, or a Barbican provider's `auth_endpoint` (Keystone,
/// which is sent the application credential secret). The request
/// values are the normalized ones (None = left out).
fn repointed(
  stored: &ProviderRecord,
  endpoint: Option<&str>,
  auth_endpoint: Option<&str>,
) -> bool {
  endpoint_moved(endpoint, Some(&stored.endpoint))
    || endpoint_moved(auth_endpoint, stored.auth_endpoint.as_deref())
}

/// The plain http warnings of an OvhKms / Barbican / Vault
/// provider (allowed, for in-cluster setups such as an OpenBao over
/// plain http): the credential and the served data (key material,
/// secret values) cross the hop unencrypted (the credential to a
/// Barbican provider's Keystone auth endpoint too), and responses
/// can be forged. The Cicada kind warns through [cicada::warn_http]
/// instead, which knows its credential modes; a git host refuses
/// http.
fn plain_http_warnings(
  kind: ProviderKind,
  name: &str,
  endpoint: &str,
  auth_endpoint: Option<&str>,
) -> Vec<String> {
  use crate::clients::cicada::credential::plain_http_warning;
  let what = format!("{kind} provider '{name}'");
  let mut warnings = Vec::new();
  warnings.extend(plain_http_warning(
    &what,
    endpoint,
    "the credential and the key material / secret values",
  ));
  if let Some(auth_endpoint) = auth_endpoint {
    warnings.extend(plain_http_warning(
      &format!("{what} (auth endpoint)"),
      auth_endpoint,
      "the credential",
    ));
  }
  warnings
}

/// Logs the kind's plain http warning: [plain_http_warnings], or
/// the Cicada kind's own ([cicada::warn_http]).
fn warn_http(
  kind: ProviderKind,
  name: &str,
  endpoint: &str,
  auth_endpoint: Option<&str>,
  credential_id: Option<&str>,
) {
  match kind {
    ProviderKind::Cicada => cicada::warn_http(
      &format!("Cicada provider '{name}'"),
      endpoint,
      credential_id,
      "secret values, file contents and key material",
    ),
    ProviderKind::Git => {}
    _ => {
      for warning in
        plain_http_warnings(kind, name, endpoint, auth_endpoint)
      {
        warn!("{warning}");
      }
    }
  }
}

/// The endpoint re-entry rule ([ensure_credential_reentered]) for
/// an update of `stored`: the credential is entered again by an
/// inline one in the request, by an admin's file paths
/// covering every path `stored` holds (each set or cleared by the
/// request), or dropped altogether (a git host).
fn ensure_repoint_allowed(
  stored: &ProviderRecord,
  endpoint: Option<&str>,
  auth_endpoint: Option<&str>,
  reentry: Reentry,
) -> mogh_error::Result<()> {
  // A switch to the other source clears its paths: an admin's
  // file paths cover a stored `jwt_path`, and an admin's
  // `jwt_path` the stored file paths.
  let files_covered = [
    (&stored.token_path, reentry.token_path || reentry.jwt),
    (
      &stored.certificate_path,
      reentry.certificate_path || reentry.jwt,
    ),
    (
      &stored.certificate_key_path,
      reentry.certificate_key_path || reentry.jwt,
    ),
    (&stored.jwt_path, reentry.jwt_path || reentry.files),
  ]
  .into_iter()
  .all(|(path, sent)| path.is_none() || sent);
  ensure_credential_reentered(
    repointed(stored, endpoint, auth_endpoint),
    stored.credential_set
      || stored.token_path.is_some()
      || stored.certificate_path.is_some()
      || stored.certificate_key_path.is_some()
      || stored.jwt_path.is_some(),
    reentry.inline
      || reentry.drop
      || ((reentry.files || reentry.jwt) && files_covered),
  )
}

/// What an UpdateProvider sends of the provider's connection and
/// credential, for the admin gate on providers the app
/// secrets load through ([ensure_may_change_login_secret_provider])
/// and the one on providers keys live on ([ensure_may_reconnect]).
/// Captured from the raw request, so it can be compared with the
/// early read and again with the locked row.
struct ConnectionUpdate {
  endpoint: Option<String>,
  auth_endpoint: Option<String>,
  /// `auth_endpoint` sent as "" (an OvhKms token endpoint dropped).
  clear_auth_endpoint: bool,
  /// Raw: "" clears.
  credential_id: Option<String>,
  /// The Vault settings, raw: "" clears one.
  namespace: Option<String>,
  kv_mount: Option<String>,
  auth_mount: Option<String>,
  /// The login settings, raw: "" clears one.
  role: Option<String>,
  federation_idp: Option<String>,
  federation_protocol: Option<String>,
  project_id: Option<String>,
  token_path: Option<String>,
  certificate_path: Option<String>,
  certificate_key_path: Option<String>,
  jwt_path: Option<String>,
  encryption_key: Option<EncryptionKeyId>,
  /// Any inline credential part sent (set or cleared): write-only,
  /// so always a change.
  inline: bool,
  /// The credential dropped (a git host).
  clear_credential: bool,
}

impl ConnectionUpdate {
  fn of(update: &UpdateProvider) -> ConnectionUpdate {
    ConnectionUpdate {
      endpoint: trimmed(update.endpoint.clone())
        .map(|endpoint| endpoint.trim_end_matches('/').to_string()),
      auth_endpoint: trimmed(update.auth_endpoint.clone()),
      clear_auth_endpoint: blank(&update.auth_endpoint),
      credential_id: update.credential_id.clone(),
      namespace: update.namespace.clone(),
      kv_mount: update.kv_mount.clone(),
      auth_mount: update.auth_mount.clone(),
      role: update.role.clone(),
      federation_idp: update.federation_idp.clone(),
      federation_protocol: update.federation_protocol.clone(),
      project_id: update.project_id.clone(),
      token_path: update.token_path.clone(),
      certificate_path: update.certificate_path.clone(),
      certificate_key_path: update.certificate_key_path.clone(),
      jwt_path: update.jwt_path.clone(),
      encryption_key: update.encryption_key.clone(),
      inline: update.credential.is_some()
        || update.certificate.is_some()
        || update.certificate_key.is_some(),
      clear_credential: update.clear_credential.unwrap_or_default(),
    }
  }

  /// Whether the update changes anything but the name and the
  /// resource settings of `stored`: its connection
  /// ([ConnectionUpdate::changes_connection]) or the bootstrap key
  /// of its inline credential.
  fn changes(&self, stored: &ProviderRecord) -> bool {
    self.changes_connection(stored)
      || self.encryption_key.as_ref().is_some_and(|key| {
        stored.encryption_key.as_ref().is_none_or(|s| s.0 != key.0)
      })
  }

  /// Whether the update changes how `stored` connects: its
  /// endpoint or Keystone auth endpoint, credential id, Vault
  /// settings (the namespace and mounts the keys and mappings are
  /// read in, see [crate::clients::vault::VaultSettings]), inline
  /// credential or certificate parts, credential file paths, or
  /// the credential dropped. A field counts only when it differs
  /// from the stored value (normalized: trimmed, "" clearing an
  /// optional one), so re-sending unchanged values (Terraform
  /// sends `endpoint` on every update) is not a change. An inline
  /// credential part always is.
  fn changes_connection(&self, stored: &ProviderRecord) -> bool {
    /// An optional text field: None = left out, "" = clear.
    fn changed(
      sent: &Option<String>,
      stored: &Option<String>,
    ) -> bool {
      match sent.as_deref().map(str::trim) {
        None => false,
        Some("") => stored.is_some(),
        Some(sent) => Some(sent) != stored.as_deref(),
      }
    }
    self.inline
      || (self.clear_credential
        && (stored.credential_set
          || stored.token_path.is_some()
          || stored.jwt_path.is_some()))
      || endpoint_moved(
        self.endpoint.as_deref(),
        Some(&stored.endpoint),
      )
      || endpoint_moved(
        self.auth_endpoint.as_deref(),
        stored.auth_endpoint.as_deref(),
      )
      || (self.clear_auth_endpoint && stored.auth_endpoint.is_some())
      || changed(&self.credential_id, &stored.credential_id)
      || vault_setting_changed(
        self.namespace.as_deref(),
        stored.namespace.as_deref(),
      )
      || vault_setting_changed(
        self.kv_mount.as_deref(),
        stored.kv_mount.as_deref(),
      )
      || vault_setting_changed(
        self.auth_mount.as_deref(),
        stored.auth_mount.as_deref(),
      )
      || changed(&self.role, &stored.role)
      || changed(&self.federation_idp, &stored.federation_idp)
      || changed(
        &self.federation_protocol,
        &stored.federation_protocol,
      )
      || changed(&self.project_id, &stored.project_id)
      || changed(&self.token_path, &stored.token_path)
      || changed(&self.certificate_path, &stored.certificate_path)
      || changed(
        &self.certificate_key_path,
        &stored.certificate_key_path,
      )
      || changed(&self.jwt_path, &stored.jwt_path)
  }
}

/// `provider:connect` on the provider, and `encryption_key:custody`
/// on every key living on it (`keys`: active or archived ones), for
/// an update changing how it connects
/// ([ConnectionUpdate::changes_connection]). Every load of those
/// keys goes through the provider's endpoint, which is handed the
/// key's location on the KMS (a Cicada provider: the wrapped key
/// blob), so whoever points it at their own server could capture
/// the keys. Admins hold custody like every capability. A rename,
/// the resource settings, and moving the stored credential to
/// another bootstrap key take `provider:update` alone. Checked on
/// the early read, and again on the locked row
/// ([query::provider::update_provider]).
fn ensure_may_reconnect(
  access: &Access,
  provider: &ProviderRecord,
  keys: &[EncryptionKeyId],
) -> mogh_error::Result<()> {
  access.ensure(Capability::ProviderConnect, &provider.id)?;
  if keys
    .iter()
    .all(|key| access.allows(Capability::EncryptionKeyCustody, key))
  {
    return Ok(());
  }
  Err(
    anyhow!(
      "Permission denied: changing the endpoint, credential, \
      credential files or Vault namespace / mounts of provider '{}' \
      needs 'encryption_key:custody' on every key living on it \
      (archived ones included). Every load of them goes through its \
      endpoint, which is handed their location on the KMS (or their \
      wrapped material). Renaming it and moving its stored \
      credential to another bootstrap key take 'provider:update' \
      alone",
      provider.name
    )
    .status_code(StatusCode::FORBIDDEN),
  )
}

/// The attach rule on a provider credential's bootstrap key
/// (`encryption_key:attach` on it): unless it is the provider's
/// current one, or the default key a credential lands on without a
/// choice.
fn ensure_may_attach_bootstrap(
  access: &Access,
  key: &EncryptionKeyId,
  current: Option<&EncryptionKeyId>,
) -> mogh_error::Result<()> {
  super::ensure_may_attach_key(access, key, current)
}

/// The provider records a write answers with, on the tier of the
/// reads ([redact_unread]): connection config without
/// `provider:read` on the provider.
fn written(
  access: &Access,
  mut providers: Vec<ProviderRecord>,
) -> Vec<ProviderRecord> {
  redact_unread(access, &mut providers);
  providers
}

/// [written] for one provider.
fn written_one(
  access: &Access,
  mut provider: ProviderRecord,
) -> ProviderRecord {
  redact_unread(access, std::slice::from_mut(&mut provider));
  provider
}

impl Resolve<WriteArgs> for CreateProvider {
  #[instrument(
    "CreateProvider",
    skip_all,
    fields(
      operator = %client,
      provider = self.name,
      kind = ?self.kind,
      endpoint = self.endpoint,
      auth_endpoint = self.auth_endpoint,
      kms_id = self.kms_id,
      namespace = self.namespace,
      kv_mount = self.kv_mount,
      auth_mount = self.auth_mount,
      inline_credential = self.credential.is_some(),
      inline_certificate = self.certificate.is_some(),
      encryption_key = super::span::id(&self.encryption_key),
      token_path = self.token_path,
      certificate_path = self.certificate_path,
      certificate_key_path = self.certificate_key_path,
      jwt_path = self.jwt_path,
      role = self.role,
      cache_ttl_secs = self.cache_ttl_secs,
      poll_interval_secs = self.poll_interval_secs,
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::ProviderCreate)?;
    if let Some(key) = &self.encryption_key {
      ensure_may_attach_bootstrap(&access, key, None)?;
    }
    self.name = validate_plain_name("provider", &self.name)?;
    let kind = self.kind;

    let endpoint = trimmed(Some(self.endpoint))
      .context("Provider requires 'endpoint'")
      .status_code(StatusCode::BAD_REQUEST)?;
    let endpoint = endpoint.trim_end_matches('/').to_string();
    // `http://` stays allowed on every kind but Git, an in-cluster
    // OpenBao over plain http is a common (and contained)
    // deployment; a git host's endpoint that is not https takes an
    // admin.
    ensure_kind_endpoint(client, kind, &endpoint, None)?;
    let auth_endpoint = trimmed(self.auth_endpoint);
    if let Some(auth_endpoint) = &auth_endpoint {
      ensure_endpoint_no_userinfo(auth_endpoint)?;
    }
    let kms_id = trimmed(self.kms_id);
    let credential_id = trimmed(self.credential_id);
    let token_path = trimmed(self.token_path);
    let certificate_path = trimmed(self.certificate_path);
    let certificate_key_path = trimmed(self.certificate_key_path);
    let jwt_path = trimmed(self.jwt_path);
    let role = login_setting("role", self.role)?;
    let federation_idp =
      login_setting("federation_idp", self.federation_idp)?;
    let federation_protocol =
      login_setting("federation_protocol", self.federation_protocol)?;
    let project_id = login_setting("project_id", self.project_id)?;
    let has_file_paths = token_path.is_some()
      || certificate_path.is_some()
      || certificate_key_path.is_some();
    // Before the probe below reads the files.
    for (field, path) in [
      ("token_path", &token_path),
      ("certificate_path", &certificate_path),
      ("certificate_key_path", &certificate_key_path),
      ("jwt_path", &jwt_path),
    ] {
      ensure_host_path_allowed(client, field, path.as_deref(), None)?;
    }

    // Fields the kind does not use are refused, never silently
    // dropped: a client must not mistake an ignored field for an
    // honored one.
    if auth_endpoint.is_some()
      && !matches!(
        kind,
        ProviderKind::Barbican | ProviderKind::OvhKms
      )
    {
      return Err(
        anyhow!(
          "'auth_endpoint' only applies to 'Barbican' and 'OvhKms' \
          kind providers"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    if kms_id.is_some() && !matches!(kind, ProviderKind::OvhKms) {
      return Err(
        anyhow!("'kms_id' only applies to 'OvhKms' kind providers")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }
    ensure_resource_settings(
      kind,
      self.cache_ttl_secs.is_some(),
      self.poll_interval_secs.is_some(),
    )?;
    // credential_id doubles as the optional AppRole role id on
    // Vault, the service account's client id on OvhKms, and is the
    // remote api key on Cicada (unset = signing key mode).
    validate_kind_config(
      kind,
      &endpoint,
      auth_endpoint.as_deref(),
      kms_id.as_deref(),
      credential_id.as_deref(),
      jwt_path.is_some(),
    )?;
    validate_file_paths(
      kind,
      certificate_path.as_deref(),
      certificate_key_path.as_deref(),
    )?;
    validate_vault_settings(
      matches!(kind, ProviderKind::Vault),
      [
        ("namespace", self.namespace.as_deref()),
        ("kv_mount", self.kv_mount.as_deref()),
        ("auth_mount", self.auth_mount.as_deref()),
      ],
    )?;
    let namespace = vault_setting(self.namespace);
    let kv_mount = vault_setting(self.kv_mount);
    let auth_mount = vault_setting(self.auth_mount);
    let cache_ttl_secs =
      self.cache_ttl_secs.unwrap_or(DEFAULT_CACHE_TTL_SECS);
    let cache_ttl_secs_db =
      i64_field(cache_ttl_secs, "cache_ttl_secs")?;
    let poll_interval_secs = validate_poll_interval(
      self
        .poll_interval_secs
        .unwrap_or(DEFAULT_POLL_INTERVAL_SECS),
    )?;

    let inline = inline_credential(
      self.credential,
      self.certificate,
      self.certificate_key,
    )?;
    // A Cicada credential is parsed for its auth mode before
    // anything reaches the remote, and stored canonical.
    let inline = match inline {
      Some(mut inline) if matches!(kind, ProviderKind::Cicada) => {
        if let Some(token) = &inline.token {
          let canonical = canonical_cicada_credential(
            credential_id.as_deref(),
            token.expose_secret(),
          )?;
          inline.token =
            Some(secrecy::SecretString::from(canonical.to_string()));
        }
        Some(inline)
      }
      inline => inline,
    };
    warn_http(
      kind,
      &self.name,
      &endpoint,
      auth_endpoint.as_deref(),
      credential_id.as_deref(),
    );
    validate_identity(
      kind.as_ref(),
      identity_login(kind),
      Identity {
        jwt_path: jwt_path.as_deref(),
        role: role.as_deref(),
        federation_idp: federation_idp.as_deref(),
        federation_protocol: federation_protocol.as_deref(),
        project_id: project_id.as_deref(),
      },
      credential_id.as_deref(),
      inline.is_some() || has_file_paths,
    )?;
    ensure_ovh_login(
      kind,
      credential_id.as_deref(),
      auth_endpoint.as_deref(),
      inline.as_ref().is_some_and(|inline| inline.token.is_some())
        || token_path.is_some(),
      inline
        .as_ref()
        .is_some_and(|inline| inline.certificate.is_some())
        || certificate_path.is_some(),
    )?;
    let bootstrap = match (&inline, self.encryption_key) {
      (Some(inline), Some(id)) => {
        validate_inline_credential(kind, inline, has_file_paths)?;
        Some(bootstrap_key(&id, None).await?)
      }
      (Some(inline), None) => {
        validate_inline_credential(kind, inline, has_file_paths)?;
        // The default key, as for environments and filesystems. A
        // new provider is on no key's load chain yet, so no loop is
        // possible; the key still has to be active.
        let key =
          query::encryption_key::default_encryption_key().await?;
        ensure_bootstrap_key(&key, &[]).await?;
        Some(key)
      }
      (None, Some(_)) => {
        return Err(
          anyhow!(
            "'encryption_key' only applies alongside an inline \
            'credential' / 'certificate'"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
      (None, None) => {
        // A git host serving public repositories needs none.
        if !has_file_paths
          && jwt_path.is_none()
          && !matches!(kind, ProviderKind::Git)
        {
          return Err(
            anyhow!(
              "{kind} providers require a credential: 'credential' (stored encrypted on the database under a bootstrap key) or 'token_path' / 'certificate_path' (credential files on the Core host), or a workload identity ('jwt_path')"
            )
            .status_code(StatusCode::BAD_REQUEST),
          );
        }
        None
      }
    };

    // Prove the connection / credentials against the remote before
    // the provider is created (a git host names no repository, so
    // there is nothing to probe yet: its endpoint / credential are
    // verified when a filesystem sources a repository, or through
    // TestRepository).
    let candidate = ProviderRecord {
      id: ProviderId(String::new()),
      name: self.name.clone(),
      kind,
      serves: kind.serves().to_vec(),
      endpoint: endpoint.clone(),
      auth_endpoint: auth_endpoint.clone(),
      kms_id: kms_id.clone(),
      credential_id: credential_id.clone(),
      namespace: namespace.clone(),
      kv_mount: kv_mount.clone(),
      auth_mount: auth_mount.clone(),
      role: role.clone(),
      credential_set: false,
      encryption_key: None,
      encryption_key_name: None,
      token_path: token_path.clone(),
      certificate_path: certificate_path.clone(),
      certificate_key_path: certificate_key_path.clone(),
      federation_idp: federation_idp.clone(),
      federation_protocol: federation_protocol.clone(),
      project_id: project_id.clone(),
      jwt_path: jwt_path.clone(),
      cache_ttl_secs,
      poll_interval_secs: poll_interval_secs as u64,
      last_sync: None,
      archived: None,
      created_at: Default::default(),
      updated_at: Default::default(),
    };
    probe_provider(&candidate, inline.clone())
      .await
      .map_err(|e| e.error.context("Provider verification failed"))
      .status_code(StatusCode::BAD_REQUEST)?;

    // The id is generated up front so the inline credential can
    // be encrypted (with the id as associated data) and inserted
    // atomically with the provider row.
    let id = new_id();
    let credential = match (&inline, &bootstrap) {
      (Some(inline), Some(bootstrap)) => Some(
        encrypt_credential(
          &bootstrap.id,
          inline,
          &ProviderId::from_u128(id.as_u128()).0,
        )
        .await?,
      ),
      _ => None,
    };

    query::provider::create_provider(CreateProviderQuery {
      id,
      name: self.name,
      kind,
      endpoint,
      auth_endpoint,
      kms_id,
      credential_id,
      namespace,
      kv_mount,
      auth_mount,
      role,
      federation_idp,
      federation_protocol,
      project_id,
      token_path,
      certificate_path,
      certificate_key_path,
      jwt_path,
      encryption_key: bootstrap
        .as_ref()
        .map(|b| id_uuid(&b.id))
        .transpose()?,
      credential,
      cache_ttl_secs: cache_ttl_secs_db,
      poll_interval_secs,
    })
    .await
    .map(|provider| written_one(&access, provider))
  }
}

//

impl Resolve<WriteArgs> for UpdateProvider {
  #[instrument(
    "UpdateProvider",
    skip_all,
    fields(
      operator = %client,
      provider = self.id.0,
      name = self.name,
      endpoint = self.endpoint,
      auth_endpoint = self.auth_endpoint,
      namespace = self.namespace,
      kv_mount = self.kv_mount,
      auth_mount = self.auth_mount,
      role = self.role,
      credential_updated = self.credential.is_some(),
      certificate_updated = self.certificate.is_some(),
      clear_credential = self.clear_credential,
      encryption_key = super::span::id(&self.encryption_key),
      token_path = self.token_path,
      certificate_path = self.certificate_path,
      certificate_key_path = self.certificate_key_path,
      jwt_path = self.jwt_path,
      cache_ttl_secs = self.cache_ttl_secs,
      poll_interval_secs = self.poll_interval_secs,
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    // The connection takes `provider:connect` (checked below on what
    // it changes), the name, cache and poll interval and the
    // credential's key `provider:update`: the request opens with one
    // (see provider_update).
    let access = Access::of(client).await?;
    access.ensure_any(&provider_update(&self), &self.id)?;
    if self.name.is_some()
      || self.cache_ttl_secs.is_some()
      || self.poll_interval_secs.is_some()
      || self.encryption_key.is_some()
    {
      access.ensure(Capability::ProviderUpdate, &self.id)?;
    }
    self.name = self
      .name
      .map(|name| validate_plain_name("provider", &name))
      .transpose()?;
    // The login settings: trimmed in place ("" stays a clear), and
    // validated like at create.
    for field in [
      &mut self.role,
      &mut self.federation_idp,
      &mut self.federation_protocol,
      &mut self.project_id,
    ] {
      *field = field.as_deref().map(|value| value.trim().to_string());
    }
    let role = login_setting("role", self.role.clone())?;
    let federation_idp =
      login_setting("federation_idp", self.federation_idp.clone())?;
    let federation_protocol = login_setting(
      "federation_protocol",
      self.federation_protocol.clone(),
    )?;
    let project_id =
      login_setting("project_id", self.project_id.clone())?;
    let provider = query::provider::get_provider(&self.id.0).await?;
    let kind = provider.kind;
    ensure_resource_settings(
      kind,
      self.cache_ttl_secs.is_some(),
      self.poll_interval_secs.is_some(),
    )?;
    if let Some(ttl) = self.cache_ttl_secs {
      i64_field(ttl, "cache_ttl_secs")?;
    }
    if let Some(secs) = self.poll_interval_secs {
      validate_poll_interval(secs)?;
    }
    // Anything but the name and the resource settings changes how
    // the keys on the provider load. Only what differs from the
    // stored values counts: a rename re-sending the unchanged
    // connection (as Terraform does) stays open to admins.
    let connection = ConnectionUpdate::of(&self);
    // Whether the gate was passed over because nothing changed: the
    // locked row must then still show nothing changing (below).
    let unchanged_connection = !connection.changes(&provider);
    if !unchanged_connection {
      ensure_may_change_login_secret_provider(
        client,
        &provider.id,
        "update the connection or credential of",
      )
      .await?;
    }
    // The connection takes `provider:connect`, and the custody of
    // any key living on the provider (archived ones too). A fast
    // 403 before the probe; decided on the locked row below. So
    // does a new bootstrap key its attach.
    if connection.changes_connection(&provider) {
      ensure_may_reconnect(
        &access,
        &provider,
        &query::provider::provider_keys(&provider.id).await?,
      )?;
    }
    if let Some(key) = &self.encryption_key {
      ensure_may_attach_bootstrap(
        &access,
        key,
        provider.encryption_key.as_ref(),
      )?;
    }
    if self.auth_endpoint.is_some()
      && !matches!(
        kind,
        ProviderKind::Barbican | ProviderKind::OvhKms
      )
    {
      return Err(
        anyhow!(
          "'auth_endpoint' can only be updated on 'Barbican' and \
          'OvhKms' kind providers"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    // The Vault settings are connection changes (the admin
    // gate above while keys live on the provider), but move no
    // credential to another server: no re-entry. "" clears one.
    validate_vault_settings(
      matches!(kind, ProviderKind::Vault),
      [
        ("namespace", self.namespace.as_deref()),
        ("kv_mount", self.kv_mount.as_deref()),
        ("auth_mount", self.auth_mount.as_deref()),
      ],
    )?;
    // An empty string clears an OvhKms provider's token endpoint
    // (Barbican requires one: refused on the merged config below).
    let clear_auth_endpoint = blank(&self.auth_endpoint);
    self.endpoint = trimmed(self.endpoint)
      .map(|endpoint| endpoint.trim_end_matches('/').to_string());
    self.auth_endpoint = trimmed(self.auth_endpoint);
    if let Some(endpoint) = &self.endpoint {
      ensure_kind_endpoint(
        client,
        kind,
        endpoint,
        Some(provider.endpoint.as_str()),
      )?;
    }
    if let Some(auth_endpoint) = &self.auth_endpoint {
      ensure_endpoint_no_userinfo(auth_endpoint)?;
    }
    // An empty string clears the optional credential id, a
    // credential file path, or an inline credential part (an absent
    // field leaves it unchanged). On a git host, where no
    // credential id is ever set, clearing one is a no-op.
    let clears = ClearFields {
      auth_endpoint: clear_auth_endpoint,
      credential_id: blank(&self.credential_id)
        && !matches!(kind, ProviderKind::Git),
      token_path: blank(&self.token_path),
      certificate_path: blank(&self.certificate_path),
      certificate_key_path: blank(&self.certificate_key_path),
      jwt_path: blank(&self.jwt_path),
    };
    let clear_token = blank(&self.credential);
    let clear_certificate = blank(&self.certificate);
    let clear_credential = self.clear_credential.unwrap_or_default();
    self.credential_id = trimmed(self.credential_id);
    self.token_path = trimmed(self.token_path);
    self.certificate_path = trimmed(self.certificate_path);
    self.certificate_key_path = trimmed(self.certificate_key_path);
    self.jwt_path = trimmed(self.jwt_path);
    if matches!(kind, ProviderKind::Git)
      && self.credential_id.is_some()
    {
      return Err(
        anyhow!("'credential_id' does not apply to Git providers")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }
    if clear_credential && !matches!(kind, ProviderKind::Git) {
      return Err(
        anyhow!(
          "'clear_credential' only applies to Git providers (public \
          repositories): {kind} providers always hold a credential"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    ensure_host_paths_allowed(
      client,
      &[
        (
          "token_path",
          self.token_path.as_deref(),
          provider.token_path.as_deref(),
        ),
        (
          "certificate_path",
          self.certificate_path.as_deref(),
          provider.certificate_path.as_deref(),
        ),
        (
          "certificate_key_path",
          self.certificate_key_path.as_deref(),
          provider.certificate_key_path.as_deref(),
        ),
        (
          "jwt_path",
          self.jwt_path.as_deref(),
          provider.jwt_path.as_deref(),
        ),
      ],
    )?;
    // Only a path being set switches the credential source to
    // files: clearing one alone does not. Likewise the workload
    // identity.
    let file_field = self.token_path.is_some()
      || self.certificate_path.is_some()
      || self.certificate_key_path.is_some();
    let jwt_field = self.jwt_path.is_some();
    // Setting the workload identity replaces the stored credential,
    // its id included (the AppRole role id, the application
    // credential id, the remote api key): a request leaving
    // `credential_id` alone clears it.
    let clears = ClearFields {
      credential_id: clears.credential_id
        || (jwt_field
          && self.credential_id.is_none()
          && provider.credential_id.is_some()),
      ..clears
    };
    if jwt_field && file_field {
      return Err(
        anyhow!(
          "'jwt_path' cannot be combined with the credential file \
          paths: a provider authenticates with its workload identity \
          or with a credential"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }

    let inline = inline_credential(
      self.credential.take(),
      self.certificate.take(),
      self.certificate_key.take(),
    )?;
    if clear_credential
      && (inline.is_some() || file_field || jwt_field)
    {
      return Err(
        anyhow!(
          "'clear_credential' cannot be combined with 'credential' / \
          'token_path' / 'jwt_path'"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    let cicada_kind = matches!(kind, ProviderKind::Cicada);
    let reentry = Reentry {
      inline: inline.is_some(),
      files: client.is_admin_user()
        && (self.token_path.is_some()
          || self.certificate_path.is_some()),
      jwt: client.is_admin_user() && jwt_field,
      drop: clear_credential,
      token_path: self.token_path.is_some() || clears.token_path,
      certificate_path: self.certificate_path.is_some()
        || clears.certificate_path,
      certificate_key_path: self.certificate_key_path.is_some()
        || clears.certificate_key_path,
      jwt_path: jwt_field || clears.jwt_path,
    };
    ensure_repoint_allowed(
      &provider,
      self.endpoint.as_deref(),
      self.auth_endpoint.as_deref(),
      reentry,
    )?;
    // The Cicada credential id rules (the remote api key, or the
    // auth mode), planned on this read and checked again on the
    // locked row.
    let mut plan = CicadaCredentialPlan::new(
      cicada_kind,
      provider.credential_id.as_deref(),
      self.credential_id.as_deref(),
      clears.credential_id,
      reentry.inline || reentry.files || reentry.jwt,
      self.endpoint.as_deref(),
    )?;
    let token_path = merged(
      clears.token_path || clear_credential,
      self.token_path.as_deref(),
      provider.token_path.as_deref(),
    );
    let certificate_path = merged(
      clears.certificate_path || clear_credential,
      self.certificate_path.as_deref(),
      provider.certificate_path.as_deref(),
    );
    let certificate_key_path = merged(
      clears.certificate_key_path || clear_credential,
      self.certificate_key_path.as_deref(),
      provider.certificate_key_path.as_deref(),
    );
    // The workload identity after the update: set by the request,
    // or the stored one unless cleared or replaced by a credential
    // (an inline one or file paths switch the source).
    let jwt_path = if jwt_field {
      self.jwt_path.as_deref()
    } else if clears.jwt_path
      || inline.is_some()
      || file_field
      || clear_credential
    {
      None
    } else {
      provider.jwt_path.as_deref()
    };
    // Leaving the workload identity clears its companions the
    // request leaves alone: they would otherwise stay behind and
    // refuse the update as companions without `jwt_path`.
    if provider.jwt_path.is_some() && jwt_path.is_none() {
      for field in [
        &mut self.role,
        &mut self.federation_idp,
        &mut self.federation_protocol,
        &mut self.project_id,
      ] {
        if field.is_none() {
          *field = Some(String::new());
        }
      }
    }
    let identity = Identity {
      jwt_path,
      role: merged(
        blank(&self.role),
        role.as_deref(),
        provider.role.as_deref(),
      ),
      federation_idp: merged(
        blank(&self.federation_idp),
        federation_idp.as_deref(),
        provider.federation_idp.as_deref(),
      ),
      federation_protocol: merged(
        blank(&self.federation_protocol),
        federation_protocol.as_deref(),
        provider.federation_protocol.as_deref(),
      ),
      project_id: merged(
        blank(&self.project_id),
        project_id.as_deref(),
        provider.project_id.as_deref(),
      ),
    };
    // Validate the merged config, so the update cannot blank
    // fields into a combination create would reject (clearing the
    // credential id on Barbican, which requires one, fails here).
    let auth_endpoint_after = merged(
      clears.auth_endpoint,
      self.auth_endpoint.as_deref(),
      provider.auth_endpoint.as_deref(),
    );
    validate_kind_config(
      kind,
      self.endpoint.as_deref().unwrap_or(&provider.endpoint),
      auth_endpoint_after,
      provider.kms_id.as_deref(),
      plan.merged_id(),
      jwt_path.is_some(),
    )?;
    // Whether a credential (inline or files) is held after the
    // update: a new one, or the stored one neither replaced by the
    // workload identity nor cleared (clearing the last inline part
    // is refused below).
    let holds_credential = inline.is_some()
      || file_field
      || (!jwt_field
        && !clear_credential
        && (provider.credential_set
          || token_path.is_some()
          || certificate_path.is_some()));
    validate_identity(
      kind.as_ref(),
      identity_login(kind),
      identity,
      plan.merged_id(),
      holds_credential,
    )?;
    if clears.jwt_path
      && provider.jwt_path.is_some()
      && !holds_credential
      && !matches!(kind, ProviderKind::Git)
    {
      return Err(
        anyhow!(
          "Clearing 'jwt_path' leaves the provider without a \
          credential: store a 'credential' or set the credential \
          file paths in the same request"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }

    // An inline Cicada credential's token is parsed against the
    // merged credential id (the auth mode), and stored canonical.
    let inline = match inline {
      Some(mut inline) if cicada_kind => {
        if let Some(token) = &inline.token {
          inline.token = Some(secrecy::SecretString::from(
            plan
              .stored_credential(token.expose_secret().to_string())?,
          ));
        }
        Some(inline)
      }
      inline => inline,
    };
    // A new endpoint is sent only what the request carries: the
    // stored parts are not merged into its inline credential (an
    // OvhKms token sent alone replaces a stored certificate too).
    let repoint = repointed(
      &provider,
      self.endpoint.as_deref(),
      self.auth_endpoint.as_deref(),
    );
    // The Cicada kind warns with its probe, below.
    if repoint && !cicada_kind {
      warn_http(
        kind,
        &provider.name,
        self.endpoint.as_deref().unwrap_or(&provider.endpoint),
        self
          .auth_endpoint
          .as_deref()
          .or(provider.auth_endpoint.as_deref()),
        None,
      );
    }
    let ovh = matches!(kind, ProviderKind::OvhKms);
    // The stored envelope the new inline credential keeps parts
    // of, which guards its store.
    let mut expected = None;
    // The inline credential to store, when the update changes it.
    let inline = if let Some(mut inline) = inline {
      validate_inline_credential(
        kind,
        &inline,
        file_field || jwt_field,
      )?;
      // OvhKms stores token and certificate as one blob: a partial
      // update merges with the stored parts, so supplying a fresh
      // token does not wipe the stored certificate. A part the
      // request clears (empty string) is not merged back.
      let keep_token =
        inline.token.is_none() && !clear_token && !repoint;
      let keep_certificate = inline.certificate.is_none()
        && !clear_certificate
        && !repoint;
      if ovh
        && provider.credential_set
        && (keep_token || keep_certificate)
      {
        let (stored, stored_key) =
          stored_credential(&provider).await?;
        if keep_token {
          inline.token = stored.token;
        }
        if keep_certificate {
          inline.certificate = stored.certificate;
        }
        expected = Some(stored_key);
      }
      Some(inline)
    } else if !file_field
      && !jwt_field
      && !clear_credential
      && provider.credential_set
      && (clear_token || (ovh && clear_certificate))
    {
      // Clearing a part of the stored inline credential keeps the
      // other one (OvhKms: token and certificate), re-encrypted.
      // Nothing left to authenticate with is refused, unless the
      // kind needs none (a git host: the credential is dropped).
      let mut remaining = if ovh {
        let (stored, stored_key) =
          stored_credential(&provider).await?;
        expected = Some(stored_key);
        stored
      } else {
        KeyCredential {
          token: None,
          certificate: None,
        }
      };
      if clear_token {
        remaining.token = None;
      }
      if clear_certificate {
        remaining.certificate = None;
      }
      if remaining.token.is_none() && remaining.certificate.is_none()
      {
        if matches!(kind, ProviderKind::Git) {
          None
        } else {
          return Err(
            anyhow!(
              "Clearing the inline credential leaves the provider \
              without one: store another 'credential'{}, or switch to \
              credential files with the path fields",
              if ovh { " / 'certificate'" } else { "" }
            )
            .status_code(StatusCode::BAD_REQUEST),
          );
        }
      } else {
        Some(remaining)
      }
    } else {
      None
    };
    // A git host whose stored token is cleared drops its credential.
    let clear_credential = clear_credential
      || (matches!(kind, ProviderKind::Git)
        && clear_token
        && inline.is_none()
        && provider.credential_set
        && !file_field
        && !jwt_field);
    // The OvhKms service account rule, on what the provider holds
    // after the update: the merged inline parts, or the stored ones
    // (decrypted only when a client id is set, the rare case).
    if ovh {
      let (has_token, has_certificate) = match &inline {
        Some(inline) => {
          (inline.token.is_some(), inline.certificate.is_some())
        }
        None
          if provider.credential_set
            && plan.merged_id().is_some() =>
        {
          let (stored, _) = stored_credential(&provider).await?;
          (stored.token.is_some(), stored.certificate.is_some())
        }
        None => (false, false),
      };
      ensure_ovh_login(
        kind,
        plan.merged_id(),
        auth_endpoint_after,
        has_token || token_path.is_some(),
        has_certificate || certificate_path.is_some(),
      )?;
    }
    // A provider left on credential files (no inline credential
    // after the update) must still have a usable, consistent set
    // there: clearing the last credential file, or the certificate
    // path under a remaining key path, fails here. Switching to an
    // inline credential clears every path, so they do not matter.
    // Checked again on the updated row ([validate_updated_provider]).
    if inline.is_none()
      && jwt_path.is_none()
      && !clear_credential
      && (file_field || !provider.credential_set)
    {
      validate_files_left(
        kind,
        token_path,
        certificate_path,
        certificate_key_path,
      )?;
    }

    // A Cicada provider moving to another endpoint or credential
    // is verified like at create (another Core, and the credential
    // authenticates there), before anything is stored.
    if let Some(endpoint) = plan.probe_endpoint(&provider.endpoint) {
      cicada::warn_http(
        &format!("Cicada provider '{}'", provider.name),
        &endpoint,
        plan.merged_id(),
        "secret values, file contents and key material",
      );
      // A re-sent token file (or workload identity) replaces the
      // stored inline credential.
      let candidate = ProviderRecord {
        id: ProviderId(String::new()),
        endpoint,
        credential_id: plan.merged_id().map(str::to_string),
        credential_set: false,
        token_path: if jwt_field {
          None
        } else {
          token_path.map(str::to_string)
        },
        jwt_path: jwt_path.map(str::to_string),
        ..provider.clone()
      };
      // The inline credential the request carries (merged parts
      // included), or the stored one when only the endpoint moved
      // under an admin's re-sent paths / identity.
      let probe_credential = match &inline {
        Some(inline) => Some(inline.clone()),
        None
          if provider.credential_set && !file_field && !jwt_field =>
        {
          Some(stored_credential(&provider).await?.0)
        }
        None => None,
      };
      probe_provider(&candidate, probe_credential)
        .await
        .map_err(|e| e.error.context("Provider verification failed"))
        .status_code(StatusCode::BAD_REQUEST)?;
    }

    let bootstrap_id = self.encryption_key.take();
    let credential = if let Some(inline) = inline {
      // The requested key, else the provider's current bootstrap
      // key, else the default key (which, vetted below, must not
      // load through this provider).
      let bootstrap_id = match bootstrap_id
        .or_else(|| provider.encryption_key.clone())
      {
        Some(id) => id,
        None => {
          query::encryption_key::default_encryption_key().await?.id
        }
      };
      let bootstrap =
        bootstrap_key(&bootstrap_id, Some(&provider.id)).await?;
      let encrypted =
        encrypt_credential(&bootstrap.id, &inline, &provider.id.0)
          .await?;
      UpdateCredential::Inline(bootstrap.id, encrypted, expected)
    } else if bootstrap_id.is_some() {
      return Err(
        anyhow!(
          "'encryption_key' only applies alongside an inline \
          'credential' / 'certificate'; use UpdateProviderEncryptionKey \
          to move a stored credential to another bootstrap key"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    } else if clear_credential {
      UpdateCredential::Drop
    } else if jwt_field {
      // The workload identity replaces whatever credential is
      // stored or read from files, cleared on the locked row like
      // the switch to files below.
      UpdateCredential::Jwt
    } else if file_field {
      // Providing credential file paths switches the provider off
      // (and clears) its stored inline credential — otherwise the
      // stored credential would silently keep winning. Cleared
      // whatever the early read saw: the clear lands on the locked
      // row, so an inline credential stored in between (for the
      // endpoint it was entered for) never stays behind next to the
      // new paths, and is never sent on to a new endpoint. With
      // nothing stored the clear changes nothing.
      UpdateCredential::Clear
    } else {
      UpdateCredential::Keep
    };
    // Whether the credential to store keeps stored parts: only when
    // the early read saw no endpoint move.
    let merged =
      matches!(credential, UpdateCredential::Inline(_, _, Some(_)));
    // Anything that changes how the sourced filesystems' repositories
    // are reached warrants an immediate sync of them, and nothing
    // else does: a rename (or an update resending the current
    // endpoint) must not sync every sourced filesystem inline.
    let resync = kind.serves_resource(ProviderResource::Filesystems)
      && (connection.changes_connection(&provider)
        || plan.id_changed());
    let (endpoint, auth_endpoint) =
      (self.endpoint.clone(), self.auth_endpoint.clone());
    let paths = [
      self.token_path.clone(),
      self.certificate_path.clone(),
      self.certificate_key_path.clone(),
      self.jwt_path.clone(),
    ];
    self.clear_credential = None;
    let updated = query::provider::update_provider(
      self,
      credential,
      clears,
      // Decisive: the gates comparing with the stored values, again
      // on the locked row.
      |stored, keys| {
        if unchanged_connection
          && !client.is_admin_user()
          && connection.changes(stored)
        {
          // The admin gate was passed over on the early
          // read, where every connection field sent matched the
          // stored one; an update committed since changed one, and
          // re-sending the old value now would change it back.
          return Err(
            anyhow!(
              "Provider connection changed concurrently, retry"
            )
            .status_code(StatusCode::CONFLICT),
          );
        }
        if connection.changes_connection(stored) {
          ensure_may_reconnect(&access, stored, keys)?;
        }
        ensure_host_paths_allowed(
          client,
          &[
            (
              "token_path",
              paths[0].as_deref(),
              stored.token_path.as_deref(),
            ),
            (
              "certificate_path",
              paths[1].as_deref(),
              stored.certificate_path.as_deref(),
            ),
            (
              "certificate_key_path",
              paths[2].as_deref(),
              stored.certificate_key_path.as_deref(),
            ),
            (
              "jwt_path",
              paths[3].as_deref(),
              stored.jwt_path.as_deref(),
            ),
          ],
        )?;
        if let Some(endpoint) = &endpoint {
          ensure_kind_endpoint(
            client,
            stored.kind,
            endpoint,
            Some(stored.endpoint.as_str()),
          )?;
        }
        ensure_repoint_allowed(
          stored,
          endpoint.as_deref(),
          auth_endpoint.as_deref(),
          reentry,
        )?;
        if merged
          && repointed(
            stored,
            endpoint.as_deref(),
            auth_endpoint.as_deref(),
          )
        {
          // The endpoint moved since the early read: the stored
          // parts merged in would reach the new one.
          return Err(
            anyhow!("Provider endpoint changed concurrently, retry")
              .status_code(StatusCode::CONFLICT),
          );
        }
        plan.ensure_unchanged(
          stored.credential_id.as_deref(),
          &stored.endpoint,
        )
      },
      validate_updated_provider,
    )
    .await?;
    // Tokens minted under the old credential / endpoint are
    // forgotten (and revoked best-effort) once the change is
    // committed, and the cached values of the provider's mappings
    // dropped so connection changes apply immediately.
    if !unchanged_connection {
      match updated.kind {
        ProviderKind::OvhKms => {
          crate::clients::okms::forget_tokens(&updated.id.0)
        }
        ProviderKind::Cicada => cicada::forget_tokens(&updated.id.0),
        _ => {}
      }
    }
    invalidate_provider_mappings(&updated.id).await;
    // The repository caches are keyed by clone url: those of the
    // old endpoint are no source's any more.
    if updated.kind == ProviderKind::Git
      && updated.endpoint != provider.endpoint
    {
      git::collect_caches(&updated.id.0).await;
    }
    if resync && updated.archived.is_none() {
      // Best effort: failures land in the source statuses instead
      // of failing the update.
      let _ = sync_provider(&updated.id).await;
      return query::provider::get_provider(&updated.id.0)
        .await
        .map(|provider| written_one(&access, provider));
    }
    Ok(written_one(&access, updated))
  }
}

//

impl Resolve<WriteArgs> for UpdateProviderEncryptionKey {
  #[instrument(
    "UpdateProviderEncryptionKey",
    skip_all,
    fields(
      operator = %client,
      provider = self.id.0,
      encryption_key = self.encryption_key.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.ensure(Capability::ProviderUpdate, &self.id)?;
    let provider = query::provider::get_provider(&self.id.0).await?;
    ensure_may_attach_bootstrap(
      &access,
      &self.encryption_key,
      provider.encryption_key.as_ref(),
    )?;
    ensure_may_change_login_secret_provider(
      client,
      &provider.id,
      "move the credential of",
    )
    .await?;
    // Nothing stored to move: credential-file providers no-op.
    if !provider.credential_set {
      return Ok(written_one(&access, provider));
    }
    let bootstrap =
      bootstrap_key(&self.encryption_key, Some(&provider.id)).await?;
    // Only the wrapped data key is re-encrypted, under the new
    // bootstrap key.
    move_provider_credential(provider, Some(&bootstrap.id)).await?;
    query::provider::get_provider(&self.id.0)
      .await
      .map(|provider| written_one(&access, provider))
  }
}

//

impl Resolve<WriteArgs> for RotateProviderEnvelopeKey {
  #[instrument(
    "RotateProviderEnvelopeKey",
    skip_all,
    fields(
      operator = %client,
      provider = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    crate::permission::ensure_permission(
      client,
      Capability::ProviderUpdate,
      &self.id,
    )
    .await?;
    ensure_may_change_login_secret_provider(
      client,
      &self.id,
      "rewrap the credential of",
    )
    .await?;
    // A fresh data key under the same bootstrap key (nothing stored:
    // credential-file providers no-op).
    rotate_credential_envelope(&self.id.0).await
  }
}

//

impl Resolve<WriteArgs> for TestProvider {
  #[instrument(
    "TestProvider",
    skip_all,
    fields(
      operator = %client,
      provider = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    crate::permission::ensure_permission(
      client,
      Capability::ProviderUpdate,
      &self.id,
    )
    .await?;
    let provider = query::provider::get_provider(&self.id.0).await?;
    if provider.kind == ProviderKind::Git {
      return Err(
        anyhow!(
          "Git provider '{}' names no repository to reach: test one \
          with TestRepository",
          provider.name
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    // A Test reaches the remote even right after a refusal: the
    // remote side may have been fixed since.
    cicada::clear_backoff(&provider.id.0);
    probe_provider(&provider, None).await.map_err(|e| {
      test_failed(
        e,
        format!("Provider '{}' verification failed", provider.name),
      )
    })?;
    Ok(TestProviderResponse {})
  }
}

//

impl Resolve<WriteArgs> for TestRepository {
  #[instrument(
    "TestRepository",
    skip_all,
    fields(
      operator = %client,
      provider = self.provider.0,
      repo = self.repo,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    crate::permission::ensure_permission(
      client,
      Capability::ProviderUpdate,
      &self.provider,
    )
    .await?;
    let provider =
      query::provider::get_provider(&self.provider.0).await?;
    crate::providers::ensure_serves(
      &provider,
      ProviderResource::Filesystems,
    )?;
    if self.repo.trim().is_empty() {
      return Err(
        anyhow!(
          "TestRepository requires 'repo': the repository path, or \
          the remote filesystem, to test"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    if provider.kind == ProviderKind::Cicada {
      filesystem_providers::cicada::test_provider(
        &provider, &self.repo,
      )
      .await
      .map_err(|e| {
        test_failed(
          e,
          format!("Provider '{}' verification failed", provider.name),
        )
      })?;
      return Ok(TestRepositoryResponse { refs: Vec::new() });
    }
    let repo = git::validate_repo(&self.repo)?;
    let refs =
      git::probe_repo(&provider, &repo).await.map_err(|e| {
        test_failed(
          e,
          format!(
            "Provider '{}' verification failed for repository \
            '{repo}'",
            provider.name
          ),
        )
      })?;
    Ok(TestRepositoryResponse {
      refs: refs.into_iter().map(|(name, _)| name).collect(),
    })
  }
}

//

impl Resolve<WriteArgs> for RefreshProvider {
  #[instrument(
    "RefreshProvider",
    skip_all,
    fields(
      operator = %client,
      provider = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.ensure(Capability::ProviderUpdate, &self.id)?;
    let provider = query::provider::get_provider(&self.id.0).await?;
    crate::providers::ensure_serves(
      &provider,
      ProviderResource::Filesystems,
    )?;
    if provider.archived.is_some() {
      return Err(
        anyhow!(
          "Provider is archived. Restore it to resume syncing."
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    // The sync's status is kept, like RefreshFilesystem's.
    sync_provider(&provider.id).await.map_err(|e| {
      let status = e.status;
      e.error
        .context(format!(
          "Provider '{}' refresh failed",
          provider.name
        ))
        .status_code(status)
    })?;
    query::provider::get_provider(&provider.id.0)
      .await
      .map(|provider| written_one(&access, provider))
  }
}

//

/// The delete of [DeleteProvider] / [BatchDeleteProviders]: the
/// first delete archives (mappings, sources and repository cache
/// kept), a delete of an archived provider purges it, cascading
/// its mappings, releasing its sources, then dropping its cache.
/// Which one is decided on the rows the query locks, so the sync
/// locks of every provider named are held around it (an in-flight
/// sync must not write to the released filesystems): a purge never
/// runs beside a sync, whatever a concurrent delete or restore did
/// since the request arrived. The mapping caches and the reused
/// tokens go before the purge cascades the mappings away.
///
/// An archived provider is purged by a client holding
/// `provider:purge` on it only: a single delete is refused (403)
/// otherwise, a batch leaves it out (see delete_mode).
async fn delete_providers(
  access: &Access,
  ids: Vec<ProviderId>,
  batch: bool,
) -> mogh_error::Result<Vec<ProviderRecord>> {
  for id in &ids {
    invalidate_provider_mappings(id).await;
    cicada::forget_tokens(&id.0);
  }
  let guards = sync_locks(ids.iter().map(|id| id.0.as_str())).await;
  let deletes = query::provider::batch_delete_providers_with(
    ids
      .into_iter()
      .map(|id| {
        let purge = delete_mode(
          access,
          Capability::ProviderDelete,
          Capability::ProviderPurge,
          &id,
          batch,
        );
        (id, purge)
      })
      .collect(),
  )
  .await?;
  drop(guards);
  for id in &deletes.purged {
    git::remove_cache(&id.0).await;
  }
  Ok(written(access, deletes.deleted))
}

/// An active provider can only be archived while no active
/// encryption key lives on it (an archived provider would leave
/// them unloadable); archived keys keep pinning it, so the purge
/// is refused while any key (archived included) references it, and
/// restoring such a key requires the provider back first. The
/// check runs in the archive's transaction with the provider rows
/// locked, see [query::provider::batch_delete_providers].
impl Resolve<WriteArgs> for DeleteProvider {
  #[instrument(
    "DeleteProvider",
    skip_all,
    fields(
      operator = %client,
      provider = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    // `:delete` archives an active one, `:purge` deletes an archived
    // one for good (see delete_mode).
    access.ensure_any(
      &[Capability::ProviderDelete, Capability::ProviderPurge],
      &self.id,
    )?;
    delete_providers(&access, vec![self.id], false)
      .await?
      .pop()
      .context("No Provider matching given ID")
      .status_code(StatusCode::NOT_FOUND)
  }
}

//

impl Resolve<WriteArgs> for BatchDeleteProviders {
  #[instrument(
    "BatchDeleteProviders",
    skip_all,
    fields(
      operator = %client,
      ids = super::span::ids(&self.ids),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    // The request's gate first: ids it may not act on are left
    // out, but a client holding the capability nowhere gets 403.
    access.require_any(&[
      Capability::ProviderDelete,
      Capability::ProviderPurge,
    ])?;
    let ids = access.permitted_any(
      &[Capability::ProviderDelete, Capability::ProviderPurge],
      self.ids,
    )?;
    let mut deleted =
      delete_providers(&access, ids.clone(), true).await?;
    in_request_order(&mut deleted, &ids, |provider| &provider.id);
    Ok(deleted)
  }
}

//

impl Resolve<WriteArgs> for RestoreProvider {
  #[instrument(
    "RestoreProvider",
    skip_all,
    fields(
      operator = %client,
      provider = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.ensure(Capability::ProviderRestore, &self.id)?;
    cicada::forget_tokens(&self.id.0);
    let restored = query::provider::restore_provider(self.id).await?;
    // The config may have been edited while archived.
    invalidate_provider_mappings(&restored.id).await;
    Ok(written_one(&access, restored))
  }
}

//

impl Resolve<WriteArgs> for BatchRestoreProviders {
  #[instrument(
    "BatchRestoreProviders",
    skip_all,
    fields(
      operator = %client,
      ids = super::span::ids(&self.ids),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    // The request's gate first: ids it may not act on are left
    // out, but a client holding the capability nowhere gets 403.
    access.require(Capability::ProviderRestore)?;
    let ids =
      access.permitted(Capability::ProviderRestore, self.ids)?;
    for id in &ids {
      cicada::forget_tokens(&id.0);
    }
    let mut restored = restore_all_in_tx(ids.clone(), |tx, id| {
      Box::pin(query::provider::restore_provider_on(tx, id))
    })
    .await?;
    in_request_order(&mut restored, &ids, |provider| &provider.id);
    // The configs may have been edited while archived. After the
    // commit: an invalidation for a restore that then rolls back
    // would be harmless but pointless.
    for provider in &restored {
      invalidate_provider_mappings(&provider.id).await;
    }
    Ok(written(&access, restored))
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// Every KMS / secret store kind on plain http warns that its
  /// credential and the data it serves travel unencrypted (a
  /// Barbican provider's auth endpoint, the credential), like the
  /// Cicada kind does; https never warns.
  #[test]
  fn providers_on_plain_http_warn() {
    for kind in [
      ProviderKind::Vault,
      ProviderKind::Barbican,
      ProviderKind::OvhKms,
    ] {
      let warnings = plain_http_warnings(
        kind,
        "kms",
        " HTTP://kms.internal:8200",
        None,
      );
      assert_eq!(warnings.len(), 1, "{kind}");
      assert!(
        warnings[0].starts_with(&format!("{kind} provider 'kms'")),
        "{}",
        warnings[0]
      );
      assert!(
        warnings[0].contains(
          "the credential and the key material / secret values travel unencrypted"
        ),
        "{}",
        warnings[0]
      );
      assert!(
        plain_http_warnings(
          kind,
          "kms",
          "https://kms.internal",
          None
        )
        .is_empty()
      );
    }
    let warnings = plain_http_warnings(
      ProviderKind::Barbican,
      "kms",
      "https://barbican.internal",
      Some("http://keystone.internal:5000"),
    );
    assert_eq!(warnings.len(), 1);
    assert!(
      warnings[0].contains("(auth endpoint) uses plain http"),
      "{}",
      warnings[0]
    );
  }
}
