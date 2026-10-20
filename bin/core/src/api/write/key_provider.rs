use axum::http::StatusCode;
use cicada_client::{
  api::write::*,
  entities::{
    encryption_key::EncryptionKeyId,
    key_provider::{
      KeyProviderId, KeyProviderKind, KeyProviderRecord,
    },
    typeid::ResourceId as _,
  },
};
use mogh_error::anyhow::{Context as _, anyhow};
use mogh_error::{AddStatusCode, AddStatusCodeError};
use mogh_resolver::Resolve;
use secrecy::ExposeSecret as _;

use crate::{
  api::write::{
    WriteArgs,
    encryption_key::super_admin_for,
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
      key_provider::{
        ClearFields, CreateKeyProviderQuery, UpdateCredential,
      },
    },
    sql::{id_uuid, new_id},
  },
  encryption::{
    encrypt_data,
    key_provider::{
      ensure_bootstrap_key, probe_key_provider,
      resolve_provider_credential,
    },
    move_provider_credential,
  },
  names::validate_plain_name,
};

/// Kind specific connection requirements, applied to the final
/// (merged) values at both create and update time, so an update
/// cannot blank fields into a broken config.
fn validate_kind_config(
  kind: KeyProviderKind,
  endpoint: &str,
  auth_endpoint: Option<&str>,
  kms_id: Option<&str>,
  credential_id: Option<&str>,
  federated: bool,
) -> mogh_error::Result<()> {
  match kind {
    KeyProviderKind::OvhKms => {
      if kms_id.is_none() {
        return Err(
          anyhow!(
            "OvhKms kind requires 'kms_id' (the KMS domain id)"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
    }
    KeyProviderKind::Barbican => {
      ensure_barbican_connection(
        auth_endpoint,
        credential_id,
        federated,
      )?;
    }
    KeyProviderKind::Vault => {}
    KeyProviderKind::Cicada => {
      // Another Cicada Core. http stays allowed like the other
      // kinds, warned on: the wrapped key material transits on
      // every wrap and unwrap.
      ensure_cicada_connection(Some(endpoint), credential_id)?;
    }
  }
  Ok(())
}

/// What the kind does with a workload identity token (`jwt_path`).
fn identity_login(kind: KeyProviderKind) -> IdentityLogin {
  match kind {
    KeyProviderKind::Vault => IdentityLogin::Vault,
    KeyProviderKind::Barbican => IdentityLogin::Barbican,
    KeyProviderKind::Cicada => IdentityLogin::Cicada,
    KeyProviderKind::OvhKms => IdentityLogin::None,
  }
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
  kind: KeyProviderKind,
  credential_id: Option<&str>,
  auth_endpoint: Option<&str>,
  has_token: bool,
  has_certificate: bool,
) -> mogh_error::Result<()> {
  if !matches!(kind, KeyProviderKind::OvhKms) {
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
  kind: KeyProviderKind,
  inline: &KeyCredential,
  has_file_paths: bool,
) -> mogh_error::Result<()> {
  if inline.certificate.is_some()
    && !matches!(kind, KeyProviderKind::OvhKms)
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
  kind: KeyProviderKind,
  certificate_path: Option<&str>,
  certificate_key_path: Option<&str>,
) -> mogh_error::Result<()> {
  if (certificate_path.is_some() || certificate_key_path.is_some())
    && !matches!(kind, KeyProviderKind::OvhKms)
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
/// file, Barbican / Vault a token file. Create enforces the same
/// through its required fields; an update can only get here by
/// clearing paths.
fn validate_file_credential(
  kind: KeyProviderKind,
  token_path: Option<&str>,
  certificate_path: Option<&str>,
) -> mogh_error::Result<()> {
  let required = match kind {
    KeyProviderKind::OvhKms => {
      if token_path.is_some() || certificate_path.is_some() {
        return Ok(());
      }
      "'token_path' or 'certificate_path'"
    }
    KeyProviderKind::Barbican
    | KeyProviderKind::Vault
    | KeyProviderKind::Cicada => {
      if token_path.is_some() {
        return Ok(());
      }
      "'token_path'"
    }
  };
  Err(
    anyhow!(
      "The update leaves the key provider without a credential: it \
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
  kind: KeyProviderKind,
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
  provider: &KeyProviderRecord,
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
  provider: &KeyProviderRecord,
) -> mogh_error::Result<(KeyCredential, String)> {
  // Read before the decrypt (which reads the envelope again): a
  // change in between fails the swap instead of landing stale
  // parts.
  let Some(expected) =
    query::key_provider::get_key_provider_credential(&provider.id)
      .await?
      .map(|data| data.key)
  else {
    // Switched to credential files since the provider was read.
    return Err(
      anyhow!("Key provider credential changed concurrently, retry")
        .status_code(StatusCode::CONFLICT),
    );
  };
  let credential = resolve_provider_credential(provider)
    .await?
    .context("Key provider has no inline credential")?;
  Ok((credential, expected))
}

/// Load and vet the bootstrap key an inline credential is
/// encrypted under ([ensure_bootstrap_key]): `provider` is the
/// provider it would bootstrap, None on a create (a new provider
/// can't be on any key's chain yet).
async fn bootstrap_key(
  id: &EncryptionKeyId,
  provider: Option<&KeyProviderId>,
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
      .context("Failed to serialize key provider credential")?,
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

/// A super admin's (403 for any other admin) when the app key, or a
/// key holding a login provider's client secret, loads through the
/// key provider ([query::encryption_key::key_provider_login_secret_guard]):
/// its connection and credential decide whether the login
/// providers' client secrets can be read after the next load, and
/// the KMS it points at is handed the credential and the key's
/// location. `verb` names the change ("update").
async fn ensure_may_change_login_secret_provider(
  client: &crate::auth::middleware::Client,
  provider: &KeyProviderId,
  verb: &str,
) -> mogh_error::Result<()> {
  if client.is_super_admin_user() {
    return Ok(());
  }
  match query::encryption_key::key_provider_login_secret_guard(
    provider,
  )
  .await?
  {
    None => Ok(()),
    Some(of) => super_admin_for(
      client,
      &format!(
        "{verb} a key provider the app secrets load through ('{of}' \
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
  /// A super admin's credential file paths: `token_path` /
  /// `certificate_path` set. A plain admin can only re-send the
  /// stored paths (the host path gate), which enters nothing.
  files: bool,
  /// A super admin's `jwt_path`: the workload identity token is
  /// sent to the endpoint like a credential, so it is entered
  /// again the same way (and the switch clears the file paths).
  jwt: bool,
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
/// The plain http warnings of an OvhKms / Barbican / Vault key
/// provider (allowed, for in-cluster setups such as an OpenBao over
/// plain http): the KMS credential and the key material cross the
/// hop unencrypted (the KMS credential to a Barbican provider's
/// Keystone auth endpoint too), and responses can be forged. The
/// Cicada kind warns through [cicada::warn_http] instead, which
/// knows its credential modes.
fn kms_http_warnings(
  kind: KeyProviderKind,
  name: &str,
  endpoint: &str,
  auth_endpoint: Option<&str>,
) -> Vec<String> {
  use crate::clients::cicada::credential::plain_http_warning;
  let what = format!("{kind} key provider '{name}'");
  let mut warnings = Vec::new();
  warnings.extend(plain_http_warning(
    &what,
    endpoint,
    "the KMS credential and the key material",
  ));
  if let Some(auth_endpoint) = auth_endpoint {
    warnings.extend(plain_http_warning(
      &format!("{what} (auth endpoint)"),
      auth_endpoint,
      "the KMS credential",
    ));
  }
  warnings
}

/// Logs [kms_http_warnings].
fn warn_kms_http(
  kind: KeyProviderKind,
  name: &str,
  endpoint: &str,
  auth_endpoint: Option<&str>,
) {
  for warning in
    kms_http_warnings(kind, name, endpoint, auth_endpoint)
  {
    warn!("{warning}");
  }
}

fn repointed(
  stored: &KeyProviderRecord,
  endpoint: Option<&str>,
  auth_endpoint: Option<&str>,
) -> bool {
  endpoint_moved(endpoint, Some(&stored.endpoint))
    || endpoint_moved(auth_endpoint, stored.auth_endpoint.as_deref())
}

/// The endpoint re-entry rule ([ensure_credential_reentered]) for
/// an update of `stored`: the credential is entered again by an
/// inline one in the request, or by a super admin's file paths
/// covering every path `stored` holds (each set or cleared by the
/// request).
fn ensure_repoint_allowed(
  stored: &KeyProviderRecord,
  endpoint: Option<&str>,
  auth_endpoint: Option<&str>,
  reentry: Reentry,
) -> mogh_error::Result<()> {
  // A switch to the other source clears its paths: a super admin's
  // file paths cover a stored `jwt_path`, and a super admin's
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
      || ((reentry.files || reentry.jwt) && files_covered),
  )
}

/// What an UpdateKeyProvider sends of the provider's connection
/// and credential, for the super-admin gate on providers the app
/// secrets load through ([ensure_may_change_login_secret_provider]).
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
}

impl ConnectionUpdate {
  fn of(update: &UpdateKeyProvider) -> ConnectionUpdate {
    ConnectionUpdate {
      endpoint: trimmed(update.endpoint.clone()),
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
    }
  }

  /// Whether the update changes anything but the name of `stored`:
  /// its connection ([ConnectionUpdate::changes_connection]) or the
  /// bootstrap key of its inline credential.
  fn changes(&self, stored: &KeyProviderRecord) -> bool {
    self.changes_connection(stored)
      || self.encryption_key.as_ref().is_some_and(|key| {
        stored.encryption_key.as_ref().is_none_or(|s| s.0 != key.0)
      })
  }

  /// Whether the update changes how `stored` connects: its
  /// endpoint or Keystone auth endpoint, credential id, Vault
  /// settings (the namespace and mounts the keys are read in, see
  /// [crate::clients::vault::VaultSettings]), inline credential or
  /// certificate parts, or credential file paths. A
  /// field counts only when it differs from the stored value
  /// (normalized: trimmed, "" clearing an optional one), so
  /// re-sending unchanged values (Terraform sends `endpoint` on
  /// every update) is not a change. An inline credential part
  /// always is.
  fn changes_connection(&self, stored: &KeyProviderRecord) -> bool {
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

/// A super admin's (403 for any other admin) when encryption keys
/// live on the key provider (`keys`: active or archived ones) and
/// the update changes how it connects
/// ([ConnectionUpdate::changes_connection]). Every load of those
/// keys goes through the provider's endpoint, which is handed the
/// key's location on the KMS (a Cicada provider: the wrapped key
/// blob), so a plain admin pointing it at their own server could
/// capture the keys. A rename, and moving the stored credential to
/// another bootstrap key, stay any admin's. Checked on the early
/// read, and again on the locked row
/// ([query::key_provider::update_key_provider]).
fn ensure_may_reconnect(
  client: &crate::auth::middleware::Client,
  provider: &KeyProviderRecord,
  keys: bool,
) -> mogh_error::Result<()> {
  if !keys || client.is_super_admin_user() {
    return Ok(());
  }
  Err(
    anyhow!(
      "Only a super admin can change the endpoint, credential, \
      credential files or Vault namespace / mounts of key provider \
      '{}': encryption keys live on it (archived ones included), and \
      every load of them goes through its endpoint, which is handed \
      their location on the KMS (or their wrapped material). \
      Renaming it and moving its stored credential to another \
      bootstrap key stay any admin's",
      provider.name
    )
    .status_code(StatusCode::FORBIDDEN),
  )
}

impl Resolve<WriteArgs> for CreateKeyProvider {
  #[instrument(
    "CreateKeyProvider",
    skip_all,
    fields(
      operator = %client,
      key_provider = self.name,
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
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    self.name = validate_plain_name("key provider", &self.name)?;

    let endpoint = trimmed(Some(self.endpoint))
      .context("Key provider requires 'endpoint'")
      .status_code(StatusCode::BAD_REQUEST)?;
    // `http://` stays allowed here, an in-cluster OpenBao over
    // plain http is a common (and contained) deployment.
    ensure_endpoint_no_userinfo(&endpoint)?;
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
    // dropped (cf. CreateSecretProvider): a client must not
    // mistake an ignored field for an honored one.
    if auth_endpoint.is_some()
      && !matches!(
        self.kind,
        KeyProviderKind::Barbican | KeyProviderKind::OvhKms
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
    if kms_id.is_some()
      && !matches!(self.kind, KeyProviderKind::OvhKms)
    {
      return Err(
        anyhow!("'kms_id' only applies to 'OvhKms' kind providers")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }
    // credential_id doubles as the optional AppRole role id on
    // Vault, the service account's client id on OvhKms, and is the
    // remote api key on Cicada (unset = signing key mode).
    validate_kind_config(
      self.kind,
      &endpoint,
      auth_endpoint.as_deref(),
      kms_id.as_deref(),
      credential_id.as_deref(),
      jwt_path.is_some(),
    )?;
    validate_file_paths(
      self.kind,
      certificate_path.as_deref(),
      certificate_key_path.as_deref(),
    )?;
    validate_vault_settings(
      matches!(self.kind, KeyProviderKind::Vault),
      [
        ("namespace", self.namespace.as_deref()),
        ("kv_mount", self.kv_mount.as_deref()),
        ("auth_mount", self.auth_mount.as_deref()),
      ],
    )?;
    let namespace = vault_setting(self.namespace);
    let kv_mount = vault_setting(self.kv_mount);
    let auth_mount = vault_setting(self.auth_mount);

    let inline = inline_credential(
      self.credential,
      self.certificate,
      self.certificate_key,
    )?;
    // A Cicada credential is parsed for its auth mode before
    // anything reaches the remote, and stored canonical.
    let inline = match inline {
      Some(mut inline)
        if matches!(self.kind, KeyProviderKind::Cicada) =>
      {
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
    if matches!(self.kind, KeyProviderKind::Cicada) {
      cicada::warn_http(
        &format!("Cicada key provider '{}'", self.name),
        &endpoint,
        credential_id.as_deref(),
        "key material",
      );
    } else {
      warn_kms_http(
        self.kind,
        &self.name,
        &endpoint,
        auth_endpoint.as_deref(),
      );
    }
    validate_identity(
      self.kind.as_ref(),
      identity_login(self.kind),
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
      self.kind,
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
        validate_inline_credential(
          self.kind,
          inline,
          has_file_paths,
        )?;
        Some(bootstrap_key(&id, None).await?)
      }
      (Some(_), None) => {
        return Err(
          anyhow!(
            "Inline credentials require 'encryption_key': the \
            bootstrap key to encrypt the credential under"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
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
        if !has_file_paths && jwt_path.is_none() {
          return Err(
            anyhow!(
              "Key provider requires a credential: 'credential' (stored encrypted on the database under a bootstrap key) or 'token_path' / 'certificate_path' (credential files on the Core host), or a workload identity ('jwt_path')"
            )
            .status_code(StatusCode::BAD_REQUEST),
          );
        }
        None
      }
    };

    // Prove the connection / credentials against the KMS before
    // the provider is created.
    let candidate = KeyProviderRecord {
      id: KeyProviderId(String::new()),
      name: self.name.clone(),
      kind: self.kind,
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
      token_path: token_path.clone(),
      certificate_path: certificate_path.clone(),
      certificate_key_path: certificate_key_path.clone(),
      federation_idp: federation_idp.clone(),
      federation_protocol: federation_protocol.clone(),
      project_id: project_id.clone(),
      jwt_path: jwt_path.clone(),
      archived: None,
      created_at: Default::default(),
      updated_at: Default::default(),
    };
    probe_key_provider(&candidate, inline.clone())
      .await
      .map_err(|e| {
        e.error.context("Key provider verification failed")
      })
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
          &KeyProviderId::from_u128(id.as_u128()).0,
        )
        .await?,
      ),
      _ => None,
    };

    query::key_provider::create_key_provider(CreateKeyProviderQuery {
      id,
      name: self.name,
      kind: self.kind,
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
    })
    .await
  }
}

//

impl Resolve<WriteArgs> for UpdateKeyProvider {
  #[instrument(
    "UpdateKeyProvider",
    skip_all,
    fields(
      operator = %client,
      key_provider = self.id.0,
      name = self.name,
      endpoint = self.endpoint,
      auth_endpoint = self.auth_endpoint,
      namespace = self.namespace,
      kv_mount = self.kv_mount,
      auth_mount = self.auth_mount,
      role = self.role,
      credential_updated = self.credential.is_some(),
      certificate_updated = self.certificate.is_some(),
      encryption_key = super::span::id(&self.encryption_key),
      token_path = self.token_path,
      certificate_path = self.certificate_path,
      certificate_key_path = self.certificate_key_path,
      jwt_path = self.jwt_path,
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    self.name = self
      .name
      .map(|name| validate_plain_name("key provider", &name))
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
    let provider =
      query::key_provider::get_key_provider(&self.id.0).await?;
    // Anything but the name changes how the keys on the provider
    // load. Only what differs from the stored values counts: a
    // rename re-sending the unchanged connection (as Terraform
    // does) stays open to admins.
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
    // Any provider encryption keys live on (archived ones too):
    // its connection is a super admin's. A fast 403 before the
    // probe; decided on the locked row below.
    if connection.changes_connection(&provider)
      && !client.is_super_admin_user()
    {
      ensure_may_reconnect(
        client,
        &provider,
        query::key_provider::key_provider_in_use(&provider.id, true)
          .await?,
      )?;
    }
    if self.auth_endpoint.is_some()
      && !matches!(
        provider.kind,
        KeyProviderKind::Barbican | KeyProviderKind::OvhKms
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
    // The Vault settings are connection changes (the super admin
    // gate above while keys live on the provider), but move no
    // credential to another server: no re-entry. "" clears one.
    validate_vault_settings(
      matches!(provider.kind, KeyProviderKind::Vault),
      [
        ("namespace", self.namespace.as_deref()),
        ("kv_mount", self.kv_mount.as_deref()),
        ("auth_mount", self.auth_mount.as_deref()),
      ],
    )?;
    // An empty string clears an OvhKms provider's token endpoint
    // (Barbican requires one: refused on the merged config below).
    let clear_auth_endpoint = blank(&self.auth_endpoint);
    self.endpoint = trimmed(self.endpoint);
    self.auth_endpoint = trimmed(self.auth_endpoint);
    for endpoint in
      [self.endpoint.as_deref(), self.auth_endpoint.as_deref()]
        .into_iter()
        .flatten()
    {
      ensure_endpoint_no_userinfo(endpoint)?;
    }
    // An empty string clears the optional credential id, a
    // credential file path, or an inline credential part (an absent
    // field leaves it unchanged).
    let clears = ClearFields {
      auth_endpoint: clear_auth_endpoint,
      credential_id: blank(&self.credential_id),
      token_path: blank(&self.token_path),
      certificate_path: blank(&self.certificate_path),
      certificate_key_path: blank(&self.certificate_key_path),
      jwt_path: blank(&self.jwt_path),
    };
    let clear_token = blank(&self.credential);
    let clear_certificate = blank(&self.certificate);
    self.credential_id = trimmed(self.credential_id);
    self.token_path = trimmed(self.token_path);
    self.certificate_path = trimmed(self.certificate_path);
    self.certificate_key_path = trimmed(self.certificate_key_path);
    self.jwt_path = trimmed(self.jwt_path);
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
    let cicada_kind =
      matches!(provider.kind, KeyProviderKind::Cicada);
    let reentry = Reentry {
      inline: inline.is_some(),
      files: client.is_super_admin_user()
        && (self.token_path.is_some()
          || self.certificate_path.is_some()),
      jwt: client.is_super_admin_user() && jwt_field,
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
    // locked row, like the secret / filesystem providers.
    let mut plan = CicadaCredentialPlan::new(
      cicada_kind,
      provider.credential_id.as_deref(),
      self.credential_id.as_deref(),
      clears.credential_id,
      reentry.inline || reentry.files || reentry.jwt,
      self.endpoint.as_deref(),
    )?;
    let token_path = merged(
      clears.token_path,
      self.token_path.as_deref(),
      provider.token_path.as_deref(),
    );
    let certificate_path = merged(
      clears.certificate_path,
      self.certificate_path.as_deref(),
      provider.certificate_path.as_deref(),
    );
    let certificate_key_path = merged(
      clears.certificate_key_path,
      self.certificate_key_path.as_deref(),
      provider.certificate_key_path.as_deref(),
    );
    // The workload identity after the update: set by the request,
    // or the stored one unless cleared or replaced by a credential
    // (an inline one or file paths switch the source).
    let jwt_path = if jwt_field {
      self.jwt_path.as_deref()
    } else if clears.jwt_path || inline.is_some() || file_field {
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
      provider.kind,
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
        && (provider.credential_set
          || token_path.is_some()
          || certificate_path.is_some()));
    validate_identity(
      provider.kind.as_ref(),
      identity_login(provider.kind),
      identity,
      plan.merged_id(),
      holds_credential,
    )?;
    if clears.jwt_path
      && provider.jwt_path.is_some()
      && !holds_credential
    {
      return Err(
        anyhow!(
          "Clearing 'jwt_path' leaves the key provider without a \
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
      warn_kms_http(
        provider.kind,
        &provider.name,
        self.endpoint.as_deref().unwrap_or(&provider.endpoint),
        self
          .auth_endpoint
          .as_deref()
          .or(provider.auth_endpoint.as_deref()),
      );
    }
    let ovh = matches!(provider.kind, KeyProviderKind::OvhKms);
    // The stored envelope the new inline credential keeps parts
    // of, which guards its store.
    let mut expected = None;
    // The inline credential to store, when the update changes it.
    let inline = if let Some(mut inline) = inline {
      validate_inline_credential(
        provider.kind,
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
      && provider.credential_set
      && (clear_token || (ovh && clear_certificate))
    {
      // Clearing a part of the stored inline credential keeps the
      // other one (OvhKms: token and certificate), re-encrypted.
      // Nothing left to authenticate with is refused.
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
        return Err(
          anyhow!(
            "Clearing the inline credential leaves the key provider \
            without one: store another 'credential'{}, or switch to \
            credential files with the path fields",
            if ovh { " / 'certificate'" } else { "" }
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
      Some(remaining)
    } else {
      None
    };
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
        provider.kind,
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
      && (file_field || !provider.credential_set)
    {
      validate_files_left(
        provider.kind,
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
        &format!("Cicada key provider '{}'", provider.name),
        &endpoint,
        plan.merged_id(),
        "key material",
      );
      let candidate = KeyProviderRecord {
        id: KeyProviderId(String::new()),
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
      probe_key_provider(&candidate, inline.clone())
        .await
        .map_err(|e| {
          e.error.context("Key provider verification failed")
        })
        .status_code(StatusCode::BAD_REQUEST)?;
    }

    let bootstrap_id = self.encryption_key.take();
    let credential = if let Some(inline) = inline {
      let bootstrap_id = bootstrap_id
        .or_else(|| provider.encryption_key.clone())
        .context(
          "Storing an inline credential requires 'encryption_key': \
          the bootstrap key to encrypt the credential under",
        )
        .status_code(StatusCode::BAD_REQUEST)?;
      let bootstrap =
        bootstrap_key(&bootstrap_id, Some(&provider.id)).await?;
      let encrypted =
        encrypt_credential(&bootstrap.id, &inline, &provider.id.0)
          .await?;
      UpdateCredential::Inline(bootstrap.id, encrypted, expected)
    } else if jwt_field {
      // The workload identity replaces whatever credential is
      // stored or read from files, cleared on the locked row like
      // the switch to files below.
      if bootstrap_id.is_some() {
        return Err(
          anyhow!(
            "'encryption_key' only applies alongside an inline \
            'credential' / 'certificate'"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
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
      if bootstrap_id.is_some() && !provider.credential_set {
        return Err(
          anyhow!(
            "'encryption_key' only applies alongside an inline \
            'credential' / 'certificate'; use UpdateKeyProviderEncryptionKey \
            to move a stored credential to another bootstrap key"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
      UpdateCredential::Clear
    } else {
      if bootstrap_id.is_some() {
        return Err(
          anyhow!(
            "'encryption_key' only applies alongside an inline \
            'credential' / 'certificate'; use UpdateKeyProviderEncryptionKey \
            to move a stored credential to another bootstrap key"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
      UpdateCredential::Keep
    };
    // Whether the credential to store keeps stored parts: only when
    // the early read saw no endpoint move.
    let merged =
      matches!(credential, UpdateCredential::Inline(_, _, Some(_)));
    let (endpoint, auth_endpoint) =
      (self.endpoint.clone(), self.auth_endpoint.clone());
    let paths = [
      self.token_path.clone(),
      self.certificate_path.clone(),
      self.certificate_key_path.clone(),
      self.jwt_path.clone(),
    ];
    let updated = query::key_provider::update_key_provider(
      self,
      credential,
      clears,
      // Decisive: the gates comparing with the stored values, again
      // on the locked row.
      |stored, keys| {
        if unchanged_connection
          && !client.is_super_admin_user()
          && connection.changes(stored)
        {
          // The super-admin gate was passed over on the early
          // read, where every connection field sent matched the
          // stored one; an update committed since changed one, and
          // re-sending the old value now would change it back.
          return Err(
            anyhow!(
              "Key provider connection changed concurrently, retry"
            )
            .status_code(StatusCode::CONFLICT),
          );
        }
        if connection.changes_connection(stored) {
          ensure_may_reconnect(client, stored, keys)?;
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
            anyhow!(
              "Key provider endpoint changed concurrently, retry"
            )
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
    // committed.
    if !unchanged_connection {
      match updated.kind {
        KeyProviderKind::Cicada => {
          cicada::forget_tokens(&updated.id.0)
        }
        KeyProviderKind::OvhKms => {
          crate::clients::okms::forget_tokens(&updated.id.0)
        }
        _ => {}
      }
    }
    Ok(updated)
  }
}

//

impl Resolve<WriteArgs> for UpdateKeyProviderEncryptionKey {
  #[instrument(
    "UpdateKeyProviderEncryptionKey",
    skip_all,
    fields(
      operator = %client,
      key_provider = self.id.0,
      encryption_key = self.encryption_key.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let provider =
      query::key_provider::get_key_provider(&self.id.0).await?;
    ensure_may_change_login_secret_provider(
      client,
      &provider.id,
      "move the credential of",
    )
    .await?;
    // Nothing stored to move: credential-file providers no-op.
    if !provider.credential_set {
      return Ok(provider);
    }
    let bootstrap =
      bootstrap_key(&self.encryption_key, Some(&provider.id)).await?;
    // Only the wrapped data key is re-encrypted, under the new
    // bootstrap key.
    move_provider_credential(provider, Some(&bootstrap.id)).await?;
    query::key_provider::get_key_provider(&self.id.0).await
  }
}

//

impl Resolve<WriteArgs> for RotateKeyProviderEnvelopeKey {
  #[instrument(
    "RotateKeyProviderEnvelopeKey",
    skip_all,
    fields(
      operator = %client,
      key_provider = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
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

impl Resolve<WriteArgs> for TestKeyProvider {
  #[instrument(
    "TestKeyProvider",
    skip_all,
    fields(
      operator = %client,
      key_provider = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let provider =
      query::key_provider::get_key_provider(&self.id.0).await?;
    // A Test reaches the remote even right after a refusal: the
    // remote side may have been fixed since.
    crate::clients::cicada::clear_backoff(&provider.id.0);
    probe_key_provider(&provider, None).await.map_err(|e| {
      test_failed(
        e,
        format!(
          "Key provider '{}' verification failed",
          provider.name
        ),
      )
    })?;
    Ok(TestKeyProviderResponse {})
  }
}

//

/// An active key provider can only be archived while no active
/// encryption key lives on it (an archived provider would leave
/// them unloadable); archived keys keep pinning it, so the purge
/// is refused while any key (archived included) references it,
/// and restoring such a key requires the provider back first. The
/// check runs in the archive's transaction with the provider rows
/// locked, see [query::key_provider::batch_delete_key_providers].
impl Resolve<WriteArgs> for DeleteKeyProvider {
  #[instrument(
    "DeleteKeyProvider",
    skip_all,
    fields(
      operator = %client,
      key_provider = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let id = self.id.0.clone();
    let provider =
      query::key_provider::delete_key_provider(self.id.0).await?;
    // Forgotten on archive like the other Cicada provider kinds
    // (a no-op for the other kinds).
    cicada::forget_tokens(&id);
    Ok(provider)
  }
}

//

impl Resolve<WriteArgs> for BatchDeleteKeyProviders {
  #[instrument(
    "BatchDeleteKeyProviders",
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
    client.admin_only()?;
    let ids = self.ids.clone();
    let mut deleted =
      query::key_provider::batch_delete_key_providers(self.ids)
        .await?;
    for id in &ids {
      cicada::forget_tokens(&id.0);
    }
    in_request_order(&mut deleted, &ids, |provider| &provider.id);
    Ok(deleted)
  }
}

//

impl Resolve<WriteArgs> for RestoreKeyProvider {
  #[instrument(
    "RestoreKeyProvider",
    skip_all,
    fields(
      operator = %client,
      key_provider = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    let id = self.id.0.clone();
    let provider =
      query::key_provider::restore_key_provider(self.id).await?;
    cicada::forget_tokens(&id);
    Ok(provider)
  }
}

//

impl Resolve<WriteArgs> for BatchRestoreKeyProviders {
  #[instrument(
    "BatchRestoreKeyProviders",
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
    client.admin_only()?;
    let ids = self.ids.clone();
    let mut restored = restore_all_in_tx(self.ids, |tx, id| {
      Box::pin(query::key_provider::restore_key_provider_on(tx, id))
    })
    .await?;
    for id in &ids {
      cicada::forget_tokens(&id.0);
    }
    in_request_order(&mut restored, &ids, |provider| &provider.id);
    Ok(restored)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// Every key provider kind on plain http warns that its KMS
  /// credential and key material travel unencrypted (a Barbican
  /// provider's auth endpoint, the credential), like the Cicada
  /// kind does; https never warns.
  #[test]
  fn kms_providers_on_plain_http_warn() {
    for kind in [
      KeyProviderKind::Vault,
      KeyProviderKind::Barbican,
      KeyProviderKind::OvhKms,
    ] {
      let warnings = kms_http_warnings(
        kind,
        "kms",
        " HTTP://kms.internal:8200",
        None,
      );
      assert_eq!(warnings.len(), 1, "{kind}");
      assert!(
        warnings[0]
          .starts_with(&format!("{kind} key provider 'kms'")),
        "{}",
        warnings[0]
      );
      assert!(
        warnings[0].contains(
          "the KMS credential and the key material travel unencrypted"
        ),
        "{}",
        warnings[0]
      );
      assert!(
        kms_http_warnings(kind, "kms", "https://kms.internal", None)
          .is_empty()
      );
    }
    let warnings = kms_http_warnings(
      KeyProviderKind::Barbican,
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
