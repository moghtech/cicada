//! The connection and credential rules the secret, filesystem and
//! key provider writes share: endpoint / credential id re-entry,
//! the Cicada identity race checks on the locked row, the Cicada and
//! Barbican connection rules, sealing an inline credential, the
//! active provider a resource may point at, and the credential
//! rewraps.

use cicada_client::entities::{
  encryption_key::EncryptionKeyId,
  filesystem_provider::FilesystemProviderRecord,
  key_provider::KeyProviderRecord,
  login_provider::LoginProviderRecord,
  secret_provider::SecretProviderRecord,
};
use mogh_error::anyhow::Context as _;
use mogh_error::{
  AddStatusCode as _, AddStatusCodeError as _, StatusCode,
};

/// The Vault settings of a provider request, by field name:
/// `namespace`, `kv_mount`, `auth_mount` (decision D18).
pub(super) type VaultSettingFields<'a> =
  [(&'static str, Option<&'a str>); 3];

/// Refuses the Vault settings of a create or update request
/// (`fields`, see [VaultSettingFields]) that cannot apply (400):
/// any sent to a provider of another kind (`vault` false), an empty
/// string included, as `auth_endpoint` is refused off Barbican; and
/// a value but the empty string (unset on a create, a clear on an
/// update) which [validate_vault_setting] refuses.
pub(super) fn validate_vault_settings(
  vault: bool,
  fields: VaultSettingFields<'_>,
) -> mogh_error::Result<()> {
  for (field, value) in fields {
    let Some(value) = value else {
      continue;
    };
    if !vault {
      return Err(
        mogh_error::anyhow::anyhow!(
          "'{field}' only applies to 'Vault' kind providers"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    if !value.is_empty() {
      validate_vault_setting(field, value)?;
    }
  }
  Ok(())
}

/// One Vault setting (`field`), refused (400) unless it is a path
/// written without surrounding slashes or whitespace whose every
/// segment is plain: no empty, `.` or `..` segment, no `%`, `?`,
/// `#`, `\` or control character, [vault::valid_path_mode_name]'s
/// rule for what reaches a Vault url. The mounts are such urls
/// (`/v1/{kv_mount}/data/...`, `/v1/{auth_mount}/login`), and a
/// dot segment or a `?` there would aim the provider's token or its
/// AppRole secret id at another Vault api path. The namespace is
/// sent as a header: printable ASCII. The AppRole mount is an auth
/// method's: under `auth/`. Surrounding slashes or whitespace are
/// refused rather than trimmed, so a value reads back as it was
/// configured (as the Terraform provider checks at plan time).
///
/// [vault::valid_path_mode_name]: crate::clients::vault::valid_path_mode_name
pub(super) fn validate_vault_setting(
  field: &str,
  value: &str,
) -> mogh_error::Result<()> {
  use crate::clients::vault::{PATH_RULE, valid_path_mode_name};
  let refused = |why: String| {
    Err(
      mogh_error::anyhow::anyhow!("Invalid Vault '{field}': {why}")
        .status_code(StatusCode::BAD_REQUEST),
    )
  };
  if value.trim() != value
    || value.starts_with('/')
    || value.ends_with('/')
  {
    return refused(String::from(
      "write it without surrounding slashes or whitespace",
    ));
  }
  if !valid_path_mode_name(value) {
    return refused(format!("it must not contain {PATH_RULE}"));
  }
  if field == "namespace" && !value.is_ascii() {
    return refused(String::from(
      "it is sent as a header, in printable ASCII",
    ));
  }
  if field == "auth_mount" && !value.starts_with("auth/") {
    return refused(String::from(
      "an auth method is mounted under 'auth/', eg. 'auth/approle'",
    ));
  }
  Ok(())
}

/// A Vault setting of a create request: the empty string, like an
/// absent field, sets nothing.
pub(super) fn vault_setting(value: Option<String>) -> Option<String> {
  value.filter(|value| !value.is_empty())
}

/// Whether an update changes a Vault setting of the stored one: a
/// value differing from it, or an empty string clearing a set one.
pub(super) fn vault_setting_changed(
  sent: Option<&str>,
  stored: Option<&str>,
) -> bool {
  match sent {
    None => false,
    Some("") => stored.is_some(),
    Some(sent) => Some(sent) != stored,
  }
}

/// Whether an update moves an endpoint field: the request's
/// normalized value (None = left out) is set and differs from the
/// stored one.
pub(super) fn endpoint_moved(
  new: Option<&str>,
  stored: Option<&str>,
) -> bool {
  new.is_some_and(|new| Some(new) != stored)
}

/// The endpoint re-entry rule of the secret, key and filesystem
/// providers: Core sends a provider's credential (the inline one or
/// the credential files' contents) to the endpoints it names, so an
/// update moving one of them (`endpoint`, a Barbican provider's
/// `auth_endpoint`) on a provider holding a credential is refused
/// (400) unless the same request enters the credential again
/// (`reentered`): an inline credential, or, from a super admin
/// only, the credential file path(s). The stored credential is
/// never sent to an endpoint the admin who sets it could not read
/// it from. A provider holding no credential moves freely.
///
/// The handlers run it twice: on their early read, for a fast 400
/// before anything is encrypted, and on the row locked by the
/// update's transaction (the decisive check: an update committed in
/// between, storing a credential or moving the endpoint, is seen).
pub(super) fn ensure_credential_reentered(
  moved: bool,
  holds_credential: bool,
  reentered: bool,
) -> mogh_error::Result<()> {
  if !moved || !holds_credential || reentered {
    return Ok(());
  }
  Err(
    mogh_error::anyhow::anyhow!(
      "Changing the endpoint needs the credential again in the same \
      request (the stored one is never sent to a new endpoint): send \
      'credential', or as a super admin the credential file path"
    )
    .status_code(StatusCode::BAD_REQUEST),
  )
}

/// The `credential_id` a Cicada provider update leaves: None when
/// cleared (`clear`: an empty string sent), else the request's
/// normalized value, else the stored one.
fn merged_credential_id<'a>(
  stored: Option<&'a str>,
  request: Option<&'a str>,
  clear: bool,
) -> Option<&'a str> {
  if clear { None } else { request.or(stored) }
}

/// Whether a Cicada provider update changes its `credential_id`:
/// the remote api key, or the auth mode (set = api key, cleared =
/// signing key).
fn credential_id_moved(
  stored: Option<&str>,
  request: Option<&str>,
  clear: bool,
) -> bool {
  merged_credential_id(stored, request, clear) != stored
}

/// The credential id rule of the Cicada providers: changing
/// `credential_id` needs the credential again in the same request
/// (`reentered`, as for [ensure_credential_reentered]). The stored
/// credential belongs to the old key (an api secret is per key), or
/// to the other auth mode (the formats are disjoint), so kept it
/// could only fail — each attempt a counted auth failure on the
/// remote.
fn ensure_credential_id_reentered(
  moved: bool,
  reentered: bool,
) -> mogh_error::Result<()> {
  if !moved || reentered {
    return Ok(());
  }
  Err(
    mogh_error::anyhow::anyhow!(
      "Changing 'credential_id' (the remote api key, or the auth \
      mode) needs the credential again in the same request (the \
      stored one belongs to the old key): send 'credential', or as a \
      super admin the credential file path"
    )
    .status_code(StatusCode::BAD_REQUEST),
  )
}

/// The race check of a Cicada provider update re-entering the
/// credential: it was parsed / probed against `validated` (the
/// credential id merged from the early read); on the locked row the
/// merge must give the same id, else a concurrent update changed it
/// (409).
fn ensure_credential_id_unchanged(
  validated: Option<Option<&str>>,
  locked: Option<&str>,
) -> mogh_error::Result<()> {
  match validated {
    Some(validated) if validated != locked => Err(
      mogh_error::anyhow::anyhow!(
        "The provider's 'credential_id' changed concurrently; retry"
      )
      .status_code(StatusCode::CONFLICT),
    ),
    _ => Ok(()),
  }
}

/// The race check of a Cicada provider update that probed the
/// remote: the locked row must still hold the endpoint the probe
/// verified (a concurrent update moving it would otherwise have the
/// new credential stored against an endpoint it was never probed
/// with), else 409.
fn ensure_probed_endpoint_unchanged(
  probed: Option<&str>,
  request: Option<&str>,
  stored: &str,
) -> mogh_error::Result<()> {
  match probed {
    Some(probed) if request.unwrap_or(stored) != probed => Err(
      mogh_error::anyhow::anyhow!(
        "The provider's endpoint changed concurrently; retry"
      )
      .status_code(StatusCode::CONFLICT),
    ),
    _ => Ok(()),
  }
}

/// What a Cicada provider update decided on its early read, which
/// [ensure_cicada_identity_unchanged] checks again on the locked
/// row.
struct CicadaIdentityUpdate<'a> {
  /// The request's `credential_id` (normalized, None = left out).
  pub credential_id: Option<&'a str>,
  /// The request clears `credential_id` (an empty string).
  pub clear_credential_id: bool,
  /// The request enters the credential again (inline, or a super
  /// admin's credential file path).
  pub reentered: bool,
  /// The merged credential id the entered credential was parsed
  /// (and probed) under, when the request entered one.
  pub validated_credential_id: Option<Option<&'a str>>,
  /// The endpoint the update probed the remote at, if it did.
  pub probed_endpoint: Option<&'a str>,
  /// The request's `endpoint` (normalized, None = left out).
  pub endpoint: Option<&'a str>,
}

/// The Cicada credential id rules of the secret / filesystem / key
/// provider updates, again on the locked row (`stored_*`): a changed
/// id still needs the credential in this request, the id the
/// credential was parsed (and probed) under must still be the
/// merged result, and the endpoint the probe verified must still be
/// the row's.
fn ensure_cicada_identity_unchanged(
  stored_credential_id: Option<&str>,
  stored_endpoint: &str,
  update: &CicadaIdentityUpdate<'_>,
) -> mogh_error::Result<()> {
  ensure_credential_id_reentered(
    credential_id_moved(
      stored_credential_id,
      update.credential_id,
      update.clear_credential_id,
    ),
    update.reentered,
  )?;
  ensure_credential_id_unchanged(
    update.validated_credential_id,
    merged_credential_id(
      stored_credential_id,
      update.credential_id,
      update.clear_credential_id,
    ),
  )?;
  ensure_probed_endpoint_unchanged(
    update.probed_endpoint,
    update.endpoint,
    stored_endpoint,
  )
}

/// The Cicada credential rules of a secret, filesystem or key
/// provider update, as one sequence: the merged `credential_id`, the
/// re-entry rule for a changed one, the canonical parse of an entered
/// credential against it, whether the update is probed against the
/// remote (and where), and the race checks of all of it on the row
/// the update locks. Planned on the handler's early read
/// ([CicadaCredentialPlan::new]), checked again on the locked row
/// ([CicadaCredentialPlan::ensure_unchanged]); for the other kinds
/// every step is a no-op, the credential kept as given. The three
/// handlers share it, so the race checks can't drift apart between
/// the provider kinds.
pub(super) struct CicadaCredentialPlan {
  /// The provider is of the Cicada kind.
  cicada: bool,
  /// The request's `credential_id` (normalized, None = left out).
  request_id: Option<String>,
  /// The request clears `credential_id` (an empty string).
  clear_id: bool,
  /// The request enters the credential again (inline, or a super
  /// admin's credential file path).
  reentered: bool,
  /// The request's `endpoint` (normalized, None = left out).
  endpoint: Option<String>,
  /// The `credential_id` after the update, as of the early read.
  merged_id: Option<String>,
  /// The update changes `credential_id` (Cicada kind only).
  id_changed: bool,
  /// The endpoint the update probed the remote at, if it did.
  probed_endpoint: Option<String>,
}

impl CicadaCredentialPlan {
  /// Plans the update on the early read of the provider
  /// (`stored_id`): the merged id, and a fast 400 when the update
  /// changes it without entering the credential again
  /// ([ensure_credential_id_reentered]).
  pub(super) fn new(
    cicada: bool,
    stored_id: Option<&str>,
    request_id: Option<&str>,
    clear_id: bool,
    reentered: bool,
    endpoint: Option<&str>,
  ) -> mogh_error::Result<CicadaCredentialPlan> {
    let id_changed =
      cicada && credential_id_moved(stored_id, request_id, clear_id);
    ensure_credential_id_reentered(id_changed, reentered)?;
    Ok(CicadaCredentialPlan {
      cicada,
      request_id: request_id.map(str::to_string),
      clear_id,
      reentered,
      endpoint: endpoint.map(str::to_string),
      merged_id: merged_credential_id(
        stored_id, request_id, clear_id,
      )
      .map(str::to_string),
      id_changed,
      probed_endpoint: None,
    })
  }

  /// The `credential_id` the update leaves (as of the early read):
  /// what the merged config is validated with, and what an entered
  /// credential is parsed and probed under.
  pub(super) fn merged_id(&self) -> Option<&str> {
    self.merged_id.as_deref()
  }

  /// Whether the update changes `credential_id` (the remote api key,
  /// or the auth mode).
  pub(super) fn id_changed(&self) -> bool {
    self.id_changed
  }

  /// An entered credential as it is stored: a Cicada provider's
  /// parsed for the auth mode the merged id selects, in its canonical
  /// form (400 otherwise, never echoing it); other kinds' as given.
  pub(super) fn stored_credential(
    &self,
    credential: String,
  ) -> mogh_error::Result<String> {
    if !self.cicada {
      return Ok(credential);
    }
    canonical_cicada_credential(self.merged_id(), &credential)
      .map(|canonical| canonical.to_string())
  }

  /// The endpoint a Cicada provider update is verified at before
  /// anything is stored (another Core, and the credential
  /// authenticates there), when it moves the endpoint, enters the
  /// credential again or changes `credential_id`; None when no probe
  /// is due. Whenever one is, the rules guarantee the request carries
  /// the credential: a stored credential is never probed against a
  /// new endpoint. The endpoint is kept for the locked row's check.
  pub(super) fn probe_endpoint(
    &mut self,
    stored_endpoint: &str,
  ) -> Option<String> {
    if !self.cicada
      || !(endpoint_moved(
        self.endpoint.as_deref(),
        Some(stored_endpoint),
      ) || self.reentered
        || self.id_changed)
    {
      return None;
    }
    let endpoint = self
      .endpoint
      .clone()
      .unwrap_or_else(|| stored_endpoint.to_string());
    self.probed_endpoint = Some(endpoint.clone());
    Some(endpoint)
  }

  /// The decisive check, on the row the update's transaction locks
  /// (`stored_*`): see [ensure_cicada_identity_unchanged].
  pub(super) fn ensure_unchanged(
    &self,
    stored_id: Option<&str>,
    stored_endpoint: &str,
  ) -> mogh_error::Result<()> {
    if !self.cicada {
      return Ok(());
    }
    ensure_cicada_identity_unchanged(
      stored_id,
      stored_endpoint,
      &CicadaIdentityUpdate {
        credential_id: self.request_id.as_deref(),
        clear_credential_id: self.clear_id,
        reentered: self.reentered,
        validated_credential_id: self
          .reentered
          .then_some(self.merged_id.as_deref()),
        probed_endpoint: self.probed_endpoint.as_deref(),
        endpoint: self.endpoint.as_deref(),
      },
    )
  }
}

/// [super::ensure_host_path_allowed] for each credential file path of
/// an update, `(field, request value, stored value)`: on the early
/// read, and again on the row the update locks.
pub(super) fn ensure_host_paths_allowed(
  client: &crate::auth::middleware::Client,
  paths: &[(&str, Option<&str>, Option<&str>)],
) -> mogh_error::Result<()> {
  for (field, new, current) in paths {
    super::ensure_host_path_allowed(client, field, *new, *current)?;
  }
  Ok(())
}

/// The connection rules of the Cicada provider kinds (secret,
/// filesystem, key): the endpoint is another Core's http(s) url
/// (http allowed, with a warning), and a `credential_id` is a remote
/// api key id (none: signing key auth).
pub(super) fn ensure_cicada_connection(
  endpoint: Option<&str>,
  credential_id: Option<&str>,
) -> mogh_error::Result<()> {
  if let Some(endpoint) = endpoint {
    crate::clients::cicada::ensure_cicada_endpoint(endpoint)?;
  }
  if let Some(credential_id) = credential_id {
    crate::clients::cicada::validate_api_key_id(credential_id)
      .status_code(StatusCode::BAD_REQUEST)?;
  }
  Ok(())
}

/// The connection rules of the Barbican provider kinds (secret,
/// key): the Keystone `auth_endpoint` is required, and so is the
/// application credential id, unless the provider logs in with a
/// workload identity (`federated`: `jwt_path` set, see
/// [validate_identity] for the fields that login takes).
pub(super) fn ensure_barbican_connection(
  auth_endpoint: Option<&str>,
  credential_id: Option<&str>,
  federated: bool,
) -> mogh_error::Result<()> {
  if auth_endpoint.is_none() {
    return Err(
      mogh_error::anyhow::anyhow!(
        "Barbican kind requires 'auth_endpoint' (Keystone identity endpoint)"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  if credential_id.is_none() && !federated {
    return Err(
      mogh_error::anyhow::anyhow!(
        "Barbican kind requires 'credential_id' (Keystone application credential id), or 'jwt_path' for Keystone's federated login"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// The workload identity of a provider request, as the write api
/// takes it: the token file, and the companions the kind's login
/// uses. Normalized: trimmed, the empty string and an absent field
/// both None (on an update, the values merged with the stored ones).
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Identity<'a> {
  pub jwt_path: Option<&'a str>,
  /// Vault: the JWT login's role.
  pub role: Option<&'a str>,
  /// Barbican: Keystone's federated login.
  pub federation_idp: Option<&'a str>,
  pub federation_protocol: Option<&'a str>,
  pub project_id: Option<&'a str>,
}

/// What a provider kind does with a workload identity token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum IdentityLogin {
  /// `{auth_mount}/login` with the role and the token.
  Vault,
  /// Keystone's federated login, scoped to the project.
  Barbican,
  /// The remote Core's `/auth/token` exchange.
  Cicada,
  /// The kind has no login taking one (OvhKms, Git).
  None,
}

/// The workload identity rules of a create, or of an update on the
/// merged values (400 on a break): `jwt_path` only on a kind with a
/// login for it, never alongside a credential (inline or files:
/// `holds_credential`) nor the `credential_id` of the kind's other
/// auth mode, and with the companions its login needs (Vault's
/// `role`, Barbican's `federation_idp` and `project_id`). The
/// companions only on their kind, and only with `jwt_path`. `kind`
/// names the kind in the errors.
pub(super) fn validate_identity(
  kind: &str,
  login: IdentityLogin,
  identity: Identity<'_>,
  credential_id: Option<&str>,
  holds_credential: bool,
) -> mogh_error::Result<()> {
  let refuse = |message: &str| {
    Err(
      mogh_error::anyhow::anyhow!("{message}")
        .status_code(StatusCode::BAD_REQUEST),
    )
  };
  let federation = identity.federation_idp.is_some()
    || identity.federation_protocol.is_some()
    || identity.project_id.is_some();
  if identity.role.is_some() && login != IdentityLogin::Vault {
    return refuse("'role' only applies to 'Vault' kind providers");
  }
  if federation && login != IdentityLogin::Barbican {
    return refuse(
      "'federation_idp' / 'federation_protocol' / 'project_id' only \
      apply to 'Barbican' kind providers",
    );
  }
  if identity.jwt_path.is_none() {
    if identity.role.is_some() {
      return refuse(
        "'role' applies to the JWT login: set 'jwt_path'",
      );
    }
    if federation {
      return refuse(
        "'federation_idp' / 'federation_protocol' / 'project_id' \
        apply to Keystone's federated login: set 'jwt_path'",
      );
    }
    return Ok(());
  }
  match login {
    IdentityLogin::None => {
      return Err(
        mogh_error::anyhow::anyhow!(
          "'jwt_path' does not apply to '{kind}' kind providers: no \
          login of theirs takes a workload identity token"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    IdentityLogin::Vault => {
      if identity.role.is_none() {
        return refuse(
          "'jwt_path' on a Vault provider needs 'role': the role of \
          the JWT login at 'auth_mount'",
        );
      }
      if credential_id.is_some() {
        return refuse(
          "'credential_id' (the AppRole role id) does not apply with \
          'jwt_path': the provider logs in with the workload identity \
          token",
        );
      }
    }
    IdentityLogin::Barbican => {
      if identity.federation_idp.is_none()
        || identity.project_id.is_none()
      {
        return refuse(
          "'jwt_path' on a Barbican provider needs 'federation_idp' \
          and 'project_id': the identity provider of Keystone's \
          federated login, and the project to scope the token to",
        );
      }
      if credential_id.is_some() {
        return refuse(
          "'credential_id' (an application credential) does not \
          apply with 'jwt_path': the provider logs in with the \
          workload identity token",
        );
      }
    }
    IdentityLogin::Cicada => {
      if credential_id.is_some() {
        return refuse(
          "'credential_id' (api key auth) does not apply with \
          'jwt_path': the workload identity token is exchanged at the \
          remote Core",
        );
      }
    }
  }
  if holds_credential {
    return refuse(
      "'jwt_path' cannot be combined with a credential (an inline one \
      or the credential file paths): a provider authenticates with \
      its workload identity or with a credential",
    );
  }
  Ok(())
}

/// A login setting of a request (`role`, the federation fields, the
/// GitHub App ids): trimmed, the empty string as absent (a clear on
/// an update), and no control character (400). `field` names it in
/// the error.
pub(super) fn login_setting(
  field: &str,
  value: Option<String>,
) -> mogh_error::Result<Option<String>> {
  let Some(value) = value else {
    return Ok(None);
  };
  let value = value.trim();
  if value.is_empty() {
    return Ok(None);
  }
  crate::names::validate_plain_name(field, value).map(Some)
}

/// A Cicada provider credential parsed for the auth mode
/// `credential_id` selects, in its canonical stored form (400
/// otherwise, never echoing it).
pub(super) fn canonical_cicada_credential(
  credential_id: Option<&str>,
  credential: &str,
) -> mogh_error::Result<mogh_encryption::Zeroizing<String>> {
  crate::clients::cicada::canonical_credential(
    credential_id,
    credential,
  )
  .context("Invalid Cicada credential")
  .status_code(StatusCode::BAD_REQUEST)
}

/// Seals a secret / filesystem provider's inline credential under
/// the requested key (checked to exist and be active), the
/// provider's current one, or the default key
/// ([credential_encryption_key]), with the provider id as
/// associated data.
pub(super) async fn seal_provider_credential(
  requested: Option<
    cicada_client::entities::encryption_key::EncryptionKeyId,
  >,
  current: Option<
    cicada_client::entities::encryption_key::EncryptionKeyId,
  >,
  credential: &str,
  provider_id: &str,
) -> mogh_error::Result<(
  cicada_client::entities::encryption_key::EncryptionKeyId,
  cicada_client::entities::EncryptedData,
)> {
  let encryption_key =
    credential_encryption_key(requested, current).await?;
  let encrypted = crate::encryption::encrypt_data(
    &encryption_key.0,
    credential.as_bytes(),
    &provider_id,
  )
  .await?;
  Ok((encryption_key, encrypted))
}

/// The encryption key for a secret / filesystem provider's inline
/// credential: the requested key (checked to exist and be active),
/// the provider's current key, or the instance default key. Key
/// providers bootstrap differently (see [super::key_provider]), and
/// login providers' client secrets are app secrets, always sealed
/// under the app key ([crate::encryption::seal_app_secret]).
pub(super) async fn credential_encryption_key(
  requested: Option<
    cicada_client::entities::encryption_key::EncryptionKeyId,
  >,
  current: Option<
    cicada_client::entities::encryption_key::EncryptionKeyId,
  >,
) -> mogh_error::Result<
  cicada_client::entities::encryption_key::EncryptionKeyId,
> {
  use mogh_error::{
    AddStatusCodeError as _, StatusCode, anyhow::anyhow,
  };
  if let Some(id) = requested {
    let key =
      crate::db::query::encryption_key::get_encryption_key(&id.0)
        .await?;
    if key.archived.is_some() {
      return Err(
        anyhow!(
          "Encryption key '{}' is archived. Restore it before use.",
          key.name
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    return Ok(key.id);
  }
  if let Some(id) = current {
    return Ok(id);
  }
  Ok(
    crate::db::query::encryption_key::default_encryption_key()
      .await?
      .id,
  )
}

/// A provider whose stored inline credential the write handlers
/// rewrap: the secret, filesystem, key and login providers.
pub(super) trait CredentialProvider: Sized + Send {
  /// The provider by id (404 when there is none).
  fn get(
    id: &str,
  ) -> impl Future<Output = mogh_error::Result<Self>> + Send;
  /// Whether an inline credential is stored.
  fn credential_set(&self) -> bool;
  /// Rewraps the stored credential's data key: under `to`, or a
  /// fresh one under the same key (`None`), compare-and-swap on the
  /// envelope read (see [crate::encryption::move_provider_credential]).
  /// Nothing stored is a no-op.
  fn move_credential(
    self,
    to: Option<&EncryptionKeyId>,
  ) -> impl Future<Output = mogh_error::Result<()>> + Send;
}

/// A provider kind another resource references by id: a
/// filesystem's source (filesystem provider), a secret mapping's
/// provider, an External encryption key's key provider.
pub(super) trait ReferencedProvider:
  CredentialProvider
{
  /// What the kind is called in messages.
  const LABEL: &'static str;
  fn name(&self) -> &str;
  fn archived(&self) -> bool;
}

/// The provider of `P`'s kind a write points a resource at: it must
/// exist and be active (an archived one resolves nothing, so what
/// points at it could neither be verified nor served). Both
/// refusals are a 400, whatever the kind: the reference is the
/// request's to fix (an unknown key provider answered 404 where the
/// other kinds answered 400). `purpose` ends the archived refusal:
/// "Restore it before {purpose}".
pub(super) async fn active_provider<P: ReferencedProvider>(
  id: &str,
  purpose: &str,
) -> mogh_error::Result<P> {
  let provider = P::get(id).await.map_err(|e| {
    if e.status == StatusCode::NOT_FOUND {
      e.error
        .context(format!("{} not found", P::LABEL))
        .status_code(StatusCode::BAD_REQUEST)
    } else {
      e
    }
  })?;
  if provider.archived() {
    return Err(
      mogh_error::anyhow::anyhow!(
        "{} '{}' is archived. Restore it before {purpose}.",
        P::LABEL,
        provider.name()
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(provider)
}

/// The answer of a Test action (TestSecretProvider,
/// TestSecretMapping, TestKeyProvider, TestFilesystemProvider) whose
/// verification of a stored provider failed, `context` naming what
/// was tested. A failure without a status of its own (the remote
/// refused, answered nonsense or can't be reached) is a 400, as the
/// creates and updates answer the same failure of what they verify;
/// one carrying its own keeps it: the stored credential under a key
/// awaiting initialization (409) or whose KMS can't be reached
/// (503), a configuration the client refuses (400). The database
/// failing stays a 500: it is no verdict on the provider. (Every
/// failure was a 500.)
pub(super) fn test_failed(
  e: mogh_error::Error,
  context: String,
) -> mogh_error::Error {
  let status = if e.status == StatusCode::INTERNAL_SERVER_ERROR
    && !e.error.chain().any(|cause| cause.is::<sqlx::Error>())
  {
    StatusCode::BAD_REQUEST
  } else {
    e.status
  };
  e.error.context(context).status_code(status)
}

/// UpdateSecretProviderEncryptionKey /
/// UpdateFilesystemProviderEncryptionKey: the provider's stored
/// inline credential moves under `to`, read from the database like
/// at create (the process key map may still serve a key archived
/// since it loaded: 400, see [credential_encryption_key]); only its
/// wrapped data key is re-encrypted. A provider storing none
/// (credential files) is answered as it is. The key providers keep
/// their own: their bootstrap keys follow other rules.
pub(super) async fn move_credential_to<P: CredentialProvider>(
  id: &str,
  to: EncryptionKeyId,
) -> mogh_error::Result<P> {
  let provider = P::get(id).await?;
  if !provider.credential_set() {
    return Ok(provider);
  }
  let to = credential_encryption_key(Some(to), None).await?;
  provider.move_credential(Some(&to)).await?;
  P::get(id).await
}

/// The Rotate*EnvelopeKey of the secret, filesystem, key and login
/// providers: a fresh data key for the stored credential, under the
/// same key (nothing stored: a no-op). The caller gates.
pub(super) async fn rotate_credential_envelope<
  P: CredentialProvider,
>(
  id: &str,
) -> mogh_error::Result<P> {
  let provider = P::get(id).await?;
  provider.move_credential(None).await?;
  P::get(id).await
}

/// One [CredentialProvider] impl per provider table.
macro_rules! credential_provider {
  ($record:ty, $get:path, $credential_set:ident) => {
    impl CredentialProvider for $record {
      fn get(
        id: &str,
      ) -> impl Future<Output = mogh_error::Result<Self>> + Send {
        $get(id)
      }
      fn credential_set(&self) -> bool {
        self.$credential_set
      }
      fn move_credential(
        self,
        to: Option<&EncryptionKeyId>,
      ) -> impl Future<Output = mogh_error::Result<()>> + Send {
        crate::encryption::move_provider_credential(self, to)
      }
    }
  };
}

credential_provider!(
  SecretProviderRecord,
  crate::db::query::secret_provider::get_secret_provider,
  credential_set
);
credential_provider!(
  FilesystemProviderRecord,
  crate::db::query::filesystem_provider::get_filesystem_provider,
  credential_set
);
credential_provider!(
  KeyProviderRecord,
  crate::db::query::key_provider::get_key_provider,
  credential_set
);
credential_provider!(
  LoginProviderRecord,
  crate::db::query::login_provider::get_login_provider,
  secret_set
);

/// One [ReferencedProvider] impl per referenced provider table.
macro_rules! referenced_provider {
  ($record:ty, $label:literal) => {
    impl ReferencedProvider for $record {
      const LABEL: &'static str = $label;
      fn name(&self) -> &str {
        &self.name
      }
      fn archived(&self) -> bool {
        self.archived.is_some()
      }
    }
  };
}

referenced_provider!(SecretProviderRecord, "Secret provider");
referenced_provider!(FilesystemProviderRecord, "Filesystem provider");
referenced_provider!(KeyProviderRecord, "Key provider");

#[cfg(test)]
mod tests {
  use super::*;

  const STORED_ID: Option<&str> = Some("K_stored_K");
  const STORED_ENDPOINT: &str = "https://core-a.invalid";

  fn status<T>(res: mogh_error::Result<T>) -> StatusCode {
    match res {
      Ok(_) => StatusCode::OK,
      Err(e) => e.status,
    }
  }

  /// The early read's rules of a Cicada provider update: a changed
  /// `credential_id` (another key, or the other auth mode) needs the
  /// credential again; the merged id is what the credential parses
  /// against; a probe is due on a moved endpoint, an entered
  /// credential or a changed id, at the endpoint the update leaves.
  #[test]
  fn cicada_plans_follow_the_reentry_rule() {
    let plan =
      |request: Option<&str>, clear: bool, reentered: bool| {
        CicadaCredentialPlan::new(
          true, STORED_ID, request, clear, reentered, None,
        )
      };
    // Changed without the credential: 400, either way.
    assert_eq!(
      status(plan(Some("K_other_K"), false, false)),
      StatusCode::BAD_REQUEST
    );
    assert_eq!(
      status(plan(None, true, false)),
      StatusCode::BAD_REQUEST
    );
    // Re-sending the stored id, or leaving it out, is no change.
    for request in [STORED_ID, None] {
      let mut plan = plan(request, false, false).unwrap();
      assert!(!plan.id_changed());
      assert_eq!(plan.merged_id(), STORED_ID);
      assert_eq!(plan.probe_endpoint(STORED_ENDPOINT), None);
    }
    // Changed with the credential: merged, and probed where the
    // provider stays.
    let mut changed = plan(Some("K_other_K"), false, true).unwrap();
    assert!(changed.id_changed());
    assert_eq!(changed.merged_id(), Some("K_other_K"));
    assert_eq!(
      changed
        .stored_credential(String::from(" S_secret_S "))
        .unwrap(),
      "S_secret_S"
    );
    // An api key in the credential is refused, never echoed.
    let err = changed
      .stored_credential(String::from("K_other_K:S_secret_S"))
      .unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST);
    assert!(!format!("{:#}", err.error).contains("S_secret_S"));
    assert_eq!(
      changed.probe_endpoint(STORED_ENDPOINT).as_deref(),
      Some(STORED_ENDPOINT)
    );
    // A moved endpoint is probed there.
    let mut moved = CicadaCredentialPlan::new(
      true,
      STORED_ID,
      None,
      false,
      true,
      Some("https://core-b.invalid"),
    )
    .unwrap();
    assert_eq!(
      moved.probe_endpoint(STORED_ENDPOINT).as_deref(),
      Some("https://core-b.invalid")
    );
  }

  /// The decisive checks on the locked row: a concurrent update
  /// changing the stored id makes the request's id a change it did
  /// not re-enter the credential for (400), or moves the id the
  /// credential was parsed under (409); one moving the endpoint
  /// leaves the probe's endpoint behind (409).
  #[test]
  fn cicada_plans_check_the_locked_row() {
    // Leaves the id alone, enters nothing: the locked row's id
    // changed since is no concern, but an update re-sending the id
    // the early read saw now changes it back.
    let rename = CicadaCredentialPlan::new(
      true, STORED_ID, None, false, false, None,
    )
    .unwrap();
    assert!(
      rename.ensure_unchanged(STORED_ID, STORED_ENDPOINT).is_ok()
    );
    assert!(
      rename
        .ensure_unchanged(Some("K_new_K"), STORED_ENDPOINT)
        .is_ok()
    );
    let resend = CicadaCredentialPlan::new(
      true, STORED_ID, STORED_ID, false, false, None,
    )
    .unwrap();
    assert_eq!(
      status(
        resend.ensure_unchanged(Some("K_new_K"), STORED_ENDPOINT)
      ),
      StatusCode::BAD_REQUEST
    );
    // Entered and probed: the stored id and endpoint must still be
    // what it was parsed and probed under.
    let mut entered = CicadaCredentialPlan::new(
      true, STORED_ID, None, false, true, None,
    )
    .unwrap();
    entered.probe_endpoint(STORED_ENDPOINT).unwrap();
    assert!(
      entered.ensure_unchanged(STORED_ID, STORED_ENDPOINT).is_ok()
    );
    assert_eq!(
      status(
        entered.ensure_unchanged(Some("K_new_K"), STORED_ENDPOINT)
      ),
      StatusCode::CONFLICT
    );
    assert_eq!(
      status(
        entered.ensure_unchanged(STORED_ID, "https://moved.invalid")
      ),
      StatusCode::CONFLICT
    );
  }

  /// Every rule is the Cicada kind's: another kind's update plans
  /// nothing, refuses nothing, keeps its credential as given.
  #[test]
  fn other_kinds_plan_nothing() {
    let mut plan = CicadaCredentialPlan::new(
      false,
      Some("app-credential"),
      Some("other-credential"),
      false,
      false,
      Some("https://moved.invalid"),
    )
    .unwrap();
    assert!(!plan.id_changed());
    assert_eq!(plan.merged_id(), Some("other-credential"));
    assert_eq!(
      plan.stored_credential(String::from(" token ")).unwrap(),
      " token "
    );
    assert_eq!(plan.probe_endpoint(STORED_ENDPOINT), None);
    assert!(plan.ensure_unchanged(None, "https://x.invalid").is_ok());
  }
}
