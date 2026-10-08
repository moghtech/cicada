//! The connection and credential rules the secret, filesystem and
//! key provider writes share: endpoint / credential id re-entry,
//! the Cicada identity race checks on the locked row, the Cicada and
//! Barbican connection rules, and sealing an inline credential.

use mogh_error::anyhow::Context as _;
use mogh_error::{
  AddStatusCode as _, AddStatusCodeError as _, StatusCode,
};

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
pub(super) fn merged_credential_id<'a>(
  stored: Option<&'a str>,
  request: Option<&'a str>,
  clear: bool,
) -> Option<&'a str> {
  if clear { None } else { request.or(stored) }
}

/// Whether a Cicada provider update changes its `credential_id`:
/// the remote api key, or the auth mode (set = api key, cleared =
/// signing key).
pub(super) fn credential_id_moved(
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
pub(super) fn ensure_credential_id_reentered(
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
pub(super) struct CicadaIdentityUpdate<'a> {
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
pub(super) fn ensure_cicada_identity_unchanged(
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
/// key): the Keystone `auth_endpoint` and the application
/// credential id are required.
pub(super) fn ensure_barbican_connection(
  auth_endpoint: Option<&str>,
  credential_id: Option<&str>,
) -> mogh_error::Result<()> {
  if auth_endpoint.is_none() {
    return Err(
      mogh_error::anyhow::anyhow!(
        "Barbican kind requires 'auth_endpoint' (Keystone identity endpoint)"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  if credential_id.is_none() {
    return Err(
      mogh_error::anyhow::anyhow!(
        "Barbican kind requires 'credential_id' (Keystone application credential id)"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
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
