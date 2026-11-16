//! App secrets: the secrets a login reads, users' TOTP secrets and
//! stored login providers' client secrets. They all rest under one
//! key, the app key (`encryption_keys.is_app`), picked by
//! [app_encryption_key](crate::db::query::encryption_key::app_encryption_key);
//! choosing another app key moves them all onto it
//! ([rotate_app_secrets_onto_key](super::rotate_app_secrets_onto_key)).

use cicada_client::entities::{
  EncryptedData, encryption_key::EncryptionKeyRecord,
};
use mogh_encryption::AssociatedData;
use mogh_error::{
  AddStatusCode as _, AddStatusCodeError as _, StatusCode,
  anyhow::Context as _,
};

use crate::db::query;

use super::{
  envelope::encrypt_data,
  keys::{encryption_keys, is_not_initialized},
};

/// Seals a new app secret (a TOTP enrollment) under the app key,
/// or the fallback when none is chosen (see
/// [app_encryption_key](query::encryption_key::app_encryption_key)).
/// A login provider's client secret takes the chosen app key only,
/// see [seal_login_provider_secret].
/// Returns the key it rests under with the envelope.
///
/// Never silently uses another key than the one picked:
/// - 400 when no key qualifies;
/// - 409 when the picked key awaits initialization (a Memory key,
///   or an External key whose provider chain ends at one): the
///   operator's to initialize or replace;
/// - 503 when it fails to load otherwise (KMS unreachable, Disk
///   key file missing).
pub async fn seal_app_secret<A: AssociatedData>(
  plaintext: &[u8],
  associated_data: &A,
) -> mogh_error::Result<(EncryptionKeyRecord, EncryptedData)> {
  let encryption_key = query::encryption_key::app_encryption_key()
    .await?
    .context(
      "No encryption key to seal app secrets under: choose an app \
      key, or add a Database, Disk or External key to fall back on",
    )
    .status_code(StatusCode::BAD_REQUEST)?;
  seal_under(encryption_key, plaintext, associated_data).await
}

/// [seal_app_secret] for a login provider's client secret, which
/// rests only under an explicitly chosen app key, never the
/// fallback: choosing the app key takes an admin, like managing the
/// providers, while the fallback (the default key, or the oldest
/// self-loading one) is the choice of anyone holding
/// `encryption_key:update` on every key. 409 while no app key is chosen, with the
/// other refusals of [seal_app_secret].
pub async fn seal_login_provider_secret<A: AssociatedData>(
  plaintext: &[u8],
  associated_data: &A,
) -> mogh_error::Result<(EncryptionKeyRecord, EncryptedData)> {
  let encryption_key = query::encryption_key::app_encryption_key()
    .await?
    .filter(|key| key.app)
    .context(
      "No app key is chosen: choose an app key first. A login \
      provider's client secret rests only under the app key \
      (choosing it takes an admin), never under a fallback key",
    )
    .status_code(StatusCode::CONFLICT)?;
  seal_under(encryption_key, plaintext, associated_data).await
}

/// [seal_app_secret] for a trusted issuer's reviewer credential
/// (the bearer token presented to a cluster's TokenReview API),
/// which rests only under an explicitly chosen app key, like a
/// login provider's client secret ([seal_login_provider_secret]).
/// 409 while no app key is chosen, with the other refusals of
/// [seal_app_secret].
pub async fn seal_trusted_issuer_secret<A: AssociatedData>(
  plaintext: &[u8],
  associated_data: &A,
) -> mogh_error::Result<(EncryptionKeyRecord, EncryptedData)> {
  let encryption_key = query::encryption_key::app_encryption_key()
    .await?
    .filter(|key| key.app)
    .context(
      "No app key is chosen: choose an app key first. A trusted \
      issuer's reviewer credential rests only under the app key \
      (choosing it takes an admin), never under a fallback key",
    )
    .status_code(StatusCode::CONFLICT)?;
  seal_under(encryption_key, plaintext, associated_data).await
}

/// Loads the picked key (see [seal_app_secret] for the refusals)
/// and seals the secret under it.
async fn seal_under<A: AssociatedData>(
  encryption_key: EncryptionKeyRecord,
  plaintext: &[u8],
  associated_data: &A,
) -> mogh_error::Result<(EncryptionKeyRecord, EncryptedData)> {
  let which = if encryption_key.app {
    format!("The app key '{}'", encryption_key.name)
  } else {
    format!(
      "The fallback key '{}' (no app key is chosen)",
      encryption_key.name
    )
  };
  if let Err(e) =
    encryption_keys().get_or_insert(&encryption_key.id.0).await
  {
    // The status is the key-usable one (an archived or unknown key
    // raced in after the pick is a 409 / 400 as anywhere else),
    // the message this check's own.
    let message = if is_not_initialized(&e) {
      format!(
        "{which} awaits initialization: initialize it, or choose \
        another app key"
      )
    } else {
      format!("{which} is unavailable")
    };
    return Err(e.error.context(message).status_code(e.status));
  }
  let sealed =
    encrypt_data(&encryption_key.id.0, plaintext, associated_data)
      .await?;
  Ok((encryption_key, sealed))
}
