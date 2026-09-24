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

/// Seals a new app secret (a TOTP enrollment, a login provider's
/// client secret) under the app key, or the fallback when none is
/// chosen (see
/// [app_encryption_key](query::encryption_key::app_encryption_key)).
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
    return Err(if is_not_initialized(&e) {
      e.error
        .context(format!(
          "{which} awaits initialization: initialize it, or choose \
          another app key"
        ))
        .status_code(StatusCode::CONFLICT)
    } else {
      e.error
        .context(format!("{which} is unavailable"))
        .status_code(StatusCode::SERVICE_UNAVAILABLE)
    });
  }
  let sealed =
    encrypt_data(&encryption_key.id.0, plaintext, associated_data)
      .await?;
  Ok((encryption_key, sealed))
}
