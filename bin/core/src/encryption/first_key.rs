//! The first encryption key. A new install has no encryption key,
//! and until an admin creates one nothing can be stored, no TOTP
//! enrolled and no login provider's client secret kept (which
//! further takes a chosen app key). So Core creates one at startup
//! when the install has none (archived ones included): a Disk key
//! named `Local`, its file `Local.ec` in the config's
//! `key_directory` (`/config/keys` by default, the `keys` volume,
//! which backups must keep: the file is the key's only copy),
//! holding the default and app flags. It is a regular key
//! afterwards: rename it, move the flags, rotate off it, archive
//! it. `skip_first_key_creation` opts out.
//!
//! The key file is the source of truth, as for every Disk key: a
//! database wiped while the volume survived gets the key back with
//! the same material (the data is gone with the database, the app
//! secrets and everything else sealed since land under it), and
//! two Cores starting at once on one volume end up with one key.
//! Nothing here fails the startup: an install Core could not give
//! a key is in the state every install was in before, with the
//! reason in the log.

use std::path::Path;

use cicada_client::entities::{
  encryption_key::{
    EncryptionKeyCipher, EncryptionKeyKind, EncryptionKeyRecord,
  },
  log::{LogOperation, LogTargetKind},
};
use mogh_encryption::Key;
use mogh_error::StatusCode;
use tracing::{info, warn};

use crate::{
  audit::AuditTarget,
  auth::audit,
  config::core_config,
  db::{
    query::{self, encryption_key::CreateEncryptionKeyQuery},
    sql::conflict_on_unique_violation,
  },
};

use super::keys::{
  KeyFile, encryption_keys, new_verification, read_or_create_key_file,
};

/// The name of the key Core creates for a new install.
pub const FIRST_KEY_NAME: &str = "Local";

/// The first key's file name, `Local.ec`: its stored path, relative
/// to the key directory like that of any Disk key created without
/// a path.
pub fn first_key_file() -> String {
  format!("{FIRST_KEY_NAME}.ec")
}

/// The audit method the creation is recorded under, by the
/// `System` actor.
const METHOD: &str = "CreateFirstEncryptionKey";

/// Gives a new install its first encryption key (see the module
/// docs), from the config: nothing when `skip_first_key_creation`
/// is set or a key exists. Never fails the startup.
pub async fn create_first_key_on_startup() {
  let config = core_config();
  if config.skip_first_key_creation {
    return;
  }
  let key_directory = Path::new(&config.key_directory);
  match create_first_key(key_directory).await {
    Ok(Some(key)) => info!(
      "Created the first encryption key '{}' (Disk, default + app) \
      with its key file at {}",
      key.name,
      key_directory.join(first_key_file()).display()
    ),
    Ok(None) => {}
    Err(e) => warn!(
      "Failed to create the first encryption key: this install has \
      no encryption key until an admin creates one. Point \
      'key_directory' (CICADA_KEY_DIRECTORY) at a writable directory, \
      or set 'skip_first_key_creation' (CICADA_SKIP_FIRST_KEY_CREATION) \
      to turn this off | {:#}",
      e.error
    ),
  }
}

/// Creates the first encryption key (a Disk key named
/// [FIRST_KEY_NAME] with its file [first_key_file] in
/// `key_directory`, default + app) when no encryption key exists at
/// all, archived ones included. `None`
/// when one does, or when another Core created one in between.
/// The created key is loaded, and its creation recorded against
/// the `System` actor.
///
/// The check for an existing key is the insert's own, so a key
/// created in between is never robbed of its flags; a check up
/// front only spares the key file work when keys exist, the usual
/// start.
pub async fn create_first_key(
  key_directory: &Path,
) -> mogh_error::Result<Option<EncryptionKeyRecord>> {
  if query::encryption_key::any_encryption_key().await? {
    return Ok(None);
  }
  let file = first_key_file();
  let path = key_directory.join(&file);
  // The key directory, when it is not there yet, is created (and
  // synced) with the file.
  let KeyFile {
    key,
    encoded: _,
    created: file_created,
  } = read_or_create_key_file(&path, Key::generate(), false, true)
    .await?;
  let cipher = EncryptionKeyCipher::default();
  let (
    verification,
    mogh_encryption::EncryptedData {
      data: verification_encrypted,
      nonce: verification_nonce,
    },
  ) = new_verification(&key, cipher)?;
  audit::system_scoped(METHOD, async {
    let created = query::encryption_key::create_first_encryption_key(
      CreateEncryptionKeyQuery {
        name: String::from(FIRST_KEY_NAME),
        kind: EncryptionKeyKind::Disk,
        cipher,
        key: None,
        path: Some(file),
        provider: None,
        key_id: None,
        verification,
        verification_encrypted,
        verification_nonce,
        default: true,
        app: true,
        kms: false,
      },
    )
    .await
    .map_err(conflict_on_unique_violation);
    // A key created between the check above and the insert: the
    // insert saw it (None), or collided with its name or flag
    // (409). Theirs is the first key. The file written here then
    // holds a key nobody uses, unless the other Core shares the
    // volume and adopted it, which is the supported layout.
    let not_first = |why: &dyn std::fmt::Display| {
      let orphan = if file_created {
        format!(
          ": the key file written at {} is in use only if \
          the other Core adopted it from a shared volume",
          path.display()
        )
      } else {
        String::new()
      };
      info!(
        "Another encryption key was created meanwhile, so the \
        first encryption key was not{orphan} | {why}"
      );
    };
    let encryption_key = match created {
      Ok(Some(encryption_key)) => encryption_key,
      Ok(None) => {
        not_first(&"a key exists");
        return Ok(None);
      }
      Err(e) if e.status == StatusCode::CONFLICT => {
        not_first(&format!("{:#}", e.error));
        return Ok(None);
      }
      Err(e) => return Err(e),
    };
    encryption_keys().insert(
      encryption_key.id.0.clone(),
      key,
      cipher,
    );
    if let Some(target) = AuditTarget::id(
      LogTargetKind::EncryptionKey,
      &encryption_key.id,
    ) {
      audit::record_targets(
        LogOperation::Create,
        vec![target.named(&encryption_key.name)],
      );
    }
    Ok(Some(encryption_key))
  })
  .await
}
