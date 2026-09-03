//! The master keys: loading each kind's key material, verifying
//! it, and the process-wide map of loaded keys.

use std::{
  sync::{Arc, OnceLock},
  time::{Duration, Instant},
};

use cicada_client::entities::encryption_key::{
  EncryptionKeyEntity, EncryptionKeyKind, EncryptionKeyRecord,
};
use dashmap::DashMap;
use mogh_encryption::{BASE64URL, xchacha20poly1305};
use mogh_error::anyhow::{Context as _, anyhow};
use tokio::sync::Mutex;

use crate::db::{query, sql::Page};

use super::key_provider::{
  key_provider_for, resolve_provider_credential,
};

/// Convert an [EncryptionKeyRecord] to the non-sensitive
/// [EncryptionKeyEntity], with `initialized` status from the
/// loaded key map.
pub fn convert_encryption_key(
  key: EncryptionKeyRecord,
) -> EncryptionKeyEntity {
  // Remote KMS kinds load themselves on first use, so
  // uninitialized means not-yet-loaded rather than unusable.
  let initialized = if key.kind.tracks_initialization() {
    encryption_keys().contains(&key.id.0)
  } else {
    true
  };
  EncryptionKeyEntity {
    id: key.id,
    name: key.name,
    kind: key.kind,
    path: key.path,
    provider: key.provider,
    key_id: key.key_id,
    default: key.default,
    archived: key.archived,
    created_at: key.created_at,
    updated_at: key.updated_at,
    initialized: Some(initialized),
  }
}

/// The uninitialized-key message. [super::decrypt_data] matches it
/// (via [is_not_initialized]) to distinguish a key awaiting
/// initialization (its data reads as absent, as before every
/// initialization) from a failed remote key load, which is an
/// error.
pub const KEY_NOT_INITIALIZED: &str =
  "Encryption key not initialized";

/// Whether a key load error means the key (or the Memory key
/// bootstrapping its provider) awaits initialization.
pub fn is_not_initialized(e: &mogh_error::Error) -> bool {
  e.error
    .chain()
    .any(|cause| cause.to_string() == KEY_NOT_INITIALIZED)
}

/// How long a failed remote key load is remembered: every decrypt
/// of a row under the key within this window fails fast instead
/// of re-running the KMS unwrap (a KMS outage would otherwise
/// cost one round trip per row).
const FAILURE_TTL: Duration = Duration::from_secs(5);

#[derive(Default)]
pub struct EncryptionKeys {
  /// The loaded keys. `None` marks a Memory key known to await
  /// initialization, so its lookups skip the database.
  keys: DashMap<String, Option<[u8; 32]>>,
  /// Per-key load locks: concurrent users of a cold key await one
  /// load (single flight) instead of each fetching and unwrapping
  /// it.
  loads: DashMap<String, Arc<Mutex<()>>>,
  /// Recent remote load failures (when, message), see
  /// [FAILURE_TTL].
  failures: DashMap<String, (Instant, String)>,
}

impl EncryptionKeys {
  pub async fn get_or_insert(
    &self,
    id: &str,
  ) -> mogh_error::Result<[u8; 32]> {
    if let Some(key) = self.cached(id)? {
      return Ok(key);
    }
    let lock = self.loads.entry(id.to_string()).or_default().clone();
    let _loading = lock.lock().await;
    // The loader ahead of us may have finished while we waited.
    if let Some(key) = self.cached(id)? {
      return Ok(key);
    }
    if let Some(failure) = self.failures.get(id) {
      let (at, message) = failure.value();
      if at.elapsed() < FAILURE_TTL {
        return Err(
          anyhow!("{message}")
            .context(format!(
              "Encryption key failed to load {}s ago; not retried \
              for {}s",
              at.elapsed().as_secs(),
              FAILURE_TTL.as_secs()
            ))
            .into(),
        );
      }
    }
    self.load(id).await
  }

  /// The key if already loaded (or known to await initialization,
  /// an error without a db query).
  fn cached(&self, id: &str) -> mogh_error::Result<Option<[u8; 32]>> {
    match self.keys.get(id) {
      Some(entry) => match entry.value() {
        Some(key) => Ok(Some(*key)),
        None => Err(anyhow!(KEY_NOT_INITIALIZED).into()),
      },
      None => Ok(None),
    }
  }

  async fn load(&self, id: &str) -> mogh_error::Result<[u8; 32]> {
    let encryption_key =
      query::encryption_key::get_encryption_key(id)
        .await
        .map_err(|e| e.error)?;

    // Nothing should reference an archived key, but never load
    // one defensively; restore it to bring it back into use.
    if encryption_key.archived.is_some() {
      return Err(anyhow!("Encryption key is archived").into());
    }

    if let EncryptionKeyKind::Memory = encryption_key.kind {
      // Insert None on the map if key is known to be in memory.
      // It needs to be initialized via API call after every app
      // startup.
      self.keys.insert(id.to_string(), None);
      return Err(anyhow!(KEY_NOT_INITIALIZED).into());
    }

    match load_material(&encryption_key).await {
      Ok(key) => {
        self.keys.insert(id.to_string(), Some(key));
        self.failures.remove(id);
        info!(
          "Encryption key '{}' (kind: {}) has been initialized",
          encryption_key.name, encryption_key.kind
        );
        Ok(key)
      }
      Err(e) => {
        // A remote load that failed for real (not one waiting on
        // its provider's Memory bootstrap key) is not retried for
        // FAILURE_TTL.
        if encryption_key.kind.is_remote() && !is_not_initialized(&e)
        {
          self.failures.insert(
            id.to_string(),
            (Instant::now(), format!("{:#}", e.error)),
          );
        }
        Err(e)
      }
    }
  }

  pub fn contains(&self, encryption_key_id: &str) -> bool {
    // The key must exist in map and be non null
    self
      .keys
      .get(encryption_key_id)
      .map(|e| e.value().is_some())
      .unwrap_or_default()
  }

  pub fn insert(&self, id: String, key: [u8; 32]) {
    self.failures.remove(&id);
    self.keys.insert(id, Some(key));
  }

  /// Returns true if key exists
  pub fn remove(&self, id: &str) -> bool {
    self.failures.remove(id);
    self.loads.remove(id);
    self.keys.remove(id).is_some()
  }
}

/// Fetches the master key bytes for the key's kind and verifies
/// them against the stored verification blob.
async fn load_material(
  encryption_key: &EncryptionKeyRecord,
) -> mogh_error::Result<[u8; 32]> {
  let key: [u8; 32] = match encryption_key.kind {
    EncryptionKeyKind::Memory => {
      return Err(anyhow!(KEY_NOT_INITIALIZED).into());
    }
    EncryptionKeyKind::Disk => {
      let path = encryption_key
        .path
        .as_deref()
        .context("Disk encryption key missing key file path")?;
      let contents = tokio::fs::read_to_string(path)
        .await
        .context("Failed to read Disk encryption key file")?;
      base64url_to_array(contents.trim().as_bytes())?
    }
    EncryptionKeyKind::Database => {
      let key = encryption_key
        .key
        .as_deref()
        .context("Database encryption key missing stored key")?;
      base64url_to_array(key.as_bytes())?
    }
    EncryptionKeyKind::OvhKms => {
      let provider = key_provider_for(encryption_key).await?;
      let credential = resolve_provider_credential(&provider).await?;
      let okms = crate::clients::okms::Okms::from_provider(
        &provider,
        encryption_key.key_id.clone(),
        credential,
      )?;
      let wrapped = encryption_key
        .key
        .as_deref()
        .context("OvhKms encryption key missing wrapped key")?;
      let key = okms
        .decrypt_datakey(wrapped)
        .await
        .context("Failed to unwrap OvhKms encryption key")?;
      key.try_into().map_err(|_| {
        anyhow!("OVH KMS returned invalid master key length")
      })?
    }
    EncryptionKeyKind::Barbican => {
      let provider = key_provider_for(encryption_key).await?;
      let credential = resolve_provider_credential(&provider).await?;
      let barbican =
        crate::clients::barbican::Barbican::from_key_provider(
          &provider, credential,
        )?;
      let secret_ref = encryption_key.key.as_deref().context(
        "Barbican encryption key missing stored secret ref",
      )?;
      let contents = barbican
        .fetch_secret(secret_ref)
        .await
        .context("Failed to fetch Barbican encryption key")?;
      base64url_to_array(contents.trim().as_bytes())?
    }
    EncryptionKeyKind::Vault => {
      let provider = key_provider_for(encryption_key).await?;
      let credential = resolve_provider_credential(&provider).await?;
      let location = encryption_key
        .key
        .as_deref()
        .context("Vault encryption key missing stored KV location")?;
      let vault = crate::clients::vault::Vault::from_key_provider(
        &provider, location, credential,
      )?;
      let contents = vault
        .fetch_key()
        .await
        .context("Failed to fetch Vault encryption key")?
        .context(
          "Vault holds no key secret at the stored KV location",
        )?;
      base64url_to_array(contents.trim().as_bytes())?
    }
  };

  // The key material can change out from under the record (a
  // rewritten key file, a replaced remote secret), so verify
  // before using the key to encrypt anything.
  verify_master_key(
    &encryption_key.verification,
    encryption_key.verification_encrypted.clone(),
    encryption_key.verification_nonce.clone(),
    key,
  )
  .with_context(|| {
    format!(
      "{} encryption key failed verification",
      encryption_key.kind
    )
  })?;

  Ok(key)
}

pub fn encryption_keys() -> &'static EncryptionKeys {
  static ENCRYPTION_KEYS: OnceLock<EncryptionKeys> = OnceLock::new();
  ENCRYPTION_KEYS.get_or_init(Default::default)
}

/// Loads every self-loading encryption key (all kinds except
/// Memory), so keys are ready up front and failures (unreachable
/// KMS, bad key file) surface in the startup logs rather than on
/// first use. Failures do not block startup, and failed keys
/// retry on first use.
pub async fn initialize_encryption_keys() {
  let keys = match query::encryption_key::list_all_encryption_keys(
    &[],
    Page::ALL,
    Default::default(),
    None,
  )
  .await
  {
    Ok(keys) => keys,
    Err(e) => {
      warn!(
        "Failed to list encryption keys for startup initialization | {:#}",
        e.error
      );
      return;
    }
  };
  // Local kinds load first: remote kinds reach their KMS through
  // a key provider whose inline credential decrypts under a local
  // bootstrap key. A remote key whose provider is bootstrapped by
  // a Memory key stays unloadable (and warns) until the Memory
  // key is initialized; it retries on use.
  let (local, remote): (Vec<_>, Vec<_>) = keys
    .into_iter()
    .filter(|key| !matches!(key.kind, EncryptionKeyKind::Memory))
    .partition(|key| {
      matches!(
        key.kind,
        EncryptionKeyKind::Disk | EncryptionKeyKind::Database
      )
    });
  for keys in [local, remote] {
    let initialize = keys.into_iter().map(|key| async move {
      if let Err(e) = encryption_keys().get_or_insert(&key.id.0).await
      {
        warn!(
          "Failed to initialize encryption key '{}' (kind: {}) | {:#}",
          key.name, key.kind, e.error
        );
      }
    });
    futures_util::future::join_all(initialize).await;
  }
}

/// Verify candidate master key material by decrypting the stored
/// verification blob and comparing to the stored verification bytes.
pub fn verify_master_key(
  verification: &str,
  verification_encrypted: String,
  verification_nonce: String,
  key: [u8; 32],
) -> mogh_error::anyhow::Result<()> {
  let decrypted = xchacha20poly1305::decrypt(
    &mogh_encryption::EncryptedData {
      data: verification_encrypted,
      nonce: verification_nonce,
    },
    key,
    &(),
  )
  .context("Encryption key failed verification")?;
  if BASE64URL.encode(&decrypted) != verification {
    return Err(anyhow!("Encryption key failed verification"));
  }
  Ok(())
}

pub fn base64url_to_array<const LENGTH: usize>(
  base64url: &[u8],
) -> mogh_error::Result<[u8; LENGTH]> {
  let vec = BASE64URL
    .decode(base64url)
    .context("Invalid base64url encoding")?;
  vec.try_into().map_err(|_| {
    anyhow!("Invalid decoded base64url bytes length").into()
  })
}
