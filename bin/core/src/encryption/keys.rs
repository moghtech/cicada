//! The master keys: loading each kind's key material, verifying
//! it, and the process-wide map of loaded keys.

use std::{
  path::{Path, PathBuf},
  sync::{Arc, OnceLock},
  time::{Duration, Instant},
};

use cicada_client::entities::{
  encryption_key::{
    EncryptionKeyCipher, EncryptionKeyEntity, EncryptionKeyId,
    EncryptionKeyKind, EncryptionKeyRecord,
  },
  provider::ProviderKind,
  typeid::ResourceId as _,
};
use dashmap::DashMap;
use mogh_encryption::{BASE64URL, Cipher, Key, Zeroizing, aead};
use mogh_error::{
  AddStatusCode as _, AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::db::{
  query,
  sql::{Page, parse_id},
};

use crate::providers::{provider_for_key, resolve_key_credential};

/// Convert an [EncryptionKeyRecord] to the non-sensitive
/// [EncryptionKeyEntity], with `initialized` status from the
/// loaded key map. `self_loading` needs the database and is left
/// false: [encryption_key_entity] / [encryption_key_entities] (or
/// [set_self_loading]) fill it in, which every response of an
/// active key goes through. False is right as is for an archived
/// key, which never loads.
pub fn convert_encryption_key(
  key: EncryptionKeyRecord,
) -> EncryptionKeyEntity {
  // External keys load themselves on first use, so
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
    cipher: key.cipher,
    path: key.path,
    provider: key.provider,
    provider_name: key.provider_name,
    parts: key.parts,
    part_names: key.part_names,
    key_id: key.key_id,
    default: key.default,
    app: key.app,
    kms: key.kms,
    unrotated_app_secrets: 0,
    unconverted_items: 0,
    self_loading: false,
    archived: key.archived,
    created_at: key.created_at,
    updated_at: key.updated_at,
    initialized: Some(initialized),
  }
}

/// Fills in `self_loading` (whether the key loads by itself after
/// a restart, `encryption_key_self_loading` in the schema) on the
/// entities, with one query. Not secret: it survives
/// [EncryptionKeyEntity::redact_config].
pub async fn set_self_loading(
  entities: &mut [EncryptionKeyEntity],
) -> mogh_error::Result<()> {
  let ids = entities
    .iter()
    .map(|key| key.id.clone())
    .collect::<Vec<_>>();
  let self_loading =
    query::encryption_key::self_loading_encryption_keys(&ids).await?;
  for entity in entities {
    entity.self_loading = crate::db::sql::id_uuid(&entity.id)
      .is_ok_and(|id| self_loading.contains(&id));
  }
  Ok(())
}

/// Fills in `unconverted_items` (the envelopes still on another
/// cipher than the key's) on the entities whose cipher conversion is
/// unfinished, with one query. Only those are counted, a scan of
/// everything under the key: the others keep 0.
async fn set_unconverted_items(
  entities: &mut [EncryptionKeyEntity],
) -> mogh_error::Result<()> {
  let ids = entities
    .iter()
    .map(|key| key.id.clone())
    .collect::<Vec<_>>();
  let unconverted =
    query::conversion::count_unconverted_pending(&ids).await?;
  for entity in entities {
    if let Ok(id) = crate::db::sql::id_uuid(&entity.id) {
      entity.unconverted_items =
        unconverted.get(&id).copied().unwrap_or_default();
    }
  }
  Ok(())
}

/// [convert_encryption_key] plus what needs the database:
/// `self_loading`, the app key's health (on the key holding the app
/// flag, `unrotated_app_secrets` counts the app secrets still resting
/// under another key; 0 on every other key), and an unfinished
/// cipher conversion's remainder (`unconverted_items`).
pub async fn encryption_key_entity(
  key: EncryptionKeyRecord,
) -> mogh_error::Result<EncryptionKeyEntity> {
  let mut entity = convert_encryption_key(key);
  set_self_loading(std::slice::from_mut(&mut entity)).await?;
  set_unconverted_items(std::slice::from_mut(&mut entity)).await?;
  if entity.app {
    entity.unrotated_app_secrets =
      query::encryption_key::count_unrotated_app_secrets(&entity.id)
        .await?;
  }
  Ok(entity)
}

/// [encryption_key_entity] over a listing: one `self_loading`
/// query, one `unconverted_items` query, and one count, for the app
/// key (at most one key holds the flag).
pub async fn encryption_key_entities(
  keys: Vec<EncryptionKeyRecord>,
) -> mogh_error::Result<Vec<EncryptionKeyEntity>> {
  let mut entities = keys
    .into_iter()
    .map(convert_encryption_key)
    .collect::<Vec<_>>();
  set_self_loading(&mut entities).await?;
  set_unconverted_items(&mut entities).await?;
  if let Some(app) = entities.iter_mut().find(|key| key.app) {
    app.unrotated_app_secrets =
      query::encryption_key::count_unrotated_app_secrets(&app.id)
        .await?;
  }
  Ok(entities)
}

/// The uninitialized-key message. [super::decrypt_data] matches it
/// (via [is_not_initialized]) to distinguish a key awaiting
/// initialization (its data reads as absent, as before every
/// initialization) from a failed remote key load, which is an
/// error.
pub const KEY_NOT_INITIALIZED: &str =
  "Encryption key not initialized";

/// Whether a key load error means the key (or the Memory key at
/// the end of its provider chain) awaits initialization.
pub fn is_not_initialized(e: &mogh_error::Error) -> bool {
  e.error
    .chain()
    .any(|cause| cause.to_string() == KEY_NOT_INITIALIZED)
}

/// The key, loaded for a write about to use it (adopt it as an
/// entity-wide key, encrypt under it, rotate onto it): the one
/// "key usable" check. A key that is not usable answers with the
/// status of why ([load_error_status], which every load of a key
/// answers with), the underlying reason kept in the message
/// ("Encryption key is not usable: ...").
pub async fn usable_encryption_key(
  id: &str,
) -> mogh_error::Result<LoadedKey> {
  encryption_keys().get_or_insert(id).await.map_err(|e| {
    e.error
      .context("Encryption key is not usable")
      .status_code(e.status)
  })
}

/// The status of a key that failed to load, the one mapping of
/// "why the key is not usable" ([EncryptionKeys::get_or_insert]
/// answers every failure with it, so every load does: a write
/// adopting or encrypting under the key, a decrypt, a rotation, the
/// kms api):
/// - 409 when the key is archived (restore it first) or awaits
///   initialization (a Memory key, or an External key whose
///   provider chain ends at one: initialize it), or another load of
///   it is in flight on a forwarded request (retry);
/// - 503 when it fails to load otherwise: its KMS / provider
///   cannot be reached (or refuses), a Disk key file is missing, the
///   material fails verification;
/// - 400 for a key that does not exist (a reference naming no
///   resource), or a malformed id.
pub fn load_error_status(e: &mogh_error::Error) -> StatusCode {
  if is_not_initialized(e) {
    return StatusCode::CONFLICT;
  }
  match e.status {
    StatusCode::CONFLICT | StatusCode::BAD_REQUEST => e.status,
    StatusCode::NOT_FOUND => StatusCode::BAD_REQUEST,
    _ => StatusCode::SERVICE_UNAVAILABLE,
  }
}

/// How long a failed remote key load is remembered: every decrypt
/// of a row under the key within this window fails fast instead
/// of re-running the KMS unwrap (a KMS outage would otherwise
/// cost one round trip per row).
const FAILURE_TTL: Duration = Duration::from_secs(5);

/// Where a Disk key's stored `path` points: an absolute path as it
/// is, a relative one inside the config's `key_directory`. The
/// stored path stays as given, so the keys of relative paths move
/// with the directory.
pub fn resolve_key_path(path: &str) -> PathBuf {
  let path = Path::new(path);
  if path.is_absolute() {
    path.to_path_buf()
  } else {
    Path::new(&crate::config::core_config().key_directory).join(path)
  }
}

/// Reads the key in a Disk key file, off the async runtime:
/// [Key::read_file], which reads into a buffer wiped on drop and
/// decodes it as [Key::decode] does (base64url or base64, padded or
/// not, whitespace around it ignored). Errors name the path, never
/// the contents, and keep the [std::io::Error] of a failed read
/// ([key_file_unreadable]).
pub async fn read_key_file(
  path: impl AsRef<Path>,
) -> mogh_error::anyhow::Result<Key> {
  let path = path.as_ref().to_path_buf();
  tokio::task::spawn_blocking(move || Key::read_file(&path))
    .await
    .context("Failed to read key file")?
}

/// Whether [read_key_file] failed to read the file (rather than
/// found no key in it).
fn key_file_unreadable(e: &mogh_error::anyhow::Error) -> bool {
  e.downcast_ref::<std::io::Error>().is_some()
}

/// A key file [read_key_file] refused, as the api answers it: one
/// which could not be read keeps its error (500), one holding no key
/// is the caller's to fix (400).
fn key_file_error(e: mogh_error::anyhow::Error) -> mogh_error::Error {
  if key_file_unreadable(&e) {
    e.into()
  } else {
    e.context("The key file at path does not hold a key")
      .status_code(StatusCode::BAD_REQUEST)
  }
}

/// The api's cipher choice as the encryption crate's.
pub fn cipher_of(cipher: EncryptionKeyCipher) -> Cipher {
  match cipher {
    EncryptionKeyCipher::XChaCha20Poly1305 => {
      Cipher::XChaCha20Poly1305
    }
    EncryptionKeyCipher::Aes256Gcm => Cipher::Aes256Gcm,
  }
}

/// A loaded master key with the cipher new data under it uses.
/// The key is shared by reference (one buffer per key in the
/// process); the cipher follows the record's current setting.
#[derive(Clone)]
pub struct LoadedKey {
  pub key: Arc<Key>,
  pub cipher: Cipher,
}

/// The maps' key for an encryption key id: the id decoded, a 400
/// for a malformed one. Ids decode case-insensitively, so keying by
/// the decoded id makes every spelling of an id one entry: a key
/// loaded under another spelling of its id is still the entry
/// [EncryptionKeys::remove] drops, never a copy of its material left
/// behind. And the maps, which live as long as the process, never
/// hold a string a client sent: a malformed id is refused before
/// anything goes into them.
fn map_key(id: &str) -> mogh_error::Result<Uuid> {
  parse_id::<EncryptionKeyId>(id)
}

/// The process-wide map of loaded keys, every map in it keyed by the
/// decoded key id ([map_key]).
#[derive(Default)]
pub struct EncryptionKeys {
  /// The loaded keys, shared out by reference: one buffer per
  /// key in the process, wiped when the last user drops it after
  /// [EncryptionKeys::remove]. `None` marks a Memory key known to
  /// await initialization, so its lookups skip the database.
  keys: DashMap<Uuid, Option<Arc<Key>>>,
  /// The cipher of each key in `keys`, refreshed by
  /// [EncryptionKeys::set_cipher] when the record changes.
  ciphers: DashMap<Uuid, Cipher>,
  /// Per-key load locks: concurrent users of a cold key await one
  /// load (single flight) instead of each fetching and unwrapping
  /// it. A load finding no such key drops its lock again.
  loads: DashMap<Uuid, Arc<Mutex<()>>>,
  /// Recent remote load failures (when, message, status), see
  /// [FAILURE_TTL].
  failures: DashMap<Uuid, (Instant, String, StatusCode)>,
  /// How many times each key was removed ([EncryptionKeys::remove]).
  /// A load publishes its key only while the count is the one it
  /// started with ([EncryptionKeys::publish]): a key unloaded during
  /// its load (a Split key unloaded with its part while it was
  /// combining its shares) stays unloaded.
  removals: DashMap<Uuid, u64>,
}

impl EncryptionKeys {
  /// The key, loaded on first use (and kept). A key failing to load
  /// answers with the status of why it is not usable
  /// ([load_error_status]): every caller maps a failure the same
  /// way, whatever it goes on to do with the key.
  pub async fn get_or_insert(
    &self,
    id: &str,
  ) -> mogh_error::Result<LoadedKey> {
    self.get_or_load(id).await.map_err(|mut e| {
      e.status = load_error_status(&e);
      e
    })
  }

  async fn get_or_load(
    &self,
    id: &str,
  ) -> mogh_error::Result<LoadedKey> {
    // Before anything goes into the maps: a malformed id is a 400
    // that leaves nothing behind.
    let id = map_key(id)?;
    if let Some(key) = self.cached(id)? {
      return Ok(key);
    }
    let lock = self.loads.entry(id).or_default().clone();
    // A forwarded request (another Core loading a key through this
    // one, hops > 0) never queues behind a load in flight: that
    // load may itself be awaiting a remote, and a KMS loop between
    // Cores would then stall on this mutex for the whole request
    // timeout instead of failing fast on the hop guard. Failing
    // with "retry" is safe: the concurrent load either finishes
    // (the retry is served from the map) or records the failure.
    let _loading = if crate::clients::cicada::current_hops() == 0 {
      lock.lock().await
    } else {
      match lock.try_lock() {
        Ok(guard) => guard,
        Err(_) => {
          return Err(
            anyhow!(
              "The encryption key is loading concurrently; retry"
            )
            .status_code(StatusCode::CONFLICT),
          );
        }
      }
    };
    // The loader ahead of us may have finished while we waited.
    if let Some(key) = self.cached(id)? {
      return Ok(key);
    }
    if let Some(failure) = self.failures.get(&id) {
      let (at, message, status) = failure.value();
      if at.elapsed() < FAILURE_TTL {
        return Err(
          anyhow!("{message}")
            .context(format!(
              "Encryption key failed to load {}s ago; not retried \
              for {}s",
              at.elapsed().as_secs(),
              FAILURE_TTL.as_secs()
            ))
            .status_code(*status),
        );
      }
    }
    let loaded = self.load(id).await;
    // A key that does not exist leaves no lock behind: every id a
    // client names would otherwise stay in `loads` for the life of
    // the process. Only the lock this load took goes, not one a
    // remove put in its place meanwhile.
    if loaded
      .as_ref()
      .is_err_and(|e| e.status == StatusCode::NOT_FOUND)
    {
      self
        .loads
        .remove_if(&id, |_, current| Arc::ptr_eq(current, &lock));
    }
    loaded
  }

  /// The key if already loaded (or known to await initialization,
  /// an error without a db query).
  fn cached(
    &self,
    id: Uuid,
  ) -> mogh_error::Result<Option<LoadedKey>> {
    match self.keys.get(&id) {
      Some(entry) => match entry.value() {
        Some(key) => Ok(Some(LoadedKey {
          key: key.clone(),
          cipher: self.cipher(id),
        })),
        None => Err(anyhow!(KEY_NOT_INITIALIZED).into()),
      },
      None => Ok(None),
    }
  }

  /// The cipher recorded for the key (XChaCha20-Poly1305 for a
  /// key never loaded, which cannot encrypt anyway).
  fn cipher(&self, id: Uuid) -> Cipher {
    self
      .ciphers
      .get(&id)
      .map(|cipher| *cipher)
      .unwrap_or_default()
  }

  /// Follow a record's cipher change for a loaded key: new data
  /// under it uses the new cipher from here on. A malformed id names
  /// no key, so there is nothing to follow.
  pub fn set_cipher(&self, id: &str, cipher: EncryptionKeyCipher) {
    if let Ok(id) = map_key(id) {
      self.ciphers.insert(id, cipher_of(cipher));
    }
  }

  /// Mark a Memory key as awaiting initialization, without
  /// touching a key that is already there. [EncryptionKeys::insert]
  /// (InitializeEncryptionKey) does not take the per-key load
  /// lock, so a first load that started before it can only resume
  /// afterwards. Since the map is the only place a Memory key's
  /// material lives, overwriting it with `None` would undo the
  /// initialization for good (until the admin repeats it).
  fn mark_uninitialized(&self, id: Uuid) {
    self.keys.entry(id).or_insert(None);
  }

  async fn load(&self, id: Uuid) -> mogh_error::Result<LoadedKey> {
    // Counted before the record is read: a remove landing while it
    // is read (an archive committing meanwhile) changes the count
    // too, and [EncryptionKeys::publish] then keeps this load's key
    // out of the map.
    let removals = self.removals(id);
    // Keeping the status: an unknown key is a 404, which
    // [load_error_status] tells apart from a key failing to load.
    let encryption_key = query::encryption_key::get_encryption_key(
      &EncryptionKeyId::from_u128(id.as_u128()).0,
    )
    .await?;

    // Only archived items may reference an archived key (their
    // restore waits for the key's), so never load one; restore it
    // to bring it back into use. Reading such an item's contents
    // meanwhile is a 409 the admin can resolve, not a failure.
    if encryption_key.archived.is_some() {
      return Err(
        anyhow!(
          "Encryption key '{}' is archived. Restore the encryption key first.",
          encryption_key.name
        )
        .status_code(StatusCode::CONFLICT),
      );
    }

    self.ciphers.insert(id, cipher_of(encryption_key.cipher));
    if let EncryptionKeyKind::Memory = encryption_key.kind {
      // Mark the key as awaiting initialization on the map: it
      // needs an InitializeEncryptionKey call after every app
      // startup, and until then its lookups skip the database.
      self.mark_uninitialized(id);
      return Err(anyhow!(KEY_NOT_INITIALIZED).into());
    }

    match load_material(&encryption_key).await {
      Ok(key) => {
        let key = Arc::new(key);
        if self.publish(id, key.clone(), removals) {
          info!(
            "Encryption key '{}' (kind: {}) has been initialized",
            encryption_key.name, encryption_key.kind
          );
        }
        Ok(LoadedKey {
          key,
          cipher: cipher_of(encryption_key.cipher),
        })
      }
      Err(e) => {
        // A remote load that failed for real (not one waiting on
        // a Memory key at the end of its provider chain) is not
        // retried for FAILURE_TTL. Never for a hop limit, or while
        // serving a forwarded request (hops > 0): the failure is an
        // artifact of the Core chain the request took, and must not
        // poison direct loads (same rule as the secret cache).
        if encryption_key.kind.is_external()
          && !is_not_initialized(&e)
          && !crate::clients::cicada::is_hop_limit(&e.error)
          && crate::clients::cicada::current_hops() == 0
        {
          self.failures.insert(
            id,
            (Instant::now(), format!("{:#}", e.error), e.status),
          );
        }
        Err(e)
      }
    }
  }

  /// Whether the key's material is loaded (not merely known to
  /// await initialization), under any spelling of its id.
  pub fn contains(&self, encryption_key_id: &str) -> bool {
    map_key(encryption_key_id).is_ok_and(|id| {
      self.keys.get(&id).is_some_and(|key| key.value().is_some())
    })
  }

  /// Puts verified material in the map (a create, an Initialize),
  /// over whatever is there. A 400 for a malformed id, before
  /// anything goes in.
  pub fn insert(
    &self,
    id: &str,
    key: Key,
    cipher: EncryptionKeyCipher,
  ) -> mogh_error::Result<()> {
    let id = map_key(id)?;
    self.failures.remove(&id);
    self.ciphers.insert(id, cipher_of(cipher));
    self.keys.insert(id, Some(Arc::new(key)));
    Ok(())
  }

  /// Drops the key from the map, whichever spelling of its id it
  /// was loaded under. True when its material was loaded: not for a
  /// Memory key only known to await initialization, nor an unknown
  /// key. A load of the key in flight does not put it back
  /// ([EncryptionKeys::publish]). A malformed id names no key: there
  /// is nothing to remove, and nothing is counted.
  pub fn remove(&self, id: &str) -> bool {
    let Ok(id) = map_key(id) else {
      return false;
    };
    // Counted before the key goes: a load publishing after this
    // count sees it changed, one publishing before it is undone by
    // the remove below.
    *self.removals.entry(id).or_default() += 1;
    self.failures.remove(&id);
    self.loads.remove(&id);
    self.ciphers.remove(&id);
    self.keys.remove(&id).is_some_and(|(_, key)| key.is_some())
  }

  /// How many times the key was removed, see `removals`.
  fn removals(&self, id: Uuid) -> u64 {
    self
      .removals
      .get(&id)
      .map(|count| *count)
      .unwrap_or_default()
  }

  /// How many entries the five maps hold together: a request naming
  /// a malformed or unknown id must leave it as it was.
  #[cfg(test)]
  pub fn entries(&self) -> usize {
    self.keys.len()
      + self.ciphers.len()
      + self.loads.len()
      + self.failures.len()
      + self.removals.len()
  }

  /// Whether any of the five maps holds an entry for the key, under
  /// any spelling of its id.
  #[cfg(test)]
  pub fn tracks(&self, id: &str) -> bool {
    map_key(id).is_ok_and(|id| {
      self.keys.contains_key(&id)
        || self.ciphers.contains_key(&id)
        || self.loads.contains_key(&id)
        || self.failures.contains_key(&id)
        || self.removals.contains_key(&id)
    })
  }

  /// Puts a loaded key in the map, unless the key was removed since
  /// its load started (`removals` is the count it started with): the
  /// load hands its material to its own caller alone then. Never over
  /// a key put in meanwhile (an Initialize), which stays. Inserted
  /// first and checked after, so a remove racing this either changed
  /// the count already (seen here, and this load's key taken back) or
  /// removes the key after the insert. True when the key is loaded.
  fn publish(&self, id: Uuid, key: Arc<Key>, removals: u64) -> bool {
    let inserted = {
      let mut entry = self.keys.entry(id).or_insert(None);
      if entry.is_none() {
        *entry = Some(key.clone());
        true
      } else {
        false
      }
    };
    if !inserted {
      return true;
    }
    if self.removals(id) == removals {
      self.failures.remove(&id);
      return true;
    }
    self.keys.remove_if(&id, |_, current| {
      current
        .as_ref()
        .is_some_and(|current| Arc::ptr_eq(current, &key))
    });
    false
  }
}

/// Fetches the master key bytes for the key's kind and verifies
/// them against the stored verification blob.
async fn load_material(
  encryption_key: &EncryptionKeyRecord,
) -> mogh_error::Result<Key> {
  let key = match encryption_key.kind {
    EncryptionKeyKind::Memory => {
      return Err(anyhow!(KEY_NOT_INITIALIZED).into());
    }
    EncryptionKeyKind::Disk => {
      let path = encryption_key
        .path
        .as_deref()
        .context("Disk encryption key missing key file path")?;
      read_key_file(resolve_key_path(path))
        .await
        .context("Failed to load the Disk encryption key")?
    }
    EncryptionKeyKind::Database => {
      let key = encryption_key
        .key
        .as_deref()
        .context("Database encryption key missing stored key")?;
      Key::decode(key)?
    }
    EncryptionKeyKind::External => {
      let provider = provider_for_key(encryption_key).await?;
      let credential = resolve_key_credential(&provider).await?;
      match provider.kind {
        ProviderKind::Git => {
          return Err(
            anyhow!(
              "Git provider '{}' serves no encryption keys: key '{}' \
              cannot load through it",
              provider.name,
              encryption_key.name
            )
            .into(),
          );
        }
        ProviderKind::OvhKms => {
          let okms = crate::clients::okms::Okms::from_provider(
            &provider,
            encryption_key.key_id.clone(),
            credential,
          )?;
          let wrapped = encryption_key
            .key
            .as_deref()
            .context("OvhKms encryption key missing wrapped key")?;
          let raw = okms
            .decrypt_datakey(wrapped)
            .await
            .context("Failed to unwrap OvhKms encryption key")?;
          Key::from_slice(&raw)
            .context("OVH KMS returned invalid master key length")?
        }
        ProviderKind::Barbican => {
          let barbican =
            crate::clients::barbican::Barbican::from_provider(
              &provider,
              crate::clients::provider_token(&provider, credential)?,
            )?;
          let secret_ref = encryption_key.key.as_deref().context(
            "Barbican encryption key missing stored secret ref",
          )?;
          let contents = barbican
            .fetch_secret(secret_ref)
            .await
            .context("Failed to fetch Barbican encryption key")?;
          Key::decode(&contents)
            .context("The Barbican secret does not hold a key")?
        }
        ProviderKind::Cicada => {
          let blob = encryption_key.key.as_deref().context(
            "Cicada encryption key missing the stored wrapped blob",
          )?;
          let kek = encryption_key.key_id.as_deref().context(
            "Cicada encryption key missing 'key_id' (the remote \
            key wrapping it)",
          )?;
          let remote =
            crate::clients::cicada::RemoteCicada::for_provider(
              &provider.id.0,
              &provider.endpoint,
              provider.credential_id.as_deref(),
              crate::clients::provider_token(&provider, credential)?,
            )?;
          let contents = remote
            .unwrap_key(kek, blob)
            .await
            .context("Failed to unwrap Cicada encryption key")?;
          // What was wrapped is the base64url-encoded key text
          // (create_external_key), decoded like every other kind.
          std::str::from_utf8(&contents)
            .ok()
            .and_then(|text| Key::decode(text).ok())
            .context("The Cicada blob does not hold a key")?
        }
        ProviderKind::Vault => {
          let location = encryption_key.key.as_deref().context(
            "Vault encryption key missing stored KV location",
          )?;
          let vault = crate::clients::vault::Vault::from_provider(
            &provider,
            location,
            crate::clients::provider_token(&provider, credential)?,
          )?;
          let contents = vault
            .fetch_key()
            .await
            .context("Failed to fetch Vault encryption key")?
            .context(
              "Vault holds no key secret at the stored KV location",
            )?;
          Key::decode(&contents).context(
            "The Vault secret at the stored KV location does not hold a key",
          )?
        }
      }
    }
    EncryptionKeyKind::Split => {
      super::split::load_split_key(encryption_key).await?
    }
  };

  // The key material can change out from under the record (a
  // rewritten key file, a replaced remote secret, a share swapped
  // on the database), so verify before using the key to encrypt
  // anything.
  verify_master_key(
    &encryption_key.verification,
    encryption_key.verification_encrypted.clone(),
    encryption_key.verification_nonce.clone(),
    &key,
  )
  .with_context(|| {
    format!(
      "{} encryption key failed verification",
      encryption_key.kind
    )
  })?;

  Ok(key)
}

/// Whether the key's stored location loads and verifies through
/// the record's provider. Run by a provider move against a copy of
/// the record re-pointed at the target (the External counterpart
/// of a Disk move's `verify_key_file`); the loaded material is
/// dropped, never cached.
pub async fn verify_key_loads(
  encryption_key: &EncryptionKeyRecord,
) -> mogh_error::Result<()> {
  load_material(encryption_key).await.map(drop)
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
  // Local kinds load first: External keys reach their KMS through
  // a provider whose inline credential decrypts under a
  // bootstrap key, and Split keys open their shares with their
  // parts. An External bootstrap key (a chain of providers), or a
  // part of a Split key, loads lazily inside the load of the key it
  // serves, deduped by the per-key load lock. A key whose chain
  // reaches a Memory key stays unloadable (and warns) until the
  // Memory key is initialized; it retries on use.
  let (local, external): (Vec<_>, Vec<_>) = keys
    .into_iter()
    .filter(|key| !matches!(key.kind, EncryptionKeyKind::Memory))
    .partition(|key| {
      matches!(
        key.kind,
        EncryptionKeyKind::Disk | EncryptionKeyKind::Database
      )
    });
  for keys in [local, external] {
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

/// The verification blob of a new key: random bytes, stored encoded
/// beside their encryption under the key (`verification`,
/// `verification_encrypted`, `verification_nonce` on the row), for
/// [verify_master_key] to check submitted material against.
pub fn new_verification(
  key: &Key,
  cipher: EncryptionKeyCipher,
) -> mogh_error::anyhow::Result<(
  String,
  mogh_encryption::EncryptedData,
)> {
  let verification: [u8; 32] = rand::random();
  let encrypted =
    aead::encrypt(&verification, key, &(), cipher_of(cipher))?;
  Ok((BASE64URL.encode(&verification), encrypted))
}

/// An existing key store (a remote location) is the source of
/// truth: decode what it holds (400 when `what` does not hold a
/// key) and refuse a provided key that differs (400), see
/// [adopt_key].
pub fn adopt_existing_key(
  what: &str,
  existing: &str,
  provided: Option<&Key>,
) -> mogh_error::Result<(Key, Zeroizing<String>)> {
  let existing = Key::decode(existing)
    .with_context(|| format!("{what} does not hold a key"))
    .status_code(StatusCode::BAD_REQUEST)?;
  adopt_key(what, existing, provided)
}

/// An existing key (a Disk key file's, a remote location's) is the
/// source of truth: a provided key that differs is refused (400).
/// Returns the key with its encoding (base64url, padded: the form
/// Cicada hands keys out in, whichever form the store holds).
fn adopt_key(
  what: &str,
  existing: Key,
  provided: Option<&Key>,
) -> mogh_error::Result<(Key, Zeroizing<String>)> {
  if provided.is_some_and(|provided| *provided != existing) {
    return Err(
      anyhow!(
        "{what} already holds a key that does not match the provided key"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  let encoded = existing.to_base64url();
  Ok((existing, encoded))
}

/// A Disk key's file, read or created by [read_or_create_key_file].
pub struct KeyFile {
  /// The key the file holds, to verify against.
  pub key: Key,
  /// Its encoding (base64url, padded).
  pub encoded: Zeroizing<String>,
  /// Whether this call created the file (else it adopted the key
  /// an existing file held).
  pub created: bool,
}

/// The key file of a Disk key at `path`: read and adopted when it
/// exists (the file is the source of truth, and a `provided` key
/// must match it, 400), else created holding `key`, owner-only and
/// never over an existing file. The file appears complete or not
/// at all (written beside the path, then linked into place), so a
/// reader never sees a half-written key, and two creators racing
/// for one path (two Cores starting on a shared volume) both end
/// up with the one key: the create that finds the file published
/// in between adopts it.
///
/// Adopting takes `adopt`: the first key, and an admin (the
/// create answers with the adopted key's material, so an admin
/// naming a key after a file in the key directory would be handed
/// that file's key). Without it an existing file is a 409, found
/// up front or published in between.
pub async fn read_or_create_key_file(
  path: &Path,
  key: Key,
  provided: bool,
  adopt: bool,
) -> mogh_error::Result<KeyFile> {
  let exists = || {
    Err(
      anyhow!(
        "A key file already exists at {}: adopting an existing key \
        file takes an admin. Pick another name or 'path'",
        path.display()
      )
      .status_code(StatusCode::CONFLICT),
    )
  };
  if !adopt {
    match tokio::fs::symlink_metadata(path).await {
      Ok(_) => return exists(),
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
      Err(e) => {
        return Err(
          mogh_error::anyhow::Error::from(e)
            .context("Failed to check for a key file at path")
            .into(),
        );
      }
    }
  }
  let adopt_existing = |existing: Key| {
    if !adopt {
      return exists();
    }
    adopt_key(
      "The key file at path",
      existing,
      provided.then_some(&key),
    )
    .map(|(key, encoded)| KeyFile {
      key,
      encoded,
      created: false,
    })
  };
  match read_key_file(path).await {
    Ok(existing) => adopt_existing(existing),
    Err(e)
      if e.downcast_ref::<std::io::Error>().is_some_and(|e| {
        e.kind() == std::io::ErrorKind::NotFound
      }) =>
    {
      let encoded = key.to_base64url();
      // Owner-only, never over an existing file (AlreadyExists),
      // and complete or not at all: written beside the path, synced,
      // then linked into place, its directory (and any it created)
      // synced after.
      match mogh_secret_file::write_new_async(
        path,
        encoded.as_bytes(),
      )
      .await
      {
        Ok(()) => Ok(KeyFile {
          key,
          encoded,
          created: true,
        }),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
          if !adopt {
            return exists();
          }
          adopt_existing(
            read_key_file(path).await.map_err(key_file_error)?,
          )
        }
        // Rarely after the file is in place (its directory failed
        // to sync): a retry then adopts it, which the error says.
        Err(e) => Err(
          mogh_error::anyhow::Error::from(e)
            .context(
              "Failed to create key file at path (if the file is \
              there now, a retry adopts it)",
            )
            .into(),
        ),
      }
    }
    Err(e) => Err(key_file_error(e)),
  }
}

/// Verify candidate master key material by decrypting the stored
/// verification blob and comparing to the stored verification bytes.
pub fn verify_master_key(
  verification: &str,
  verification_encrypted: String,
  verification_nonce: String,
  key: &Key,
) -> mogh_error::anyhow::Result<()> {
  let decrypted = aead::decrypt(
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

#[cfg(test)]
mod tests {
  use super::*;

  /// A well-formed key id (the maps refuse anything else) and its
  /// decoded form, the maps' key.
  fn key_id(n: u128) -> (String, Uuid) {
    (EncryptionKeyId::from_u128(n).0, Uuid::from_u128(n))
  }

  #[test]
  fn initialization_survives_a_concurrent_first_load() {
    let keys = EncryptionKeys::default();
    let (cold, cold_id) = key_id(1);
    let (hot, hot_id) = key_id(2);
    // A key nobody initialized reads as awaiting initialization.
    keys.mark_uninitialized(cold_id);
    assert!(!keys.contains(&cold));
    assert!(keys.cached(cold_id).is_err());

    // InitializeEncryptionKey lands while a first load of the same
    // key is still in flight; the load's marking must not erase
    // the material it just put there.
    keys
      .insert(
        &hot,
        Key::from_bytes(&mut [7; 32]),
        EncryptionKeyCipher::default(),
      )
      .unwrap();
    keys.mark_uninitialized(hot_id);
    assert!(keys.contains(&hot));
    assert!(keys.cached(hot_id).unwrap().is_some());

    // Uninitialize still clears it.
    assert!(keys.remove(&hot));
    assert!(!keys.contains(&hot));
  }

  /// A load publishes its key unless the key was removed while it
  /// was loading (a Split key unloaded with its part while combining
  /// its shares), and never over a key put in meanwhile.
  #[test]
  fn a_key_removed_during_its_load_stays_unloaded() {
    let keys = EncryptionKeys::default();
    let loaded = || Arc::new(Key::from_bytes(&mut [9; 32]));

    // A load finishing undisturbed.
    let (plain, plain_id) = key_id(1);
    let removals = keys.removals(plain_id);
    assert!(keys.publish(plain_id, loaded(), removals));
    assert!(keys.contains(&plain));

    // Removed while loading: the load's key is not kept.
    let (raced, raced_id) = key_id(2);
    let removals = keys.removals(raced_id);
    assert!(!keys.remove(&raced));
    assert!(!keys.publish(raced_id, loaded(), removals));
    assert!(!keys.contains(&raced));
    // The next load, started after the remove, publishes.
    let removals = keys.removals(raced_id);
    assert!(keys.publish(raced_id, loaded(), removals));
    assert!(keys.contains(&raced));

    // Removed while loading, then initialized: the initialized key
    // stays, the stale load leaves it alone.
    let (initialized, initialized_id) = key_id(3);
    let removals = keys.removals(initialized_id);
    keys.remove(&initialized);
    keys
      .insert(
        &initialized,
        Key::from_bytes(&mut [5; 32]),
        EncryptionKeyCipher::default(),
      )
      .unwrap();
    assert!(keys.publish(initialized_id, loaded(), removals));
    let kept = keys.cached(initialized_id).unwrap().unwrap();
    assert!(*kept.key == Key::from_bytes(&mut [5; 32]));
  }

  /// A malformed id (a client's, as long as the body limit allows)
  /// never makes an entry: a load answers 400 before the maps are
  /// touched (before any database query too, so no database is
  /// needed here), an insert is refused, and a remove, a cipher
  /// change or a lookup finds nothing and leaves nothing behind.
  #[tokio::test]
  async fn malformed_ids_leave_the_maps_untouched() {
    let keys = EncryptionKeys::default();
    let junk = "x".repeat(1 << 20);
    let (canonical, _) = key_id(7);
    let other_kind = canonical.replace("enckey_", "node_");
    let too_long = format!("{canonical}0");
    for id in [
      junk.as_str(),
      "not-a-key",
      "enckey_",
      other_kind.as_str(),
      too_long.as_str(),
    ] {
      let e = keys.get_or_insert(id).await.err().unwrap();
      assert_eq!(e.status, StatusCode::BAD_REQUEST);
      let e = keys
        .insert(
          id,
          Key::from_bytes(&mut [3; 32]),
          EncryptionKeyCipher::default(),
        )
        .unwrap_err();
      assert_eq!(e.status, StatusCode::BAD_REQUEST);
      assert!(!keys.remove(id));
      keys.set_cipher(id, EncryptionKeyCipher::Aes256Gcm);
      assert!(!keys.contains(id));
      assert!(!keys.tracks(id));
      assert_eq!(keys.entries(), 0);
    }
  }

  /// Ids decode case-insensitively, so every spelling of an id is
  /// one entry: material put in under an upper-case spelling of the
  /// id is the entry a remove under the canonical spelling drops,
  /// no copy of it left behind under the alias.
  #[test]
  fn every_spelling_of_an_id_is_one_entry() {
    let keys = EncryptionKeys::default();
    let (canonical, id) =
      key_id(0x0190_1234_5678_7abc_9def_0123_4567_89ab);
    let suffix = canonical.strip_prefix("enckey_").unwrap();
    let upper = format!("enckey_{}", suffix.to_uppercase());
    assert_ne!(upper, canonical);
    assert_eq!(map_key(&upper).unwrap(), id);

    keys
      .insert(
        &upper,
        Key::from_bytes(&mut [8; 32]),
        EncryptionKeyCipher::Aes256Gcm,
      )
      .unwrap();
    assert!(keys.contains(&canonical));
    assert_eq!(keys.cipher(id), Cipher::Aes256Gcm);
    // The material and its cipher: one entry each.
    assert_eq!(keys.entries(), 2);

    assert!(keys.remove(&canonical));
    assert!(!keys.contains(&upper));
    assert!(keys.cached(id).unwrap().is_none());
    // Only the removal count stays.
    assert_eq!(keys.entries(), 1);
  }

  /// The one mapping of a failed key load: initialization and
  /// archive / retry conflicts are 409, a key that does not exist
  /// (or a malformed id) 400, any other failure to load (a KMS
  /// unreachable or refusing, a key file missing, a verification
  /// failure, a database error) 503.
  #[test]
  fn load_failures_map_to_the_key_usable_statuses() {
    let failure = |status: StatusCode| {
      anyhow!("Failed to load").status_code(status)
    };
    assert_eq!(
      load_error_status(
        &anyhow!(KEY_NOT_INITIALIZED)
          .context("Failed to load the bootstrap key")
          .status_code(StatusCode::INTERNAL_SERVER_ERROR)
      ),
      StatusCode::CONFLICT
    );
    for (status, expected) in [
      (StatusCode::CONFLICT, StatusCode::CONFLICT),
      (StatusCode::BAD_REQUEST, StatusCode::BAD_REQUEST),
      (StatusCode::NOT_FOUND, StatusCode::BAD_REQUEST),
      (
        StatusCode::INTERNAL_SERVER_ERROR,
        StatusCode::SERVICE_UNAVAILABLE,
      ),
      (StatusCode::UNAUTHORIZED, StatusCode::SERVICE_UNAVAILABLE),
      (StatusCode::BAD_GATEWAY, StatusCode::SERVICE_UNAVAILABLE),
      (
        StatusCode::SERVICE_UNAVAILABLE,
        StatusCode::SERVICE_UNAVAILABLE,
      ),
    ] {
      assert_eq!(load_error_status(&failure(status)), expected);
    }
  }

  /// UninitializeEncryptionKey's `removed`: only loaded material
  /// counts, not a Memory key merely known to await initialization
  /// (marked by any lookup since startup), nor an unknown id.
  #[test]
  fn only_loaded_keys_count_as_removed() {
    let keys = EncryptionKeys::default();
    let (cold, cold_id) = key_id(1);
    let (unknown, _) = key_id(2);
    let (hot, _) = key_id(3);
    keys.mark_uninitialized(cold_id);
    assert!(!keys.remove(&cold));
    assert!(!keys.remove(&unknown));
    keys
      .insert(
        &hot,
        Key::from_bytes(&mut [7; 32]),
        EncryptionKeyCipher::default(),
      )
      .unwrap();
    assert!(keys.remove(&hot));
    assert!(!keys.remove(&hot));
  }

  /// Keys decode from both base64url forms: the padded one Cicada
  /// hands out and the unpadded one other tools produce (it once
  /// failed with a bare "invalid length at 40"), and from standard
  /// base64 (`+` / `/`, eg. `openssl rand -base64 32`), as
  /// mogh_encryption's [Key::decode] reads key text.
  #[test]
  fn master_keys_decode_padded_or_unpadded() {
    let material = [42u8; Key::LEN];
    let padded = BASE64URL.encode(&material);
    let unpadded = padded.trim_end_matches('=').to_string();
    assert_eq!(padded.len(), 44);
    assert_eq!(unpadded.len(), 43);
    let expected = Key::from_slice(&material).unwrap();
    // Standard base64 of other material (`+` / `/` where base64url
    // has `-` / `_`).
    let std_material = [0xfbu8; Key::LEN];
    let std_alphabet = data_encoding::BASE64.encode(&std_material);
    assert!(std_alphabet.contains(['+', '/']), "{std_alphabet}");
    assert!(
      Key::decode(&std_alphabet).unwrap()
        == Key::from_slice(&std_material).unwrap()
    );
    for encoded in [
      padded.clone(),
      unpadded.clone(),
      format!("  {padded}\n"),
      format!("{unpadded}\n"),
    ] {
      assert!(
        Key::decode(&encoded).unwrap() == expected,
        "{encoded:?}"
      );
    }

    // Anything but 32 bytes, or not base64url at all, is refused
    // with the expected shape spelled out and the input left out.
    let short = BASE64URL.encode(&[42u8; 16]);
    let long = BASE64URL.encode(&[42u8; 33]);
    let not_base64 = format!("*{}", &unpadded[1..]);
    for (encoded, detail) in [
      (short.as_str(), "got 16 bytes"),
      (short.trim_end_matches('='), "got 16 bytes"),
      (long.as_str(), "got 33 bytes"),
      (&unpadded[..41], "invalid"),
      (not_base64.as_str(), "invalid symbol"),
      ("", "got 0 bytes"),
    ] {
      let message =
        format!("{:#}", Key::decode(encoded).err().unwrap());
      assert!(
        message.starts_with("Expected a 32 byte key")
          && message.contains(detail),
        "{encoded:?}: {message}"
      );
      if !encoded.is_empty() {
        assert!(!message.contains(encoded), "{message}");
      }
    }
  }

  /// A key file is created once, complete and owner-only, and
  /// adopted ever after: a second creator gets the first key, a
  /// provided key that differs is refused, and the publish leaves
  /// nothing beside the file.
  #[tokio::test]
  async fn key_file_is_created_once_then_adopted() {
    let dir = std::env::temp_dir().join(format!(
      "cicada-key-file-test-{}",
      uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = &dir.join("Local.ec");

    // Key is not Clone (it zeroizes): the test keeps the encoding
    // and decodes it where it needs the key again.
    let first = Key::generate();
    let first_encoded = first.to_base64url();
    let first = || Key::decode(&first_encoded).unwrap();
    let created = read_or_create_key_file(path, first(), false, true)
      .await
      .unwrap();
    assert!(created.created);
    assert_eq!(created.key, first());
    assert_eq!(
      std::fs::read_to_string(path).unwrap(),
      created.encoded.as_str()
    );
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt as _;
      let mode =
        std::fs::metadata(path).unwrap().permissions().mode();
      assert_eq!(mode & 0o777, 0o600);
    }
    // Only the key file is left in the directory: the temporary
    // file was linked into place and removed.
    let entries: Vec<_> = std::fs::read_dir(&dir)
      .unwrap()
      .map(|entry| entry.unwrap().file_name())
      .collect();
    assert_eq!(entries, vec![std::ffi::OsString::from("Local.ec")]);

    // A second creator (another Core on the volume) adopts the
    // file's key and keeps the file as it is.
    let second = Key::generate();
    let adopted = read_or_create_key_file(path, second, false, true)
      .await
      .unwrap();
    assert!(!adopted.created);
    assert_eq!(adopted.key, first());
    assert_eq!(adopted.encoded, created.encoded);
    // The race arm: the file appearing after the read found none
    // is an AlreadyExists at the write, and no temporary file
    // stays behind either way.
    let err = mogh_secret_file::write_new_async(path, "whatever")
      .await
      .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    assert_eq!(
      std::fs::read_to_string(path).unwrap(),
      created.encoded.as_str(),
      "the existing file is never replaced"
    );

    // A provided key must be the file's key.
    let err =
      read_or_create_key_file(path, Key::generate(), true, true)
        .await
        .err()
        .expect("a differing provided key is refused");
    assert_eq!(err.status, StatusCode::BAD_REQUEST);
    assert!(
      format!("{:#}", err.error).contains("does not match"),
      "{:#}",
      err.error
    );
    let same = read_or_create_key_file(path, first(), true, true)
      .await
      .unwrap();
    assert!(!same.created);
    assert_eq!(same.key, first());

    // Without `adopt` (an admin's create) an existing file is a
    // 409, left as it is, while a new file is still created.
    let err =
      read_or_create_key_file(path, Key::generate(), false, false)
        .await
        .err()
        .expect("an existing file is refused without adopt");
    assert_eq!(err.status, StatusCode::CONFLICT);
    assert!(
      format!("{:#}", err.error).contains("already exists"),
      "{:#}",
      err.error
    );
    assert_eq!(
      std::fs::read_to_string(path).unwrap(),
      created.encoded.as_str()
    );
    let fresh = dir.join("fresh.ec");
    let fresh_file =
      read_or_create_key_file(&fresh, Key::generate(), false, false)
        .await
        .unwrap();
    assert!(fresh_file.created);
    std::fs::remove_file(&fresh).unwrap();

    // A path whose directories are not there yet (a relative path
    // with directories of its own): they are created with it.
    let nested = dir.join("nested").join("deeper").join("first.ec");
    let nested_file =
      read_or_create_key_file(&nested, Key::generate(), false, true)
        .await
        .unwrap();
    assert!(nested_file.created);
    assert_eq!(
      std::fs::read_to_string(&nested).unwrap(),
      nested_file.encoded.as_str()
    );

    // A file holding no key is refused as such.
    std::fs::write(path, "not a key").unwrap();
    let err =
      read_or_create_key_file(path, Key::generate(), false, true)
        .await
        .err()
        .expect("a file holding no key is refused");
    assert_eq!(err.status, StatusCode::BAD_REQUEST);
    assert!(
      format!("{:#}", err.error).contains("does not hold"),
      "{:#}",
      err.error
    );
    std::fs::remove_dir_all(&dir).unwrap();
  }
}
