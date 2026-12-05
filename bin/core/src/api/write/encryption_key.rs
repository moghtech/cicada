use std::{
  collections::HashSet,
  path::{Component, Path},
};

use axum::http::StatusCode;
use cicada_client::{
  api::write::*,
  entities::{
    capability::Capability,
    encryption_key::{
      EncryptionKeyEntity, EncryptionKeyId, EncryptionKeyKind,
      EncryptionKeyRecord,
    },
    provider::{ProviderId, ProviderKind, ProviderRecord},
  },
};
use mogh_encryption::{Key, Zeroizing};
use mogh_error::anyhow::{Context as _, anyhow};
use mogh_error::{AddStatusCode, AddStatusCodeError};
use mogh_resolver::Resolve;

use crate::{
  api::{
    read::redact_unread,
    requirement::key_update,
    write::{
      WriteArgs, ensure_host_path_allowed, in_request_order,
      provider_rules, restore_all_in_tx, same_id, trimmed,
    },
  },
  db::query::{
    self,
    encryption_key::{CreateEncryptionKeyQuery, KeyPick, KeyRestore},
  },
  encryption::{
    LoadedKey, MAX_PARTS, MIN_PARTS, adopt_existing_key,
    convert_encryption_key, convert_key_contents,
    encryption_key_entities, encryption_key_entity, encryption_keys,
    into_plain, is_not_initialized, new_verification, read_key_file,
    read_or_create_key_file, resolve_key_path,
    rotate_app_secrets_onto_key, seal_split_key,
    usable_encryption_key,
  },
  names::validate_plain_name,
  permission::{Access, delete_mode},
  providers::{ensure_bootstrap_key, resolve_key_credential},
};

/// The app key guards the app secrets (users' TOTP secrets, login
/// providers' client secrets: what a login reads), so choosing it,
/// unsetting it, archiving it or rotating app secrets off a key
/// takes an admin, like managing the login providers does.
/// So does anything deciding whether the login providers' client
/// secrets can be read (see [ensure_may_change_login_secret_key]).
pub(super) fn admin_for(
  client: &crate::auth::middleware::Client,
  action: &str,
) -> mogh_error::Result<()> {
  if client.is_admin_user() {
    Ok(())
  } else {
    Err(
      anyhow!(
        "Only an admin can {action}: the app key and the keys \
        its secrets load through guard the app secrets (users' TOTP \
        secrets, login providers' client secrets), like managing the \
        login providers does"
      )
      .status_code(StatusCode::FORBIDDEN),
    )
  }
}

/// `encryption_key:custody` on the key (403 otherwise), the kms
/// flag's gate: the flag opens the key to the users a policy grants
/// `encryption_key:wrap` on it through WrapKey / UnwrapKey, and
/// unsetting it (or unloading, archiving or purging the key) cuts
/// off every Core wrapped under it. Custody is the tier of the key
/// operations with that reach, like moving the key to another
/// provider.
pub(super) fn ensure_kms_custody(
  access: &Access,
  key: &EncryptionKeyId,
  action: &str,
) -> mogh_error::Result<()> {
  if access.allows(Capability::EncryptionKeyCustody, key) {
    Ok(())
  } else {
    Err(
      anyhow!(
        "Permission denied: to {action} needs 'encryption_key:custody' \
        on it. A flagged key serves the users granted it through \
        WrapKey / UnwrapKey, and unsetting the flag (or unloading, \
        archiving or deleting the key) cuts off every Core wrapped \
        under it"
      )
      .status_code(StatusCode::FORBIDDEN),
    )
  }
}

/// `encryption_key:update` on every key (403 otherwise, naming the
/// rule), the default flag's gate: the default key is the
/// instance's, not one key's. Every environment and filesystem
/// created without a key (and every inline provider credential)
/// lands under it, and its creator needs no `encryption_key:attach`
/// for it, so whoever moves the flag decides where every team's new
/// data rests. Like the kms flag at create (custody on every key),
/// a per-key grant is not enough, whether the flag is set at create,
/// set on another key, or taken off its holder.
pub(super) fn ensure_moves_default(
  access: &Access,
  action: &str,
) -> mogh_error::Result<()> {
  if access.everywhere(Capability::EncryptionKeyUpdate) {
    Ok(())
  } else {
    Err(
      anyhow!(
        "Permission denied: {action} needs 'encryption_key:update' on \
        every key. The default key is the instance's: every \
        environment and filesystem created without a key lands under \
        it, with no attach"
      )
      .status_code(StatusCode::FORBIDDEN),
    )
  }
}

/// Whether the client may move the keys picked without a request
/// naming one (the default key, the key of new app secrets): what
/// [ensure_moves_default] allows. A restore without it leaves a key
/// out whose return would move a pick
/// ([query::encryption_key::restore_encryption_key_guarded]).
fn may_move_key_picks(access: &Access) -> bool {
  access.everywhere(Capability::EncryptionKeyUpdate)
}

/// The 403 of a restore that would move a key pick without
/// `encryption_key:update` on every key ([may_move_key_picks]): why,
/// and what to do instead.
fn restore_moves_pick(
  name: &str,
  pick: KeyPick,
) -> mogh_error::Error {
  let (role, remedy) = match pick {
    KeyPick::Default => (
      "the default key: no key is flagged default, so the oldest \
      active key is, and this key is older. Every environment and \
      filesystem created without a key would land under it",
      "Flag a default key first (then the restore moves nothing), or \
      have someone holding that capability restore it",
    ),
    KeyPick::App => (
      "the key of new app secrets (TOTP enrollments): no key is the \
      app key, so the oldest active key loading by itself is, and \
      this key is older",
      "Have an admin choose the app key first (then the restore moves \
      nothing), or have someone holding that capability restore it",
    ),
  };
  anyhow!(
    "Permission denied: restoring encryption key '{name}' would make \
    it {role}. That needs 'encryption_key:update' on every key, as \
    flagging the default key does. {remedy}."
  )
  .status_code(StatusCode::FORBIDDEN)
}

/// `encryption_key:custody` on the key (403 otherwise): moving an
/// External key onto another provider. Every load of the key goes
/// through its provider, which is handed the key's location on the
/// KMS (a Cicada provider: the wrapped key blob), so whoever moves
/// it onto a provider they point at their own server could capture
/// the key. Admins hold it like every capability. Checked on the
/// early read, and again on the locked row
/// ([query::encryption_key::update_encryption_key_guarded]).
fn ensure_custody(
  access: &Access,
  key: &EncryptionKeyId,
) -> mogh_error::Result<()> {
  if access.allows(Capability::EncryptionKeyCustody, key) {
    return Ok(());
  }
  Err(
    anyhow!(
      "Permission denied: moving an External key to another key \
      provider needs 'encryption_key:custody' on it. Every load of \
      the key goes through its provider, which is handed the key's \
      location on the KMS (or its wrapped material), so the provider \
      decides who can capture the key"
    )
    .status_code(StatusCode::FORBIDDEN),
  )
}

/// `encryption_key:custody` on the Split key (403 otherwise):
/// splitting it across other parts. The parts decide who can load
/// the key, so whoever re-splits it onto keys they hold could
/// capture it. Admins hold it like every capability. Checked on the
/// early read, and again on the locked row
/// ([query::encryption_key::update_encryption_key_guarded]).
fn ensure_split_custody(
  access: &Access,
  key: &EncryptionKeyId,
) -> mogh_error::Result<()> {
  if access.allows(Capability::EncryptionKeyCustody, key) {
    return Ok(());
  }
  Err(
    anyhow!(
      "Permission denied: changing a Split key's parts needs \
      'encryption_key:custody' on it. The parts decide who can load \
      the key, so they decide who can capture it"
    )
    .status_code(StatusCode::FORBIDDEN),
  )
}

/// The shape of a Split key's `parts`: two to eight (400), all
/// distinct (400).
fn validate_part_list(
  parts: &[EncryptionKeyId],
) -> mogh_error::Result<()> {
  if !(MIN_PARTS..=MAX_PARTS).contains(&parts.len()) {
    return Err(
      anyhow!(
        "A Split key takes {MIN_PARTS} to {MAX_PARTS} parts, not {}",
        parts.len()
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  let mut seen = HashSet::new();
  for part in parts {
    let id = crate::db::sql::id_uuid(part)?;
    if !seen.insert(id) {
      return Err(
        anyhow!(
          "Part '{}' is named twice: a Split key's parts must be \
          distinct, or one key would hold two shares",
          part.0
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
  }
  Ok(())
}

/// Whether `parts` names exactly the key's current parts, in any
/// order: no change.
fn same_parts(
  parts: &[EncryptionKeyId],
  current: &[EncryptionKeyId],
) -> mogh_error::Result<bool> {
  let parts = crate::db::sql::ids_uuid(parts)?
    .into_iter()
    .collect::<HashSet<_>>();
  let current = crate::db::sql::ids_uuid(current)?
    .into_iter()
    .collect::<HashSet<_>>();
  Ok(parts == current)
}

/// The parts of a Split key being created or re-split, each loaded
/// (the shares are sealed under them), in the order given: every
/// part must exist (400 for an unknown id), be active (400) and load
/// (409 while it awaits initialization, 503 while it fails). Re-
/// splitting `split_key`, no part may be the key itself or load
/// through it (400: the key would load through itself); a new key
/// has nothing loading through it yet. The list's shape and the
/// attach rule are the caller's, checked before anything loads. The
/// records are vetted first, then the parts load concurrently (a
/// remote KMS round trip each, at most).
async fn vet_parts(
  parts: &[EncryptionKeyId],
  split_key: Option<&EncryptionKeyRecord>,
) -> mogh_error::Result<Vec<(EncryptionKeyId, LoadedKey)>> {
  let mut records = Vec::with_capacity(parts.len());
  for part in parts {
    let record = query::encryption_key::get_encryption_key(&part.0)
      .await
      .map_err(|e| {
        let status = match e.status {
          StatusCode::NOT_FOUND => StatusCode::BAD_REQUEST,
          status => status,
        };
        e.error
          .context(format!(
            "Part '{}' is not an encryption key",
            part.0
          ))
          .status_code(status)
      })?;
    if record.archived.is_some() {
      return Err(
        anyhow!(
          "Part '{}' is archived. Restore it before use.",
          record.name
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    if let Some(split_key) = split_key {
      let split_id = crate::db::sql::id_uuid(&split_key.id)?;
      if let Some(through) =
        query::encryption_key_part::key_chain_reaches_key(
          &record.id,
          &[split_id],
        )
        .await?
      {
        return Err(
          anyhow!(
            "Part '{}' loads through Split key '{through}', so it \
            can't be one of its parts: the key would load through \
            itself",
            record.name
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
    }
    records.push(record);
  }
  futures_util::future::try_join_all(records.into_iter().map(
    |record| async move {
      let key =
        usable_encryption_key(&record.id.0).await.map_err(|e| {
          e.error
            .context(format!(
              "Part '{}' must be loaded to seal its share",
              record.name
            ))
            .status_code(e.status)
        })?;
      Ok((record.id, key))
    },
  ))
  .await
}

/// Loads the keys that load through `key` (Split keys it is a part
/// of, External keys behind a provider it bootstraps, and so on up),
/// best effort and in the background: once `key` is initialized they
/// can load, and do so here rather than on their first use, so they
/// read as initialized right away. A failure only means the key
/// loads on first use (or awaits another part).
fn load_dependents(key: EncryptionKeyId) {
  tokio::spawn(async move {
    let dependents =
      match query::encryption_key_part::dependent_keys(&key).await {
        Ok(dependents) => dependents,
        Err(e) => {
          warn!(
            "Failed to list the keys loading through encryption key \
            '{}' | {:#}",
            key.0, e.error
          );
          return;
        }
      };
    for dependent in dependents {
      if let Err(e) =
        encryption_keys().get_or_insert(&dependent.id.0).await
      {
        debug!(
          "Encryption key '{}' did not load after '{}' was \
          initialized | {:#}",
          dependent.name, key.0, e.error
        );
      }
    }
  });
}

/// The key entities a write answers with, on the tier of the reads
/// ([redact_unread]): connection config without
/// `encryption_key:read` on the key.
fn written(
  access: &Access,
  mut keys: Vec<EncryptionKeyEntity>,
) -> Vec<EncryptionKeyEntity> {
  redact_unread(access, &mut keys);
  keys
}

/// [written] for one key.
fn written_one(
  access: &Access,
  mut key: EncryptionKeyEntity,
) -> EncryptionKeyEntity {
  redact_unread(access, std::slice::from_mut(&mut key));
  key
}

/// An admin's (403 for anyone else) when the key guards the auth
/// secrets (login providers' client secrets, trusted issuers'
/// reviewer credentials): the app key, a key one rests under, or a
/// key on either's load chain
/// ([query::encryption_key::login_secret_guard]). Unloading such a
/// key, moving what rests under it or changing how it loads decides
/// whether the stored login providers and issuers work, which is an
/// admin's like managing them. `verb` names the change ("rotate").
pub(super) async fn ensure_may_change_login_secret_key(
  client: &crate::auth::middleware::Client,
  key: &EncryptionKeyId,
  verb: &str,
) -> mogh_error::Result<()> {
  if client.is_admin_user() {
    return Ok(());
  }
  use query::encryption_key::LoginSecretGuard;
  let action =
    match query::encryption_key::login_secret_guard(key).await? {
      None => return Ok(()),
      Some(LoginSecretGuard::AppKey) => format!("{verb} the app key"),
      Some(LoginSecretGuard::HoldsSecrets) => format!(
        "{verb} a key holding login providers' client secrets or \
      trusted issuers' reviewer credentials"
      ),
      Some(LoginSecretGuard::LoadChain(of)) => format!(
        "{verb} a key the app secrets load through (on the load \
      chain of '{of}')"
      ),
    };
  admin_for(client, &action)
}

/// Moves every app secret resting under another key onto the app
/// key `key`, just made (or confirmed) the holder of the flag, and
/// drops the login provider and trusted issuer caches (their
/// secrets moved). A partial failure keeps the flag: the remainder
/// shows as the key's `unrotated_app_secrets`, and setting the flag
/// again moves it.
async fn move_app_secrets_onto(
  key: &EncryptionKeyRecord,
) -> mogh_error::Result<()> {
  let moved = rotate_app_secrets_onto_key(&key.id).await;
  crate::auth::login_provider::invalidate_cache();
  crate::auth::trusted_issuer::invalidate_cache();
  let moved = moved?;
  if moved > 0 {
    info!(
      "Moved {moved} app secret(s) onto the app key '{}'",
      key.name
    );
  }
  Ok(())
}

/// The active provider an External key is created on: exactly
/// External keys carry one (400 otherwise), and it must exist and
/// be active. Its kind decides which KMS the key lives in.
async fn external_key_provider(
  kind: EncryptionKeyKind,
  provider: Option<ProviderId>,
) -> mogh_error::Result<Option<ProviderRecord>> {
  if !kind.is_external() {
    if provider.is_some() {
      return Err(
        anyhow!("'provider' only applies to External kind keys")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }
    return Ok(None);
  }
  let id = provider
    .context(
      "External kind requires 'provider': the provider holding the KMS connection and credential the key lives on",
    )
    .status_code(StatusCode::BAD_REQUEST)?;
  provider_rules::active_provider(&id.0, "creating keys on it")
    .await
    .map(Some)
}

/// An admin's (403 for anyone else): a create adopting the key a
/// Vault location already holds. The create answers with the key's
/// material, which the location may hold for another key (on this
/// Core or another), so adopting it hands out a key that already
/// exists. A location holding nothing yet takes
/// `encryption_key:create` alone.
fn admin_for_adoption(
  admin: bool,
  kv_location: &str,
) -> mogh_error::Result<()> {
  if admin {
    return Ok(());
  }
  Err(
    anyhow!(
      "Only an admin can create a key on a Vault location that \
      already holds a key ('{kv_location}'): the create adopts that \
      key and returns its material. Pick another 'path' for a new key"
    )
    .status_code(StatusCode::FORBIDDEN),
  )
}

const PATH_REQUIRED_VAULT: &str = "Keys on a Vault provider require 'path' (KV v2 location: `mount/sub/path`, or `sub/path` under the provider's `kv_mount`)";
const KEY_ID_REQUIRED_OKMS: &str = "Keys on an OvhKms provider require 'key_id' (the service key id wrapping the master key)";
const KEY_ID_REQUIRED_CICADA: &str = "Keys on a Cicada provider require 'key_id': the remote encryption key (id or name) whose WrapKey wraps the master key. It must hold the kms flag there.";
const NO_PROVIDED_KEY_OKMS: &str = "OvhKms keys are generated inside the KMS and cannot use a pre-existing key. \
  Create the key fresh and migrate existing data with key rotation.";

/// Put an External key on its provider's KMS: generate it there
/// (OvhKms), store the generated / provided key (Barbican, or a
/// Vault location holding nothing yet, create-only), or adopt the
/// key an existing location already holds (refusing a provided key
/// that differs, and a Vault secret that holds no key). Adopting
/// takes an admin (`admin`, 403 otherwise, see
/// [admin_for_adoption]). Also proves the
/// provider's config and credential work before anything is
/// encrypted under the key. Returns the key to verify against
/// (adopted or KMS-generated keys replace the passed one), its
/// encoding, and the location kept in the row's `key` column.
#[allow(clippy::too_many_arguments)]
async fn create_external_key(
  provider: &ProviderRecord,
  name: &str,
  path: Option<String>,
  key_id: Option<&str>,
  provided: bool,
  key: Key,
  encoded_key: Zeroizing<String>,
  admin: bool,
) -> mogh_error::Result<(Key, Zeroizing<String>, String)> {
  use ProviderKind::*;
  // The request is vetted before the provider's credential (and
  // the bootstrap key wrapping it) is touched.
  let location = match provider.kind {
    Git => {
      return Err(
        anyhow!("Git providers serve no encryption keys")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }
    OvhKms => {
      if provided {
        return Err(
          anyhow!(NO_PROVIDED_KEY_OKMS)
            .status_code(StatusCode::BAD_REQUEST),
        );
      }
      key_id
        .context(KEY_ID_REQUIRED_OKMS)
        .status_code(StatusCode::BAD_REQUEST)?;
      None
    }
    Barbican => None,
    Cicada => {
      key_id
        .context(KEY_ID_REQUIRED_CICADA)
        .status_code(StatusCode::BAD_REQUEST)?;
      None
    }
    Vault => Some(path.context(PATH_REQUIRED_VAULT)),
  }
  .transpose()
  .status_code(StatusCode::BAD_REQUEST)?;
  // The location reaches the KV url: it must stay under its mount,
  // like the Path mode names of the secret mappings.
  if let Some(location) = &location
    && !crate::clients::vault::valid_path_mode_name(
      location.trim_matches('/'),
    )
  {
    return Err(
      anyhow!(
        "Invalid Vault 'path': it must not contain {}",
        crate::clients::vault::PATH_RULE
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  let credential = resolve_key_credential(provider).await?;
  let adopt = |what: &str, existing: &str, key: &Key| {
    adopt_existing_key(what, existing, provided.then_some(key))
  };
  Ok(match provider.kind {
    Git => {
      return Err(
        anyhow!("Git providers serve no encryption keys")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }
    OvhKms => {
      let okms = crate::clients::okms::Okms::from_provider(
        provider,
        key_id.map(String::from),
        credential,
      )
      .status_code(StatusCode::BAD_REQUEST)?;
      // Only the wrapped blob is stored on the row.
      let (kms_key, wrapped) = okms
        .generate_datakey(name)
        .await
        .context("Failed to generate data key with OVH KMS")?;
      let key = Key::from_slice(&kms_key)
        .context("OVH KMS returned invalid key length")?;
      let encoded_key = key.to_base64url();
      (key, encoded_key, wrapped)
    }
    Barbican => {
      let barbican =
        crate::clients::barbican::Barbican::from_provider(
          provider,
          crate::clients::provider_token(provider, credential)?,
        )
        .status_code(StatusCode::BAD_REQUEST)?;
      let secret_ref = barbican
        .store_secret(name, &encoded_key)
        .await
        .context("Failed to store key in Barbican")?;
      (key, encoded_key, secret_ref)
    }
    Cicada => {
      let kek = key_id.context("unreachable")?;
      let remote =
        crate::clients::cicada::RemoteCicada::for_provider(
          &provider.id.0,
          &provider.endpoint,
          provider.credential_id.as_deref(),
          crate::clients::provider_token(provider, credential)?,
        )
        .status_code(StatusCode::BAD_REQUEST)?;
      // What is wrapped is the base64url-encoded key text, so a
      // provided key round-trips exactly; only the wrapped blob is
      // stored on the row (as for OvhKms).
      let blob =
        remote.wrap_key(kek, encoded_key.as_bytes()).await.context(
          "Failed to wrap the key with the remote Cicada Core",
        )?;
      (key, encoded_key, blob)
    }
    Vault => {
      use crate::clients::vault::KeyLocation;
      let location = location.context("unreachable")?;
      let vault = crate::clients::vault::Vault::from_provider(
        provider,
        &location,
        crate::clients::provider_token(provider, credential)?,
      )
      .status_code(StatusCode::BAD_REQUEST)?;
      let kv_location = vault.kv_location();
      let read = async || {
        vault
          .fetch_key_location()
          .await
          .context("Failed to read Vault key location")
      };
      // Create-only, like a Disk key file: a key already at the
      // location is adopted, anything else there is never written
      // over, and of two creates racing for one location the
      // second adopts the first's key instead of replacing it (the
      // write is a KV v2 check-and-set).
      let found = match read().await? {
        KeyLocation::Empty => {
          if vault
            .store_key(&encoded_key)
            .await
            .context("Failed to store key in Vault")?
          {
            return Ok((key, encoded_key, kv_location));
          }
          // Refused: the location was taken since the read, or
          // holds a deleted / destroyed version.
          read().await?
        }
        found => found,
      };
      match found {
        KeyLocation::Key(existing) => {
          // Before the material (or a provided key's comparison
          // with it) goes anywhere.
          admin_for_adoption(admin, &kv_location)?;
          let (key, encoded_key) =
            adopt("The Vault secret at path", &existing, &key)?;
          (key, encoded_key, kv_location)
        }
        KeyLocation::Foreign => {
          return Err(
            anyhow!(
              "The Vault secret at '{kv_location}' has no 'key' \
              field, so it is not a Cicada key, and Cicada never \
              writes over an existing secret. Pick another 'path'"
            )
            .status_code(StatusCode::CONFLICT),
          );
        }
        KeyLocation::Empty => {
          return Err(
            anyhow!(
              "Vault refused to create the key secret at \
              '{kv_location}' and holds no readable secret there: \
              its current version may be deleted or destroyed. \
              Cicada never writes over an existing secret: \
              undelete it, or pick another 'path'"
            )
            .status_code(StatusCode::CONFLICT),
          );
        }
      }
    }
  })
}

impl Resolve<WriteArgs> for CreateEncryptionKey {
  #[instrument(
    "CreateEncryptionKey",
    skip_all,
    fields(
      operator = %client,
      encryption_key = super::span::text(&self.name),
      kind = ?self.kind,
      path = super::span::opt_text(&self.path),
      provider = super::span::opt_id(&self.provider),
      key_id = super::span::opt_text(&self.key_id),
      parts = super::span::ids(&self.parts),
      is_default = self.default,
      is_app = self.app,
      is_kms = self.kms,
      cipher = ?self.cipher,
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::EncryptionKeyCreate)?;
    if self.app {
      admin_for(client, "choose the app key")?;
    }
    // A flagged key serves other Cores from the start: custody on
    // every key, as the new key is in no scope yet. Otherwise the
    // flag is set on the key after creating it.
    if self.kms
      && !access.everywhere(Capability::EncryptionKeyCustody)
    {
      return Err(
        anyhow!(
          "Permission denied: creating a key with the kms flag needs \
          'encryption_key:custody' on every key. Create the key, then \
          flag it with 'encryption_key:custody' on it"
        )
        .status_code(StatusCode::FORBIDDEN),
      );
    }
    // The default flag is the instance's (see ensure_moves_default).
    if self.default {
      ensure_moves_default(
        &access,
        "creating a key with the default flag",
      )?;
    }

    self.name = validate_plain_name("encryption key", &self.name)?;

    // Parse or generate key
    let provided_key = trimmed(self.key.take());
    let cipher = self.cipher.unwrap_or_default();
    let mut key = match &provided_key {
      Some(key) => Key::decode(key)
        .context("Invalid 'key'")
        .status_code(StatusCode::BAD_REQUEST)?,
      None => Key::generate(),
    };
    let mut encoded_key = key.to_base64url();

    let mut path = trimmed(self.path.take());
    // A Disk key's path is its key file, read (and its key adopted,
    // returned below) or created: in the key directory for any
    // admin, anywhere on the Core host for an admin, see
    // [disk_key_path]. A Vault key's path is a KV location, not a
    // host path.
    if matches!(self.kind, EncryptionKeyKind::Disk) {
      path = Some(disk_key_path(client, &self.name, path, None)?);
    }
    let key_id = trimmed(self.key_id.take());
    // The key lives on its provider's KMS: the attach rule.
    if let Some(provider) = &self.provider {
      access.ensure(Capability::ProviderAttach, provider)?;
    }
    let provider =
      external_key_provider(self.kind, self.provider.take()).await?;
    if key_id.is_some()
      && !matches!(
        provider.as_ref().map(|provider| provider.kind),
        Some(ProviderKind::OvhKms | ProviderKind::Cicada)
      )
    {
      return Err(
        anyhow!(
          "'key_id' only applies to External keys on an 'OvhKms' or 'Cicada' kind provider"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }

    // `path` names the key file (Disk) or the location on a KMS
    // that has one (Vault); anywhere
    // else it would be silently dropped, which a client (Terraform
    // keeps it in state, replacing the key on a later edit) cannot
    // tell from it being honoured.
    let path_applies = match self.kind {
      EncryptionKeyKind::Disk => true,
      EncryptionKeyKind::External => matches!(
        provider.as_ref().map(|provider| provider.kind),
        Some(ProviderKind::Vault)
      ),
      EncryptionKeyKind::Memory
      | EncryptionKeyKind::Database
      | EncryptionKeyKind::Split => false,
    };
    if path.is_some() && !path_applies {
      return Err(
        anyhow!(
          "'path' only applies to Disk keys and External keys on a Vault provider"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }

    // A Split key's parts, each attached (the attach rule: its share
    // rests under the part) and loaded before anything is written:
    // the shares are sealed under them.
    let parts = std::mem::take(&mut self.parts);
    let split_parts = if self.kind.is_split() {
      validate_part_list(&parts)?;
      for part in &parts {
        access.ensure(Capability::EncryptionKeyAttach, part)?;
      }
      Some(vet_parts(&parts, None).await?)
    } else if !parts.is_empty() {
      return Err(
        anyhow!("'parts' only applies to Split kind keys")
          .status_code(StatusCode::BAD_REQUEST),
      );
    } else {
      None
    };

    // Two concurrent creates naming the same file must not both
    // pass the uniqueness check in the Disk arm (an admin adopts
    // an existing file, so the second would alias the first's
    // key): the check, the file create / adopt and the row insert
    // run one at a time, the guard held through the insert below.
    // In-process is enough — a key file is this host's, and this
    // Core is the one writing it.
    let _key_file_guard = match self.kind {
      EncryptionKeyKind::Disk => Some(key_file_lock().lock().await),
      _ => None,
    };
    // Fix the stored data
    let mut shares = Vec::new();
    match self.kind {
      EncryptionKeyKind::Memory => {}

      // Nothing on the row: the shares rest under the parts.
      EncryptionKeyKind::Split => {
        let parts = split_parts.as_deref().context("unreachable")?;
        shares = seal_split_key(&key, parts)?;
      }

      EncryptionKeyKind::Database => {
        self.key = Some(encoded_key.to_string());
      }

      EncryptionKeyKind::External => {
        let provider = provider.as_ref().context("unreachable")?;
        let location;
        (key, encoded_key, location) = create_external_key(
          provider,
          &self.name,
          path.take(),
          key_id.as_deref(),
          provided_key.is_some(),
          key,
          encoded_key,
          client.is_admin_user(),
        )
        .await?;
        self.key = Some(location);
      }

      EncryptionKeyKind::Disk => {
        let path = path.as_deref().context("unreachable")?;
        ensure_key_file_unused(path, None).await?;
        // An existing key file is the source of truth, adopted by an
        // admin only: this response returns its key.
        let key_file = read_or_create_key_file(
          &resolve_key_path(path),
          key,
          provided_key.is_some(),
          client.is_admin_user(),
        )
        .await?;
        (key, encoded_key) = (key_file.key, key_file.encoded);
      }
    }
    let (
      verification,
      mogh_encryption::EncryptedData {
        data: verification_encrypted,
        nonce: verification_nonce,
      },
    ) = new_verification(&key, cipher)?;
    let mut encryption_key =
      query::encryption_key::create_encryption_key_with_shares(
        CreateEncryptionKeyQuery {
          name: self.name,
          kind: self.kind,
          cipher,
          key: self.key,
          path,
          provider: provider
            .as_ref()
            .map(|p| crate::db::sql::id_uuid(&p.id))
            .transpose()?,
          key_id,
          verification,
          verification_encrypted,
          verification_nonce,
          default: self.default,
          app: self.app,
          kms: self.kms,
        },
        &shares,
      )
      .await?;
    // Insert the key into the in memory map for immediate usage.
    encryption_keys().insert(&encryption_key.id.0, key, cipher)?;
    // Created as the app key: every app secret moves onto it. A
    // failed move is only logged: the response is the one chance to
    // back up the key's material (a Memory key's only copy), and
    // the key is created (and holds the flag) either way. The
    // remainder shows as its `unrotated_app_secrets`; setting the
    // app flag again moves it.
    if encryption_key.app
      && let Err(e) = move_app_secrets_onto(&encryption_key).await
    {
      warn!(
        "Created app key '{}', but not every app secret moved onto \
        it | {:#}",
        encryption_key.name, e.error
      );
    }
    // This response includes the encoded key, if in memory key then
    // this is only time it is made available to user. Never a Split
    // key's: no one is to hold it whole (a key provided at create is
    // the client's own already).
    encryption_key.key = if encryption_key.kind.is_split() {
      None
    } else {
      Some(into_plain(encoded_key))
    };
    Ok(encryption_key)
  }
}

/// A Disk key's `path` as stored, from the request. An absolute
/// path names any file on the Core host: an admin's
/// ([ensure_host_path_allowed]; `current` is the stored path on an
/// update, which anyone may send again). A relative path names a
/// file inside the config's `key_directory`, where it stays
/// ([ensure_relative_key_path]), so anyone creating or updating the
/// key may set one. None names the file after the key
/// ([disk_key_path_for]).
fn disk_key_path(
  client: &crate::auth::middleware::Client,
  name: &str,
  path: Option<String>,
  current: Option<&str>,
) -> mogh_error::Result<String> {
  let Some(path) = path else {
    return disk_key_path_for(name);
  };
  if Path::new(&path).is_absolute() {
    ensure_host_path_allowed(client, "path", Some(&path), current)?;
  } else {
    ensure_relative_key_path(&path)?;
  }
  Ok(path)
}

/// The key file of a Disk key created without a `path`: `<name>.ec`
/// in the key directory, which takes a name that is a single path
/// component (400 otherwise: pass a `path`).
fn disk_key_path_for(name: &str) -> mogh_error::Result<String> {
  if name == "." || name == ".." || name.contains(['/', '\0']) {
    return Err(
      anyhow!(
        "A Disk key without 'path' names its key file after the key, \
        '<name>.ec' in the key directory, so the name must be a \
        single path component: not '.' or '..', and without '/' or \
        NUL characters. Pass a 'path' for a key named {name:?}"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(format!("{name}.ec"))
}

/// A relative `path` stays inside the key directory: no `..`
/// component, and no NUL (400).
fn ensure_relative_key_path(path: &str) -> mogh_error::Result<()> {
  if path.contains('\0')
    || Path::new(path)
      .components()
      .any(|component| matches!(component, Component::ParentDir))
  {
    return Err(
      anyhow!(
        "A relative 'path' names a key file inside the key directory, \
        so it cannot hold '..' or NUL: {path:?}. An absolute path \
        names any file on the Core host, which takes an admin"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// No two Disk keys share a key file, archived ones included: a key
/// named after an archived one would otherwise adopt its file, and
/// be that key under a new name. 409 naming the key whose stored
/// path points at the same file as `path`, `except` the key being
/// updated, which may send its own path again, however spelled.
async fn ensure_key_file_unused(
  path: &str,
  except: Option<&EncryptionKeyId>,
) -> mogh_error::Result<()> {
  let file = resolve_key_path(path);
  for key in
    query::encryption_key::list_disk_encryption_keys().await?
  {
    if except.is_some_and(|id| id.0 == key.id.0) {
      continue;
    }
    let Some(stored) = key.path.as_deref() else {
      continue;
    };
    if resolve_key_path(stored) == file {
      let archived = if key.archived.is_some() {
        ", archived"
      } else {
        ""
      };
      return Err(
        anyhow!(
          "The key file {} belongs to the encryption key \
          '{}'{archived}: no two keys share a key file. Restore that \
          key instead, or pass another 'path'",
          file.display(),
          key.name
        )
        .status_code(StatusCode::CONFLICT),
      );
    }
  }
  Ok(())
}

/// Serializes the Disk sections of the key create and the path
/// update: the file-uniqueness check ([ensure_key_file_unused])
/// with the write depending on it, which a pool read alone cannot
/// (two concurrent writes both pass it, and two active keys end on
/// one file). In-process: a key file is this host's.
fn key_file_lock() -> &'static tokio::sync::Mutex<()> {
  static LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());
  &LOCK
}

/// Whether the Disk key file at `path` holds the key's material.
/// It must parse, and the record's verification blob must decrypt
/// with it. The check [CreateEncryptionKey] runs against an
/// existing key file, reused when a key is pointed at another one.
async fn verify_key_file(
  path: &Path,
  encryption_key: &EncryptionKeyRecord,
) -> mogh_error::Result<()> {
  let key = read_key_file(path)
    .await
    .status_code(StatusCode::BAD_REQUEST)?;
  crate::encryption::verify_master_key(
    &encryption_key.verification,
    encryption_key.verification_encrypted.clone(),
    encryption_key.verification_nonce.clone(),
    &key,
  )
  .context(
    "Key file at path does not hold this encryption key's material",
  )
  .status_code(StatusCode::BAD_REQUEST)?;
  Ok(())
}

//

impl Resolve<WriteArgs> for UpdateEncryptionKey {
  #[instrument(
    "UpdateEncryptionKey",
    skip_all,
    fields(
      operator = %client,
      encryption_key = super::span::id(&self.id),
      name = super::span::opt_text(&self.name),
      path = super::span::opt_text(&self.path),
      provider = super::span::opt_id(&self.provider),
      parts = self.parts.as_deref().map(super::span::ids),
      is_default = self.default,
      is_app = self.app,
      is_kms = self.kms,
      cipher = ?self.cipher,
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    // A rename takes `encryption_key:rename`, a move to another
    // provider or new parts `encryption_key:custody` (checked below),
    // the other settings `encryption_key:update`: the request opens
    // with one (see key_update) and takes each part it sets.
    let access = Access::of(client).await?;
    access.ensure_any(&key_update(&self), &self.id)?;
    if self.path.is_some()
      || self.default.is_some()
      || self.app.is_some()
      || self.kms.is_some()
      || self.cipher.is_some()
    {
      access.ensure(Capability::EncryptionKeyUpdate, &self.id)?;
    }
    self.name = self
      .name
      .map(|name| validate_plain_name("encryption key", &name))
      .transpose()?;
    let encryption_key =
      query::encryption_key::get_encryption_key(&self.id.0).await?;
    let renamed = self
      .name
      .as_ref()
      .is_some_and(|name| *name != encryption_key.name);
    // Another Core may address the key by its name (WrapKey /
    // UnwrapKey): a rename takes `encryption_key:rename`.
    if renamed {
      access.ensure(Capability::EncryptionKeyRename, &self.id)?;
    }
    // `true` always takes an admin (it moves the app secrets,
    // also as a re-run on the current holder), `false` only on the
    // holder: on any other key it changes nothing. For anyone else
    // `false` is dropped, not passed on: the holder check reads
    // before the write, and the write clears the flag
    // unconditionally, so an admin choosing this key in
    // between would otherwise be undone by someone else.
    match self.app {
      Some(true) => admin_for(client, "choose the app key")?,
      Some(false) if encryption_key.app => {
        admin_for(client, "unset the app key")?
      }
      Some(false) if !client.is_admin_user() => self.app = None,
      _ => {}
    }
    // The kms flag follows the same pattern with custody: `true`
    // always takes `encryption_key:custody` on the key (it opens
    // the key to the users granted it through WrapKey / UnwrapKey),
    // `false` only when the key holds the flag (unsetting cuts off
    // the Cores wrapped under it); for anyone else `false` is
    // dropped, not passed on. No archived check either way: the
    // flag survives the archive, and wrap / unwrap refuse an
    // archived key themselves.
    match self.kms {
      Some(true) => ensure_kms_custody(
        &access,
        &self.id,
        "flag a key for the WrapKey / UnwrapKey api",
      )?,
      Some(false) if encryption_key.kms => ensure_kms_custody(
        &access,
        &self.id,
        "unset a key's WrapKey / UnwrapKey flag",
      )?,
      Some(false)
        if !access
          .allows(Capability::EncryptionKeyCustody, &self.id) =>
      {
        self.kms = None
      }
      _ => {}
    }
    // The default flag moves (`true` on another key, `false` on its
    // holder) with `encryption_key:update` on every key (see
    // ensure_moves_default). `true` re-sent on the holder (Terraform
    // re-sends every field) and `false` on any other key change
    // nothing: for anyone else they are dropped, not passed on, as
    // the holder check reads before the write, and the write would
    // undo a move made in between.
    let moves_default = match self.default {
      Some(true) => !encryption_key.default,
      Some(false) => encryption_key.default,
      None => false,
    };
    if moves_default {
      ensure_moves_default(
        &access,
        if self.default == Some(true) {
          "making a key the default"
        } else {
          "unsetting the default key"
        },
      )?;
    } else if !access.everywhere(Capability::EncryptionKeyUpdate) {
      self.default = None;
    }
    if self.default == Some(true) && encryption_key.archived.is_some()
    {
      return Err(
        anyhow!("An archived key cannot be made the default")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }
    if self.app == Some(true) && encryption_key.archived.is_some() {
      return Err(
        anyhow!("An archived key cannot be made the app key")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }
    self.path = trimmed(self.path);
    let mut _key_file_guard = None;
    if let Some(path) = self.path.take() {
      if !matches!(encryption_key.kind, EncryptionKeyKind::Disk) {
        return Err(
          anyhow!("'path' can only be updated on 'Disk' kind keys")
            .status_code(StatusCode::BAD_REQUEST),
        );
      }
      // Before the file is read (see CreateEncryptionKey): a new
      // absolute path is an admin's, a relative one stays in
      // the key directory.
      let path = disk_key_path(
        client,
        &encryption_key.name,
        Some(path),
        encryption_key.path.as_deref(),
      )?;
      // Held through the write below: see [key_file_lock].
      _key_file_guard = Some(key_file_lock().lock().await);
      ensure_key_file_unused(&path, Some(&encryption_key.id)).await?;
      // The loaded key keeps serving from memory, so a typo here
      // would only surface at the next restart (or
      // UninitializeEncryptionKey), as a key that no longer
      // loads and data that reads as uninitialized. Verify the
      // new file the way create verifies an existing one.
      verify_key_file(&resolve_key_path(&path), &encryption_key)
        .await?;
      self.path = Some(path);
    }
    if let Some(target) = &self.provider {
      let current = encryption_key
        .provider
        .as_ref()
        .filter(|_| encryption_key.kind.is_external())
        .context(
          "'provider' can only be updated on External kind keys",
        )
        .status_code(StatusCode::BAD_REQUEST)?;
      // The stored location (`key`, `key_id`) only means something
      // on the same kind of KMS, so a key moves between providers
      // of its current provider's kind (the current one may be
      // archived along with an archived key: only its kind is
      // needed here). Re-sending the current provider is a no-op.
      let (current, target) = if target.0 == current.0 {
        (None, None)
      } else {
        // Where the key loads from decides who is handed its
        // location (or wrapped material) on every load, and whether
        // what rests under it can be read after the next one:
        // custody, checked again on the locked row below, and an
        // admin's for a key guarding the login providers' client
        // secrets. The new provider is attached.
        ensure_custody(&access, &encryption_key.id)?;
        ensure_may_change_login_secret_key(
          client,
          &encryption_key.id,
          "move",
        )
        .await?;
        access.ensure(Capability::ProviderAttach, target)?;
        tokio::try_join!(
          query::provider::get_provider(&current.0),
          provider_rules::active_provider::<ProviderRecord>(
            &target.0,
            "moving keys onto it",
          )
        )
        .map(|(current, target)| (Some(current), Some(target)))?
      };
      if let (Some(current), Some(target)) = (current, target) {
        if target.kind != current.kind {
          return Err(
            anyhow!(
              "Provider '{}' has kind '{}'; the key lives on the '{}' kind provider '{}' and can only move to another '{}' provider",
              target.name,
              target.kind,
              current.kind,
              current.name,
              current.kind
            )
            .status_code(StatusCode::BAD_REQUEST),
          );
        }
        // The stored location (`key` / `key_id`) must actually
        // load through the target. The loaded key keeps serving
        // from memory, so a wrong store here would only surface
        // at the next restart (or UninitializeEncryptionKey), as
        // 503s on everything under the key. Verify the move the
        // way a `path` move verifies the new file above.
        let mut probe = encryption_key.clone();
        probe.provider = Some(target.id.clone());
        if let Err(e) =
          crate::encryption::verify_key_loads(&probe).await
        {
          let status = crate::encryption::load_error_status(&e);
          return Err(
            e.error
              .context(format!(
                "The key does not load through provider '{}', so \
                the move is refused: the stored location stays on \
                provider '{}'",
                target.name, current.name
              ))
              .status_code(status),
          );
        }
      }
    }
    // A Split key split across other parts: every part gets a fresh
    // share of the same master key, sealed here (the key and every
    // new part loaded) and swapped in by the update below, on the
    // locked row. The same parts in any order are no change, and need
    // nothing.
    let mut shares = None;
    if let Some(parts) = &self.parts {
      if !encryption_key.kind.is_split() {
        return Err(
          anyhow!("'parts' can only be updated on Split kind keys")
            .status_code(StatusCode::BAD_REQUEST),
        );
      }
      validate_part_list(parts)?;
      if !same_parts(parts, &encryption_key.parts)? {
        // The parts decide who can load the key: custody, checked
        // again on the locked row below, and an admin's for a key the
        // app secrets load through. Each added part is attached.
        ensure_split_custody(&access, &encryption_key.id)?;
        ensure_may_change_login_secret_key(
          client,
          &encryption_key.id,
          "change the parts of",
        )
        .await?;
        if encryption_key.archived.is_some() {
          return Err(
            anyhow!(
              "Encryption key '{}' is archived. Restore it before \
              changing its parts.",
              encryption_key.name
            )
            .status_code(StatusCode::BAD_REQUEST),
          );
        }
        let current =
          crate::db::sql::ids_uuid(&encryption_key.parts)?
            .into_iter()
            .collect::<HashSet<_>>();
        for part in parts {
          if !current.contains(&crate::db::sql::id_uuid(part)?) {
            access.ensure(Capability::EncryptionKeyAttach, part)?;
          }
        }
        let master = usable_encryption_key(&encryption_key.id.0)
          .await
          .map_err(|e| {
            if is_not_initialized(&e) {
              e.error
                .context(format!(
                  "Split key '{}' awaits initialization: initialize \
                    its parts first, then change them",
                  encryption_key.name
                ))
                .status_code(StatusCode::CONFLICT)
            } else {
              e
            }
          })?;
        let parts = vet_parts(parts, Some(&encryption_key)).await?;
        shares = Some(seal_split_key(&master.key, &parts)?);
      }
    }
    // A cipher re-encrypts everything under the key when it changes
    // the key's cipher, or when it is the key's own sent again while
    // a re-encryption is unfinished (which finishes it). Otherwise it
    // is a no-op, never a scan of the key's data: a client may send
    // the key's cipher with every update (Terraform does).
    if let Some(cipher) = self.cipher
      && cipher == encryption_key.cipher
      && !query::conversion::conversion_pending(&encryption_key.id)
        .await?
    {
      self.cipher = None;
    }
    // The app key must be usable before it holds the flag: new
    // app secrets are sealed under it right away, and the existing
    // ones move onto it. So must a key being re-encrypted: the
    // cipher is only saved along with re-encrypting everything under
    // the key with it.
    let make_app = self.app == Some(true);
    let cipher = self.cipher;
    if (make_app || cipher.is_some())
      && let Err(e) =
        usable_encryption_key(&encryption_key.id.0).await
    {
      return Err(if is_not_initialized(&e) {
        let then = if make_app {
          "make it the app key"
        } else {
          "change its cipher"
        };
        e.error
          .context(format!(
            "Encryption key '{}' awaits initialization: initialize it \
            first, then {then}",
            encryption_key.name
          ))
          .status_code(StatusCode::CONFLICT)
      } else {
        e
      });
    }
    // The record carries the key material of Database kind keys:
    // only the create response (the one chance to back it up)
    // returns it, updates answer with the entity like reads do.
    // Decisive for a move: the provider the locked row holds. A
    // client without custody re-sending the provider the early read
    // showed, after a custodian moved the key since, would move it
    // back.
    let id = encryption_key.id.clone();
    let key = query::encryption_key::update_encryption_key_guarded(
      self,
      || ensure_custody(&access, &id),
      shares.as_deref(),
      || ensure_split_custody(&access, &id),
    )
    .await?;
    // A loaded key follows the change at once: new data under it
    // uses the new cipher, existing data decrypts by its marker
    // until the conversion below re-encrypts it.
    if let Some(cipher) = cipher {
      encryption_keys().set_cipher(&key.id.0, cipher);
    }
    // The flag is committed first, so app secrets written from here
    // on land on the key; then the existing ones move onto it.
    if make_app {
      move_app_secrets_onto(&key).await?;
    }
    // After the app secrets moved: they are re-encrypted along.
    let Some(cipher) = cipher else {
      return encryption_key_entity(key)
        .await
        .map(|key| written_one(&access, key));
    };
    let converted = convert_key_contents(&key.id, cipher).await?;
    if converted > 0 {
      info!(
        "Re-encrypted {converted} item(s) under encryption key '{}' \
        with {cipher}",
        key.name
      );
    }
    // The run ended the key's pending conversion: answer with the
    // row as it left it.
    let key =
      query::encryption_key::get_encryption_key(&key.id.0).await?;
    encryption_key_entity(key)
      .await
      .map(|key| written_one(&access, key))
  }
}

//

impl Resolve<WriteArgs> for InitializeEncryptionKey {
  #[instrument(
    "InitializeEncryptionKey",
    skip_all,
    fields(
      operator = %client,
      encryption_key = super::span::id(&self.id),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    Access::of(client)
      .await?
      .ensure(Capability::EncryptionKeyInitialize, &self.id)?;

    let encryption_key =
      query::encryption_key::get_encryption_key(&self.id.0).await?;

    if encryption_key.archived.is_some() {
      return Err(
        anyhow!("Encryption key is archived. Restore it before use.")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }

    // For External keys this is a manual override: the backed
    // up key from the create response can be submitted when the
    // KMS is unreachable or gone.
    if !encryption_key.kind.tracks_initialization() {
      return Err(
        anyhow!("Key kind does not support initialization")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }

    // Get the decoded master key
    let key = Key::decode(&self.key)
      .context("Invalid 'key'")
      .status_code(StatusCode::BAD_REQUEST)?;

    // Test verification decrypt
    crate::encryption::verify_master_key(
      &encryption_key.verification,
      encryption_key.verification_encrypted,
      encryption_key.verification_nonce,
      &key,
    )
    .status_code(StatusCode::BAD_REQUEST)?;

    // After verified, insert the key for active use.
    encryption_keys().insert(
      &encryption_key.id.0,
      key,
      encryption_key.cipher,
    )?;

    info!(
      "Encryption key '{}' (kind: {}) has been initialized",
      encryption_key.name, encryption_key.kind
    );

    // The keys loading through this one can load now.
    load_dependents(encryption_key.id);

    // Login providers and trusted issuers whose secret rests under
    // the key were unusable while it awaited initialization.
    crate::auth::login_provider::invalidate_cache();
    crate::auth::trusted_issuer::invalidate_cache();

    Ok(InitializeEncryptionKeyResponse {})
  }
}

//

impl Resolve<WriteArgs> for UninitializeEncryptionKey {
  #[instrument(
    "UninitializeEncryptionKey",
    skip_all,
    fields(
      operator = %client,
      encryption_key = super::span::id(&self.id),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.ensure(Capability::EncryptionKeyUninitialize, &self.id)?;
    // An id naming no key is a 404 (a malformed one a 400), like
    // every other write about one key, before the key map is told
    // to drop it: the map counts each key it drops, and the ids a
    // client names are not to pile up in it.
    let encryption_key =
      query::encryption_key::get_encryption_key(&self.id.0).await?;
    // Unloading the app key takes every app secret with it (TOTP
    // logins, stored login providers), for everyone: an
    // admin's, like the app key's other gates. So is unloading a
    // key a login provider's client secret still rests under, or
    // one on either's load chain: those providers are handed out
    // disabled until it loads again.
    ensure_may_change_login_secret_key(
      client,
      &self.id,
      "uninitialize",
    )
    .await?;
    // Unloading a key holding the kms flag takes custody of it: the
    // Cores wrapped under it cannot load their keys until it loads
    // again (a Memory key only once initialized).
    if encryption_key.kms
      && !access.allows(Capability::EncryptionKeyCustody, &self.id)
    {
      ensure_kms_custody(
        &access,
        &self.id,
        "uninitialize a key holding the kms flag",
      )?;
    }
    // The keys loading through this one (Split keys it is a part of,
    // External keys behind a provider it bootstraps, and so on up)
    // are unloaded with it: none of them may outlive the key it loads
    // through, or unloading a part would not seal its Split key. So a
    // key holding the kms flag among them takes custody of it, as
    // unloading it directly does. (The app key among them already
    // took an admin above: this key is on its load chain.)
    let dependents =
      query::encryption_key_part::dependent_keys(&self.id).await?;
    for dependent in
      dependents.iter().filter(|dependent| dependent.kms)
    {
      // Named only to a client listing it.
      let flagged = if access
        .allows(Capability::EncryptionKeyList, &dependent.id)
      {
        format!("the kms flagged key '{}'", dependent.name)
      } else {
        String::from("a kms flagged key")
      };
      ensure_kms_custody(
        &access,
        &dependent.id,
        &format!("uninitialize a key {flagged} loads through"),
      )?;
    }
    let removed = encryption_keys().remove(&self.id.0);
    // Every dependent is unloaded; the answer names those the client
    // lists.
    let dependents = dependents
      .into_iter()
      .filter(|dependent| encryption_keys().remove(&dependent.id.0))
      .map(|dependent| dependent.id)
      .filter(|id| access.allows(Capability::EncryptionKeyList, id))
      .collect::<Vec<_>>();
    // Login providers and trusted issuers whose secret rests under
    // the key are unusable from here on (until it loads again).
    crate::auth::login_provider::invalidate_cache();
    crate::auth::trusted_issuer::invalidate_cache();
    Ok(UninitializeEncryptionKeyResponse {
      removed,
      dependents,
    })
  }
}

//

/// Moves everything under `from` onto `to`: every envelope is
/// rewrapped ([crate::encryption::rotate_key_contents_checked]),
/// then the rows only referencing `from` are re-pointed. Rotating
/// off the app key, off a key holding a login provider's client
/// secret, or off a key on either's load chain takes an admin
/// (checked again at the write for the app secrets); the app flag
/// then moves to `to` before any row does, so the app secrets keep
/// following the app key. The default flag stays on `from`.
impl Resolve<WriteArgs> for RotateEncryptionKey {
  #[instrument(
    "RotateEncryptionKey",
    skip_all,
    fields(
      operator = %client,
      from = super::span::id(&self.from),
      to = super::span::id(&self.to),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.ensure(Capability::EncryptionKeyRotate, &self.from)?;
    // Everything under `from` moves onto `to`: the attach rule.
    access.ensure(Capability::EncryptionKeyAttach, &self.to)?;
    if same_id(&self.from, &self.to) {
      return Err(
        anyhow!("Cannot rotate a key onto itself")
          .status_code(StatusCode::BAD_REQUEST),
      );
    }
    // Moving the app key (and so the app flag), a login provider's
    // client secret, or the credential of a provider the app
    // secrets load through is an admin's: a fast 403 before
    // anything moves. Read outside any lock, so the rotation checks
    // again at the write: anyone else's never moves a client
    // secret, nor a TOTP secret off what became the app key
    // meanwhile ([crate::encryption::rotate_key_contents_checked]).
    let from_key =
      query::encryption_key::get_encryption_key(&self.from.0).await?;
    ensure_may_change_login_secret_key(client, &self.from, "rotate")
      .await?;
    // The share of every Split key `from` is a part of moves onto
    // `to`, which then is its part: the parts decide who can load the
    // key, so the move takes custody of each, as a change of its
    // parts does. A fast 403 before anything moves, checked again for
    // each share at the write.
    for split_key in
      query::encryption_key_part::split_keys_using(&self.from).await?
    {
      ensure_split_custody(&access, &split_key.id)?;
    }
    let admin = client.is_admin_user();
    // Nothing may move onto an archived key (its archive needs it
    // unused), and the key map cannot tell: a key archived on
    // another Core instance, or while a load of it was in flight,
    // stays loaded here. The re-point checks again under a lock.
    let to_key =
      query::encryption_key::get_encryption_key(&self.to.0).await?;
    if to_key.archived.is_some() {
      return Err(
        anyhow!(
          "Encryption key '{}' is archived. Restore it before \
          rotating onto it.",
          to_key.name
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    // Both keys must be usable before touching any rows.
    usable_encryption_key(&self.from.0).await?;
    usable_encryption_key(&self.to.0).await?;

    // Inline credentials of providers bootstrapped by `from`
    // move onto `to`, which must not load through any of them (the
    // move would close a loop); check before any rows move, since
    // the rotation continues past a refused row.
    let dependent_providers =
      query::provider::list_providers_by_encryption_key(&self.from)
        .await?;
    if !dependent_providers.is_empty() {
      let provider_ids = dependent_providers
        .iter()
        .map(|provider| provider.id.clone())
        .collect::<Vec<_>>();
      // Keeping the status: the refusal is a 400.
      ensure_bootstrap_key(&to_key, &provider_ids).await.map_err(
        |e| {
          e.error
            .context(format!(
              "Key '{}' bootstraps the credentials of {} provider(s)",
              self.from.0,
              dependent_providers.len()
            ))
            .status_code(e.status)
        },
      )?;
    }

    // The shares of the Split keys `from` is a part of move onto `to`,
    // which then is their part: `to` must be none of their other
    // parts (it would hold two shares of one key) and must not load
    // through one of them (a loop). Checked before any rows move, as
    // above.
    if let Some(conflict) =
      query::encryption_key_part::share_move_conflict(
        &self.from, &self.to,
      )
      .await?
    {
      use query::encryption_key_part::ShareMoveConflict;
      return Err(
        match conflict {
          ShareMoveConflict::SharedPart(split_key) => anyhow!(
            "Key '{}' is already a part of Split key '{split_key}', \
            which '{}' is a part of too: moving its share onto '{}' \
            would leave one key holding two of its shares",
            to_key.name,
            from_key.name,
            to_key.name
          ),
          ShareMoveConflict::Loop(split_key) => anyhow!(
            "Key '{}' loads through Split key '{split_key}', which \
            '{}' is a part of: its share would rest under a key \
            loading through it",
            to_key.name,
            from_key.name
          ),
        }
        .status_code(StatusCode::BAD_REQUEST),
      );
    }

    // Every app secret follows the app key: rotating off it moves
    // the flag onto `to` before any row moves, so app secrets
    // written during the rotation already land there. The default
    // flag stays on `from`. Only an admin's rotation moves it
    // (anyone else's passed the check above only while `from` was
    // not the app key); decided at the write, not by the read
    // above, so a key made the app key since takes its flag along.
    if admin
      && query::encryption_key::move_app_flag(&self.from, &self.to)
        .await?
    {
      info!(
        "The app key moved from '{}' to '{}' with its rotation",
        self.from.0, self.to.0
      );
    }

    // Under the sync locks of the providers sourcing filesystems on
    // the old key, until the re-point below: a sync writes its files
    // under the keys it read when it started, so one running
    // alongside would put the files it writes afterwards back on
    // `from` (and create new ones there). The rotation waits for a
    // sync in flight and then moves what it wrote; a later sync
    // reads the new keys.
    let _syncs = crate::filesystem_providers::key_sync_guard(
      std::slice::from_ref(&self.from),
    )
    .await?;

    // Envelope-rotate every row holding data under the old key
    // (the domain driver continues past per-row failures and
    // errors with the remainder — re-running moves the rest).
    let moved = crate::encryption::rotate_key_contents_checked(
      &self.from,
      &self.to,
      dependent_providers,
      admin,
      |split_key| {
        access.allows(Capability::EncryptionKeyCustody, split_key)
      },
    )
    .await;
    // Login provider client secrets and trusted issuer reviewer
    // credentials may have moved.
    crate::auth::login_provider::invalidate_cache();
    crate::auth::trusted_issuer::invalidate_cache();
    let moved = moved?;

    // Re-point the rows that reference the key without holding
    // data: filesystem / environment default keys. Only after every
    // envelope moved, so a partial rotation keeps the references
    // (and the re-run) on the old key.
    let repointed = query::encryption_key::repoint_encryption_key(
      &self.from, &self.to,
    )
    .await?;

    Ok(RotateEncryptionKeyResponse {
      filesystems: repointed.filesystems as u32,
      environments: repointed.environments as u32,
      nodes: moved.nodes,
      secrets: moved.secrets,
      checkpoints: moved.checkpoints,
      providers: moved.providers,
      // Never re-pointed: a login provider only references a key
      // while its client secret rests under it, a trusted issuer
      // while its reviewer credential does, a user while its TOTP
      // secret does (all app secrets, moved with the app flag when
      // `from` held it).
      login_providers: moved.login_providers,
      trusted_issuers: moved.trusted_issuers,
      users: moved.users,
      supporter_key: moved.supporter_key,
      split_keys: moved.split_keys,
    })
  }
}

//

/// An active encryption key can only be archived while no active
/// item references it (an archived key is skipped on startup, so
/// it must guard no data in use). Archived items keep referencing
/// it, and cannot be restored until the key is. The check and the
/// archive share one transaction with the key row locked, so a
/// write pinning the key cannot slip between them — see
/// [query::encryption_key::batch_delete_encryption_keys_checked].
/// Purging an archived key needs no check, the database restricts
/// the delete while anything (archived items included) references
/// it. Archiving clears the default and app flags; archiving the app
/// key takes an admin, and archiving or purging a key holding the
/// kms flag `encryption_key:custody` on it (checked under the same
/// lock).
impl Resolve<WriteArgs> for DeleteEncryptionKey {
  #[instrument(
    "DeleteEncryptionKey",
    skip_all,
    fields(
      operator = %client,
      encryption_key = super::span::id(&self.id),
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
      &[
        Capability::EncryptionKeyDelete,
        Capability::EncryptionKeyPurge,
      ],
      &self.id,
    )?;
    // An archived key is purged by a client holding
    // `encryption_key:purge` on it only (403 otherwise, see
    // delete_mode).
    let purge = delete_mode(
      &access,
      Capability::EncryptionKeyDelete,
      Capability::EncryptionKeyPurge,
      &self.id,
      false,
    );
    // Belt and braces to the archived key trigger: a provider sync
    // in flight on the key's filesystems finishes first, as for a
    // rotation (see key_sync_guard), rather than meet the archive.
    let _syncs = crate::filesystem_providers::key_sync_guard(
      std::slice::from_ref(&self.id),
    )
    .await?;
    let deleted =
      query::encryption_key::batch_delete_encryption_keys_checked(
        vec![(self.id, purge)],
        client.is_admin_user(),
        access.granted(Capability::EncryptionKeyCustody),
      )
      .await?
      .pop()
      .context("No EncryptionKey matching given ID")
      .status_code(StatusCode::NOT_FOUND)?;
    // Drop any cached key material along with the archive / purge.
    encryption_keys().remove(&deleted.id.0);
    // Archived or gone, so it never loads: `self_loading` stays
    // false.
    Ok(written_one(&access, convert_encryption_key(deleted)))
  }
}

//

impl Resolve<WriteArgs> for BatchDeleteEncryptionKeys {
  #[instrument(
    "BatchDeleteEncryptionKeys",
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
      Capability::EncryptionKeyDelete,
      Capability::EncryptionKeyPurge,
    ])?;
    let ids = access.permitted_any(
      &[
        Capability::EncryptionKeyDelete,
        Capability::EncryptionKeyPurge,
      ],
      self.ids,
    )?;
    // As DeleteEncryptionKey: the syncs on the keys' filesystems
    // finish first.
    let _syncs =
      crate::filesystem_providers::key_sync_guard(&ids).await?;
    // Archived keys are purged where the client holds
    // `encryption_key:purge` only: elsewhere they are left out like
    // the ids it may not delete (see delete_mode).
    let mut deleted =
      query::encryption_key::batch_delete_encryption_keys_checked(
        ids
          .iter()
          .map(|id| {
            let purge = delete_mode(
              &access,
              Capability::EncryptionKeyDelete,
              Capability::EncryptionKeyPurge,
              id,
              true,
            );
            (id.clone(), purge)
          })
          .collect(),
        client.is_admin_user(),
        access.granted(Capability::EncryptionKeyCustody),
      )
      .await?
      .into_iter()
      .map(|key| {
        // Drop any cached key material along with the archive / purge.
        encryption_keys().remove(&key.id.0);
        convert_encryption_key(key)
      })
      .collect::<Vec<_>>();
    in_request_order(&mut deleted, &ids, |key| &key.id);
    Ok(written(&access, deleted))
  }
}

//

impl Resolve<WriteArgs> for RestoreEncryptionKey {
  #[instrument(
    "RestoreEncryptionKey",
    skip_all,
    fields(
      operator = %client,
      encryption_key = super::span::id(&self.id),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.ensure(Capability::EncryptionKeyRestore, &self.id)?;
    ensure_key_provider_active(&self.id).await?;
    let restored =
      match query::encryption_key::restore_encryption_key_checked(
        self.id,
        may_move_key_picks(&access),
      )
      .await?
      {
        KeyRestore::Restored(restored) => *restored,
        KeyRestore::MovesPick { name, pick } => {
          return Err(restore_moves_pick(&name, pick));
        }
      };
    initialize_restored_key(&restored).await;
    encryption_key_entity(restored)
      .await
      .map(|key| written_one(&access, key))
  }
}

/// The provider-must-be-active rule of [RestoreEncryptionKey]: a
/// remote key loads through its provider, so restoring it while
/// the provider sits in the archive would only yield an
/// unloadable key. A pre-check for its message: the restore itself
/// checks again with the provider locked (as the batch restore
/// does, on its transaction).
async fn ensure_key_provider_active(
  id: &EncryptionKeyId,
) -> mogh_error::Result<()> {
  let key = query::encryption_key::get_encryption_key(&id.0).await?;
  if let Some(provider) = &key.provider {
    let provider = query::provider::get_provider(&provider.0).await?;
    if provider.archived.is_some() {
      return Err(
        anyhow!(
          "Provider '{}' is archived. Restore it before restoring the key.",
          provider.name
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
  }
  Ok(())
}

/// The best-effort initialization of a restored key, once the
/// restore committed. Only archived items reference a restored
/// key (they restore after it), so no use would trigger the lazy
/// load; initialize it right away instead (Memory kinds can't
/// be). Failure does not block the
/// restore: the key retries on first use, or can be manually
/// initialized with the backed up key.
async fn initialize_restored_key(restored: &EncryptionKeyRecord) {
  if !matches!(restored.kind, EncryptionKeyKind::Memory)
    && let Err(e) =
      encryption_keys().get_or_insert(&restored.id.0).await
  {
    warn!(
      "Failed to initialize restored encryption key '{}' (kind: {}) | {:#}",
      restored.name, restored.kind, e.error
    );
  }
}

//

impl Resolve<WriteArgs> for BatchRestoreEncryptionKeys {
  #[instrument(
    "BatchRestoreEncryptionKeys",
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
    access.require(Capability::EncryptionKeyRestore)?;
    let ids =
      access.permitted(Capability::EncryptionKeyRestore, self.ids)?;
    // A Split key's restore needs its parts active: the Split keys of
    // the batch among its parts restore before it, at any depth of
    // nesting, so a Split key comes back with its parts whatever the
    // request's order (the archive's layers, in reverse).
    let edges = query::encryption_key_part::part_edges_among(
      crate::db::pool(),
      &crate::db::sql::ids_uuid(&ids)?,
    )
    .await?;
    let ordered = query::encryption_key_part::split_layers(
      ids.clone(),
      |id| crate::db::sql::id_uuid(id).ok(),
      &edges,
    )
    .into_iter()
    .rev()
    .flatten()
    .collect();
    // Only the transaction's connection: a pool query here would
    // hold it while waiting on a second one. The restore checks the
    // provider itself, locked ([RestoreEncryptionKey]'s rule). A key
    // whose return would move a key pick, which the client may not
    // move, is left out like the ids it may not restore at all
    // (RestoreEncryptionKey's 403 for one id).
    let may_move_picks = may_move_key_picks(&access);
    let restored = restore_all_in_tx(ordered, |tx, id| {
      Box::pin(query::encryption_key::restore_encryption_key_guarded(
        tx,
        id,
        may_move_picks,
      ))
    })
    .await?
    .into_iter()
    .filter_map(|restore| match restore {
      KeyRestore::Restored(restored) => Some(*restored),
      KeyRestore::MovesPick { .. } => None,
    })
    .collect::<Vec<_>>();
    // Initialization only once the batch committed: a key
    // initialized for a restore that then rolls back would sit
    // loaded for an archived row.
    for key in &restored {
      initialize_restored_key(key).await;
    }
    let mut restored = encryption_key_entities(restored).await?;
    in_request_order(&mut restored, &ids, |key| &key.id);
    Ok(written(&access, restored))
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// A Disk key without a path is named after the key, which then
  /// has to be a single path component.
  #[test]
  fn key_file_named_after_the_key() {
    assert_eq!(disk_key_path_for("prod").unwrap(), "prod.ec");
    assert_eq!(
      disk_key_path_for("Staging DB").unwrap(),
      "Staging DB.ec"
    );
    for name in [".", "..", "a/b", "/abs", "nul\0"] {
      let err = disk_key_path_for(name).unwrap_err();
      assert_eq!(err.status, StatusCode::BAD_REQUEST, "{name:?}");
      assert!(
        format!("{:#}", err.error).contains("Pass a 'path'"),
        "{:#}",
        err.error
      );
    }
  }

  /// A relative path stays inside the key directory.
  #[test]
  fn relative_key_file_paths_stay_in_the_directory() {
    for path in ["prod.ec", "team/prod.ec", "./prod.ec", "a/./b.ec"] {
      ensure_relative_key_path(path).unwrap();
    }
    for path in ["../prod.ec", "team/../../x.ec", "a/..", "nul\0.ec"]
    {
      let err = ensure_relative_key_path(path).unwrap_err();
      assert_eq!(err.status, StatusCode::BAD_REQUEST, "{path:?}");
    }
  }
}
