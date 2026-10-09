//! Key rotations: moving the envelope-holding rows (nodes,
//! secrets, checkpoints, provider credentials, users' TOTP
//! secrets) onto another master key — container-wide (a
//! filesystem's or environment's key), app-wide (every app secret
//! onto the app key) or key-wide (everything under one key).
//!
//! Every rotation reads a row's envelope, rewraps it in Rust and
//! writes it back outside any transaction, so each write is a
//! compare-and-swap on the wrapped DEK it read (the `*_if` query
//! functions): a row written concurrently keeps its new envelope
//! and is skipped, never overwritten with the rewrapped old one.
//! The provider credentials re-read their envelope apart from the
//! listing, together with the key it rests under: one rewritten
//! under another key since the listing is skipped too (or counts
//! as nothing to move when it already rests under the target),
//! never unwrapped with the stale listed key and counted as a
//! failure.

use std::marker::PhantomData;

use cicada_client::entities::{
  EncryptedData, checkpoint::CheckpointTarget,
  encryption_key::EncryptionKeyId, environment::EnvironmentId,
  filesystem::FilesystemId,
  filesystem_provider::FilesystemProviderRecord,
  key_provider::KeyProviderRecord,
  login_provider::LoginProviderRecord,
  secret_provider::SecretProviderRecord,
};
use mogh_error::{
  AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use uuid::Uuid;

use crate::db::query::{
  self,
  data_key::{DataKeyRow, DataKeySet, EnvelopeTable},
  supporter_key::SupporterKeyRow,
};
use crate::db::records::{SecretRecord, UserRecord};

use super::{
  envelope::{
    rewrap_data_key, rotate_encryption_key, rotate_envelope_key,
  },
  keys::usable_encryption_key,
};

/// A row holding an envelope under a master key, as the rotations
/// see it: implemented by the node / secret / checkpoint records
/// (their data envelope), the four provider records (their
/// inline credential; login providers: their client secret) and
/// the user records (their TOTP secret).
pub(crate) trait RotationRow {
  const NOUN: &'static str;
  fn name(&self) -> &str;
  /// The associated data the envelope was encrypted with (the
  /// owning row's id; a checkpoint's own, not its target's).
  fn associated_data(&self) -> &String;
  /// The key the envelope rests under: as listed, then as read by
  /// [take_envelope](RotationRow::take_envelope).
  fn encryption_key(&self) -> Option<&EncryptionKeyId>;
  /// Takes the envelope to rotate, if the row holds one. Rows
  /// whose listing carries no envelope (the provider credentials)
  /// re-read it here, and refresh
  /// [encryption_key](RotationRow::encryption_key) from the same
  /// read, so a row rewritten since the listing shows it (see
  /// [take_listed_envelope]).
  async fn take_envelope(
    &mut self,
  ) -> mogh_error::Result<Option<EncryptedData>>;
  /// The checkpoints to move ahead of the row (none for
  /// checkpoints and credentials).
  fn checkpoint_target(&self) -> Option<CheckpointTarget> {
    None
  }
  /// Whether [take_envelope](RotationRow::take_envelope) gives the
  /// key half of the envelope alone (the paged rotations never read
  /// a row's data): it moves without its data layer being
  /// authenticated ([rewrap_data_key]). A row handing over its
  /// whole envelope has both layers checked
  /// ([rotate_encryption_key]): one whose data no longer opens with
  /// its key is a failure, reported, never moved as if readable.
  const KEY_HALF_ONLY: bool = false;
  /// Writes the rewrapped envelope back under `key`, guarded on
  /// the wrapped DEK `expected_key` the envelope was read with.
  /// False when the guard failed.
  async fn write_if(
    &self,
    key: &EncryptionKeyId,
    data: EncryptedData,
    expected_key: &str,
  ) -> mogh_error::Result<bool>;
}

/// Which rows a [DataKey] is from.
trait EnvelopeKind {
  const NOUN: &'static str;
}

struct Nodes;
struct Secrets;
struct Checkpoints;

impl EnvelopeKind for Nodes {
  const NOUN: &'static str = "node";
}

impl EnvelopeKind for Secrets {
  const NOUN: &'static str = "secret";
}

impl EnvelopeKind for Checkpoints {
  const NOUN: &'static str = "checkpoint";
}

/// The key half of a node's / secret's / checkpoint's data
/// envelope ([query::data_key]), as the key-wide and container-wide
/// rotations read and write it: the data never leaves the row.
struct DataKey<K>(DataKeyRow, PhantomData<K>);

impl<K> From<DataKeyRow> for DataKey<K> {
  fn from(row: DataKeyRow) -> DataKey<K> {
    DataKey(row, PhantomData)
  }
}

impl<K: EnvelopeKind> RotationRow for DataKey<K> {
  const NOUN: &'static str = K::NOUN;
  const KEY_HALF_ONLY: bool = true;
  fn name(&self) -> &str {
    &self.0.name
  }
  fn associated_data(&self) -> &String {
    &self.0.associated_data
  }
  fn encryption_key(&self) -> Option<&EncryptionKeyId> {
    Some(&self.0.encryption_key)
  }
  async fn take_envelope(
    &mut self,
  ) -> mogh_error::Result<Option<EncryptedData>> {
    Ok(Some(self.0.envelope()))
  }
  fn checkpoint_target(&self) -> Option<CheckpointTarget> {
    self.0.checkpoints.clone()
  }
  async fn write_if(
    &self,
    key: &EncryptionKeyId,
    data: EncryptedData,
    expected_key: &str,
  ) -> mogh_error::Result<bool> {
    query::data_key::rewrap_data_key_if(
      self.0.table,
      self.0.id,
      key,
      &data,
      expected_key,
    )
    .await
  }
}

/// A secret moved between environments, read whole by its move:
/// the data half of its envelope stays as it is too.
impl RotationRow for SecretRecord {
  const NOUN: &'static str = "secret";
  fn name(&self) -> &str {
    &self.name
  }
  fn associated_data(&self) -> &String {
    &self.id.0
  }
  fn encryption_key(&self) -> Option<&EncryptionKeyId> {
    self.encryption_key.as_ref()
  }
  async fn take_envelope(
    &mut self,
  ) -> mogh_error::Result<Option<EncryptedData>> {
    Ok(self.data.take())
  }
  fn checkpoint_target(&self) -> Option<CheckpointTarget> {
    Some(CheckpointTarget::Secret(self.id.clone()))
  }
  async fn write_if(
    &self,
    key: &EncryptionKeyId,
    data: EncryptedData,
    expected_key: &str,
  ) -> mogh_error::Result<bool> {
    query::data_key::rewrap_data_key_if(
      EnvelopeTable::Secrets,
      crate::db::sql::id_uuid(&self.id)?,
      key,
      &data,
      expected_key,
    )
    .await
  }
}

/// Rows per page of the paged rotations ([query::data_key::PAGE]).
fn page_size() -> i64 {
  #[cfg(test)]
  {
    let page = TEST_PAGE.load(std::sync::atomic::Ordering::Relaxed);
    if page > 0 {
      return page;
    }
  }
  query::data_key::PAGE
}

/// A smaller [page_size] for the tests (0: the real one), so a few
/// rows walk several pages.
#[cfg(test)]
static TEST_PAGE: std::sync::atomic::AtomicI64 =
  std::sync::atomic::AtomicI64::new(0);

#[cfg(test)]
pub(crate) fn set_test_page_size(page: i64) {
  TEST_PAGE.store(page, std::sync::atomic::Ordering::Relaxed);
}

/// Walks a set of data envelopes a page at a time, in id order:
/// each page is read past the last row of the previous one, so a
/// row left behind (failed, or written meanwhile) is never read
/// again, while the rows moved drop out of the set's key filter
/// anyway. A page is rewrapped before the next is read: a rotation
/// holds one page of wrapped keys at a time.
struct Pages<'a, K> {
  set: DataKeySet<'a>,
  after: Option<Uuid>,
  done: bool,
  kind: PhantomData<K>,
}

impl<'a, K: EnvelopeKind> Pages<'a, K> {
  fn new(set: DataKeySet<'a>) -> Pages<'a, K> {
    Pages {
      set,
      after: None,
      done: false,
      kind: PhantomData,
    }
  }

  async fn next(
    &mut self,
  ) -> mogh_error::Result<Option<Vec<DataKey<K>>>> {
    if self.done {
      return Ok(None);
    }
    let page = page_size();
    let rows =
      query::data_key::list_data_keys(&self.set, self.after, page)
        .await?;
    self.done = (rows.len() as i64) < page;
    let Some(last) = rows.last() else {
      return Ok(None);
    };
    self.after = Some(last.id);
    Ok(Some(rows.into_iter().map(DataKey::from).collect()))
  }
}

impl RotationRow for SecretProviderRecord {
  const NOUN: &'static str = "secret provider credential";
  fn name(&self) -> &str {
    &self.name
  }
  fn associated_data(&self) -> &String {
    &self.id.0
  }
  fn encryption_key(&self) -> Option<&EncryptionKeyId> {
    self.encryption_key.as_ref()
  }
  async fn take_envelope(
    &mut self,
  ) -> mogh_error::Result<Option<EncryptedData>> {
    let (key, data) =
      query::secret_provider::get_secret_provider_credential_with_key(
        &self.id,
      )
      .await?;
    self.encryption_key = key;
    Ok(data)
  }
  async fn write_if(
    &self,
    key: &EncryptionKeyId,
    data: EncryptedData,
    expected_key: &str,
  ) -> mogh_error::Result<bool> {
    query::secret_provider::update_secret_provider_credential_if(
      &self.id,
      key,
      data,
      expected_key,
    )
    .await
  }
}

impl RotationRow for KeyProviderRecord {
  const NOUN: &'static str = "key provider credential";
  fn name(&self) -> &str {
    &self.name
  }
  fn associated_data(&self) -> &String {
    &self.id.0
  }
  fn encryption_key(&self) -> Option<&EncryptionKeyId> {
    self.encryption_key.as_ref()
  }
  async fn take_envelope(
    &mut self,
  ) -> mogh_error::Result<Option<EncryptedData>> {
    let (key, data) =
      query::key_provider::get_key_provider_credential_with_key(
        &self.id,
      )
      .await?;
    self.encryption_key = key;
    Ok(data)
  }
  async fn write_if(
    &self,
    key: &EncryptionKeyId,
    data: EncryptedData,
    expected_key: &str,
  ) -> mogh_error::Result<bool> {
    query::key_provider::update_key_provider_credential_if(
      &self.id,
      key,
      data,
      expected_key,
    )
    .await
  }
}

impl RotationRow for FilesystemProviderRecord {
  const NOUN: &'static str = "filesystem provider credential";
  fn name(&self) -> &str {
    &self.name
  }
  fn associated_data(&self) -> &String {
    &self.id.0
  }
  fn encryption_key(&self) -> Option<&EncryptionKeyId> {
    self.encryption_key.as_ref()
  }
  async fn take_envelope(
    &mut self,
  ) -> mogh_error::Result<Option<EncryptedData>> {
    let (key, data) = query::filesystem_provider::get_filesystem_provider_credential_with_key(
      &self.id,
    )
    .await?;
    self.encryption_key = key;
    Ok(data)
  }
  async fn write_if(
    &self,
    key: &EncryptionKeyId,
    data: EncryptedData,
    expected_key: &str,
  ) -> mogh_error::Result<bool> {
    query::filesystem_provider::update_filesystem_provider_credential_if(
      &self.id,
      key,
      data,
      expected_key,
    )
    .await
  }
}

impl RotationRow for LoginProviderRecord {
  const NOUN: &'static str = "login provider client secret";
  fn name(&self) -> &str {
    &self.name
  }
  fn associated_data(&self) -> &String {
    &self.id.0
  }
  fn encryption_key(&self) -> Option<&EncryptionKeyId> {
    self.encryption_key.as_ref()
  }
  async fn take_envelope(
    &mut self,
  ) -> mogh_error::Result<Option<EncryptedData>> {
    let (key, data) =
      query::login_provider::get_login_provider_credential_with_key(
        &self.id,
      )
      .await?;
    self.encryption_key = key;
    Ok(data)
  }
  async fn write_if(
    &self,
    key: &EncryptionKeyId,
    data: EncryptedData,
    expected_key: &str,
  ) -> mogh_error::Result<bool> {
    query::login_provider::update_login_provider_credential_if(
      &self.id,
      key,
      data,
      expected_key,
    )
    .await
  }
}

impl RotationRow for SupporterKeyRow {
  const NOUN: &'static str = "supporter key";
  fn name(&self) -> &str {
    "supporter key"
  }
  fn associated_data(&self) -> &String {
    &self.associated_data
  }
  fn encryption_key(&self) -> Option<&EncryptionKeyId> {
    Some(&self.encryption_key)
  }
  async fn take_envelope(
    &mut self,
  ) -> mogh_error::Result<Option<EncryptedData>> {
    Ok(self.data.take())
  }
  async fn write_if(
    &self,
    key: &EncryptionKeyId,
    data: EncryptedData,
    expected_key: &str,
  ) -> mogh_error::Result<bool> {
    query::supporter_key::update_supporter_key_if(
      key,
      data,
      expected_key,
    )
    .await
  }
}

impl RotationRow for UserRecord {
  const NOUN: &'static str = "user TOTP secret";
  fn name(&self) -> &str {
    &self.username
  }
  fn associated_data(&self) -> &String {
    &self.id.0
  }
  fn encryption_key(&self) -> Option<&EncryptionKeyId> {
    self.totp_encryption_key.as_ref()
  }
  async fn take_envelope(
    &mut self,
  ) -> mogh_error::Result<Option<EncryptedData>> {
    Ok(self.totp_secret.take())
  }
  async fn write_if(
    &self,
    key: &EncryptionKeyId,
    data: EncryptedData,
    expected_key: &str,
  ) -> mogh_error::Result<bool> {
    query::user::update_user_totp_if(
      &self.id,
      key,
      data,
      expected_key,
    )
    .await
  }
}

/// The outcome of moving one row.
enum Moved {
  /// The rewrapped envelope landed.
  Yes,
  /// The row holds no envelope: nothing to move.
  Nothing,
  /// The row was written concurrently, after it was listed or
  /// its envelope read: the write-back was skipped (or never
  /// attempted: its envelope rests under another key than the
  /// listed one) and the row keeps the envelope (and key) of that
  /// write.
  Skipped,
}

/// Takes the envelope of `row`, listed under `listed`, for a move
/// onto `to`. `Err` carries the outcome when there is nothing to
/// rewrap: no envelope ([Moved::Nothing]), or the envelope was
/// rewritten under another key since the listing (only the
/// provider credentials, which re-read it, can tell): already
/// under `to` it is [Moved::Nothing], under a third key
/// [Moved::Skipped]. Unwrapping it with the stale `listed` key
/// would fail and count the row as a failure although its writer
/// left nothing behind under `listed`.
async fn take_listed_envelope<R: RotationRow>(
  row: &mut R,
  listed: &EncryptionKeyId,
  to: &EncryptionKeyId,
) -> mogh_error::Result<Result<EncryptedData, Moved>> {
  let Some(data) = row.take_envelope().await? else {
    return Ok(Err(Moved::Nothing));
  };
  Ok(match row.encryption_key() {
    Some(current) if current.0 == listed.0 => Ok(data),
    Some(current) if current.0 == to.0 => Err(Moved::Nothing),
    _ => Err(Moved::Skipped),
  })
}

/// Rewraps `data` (read from `row`) from `from` onto `to` and
/// writes it back, guarded on the envelope read.
async fn move_envelope<R: RotationRow>(
  row: &R,
  data: EncryptedData,
  from: &EncryptionKeyId,
  to: &EncryptionKeyId,
) -> mogh_error::Result<Moved> {
  let expected_key = data.key.clone();
  let data = if R::KEY_HALF_ONLY {
    rewrap_data_key(&from.0, data, row.associated_data(), &to.0)
      .await?
  } else {
    rotate_encryption_key(&from.0, data, row.associated_data(), &to.0)
      .await?
  };
  Ok(if row.write_if(to, data, &expected_key).await? {
    Moved::Yes
  } else {
    Moved::Skipped
  })
}

/// The single-provider credential moves: onto `to`
/// (Update{Secret,Filesystem,Key}ProviderEncryptionKey, only the
/// wrapped data key re-encrypted), or with `to` None under a fresh
/// data key on the key it rests under
/// (Rotate{Secret,Filesystem,Key,Login}ProviderEnvelopeKey). The
/// key and the envelope are read together
/// ([take_envelope](RotationRow::take_envelope)), so a credential
/// moved or rewritten since the provider was read is never
/// unwrapped with a stale key; the write is
/// [store_moved_credential]'s compare-and-swap. Nothing stored is a
/// no-op. The caller vets `to`.
pub(crate) async fn move_provider_credential<R: RotationRow>(
  mut provider: R,
  to: Option<&EncryptionKeyId>,
) -> mogh_error::Result<()> {
  let Some(data) = provider.take_envelope().await? else {
    return Ok(());
  };
  let current =
    provider.encryption_key().cloned().with_context(|| {
      format!("The {} rests under no encryption key", R::NOUN)
    })?;
  let expected_key = data.key.clone();
  let (to, data) = match to {
    Some(to) => (
      to,
      rotate_encryption_key(
        &current.0,
        data,
        provider.associated_data(),
        &to.0,
      )
      .await?,
    ),
    None => (
      &current,
      rotate_envelope_key(
        &current.0,
        data,
        provider.associated_data(),
      )
      .await?,
    ),
  };
  store_moved_credential(&provider, to, data, &expected_key).await
}

/// Writes a moved credential back under `to`, compare-and-swap on
/// the envelope it was read from (`expected_key`, the wrapped DEK):
/// a credential stored (or moved) in between is a 409 (retry),
/// never silently reverted to the one read before it.
pub(crate) async fn store_moved_credential<R: RotationRow>(
  provider: &R,
  to: &EncryptionKeyId,
  data: EncryptedData,
  expected_key: &str,
) -> mogh_error::Result<()> {
  if provider.write_if(to, data, expected_key).await? {
    return Ok(());
  }
  let mut noun = R::NOUN.to_string();
  noun[..1].make_ascii_uppercase();
  Err(
    anyhow!("{noun} changed concurrently, retry")
      .status_code(StatusCode::CONFLICT),
  )
}

/// Rotate every node of the filesystem (archived included) onto
/// `new_key`, the filesystem-wide encryption key. See
/// [rotate_all_onto_key] for the failure posture; the remainder is
/// surfaced by the filesystem record's `unrotated_nodes` count.
/// Returns the number of nodes rotated.
pub async fn rotate_filesystem_encryption_key(
  filesystem: &FilesystemId,
  new_key: &EncryptionKeyId,
) -> mogh_error::Result<u32> {
  rotate_all_onto_key::<Nodes>(
    DataKeySet::Filesystem(filesystem, new_key),
    new_key,
    "filesystem",
  )
  .await
}

/// Rotate the nodes of the subtree under `root_inode` (archived
/// descendants included) onto `new_key`: what a cross filesystem
/// move brought along under the source's key. Same failure posture
/// as [rotate_all_onto_key]. Anything left behind keeps showing in
/// the destination's `unrotated_nodes` count.
/// Returns the number of nodes rotated.
pub async fn rotate_subtree_onto_key(
  filesystem: &FilesystemId,
  root_inode: u64,
  new_key: &EncryptionKeyId,
) -> mogh_error::Result<u32> {
  rotate_all_onto_key::<Nodes>(
    DataKeySet::Subtree {
      filesystem,
      root_inode,
      key: Some(new_key),
    },
    new_key,
    "filesystem",
  )
  .await
}

/// Rotate every secret of the environment (archived included) onto
/// `new_key`, the environment-wide encryption key. See
/// [rotate_all_onto_key] for the failure posture; the remainder is
/// surfaced by the environment record's `unrotated_secrets` count.
/// Returns the number of secrets rotated.
pub async fn rotate_environment_encryption_key(
  environment: &EnvironmentId,
  new_key: &EncryptionKeyId,
) -> mogh_error::Result<u32> {
  rotate_all_onto_key::<Secrets>(
    DataKeySet::Environment(environment, new_key),
    new_key,
    "environment",
  )
  .await
}

/// One secret of an environment-wide key rotation (also used when a
/// secret moves between environments).
pub async fn rotate_secret_onto_key(
  secret: SecretRecord,
  new_key: &EncryptionKeyId,
) -> mogh_error::Result<()> {
  let name = secret.name.clone();
  if let Moved::Skipped = rotate_row_onto_key(secret, new_key).await?
  {
    warn!(
      "Skipped rotating secret '{name}' onto key '{}': it was written \
      during the rotation and keeps its previous key",
      new_key.0
    );
  }
  Ok(())
}

/// One entity of a filesystem / environment wide key rotation, or
/// one app secret of the move onto the app key: its envelope moves
/// off the key it was listed under. Checkpoints move first, the
/// entity row last, so the entity's differing key keeps it in the
/// rotation set until everything under it has moved.
async fn rotate_row_onto_key<R: RotationRow>(
  mut row: R,
  new_key: &EncryptionKeyId,
) -> mogh_error::Result<Moved> {
  let listed = row.encryption_key().cloned();
  let data = match listed.as_ref() {
    Some(listed) => {
      match take_listed_envelope(&mut row, listed, new_key).await? {
        Ok(data) => data,
        Err(outcome) => return Ok(outcome),
      }
    }
    None => {
      let Some(data) = row.take_envelope().await? else {
        return Ok(Moved::Nothing);
      };
      match row.encryption_key() {
        // Listed without a key, a provider's credential written
        // since.
        Some(current) if current.0 == new_key.0 => {
          return Ok(Moved::Nothing);
        }
        Some(_) => return Ok(Moved::Skipped),
        None => data,
      }
    }
  };
  let old_key = listed.with_context(|| {
    format!("{} has data but no encryption key", R::NOUN)
  })?;
  if let Some(target) = row.checkpoint_target() {
    rotate_checkpoint_encryption_keys(target, new_key).await?;
  }
  move_envelope(&row, data, &old_key, new_key).await
}

/// Shared driver for the filesystem / environment wide rotations:
/// each entity's checkpoints move first, then its data envelope,
/// so an interruption leaves it still marked (by its differing
/// key) for the next run. Entities that fail keep their previous
/// key (the successfully rotated ones stay rotated) and the error
/// reports the remainder, finished by saving the `container`'s key
/// again. An entity written concurrently is skipped: its new
/// envelope is under the key its writer chose (normally the
/// container's new key already; otherwise the container's
/// unrotated count keeps showing it). The set is walked a page at
/// a time ([Pages]). Returns the number of entities rotated.
async fn rotate_all_onto_key<K: EnvelopeKind>(
  set: DataKeySet<'_>,
  new_key: &EncryptionKeyId,
  container: &str,
) -> mogh_error::Result<u32> {
  // The target key must be usable before touching any rows.
  usable_encryption_key(&new_key.0).await?;
  let noun = K::NOUN;
  let mut total = 0u32;
  let mut rotated = 0u32;
  let mut first_error: Option<mogh_error::Error> = None;
  let mut pages = Pages::<K>::new(set);
  while let Some(rows) = pages.next().await? {
    total += rows.len() as u32;
    for row in rows {
      let name = row.name().to_string();
      match rotate_row_onto_key(row, new_key).await {
        Ok(Moved::Yes) => rotated += 1,
        Ok(Moved::Nothing) => {}
        Ok(Moved::Skipped) => warn!(
          "Skipped rotating {noun} '{name}' onto key '{}': it was \
          written during the rotation",
          new_key.0
        ),
        Err(e) => {
          warn!(
            "Failed to rotate {noun} '{name}' onto key '{}' | {:#}",
            new_key.0, e.error
          );
          if first_error.is_none() {
            first_error = Some(
              e.error
                .context(format!("Failed to rotate {noun} '{name}'"))
                .into(),
            );
          }
        }
      }
    }
  }
  if let Some(e) = first_error {
    return Err(
      e.error
        .context(format!(
          "Rotated {rotated} of {total} {noun}s; the rest keep \
          their previous key. Fix the cause and save the \
          {container}'s encryption key again to rotate the remainder"
        ))
        .into(),
    );
  }
  Ok(rotated)
}

/// Move every app secret resting under another key onto `app_key`,
/// the app key: users' TOTP secrets, login providers' client
/// secrets and the supporter key. Same failure posture as [rotate_all_onto_key] (target
/// usable first, per-row compare-and-swap, a failed row keeps its
/// previous key and does not stop the run, a row written
/// concurrently is skipped, never failed: its writer sealed it
/// under the app key already, see [take_listed_envelope] for a
/// login provider saved after the listing); the remainder is
/// surfaced by the app key's
/// `unrotated_app_secrets` count, and setting the app key again
/// moves it. Returns the number of secrets moved.
pub async fn rotate_app_secrets_onto_key(
  app_key: &EncryptionKeyId,
) -> mogh_error::Result<u32> {
  // The target key must be usable before touching any rows.
  usable_encryption_key(&app_key.0).await?;
  let users =
    query::user::list_user_records_with_totp_off_key(app_key).await?;
  let providers =
    query::login_provider::list_login_providers_with_secret_off_key(
      app_key,
    )
    .await?;
  let supporter_key =
    query::supporter_key::supporter_key_off_key(app_key).await?;
  move_app_secret_rows(users, providers, supporter_key, app_key).await
}

/// The move of [rotate_app_secrets_onto_key] over its listing (the
/// app key checked usable already), for the tests to hand it a
/// listing that went stale.
#[cfg(test)]
pub(crate) async fn move_listed_app_secrets(
  users: Vec<UserRecord>,
  providers: Vec<LoginProviderRecord>,
  app_key: &EncryptionKeyId,
) -> mogh_error::Result<u32> {
  move_app_secret_rows(users, providers, None, app_key).await
}

async fn move_app_secret_rows(
  users: Vec<UserRecord>,
  providers: Vec<LoginProviderRecord>,
  supporter_key: Option<SupporterKeyRow>,
  app_key: &EncryptionKeyId,
) -> mogh_error::Result<u32> {
  let supporter_key = supporter_key.into_iter().collect::<Vec<_>>();
  let total =
    (users.len() + providers.len() + supporter_key.len()) as u32;
  let mut moved = 0u32;
  let mut first_error: Option<mogh_error::Error> = None;
  move_app_secrets(users, app_key, &mut moved, &mut first_error)
    .await;
  move_app_secrets(providers, app_key, &mut moved, &mut first_error)
    .await;
  move_app_secrets(
    supporter_key,
    app_key,
    &mut moved,
    &mut first_error,
  )
  .await;
  if let Some(e) = first_error {
    return Err(
      e.error
        .context(format!(
          "Moved {moved} of {total} app secrets; the rest keep \
          their previous key. Fix the cause and set the app key \
          again to move the remainder"
        ))
        .into(),
    );
  }
  Ok(moved)
}

/// One set of [rotate_app_secrets_onto_key].
async fn move_app_secrets<R: RotationRow>(
  rows: Vec<R>,
  app_key: &EncryptionKeyId,
  moved: &mut u32,
  first_error: &mut Option<mogh_error::Error>,
) {
  let noun = R::NOUN;
  for row in rows {
    let name = row.name().to_string();
    match rotate_row_onto_key(row, app_key).await {
      Ok(Moved::Yes) => *moved += 1,
      Ok(Moved::Nothing) => {}
      Ok(Moved::Skipped) => warn!(
        "Skipped moving {noun} '{name}' onto the app key '{}': it \
        was written during the move",
        app_key.0
      ),
      Err(e) => {
        warn!(
          "Failed to move {noun} '{name}' onto the app key '{}' | {:#}",
          app_key.0, e.error
        );
        if first_error.is_none() {
          *first_error = Some(
            e.error
              .context(format!("Failed to move {noun} '{name}'"))
              .into(),
          );
        }
      }
    }
  }
}

/// The envelope-holding rows moved by a key-wide rotation
/// ([RotateEncryptionKey](cicada_client::api::write::RotateEncryptionKey));
/// reference-only rows (no data under the key) are re-pointed
/// separately by the resolver.
#[derive(Debug, Default)]
pub struct KeyContentsMoved {
  pub nodes: u32,
  pub secrets: u32,
  pub checkpoints: u32,
  pub secret_providers: u32,
  pub key_providers: u32,
  pub filesystem_providers: u32,
  pub login_providers: u32,
  pub users: u32,
  /// The supporter key: 0 or 1.
  pub supporter_key: u32,
}

/// Shared failure posture for the key-wide rotation sets, like
/// [rotate_all_onto_key]: a row that fails to move keeps its
/// previous key and does not stop the run (moved rows stay moved);
/// the first error surfaces after every set has been attempted,
/// and re-running the rotation moves the remainder. A row written
/// concurrently (skipped) counts the same way: it may still hold
/// data under the old key, so the key is not free until a re-run
/// moves it (or finds nothing left). A provider credential
/// rewritten under `to` since the listing is not skipped: nothing
/// of it is left under `from` ([take_listed_envelope]).
///
/// A set the caller may not move ([RotationTally::refuse]) moves
/// nothing and fails the rotation with a 403 once every other set
/// has been attempted.
#[derive(Default)]
struct RotationTally {
  failed: u32,
  skipped: u32,
  first_error: Option<mogh_error::Error>,
  /// The sets refused to the caller, with their row counts.
  refused: Vec<(&'static str, usize)>,
}

impl RotationTally {
  fn record(
    &mut self,
    noun: &'static str,
    name: &str,
    result: mogh_error::Result<Moved>,
    moved: &mut u32,
  ) {
    match result {
      Ok(Moved::Yes) => *moved += 1,
      Ok(Moved::Nothing) => {}
      Ok(Moved::Skipped) => {
        warn!(
          "Skipped rotating {noun} '{name}': it was written during \
          the rotation and keeps its previous key"
        );
        self.skipped += 1;
      }
      Err(e) => {
        warn!("Failed to rotate {noun} '{name}' | {:#}", e.error);
        self.failed += 1;
        if self.first_error.is_none() {
          self.first_error = Some(
            e.error
              .context(format!("Failed to rotate {noun} '{name}'"))
              .into(),
          );
        }
      }
    }
  }

  /// A whole set left in place: the caller may not move it.
  fn refuse(&mut self, noun: &'static str, rows: usize) {
    warn!(
      "Refused rotating {rows} {noun}(s): moving them takes a super \
      admin"
    );
    self.refused.push((noun, rows));
  }

  fn finish(
    self,
    moved: KeyContentsMoved,
  ) -> mogh_error::Result<KeyContentsMoved> {
    if !self.refused.is_empty() {
      let refused = self
        .refused
        .iter()
        .map(|(noun, rows)| format!("{rows} {noun}(s)"))
        .collect::<Vec<_>>()
        .join(" and ");
      let mut message = format!(
        "Only a super admin can rotate the app secrets off the key: \
        {refused} under it guard logins (the key became the app key, \
        or took a login provider's client secret, after the rotation \
        was checked) and keep their key. Everything else moved"
      );
      if self.failed > 0 || self.skipped > 0 {
        message.push_str(&format!(
          ", except {} row(s) that failed or were written meanwhile \
          (each is logged)",
          self.failed + self.skipped
        ));
      }
      return Err(
        anyhow!(message).status_code(StatusCode::FORBIDDEN),
      );
    }
    let mut causes = Vec::new();
    if self.failed > 0 {
      causes.push(format!("{} row(s) failed to rotate", self.failed));
    }
    if self.skipped > 0 {
      causes.push(format!(
        "{} row(s) were written during the rotation",
        self.skipped
      ));
    }
    let remainder = format!(
      "{}; they keep their previous key (each is logged). Fix the \
      cause and run the rotation again to move the remainder",
      causes.join(" and ")
    );
    match self.first_error {
      None if self.skipped == 0 => Ok(moved),
      None => Err(anyhow!(remainder).into()),
      Some(e) => Err(e.error.context(remainder).into()),
    }
  }
}

/// Move every row holding data under `from` onto `to`: nodes,
/// secrets, checkpoints, the four provider credential kinds, the
/// users' TOTP secrets and the supporter key (the app secrets move along: when `from`
/// is the app key, the resolver has moved the flag onto `to`
/// first). `dependent_key_providers` is the
/// (already validated) list of key providers bootstrapped by
/// `from`. Both keys must already be loaded and usable. See
/// [RotationTally] for the failure posture.
///
/// The resolver's super admin check reads before anything moves,
/// so the app secrets are checked again here, at the write, for a
/// caller who is not a `super_admin`: the login providers' client
/// secrets under `from` are never theirs to move (the resolver
/// only let them through while there were none), nor the users'
/// TOTP secrets once `from` is the app key. Either set, when found
/// at its listing, moves nothing and fails the rotation with a 403
/// ([RotationTally::refuse]); a row landing under `from` after the
/// listing is never moved (only listed rows move). So a key a super
/// admin makes the app key, or seals a client secret under, while a
/// plain admin's rotation off it runs keeps those secrets.
///
/// Unlike the filesystem / environment wide rotations this moves
/// checkpoints by their own key, not per owning entity: a
/// key-wide rotation must touch exactly the rows under `from`,
/// never a checkpoint already resting under a third key.
pub async fn rotate_key_contents(
  from: &EncryptionKeyId,
  to: &EncryptionKeyId,
  dependent_key_providers: Vec<KeyProviderRecord>,
  super_admin: bool,
) -> mogh_error::Result<KeyContentsMoved> {
  let mut moved = KeyContentsMoved::default();
  let mut tally = RotationTally::default();

  rotate_pages::<Nodes>(
    EnvelopeTable::Nodes,
    from,
    to,
    &mut tally,
    &mut moved.nodes,
  )
  .await?;
  rotate_pages::<Secrets>(
    EnvelopeTable::Secrets,
    from,
    to,
    &mut tally,
    &mut moved.secrets,
  )
  .await?;
  rotate_pages::<Checkpoints>(
    EnvelopeTable::Checkpoints,
    from,
    to,
    &mut tally,
    &mut moved.checkpoints,
  )
  .await?;
  rotate_set(
    query::encryption_key::list_secret_providers_by_encryption_key(
      from,
    )
    .await?,
    from,
    to,
    &mut tally,
    &mut moved.secret_providers,
  )
  .await;
  rotate_set(
    dependent_key_providers,
    from,
    to,
    &mut tally,
    &mut moved.key_providers,
  )
  .await;
  rotate_set(
    query::filesystem_provider::list_filesystem_providers_by_encryption_key(
      from,
    )
    .await?,
    from,
    to,
    &mut tally,
    &mut moved.filesystem_providers,
  )
  .await;
  let login_providers =
    query::login_provider::list_login_providers_by_encryption_key(
      from,
    )
    .await?;
  if !super_admin && !login_providers.is_empty() {
    tally.refuse(LoginProviderRecord::NOUN, login_providers.len());
  } else {
    rotate_set(
      login_providers,
      from,
      to,
      &mut tally,
      &mut moved.login_providers,
    )
    .await;
  }
  // Listed first, then checked: a key made the app key after the
  // check only brings TOTP secrets under it that are not listed.
  let users =
    query::user::list_user_records_by_totp_encryption_key(from)
      .await?;
  if !super_admin
    && !users.is_empty()
    && query::encryption_key::is_app_encryption_key(from).await?
  {
    tally.refuse(UserRecord::NOUN, users.len());
  } else {
    rotate_set(users, from, to, &mut tally, &mut moved.users).await;
  }
  // The supporter key, an app secret like the TOTP secrets: not a
  // plain admin's to move off the app key either.
  let supporter_key =
    query::supporter_key::supporter_key_by_encryption_key(from)
      .await?
      .into_iter()
      .collect::<Vec<_>>();
  if !super_admin
    && !supporter_key.is_empty()
    && query::encryption_key::is_app_encryption_key(from).await?
  {
    tally.refuse(SupporterKeyRow::NOUN, supporter_key.len());
  } else {
    rotate_set(
      supporter_key,
      from,
      to,
      &mut tally,
      &mut moved.supporter_key,
    )
    .await;
  }

  tally.finish(moved)
}

/// [rotate_set] over a table's data envelopes under `from`, a page
/// at a time ([Pages]).
async fn rotate_pages<K: EnvelopeKind>(
  table: EnvelopeTable,
  from: &EncryptionKeyId,
  to: &EncryptionKeyId,
  tally: &mut RotationTally,
  moved: &mut u32,
) -> mogh_error::Result<()> {
  let mut pages = Pages::<K>::new(DataKeySet::Under(table, from));
  while let Some(rows) = pages.next().await? {
    rotate_set(rows, from, to, tally, moved).await;
  }
  Ok(())
}

/// One set of the key-wide rotation: each row's envelope moves
/// from `from` onto `to`, the outcome recorded on the tally.
async fn rotate_set<R: RotationRow>(
  rows: Vec<R>,
  from: &EncryptionKeyId,
  to: &EncryptionKeyId,
  tally: &mut RotationTally,
  moved: &mut u32,
) {
  for mut row in rows {
    let result = async {
      match take_listed_envelope(&mut row, from, to).await? {
        Ok(data) => move_envelope(&row, data, from, to).await,
        Err(outcome) => Ok(outcome),
      }
    }
    .await;
    tally.record(R::NOUN, row.name(), result, moved);
  }
}

/// Re-encrypts the envelope keys of every checkpoint of `target`
/// with the new master key, so rotating an entity off an
/// encryption key does not leave its checkpoints pinning (and
/// unrestorable without) the old key. A checkpoint written
/// concurrently (its envelope replaced since it was read) is
/// skipped; checkpoint data never changes after creation, so it
/// was rewrapped by another rotation and rests under that one's
/// key. The checkpoints are walked a page at a time ([Pages]). Each
/// envelope is rewrapped under its own associated data, the
/// checkpoint's id, not the target's.
pub async fn rotate_checkpoint_encryption_keys(
  target: CheckpointTarget,
  new_encryption_key_id: &EncryptionKeyId,
) -> mogh_error::Result<()> {
  let mut pages = Pages::<Checkpoints>::new(DataKeySet::Checkpoints(
    &target,
    new_encryption_key_id,
  ));
  while let Some(checkpoints) = pages.next().await? {
    for DataKey(checkpoint, _) in checkpoints {
      let data = rewrap_data_key(
        &checkpoint.encryption_key.0,
        checkpoint.envelope(),
        &checkpoint.associated_data,
        &new_encryption_key_id.0,
      )
      .await?;
      let landed = query::data_key::rewrap_data_key_if(
        checkpoint.table,
        checkpoint.id,
        new_encryption_key_id,
        &data,
        &checkpoint.key,
      )
      .await?;
      if !landed {
        warn!(
          "Skipped rotating checkpoint '{}' onto key '{}': it was \
          written during the rotation",
          checkpoint.name, new_encryption_key_id.0
        );
      }
    }
  }
  Ok(())
}
