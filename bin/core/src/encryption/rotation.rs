//! Key rotations: moving the envelope-holding rows (nodes,
//! secrets, checkpoints, provider credentials, users' TOTP
//! secrets) onto another master key — container-wide (a
//! filesystem's or environment's key) or key-wide (everything
//! under one key).
//!
//! Every rotation reads a row's envelope, rewraps it in Rust and
//! writes it back outside any transaction, so each write is a
//! compare-and-swap on the wrapped DEK it read (the `*_if` query
//! functions): a row written concurrently keeps its new envelope
//! and is skipped, never overwritten with the rewrapped old one.

use cicada_client::entities::{
  EncryptedData,
  checkpoint::{CheckpointRecord, CheckpointTarget},
  encryption_key::EncryptionKeyId,
  environment::EnvironmentId,
  filesystem::FilesystemId,
  filesystem_provider::FilesystemProviderRecord,
  key_provider::KeyProviderRecord,
  login_provider::LoginProviderRecord,
  node::NodeRecord,
  secret::SecretRecord,
  secret_provider::SecretProviderRecord,
  user::UserRecord,
};
use mogh_error::{
  AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};

use crate::db::query;

use super::{envelope::rotate_encryption_key, keys::encryption_keys};

/// A row holding an envelope under a master key, as the rotations
/// see it: implemented by the node / secret / checkpoint records
/// (their data envelope), the four provider records (their
/// inline credential; login providers: their client secret) and
/// the user records (their TOTP secret).
trait RotationRow {
  const NOUN: &'static str;
  fn name(&self) -> &str;
  /// The associated data the envelope was encrypted with (the
  /// owning row's id).
  fn associated_data(&self) -> &String;
  /// The key the envelope currently rests under.
  fn encryption_key(&self) -> Option<&EncryptionKeyId>;
  /// Takes the envelope to rotate, if the row holds one.
  async fn take_envelope(
    &mut self,
  ) -> mogh_error::Result<Option<EncryptedData>>;
  /// The checkpoints to move ahead of the row (none for
  /// checkpoints and credentials).
  fn checkpoint_target(&self) -> Option<CheckpointTarget> {
    None
  }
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

impl RotationRow for NodeRecord {
  const NOUN: &'static str = "node";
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
    Some(CheckpointTarget::Node(self.id.clone()))
  }
  async fn write_if(
    &self,
    key: &EncryptionKeyId,
    data: EncryptedData,
    expected_key: &str,
  ) -> mogh_error::Result<bool> {
    query::node::update_node_data_if(
      &self.id,
      key,
      data,
      expected_key,
    )
    .await
  }
}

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
    query::secret::update_secret_data_if(
      &self.id,
      key,
      data,
      expected_key,
    )
    .await
  }
}

impl RotationRow for CheckpointRecord {
  const NOUN: &'static str = "checkpoint";
  fn name(&self) -> &str {
    &self.name
  }
  fn associated_data(&self) -> &String {
    self.target.associated_data()
  }
  fn encryption_key(&self) -> Option<&EncryptionKeyId> {
    Some(&self.encryption_key)
  }
  async fn take_envelope(
    &mut self,
  ) -> mogh_error::Result<Option<EncryptedData>> {
    // The envelope is not optional on checkpoints; leave an empty
    // one behind rather than clone the (file sized) contents.
    Ok(Some(std::mem::replace(
      &mut self.data,
      EncryptedData {
        key: String::new(),
        key_nonce: String::new(),
        data: String::new(),
        data_nonce: String::new(),
      },
    )))
  }
  async fn write_if(
    &self,
    key: &EncryptionKeyId,
    data: EncryptedData,
    expected_key: &str,
  ) -> mogh_error::Result<bool> {
    query::checkpoint::update_checkpoint_data_if(
      &self.id,
      key,
      data,
      expected_key,
    )
    .await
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
    query::secret_provider::get_secret_provider_credential(&self.id)
      .await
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
    query::key_provider::get_key_provider_credential(&self.id).await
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
    query::filesystem_provider::get_filesystem_provider_credential(
      &self.id,
    )
    .await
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
    query::login_provider::get_login_provider_credential(&self.id)
      .await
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
  /// The row was written concurrently, after its envelope was
  /// read: the write-back was skipped and the row keeps the
  /// envelope (and key) of that write.
  Skipped,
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
  let data = rotate_encryption_key(
    &from.0,
    data,
    row.associated_data(),
    &to.0,
  )
  .await?;
  Ok(if row.write_if(to, data, &expected_key).await? {
    Moved::Yes
  } else {
    Moved::Skipped
  })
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
  let nodes =
    query::node::list_unrotated_nodes(filesystem, new_key).await?;
  rotate_all_onto_key(nodes, new_key, "filesystem").await
}

/// Rotate the given nodes onto `new_key`. Same failure posture as
/// [rotate_all_onto_key]. Anything left behind keeps showing in the
/// destination's `unrotated_nodes` count.
/// Returns the number of nodes rotated.
pub async fn rotate_nodes_onto_key(
  nodes: Vec<NodeRecord>,
  new_key: &EncryptionKeyId,
) -> mogh_error::Result<u32> {
  rotate_all_onto_key(nodes, new_key, "filesystem").await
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
  let secrets =
    query::secret::list_unrotated_secrets(environment, new_key)
      .await?;
  rotate_all_onto_key(secrets, new_key, "environment").await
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

/// One entity of a filesystem / environment wide key rotation.
/// Checkpoints move first, the entity row last, so the entity's
/// differing key keeps it in the rotation set until everything
/// under it has moved.
async fn rotate_row_onto_key<R: RotationRow>(
  mut row: R,
  new_key: &EncryptionKeyId,
) -> mogh_error::Result<Moved> {
  let Some(data) = row.take_envelope().await? else {
    return Ok(Moved::Nothing);
  };
  let old_key = row.encryption_key().cloned().with_context(|| {
    format!("{} has data but no encryption key", R::NOUN)
  })?;
  if let Some(target) = row.checkpoint_target() {
    rotate_checkpoint_encryption_keys(
      target,
      row.associated_data(),
      new_key,
    )
    .await?;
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
/// unrotated count keeps showing it). Returns the number of
/// entities rotated.
async fn rotate_all_onto_key<R: RotationRow>(
  rows: Vec<R>,
  new_key: &EncryptionKeyId,
  container: &str,
) -> mogh_error::Result<u32> {
  // The target key must be usable before touching any rows.
  encryption_keys()
    .get_or_insert(&new_key.0)
    .await
    .map_err(|e| e.error.context("Encryption key is not usable"))?;
  let noun = R::NOUN;
  let total = rows.len() as u32;
  let mut rotated = 0u32;
  let mut first_error: Option<mogh_error::Error> = None;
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

/// The envelope-holding rows moved by a key-wide rotation
/// ([RotateEncryptionKey](cicada_client::api::write::RotateEncryptionKey));
/// reference-only rows (no data under the key) are re-pointed
/// separately by the resolver.
#[derive(Default)]
pub struct KeyContentsMoved {
  pub nodes: u32,
  pub secrets: u32,
  pub checkpoints: u32,
  pub secret_providers: u32,
  pub key_providers: u32,
  pub filesystem_providers: u32,
  pub login_providers: u32,
  pub users: u32,
}

/// Shared failure posture for the key-wide rotation sets, like
/// [rotate_all_onto_key]: a row that fails to move keeps its
/// previous key and does not stop the run (moved rows stay moved);
/// the first error surfaces after every set has been attempted,
/// and re-running the rotation moves the remainder. A row written
/// concurrently (skipped) counts the same way: it still holds
/// data under the old key, so the key is not free until a re-run
/// moves it.
#[derive(Default)]
struct RotationTally {
  failed: u32,
  skipped: u32,
  first_error: Option<mogh_error::Error>,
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

  fn finish(
    self,
    moved: KeyContentsMoved,
  ) -> mogh_error::Result<KeyContentsMoved> {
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
/// secrets, checkpoints, the four provider credential kinds and
/// the users' TOTP secrets. `dependent_key_providers` is the
/// (already validated) list of key providers bootstrapped by
/// `from`. Both keys must already be loaded and usable. See
/// [RotationTally] for the failure posture.
///
/// TOTP secrets never rest under a Memory key (see
/// [holds_totp_secrets](query::user::holds_totp_secrets)): with any
/// under `from`, such a `to` is refused (400) before a row moves.
///
/// Unlike the filesystem / environment wide rotations this moves
/// checkpoints by their own key, not per owning entity: a
/// key-wide rotation must touch exactly the rows under `from`,
/// never a checkpoint already resting under a third key.
pub async fn rotate_key_contents(
  from: &EncryptionKeyId,
  to: &EncryptionKeyId,
  dependent_key_providers: Vec<KeyProviderRecord>,
) -> mogh_error::Result<KeyContentsMoved> {
  let mut moved = KeyContentsMoved::default();
  let mut tally = RotationTally::default();

  let totp_users =
    query::user::list_user_records_by_totp_encryption_key(from)
      .await?;
  if !totp_users.is_empty() {
    let to_key =
      query::encryption_key::get_encryption_key(&to.0).await?;
    if !query::user::holds_totp_secrets(to_key.kind) {
      return Err(
        anyhow!(
          "Key '{}' holds the TOTP secrets of {} user(s), which \
          can't move onto the {} key '{}': TOTP secrets need a \
          Database, Disk or External key",
          from.0,
          totp_users.len(),
          to_key.kind,
          to_key.name
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
  }

  rotate_set(
    query::encryption_key::list_node_records_by_encryption_key(from)
      .await?,
    from,
    to,
    &mut tally,
    &mut moved.nodes,
  )
  .await;
  rotate_set(
    query::encryption_key::list_secret_records_by_encryption_key(
      from,
    )
    .await?,
    from,
    to,
    &mut tally,
    &mut moved.secrets,
  )
  .await;
  rotate_set(
    query::encryption_key::list_checkpoint_records_by_encryption_key(
      from,
    )
    .await?,
    from,
    to,
    &mut tally,
    &mut moved.checkpoints,
  )
  .await;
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
  rotate_set(
    query::login_provider::list_login_providers_by_encryption_key(
      from,
    )
    .await?,
    from,
    to,
    &mut tally,
    &mut moved.login_providers,
  )
  .await;
  rotate_set(totp_users, from, to, &mut tally, &mut moved.users)
    .await;

  tally.finish(moved)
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
      match row.take_envelope().await? {
        Some(data) => move_envelope(&row, data, from, to).await,
        None => Ok(Moved::Nothing),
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
/// key.
pub async fn rotate_checkpoint_encryption_keys(
  target: CheckpointTarget,
  associated_data: &str,
  new_encryption_key_id: &EncryptionKeyId,
) -> mogh_error::Result<()> {
  let checkpoints =
    query::checkpoint::list_checkpoint_records(target).await?;
  for checkpoint in checkpoints {
    if checkpoint.encryption_key.0 == new_encryption_key_id.0 {
      continue;
    }
    let expected_key = checkpoint.data.key.clone();
    let data = rotate_encryption_key(
      &checkpoint.encryption_key.0,
      checkpoint.data,
      &associated_data,
      &new_encryption_key_id.0,
    )
    .await?;
    let landed = query::checkpoint::update_checkpoint_data_if(
      &checkpoint.id,
      new_encryption_key_id,
      data,
      &expected_key,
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
  Ok(())
}
