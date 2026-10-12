//! What a path reads, resolved the way the environment's env file
//! export resolves the name (see
//! [crate::api::read::secret::resolved_environment_entries]): the
//! addressed environment's own stored secret, then the values of
//! its secret mappings in position order, then its parent's the
//! same way, up to the root. A stored secret is served with its
//! checkpoint chain; a value a mapping resolves has no history, so
//! it is served as one version, derived from the mapping's remote
//! state ([mapped_version]). An environment itself is versioned by
//! its fingerprint ([environment_state]).

use std::fmt::Write as _;

use cicada_client::entities::{
  Iso8601Timestamp,
  environment::{EnvironmentId, EnvironmentRecord},
  secret_mapping::SecretMappingRecord,
  secret_provider::SecretProviderRecord,
};
use mogh_error::AddStatusCodeError as _;
use tracing::debug;

use crate::{
  db::{query, records::SecretRecord},
  secret_providers::SecretValue,
};

use super::chain;

/// What the path reads for a name.
pub(super) enum Effective {
  /// A stored secret: the nearest active one up the tree that no
  /// mapping below it outranks. Its versions are its checkpoints.
  Stored(Box<SecretRecord>),
  /// A value a secret mapping of the addressed environment or of
  /// an ancestor resolves: one version, with no history and no
  /// metadata beyond the mapping's own.
  Mapped(Mapped),
}

/// A value resolved through a secret mapping, see
/// [Effective::Mapped].
pub(super) struct Mapped {
  /// When the mapping was last configured: the version's time,
  /// since the remote value carries none.
  pub updated_at: Iso8601Timestamp,
  /// The one version the value is served as, see
  /// [mapped_version].
  pub version: i32,
  pub value: SecretValue,
}

/// Resolves `name` for the addressed environment like its env file
/// export does: its own stored secret, its own mappings by
/// position, then its parent's the same way, up to the root. None
/// when nothing serves the name. An archived (soft deleted) secret
/// is never what the path reads, like in the export: the callers
/// serving its old versions look it up themselves. A mapping that
/// fails to resolve fails the read with the failure's status
/// ([mapping_failure]), like the export.
///
/// A Path mode mapping resolves a nested name (`db/password`) the
/// way an interpolation placeholder does, although the export's
/// enumeration, which the map read and the LIST serve, lists the
/// location's direct names only.
pub(super) async fn find_effective(
  environment: &EnvironmentRecord,
  name: &str,
) -> mogh_error::Result<Option<Effective>> {
  let chain = chain(environment).await?;
  let stored =
    query::secret::find_active_secret_in_chain(&chain, name).await?;
  // The mappings outranking the stored secret: those of the
  // environments below it (nearer the addressed one), which the
  // resolution tries before an ancestor's stored secret; the
  // stored secret's own environment tries its own secret first.
  // Without a stored secret, every environment's. A name the env
  // file export cannot carry is one its mappings never serve
  // (`representable_env_name`): the map read lists no such entry,
  // so the path read serves none either.
  let below: &[EnvironmentId] = match &stored {
    _ if !crate::env_file::representable_env_name(name) => &[],
    Some(secret) => chain
      .iter()
      .position(|id| *id == secret.environment)
      .map(|at| &chain[at + 1..])
      .unwrap_or(&chain),
    None => &chain,
  };
  if !below.is_empty() {
    let chains =
      query::secret_mapping::mappings_for_environments(below).await?;
    let names = [name.to_string()];
    for id in below.iter().rev() {
      let Some(mappings) = chains.get(&id.0) else {
        continue;
      };
      for (mapping, provider) in mappings {
        let mut values =
          crate::secret_providers::resolve_mapping_names(
            mapping, provider, &names,
          )
          .await
          .map_err(|e| mapping_failure(e, mapping, "resolve"))?;
        if let Some(value) = values.remove(name) {
          return Ok(Some(Effective::Mapped(Mapped {
            updated_at: mapping.updated_at,
            version: mapped_version(mapping, provider).await,
            value,
          })));
        }
      }
    }
  }
  Ok(stored.map(|secret| Effective::Stored(Box::new(secret))))
}

/// A secret mapping's failure as the KV surface reports it, naming
/// the mapping and keeping the failure's status, as the env file
/// export does: a provider credential under a key awaiting
/// initialization is the 409 a stored secret under that key gets,
/// an unreachable key's KMS a 503, a refusal of the remote store a
/// 400, and the Cicada provider hop limit a 508.
pub(super) fn mapping_failure(
  e: mogh_error::Error,
  mapping: &SecretMappingRecord,
  what: &str,
) -> mogh_error::Error {
  e.error
    .context(format!(
      "Secret mapping '{}' failed to {what}",
      mapping.name
    ))
    .status_code(e.status)
}

/// The version a mapped value is served as: derived from the
/// mapping's remote state, the metadata the environments'
/// fingerprint hashes (see
/// [crate::secret_providers::mapping_remote_state]), so it changes
/// when the remote store's state does, and a Vault provider on
/// another Core following this value through its metadata
/// refetches it then. The same state gives the same number on
/// every Core and across restarts. While the state is unavailable
/// (the fingerprint would be volatile) the number follows the
/// clock ([volatile_version]), so such a follower keeps
/// refetching.
async fn mapped_version(
  mapping: &SecretMappingRecord,
  provider: &SecretProviderRecord,
) -> i32 {
  let mut input = format!("mapping {}\n", mapping.id.0);
  match crate::secret_providers::mapping_remote_state(
    mapping, provider,
  )
  .await
  {
    Ok(state) => {
      for (key, value) in state {
        // Debug-escaped: a remote name is arbitrary text and must
        // not alias another input line.
        writeln!(input, "remote {key:?} {value:?}").ok();
      }
      state_version(&input)
    }
    Err(e) => {
      debug!(
        "Secret mapping '{}' remote state unavailable, its version follows the clock | {:#}",
        mapping.name, e.error
      );
      volatile_version(&input)
    }
  }
}

/// How often a version derived from no remote state moves.
const VOLATILE_BUCKET_SECS: u64 = 60;

/// [state_version] of the input and the current
/// [VOLATILE_BUCKET_SECS] long bucket of the clock.
fn volatile_version(input: &str) -> i32 {
  let bucket = std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .map(|since| since.as_secs() / VOLATILE_BUCKET_SECS)
    .unwrap_or(0);
  state_version(&format!("{input}volatile {bucket}\n"))
}

/// A version number derived from a state description: the first
/// 31 bits of its SHA-256, a positive integer like Vault's version
/// numbers, and never 0, which names the current version on a read
/// and "create only" in a `cas` write.
pub(super) fn state_version(input: &str) -> i32 {
  use sha2::Digest as _;
  let digest = sha2::Sha256::digest(input.as_bytes());
  let number =
    u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]])
      & 0x7fff_ffff;
  if number == 0 { 1 } else { number as i32 }
}

/// What an environment reports at its own level, in the map read's
/// metadata and at `GET metadata/<environment>`.
pub(super) struct EnvironmentState {
  /// A version derived from the environments' fingerprint (see
  /// [crate::api::read::secret::environments_state]), so it moves
  /// when a stored secret, a mapping, a provider or a remote store
  /// along the ancestor chain changes, and a Vault provider on
  /// another Core reading the environment in Map mode refetches it
  /// then; while the fingerprint is volatile it follows the clock
  /// ([volatile_version]).
  pub version: i32,
  /// The latest change among the stored secrets, mappings and
  /// providers along the chain, else the environment's own.
  pub updated_at: Iso8601Timestamp,
  /// Whether anything serves the environment at all: a stored
  /// secret or a mapping along its chain.
  pub populated: bool,
}

pub(super) async fn environment_state(
  environment: &EnvironmentRecord,
) -> mogh_error::Result<EnvironmentState> {
  let environments = query::environment::expand_with_ancestors(
    std::slice::from_ref(&environment.id),
  )
  .await?;
  let (fingerprint, updated_at) =
    crate::api::read::secret::environments_state(&environments)
      .await?;
  let input = format!("fingerprint {}\n", fingerprint.fingerprint);
  let version = if fingerprint.volatile {
    volatile_version(&input)
  } else {
    state_version(&input)
  };
  Ok(EnvironmentState {
    version,
    populated: updated_at.is_some(),
    updated_at: updated_at.unwrap_or(environment.updated_at),
  })
}
