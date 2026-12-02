//! Cheap change detection for secret-dependent mount contents.
//!
//! The reads that return secret values (GetEnvironmentEnvFile,
//! GetEnvironmentSecrets, interpolated GetNode) are audited by Core as content reads, so
//! the sync loops only make them when something they depend on
//! moved: Core's GetEnvironmentsFingerprint hashes the
//! environments' secret material — the resolved environment ids,
//! local secrets, mapping chains and the mappings' remote store
//! state — without reading any value.

use anyhow::Context as _;
use cicada_client::api::read::GetEnvironmentsFingerprint;

use crate::options::Transport;

/// The environments' fingerprint, and whether it is volatile: a
/// volatile fingerprint can hold still while served values change
/// (some mapping's remote state is not fingerprintable), so
/// callers must fall back to reading contents every sync.
///
/// With `keys`, the fingerprint is for the local secrets with these
/// names only: a change of a different local secret does not move
/// it. Each change of a secret mapping of the environments moves
/// it. A Core that does not know `keys` gives the fingerprint of
/// each secret.
#[instrument(
  "EnvironmentsFingerprint",
  skip_all,
  fields(
    transport = ?transport,
    environments = environments.join(","),
  )
)]
pub fn fingerprint(
  transport: Transport,
  environments: &[String],
  keys: &[String],
) -> anyhow::Result<(String, bool)> {
  let response = crate::api(transport)
    .read(GetEnvironmentsFingerprint {
      environments: environments.to_vec(),
      keys: keys.to_vec(),
    })
    .context("Failed to get environments fingerprint")?;
  Ok((response.fingerprint, response.volatile))
}
