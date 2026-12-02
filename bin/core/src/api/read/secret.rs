use std::collections::HashMap;

use cicada_client::api::read::{
  EnvironmentSecretEntry, FindSecret, GetEnvironmentEnvFile,
  GetEnvironmentEnvFileResponse, GetEnvironmentSecrets,
  GetEnvironmentsFingerprint, GetEnvironmentsFingerprintResponse,
  GetSecret, GetSecretInfo, ListArchivedSecrets, ListSecrets,
  ListSecretsResponse, UnreadSecretMapping,
};
use cicada_client::entities::{
  Iso8601Timestamp,
  capability::Capability,
  environment::{EnvironmentId, EnvironmentRecord},
};
use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};
use mogh_resolver::Resolve;

use crate::{
  api::read::ReadArgs,
  auth::middleware::Client,
  db::{
    query,
    sql::{Page, Sort, ids_uuid},
  },
  encryption::{
    decrypt_secret, into_plain, read_secret, strict_secret_value,
  },
  env_file::EnvFileEntry,
  permission::{
    Access, ensure_permission, hide_archived_in_environment,
    permitted_environment,
  },
};

/// An environment export's (or the fingerprint's) refusal of the
/// environments it named, which its error carries: the 404 of the
/// first reference no active environment has (to an unscoped
/// client), or the 403 of every reference the client may not read
/// (to a scoped client, missing ones included, see
/// [permitted_environment]), each named once as the request gave
/// it. The client reads the error as it always did; the read
/// dispatch finds it in the error to record each refusal on the
/// refused environment's own record (see
/// `super::record_refused_export`), never the whole list on the
/// record of every environment named.
#[derive(Debug)]
pub(crate) enum EnvironmentRefusal {
  Missing(String),
  Denied(Vec<String>),
}

impl std::fmt::Display for EnvironmentRefusal {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      EnvironmentRefusal::Missing(reference) => {
        write!(f, "Failed to find environment '{reference}'")
      }
      EnvironmentRefusal::Denied(references) => write!(
        f,
        "Permission denied for secret read in environments: {}",
        references.join(", ")
      ),
    }
  }
}

impl std::error::Error for EnvironmentRefusal {}

impl EnvironmentRefusal {
  fn status(&self) -> StatusCode {
    match self {
      EnvironmentRefusal::Missing(_) => StatusCode::NOT_FOUND,
      EnvironmentRefusal::Denied(_) => StatusCode::FORBIDDEN,
    }
  }

  fn into_error(self) -> mogh_error::Error {
    let status = self.status();
    mogh_error::anyhow::Error::new(self).status_code(status)
  }

  /// Whether the refusal is of `reference` itself (as the request
  /// gave it).
  pub(crate) fn refuses(&self, reference: &str) -> bool {
    match self {
      EnvironmentRefusal::Missing(missing) => missing == reference,
      EnvironmentRefusal::Denied(denied) => {
        denied.iter().any(|denied| denied == reference)
      }
    }
  }

  /// The error recorded for a refused environment: the refusal of
  /// that environment alone, which the record targets.
  pub(crate) fn own_error(&self) -> mogh_error::Error {
    match self {
      EnvironmentRefusal::Missing(_) => {
        anyhow!("Failed to find environment")
      }
      EnvironmentRefusal::Denied(_) => {
        anyhow!("Permission denied for secret read")
      }
    }
    .status_code(self.status())
  }

  /// The error recorded for the request's other environments,
  /// which were not read because of the refused ones.
  pub(crate) fn others_error(&self) -> mogh_error::Error {
    match self {
      EnvironmentRefusal::Missing(_) => anyhow!(
        "Not read: another environment of the request was not found"
      ),
      EnvironmentRefusal::Denied(_) => anyhow!(
        "Not read: another environment of the request was refused"
      ),
    }
    .status_code(self.status())
  }
}

/// Resolve each environment reference (id or path; it must exist
/// and be active) in order, and check the client is granted secret
/// read on every one, refused as an [EnvironmentRefusal] naming
/// each refused reference once. To a scoped client a missing
/// environment is refused just like an ungranted one (403, see
/// [permitted_environment]) unless it is an id the client is
/// granted; those, and unscoped clients, get the 404. An
/// environment named again stays in the list: the readers keep it
/// once, at its first place (see [first_places],
/// [expand_requested]).
async fn resolve_permitted_environments(
  client: &Client,
  references: &[String],
) -> mogh_error::Result<Vec<EnvironmentRecord>> {
  let access = Access::of(client).await?;
  let resolved =
    query::environment::resolve_environment_refs(references).await?;
  let mut environments = Vec::with_capacity(references.len());
  let mut denied: Vec<String> = Vec::new();
  for (reference, environment) in references.iter().zip(resolved) {
    match environment {
      Some(environment)
        if access.allows(Capability::SecretRead, &environment.id) =>
      {
        environments.push(environment)
      }
      None
        if !access.hides_missing::<EnvironmentId>(
          Capability::SecretRead,
          reference,
        ) =>
      {
        return Err(
          EnvironmentRefusal::Missing(reference.clone()).into_error(),
        );
      }
      _ => {
        if !denied.contains(reference) {
          denied.push(reference.clone())
        }
      }
    }
  }
  if !denied.is_empty() {
    return Err(EnvironmentRefusal::Denied(denied).into_error());
  }
  Ok(environments)
}

/// Merge entries with interpolation's priority — per name, the
/// last environment holding it wins; within an environment local
/// secrets outrank the mapping chain, and chain mappings win by
/// ascending position. Weakest sources insert first: per
/// environment the chain in reverse position order, then the
/// local secrets, environments in request order.
fn merge_entries(
  environments: Vec<(Vec<Vec<EnvFileEntry>>, Vec<EnvFileEntry>)>,
) -> HashMap<String, EnvFileEntry> {
  let mut merged = HashMap::new();
  for (chain, locals) in environments {
    for entries in chain.into_iter().rev() {
      for entry in entries {
        merged.insert(entry.name.clone(), entry);
      }
    }
    for entry in locals {
      merged.insert(entry.name.clone(), entry);
    }
  }
  merged
}

impl Resolve<ReadArgs> for ListSecrets {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // A UI listing: periphery reads rendered content (env files,
    // interpolated nodes), never the secret inventory.
    client.users_only()?;
    // Clients only list secrets in the environments they hold
    // `secret:list` on: a request naming environments is narrowed
    // to those, a request naming none lists them all (and nothing
    // when there are none — an empty filter would mean every
    // environment).
    let environments =
      match Access::of(client).await?.ids(Capability::SecretList) {
        None => self.environments,
        Some(granted) => {
          let environments = if self.environments.is_empty() {
            granted.into_iter().map(EnvironmentId).collect()
          } else {
            self
              .environments
              .into_iter()
              .filter(|environment| granted.contains(&environment.0))
              .collect::<Vec<_>>()
          };
          if environments.is_empty() {
            return Ok(ListSecretsResponse::default());
          }
          environments
        }
      };
    let (mapped, unread_mappings) = if self.local_only {
      (Vec::new(), Vec::new())
    } else {
      mapped_names(&environments).await?
    };
    let secrets = query::secret::list_secrets_with_mapped(
      &environments,
      &mapped,
      &self.terms,
      Page::api(self.limit, self.page),
      Sort::api(self.sort_by, self.sort_desc),
    )
    .await?;
    Ok(ListSecretsResponse {
      secrets,
      unread_mappings,
    })
  }
}

/// How many secret mappings ListSecrets reads at once: a listing of
/// many environments waits for its slowest provider, not for the
/// sum of them, without asking every provider at once.
const CONCURRENT_MAPPING_READS: usize = 8;

/// The names the secret mappings of `environments` (every active
/// environment for an empty list) serve, for ListSecrets: each
/// environment's own mappings (inherited names are not listed, as
/// for stored secrets), read by the rule the Vault API's LIST reads
/// them by (`secret_providers::served_names`: the provider cache,
/// else the remote store; the names an env file cannot carry left
/// out), each name once per environment, the lowest position's
/// (as the export resolves it). A mapping that cannot be read fails
/// nothing: its names are missing, and it is returned beside them
/// with its failure as the Vault API reports it
/// (`secret_providers::mapping_failure`).
async fn mapped_names(
  environments: &[EnvironmentId],
) -> mogh_error::Result<(
  Vec<query::secret::MappedName>,
  Vec<UnreadSecretMapping>,
)> {
  use futures_util::{StreamExt as _, stream};
  use std::collections::HashSet;

  let served =
    query::secret_mapping::mapped_environments(environments).await?;
  let chains =
    query::secret_mapping::mappings_for_environments(&served).await?;
  // Every mapping of every chain, in chain order per environment.
  let mappings = served
    .iter()
    .filter_map(|environment| chains.get(&environment.0))
    .flatten()
    .collect::<Vec<_>>();
  // The futures collected first: a closure in the stream's type
  // would be asked to be general over the borrows' lifetimes.
  let reads = mappings
    .iter()
    .map(|(mapping, provider)| {
      crate::secret_providers::served_names(mapping, provider)
    })
    .collect::<Vec<_>>();
  let read = stream::iter(reads)
    .buffered(CONCURRENT_MAPPING_READS)
    .collect::<Vec<_>>()
    .await;
  let mut mapped = Vec::new();
  let mut unread = Vec::new();
  let mut claimed: HashSet<(&str, String)> = HashSet::new();
  for ((mapping, _), names) in mappings.iter().zip(read) {
    match names {
      Ok(names) => {
        let environment =
          crate::db::sql::id_uuid(&mapping.environment)?;
        let mapping_id = crate::db::sql::id_uuid(&mapping.id)?;
        for name in names {
          if claimed
            .insert((mapping.environment.0.as_str(), name.clone()))
          {
            mapped.push(query::secret::MappedName {
              environment,
              name,
              mapping: mapping_id,
            });
          }
        }
      }
      Err(e) => {
        let e = crate::secret_providers::mapping_failure(
          e,
          mapping,
          "enumerate",
        );
        unread.push(UnreadSecretMapping {
          mapping: mapping.id.clone(),
          mapping_name: mapping.name.clone(),
          environment: mapping.environment.clone(),
          environment_name: mapping.environment_name.clone(),
          status: e.status.as_u16(),
          error: format!("{:#}", e.error),
        });
      }
    }
  }
  Ok((mapped, unread))
}

impl Resolve<ReadArgs> for GetSecretInfo {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Secret metadata (no data envelope), scoped like ListSecrets:
    // users only, granted environments only.
    client.users_only()?;
    let secret =
      query::secret::get_secret_list_item(&self.id.0).await?;
    ensure_permission(
      client,
      Capability::SecretList,
      &secret.environment,
    )
    .await?;
    // An archived secret (or one in an archived environment) is
    // the archive's: admins only.
    hide_archived_in_environment(
      client,
      secret.archived.is_some(),
      &secret.environment,
      "No secret found with given ID",
    )
    .await?;
    Ok(secret)
  }
}

impl Resolve<ReadArgs> for GetSecret {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let secret = query::secret::get_secret(&self.id.0).await?;
    ensure_permission(
      client,
      Capability::SecretRead,
      &secret.environment,
    )
    .await?;
    // An archived secret (or one in an archived environment) is
    // the archive's: admins only.
    hide_archived_in_environment(
      client,
      secret.archived.is_some(),
      &secret.environment,
      "No secret found with given ID",
    )
    .await?;
    // 409 for a value under a key awaiting initialization, never a
    // `data: null` read as an empty secret (see read_secret).
    read_secret(secret).await
  }
}

impl Resolve<ReadArgs> for FindSecret {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Resolve the environment first so the permission check runs
    // before the secret lookup can disclose existence, and look the
    // secret up in the very environment the check passed on.
    let access = Access::of(client).await?;
    let environment = permitted_environment(
      &access,
      Capability::SecretRead,
      &self.environment,
    )
    .await?;
    let secret =
      query::secret::find_secret(&self.name, &environment.id).await?;
    read_secret(secret).await
  }
}

impl Resolve<ReadArgs> for GetEnvironmentEnvFile {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let entries = merged_environment_entries(
      client,
      &self.environments,
      self.local_only,
      &self.keys,
    )
    .await?;
    Ok(GetEnvironmentEnvFileResponse {
      env_file: crate::env_file::serialize(entries)?,
    })
  }
}

impl Resolve<ReadArgs> for GetEnvironmentSecrets {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // The env file export's merge, handed over unrendered. Mapping
    // entries env syntax cannot carry are dropped by the merge, and
    // local secret names are held to it on every write path
    // (validate_secret_name, and the env file import's parse);
    // what a consumer can do with a name (eg. use it as a file
    // name) is its own concern.
    Ok(
      merged_environment_entries(
        client,
        &self.environments,
        self.local_only,
        &self.keys,
      )
      .await?
      .into_iter()
      .map(|entry| EnvironmentSecretEntry {
        name: entry.name,
        value: entry.value,
        description: entry.description,
      })
      .collect(),
    )
  }
}

/// The merged secret entries of `references` (environment ids or
/// paths, applied in order), sorted by name, after resolving the
/// environments and checking the client is granted every one.
/// Shared by the env file export and the structured export, so
/// both serve the same entries: mapping-resolved ones included
/// unless `local_only`, local secrets outranking the mapping chain
/// within an environment, later environments winning collisions.
///
/// Each requested environment is expanded to its ancestor chain
/// (root first) beneath it, so a child's export carries what it
/// inherits, annotated `via environment '<path>'`. `local_only`
/// reads the requested environments alone: it feeds the import
/// round trips, which must never copy a parent's value into the
/// child.
///
/// With `keys`, the result has only the entries with these names
/// ([resolved_environment_entries]).
async fn merged_environment_entries(
  client: &Client,
  references: &[String],
  local_only: bool,
  keys: &[String],
) -> mogh_error::Result<Vec<EnvFileEntry>> {
  if references.is_empty() {
    return Err(
      anyhow!("No environments given")
        .status_code(StatusCode::BAD_REQUEST),
    );
  }
  let requested =
    resolve_permitted_environments(client, references).await?;
  resolved_environment_entries(requested, local_only, keys).await
}

/// [merged_environment_entries] after the permission checks: the
/// resolution itself, on environments the caller resolved and is
/// granted, sorted by name. Shared with the Vault compatible API's
/// environment map read, which serves one environment exactly as
/// its env file export resolves it.
///
/// With `keys`, the result has only the entries with these names.
/// Core does not read the other local secrets from the database,
/// and does not decrypt them. An entry of a secret mapping with a
/// different name is not in the result. If `keys` is empty, the
/// result has each entry.
pub(crate) async fn resolved_environment_entries(
  requested: Vec<EnvironmentRecord>,
  local_only: bool,
  keys: &[String],
) -> mogh_error::Result<Vec<EnvFileEntry>> {
  let environments = if local_only {
    first_places(requested)
      .into_iter()
      .map(|environment| (environment, false))
      .collect()
  } else {
    // Each environment (and ancestor) once, at its first place.
    expand_requested(requested).await?
  };
  // The names that the request selects, for the entries of the
  // mappings: the query has the filter for the local secrets.
  let selected = keys
    .iter()
    .map(String::as_str)
    .collect::<std::collections::HashSet<_>>();
  let chains = if local_only {
    HashMap::new()
  } else {
    query::secret_mapping::mappings_for_environments(
      &environments
        .iter()
        .map(|(environment, _)| environment.id.clone())
        .collect::<Vec<_>>(),
    )
    .await?
  };
  // Every environment's local secrets in one query.
  let mut secrets_by_environment =
    query::secret::list_environments_secrets(
      &environments
        .iter()
        .map(|(environment, _)| environment.id.clone())
        .collect::<Vec<_>>(),
      keys,
    )
    .await?;
  let mut sources = Vec::with_capacity(environments.len());
  for (environment, inherited) in &environments {
    // An inherited entry's comment says where it comes from,
    // above the entry's own description.
    let annotate = |description: String| -> String {
      if !inherited {
        return description;
      }
      let via = format!("via environment '{}'", environment.path);
      if description.is_empty() {
        via
      } else {
        format!("{via}\n{description}")
      }
    };
    // The mapping chain in ascending position order, one entry
    // list per mapping.
    let mut chain_entries = Vec::new();
    if let Some(chain) = chains.get(&environment.id.0) {
      for (mapping, provider) in chain {
        // The enumeration's status is kept, as the interpolation
        // keeps it: a provider credential under a key awaiting
        // initialization is the 409 a local secret under that key
        // gets, an unreachable key's KMS a 503, a refusal of the
        // remote store a 400.
        let values = crate::secret_providers::fetch_mapping_entries(
          mapping, provider,
        )
        .await
        .map_err(|e| {
          e.error
            .context(format!(
              "Secret mapping '{}' failed to enumerate",
              mapping.name
            ))
            .status_code(e.status)
        })?;
        let mut entries = Vec::with_capacity(values.len());
        for (name, value) in values {
          // A name that the request does not select.
          if !selected.is_empty() && !selected.contains(name.as_str())
          {
            continue;
          }
          // Remote stores allow names env syntax cannot round
          // trip; one such name must not fail the whole export.
          if !crate::env_file::representable_env_name(&name) {
            warn!(
              "Skipping entry {name:?} from secret mapping '{}': not representable in env file syntax",
              mapping.name
            );
            continue;
          }
          entries.push(EnvFileEntry {
            name,
            value: into_plain(value),
            description: annotate(format!(
              "via secret mapping '{}'",
              mapping.name
            )),
            ..Default::default()
          });
        }
        chain_entries.push(entries);
      }
    }
    // Taken: every environment is listed once (see [first_places]
    // and [expand_requested]).
    let secrets = secrets_by_environment
      .remove(&environment.id.0)
      .unwrap_or_default();
    let mut locals = Vec::with_capacity(secrets.len());
    for secret in secrets {
      let secret = decrypt_secret(secret).await?;
      // Decrypt strictly: silently exporting a secret without
      // its value (its encryption key awaiting initialization)
      // would corrupt a later import round trip, and write
      // empty values into mounted env files.
      let value = strict_secret_value(
        secret.data,
        &secret.name,
        &environment.path,
      )?;
      locals.push(EnvFileEntry {
        name: secret.name,
        value,
        description: annotate(secret.description),
        ..Default::default()
      });
    }
    sources.push((chain_entries, locals));
  }
  let merged = merge_entries(sources);
  // The same (LOWER(name), name) order a single environment's
  // secrets list uses.
  let mut entries = merged.into_values().collect::<Vec<_>>();
  entries.sort_by(|a, b| {
    a.name
      .to_lowercase()
      .cmp(&b.name.to_lowercase())
      .then_with(|| a.name.cmp(&b.name))
  });
  Ok(entries)
}

/// The environments in request order, each at its first place only
/// (`x, y, x` -> `x, y`), read and decrypted once: where an
/// environment named again counts in every read naming environments
/// (the inheriting export, interpolation, the fingerprint), as both
/// export requests document. `local_only` filters what is read (no
/// ancestors, no mappings), never the order: kept at its last place,
/// a repeated environment won the names it shares with the ones
/// between, and the two views of one request differed.
fn first_places(
  environments: Vec<EnvironmentRecord>,
) -> Vec<EnvironmentRecord> {
  let mut seen = std::collections::HashSet::new();
  environments
    .into_iter()
    .filter(|environment| seen.insert(environment.id.0.clone()))
    .collect()
}

/// The requested environments expanded to their ancestor chains
/// (see [query::environment::expand_with_ancestors]), each marked
/// whether it was inherited (not itself requested).
async fn expand_requested(
  requested: Vec<EnvironmentRecord>,
) -> mogh_error::Result<Vec<(EnvironmentRecord, bool)>> {
  let requested_ids = requested
    .iter()
    .map(|environment| environment.id.clone())
    .collect::<Vec<_>>();
  Ok(
    query::environment::expand_with_ancestors(&requested_ids)
      .await?
      .into_iter()
      .map(|environment| {
        let inherited = !requested_ids.contains(&environment.id);
        (environment, inherited)
      })
      .collect(),
  )
}

impl Resolve<ReadArgs> for GetEnvironmentsFingerprint {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Resolved like the content reads themselves: each environment
    // must exist and be active, the client must be granted every
    // one, and the ancestors they inherit are part of the material.
    let requested =
      resolve_permitted_environments(client, &self.environments)
        .await?;
    let environments = expand_requested(requested)
      .await?
      .into_iter()
      .map(|(environment, _)| environment)
      .collect::<Vec<_>>();
    Ok(environments_state(&environments, &self.keys).await?.0)
  }
}

/// The fingerprint body, after permission checks: hash everything
/// serving the environments' secret material depends on.
#[cfg(test)]
pub(crate) async fn environments_fingerprint(
  environments: &[EnvironmentRecord],
) -> mogh_error::Result<GetEnvironmentsFingerprintResponse> {
  Ok(environments_state(environments, &[]).await?.0)
}

/// [environments_fingerprint], with the latest change among the
/// environments' stored secrets, mappings and providers (None
/// without any: nothing serves the environments). The Vault
/// compatible API reports an environment through both, its
/// version derived from the fingerprint and timed by the change.
///
/// With `keys`, only the local secrets with these names are a part
/// of the fingerprint and of the latest change. The fingerprint is
/// then for an export with the same `keys`. The mappings and their
/// remote state are a part of each fingerprint: a mapping can give
/// each name. If `keys` is empty, each local secret is a part.
pub(crate) async fn environments_state(
  environments: &[EnvironmentRecord],
  keys: &[String],
) -> mogh_error::Result<(
  GetEnvironmentsFingerprintResponse,
  Option<Iso8601Timestamp>,
)> {
  let mut updated_at: Option<Iso8601Timestamp> = None;
  {
    use std::fmt::Write as _;
    let ids = environments
      .iter()
      .map(|environment| environment.id.clone())
      .collect::<Vec<_>>();

    let mut input = String::new();
    for id in &ids {
      writeln!(input, "environment {}", id.0).ok();
    }
    // list_secrets with no environments would list every secret;
    // the fingerprint of no environments covers none.
    if !ids.is_empty() && keys.is_empty() {
      for secret in query::secret::list_secrets(
        &ids,
        &[],
        Page::api(Some(0), None),
        Default::default(),
      )
      .await?
      {
        updated_at = updated_at.max(Some(secret.updated_at));
        writeln!(
          input,
          "secret {} {} {}",
          secret.environment.0, secret.id.0, secret.updated_at
        )
        .ok();
      }
    } else if !ids.is_empty() {
      // Only the secrets with these names: the query has the
      // filter. The lines are in the sequence of the environments,
      // and in the sequence of the names in each environment.
      let mut named =
        query::secret::list_environments_secrets(&ids, keys).await?;
      for id in &ids {
        for secret in named.remove(&id.0).unwrap_or_default() {
          updated_at = updated_at.max(Some(secret.updated_at));
          writeln!(
            input,
            "secret {} {} {}",
            secret.environment.0, secret.id.0, secret.updated_at
          )
          .ok();
        }
      }
    }
    let chains =
      query::secret_mapping::mappings_for_environments(&ids).await?;
    let mut volatile = false;
    for id in &ids {
      let Some(chain) = chains.get(&id.0) else {
        continue;
      };
      for (mapping, provider) in chain {
        updated_at = updated_at
          .max(Some(mapping.updated_at))
          .max(Some(provider.updated_at));
        writeln!(
          input,
          "mapping {} {} {} provider {} {}",
          id.0,
          mapping.id.0,
          mapping.updated_at,
          provider.id.0,
          provider.updated_at
        )
        .ok();
        match crate::secret_providers::mapping_remote_state(
          mapping, provider,
        )
        .await
        {
          Ok(state) => {
            for (key, value) in state {
              // Debug-escaped: a remote name is arbitrary text
              // and must not alias another input line.
              writeln!(
                input,
                "remote {} {key:?} {value:?}",
                mapping.id.0
              )
              .ok();
            }
          }
          Err(e) => {
            // Served values can then change without the
            // fingerprint moving; the caller falls back to full
            // reads.
            debug!(
              "Secret mapping '{}' remote state unavailable, fingerprint volatile | {:#}",
              mapping.name, e.error
            );
            volatile = true;
          }
        }
      }
    }

    use sha2::Digest as _;
    let fingerprint = sha2::Sha256::digest(input.as_bytes())
      .iter()
      .map(|byte| format!("{byte:02x}"))
      .collect();
    Ok((
      GetEnvironmentsFingerprintResponse {
        fingerprint,
        volatile,
      },
      updated_at,
    ))
  }
}

impl Resolve<ReadArgs> for ListArchivedSecrets {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Clients only see the archived secrets of the environments
    // they hold `secret:list` on.
    let environments = Access::of(client)
      .await?
      .granted::<EnvironmentId>(Capability::SecretList)
      .as_deref()
      .map(ids_uuid)
      .transpose()?;
    query::secret::list_archived_secrets(
      environments,
      &self.terms,
      Page::api(self.limit, self.page),
    )
    .await
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn entry(name: &str, value: &str) -> EnvFileEntry {
    EnvFileEntry {
      name: name.into(),
      value: value.into(),
      ..Default::default()
    }
  }

  /// The env file merge must resolve every name exactly like
  /// interpolation does (interpolate::resolve_secret_values —
  /// see its tests for the reference semantics).
  #[test]
  fn merge_matches_interpolation_priority() {
    let merged = merge_entries(vec![
      // env1: chain m0 (position 0) + m1, one local.
      (
        vec![
          vec![
            entry("A", "env1-m0"),
            entry("B", "env1-m0"),
            entry("C", "env1-m0"),
          ],
          vec![
            entry("B", "env1-m1"),
            entry("C", "env1-m1"),
            entry("D", "env1-m1"),
          ],
        ],
        vec![entry("A", "env1-local")],
      ),
      // env2: one mapping, one local.
      (
        vec![vec![
          entry("C", "env2-m2"),
          entry("E", "env2-m2"),
          entry("F", "env2-m2"),
        ]],
        vec![entry("E", "env2-local")],
      ),
    ]);
    let value = |name: &str| merged[name].value.clone();
    // Local beats the same environment's chain.
    assert_eq!(value("A"), "env1-local");
    // Within a chain the lower position wins.
    assert_eq!(value("B"), "env1-m0");
    // A later environment beats an earlier one, even via mapping.
    assert_eq!(value("C"), "env2-m2");
    // A name only an earlier environment holds survives.
    assert_eq!(value("D"), "env1-m1");
    // A later environment's local beats its own chain.
    assert_eq!(value("E"), "env2-local");
    assert_eq!(value("F"), "env2-m2");
    assert_eq!(merged.len(), 6);
  }
}
