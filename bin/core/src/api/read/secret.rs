use std::collections::HashMap;

use cicada_client::api::read::{
  EnvironmentSecretEntry, FindSecret, GetEnvironmentEnvFile,
  GetEnvironmentEnvFileResponse, GetEnvironmentSecrets,
  GetEnvironmentsFingerprint, GetEnvironmentsFingerprintResponse,
  GetSecret, GetSecretInfo, ListArchivedSecrets, ListSecrets,
};
use cicada_client::entities::environment::{
  EnvironmentId, EnvironmentRecord,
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
  encryption::{decrypt_secret, into_plain, strict_secret_value},
  env_file::EnvFileEntry,
  permission::{
    client_secret_access, ensure_client_secret_permission,
    granted_environments, hide_archived_in_environment,
    readable_environment,
  },
};

/// Resolve each environment reference (id or path; it must exist
/// and be active) in order, and check the client is granted secret
/// read on every one. The references refused are named as the
/// request gave them, and to a scoped client a missing environment
/// is refused just like an ungranted one (403, see
/// [readable_environment]) unless it is an id the client is
/// granted; those, and unscoped clients, get the 404.
async fn resolve_permitted_environments(
  client: &Client,
  references: &[String],
) -> mogh_error::Result<Vec<EnvironmentRecord>> {
  let access = client_secret_access(client).await?;
  let resolved =
    query::environment::resolve_environment_refs(references).await?;
  let mut environments = Vec::with_capacity(references.len());
  let mut denied = Vec::new();
  for (reference, environment) in references.iter().zip(resolved) {
    match environment {
      Some(environment) if access.can_read(&environment.id) => {
        environments.push(environment)
      }
      None if !access.hides_missing(reference) => {
        return Err(
          anyhow!("Failed to find environment '{reference}'")
            .status_code(StatusCode::NOT_FOUND),
        );
      }
      _ => denied.push(reference.as_str()),
    }
  }
  if !denied.is_empty() {
    return Err(
      anyhow!(
        "Permission denied for secret read in environments: {}",
        denied.join(", ")
      )
      .status_code(StatusCode::FORBIDDEN),
    );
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
    // Non admin clients only list secrets in the environments
    // their policies grant: a request naming environments is
    // narrowed to the granted ones, a request naming none lists
    // the granted ones (and nothing when there are none — an
    // empty filter would mean every environment).
    let environments = match client_secret_access(client).await?.read
    {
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
          return Ok(Vec::new());
        }
        environments
      }
    };
    query::secret::list_secrets(
      &environments,
      &self.terms,
      Page::api(self.limit, self.page),
      Sort::api(self.sort_by, self.sort_desc),
    )
    .await
  }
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
    ensure_client_secret_permission(
      client,
      &secret.environment,
      false,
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
    ensure_client_secret_permission(
      client,
      &secret.environment,
      false,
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
    decrypt_secret(secret).await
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
    let access = client_secret_access(client).await?;
    let environment =
      readable_environment(&access, &self.environment).await?;
    let secret =
      query::secret::find_secret(&self.name, &environment.id).await?;
    decrypt_secret(secret).await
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
async fn merged_environment_entries(
  client: &Client,
  references: &[String],
  local_only: bool,
) -> mogh_error::Result<Vec<EnvFileEntry>> {
  if references.is_empty() {
    return Err(
      anyhow!("No environments given")
        .status_code(StatusCode::BAD_REQUEST),
    );
  }
  let requested =
    resolve_permitted_environments(client, references).await?;
  let environments = if local_only {
    requested
      .into_iter()
      .map(|environment| (environment, false))
      .collect()
  } else {
    expand_requested(requested).await?
  };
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
  let secrets_by_environment =
    query::secret::list_environments_secrets(
      &environments
        .iter()
        .map(|(environment, _)| environment.id.clone())
        .collect::<Vec<_>>(),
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
        let values = crate::secret_providers::fetch_mapping_entries(
          mapping, provider,
        )
        .await
        .map_err(|e| {
          e.error.context(format!(
            "Secret mapping '{}' failed to enumerate",
            mapping.name
          ))
        })?;
        let mut entries = Vec::with_capacity(values.len());
        for (name, value) in values {
          // Remote stores allow names env syntax cannot round
          // trip; one such name must not fail the whole export.
          if !crate::env_file::representable_name(&name) {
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
          });
        }
        chain_entries.push(entries);
      }
    }
    // Cloned, not taken: an environment listed twice (a repeated
    // `local_only` reference) serves its secrets at each place.
    let secrets = secrets_by_environment
      .get(&environment.id.0)
      .cloned()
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
    environments_fingerprint(&environments).await
  }
}

/// The fingerprint body, after permission checks: hash everything
/// serving the environments' secret material depends on.
pub(crate) async fn environments_fingerprint(
  environments: &[EnvironmentRecord],
) -> mogh_error::Result<GetEnvironmentsFingerprintResponse> {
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
    if !ids.is_empty() {
      for secret in query::secret::list_secrets(
        &ids,
        &[],
        Page::api(Some(0), None),
        Default::default(),
      )
      .await?
      {
        writeln!(
          input,
          "secret {} {} {}",
          secret.environment.0, secret.id.0, secret.updated_at
        )
        .ok();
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
    Ok(GetEnvironmentsFingerprintResponse {
      fingerprint,
      volatile,
    })
  }
}

impl Resolve<ReadArgs> for ListArchivedSecrets {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Non admin clients only see archived secrets in environments
    // their policies grant them.
    let environments = granted_environments(client)
      .await?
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
      description: String::new(),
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
