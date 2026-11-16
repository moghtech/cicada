use std::collections::HashMap;

use cicada_client::entities::{
  InterpolationMode, encryption_key::EncryptionKeyId,
  environment::EnvironmentId, provider::ProviderRecord,
  secret_mapping::SecretMappingRecord,
};
use futures_util::{TryStreamExt, stream::FuturesUnordered};
use mogh_encryption::Zeroizing;
use mogh_error::{
  AddStatusCodeError as _, StatusCode,
  anyhow::{self, anyhow},
};

use crate::{
  db::{
    query::{
      self, secret::list_secrets_matching,
      secret_mapping::mappings_for_environments,
    },
    records::SecretRecord,
  },
  encryption::{decrypt_secret_value, into_plain},
  secret_providers::SecretValue,
};

/// A local secret as interpolation sees it: its name, environment
/// and value (None when it holds no data), wiped on drop.
#[derive(Clone)]
pub struct LocalSecret {
  pub name: String,
  pub environment: EnvironmentId,
  pub data: Option<LocalValue>,
}

/// A local secret's value, or the key it cannot be read without.
#[derive(Clone)]
pub enum LocalValue {
  Value(SecretValue),
  /// The secret's encryption key (by id) awaits initialization:
  /// the secret is there, but its value cannot be read.
  Uninitialized(EncryptionKeyId),
}

impl LocalSecret {
  async fn decrypt(
    mut secret: SecretRecord,
  ) -> mogh_error::Result<LocalSecret> {
    // Data is only ever stored together with the key it is under
    // (secrets_data_keyed), so a keyed secret decrypting to
    // nothing is one whose key awaits initialization.
    let encryption_key = secret.encryption_key.clone();
    let data = match (
      decrypt_secret_value(&mut secret).await?,
      encryption_key,
    ) {
      (Some(value), _) => Some(LocalValue::Value(value)),
      (None, Some(encryption_key)) => {
        Some(LocalValue::Uninitialized(encryption_key))
      }
      (None, None) => None,
    };
    Ok(LocalSecret {
      name: secret.name,
      environment: secret.environment,
      data,
    })
  }
}

/// The resolved values by name, wiped on drop.
pub type SecretValues = HashMap<String, SecretValue>;

/// The local secrets by (name, environment id), wiped on drop.
pub type LocalValues = HashMap<(String, String), LocalValue>;

/// A secret interpolation would use but cannot read, its
/// encryption key awaiting initialization.
#[derive(Debug, Clone)]
pub struct UninitializedSecret {
  pub name: String,
  pub environment: EnvironmentId,
  pub encryption_key: EncryptionKeyId,
}

/// The per-environment mapping fallback chains, keyed by
/// environment id, each in resolution order (see
/// [mappings_for_environments]).
type MappingChains =
  HashMap<String, Vec<(SecretMappingRecord, ProviderRecord)>>;

/// Flattens decrypted secrets into a (name, environment id) ->
/// value map for per-environment resolution. Secrets in
/// environments not listed are dropped, and so are secrets holding
/// no data at all. A secret whose encryption key awaits
/// initialization is kept: it holds its name in its environment
/// like any other (see [resolve_secret_values]).
pub fn secrets_by_name_environment(
  secrets: Vec<LocalSecret>,
  environments: &[EnvironmentId],
) -> LocalValues {
  secrets
    .into_iter()
    .filter(|secret| environments.contains(&secret.environment))
    .filter_map(|secret| {
      let data = secret.data?;
      Some(((secret.name, secret.environment.0), data))
    })
    .collect()
}

/// Resolves each name against the environments in order: later
/// environments win. Within an environment a local secret takes
/// precedence, then its mapping chain is tried in order (first
/// mapping holding the name wins). Names no environment resolves
/// are absent from the result (the missing behaviors apply).
///
/// A name whose winning local secret cannot be read (its key
/// awaits initialization) fails the resolution, every such name
/// listed in the error: it is never served from an earlier
/// environment, its own mapping chain or a default instead, which
/// would hand out another value than the one stored for it.
pub fn resolve_secret_values(
  names: &[String],
  environments: &[EnvironmentId],
  local: &LocalValues,
  chains: &MappingChains,
  mapping_values: &HashMap<String, SecretValues>,
) -> Result<SecretValues, Vec<UninitializedSecret>> {
  let mut values = HashMap::new();
  let mut uninitialized = Vec::new();
  for name in names {
    for environment in environments.iter().rev() {
      match local.get(&(name.clone(), environment.0.clone())) {
        Some(LocalValue::Value(value)) => {
          values.insert(name.clone(), value.clone());
          break;
        }
        Some(LocalValue::Uninitialized(encryption_key)) => {
          uninitialized.push(UninitializedSecret {
            name: name.clone(),
            environment: environment.clone(),
            encryption_key: encryption_key.clone(),
          });
          break;
        }
        None => {}
      }
      let mapped = chains.get(&environment.0).and_then(|chain| {
        chain.iter().find_map(|(mapping, _)| {
          mapping_values
            .get(&mapping.id.0)
            .and_then(|values| values.get(name))
        })
      });
      if let Some(value) = mapped {
        values.insert(name.clone(), value.clone());
        break;
      }
    }
  }
  if uninitialized.is_empty() {
    Ok(values)
  } else {
    Err(uninitialized)
  }
}

/// The `409` for the names [resolve_secret_values] could not read,
/// each naming its encryption key (and the secret, by environment
/// path): initializing the key is what resolves it.
async fn uninitialized_error(
  secrets: Vec<UninitializedSecret>,
) -> mogh_error::Error {
  let mut messages = Vec::with_capacity(secrets.len());
  for secret in secrets {
    let encryption_key = query::encryption_key::get_encryption_key(
      &secret.encryption_key.0,
    )
    .await
    .map(|encryption_key| encryption_key.name)
    .unwrap_or(secret.encryption_key.0);
    let environment =
      query::environment::fetch_any(&secret.environment)
        .await
        .map(|environment| environment.path)
        .unwrap_or(secret.environment.0);
    messages.push(format!(
      "Encryption key '{encryption_key}' awaits initialization: \
      secret '{}' in environment '{environment}' cannot be read",
      secret.name
    ));
  }
  anyhow!("{}", messages.join(" | "))
    .context("Interpolation failed")
    .status_code(StatusCode::CONFLICT)
}

/// The names a mapping can still contribute, in the order given:
/// those no local secret holds in the mapping's environment or any
/// later one (later environments win, and within an environment
/// local beats the chain — see [resolve_secret_values]), one whose
/// key awaits initialization included (it settles the name too, as
/// an error). A local secret in an earlier environment does not
/// exclude a name: the mapping outranks it. Mappings with no
/// residual names are never queried.
fn residual_names(
  names: &[String],
  environments: &[EnvironmentId],
  local: &LocalValues,
  mapping_environment: &EnvironmentId,
) -> Vec<String> {
  let from = environments
    .iter()
    .position(|environment| environment == mapping_environment)
    .unwrap_or(0);
  names
    .iter()
    .filter(|name| {
      !environments[from..].iter().any(|environment| {
        local.contains_key(&((*name).clone(), environment.0.clone()))
      })
    })
    .cloned()
    .collect()
}

/// The replacement for a captured name that resolved to no value,
/// per its `:` missing-behavior suffix: `-default` substitutes the
/// default, `?message` and no suffix record an interpolation error
/// (anything else records an invalid-behavior error).
fn missing_value(
  secret_name: &str,
  missing_behavior: &str,
  errors: &mut Vec<String>,
) -> String {
  if let Some(default) = missing_behavior.strip_prefix('-') {
    trace!(name = secret_name, "Using 'default' missing behavior");
    return default.trim().to_string();
  }
  if let Some(message) = missing_behavior.strip_prefix('?') {
    trace!(
      name = secret_name,
      "Using 'error message' missing behavior"
    );
    errors.push(format!(
      "Missing secret '{secret_name}' with message: {}",
      message.trim()
    ));
    return Default::default();
  }
  if missing_behavior.is_empty() {
    trace!(name = secret_name, "Using 'none' missing behavior");
    errors.push(format!("Missing secret '{secret_name}'"));
    return Default::default();
  }
  trace!(
    name = secret_name,
    behavior = missing_behavior,
    "Got invalid missing behavior"
  );
  errors.push(format!(
    "Missing secret '{secret_name}' with invalid missing behavior: {missing_behavior}"
  ));
  Default::default()
}

/// The opening delimiter of the mode's placeholders: a capture
/// containing it is a nested placeholder, which is not supported.
fn opener(mode: InterpolationMode) -> &'static str {
  match mode {
    InterpolationMode::Brackets => "[[",
    InterpolationMode::CurlyBrackets => "{{",
    InterpolationMode::EnvVar => "${",
    InterpolationMode::Disabled | InterpolationMode::Inherit => "",
  }
}

/// Interpolate secrets into contents using the given interpolation mode.
///
/// Secrets are taken from the given environments in order:
/// when the same name exists in multiple, the later environment wins.
/// An environment resolves from local secrets first, then from its
/// secret mapping chain in position order (if any).
///
/// Placeholders do not nest: a placeholder whose content opens
/// another one is an interpolation error.
///
/// 🚨 Make sure to replace any files 'Inherit' mode from the filesystem before passing mode.
///
/// 🚨 This does not check the client is permitted the environments,
/// see [crate::permission::client_interpolation_with] (which also
/// resolves the requested names to the ids passed here).
pub async fn interpolate_secrets(
  data: Zeroizing<String>,
  mode: InterpolationMode,
  environments: &[EnvironmentId],
) -> mogh_error::Result<String> {
  // All regexes use group 1 as the optional escape indicator
  // and group 2 as the variable content. The bracket modes' group 3
  // consumes the third closing delimiter of an escape; after a
  // reference it is literal text the replacement keeps.
  let var_regex = match mode {
    InterpolationMode::Brackets => {
      regex::Regex::new(r"\[(\[)?\[([^\]]+)\]\](\])?").unwrap()
    }
    InterpolationMode::CurlyBrackets => {
      regex::Regex::new(r"\{(\{)?\{([^}]+)\}\}(\})?").unwrap()
    }
    InterpolationMode::EnvVar => {
      regex::Regex::new(r"\$(\$)?\{([^}]+)\}").unwrap()
    }
    InterpolationMode::Disabled => return Ok(into_plain(data)),
    //
    InterpolationMode::Inherit => {
      return Err(anyhow!(
        "Internal error: method failed to fix 'Inherit' mode before interpolation"
      ).into());
    }
  };

  let opener = opener(mode);
  // Escaped captures still need the replacement pass (to unescape
  // them), as do nested ones (to record their error).
  let mut needs_replacement = false;
  let mut secret_names = var_regex
    .captures_iter(&data)
    .filter_map(|caps| {
      let m = caps[2].trim();
      if caps.get(1).is_some() || m.contains(opener) {
        needs_replacement = true;
        return None;
      }
      Some(
        m.split_once(':')
          .map(|(name, _)| name.trim())
          .unwrap_or(m)
          .to_string(),
      )
    })
    .collect::<Vec<_>>();
  // A name captured many times only resolves once.
  secret_names.sort();
  secret_names.dedup();

  if secret_names.is_empty() && !needs_replacement {
    // No captures to interpolate, early return
    return Ok(into_plain(data));
  }

  trace!(
    "Captured secret names: {} | environments: {}",
    secret_names.join(", "),
    environments
      .iter()
      .map(|environment| environment.0.as_str())
      .collect::<Vec<_>>()
      .join(", ")
  );

  // This will already early return when secret_names is empty
  let secrets = list_secrets_matching(&secret_names, environments)
    .await?
    .into_iter()
    .map(LocalSecret::decrypt)
    .collect::<FuturesUnordered<_>>()
    .try_collect::<Vec<_>>()
    .await?;
  let local = secrets_by_name_environment(secrets, environments);

  // The mapping chains of the environments, resolved once per
  // mapping.
  let chains = if secret_names.is_empty() {
    MappingChains::new()
  } else {
    mappings_for_environments(environments).await?
  };
  let mut mappings: HashMap<
    &str,
    (&SecretMappingRecord, &ProviderRecord),
  > = HashMap::new();
  for (mapping, provider) in chains.values().flatten() {
    mappings.insert(&mapping.id.0, (mapping, provider));
  }
  // Each mapping is asked only for the names it can still decide
  // (see [residual_names]); one every name resolves locally is
  // never hit. A mapping that does fail still fails the whole
  // interpolation: a silently skipped provider would serve the
  // missing behaviors (or an earlier environment's value) in place
  // of the values it holds.
  let mapping_values = mappings
    .into_values()
    .filter_map(|(mapping, provider)| {
      let names = residual_names(
        &secret_names,
        environments,
        &local,
        &mapping.environment,
      );
      if names.is_empty() {
        trace!(
          id = mapping.id.0,
          name = mapping.name,
          "Every name resolves locally, skipping secret mapping"
        );
        return None;
      }
      Some((mapping, provider, names))
    })
    .map(|(mapping, provider, names)| async move {
      trace!(
        id = mapping.id.0,
        name = mapping.name,
        "Resolving names against secret mapping"
      );
      // Keeping the status: a provider credential under a key
      // awaiting initialization is the 409 a local secret under it
      // gets, an unreachable key's KMS a 503.
      let values = crate::secret_providers::resolve_mapping_names(
        mapping, provider, &names,
      )
      .await
      .map_err(|e| {
        e.error
          .context(format!(
            "Secret mapping '{}' failed to resolve",
            mapping.name
          ))
          .status_code(e.status)
      })?;
      Ok::<_, mogh_error::Error>((mapping.id.0.clone(), values))
    })
    .collect::<FuturesUnordered<_>>()
    .try_collect::<HashMap<_, _>>()
    .await?;

  let secrets = match resolve_secret_values(
    &secret_names,
    environments,
    &local,
    &chains,
    &mapping_values,
  ) {
    Ok(secrets) => secrets,
    Err(uninitialized) => {
      return Err(uninitialized_error(uninitialized).await);
    }
  };

  let mut errors = Vec::new();

  let res = var_regex.replace_all(&data, |caps: &regex::Captures| {
    // Escaped $${...} -> literal ${...}
    if caps.get(1).is_some() {
      trace!("Unescaping variable {}", &caps[2]);
      let unescaped = match mode {
        InterpolationMode::Brackets => format!("[[{}]]", &caps[2]),
        InterpolationMode::CurlyBrackets => {
          format!("{{{{{}}}}}", &caps[2])
        }
        InterpolationMode::EnvVar => format!("${{{}}}", &caps[2]),
        InterpolationMode::Disabled | InterpolationMode::Inherit => {
          unreachable!()
        }
      };
      return unescaped;
    }

    // `{"port": {{PORT}}}` keeps its closing brace.
    let trail = caps.get(3).map_or("", |m| m.as_str());

    let capture = caps[2].trim();

    if capture.contains(opener) {
      trace!(capture, "Got nested placeholder");
      errors.push(format!(
        "Nested placeholder in '{capture}' is not supported (placeholders do not nest)"
      ));
      return trail.to_string();
    }

    let (secret_name, missing_behavior) = capture
      .split_once(':')
      .map(|(name, behavior)| (name.trim(), behavior.trim()))
      .unwrap_or((capture, ""));

    trace!(
      name = secret_name,
      behavior = missing_behavior,
      "Got secret name and missing behavior"
    );

    if let Some(value) = secrets.get(secret_name) {
      trace!(name = secret_name, "Found secret");
      return format!("{}{trail}", value.as_str());
    }

    trace!(name = secret_name, "Did not find matching secret");

    missing_value(secret_name, missing_behavior, &mut errors) + trail
  });

  // A missing secret, an invalid missing behavior or a nested
  // placeholder: the contents do not resolve with the environments
  // the request names, its problem (400, like any reference to
  // something that does not exist), not a server fault. A client
  // retrying a 5xx retries a request that can never succeed, and
  // monitoring counts a template typo as an outage. The 409 of a
  // secret under a key awaiting initialization and the status of a
  // mapping's provider (503 when it is down) are kept above.
  if errors.is_empty() {
    Ok(res.to_string())
  } else {
    Err(
      anyhow::Error::msg(errors.join(" | "))
        .context("Interpolation failed")
        .status_code(StatusCode::BAD_REQUEST),
    )
  }
}

#[cfg(test)]
mod tests {
  use cicada_client::entities::{
    provider::{ProviderId, ProviderKind},
    secret_mapping::{SecretMappingId, SecretMappingMode},
  };

  use super::*;

  fn secret(name: &str, environment: &str) -> LocalSecret {
    LocalSecret {
      name: name.into(),
      environment: EnvironmentId(environment.into()),
      data: Some(LocalValue::Value(Zeroizing::new(format!(
        "{name}@{environment}"
      )))),
    }
  }

  /// A secret whose key (`cold`) awaits initialization.
  fn uninitialized(name: &str, environment: &str) -> LocalSecret {
    LocalSecret {
      data: Some(LocalValue::Uninitialized(EncryptionKeyId(
        String::from("cold"),
      ))),
      ..secret(name, environment)
    }
  }

  fn value(value: &str) -> SecretValue {
    Zeroizing::new(value.to_string())
  }

  fn claim(
    id: &str,
    environment: &str,
    position: u64,
  ) -> (SecretMappingRecord, ProviderRecord) {
    (
      SecretMappingRecord {
        id: SecretMappingId(id.into()),
        name: id.into(),
        environment: EnvironmentId(environment.into()),
        environment_name: environment.into(),
        provider: ProviderId(format!("{id}-provider")),
        provider_name: format!("{id}-provider"),
        position,
        mode: SecretMappingMode::Map,
        path: String::new(),
        field: None,
        created_at: Default::default(),
        updated_at: Default::default(),
      },
      ProviderRecord {
        serves: ProviderKind::Vault.serves().to_vec(),
        encryption_key_name: None,
        kms_id: None,
        certificate_path: None,
        certificate_key_path: None,
        poll_interval_secs: 300,
        last_sync: None,
        id: ProviderId(format!("{id}-provider")),
        name: format!("{id}-provider"),
        kind: ProviderKind::Vault,
        endpoint: String::new(),
        auth_endpoint: None,
        credential_id: None,
        namespace: None,
        kv_mount: None,
        auth_mount: None,
        credential_set: false,
        encryption_key: None,
        token_path: Some(String::new()),
        cache_ttl_secs: 120,
        archived: None,
        created_at: Default::default(),
        updated_at: Default::default(),
        role: None,
        federation_idp: None,
        federation_protocol: None,
        project_id: None,
        jwt_path: None,
      },
    )
  }

  fn envs(envs: &[&str]) -> Vec<EnvironmentId> {
    envs
      .iter()
      .map(|env| EnvironmentId(env.to_string()))
      .collect()
  }

  fn names(names: &[&str]) -> Vec<String> {
    names.iter().map(ToString::to_string).collect()
  }

  #[test]
  fn later_environments_win_on_collision() {
    let secrets = vec![
      secret("A", "prod"),
      secret("A", "base"),
      secret("B", "base"),
      secret("C", "other"),
    ];
    let environments = envs(&["base", "prod"]);
    let local =
      secrets_by_name_environment(secrets.clone(), &environments);
    let values = resolve_secret_values(
      &names(&["A", "B", "C"]),
      &environments,
      &local,
      &MappingChains::new(),
      &HashMap::new(),
    )
    .unwrap();
    assert_eq!(*values["A"], "A@prod");
    assert_eq!(*values["B"], "B@base");
    // Not in requested environments
    assert!(!values.contains_key("C"));

    let environments = envs(&["prod", "base"]);
    let local = secrets_by_name_environment(secrets, &environments);
    let values = resolve_secret_values(
      &names(&["A"]),
      &environments,
      &local,
      &MappingChains::new(),
      &HashMap::new(),
    )
    .unwrap();
    assert_eq!(*values["A"], "A@base");
  }

  #[test]
  fn no_environments_yields_no_secrets() {
    let local =
      secrets_by_name_environment(vec![secret("A", "base")], &[]);
    assert!(local.is_empty());
  }

  #[test]
  fn uninitialized_key_secrets_fail_resolution() {
    let environments = envs(&["base", "prod"]);
    let mut empty = secret("E", "prod");
    empty.data = None;
    let local = secrets_by_name_environment(
      vec![
        uninitialized("A", "prod"),
        secret("A", "base"),
        uninitialized("B", "prod"),
        uninitialized("C", "base"),
        secret("C", "prod"),
        uninitialized("D", "base"),
        empty,
        secret("E", "base"),
      ],
      &environments,
    );
    // Held: the unreadable secrets keep their names, the one
    // holding no data at all is dropped.
    assert_eq!(local.len(), 7);
    // B's mapping on prod would hold it, D's on prod too.
    let mapping = claim("p1", "prod", 0);
    let chains =
      MappingChains::from([("prod".to_string(), vec![mapping])]);
    let mapping_values = HashMap::from([(
      "p1".to_string(),
      HashMap::from([
        ("B".to_string(), value("B@p1")),
        ("D".to_string(), value("D@p1")),
      ]),
    )]);
    let resolve = |names_: &[&str]| {
      resolve_secret_values(
        &names(names_),
        &environments,
        &local,
        &chains,
        &mapping_values,
      )
    };
    // A would be read from prod: never the earlier base value
    // instead. B would be read from prod too: never its own
    // mapping chain instead (local beats the chain).
    let error = resolve(&["A", "B", "C"]).unwrap_err();
    assert_eq!(
      error
        .iter()
        .map(|secret| (
          secret.name.as_str(),
          secret.environment.0.as_str(),
          secret.encryption_key.0.as_str()
        ))
        .collect::<Vec<_>>(),
      [("A", "prod", "cold"), ("B", "prod", "cold")]
    );
    // An unreadable secret a later environment outranks is not
    // read, so it fails nothing: C from prod's local, D from
    // prod's mapping. E (no data) is absent in prod, so base's.
    let values = resolve(&["C", "D", "E"]).unwrap();
    assert_eq!(*values["C"], "C@prod");
    assert_eq!(*values["D"], "D@p1");
    assert_eq!(*values["E"], "E@base");
    // The mapping is never asked for a name an unreadable secret
    // settles in its environment.
    assert_eq!(
      residual_names(
        &names(&["A", "B", "D"]),
        &environments,
        &local,
        &EnvironmentId("prod".into())
      ),
      names(&["D"])
    );
  }

  #[tokio::test]
  async fn nested_placeholders_are_an_error() {
    // No resolvable names: nothing is looked up, the nested
    // capture alone is reported.
    for (mode, data) in [
      (InterpolationMode::EnvVar, "${A:-${B}}"),
      (InterpolationMode::CurlyBrackets, "{{ A:-{{B}} }}"),
      (InterpolationMode::Brackets, "[[A:-[[B]]]]"),
    ] {
      let error = interpolate_secrets(
        Zeroizing::new(data.to_string()),
        mode,
        &[],
      )
      .await
      .unwrap_err();
      let error = format!("{:#}", error.error);
      assert!(
        error.contains("Nested placeholder"),
        "{data}: {error}"
      );
    }
    // Escapes alone still unescape without any lookup.
    let out = interpolate_secrets(
      Zeroizing::new(String::from("$${NOT_A_SECRET}")),
      InterpolationMode::EnvVar,
      &[],
    )
    .await
    .unwrap();
    assert_eq!(out, "${NOT_A_SECRET}");
  }

  #[tokio::test]
  async fn a_closing_delimiter_after_a_reference_is_kept() {
    // No environments: nothing is looked up, the `:-` defaults
    // stand in for the values.
    for (mode, data, expected) in [
      // A reference followed by a literal closing delimiter keeps
      // it (regression: it was swallowed as if escaped).
      (
        InterpolationMode::CurlyBrackets,
        r#"{"port": {{PORT:-5432}}}"#,
        r#"{"port": 5432}"#,
      ),
      (
        InterpolationMode::CurlyBrackets,
        "{a: {b: {{X:-v}}}}",
        "{a: {b: v}}",
      ),
      (InterpolationMode::Brackets, "[1, [[X:-2]]]", "[1, 2]"),
      (InterpolationMode::Brackets, "[[X:-v]]]]", "v]]"),
      (InterpolationMode::EnvVar, "{${X:-v}}", "{v}"),
      // The tripled escape still unescapes, and the unbalanced
      // forms keep their output.
      (InterpolationMode::CurlyBrackets, "{{{KEEP}}}", "{{KEEP}}"),
      (InterpolationMode::CurlyBrackets, "{{{KEEP}}}}", "{{KEEP}}}"),
      (InterpolationMode::Brackets, "[[[KEEP]]]", "[[KEEP]]"),
      (InterpolationMode::Brackets, "[[[KEEP]]", "[[KEEP]]"),
      (InterpolationMode::Brackets, "[[[KEEP]]]]", "[[KEEP]]]"),
      (InterpolationMode::EnvVar, "$${KEEP}}", "${KEEP}}"),
    ] {
      let out = interpolate_secrets(
        Zeroizing::new(data.to_string()),
        mode,
        &[],
      )
      .await
      .unwrap();
      assert_eq!(out, expected, "{mode:?}: {data}");
    }
    // Without a default the missing name is still an error.
    let error = interpolate_secrets(
      Zeroizing::new(String::from("{{X}}}")),
      InterpolationMode::CurlyBrackets,
      &[],
    )
    .await
    .unwrap_err();
    let error = format!("{:#}", error.error);
    assert!(error.contains("Missing secret 'X'"), "{error}");
  }

  #[test]
  fn providers_layer_with_local_secrets() {
    let environments = envs(&["base", "prod"]);
    let local = secrets_by_name_environment(
      vec![secret("A", "base"), secret("B", "prod")],
      &environments,
    );
    // Mapping serves prod, holding A and B.
    let mapping = claim("p1", "prod", 0);
    let chains =
      MappingChains::from([("prod".to_string(), vec![mapping])]);
    let mapping_values = HashMap::from([(
      "p1".to_string(),
      HashMap::from([
        ("A".to_string(), value("A@p1")),
        ("B".to_string(), value("B@p1")),
        ("C".to_string(), value("C@p1")),
      ]),
    )]);
    let values = resolve_secret_values(
      &names(&["A", "B", "C", "D"]),
      &environments,
      &local,
      &chains,
      &mapping_values,
    )
    .unwrap();
    // Mapping in the later environment beats local in an earlier one.
    assert_eq!(*values["A"], "A@p1");
    // Local beats the mapping within the same environment.
    assert_eq!(*values["B"], "B@prod");
    // Mapping-only name resolves.
    assert_eq!(*values["C"], "C@p1");
    // Missing everywhere: absent (missing behaviors apply).
    assert!(!values.contains_key("D"));
  }

  #[test]
  fn names_satisfied_locally_never_hit_a_mapping() {
    let environments = envs(&["base", "prod"]);
    let local = secrets_by_name_environment(
      vec![secret("A", "prod"), secret("B", "base")],
      &environments,
    );
    let all = names(&["A", "B", "C"]);
    // A mapping on prod (the last environment): A is local there,
    // so the mapping is never asked for it; B is local only in the
    // earlier base, which the mapping outranks; C is unresolved.
    assert_eq!(
      residual_names(
        &all,
        &environments,
        &local,
        &EnvironmentId("prod".into())
      ),
      names(&["B", "C"])
    );
    // A mapping on base: A (local in the later prod) and B (local
    // in base itself) are both settled above it.
    assert_eq!(
      residual_names(
        &all,
        &environments,
        &local,
        &EnvironmentId("base".into())
      ),
      names(&["C"])
    );
    // Every name local: nothing residual, the mapping is skipped.
    assert!(
      residual_names(
        &names(&["A", "B"]),
        &environments,
        &local,
        &EnvironmentId("base".into())
      )
      .is_empty()
    );
    // Order preserving.
    assert_eq!(
      residual_names(
        &names(&["C", "B"]),
        &environments,
        &local,
        &EnvironmentId("prod".into())
      ),
      names(&["C", "B"])
    );
  }

  #[test]
  fn mapping_chains_resolve_first_match_first() {
    let environments = envs(&["prod"]);
    // Two mappings on prod: the first in chain order wins on
    // shared names, the second still serves its own.
    let first = claim("p1", "prod", 0);
    let second = claim("p2", "prod", 1);
    let chains = MappingChains::from([(
      "prod".to_string(),
      vec![first, second],
    )]);
    let mapping_values = HashMap::from([
      (
        "p1".to_string(),
        HashMap::from([("A".to_string(), value("A@p1"))]),
      ),
      (
        "p2".to_string(),
        HashMap::from([
          ("A".to_string(), value("A@p2")),
          ("B".to_string(), value("B@p2")),
        ]),
      ),
    ]);
    let values = resolve_secret_values(
      &names(&["A", "B"]),
      &environments,
      &HashMap::new(),
      &chains,
      &mapping_values,
    )
    .unwrap();
    assert_eq!(*values["A"], "A@p1");
    assert_eq!(*values["B"], "B@p2");
  }

  #[test]
  fn unclaimed_environments_skip_providers() {
    let environments = envs(&["base"]);
    // Mapping serves prod, which is not requested.
    let mapping = claim("p1", "prod", 0);
    let chains =
      MappingChains::from([("prod".to_string(), vec![mapping])]);
    let mapping_values = HashMap::from([(
      "p1".to_string(),
      HashMap::from([("A".to_string(), value("A@p1"))]),
    )]);
    let values = resolve_secret_values(
      &names(&["A"]),
      &environments,
      &HashMap::new(),
      &chains,
      &mapping_values,
    )
    .unwrap();
    assert!(values.is_empty());
  }

  #[test]
  fn missing_behaviors_resolve_and_never_panic() {
    let mut errors = Vec::new();
    // Default substitutes without recording an error.
    assert_eq!(
      missing_value("A", "-fallback", &mut errors),
      "fallback"
    );
    assert_eq!(missing_value("A", "-", &mut errors), "");
    assert!(errors.is_empty());
    // Message keeps its full text (regression: the first character
    // was sliced off, and an empty message panicked).
    missing_value("A", "?set this in vault", &mut errors);
    assert_eq!(
      errors.pop().unwrap(),
      "Missing secret 'A' with message: set this in vault"
    );
    missing_value("A", "?", &mut errors);
    assert_eq!(
      errors.pop().unwrap(),
      "Missing secret 'A' with message: "
    );
    missing_value("A", "?é", &mut errors);
    assert_eq!(
      errors.pop().unwrap(),
      "Missing secret 'A' with message: é"
    );
    // No suffix and invalid suffix record errors.
    missing_value("A", "", &mut errors);
    assert_eq!(errors.pop().unwrap(), "Missing secret 'A'");
    missing_value("A", "!x", &mut errors);
    assert!(
      errors.pop().unwrap().contains("invalid missing behavior")
    );
  }
}
