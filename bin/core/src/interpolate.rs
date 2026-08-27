use std::collections::HashMap;

use cicada_client::entities::{
  InterpolationMode, secret::SecretEntity,
  secret_provider::SecretProviderRecord,
};
use futures_util::{TryStreamExt, stream::FuturesUnordered};
use mogh_error::anyhow::{self, anyhow};

use crate::{
  db::query::secret::list_secrets_matching,
  db::query::secret_provider::providers_for_environments,
  encryption::decrypt_secret,
};

/// Flattens decrypted secrets into a (name, environment) -> value
/// map for per-environment resolution. Secrets in environments not
/// listed are dropped. A secret whose encryption key is
/// unavailable resolves to an empty string (data is None).
pub fn secrets_by_name_environment(
  secrets: Vec<SecretEntity>,
  environments: &[String],
) -> HashMap<(String, String), String> {
  secrets
    .into_iter()
    .filter(|secret| environments.contains(&secret.environment))
    .map(|secret| {
      (
        (secret.name, secret.environment),
        secret.data.unwrap_or_default(),
      )
    })
    .collect()
}

/// Resolves each name against the environments in order: later
/// environments win, and within an environment a local secret
/// takes precedence over the provider claiming it. Names no
/// environment resolves are absent from the result (the missing
/// behaviors apply).
pub fn resolve_secret_values(
  names: &[String],
  environments: &[String],
  local: &HashMap<(String, String), String>,
  claims: &HashMap<String, SecretProviderRecord>,
  provider_values: &HashMap<String, HashMap<String, String>>,
) -> HashMap<String, String> {
  let mut values = HashMap::new();
  for name in names {
    for environment in environments.iter().rev() {
      let value = local
        .get(&(name.clone(), environment.clone()))
        .or_else(|| {
          claims.get(environment).and_then(|provider| {
            provider_values
              .get(&provider.id.0)
              .and_then(|values| values.get(name))
          })
        });
      if let Some(value) = value {
        values.insert(name.clone(), value.clone());
        break;
      }
    }
  }
  values
}

/// Interpolate secrets into contents using the given interpolation mode.
///
/// Secrets are taken from the given environments in order:
/// when the same name exists in multiple, the later environment wins.
/// An environment resolves from local secrets first, then from the
/// secret provider claiming it (if any).
///
/// 🚨 Make sure to replace any files 'Inherit' mode from the filesystem before passing mode.
///
/// 🚨 This does not check the client is permitted the environments,
/// see [crate::permission::client_interpolation].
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

pub async fn interpolate_secrets(
  data: String,
  mode: InterpolationMode,
  environments: &[String],
) -> mogh_error::Result<String> {
  // All regexes use group 1 as the optional escape indicator
  // and group 2 as the variable content.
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
    InterpolationMode::Disabled => return Ok(data),
    //
    InterpolationMode::Inherit => {
      return Err(anyhow!(
        "Internal error: method failed to fix 'Inherit' mode before interpolation"
      ).into());
    }
  };

  let mut secret_names = var_regex
    .captures_iter(&data)
    .filter_map(|caps| {
      // Skip escaped matches
      if caps.get(1).is_some() {
        return None;
      }
      let m = caps[2].trim();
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

  let has_escapes = var_regex
    .captures_iter(&data)
    .any(|caps| caps.get(1).is_some());

  if secret_names.is_empty() && !has_escapes {
    // No captures to interpolate, early return
    return Ok(data);
  }

  trace!(
    "Captured secret names: {} | environments: {}",
    secret_names.join(", "),
    environments.join(", ")
  );

  // This will already early return when secret_names is empty
  let secrets = list_secrets_matching(&secret_names, environments)
    .await?
    .into_iter()
    .map(decrypt_secret)
    .collect::<FuturesUnordered<_>>()
    .try_collect::<Vec<_>>()
    .await?;
  let local = secrets_by_name_environment(secrets, environments);

  // The providers claiming any of the environments, resolved once
  // per provider (one may claim several environments).
  let claims = if secret_names.is_empty() {
    HashMap::new()
  } else {
    providers_for_environments(environments).await?
  };
  let mut providers: HashMap<&str, &SecretProviderRecord> =
    HashMap::new();
  for provider in claims.values() {
    providers.insert(&provider.id.0, provider);
  }
  let secret_names_ref = &secret_names;
  let provider_values = providers
    .into_values()
    .map(|provider| async move {
      trace!(
        id = provider.id.0,
        name = provider.name,
        "Resolving names against secret provider"
      );
      let values = crate::providers::resolve_provider_names(
        provider,
        secret_names_ref,
      )
      .await
      .map_err(|e| {
        e.error.context(format!(
          "Secret provider '{}' failed to resolve",
          provider.name
        ))
      })?;
      Ok::<_, mogh_error::Error>((provider.id.0.clone(), values))
    })
    .collect::<FuturesUnordered<_>>()
    .try_collect::<HashMap<_, _>>()
    .await?;

  let secrets = resolve_secret_values(
    &secret_names,
    environments,
    &local,
    &claims,
    &provider_values,
  );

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

    let capture = caps[2].trim();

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
      return value.clone();
    }

    trace!(name = secret_name, "Did not find matching secret");

    missing_value(secret_name, missing_behavior, &mut errors)
  });

  if errors.is_empty() {
    Ok(res.to_string())
  } else {
    Err(
      anyhow::Error::msg(errors.join(" | "))
        .context("Interpolation failed")
        .into(),
    )
  }
}

#[cfg(test)]
mod tests {
  use cicada_client::entities::secret_provider::{
    SecretProviderId, SecretProviderKind, SecretProviderMode,
  };

  use super::*;

  fn secret(name: &str, environment: &str) -> SecretEntity {
    SecretEntity {
      id: cicada_client::entities::secret::SecretId(format!(
        "{name}-{environment}"
      )),
      name: name.into(),
      environment: environment.into(),
      description: String::new(),
      encryption_key: None,
      data: Some(format!("{name}@{environment}")),
      archived: None,
      created_at: Default::default(),
      updated_at: Default::default(),
    }
  }

  fn provider(
    id: &str,
    environments: &[&str],
  ) -> SecretProviderRecord {
    SecretProviderRecord {
      id: SecretProviderId(id.into()),
      name: id.into(),
      kind: SecretProviderKind::Vault,
      mode: SecretProviderMode::Map,
      environments: environments
        .iter()
        .map(ToString::to_string)
        .collect(),
      endpoint: String::new(),
      auth_endpoint: None,
      credential_id: None,
      credential_set: false,
      encryption_key: None,
      token_path: Some(String::new()),
      path: String::new(),
      field: None,
      cache_ttl_secs: 120,
      archived: None,
      created_at: Default::default(),
      updated_at: Default::default(),
    }
  }

  fn envs(envs: &[&str]) -> Vec<String> {
    envs.iter().map(ToString::to_string).collect()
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
      &HashMap::new(),
      &HashMap::new(),
    );
    assert_eq!(values["A"], "A@prod");
    assert_eq!(values["B"], "B@base");
    // Not in requested environments
    assert!(!values.contains_key("C"));

    let environments = envs(&["prod", "base"]);
    let local = secrets_by_name_environment(secrets, &environments);
    let values = resolve_secret_values(
      &names(&["A"]),
      &environments,
      &local,
      &HashMap::new(),
      &HashMap::new(),
    );
    assert_eq!(values["A"], "A@base");
  }

  #[test]
  fn no_environments_yields_no_secrets() {
    let local =
      secrets_by_name_environment(vec![secret("A", "base")], &[]);
    assert!(local.is_empty());
  }

  #[test]
  fn providers_layer_with_local_secrets() {
    let environments = envs(&["base", "prod"]);
    let local = secrets_by_name_environment(
      vec![secret("A", "base"), secret("B", "prod")],
      &environments,
    );
    // Provider claims prod, holding A and B.
    let provider = provider("p1", &["prod"]);
    let claims = HashMap::from([("prod".to_string(), provider)]);
    let provider_values = HashMap::from([(
      "p1".to_string(),
      HashMap::from([
        ("A".to_string(), "A@p1".to_string()),
        ("B".to_string(), "B@p1".to_string()),
        ("C".to_string(), "C@p1".to_string()),
      ]),
    )]);
    let values = resolve_secret_values(
      &names(&["A", "B", "C", "D"]),
      &environments,
      &local,
      &claims,
      &provider_values,
    );
    // Provider in the later environment beats local in an earlier one.
    assert_eq!(values["A"], "A@p1");
    // Local beats the provider within the same environment.
    assert_eq!(values["B"], "B@prod");
    // Provider-only name resolves.
    assert_eq!(values["C"], "C@p1");
    // Missing everywhere: absent (missing behaviors apply).
    assert!(!values.contains_key("D"));
  }

  #[test]
  fn unclaimed_environments_skip_providers() {
    let environments = envs(&["base"]);
    // Provider claims prod, which is not requested.
    let provider = provider("p1", &["prod"]);
    let claims = HashMap::from([("prod".to_string(), provider)]);
    let provider_values = HashMap::from([(
      "p1".to_string(),
      HashMap::from([("A".to_string(), "A@p1".to_string())]),
    )]);
    let values = resolve_secret_values(
      &names(&["A"]),
      &environments,
      &HashMap::new(),
      &claims,
      &provider_values,
    );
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
