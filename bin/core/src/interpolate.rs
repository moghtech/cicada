use std::collections::HashMap;

use cicada_client::entities::{
  InterpolationMode, secret::SecretEntity,
};
use futures_util::{TryStreamExt, stream::FuturesUnordered};
use mogh_error::anyhow::{self, anyhow};

use crate::{
  db::query::secret::list_secrets_matching,
  encryption::decrypt_secret,
};

/// Layers the given secrets by environment order into a name -> secret
/// map. Secrets in later environments win on name collisions.
/// Secrets in environments not listed are dropped.
pub fn layer_secrets_by_environment(
  secrets: Vec<SecretEntity>,
  environments: &[String],
) -> HashMap<String, SecretEntity> {
  let mut by_environment: HashMap<&str, Vec<SecretEntity>> =
    HashMap::new();
  for secret in secrets {
    let Some(environment) = environments
      .iter()
      .find(|environment| **environment == secret.environment)
    else {
      continue;
    };
    by_environment
      .entry(environment.as_str())
      .or_default()
      .push(secret);
  }
  let mut map = HashMap::new();
  for environment in environments {
    for secret in by_environment
      .remove(environment.as_str())
      .unwrap_or_default()
    {
      map.insert(secret.name.clone(), secret);
    }
  }
  map
}

/// Interpolate secrets into contents using the given interpolation mode.
///
/// Secrets are taken from the given environments in order:
/// when the same name exists in multiple, the later environment wins.
///
/// 🚨 Make sure to replace any files 'Inherit' mode from the filesystem before passing mode.
///
/// 🚨 This does not check the client is permitted the environments,
/// see [crate::permission::client_interpolation].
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

  let secret_names = var_regex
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
  let secrets = layer_secrets_by_environment(secrets, environments);

  let mut errors = Vec::new();

  let res =
    var_regex.replace_all(&data, |caps: &regex::Captures| {
      // Escaped $${...} -> literal ${...}
      if caps.get(1).is_some() {
        trace!("Unescaping variable {}", &caps[2]);
        let unescaped = match mode {
          InterpolationMode::Brackets => format!("[[{}]]", &caps[2]),
          InterpolationMode::CurlyBrackets => format!("{{{{{}}}}}", &caps[2]),
          InterpolationMode::EnvVar => format!("${{{}}}", &caps[2]),
          InterpolationMode::Disabled | InterpolationMode::Inherit => unreachable!(),
        };
        return unescaped;
      }

      let capture = caps[2].trim();

      let (secret_name, missing_behavior) =
        capture.split_once(':')
        .map(|(name, behavior)| (name.trim(), behavior.trim()))
        .unwrap_or((capture, ""));

      trace!(
        name = secret_name,
        behavior = missing_behavior,
        "Got secret name and missing behavior"
      );

      if let Some(secret) = secrets.get(secret_name) {
        trace!(
          id = secret.id.0,
          environment = secret.environment,
          "Found secret"
        );
        return secret.data.clone().unwrap_or_default();
      }

      trace!(
        name = secret_name,
        "Did not find matching secret"
      );

      // Handle missing behavior
      if let Some(missing_behavior) = missing_behavior.strip_prefix('-') {
        trace!(
          name = secret_name,
          "Using 'default' missing behavior"
        );
        // Provide the rest of this value as default
        return missing_behavior.trim().to_string();
      }

      if let Some(missing_behavior) = missing_behavior.strip_prefix('?') {
        trace!(
          name = secret_name,
          "Using 'error message' missing behavior"
        );
        errors.push(format!(
          "Missing secret '{secret_name}' with message: {}",
          missing_behavior[1..].trim()
        ));
        return Default::default();
      }

      if missing_behavior.is_empty() {
        trace!(
          name = secret_name,
          "Using 'none' missing behavior"
        );
        errors.push(format!(
          "Missing secret '{secret_name}'"
        ));
        return Default::default();
      }

      trace!(
        name = secret_name,
        behavior = missing_behavior,
        "Got invalid missing behavior"
      );

      errors.push(format!("Missing secret '{secret_name}' with invalid missing behavior: {missing_behavior}"));
      Default::default()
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

  #[test]
  fn later_environments_win_on_collision() {
    let secrets = vec![
      secret("A", "prod"),
      secret("A", "base"),
      secret("B", "base"),
      secret("C", "other"),
    ];
    let envs = ["base".to_string(), "prod".to_string()];
    let map = layer_secrets_by_environment(secrets.clone(), &envs);
    assert_eq!(map["A"].data.as_deref(), Some("A@prod"));
    assert_eq!(map["B"].data.as_deref(), Some("B@base"));
    // Not in requested environments
    assert!(!map.contains_key("C"));

    let envs = ["prod".to_string(), "base".to_string()];
    let map = layer_secrets_by_environment(secrets, &envs);
    assert_eq!(map["A"].data.as_deref(), Some("A@base"));
  }

  #[test]
  fn no_environments_yields_no_secrets() {
    let map =
      layer_secrets_by_environment(vec![secret("A", "base")], &[]);
    assert!(map.is_empty());
  }
}
