pub mod core;
pub mod logger;
pub mod periphery;

/// The one redaction marker of every sanitized config and `Debug`
/// impl: [REDACTED] for a set value, empty for an unset one.
pub use mogh_auth_client::config::{REDACTED, empty_or_redacted};

/// A key spec for logs: a `file:` path is shown (a path, not a
/// secret), anything else is [empty_or_redacted].
pub fn redact_unless_file(value: &str) -> String {
  if value.starts_with("file:") {
    value.to_string()
  } else {
    empty_or_redacted(value)
  }
}

/// An address (of Core, or one Core is reached at) for logs: as it
/// is, unless it carries credentials (`https://user:pw@host`), which
/// are redacted ([periphery::sanitize_url]). No address should have
/// any, and one which does is refused at startup, after the config
/// was logged.
pub fn sanitize_address(address: &str) -> String {
  if address.contains('@') {
    periphery::sanitize_url(address)
  } else {
    address.to_string()
  }
}

/// A variable an `Env` reads under a second name as well: the
/// `#[serde(alias)]` of one of its fields.
#[derive(Debug, Clone, Copy)]
pub struct EnvAlias {
  /// The field's own name, eg. `CICADA_CONFIG_PATHS`.
  pub canonical: &'static str,
  /// Its other name, eg. `CICADA_CONFIG_PATH`.
  pub alias: &'static str,
}

/// A variable [resolve_env_aliases] left out: set together with the
/// other name of its field, which is read instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IgnoredEnvVar {
  /// The name read.
  pub used: String,
  /// The name left out.
  pub ignored: String,
}

/// The environment variables `vars` for envy to read an `Env` from,
/// each field set under both of its names (`aliases`) cut down to
/// one: serde refuses a field given twice ("duplicate field"),
/// which would fail the whole environment before logging is even
/// set up. The canonical name wins, unless it is set but blank and
/// the alias is not (a blank variable counts as unset, as for
/// `CICADA_CORE_ADDRESS`). Names compare in any case, as envy reads
/// them.
///
/// Returns the variables to read, and the ones left out, for the
/// caller to warn about. Only by name: the aliases include client
/// secrets.
pub fn resolve_env_aliases(
  vars: impl IntoIterator<Item = (String, String)>,
  aliases: &[EnvAlias],
) -> (Vec<(String, String)>, Vec<IgnoredEnvVar>) {
  let mut vars = vars.into_iter().collect::<Vec<_>>();
  let mut ignored = Vec::new();
  for EnvAlias { canonical, alias } in aliases {
    let position = |vars: &[(String, String)], name: &str| {
      vars
        .iter()
        .position(|(key, _)| key.eq_ignore_ascii_case(name))
    };
    let (Some(canonical), Some(alias)) =
      (position(&vars, canonical), position(&vars, alias))
    else {
      continue;
    };
    let blank = |index: usize| vars[index].1.trim().is_empty();
    let (used, left_out) = if blank(canonical) && !blank(alias) {
      (alias, canonical)
    } else {
      (canonical, alias)
    };
    ignored.push(IgnoredEnvVar {
      used: vars[used].0.clone(),
      ignored: vars[left_out].0.clone(),
    });
    vars.remove(left_out);
  }
  (vars, ignored)
}

/// The entries of a comma separated list variable (envy splits on
/// `,` and nothing else), each trimmed, blank ones dropped: `a, b,`
/// is `a` and `b`, as the lists' consumers compare entries exactly.
/// `None` when no entry is left: a variable set but blank counts as
/// unset, so the config file's list stays (rather than one blank
/// entry, which matches nothing, or an empty list, which for
/// `allowed_groups` would admit everyone).
pub fn env_list(list: Option<Vec<String>>) -> Option<Vec<String>> {
  let list = list?
    .into_iter()
    .map(|entry| entry.trim().to_string())
    .filter(|entry| !entry.is_empty())
    .collect::<Vec<_>>();
  (!list.is_empty()).then_some(list)
}

/// The config file name patterns used without
/// `CICADA_CONFIG_KEYWORDS`.
pub fn default_config_keywords() -> Vec<String> {
  vec![String::from("*config.*")]
}

fn default_merge_nested_config() -> bool {
  true
}

fn default_extend_config_arrays() -> bool {
  true
}

/// The longest duration [parse_duration] accepts: about 100 years.
/// Far past any sensible interval, and small enough that adding it
/// to an `Instant` can never overflow (which panics).
pub const MAX_DURATION_SECS: u64 = 100 * 365 * 24 * 60 * 60;

/// Parses the duration syntax of the config fields that take one
/// (`key_rotation_interval`, `auto_shutdown`, `default_sync_interval`,
/// a mount's `sync=`): `60`, `60s`, `5m`, `2h`, `1d`. Bare numbers
/// are seconds. Anything longer than [MAX_DURATION_SECS] is refused
/// rather than wrapped around or clamped.
pub fn parse_duration(
  input: &str,
) -> mogh_error::anyhow::Result<std::time::Duration> {
  use mogh_error::anyhow::{Context as _, anyhow};
  let input = input.trim();
  let (value, unit) = match input.find(|c: char| !c.is_ascii_digit())
  {
    Some(i) => input.split_at(i),
    None => (input, "s"),
  };
  let value = value
    .parse::<u64>()
    .with_context(|| format!("Invalid duration value in {input}"))?;
  let multiplier: u64 = match unit.trim() {
    "s" => 1,
    "m" => 60,
    "h" => 60 * 60,
    "d" => 60 * 60 * 24,
    unit => {
      return Err(anyhow!(
        "Invalid duration unit '{unit}', expected one of: s, m, h, d"
      ));
    }
  };
  let secs = value
    .checked_mul(multiplier)
    .filter(|secs| *secs <= MAX_DURATION_SECS)
    .with_context(|| {
      format!(
        "Duration {input} is too long, at most {MAX_DURATION_SECS}s (about 100 years)"
      )
    })?;
  Ok(std::time::Duration::from_secs(secs))
}

#[cfg(test)]
mod tests {
  use std::time::Duration;

  use super::{
    EnvAlias, IgnoredEnvVar, env_list, parse_duration,
    resolve_env_aliases,
  };

  /// Holds an `Env` type's alias table to its `#[serde(alias)]`s
  /// (`source` is the file declaring it): every alias in the source
  /// is listed, and every listed pair is an alias of its canonical
  /// name, so set together they fail envy as a duplicate field, and
  /// resolved they read as the canonical value.
  pub(super) fn assert_env_aliases_listed<
    T: serde::de::DeserializeOwned + std::fmt::Debug,
  >(
    source: &str,
    aliases: &[EnvAlias],
  ) {
    let declared = source
      .split("alias = \"")
      .skip(1)
      .map(|rest| &rest[..rest.find('"').unwrap()])
      .collect::<Vec<_>>();
    assert!(!declared.is_empty());
    for alias in &declared {
      assert!(
        aliases
          .iter()
          .any(|listed| listed.alias.eq_ignore_ascii_case(alias)),
        "the alias {alias} is not listed"
      );
    }
    assert_eq!(declared.len(), aliases.len(), "{declared:?}");
    for EnvAlias { canonical, alias } in aliases {
      let vars = || {
        [
          (canonical.to_string(), String::from("canonical")),
          (alias.to_string(), String::from("alias")),
        ]
      };
      let err = envy::from_iter::<_, T>(vars()).unwrap_err();
      assert!(
        err.to_string().contains("duplicate field"),
        "{canonical} / {alias}: {err}"
      );
      let (vars, ignored) = resolve_env_aliases(vars(), aliases);
      assert_eq!(
        vars,
        [(canonical.to_string(), String::from("canonical"))]
      );
      assert_eq!(ignored.len(), 1);
      envy::from_iter::<_, T>(vars).unwrap();
    }
  }

  #[test]
  fn env_aliases_resolve_to_one_name() {
    const ALIASES: &[EnvAlias] = &[
      EnvAlias {
        canonical: "CICADA_A",
        alias: "CICADA_A_OLD",
      },
      EnvAlias {
        canonical: "CICADA_B",
        alias: "CICADA_B_OLD",
      },
    ];
    let resolve = |vars: &[(&str, &str)]| {
      resolve_env_aliases(
        vars
          .iter()
          .map(|(key, value)| (key.to_string(), value.to_string())),
        ALIASES,
      )
    };
    let names = |vars: &[(String, String)]| {
      vars.iter().map(|(key, _)| key.clone()).collect::<Vec<_>>()
    };
    // Both names: the canonical one is read, in any case.
    let (vars, ignored) = resolve(&[
      ("CICADA_A_OLD", "old"),
      ("cicada_a", "new"),
      ("CICADA_OTHER", "x"),
    ]);
    assert_eq!(names(&vars), ["cicada_a", "CICADA_OTHER"]);
    assert_eq!(
      ignored,
      [IgnoredEnvVar {
        used: String::from("cicada_a"),
        ignored: String::from("CICADA_A_OLD"),
      }]
    );
    // A blank canonical name yields to the alias, not the reverse.
    let (vars, ignored) =
      resolve(&[("CICADA_B", " "), ("CICADA_B_OLD", "old")]);
    assert_eq!(
      vars,
      [(String::from("CICADA_B_OLD"), String::from("old"))]
    );
    assert_eq!(ignored[0].ignored, "CICADA_B");
    let (vars, _) =
      resolve(&[("CICADA_B", "new"), ("CICADA_B_OLD", "")]);
    assert_eq!(names(&vars), ["CICADA_B"]);
    // One name alone is left as it is.
    let (vars, ignored) = resolve(&[("CICADA_A_OLD", "old")]);
    assert_eq!(names(&vars), ["CICADA_A_OLD"]);
    assert!(ignored.is_empty());
  }

  #[test]
  fn env_lists_are_trimmed_and_blank_is_unset() {
    let list = |entries: &[&str]| {
      env_list(Some(entries.iter().map(|e| e.to_string()).collect()))
    };
    assert_eq!(list(&[" a", " b ", "", " "]).unwrap(), ["a", "b"]);
    assert_eq!(list(&[""]), None);
    assert_eq!(list(&[" ", ""]), None);
    assert_eq!(env_list(None), None);
  }

  #[test]
  fn parses_durations() {
    assert_eq!(
      parse_duration("60").unwrap(),
      Duration::from_secs(60)
    );
    assert_eq!(
      parse_duration("90s").unwrap(),
      Duration::from_secs(90)
    );
    assert_eq!(
      parse_duration("5m").unwrap(),
      Duration::from_secs(5 * 60)
    );
    assert_eq!(
      parse_duration("2h").unwrap(),
      Duration::from_secs(2 * 60 * 60)
    );
    assert_eq!(
      parse_duration("1d").unwrap(),
      Duration::from_secs(24 * 60 * 60)
    );
    assert_eq!(
      parse_duration(" 30 s ").unwrap(),
      Duration::from_secs(30)
    );
    assert!(parse_duration("").is_err());
    assert!(parse_duration("m").is_err());
    assert!(parse_duration("5x").is_err());
    assert!(parse_duration("1.5m").is_err());
  }

  /// Overflowing products are refused, not wrapped around (release)
  /// or panicking (debug), and so is anything past the ceiling.
  #[test]
  fn refuses_durations_too_long() {
    use super::MAX_DURATION_SECS;
    // Overflows u64 seconds once multiplied.
    assert!(parse_duration("213503982334602d").is_err());
    // Fits u64, but far past the ceiling.
    assert!(parse_duration("18446744073709551615").is_err());
    assert!(
      parse_duration(&format!("{}", MAX_DURATION_SECS + 1)).is_err()
    );
    // The ceiling itself is accepted.
    assert_eq!(
      parse_duration(&format!("{}d", MAX_DURATION_SECS / 86400))
        .unwrap(),
      Duration::from_secs(MAX_DURATION_SECS)
    );
  }
}
