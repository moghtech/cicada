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

fn default_config_keywords() -> Vec<String> {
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

  use super::parse_duration;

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
