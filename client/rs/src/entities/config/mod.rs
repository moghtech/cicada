pub mod core;
pub mod logger;
pub mod periphery;

fn default_config_keywords() -> Vec<String> {
  vec![String::from("*config.*")]
}

fn default_merge_nested_config() -> bool {
  true
}

fn default_extend_config_arrays() -> bool {
  true
}

/// Parses the duration syntax of the config fields that take one
/// (`key_rotation_interval`, `auto_shutdown`, `default_sync_interval`,
/// a mount's `sync=`): `60`, `60s`, `5m`, `2h`, `1d`. Bare numbers
/// are seconds.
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
  let secs = match unit.trim() {
    "s" => value,
    "m" => value * 60,
    "h" => value * 60 * 60,
    "d" => value * 60 * 60 * 24,
    unit => {
      return Err(anyhow!(
        "Invalid duration unit '{unit}', expected one of: s, m, h, d"
      ));
    }
  };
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
}
