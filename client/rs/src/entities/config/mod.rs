use std::{
  collections::HashSet,
  path::{Path, PathBuf},
};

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
/// is, unless it carries credentials (`https://user:pw@host`) or a
/// query, which are redacted (mogh_logger's
/// [redact_url_credentials], the one rule of the apps for a url in
/// a log). No address should have either, and one which does is
/// refused at startup, after the config was logged.
pub fn sanitize_address(address: &str) -> String {
  redact_url_credentials(address)
}

/// The url as a log shows it: without its credentials
/// (`user:password@`) or its query (tokens and api keys tend to live
/// there), each replaced by [REDACTED], over-redacting a url the
/// parser can't be trusted with (see mogh_logger). The path is shown:
/// a url whose path is the secret is not one to log at all.
pub use mogh_logger::redact_url_credentials;

/// A `cicada:` config source among an app's config paths, see
/// [cicada_config_sources].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CicadaConfigSource {
  /// The source as written, eg. `cicada://app/config.toml?env=app`
  /// (surrounding whitespace aside).
  pub source: String,
  /// The include file listing it, None for a config path.
  pub include_file: Option<PathBuf>,
}

impl std::fmt::Display for CicadaConfigSource {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match &self.include_file {
      None => write!(f, "config path {:?}", self.source),
      Some(file) => {
        write!(
          f,
          "config path {:?} (listed in {file:?})",
          self.source
        )
      }
    }
  }
}

/// Whether a config path is a `cicada:` source, as the loader
/// (`cicada_loader::is_cicada_path`, the owner of the syntax) and
/// mogh_config tell one (`cicada://...`, `cicada:/...`,
/// `cicada:...`), leading whitespace aside. A mirror, not a call:
/// the loader depends on this crate.
pub fn is_cicada_config_source(path: &Path) -> bool {
  path.to_string_lossy().trim_start().starts_with("cicada:")
}

/// The `cicada:` sources mogh_config reaches from `paths`, in the
/// order it reaches them: each listed one, and each line of the
/// include file (`include_file_name`) of a listed directory, or of a
/// directory such a line names, recursively.
///
/// For an app which must load none of them whatever mogh_config's
/// `cicada` feature is (cargo unifies a feature over a workspace
/// build, so Periphery built beside Core links the mogh_config Core
/// asks the feature of), or which loads without them (Core's health
/// probe). Include files are read the way mogh_config reads them:
/// one path per line, a `#` comment line or an end of line comment
/// (a `#` after whitespace) left out, a relative line taken from
/// the directory. Read only: what can't be read (a missing path, an
/// unreadable include file) is left for mogh_config to report, and
/// a directory reached again (an include cycle) is not read twice.
pub fn cicada_config_sources(
  paths: &[&Path],
  include_file_name: &str,
) -> Vec<CicadaConfigSource> {
  let mut sources = Vec::new();
  let mut visited = HashSet::new();
  for path in paths {
    if is_cicada_config_source(path) {
      sources.push(CicadaConfigSource {
        source: path.to_string_lossy().trim().to_string(),
        include_file: None,
      });
    } else {
      included_cicada_sources(
        path,
        include_file_name,
        &mut visited,
        &mut sources,
      );
    }
  }
  sources
}

/// The `cicada:` lines of the include file of the directory at
/// `path` (nothing for a file), and of the directories its other
/// lines name, see [cicada_config_sources].
fn included_cicada_sources(
  path: &Path,
  include_file_name: &str,
  visited: &mut HashSet<PathBuf>,
  sources: &mut Vec<CicadaConfigSource>,
) {
  if include_file_name.is_empty() {
    return;
  }
  let Ok(folder) = path.canonicalize() else {
    return;
  };
  if !folder.is_dir() || !visited.insert(folder.clone()) {
    return;
  }
  let include_file = folder.join(include_file_name);
  let Ok(contents) = std::fs::read_to_string(&include_file) else {
    return;
  };
  for line in contents
    .split('\n')
    .map(str::trim)
    .filter(|line| !line.is_empty() && !line.starts_with('#'))
    .map(|line| {
      line
        .split_once(" #")
        .or_else(|| line.split_once("\t#"))
        .map(|(path, _)| path.trim())
        .unwrap_or(line)
    })
  {
    if is_cicada_config_source(Path::new(line)) {
      sources.push(CicadaConfigSource {
        source: line.to_string(),
        include_file: Some(include_file.clone()),
      });
    } else {
      included_cicada_sources(
        &folder.join(line),
        include_file_name,
        visited,
        sources,
      );
    }
  }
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
    CicadaConfigSource, cicada_config_sources, parse_duration,
  };

  /// The `cicada:` sources a config walk reaches: listed, or lines
  /// of the include files of the listed directories and of the
  /// directories those include, comments and cycles as mogh_config
  /// reads them.
  #[test]
  fn cicada_config_sources_are_found_through_includes() {
    use std::path::Path;
    let root = std::env::temp_dir().join(format!(
      "cicada-config-sources-test-{}",
      std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let (main, shared, nested) =
      (root.join("main"), root.join("shared"), root.join("nested"));
    for dir in [&main, &shared, &nested] {
      std::fs::create_dir_all(dir).unwrap();
    }
    std::fs::write(main.join("app.config.toml"), "port = 1\n")
      .unwrap();
    std::fs::write(
      main.join(".include"),
      "# cicada://commented/out.toml\n\
      ../shared # cicada://end/of/line.toml\n\
      \n\
      missing-dir\n",
    )
    .unwrap();
    // Includes the directory including it: walked once.
    std::fs::write(
      shared.join(".include"),
      "../nested\n../main\n  cicada:shared/b.toml  \n",
    )
    .unwrap();
    std::fs::write(
      nested.join(".include"),
      "cicada://nested/a.toml?env=app\n",
    )
    .unwrap();

    let found = |paths: &[&Path], include_file_name: &str| {
      cicada_config_sources(paths, include_file_name)
    };
    let shared_dir = shared.canonicalize().unwrap();
    let nested_dir = nested.canonicalize().unwrap();
    assert_eq!(
      found(
        &[
          &main,
          Path::new(" cicada://listed/config.toml"),
          &main.join("app.config.toml"),
        ],
        ".include"
      ),
      [
        CicadaConfigSource {
          source: String::from("cicada://nested/a.toml?env=app"),
          include_file: Some(nested_dir.join(".include")),
        },
        CicadaConfigSource {
          source: String::from("cicada:shared/b.toml"),
          include_file: Some(shared_dir.join(".include")),
        },
        CicadaConfigSource {
          source: String::from("cicada://listed/config.toml"),
          include_file: None,
        },
      ]
    );
    // Without include files, only the listed sources count.
    assert_eq!(found(&[&main], ""), []);
    // A local file, a missing path: none.
    assert_eq!(
      found(
        &[&main.join("app.config.toml"), &root.join("missing")],
        ".include"
      ),
      []
    );
    let _ = std::fs::remove_dir_all(&root);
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
