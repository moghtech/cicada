//! The cicada path syntax: `cicada://filesystem/path/inside.yaml`
//! for a file, `cicada://.env` for the environment stack itself,
//! `?env=app/prod+eu` for the environments to interpolate with, and
//! `&keys=A+B` for the secrets of `.env` to load.
//! [CicadaPath] parses the whole, [Target] what is addressed once
//! the scheme and the query are off.

use std::{
  fmt,
  path::{Component, Path, PathBuf},
  str::FromStr,
};

use anyhow::{Context as _, anyhow, bail};
use cicada_client::api::read::{
  KeysRefusal, MAX_KEY_BYTES, MAX_KEYS, check_keys,
};
use serde::de::DeserializeOwned;

/// The scheme every cicada path starts with. `cicada://...`,
/// `cicada:/...` and `cicada:...` are one and the same path.
pub const SCHEME: &str = "cicada:";

/// What the query errors of [CicadaPath::parse] add: the query
/// starts at the first `?`, so one in a file's name reads as the
/// start of the query.
const QUESTION_MARK_IN_NAME: &str = "The query starts at the first `?`: a file or folder whose name holds a `?` can't be named in a cicada path, load it with cicada_loader::load(path, environments)";

/// Whether `path` is a cicada path: it starts with [SCHEME]
/// (leading whitespace aside), whatever follows. A config library
/// tells its `cicada://` sources from its local paths with this,
/// and [CicadaPath::parse] says whether the rest holds up.
pub fn is_cicada_path(path: &str) -> bool {
  path.trim_start().starts_with(SCHEME)
}

/// A `cicada://` path: one string naming what to load and the
/// environments to load it with, the form a `mogh_config` path
/// list takes.
///
/// ```text
/// cicada://my-app/config.yaml?env=app/prod+eu
/// cicada://.env?env=app/prod
/// cicada://.env?env=app/prod&keys=DB_PASSWORD+DB_USER
/// cicada://fs_01K6.../config.yaml
/// ```
///
/// - The scheme is `cicada:`, followed by any number of `/`:
///   `cicada://my-app/config.yaml`, `cicada:/my-app/config.yaml` and
///   `cicada:my-app/config.yaml` are the same path.
/// - The path names the filesystem first (name or id), then the file
///   inside it. The path `.env` is reserved: it names the
///   environments themselves, rendered as an env file (a filesystem
///   called `.env` stays addressable by its id). A `..` component is
///   refused.
/// - The query holds the environments to interpolate with (for
///   `.env`: to render), each by id or path, under `env` (`envs`,
///   `environment` and `environments` are accepted too): `+` layers
///   several, later ones winning on secret name collisions, and so
///   does a second `env=`. A file without one loads as written,
///   and `.env` needs at least one. Any other parameter is an
///   error.
/// - For `.env`, `keys=` selects the secrets to load, with `+`
///   between their names (`key=` is a second spelling). Cicada sends
///   only these secrets. A change of a different secret does not
///   change the entry, and does not give a change notification. If
///   the environments do not have a secret that `keys=` names, the
///   load gives an error. `keys=` on a file is an error, because
///   Cicada interpolates a file with all secrets of its
///   environments. A secret with `+`, `,` or `&` in its name cannot
///   be in the list.
/// - `,` between the names works too, as in the `keys=` of a
///   Periphery mount spec, but not in a comma separated path list
///   such as `mogh_config`'s `CONFIG_PATHS`: the list cuts the path
///   at the `,`. Write `+` there.
/// - Surrounding whitespace is ignored.
///
/// Environments form a tree and a child inherits its parents, so
/// `app/prod` alone covers `app`. Core refuses `?`, `+`, `&` and `=`
/// in environment names and `?` in filesystem names, so those need
/// no escaping. A file or folder may hold a `?` in its name though,
/// and the path is cut at its first `?`: such a file can't be named
/// in a `cicada://` path (nothing escapes the `?`). Load it with
/// [crate::load], which takes the path inside Cicada and the
/// environments apart.
///
/// [Display](fmt::Display) writes the path back in its canonical
/// spelling (`cicada://`, `?env=a+b` and `&keys=a+b` with the names
/// in alphabetical sequence), which parses to the same path, also
/// in a comma separated path list.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CicadaPath {
  target: Target,
  /// What follows the scheme, normalized: `filesystem/inside.yaml`,
  /// or `.env`.
  path: PathBuf,
  environments: Vec<String>,
  /// The names of `keys=`, in alphabetical sequence, each one time.
  keys: Vec<String>,
}

impl CicadaPath {
  /// Parses a `cicada://` path, see the type's docs for the syntax.
  /// A string which does not start with the scheme is an error, as
  /// is one whose path or query does not hold up; nothing is loaded
  /// and the loader is not initialized.
  pub fn parse(path: &str) -> anyhow::Result<CicadaPath> {
    let trimmed = path.trim();
    let Some(rest) = trimmed.strip_prefix(SCHEME) else {
      bail!(
        "{trimmed:?} is not a cicada path: expected `cicada://filesystem/path?env=app/prod`, or `cicada://.env?env=app/prod` for the environments themselves"
      );
    };
    let rest = rest.trim_start_matches('/');
    let (inner, query) = match rest.split_once('?') {
      Some((inner, query)) => (inner, Some(query)),
      None => (rest, None),
    };
    let target = Target::parse(Path::new(inner))
      .with_context(|| format!("Invalid cicada path {trimmed:?}"))?;
    let mut environments = Vec::new();
    let mut keys = None;
    for pair in query
      .unwrap_or_default()
      .split('&')
      .map(str::trim)
      .filter(|pair| !pair.is_empty())
    {
      let Some((key, value)) = pair.split_once('=') else {
        bail!(
          "Invalid cicada path {trimmed:?}: query parameter {pair:?} has no `=`; the environments are given as `?env=app/prod+eu`. {QUESTION_MARK_IN_NAME}"
        );
      };
      let key = key.trim();
      if KEYS_PARAMS.contains(&key) {
        if keys.is_some() {
          bail!(
            "Invalid cicada path {trimmed:?}: keys= is given two times; give all names in one keys=, with '+' between them"
          );
        }
        keys = Some(parse_keys(key, value).with_context(|| {
          format!("Invalid cicada path {trimmed:?}")
        })?);
        continue;
      }
      if !matches!(
        key,
        "env" | "envs" | "environment" | "environments"
      ) {
        bail!(
          "Invalid cicada path {trimmed:?}: unknown query parameter {key:?}; the parameters are `env` (`?env=app/prod+eu`) and, for `.env`, `keys` (`&keys=DB_PASSWORD+DB_USER`). {QUESTION_MARK_IN_NAME}"
        );
      }
      environments.extend(
        value
          .split('+')
          .map(str::trim)
          .filter(|environment| !environment.is_empty())
          .map(String::from),
      );
    }
    if target == Target::EnvFile && environments.is_empty() {
      bail!(
        "Invalid cicada path {trimmed:?}: `.env` needs at least one environment (`cicada://.env?env=app/prod`)"
      );
    }
    if keys.is_some() && target != Target::EnvFile {
      bail!(
        "Invalid cicada path {trimmed:?}: keys= selects the secrets of `.env` (`cicada://.env?env=app/prod&keys=DB_PASSWORD`); Cicada interpolates a file with all secrets of its environments"
      );
    }
    Ok(CicadaPath {
      path: target.path(),
      target,
      environments,
      keys: keys.unwrap_or_default(),
    })
  }

  /// The path inside Cicada, normalized: the filesystem (name or
  /// id) and the file inside it (`my-app/config.yaml`), or `.env`
  /// for the environments themselves. The one [crate::load] takes.
  pub fn path(&self) -> &Path {
    &self.path
  }

  /// The filesystem the path names, as written (name or id); `None`
  /// for `.env`.
  pub fn filesystem(&self) -> Option<&str> {
    match &self.target {
      Target::File { filesystem, .. } => Some(filesystem),
      Target::EnvFile => None,
    }
  }

  /// Whether the path is `.env`: the environments themselves, in
  /// env file syntax.
  pub fn is_env_file(&self) -> bool {
    self.target == Target::EnvFile
  }

  /// The environments of the query, in order. Empty for a file
  /// means no interpolation.
  pub fn environments(&self) -> &[String] {
    &self.environments
  }

  /// The names of the secrets that `keys=` selects, in alphabetical
  /// sequence, each one time. Empty if the path has no `keys=`:
  /// `.env` then has all secrets of the environments. A file has no
  /// `keys=`.
  pub fn keys(&self) -> &[String] {
    &self.keys
  }

  /// Loads the path: the file interpolated with its environments,
  /// or for `.env` the environments rendered as an env file. See
  /// [crate::load] for the loader's initialization, blocking and
  /// cache rules.
  pub fn load(&self) -> anyhow::Result<String> {
    crate::load_target(
      &self.target,
      self.environments.clone(),
      self.keys.clone(),
    )
  }

  /// [Self::load] read into `T` by the file's format, see
  /// [crate::load_as].
  pub fn load_as<T: DeserializeOwned>(&self) -> anyhow::Result<T> {
    crate::load_target_as(
      &self.target,
      self.environments.clone(),
      self.keys.clone(),
    )
  }
}

impl FromStr for CicadaPath {
  type Err = anyhow::Error;

  fn from_str(path: &str) -> anyhow::Result<CicadaPath> {
    CicadaPath::parse(path)
  }
}

impl fmt::Display for CicadaPath {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "{SCHEME}//{}", self.path.display())?;
    if !self.environments.is_empty() {
      write!(f, "?env={}", self.environments.join("+"))?;
    }
    if !self.keys.is_empty() {
      let separator = if self.environments.is_empty() {
        '?'
      } else {
        '&'
      };
      // `+`, not `,`: the path stays whole in a comma separated
      // path list (mogh_config's `CONFIG_PATHS`).
      write!(f, "{separator}keys={}", self.keys.join("+"))?;
    }
    Ok(())
  }
}

/// The two spellings of the parameter that selects the secrets of
/// `.env`, the same as in an environment mount spec of Periphery.
const KEYS_PARAMS: [&str; 2] = ["keys", "key"];

/// Reads the names of `keys=` (or `key=`, the parameter `param`):
/// the names of secrets in Cicada, with `+` (or `,`) between them.
/// The result is in alphabetical sequence and has each name one
/// time. As a result, `keys=B+A`, `keys=A+B` and `keys=A,B` are the
/// same entry of the cache.
///
/// These values are errors: no name, a list that Cicada rejects in
/// the `keys` of a read ([check_keys]: more than [MAX_KEYS] names, a
/// name of more than [MAX_KEY_BYTES] bytes, a name with a NUL
/// character), and a name that an env file cannot have. `.env` is an
/// env file, and the file cannot have a line for such a name.
fn parse_keys(
  param: &str,
  value: &str,
) -> anyhow::Result<Vec<String>> {
  let mut names = value
    .split(['+', ','])
    .map(str::trim)
    .filter(|name| !name.is_empty())
    .map(String::from)
    .collect::<Vec<_>>();
  names.sort_unstable();
  names.dedup();
  if names.is_empty() {
    bail!(
      "{param}= gives no name; give the names of the secrets with '+' between them, or remove {param}= to load all secrets of the environments"
    );
  }
  // The rules of Cicada for the keys of a read. The name is not in
  // the message: it is too long for a line, or it has a NUL
  // character.
  if let Err(refusal) = check_keys(&names) {
    match refusal {
      KeysRefusal::TooMany(count) => {
        bail!(
          "{param}= gives {count} names; the maximum is {MAX_KEYS}"
        )
      }
      KeysRefusal::TooLong(bytes) => bail!(
        "{param}= has a name of {bytes} bytes; no secret has a name of more than {MAX_KEY_BYTES} bytes"
      ),
      KeysRefusal::Nul => bail!(
        "{param}= has a name with a NUL character; no secret has one"
      ),
    }
  }
  if let Some(name) = names
    .iter()
    .find(|name| !mogh_env_parser::representable_env_name(name))
  {
    bail!(
      "{param}= names {name:?}, which an env file cannot have: a name does not start with '#', 'export ' or a byte order mark, and has no '=' and no line break"
    );
  }
  Ok(names)
}

/// What a path inside Cicada addresses, the scheme and the query
/// off: `filesystem/path/inside.yaml` for a file, `.env` for the
/// environment stack itself.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Target {
  /// A file: the first component names the filesystem (name or
  /// id), the rest is the path inside it.
  File { filesystem: String, path: PathBuf },
  /// The reserved path `.env`: the given environments rendered as
  /// an env file. A filesystem that happens to be called `.env`
  /// stays addressable by its id.
  EnvFile,
}

impl Target {
  /// A leading `/` or `./` is not a filesystem name: `fs/a.yaml`,
  /// `/fs/a.yaml` and `./fs/a.yaml` address the same file. A `..`
  /// anywhere is refused, as Core would. The error says what is
  /// wrong without naming the path: the caller does, in the spelling
  /// it got it in.
  pub(crate) fn parse(path: &Path) -> anyhow::Result<Target> {
    let mut components = path.components().filter(|component| {
      !matches!(component, Component::RootDir | Component::CurDir)
    });
    let first = match components.next() {
      Some(Component::Normal(name)) => name
        .to_str()
        .context("Filesystem name is not valid unicode")?
        .to_string(),
      Some(other) => {
        return Err(anyhow!(
          "expected a filesystem name or id, found {other:?}"
        ));
      }
      None => {
        return Err(anyhow!("missing the filesystem name or id"));
      }
    };
    let rest = components
      .inspect(|component| {
        debug_assert!(!matches!(
          component,
          Component::RootDir | Component::CurDir
        ));
      })
      .collect::<PathBuf>();
    // Core refuses a path holding `..` (400): refused here, before
    // it is asked.
    if rest.components().any(|c| c == Component::ParentDir) {
      return Err(anyhow!(
        "the path inside the filesystem holds `..`, which Cicada refuses"
      ));
    }
    // Core addresses files by text: a path which is not UTF-8 names
    // none (and would not serialize into the request).
    if rest.to_str().is_none() {
      return Err(anyhow!(
        "the path inside the filesystem is not valid unicode"
      ));
    }
    if first == ".env" && rest.as_os_str().is_empty() {
      return Ok(Target::EnvFile);
    }
    Ok(Target::File {
      filesystem: first,
      path: rest,
    })
  }

  /// The normalized path inside Cicada: `filesystem/inside.yaml`,
  /// or `.env`.
  pub(crate) fn path(&self) -> PathBuf {
    match self {
      Target::File { filesystem, path } => {
        Path::new(filesystem).join(path)
      }
      Target::EnvFile => PathBuf::from(".env"),
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn files_normalize_and_env_is_reserved() {
    let file = Target::File {
      filesystem: "app".into(),
      path: PathBuf::from("conf/config.yaml"),
    };
    for path in [
      "app/conf/config.yaml",
      "/app/conf/config.yaml",
      "./app/conf/config.yaml",
    ] {
      assert_eq!(Target::parse(Path::new(path)).unwrap(), file);
    }
    assert_eq!(file.path(), PathBuf::from("app/conf/config.yaml"));
    for path in [".env", "/.env", "./.env"] {
      assert_eq!(
        Target::parse(Path::new(path)).unwrap(),
        Target::EnvFile
      );
    }
    assert_eq!(Target::EnvFile.path(), PathBuf::from(".env"));
    // A filesystem named `.env` with a path inside is a file.
    assert_eq!(
      Target::parse(Path::new(".env/x")).unwrap(),
      Target::File {
        filesystem: ".env".into(),
        path: PathBuf::from("x"),
      }
    );
    // The filesystem alone addresses its root (no data, as before).
    assert_eq!(
      Target::parse(Path::new("app")).unwrap(),
      Target::File {
        filesystem: "app".into(),
        path: PathBuf::new(),
      }
    );
    assert!(Target::parse(Path::new("")).is_err());
    assert!(Target::parse(Path::new("/")).is_err());
    // `..` anywhere: Core refuses it, so it is refused before Core
    // is asked (it used to be refused only as the first component).
    for path in ["../app/x", "app/../x", "app/conf/../x", "app/.."] {
      let e = Target::parse(Path::new(path)).unwrap_err();
      assert!(
        format!("{e:#}").contains("..") || path.starts_with(".."),
        "{path}: {e:#}"
      );
    }
    // A name which merely contains dots is a name.
    assert!(Target::parse(Path::new("app/...x/..y")).is_ok());
  }

  /// A path which is not UTF-8 is an error before anything is
  /// asked, in the filesystem name or in the path inside it (which
  /// used to reach the request's serialization, and panic there).
  #[cfg(unix)]
  #[test]
  fn paths_which_are_not_unicode_are_refused() {
    use std::os::unix::ffi::OsStrExt as _;
    for path in [&b"app/\xff.yaml"[..], b"app/conf/\xfe/x", b"\xff/x"]
    {
      let path = Path::new(std::ffi::OsStr::from_bytes(path));
      let e = Target::parse(path).unwrap_err();
      assert!(
        format!("{e:#}").contains("not valid unicode"),
        "{e:#}"
      );
    }
  }

  /// The syntax a `mogh_config` path list spells: the scheme in its
  /// three spellings, the environments under `env` with `+` or a
  /// repeated parameter, `.env` for the environments themselves.
  #[test]
  fn parses_cicada_paths() {
    for prefix in ["cicada:", "cicada:/", "cicada://", "cicada:///"] {
      let path = CicadaPath::parse(&format!(
        "{prefix}filesystem/path/config.yaml?env=prod+us-east"
      ))
      .unwrap();
      assert_eq!(
        path.path(),
        Path::new("filesystem/path/config.yaml")
      );
      assert_eq!(path.filesystem(), Some("filesystem"));
      assert!(!path.is_env_file());
      assert_eq!(path.environments(), ["prod", "us-east"]);
      assert_eq!(
        path.to_string(),
        "cicada://filesystem/path/config.yaml?env=prod+us-east"
      );
    }
    // A repeated parameter, the longer names, surrounding
    // whitespace, blanks in the lists.
    let path = CicadaPath::parse(
      "  cicada://fs/config.yaml?env=a&envs= b +&environment=c&environments=d+ e  ",
    )
    .unwrap();
    assert_eq!(path.path(), Path::new("fs/config.yaml"));
    assert_eq!(path.environments(), ["a", "b", "c", "d", "e"]);
    // No query: the file as written, with no environment.
    for path in
      ["cicada://fs/config.yaml", "cicada://fs/config.yaml?"]
    {
      let path = CicadaPath::parse(path).unwrap();
      assert_eq!(path.path(), Path::new("fs/config.yaml"));
      assert!(path.environments().is_empty());
      assert_eq!(path.to_string(), "cicada://fs/config.yaml");
    }
    // The environments themselves.
    let env =
      CicadaPath::parse("cicada://.env?env=app/prod").unwrap();
    assert!(env.is_env_file());
    assert_eq!(env.filesystem(), None);
    assert_eq!(env.path(), Path::new(".env"));
    assert_eq!(env.environments(), ["app/prod"]);
    assert_eq!(env.to_string(), "cicada://.env?env=app/prod");
    // A filesystem named `.env` with a path inside is a file.
    let file = CicadaPath::parse("cicada://.env/x").unwrap();
    assert!(!file.is_env_file());
    assert_eq!(file.filesystem(), Some(".env"));
    // By id.
    let by_id = "cicada://fs_01K6ABCDEFGHJKMNPQRSTVWXYZ/config.yaml";
    assert_eq!(
      CicadaPath::parse(by_id).unwrap().filesystem(),
      Some("fs_01K6ABCDEFGHJKMNPQRSTVWXYZ")
    );
    // `FromStr`, and the canonical spelling round-trips.
    for spelling in [
      "cicada:fs/a.toml?envs=x",
      "cicada://.env?env=a+b",
      "cicada://fs/dir/a.json",
    ] {
      let path: CicadaPath = spelling.parse().unwrap();
      assert_eq!(
        path.to_string().parse::<CicadaPath>().unwrap(),
        path
      );
    }
  }

  /// What is refused, with a message naming the path as written:
  /// no scheme, nothing after it, `..`, an unknown parameter, a
  /// parameter without `=`, `.env` without an environment.
  #[test]
  fn refuses_what_is_not_a_cicada_path() {
    for (path, expected) in [
      ("/etc/config.yaml", "is not a cicada path"),
      ("cicada", "is not a cicada path"),
      ("cicada://", "missing the filesystem name or id"),
      ("cicada://?env=prod", "missing the filesystem name or id"),
      ("cicada://../app/x", "expected a filesystem name or id"),
      ("cicada://app/../x?env=prod", "holds `..`"),
      ("cicada://app/x?enb=prod", "unknown query parameter \"enb\""),
      ("cicada://app/x?prod", "has no `=`"),
      ("cicada://.env", "needs at least one environment"),
      ("cicada://.env?env=+", "needs at least one environment"),
    ] {
      let e = CicadaPath::parse(path).unwrap_err();
      let message = format!("{e:#}");
      assert!(message.contains(expected), "{path}: {message}");
      if path.starts_with(SCHEME) {
        assert!(message.contains(path), "{path}: {message}");
      }
    }
  }

  /// `keys=` selects secrets of `.env`, with `+` between the names,
  /// or `,`. The names are in alphabetical sequence and each one
  /// time. As a result, all spellings of one selection are one path.
  /// `key=` is a second spelling. The canonical spelling has `+`, so
  /// that a comma separated path list (mogh_config's `CONFIG_PATHS`)
  /// does not cut the path.
  #[test]
  fn keys_select_secrets_of_env() {
    let path = CicadaPath::parse(
      "cicada://.env?env=app/prod&keys= DB_USER +DB_PASSWORD++DB_USER",
    )
    .unwrap();
    assert!(path.is_env_file());
    assert_eq!(path.environments(), ["app/prod"]);
    assert_eq!(path.keys(), ["DB_PASSWORD", "DB_USER"]);
    assert_eq!(
      path.to_string(),
      "cicada://.env?env=app/prod&keys=DB_PASSWORD+DB_USER"
    );
    assert!(!path.to_string().contains(','));
    assert_eq!(path.to_string().parse::<CicadaPath>().unwrap(), path);
    // The other sequence, `,` as in a Periphery mount spec, the two
    // mixed, the other spelling, `keys=` before `env=`.
    for spelling in [
      "cicada://.env?env=app/prod&keys=DB_USER+DB_PASSWORD",
      "cicada://.env?env=app/prod&keys=DB_USER,DB_PASSWORD",
      "cicada://.env?env=app/prod&keys=DB_USER,DB_PASSWORD+DB_USER",
      "cicada://.env?key=DB_PASSWORD+DB_USER&env=app/prod",
    ] {
      assert_eq!(CicadaPath::parse(spelling).unwrap(), path);
    }
    // Names with the characters a secret name can have.
    let path = CicadaPath::parse(
      "cicada://.env?env=a&keys=DATABASE.ADDRESS+a/b",
    )
    .unwrap();
    assert_eq!(path.keys(), ["DATABASE.ADDRESS", "a/b"]);
    // No keys=: all secrets.
    assert!(
      CicadaPath::parse("cicada://.env?env=a")
        .unwrap()
        .keys()
        .is_empty()
    );
  }

  /// The errors of `keys=`. Each tells what to write, and names the
  /// path as it is written.
  #[test]
  fn keys_errors() {
    let long = "A".repeat(MAX_KEY_BYTES + 1);
    let many = (0..=MAX_KEYS)
      .map(|i| format!("K{i}"))
      .collect::<Vec<_>>()
      .join(",");
    for (path, expected) in [
      ("cicada://.env?env=a&keys=", "keys= gives no name"),
      ("cicada://.env?env=a&key= ,", "key= gives no name"),
      ("cicada://.env?env=a&keys=+ +", "keys= gives no name"),
      (
        "cicada://.env?env=a&keys=A&keys=B",
        "keys= is given two times",
      ),
      (
        "cicada://.env?env=a&keys=A&key=B",
        "keys= is given two times",
      ),
      (
        "cicada://app/config.yaml?env=a&keys=A",
        "keys= selects the secrets of `.env`",
      ),
      (
        "cicada://.env?env=a&keys=#A",
        "which an env file cannot have",
      ),
      (
        "cicada://.env?env=a&keys=A=B",
        "which an env file cannot have",
      ),
      (
        "cicada://.env?env=a&Keys=A",
        "unknown query parameter \"Keys\"",
      ),
      ("cicada://.env?keys=A", "needs at least one environment"),
    ] {
      let e = CicadaPath::parse(path).unwrap_err();
      let message = format!("{e:#}");
      assert!(message.contains(expected), "{path}: {message}");
      assert!(message.contains(path), "{path}: {message}");
    }
    let message = format!(
      "{:#}",
      CicadaPath::parse(&format!("cicada://.env?env=a&keys={long}"))
        .unwrap_err()
    );
    assert!(message.contains("a name of 1025 bytes"), "{message}");
    let message = format!(
      "{:#}",
      CicadaPath::parse(&format!("cicada://.env?env=a&keys={many}"))
        .unwrap_err()
    );
    assert!(message.contains("gives 1025 names"), "{message}");
    // A name with a NUL character, which an env file could hold:
    // Cicada rejects a read with it. The name is not in the message.
    let path = "cicada://.env?env=a&keys=A,B\0C";
    let message =
      format!("{:#}", CicadaPath::parse(path).unwrap_err());
    assert!(
      message.contains("keys= has a name with a NUL character")
        && !message.contains("B\0C"),
      "{message}"
    );
  }

  /// A file whose name holds a `?` can't be named: the query starts
  /// at the first `?`. The query errors say so, and how to load it.
  #[test]
  fn a_question_mark_in_a_file_name_starts_the_query() {
    for path in [
      "cicada://app/what?.toml?env=prod",
      "cicada://app/a?b.yaml",
      "cicada://app/dir?/config.yaml",
    ] {
      let message =
        format!("{:#}", CicadaPath::parse(path).unwrap_err());
      assert!(
        message.contains("whose name holds a `?` can't be named"),
        "{path}: {message}"
      );
      assert!(
        message.contains("cicada_loader::load(path, environments)"),
        "{path}: {message}"
      );
    }
  }

  #[test]
  fn tells_a_cicada_path_by_its_scheme() {
    for path in ["cicada://a/b", "cicada:a", " cicada:/a", "cicada:"]
    {
      assert!(is_cicada_path(path), "{path}");
    }
    for path in ["/etc/cicada", "cicada", "Cicada://a", "./cicada:x"]
    {
      assert!(!is_cicada_path(path), "{path}");
    }
  }
}
