//! The cicada path syntax: `filesystem/path/inside.yaml` for a file,
//! `.env` for the environment stack itself.

use std::path::{Component, Path, PathBuf};

use anyhow::{Context as _, anyhow};

/// What a cicada path addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CicadaPath {
  /// A file: the first component names the filesystem (name or
  /// id), the rest is the path inside it.
  File { filesystem: String, path: PathBuf },
  /// The reserved path `.env`: the given environments rendered as
  /// an env file. A filesystem that happens to be called `.env`
  /// stays addressable by its id.
  EnvFile,
}

impl CicadaPath {
  /// A leading `/` or `./` is not a filesystem name: `fs/a.yaml`,
  /// `/fs/a.yaml` and `./fs/a.yaml` address the same file.
  pub(crate) fn parse(path: &Path) -> anyhow::Result<CicadaPath> {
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
          "Invalid path {path:?}: expected a filesystem name or id, found {other:?}"
        ));
      }
      None => {
        return Err(anyhow!(
          "Invalid path {path:?}: missing the filesystem name or id"
        ));
      }
    };
    let rest = components.collect::<PathBuf>();
    // Core addresses files by text: a path which is not UTF-8 names
    // none (and would not serialize into the request).
    if rest.to_str().is_none() {
      return Err(anyhow!(
        "Invalid path {path:?}: the path inside the filesystem is not valid unicode"
      ));
    }
    if first == ".env" && rest.as_os_str().is_empty() {
      return Ok(CicadaPath::EnvFile);
    }
    Ok(CicadaPath::File {
      filesystem: first,
      path: rest,
    })
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn files_normalize_and_env_is_reserved() {
    let file = CicadaPath::File {
      filesystem: "app".into(),
      path: PathBuf::from("conf/config.yaml"),
    };
    for path in [
      "app/conf/config.yaml",
      "/app/conf/config.yaml",
      "./app/conf/config.yaml",
    ] {
      assert_eq!(CicadaPath::parse(Path::new(path)).unwrap(), file);
    }
    for path in [".env", "/.env", "./.env"] {
      assert_eq!(
        CicadaPath::parse(Path::new(path)).unwrap(),
        CicadaPath::EnvFile
      );
    }
    // A filesystem named `.env` with a path inside is a file.
    assert_eq!(
      CicadaPath::parse(Path::new(".env/x")).unwrap(),
      CicadaPath::File {
        filesystem: ".env".into(),
        path: PathBuf::from("x"),
      }
    );
    // The filesystem alone addresses its root (no data, as before).
    assert_eq!(
      CicadaPath::parse(Path::new("app")).unwrap(),
      CicadaPath::File {
        filesystem: "app".into(),
        path: PathBuf::new(),
      }
    );
    assert!(CicadaPath::parse(Path::new("")).is_err());
    assert!(CicadaPath::parse(Path::new("/")).is_err());
    assert!(CicadaPath::parse(Path::new("../app/x")).is_err());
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
      let e = CicadaPath::parse(path).unwrap_err();
      assert!(
        format!("{e:#}").contains("not valid unicode"),
        "{e:#}"
      );
    }
  }
}
