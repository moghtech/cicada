//! What a filesystem, a node, an environment or a secret may be
//! called.
//! Enforced at the api boundary (400) rather than the database,
//! so the reason reaches the client.

use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};

/// The longest name a path component may have, in bytes: node,
/// filesystem and environment names. Most filesystems cap a file
/// name at 255 bytes (`NAME_MAX`), so a longer node or filesystem
/// name could never materialize on a device; environments follow
/// the same rule (a name is one segment of the environment's path).
/// It also keeps the names well inside the btree index entry limit
/// (about 2.7 kB), which failed longer names with a 500 (54000),
/// and their audit rows with them.
pub(crate) const MAX_NAME_BYTES: usize = 255;

/// The longest secret name, in bytes: secrets may be addressed by
/// Vault style paths (`app/db/password`), so more than one path
/// component's worth, still well inside the btree index entry limit
/// of the `(environment, name)` indexes.
pub(crate) const MAX_SECRET_NAME_BYTES: usize = 1024;

/// A 400 when `name` is longer than `max` bytes.
fn ensure_name_length(
  kind: &str,
  name: &str,
  max: usize,
) -> mogh_error::Result<()> {
  if name.len() > max {
    return Err(
      anyhow!(
        "Invalid {kind} name: {} bytes long, at most {max} allowed.",
        name.len()
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// Validates a node name, returning it trimmed: the single path
/// component rule filesystems ([validate_filesystem_name]) and
/// environments ([validate_environment_name]) build on.
///
/// All end up as a single path component on a device — a
/// filesystem mounts at `<default_mount_root>/<name>`, its nodes
/// are the files and folders below — so a name that carries a `/`,
/// a NUL, or means "this directory" / "the parent directory"
/// either escapes the mount or addresses something else entirely.
/// An empty name is unaddressable (`find_node_with_path` walks
/// path components, which are never empty). At most
/// [MAX_NAME_BYTES] long. `kind` names the resource in the error.
pub(crate) fn validate_name(
  kind: &str,
  name: &str,
) -> mogh_error::Result<String> {
  let name = name.trim();
  ensure_name_length(kind, name, MAX_NAME_BYTES)?;
  if name.is_empty()
    || name == "."
    || name == ".."
    || name.contains(['/', '\0'])
  {
    return Err(
      anyhow!(
        "Invalid {kind} name: {name:?}. A name must be a single \
        path component: not empty, not '.' or '..', and without \
        '/' or NUL characters."
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(name.to_string())
}

/// The characters an environment name may not contain, on top of
/// [validate_name]'s: the separators of the grammars that address
/// environments by path. `+` and `,` split environment lists
/// (Periphery's `env=` and environment mount specs, the loader's
/// `CICADA_ENVIRONMENTS`, mogh_config's `cicada://…?env=`, hook
/// selectors joining an environment mount's environments with
/// `+`), `&`, `=` and `?` structure the `cicada://` query, `|`
/// separates spec parameters, and `;` or a line break the specs of
/// Periphery's `CICADA_ENVIRONMENTS` / `CICADA_HOOKS` (a CR goes
/// with the LF). None of these grammars has an escape, so a name
/// holding one would address something else.
const ENVIRONMENT_NAME_RESERVED: &[char] =
  &['+', ',', '&', '|', ';', '?', '=', '\n', '\r'];

/// The characters a filesystem name may not contain, on top of
/// [validate_name]'s: `,` separates hook selectors and list values,
/// `|` spec parameters, `;` or a line break the specs of
/// `CICADA_FILESYSTEMS` / `CICADA_HOOKS` (a CR goes with the LF),
/// and `?` starts the query of a `cicada://` path. A `=` or a bare
/// `*` stays legal: mount specs take either as a name, and a hook
/// selects such a filesystem by its mountpoint instead.
const FILESYSTEM_NAME_RESERVED: &[char] =
  &[',', '|', ';', '?', '\n', '\r'];

/// Validates an environment name, returning it trimmed: the
/// [validate_name] rule (a name is one segment of the environment's
/// path), and none of the [ENVIRONMENT_NAME_RESERVED] separators.
pub(crate) fn validate_environment_name(
  name: &str,
) -> mogh_error::Result<String> {
  let name = validate_name("environment", name)?;
  refuse_reserved(
    "environment",
    &name,
    ENVIRONMENT_NAME_RESERVED,
    "they separate specs, their parameters and the environment \
    lists of mount specs, CICADA_ENVIRONMENTS and cicada:// paths",
  )?;
  Ok(name)
}

/// Validates a reference to an environment on another Cicada Core
/// (a Cicada secret mapping's `path`, a Cicada filesystem source's
/// `source_environments`): an id (`env_…`) or a path (`app/prod`),
/// each segment an environment name. Returns it trimmed of
/// surrounding whitespace and `/`; a segment is never rewritten (one
/// with surrounding whitespace is refused), so what is stored is
/// what was sent. `what` names the field in the error.
pub(crate) fn normalize_environment_reference(
  what: &str,
  reference: &str,
) -> mogh_error::Result<String> {
  let reference = reference.trim().trim_matches('/');
  if reference.is_empty() {
    return Err(
      anyhow!(
        "'{what}' must name a remote environment, by id (env_…) or \
        path (app/prod)"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  for segment in reference.split('/') {
    if validate_environment_name(segment)? != segment {
      return Err(
        anyhow!(
          "Invalid '{what}': the segment {segment:?} carries \
          surrounding whitespace"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
  }
  Ok(reference.to_string())
}

/// Validates a filesystem name, returning it trimmed: the
/// [validate_name] rule (the name is the mount directory), and none
/// of the [FILESYSTEM_NAME_RESERVED] separators.
pub(crate) fn validate_filesystem_name(
  name: &str,
) -> mogh_error::Result<String> {
  let name = validate_name("filesystem", name)?;
  refuse_reserved(
    "filesystem",
    &name,
    FILESYSTEM_NAME_RESERVED,
    "they separate mount specs, their parameters and hook \
    selectors, and start the query of a cicada:// path",
  )?;
  Ok(name)
}

/// A 400 naming every reserved character when `name` holds any of
/// them, each escaped (`'\n'`) so the message stays on one line.
fn refuse_reserved(
  kind: &str,
  name: &str,
  reserved: &[char],
  why: &str,
) -> mogh_error::Result<()> {
  if !name.contains(reserved) {
    return Ok(());
  }
  let listed = reserved
    .iter()
    .map(|c| format!("{c:?}"))
    .collect::<Vec<_>>()
    .join(" ");
  Err(
    anyhow!(
      "Invalid {kind} name: {name:?}. A name must not contain any \
      of {listed}: {why}."
    )
    .status_code(StatusCode::BAD_REQUEST),
  )
}

/// Validates a secret name, returning it trimmed.
///
/// Secrets are served as env file entries (`NAME=value`, `#`
/// comments carrying the description), so a name env syntax cannot
/// represent is refused up front: one such secret, created through
/// any other path, makes GetEnvironmentEnvFile a 409 for the whole
/// environment. A `:` is refused too: every interpolation mode
/// splits a reference at its first `:` into the name and the
/// missing value behaviour (`[[NAME:-default]]`), so such a secret
/// could never be referenced. That one stays out of
/// [crate::env_file::representable_name]: an env file serves a
/// `:` name fine, and a secret named before the rule keeps
/// exporting (renaming it is the way out). At most
/// [MAX_SECRET_NAME_BYTES] long.
pub(crate) fn validate_secret_name(
  name: &str,
) -> mogh_error::Result<String> {
  let name = name.trim();
  ensure_name_length("secret", name, MAX_SECRET_NAME_BYTES)?;
  if !crate::env_file::representable_name(name) {
    return Err(
      anyhow!(
        "Invalid secret name: {name:?}. A name must not be empty, \
        contain '=' or line breaks, or start with '#', 'export ' \
        or a byte order mark — it has to survive env file syntax."
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  if name.contains(':') {
    return Err(
      anyhow!(
        "Invalid secret name: {name:?}. A name must not contain \
        ':', which separates the name from the missing value \
        behaviour in interpolation references \
        ([[NAME:-default]]), so such a secret could never be \
        interpolated."
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(name.to_string())
}

#[cfg(test)]
mod tests {
  use super::*;

  fn status(res: mogh_error::Result<String>) -> StatusCode {
    res.unwrap_err().status
  }

  #[test]
  fn environment_names_refuse_list_separators() {
    assert_eq!(validate_environment_name(" prod ").unwrap(), "prod");
    assert_eq!(
      validate_environment_name("my-app.v2_x@eu").unwrap(),
      "my-app.v2_x@eu"
    );
    for name in [
      "c++", "a+b", "a,b", "a&b", "a|b", "a;b", "a?b", "a=b", "a\nb",
      "a\rb",
    ] {
      let err = validate_environment_name(name).unwrap_err();
      assert_eq!(err.status, StatusCode::BAD_REQUEST, "{name:?}");
      let message = format!("{:#}", err.error);
      assert!(message.contains("'+' ',' '&'"), "{message}");
      // The line breaks are listed escaped, on one line.
      assert!(message.contains(r"'\n' '\r'"), "{message}");
      assert!(!message.contains('\n'), "{message}");
    }
    // The single path segment rule still applies.
    for name in ["", " ", ".", "..", "a/b", "a\0b"] {
      assert_eq!(
        status(validate_environment_name(name)),
        StatusCode::BAD_REQUEST,
        "{name:?}"
      );
    }
  }

  #[test]
  fn filesystem_names_refuse_spec_separators() {
    assert_eq!(validate_filesystem_name(" app ").unwrap(), "app");
    // `+` and `&` split nothing a filesystem name appears in. A `=`
    // or a bare `*` stays legal too: mount specs take either as a
    // name, though a hook selects such a filesystem by mountpoint
    // (its selector list refuses a `=`, and `*` is every mount).
    for name in ["c++", "a&b", "a=b", "*", "my-app.v2"] {
      assert_eq!(validate_filesystem_name(name).unwrap(), name);
    }
    for name in ["a,b", "a|b", "a;b", "a?b", "a\nb", "a\rb"] {
      let err = validate_filesystem_name(name).unwrap_err();
      assert_eq!(err.status, StatusCode::BAD_REQUEST, "{name:?}");
      let message = format!("{:#}", err.error);
      assert!(
        message.contains(r"',' '|' ';' '?' '\n' '\r'"),
        "{message}"
      );
    }
    assert_eq!(
      status(validate_filesystem_name("a/b")),
      StatusCode::BAD_REQUEST
    );
  }

  #[test]
  fn node_names_keep_the_path_component_rule_only() {
    for name in ["a+b", "a,b", "a|b", "a;b", "a?b", "a&b", "a=b"] {
      assert_eq!(validate_name("node", name).unwrap(), name);
    }
  }

  #[test]
  fn names_are_length_capped() {
    // Bytes, not chars: 'é' is two.
    let at_cap = "a".repeat(MAX_NAME_BYTES);
    let validators: [fn(&str) -> mogh_error::Result<String>; 3] = [
      |name| validate_name("node", name),
      validate_filesystem_name,
      validate_environment_name,
    ];
    for validate in validators {
      assert_eq!(validate(&at_cap).unwrap(), at_cap);
      // Surrounding whitespace is trimmed before the cap applies.
      assert_eq!(validate(&format!(" {at_cap} ")).unwrap(), at_cap);
      let err = validate(&format!("{at_cap}a")).unwrap_err();
      assert_eq!(err.status, StatusCode::BAD_REQUEST);
      assert!(format!("{:#}", err.error).contains("at most 255"));
      assert_eq!(
        status(validate(&"é".repeat(MAX_NAME_BYTES / 2 + 1))),
        StatusCode::BAD_REQUEST
      );
    }
    let secret = "S".repeat(MAX_SECRET_NAME_BYTES);
    assert_eq!(validate_secret_name(&secret).unwrap(), secret);
    assert_eq!(
      status(validate_secret_name(&format!("{secret}S"))),
      StatusCode::BAD_REQUEST
    );
  }

  #[test]
  fn secret_names_refuse_the_interpolation_separator() {
    assert_eq!(validate_secret_name(" DB_URL ").unwrap(), "DB_URL");
    // `/` (Vault folders), dots, and the closing delimiters of the
    // other modes stay legal.
    for name in ["app/db", "DATABASE.URL", "a]b", "a}b"] {
      assert_eq!(validate_secret_name(name).unwrap(), name);
    }
    let err = validate_secret_name("db:url").unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST);
    assert!(format!("{:#}", err.error).contains("':'"));
    assert_eq!(
      status(validate_secret_name("A=B")),
      StatusCode::BAD_REQUEST
    );
  }
}
