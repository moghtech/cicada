//! What a filesystem, a node or a secret may be called.
//! Enforced at the api boundary (400) rather than the database,
//! so the reason reaches the client.

use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};

/// Validates a filesystem / node name, returning it trimmed.
///
/// Both end up as a single path component on a device — a
/// filesystem mounts at `<default_mount_root>/<name>`, its nodes
/// are the files and folders below — so a name that carries a `/`,
/// a NUL, or means "this directory" / "the parent directory"
/// either escapes the mount or addresses something else entirely.
/// An empty name is unaddressable (`find_node_with_path` walks
/// path components, which are never empty). `kind` names the
/// resource in the error.
pub(crate) fn validate_name(
  kind: &str,
  name: &str,
) -> mogh_error::Result<String> {
  let name = name.trim();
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

/// Validates a secret name, returning it trimmed.
///
/// Secrets are served as env file entries (`NAME=value`, `#`
/// comments carrying the description), so a name env syntax cannot
/// represent is refused up front: one such secret, created through
/// any other path, makes GetEnvironmentEnvFile a 409 for the whole
/// environment.
pub(crate) fn validate_secret_name(
  name: &str,
) -> mogh_error::Result<String> {
  let name = name.trim();
  if !crate::env_file::representable_name(name) {
    return Err(
      anyhow!(
        "Invalid secret name: {name:?}. A name must not be empty, \
        contain '=' or line breaks, or start with '#' or \
        'export ' — it has to survive env file syntax."
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(name.to_string())
}
