//! What a filesystem, a node, an environment, a secret, a secret
//! mapping, a device, an onboarding key or a policy may be called,
//! and the group tags users, devices, policies and onboarding keys
//! carry.
//! Enforced at the api boundary (400) rather than the database,
//! so the reason reaches the client.

use cicada_client::entities::policy::{SCOPE_ALL, SUBTREE_SUFFIX};
use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::anyhow,
};

/// The longest name a path component may have, in bytes: node,
/// filesystem and environment names. Most filesystems cap a file
/// name at 255 bytes (`NAME_MAX`), so a longer node or filesystem
/// name could never materialize on a device; environments follow
/// the same rule (a name is one segment of the environment's path),
/// and so do the [labels](validate_label). It also keeps the names
/// well inside the btree index entry limit (about 2.7 kB), which
/// failed longer names with a 500 (54000), and their audit rows
/// with them.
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

/// Validates the name of a device, an onboarding key or a policy,
/// returning it trimmed: not empty, at most [MAX_NAME_BYTES] long.
/// These names only label the row (lists, audit rows, the client
/// a request authenticated as, log lines), so no printable
/// character is reserved, but `web` and `web ` must not be two
/// names, nor `""` one at all. A control character (a line break,
/// a tab, a terminal escape) labels nothing and would forge the
/// text log lines naming the row: refused (any device or onboarding
/// key holder names a device). `kind` names the resource in the
/// error.
pub(crate) fn validate_label(
  kind: &str,
  name: &str,
) -> mogh_error::Result<String> {
  let name = name.trim();
  ensure_name_length(kind, name, MAX_NAME_BYTES)?;
  if name.is_empty() {
    return Err(
      anyhow!("Invalid {kind} name: a name must not be empty.")
        .status_code(StatusCode::BAD_REQUEST),
    );
  }
  refuse_control_characters(kind, name)?;
  Ok(name.to_string())
}

/// A 400 for a name holding a control character (a line break, a
/// tab, a terminal escape): it labels nothing, and the text log
/// lines naming the row would carry it raw (log forging). The error
/// does not repeat the name, for the same reason. For the names no
/// grammar reserves characters in ([validate_label],
/// [validate_mapping_name], [validate_plain_name]).
fn refuse_control_characters(
  kind: &str,
  name: &str,
) -> mogh_error::Result<()> {
  if name.chars().any(char::is_control) {
    return Err(
      anyhow!(
        "Invalid {kind} name: control characters (line breaks, \
        tabs, escapes) are not allowed."
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// The group tags of a user, a device, a policy or an onboarding
/// key as they are stored: each trimmed, empty ones dropped, and
/// repeats dropped (the first kept). Policies apply by exact group
/// overlap, so `ops ` on a device would silently miss the `ops`
/// policy, and an empty group would match every other one.
pub(crate) fn normalize_groups(groups: Vec<String>) -> Vec<String> {
  crate::db::query::user::dedupe(
    groups
      .into_iter()
      .map(|group| group.trim().to_string())
      .filter(|group| !group.is_empty())
      .collect(),
  )
}

/// [normalize_groups] for a user, a device or an onboarding key,
/// refusing the group `*` (400): on a policy it stands for every
/// user, so no principal is named it. A name ending in `/*` is
/// refused too: in a policy's `managed_groups` it is a prefix
/// entry, every group below the prefix.
pub(crate) fn principal_groups(
  groups: Vec<String>,
) -> mogh_error::Result<Vec<String>> {
  let groups = normalize_groups(groups);
  if groups.iter().any(|group| group == SCOPE_ALL) {
    return Err(
      anyhow!(
        "'{SCOPE_ALL}' is no group name: on a policy it stands for \
        every user"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  if let Some(group) =
    groups.iter().find(|group| group.ends_with(SUBTREE_SUFFIX))
  {
    return Err(
      anyhow!(
        "'{group}' is no group name: in a policy's managed_groups \
        '<prefix>{SUBTREE_SUFFIX}' stands for every group below the \
        prefix"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(groups)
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

/// [validate_name] for a node (a file or a folder), which is never
/// named `*` either (400): in a policy's path entry
/// (`<filesystem id>/<path>/*`) a trailing `*` is everything below
/// the folder, so no node may be one. A filesystem or environment
/// may still be named `*`.
pub(crate) fn validate_node_name(
  name: &str,
) -> mogh_error::Result<String> {
  let name = validate_name("node", name)?;
  if name == "*" {
    return Err(
      anyhow!(
        "Invalid node name: \"*\". In a policy's path entry a \
        trailing '*' is everything below the folder, so no file or \
        folder is named it."
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(name)
}

/// The characters an environment name may not contain, on top of
/// [validate_name]'s: the separators of the grammars that address
/// environments by path. `+` and `,` split environment lists
/// (Periphery's `env=` and environment mount specs, the loader's
/// `CICADA_ENVIRONMENTS` and `cicada://…?env=` paths, hook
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
/// [crate::env_file::representable_env_name]: an env file serves a
/// `:` name fine, and a secret named before the rule keeps
/// exporting (renaming it is the way out). At most
/// [MAX_SECRET_NAME_BYTES] long.
pub(crate) fn validate_secret_name(
  name: &str,
) -> mogh_error::Result<String> {
  let name = name.trim();
  ensure_name_length("secret", name, MAX_SECRET_NAME_BYTES)?;
  if !crate::env_file::representable_env_name(name) {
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

/// Validates a secret mapping name, returning it trimmed. The name
/// is a label: errors and logs name the mapping by it, and the UI
/// and Terraform tell an environment's mappings apart by it, so it
/// may hold any printable character, but an empty one names nothing
/// and a control character is refused
/// ([refuse_control_characters]). At most [MAX_NAME_BYTES] long,
/// which keeps it inside the btree entry limit of the
/// `(environment, name)` index.
pub(crate) fn validate_mapping_name(
  name: &str,
) -> mogh_error::Result<String> {
  let name = name.trim();
  ensure_name_length("secret mapping", name, MAX_NAME_BYTES)?;
  if name.is_empty() {
    return Err(
      anyhow!("Invalid secret mapping name: it must not be empty.")
        .status_code(StatusCode::BAD_REQUEST),
    );
  }
  refuse_control_characters("secret mapping", name)?;
  Ok(name.to_string())
}

/// Validates the name of a resource no grammar addresses by path
/// (an encryption key, a key / secret / filesystem provider),
/// returning it trimmed: not empty, and no control character
/// ([refuse_control_characters]: these names reach the log lines
/// too). Over-long names are refused centrally (the index entry
/// limit, 400).
pub(crate) fn validate_plain_name(
  kind: &str,
  name: &str,
) -> mogh_error::Result<String> {
  let name = name.trim();
  if name.is_empty() {
    return Err(
      anyhow!("Invalid {kind} name: a name must not be empty.")
        .status_code(StatusCode::BAD_REQUEST),
    );
  }
  refuse_control_characters(kind, name)?;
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
  fn labels_are_trimmed_and_not_empty() {
    assert_eq!(validate_label("device", " web 1 ").unwrap(), "web 1");
    // No character is reserved.
    for name in ["a/b", "a,b", "..", "a|b;c"] {
      assert_eq!(validate_label("policy", name).unwrap(), name);
    }
    for name in ["", " ", "\t\n"] {
      let err = validate_label("device", name).unwrap_err();
      assert_eq!(err.status, StatusCode::BAD_REQUEST, "{name:?}");
      assert!(format!("{:#}", err.error).contains("device name"));
    }
  }

  /// A label with a control character inside is refused, whatever
  /// the character, and the error doesn't repeat the name (it would
  /// carry the line break into the log line of the refusal).
  #[test]
  fn labels_refuse_control_characters() {
    for name in [
      "web-1 (dev_x) | connected\n2026-10-08T12:00:00Z  INFO Core: forged",
      "a\rb",
      "a\tb",
      "a\u{1b}[31mb",
      "a\u{7f}b",
      "a\u{85}b",
      "a\0b",
    ] {
      let err = validate_label("device", name).unwrap_err();
      assert_eq!(err.status, StatusCode::BAD_REQUEST, "{name:?}");
      let message = format!("{:#}", err.error);
      assert!(message.contains("control characters"), "{message}");
      assert!(!message.contains("forged"), "{message}");
    }
    // Leading / trailing whitespace is trimmed, not refused; other
    // characters stay.
    assert_eq!(validate_label("policy", "\tops\n").unwrap(), "ops");
    assert_eq!(
      validate_label("policy", "ops ✓ 1").unwrap(),
      "ops ✓ 1"
    );
  }

  /// Secret mapping names and the plain names (encryption keys,
  /// providers) refuse a control character inside like the labels,
  /// without repeating the name; printable characters stay theirs.
  #[test]
  fn mapping_and_plain_names_refuse_control_characters() {
    let validators: [fn(&str) -> mogh_error::Result<String>; 2] =
      [validate_mapping_name, |name| {
        validate_plain_name("provider", name)
      }];
    for validate in validators {
      for name in [
        "vault (prod)\n2026-10-08T12:00:00Z  INFO Core: forged",
        "a\rb",
        "a\tb",
        "a\u{1b}[31mb",
        "a\u{7f}b",
        "a\u{85}b",
        "a\0b",
      ] {
        let err = validate(name).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST, "{name:?}");
        let message = format!("{:#}", err.error);
        assert!(message.contains("control characters"), "{message}");
        assert!(!message.contains("forged"), "{message}");
      }
      assert_eq!(
        validate("\tvault ✓ eu/1\n").unwrap(),
        "vault ✓ eu/1"
      );
    }
  }

  #[test]
  fn groups_are_trimmed_and_deduped() {
    let groups = [" ops", "", "dev", "ops ", "  ", "dev", "a b"]
      .map(String::from)
      .to_vec();
    assert_eq!(normalize_groups(groups), ["ops", "dev", "a b"]);
    assert!(normalize_groups(vec![String::from(" ")]).is_empty());
  }

  /// A principal is never named `*` (every user) or `<prefix>/*` (a
  /// prefix entry of the managed groups); a group below a prefix
  /// is a name like any other.
  #[test]
  fn principal_groups_refuse_the_policy_spellings() {
    for group in ["*", "team/*", "/*"] {
      let err =
        principal_groups(vec![String::from(group)]).unwrap_err();
      assert_eq!(err.status, StatusCode::BAD_REQUEST, "{group}");
    }
    assert_eq!(
      principal_groups(vec![
        String::from("team/eu"),
        String::from("*x")
      ])
      .unwrap(),
      ["team/eu", "*x"]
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
    let validators: [fn(&str) -> mogh_error::Result<String>; 4] = [
      |name| validate_name("node", name),
      validate_filesystem_name,
      validate_environment_name,
      |name| validate_label("device", name),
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
  fn mapping_names_are_trimmed_labels() {
    assert_eq!(
      validate_mapping_name(" vault kv ").unwrap(),
      "vault kv"
    );
    // A label: path separators and the other names' reserved
    // characters are fine.
    for name in ["a/b", "a:b", "a=b", "a,b|c"] {
      assert_eq!(validate_mapping_name(name).unwrap(), name);
    }
    for name in ["", "   ", "\n"] {
      let err = validate_mapping_name(name).unwrap_err();
      assert_eq!(err.status, StatusCode::BAD_REQUEST, "{name:?}");
      assert!(
        format!("{:#}", err.error)
          .contains("Invalid secret mapping name"),
        "{name:?}"
      );
    }
    let at_cap = "m".repeat(MAX_NAME_BYTES);
    assert_eq!(validate_mapping_name(&at_cap).unwrap(), at_cap);
    assert_eq!(
      status(validate_mapping_name(&format!("{at_cap}m"))),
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
  #[test]
  fn plain_names_are_trimmed_and_non_empty() {
    assert_eq!(
      validate_plain_name("encryption key", " prod ").unwrap(),
      "prod"
    );
    // No path rule: these names address nothing by path.
    assert_eq!(
      validate_plain_name("provider", "eu/vault.v2").unwrap(),
      "eu/vault.v2"
    );
    for name in ["", "  ", "\n\t"] {
      assert_eq!(
        validate_plain_name("provider", name).unwrap_err().status,
        StatusCode::BAD_REQUEST
      );
    }
  }

  /// A node is never named `*`; a filesystem may be.
  #[test]
  fn node_names_refuse_the_wildcard() {
    let err = validate_node_name("*").unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST);
    assert_eq!(validate_node_name(" a* ").unwrap(), "a*");
    assert_eq!(validate_filesystem_name("*").unwrap(), "*");
  }
}
