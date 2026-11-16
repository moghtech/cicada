import type { Types } from "cicada_client";

/*
 * Core's name rules (bin/core/src/names.rs), mirrored so a form shows
 * Core's refusal while the name is typed rather than after a round
 * trip and a toast. Like Core, every rule looks at the trimmed name
 * (Core stores it trimmed). Each returns the message to show, or
 * null when Core takes the name; none refuses what Core takes.
 */

/** Core's cap on a path component's name (nodes, filesystems,
 * environments) and on a label (devices, onboarding keys, policies,
 * secret mappings), in bytes (utf-8). */
export const MAX_NAME_BYTES = 255;

/** Core's cap on a secret name, in bytes: a Vault style path may
 * hold several components. */
export const MAX_SECRET_NAME_BYTES = 1024;

/** The length of `name` as Core counts it: utf-8 bytes. */
export function nameBytes(name: string): number {
  return new TextEncoder().encode(name).length;
}

/** Core's message for a (trimmed) name over `max` bytes. */
export function nameLengthError(trimmed: string, max: number): string | null {
  const bytes = nameBytes(trimmed);
  return bytes > max
    ? `Name is ${bytes} bytes long, at most ${max} allowed`
    : null;
}

/** A control character (Unicode Cc, Rust's `char::is_control`): a
 * line break, a tab, a terminal escape. */
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;

/** What Core trims off a name: Rust's `str::trim`, Unicode
 * White_Space. Unlike JavaScript's `trim` it takes NEL (U+0085, a
 * control character) and keeps the byte order mark. */
const CORE_TRIM =
  /^[\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+|[\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+$/g;

/**
 * Core's refusal of a control character in a name
 * (`refuse_control_characters`): the names reach log lines, where a
 * line break or a terminal escape would forge or garble them. A plain
 * name, a label, a node's, a secret's, an environment's and a
 * filesystem's take it (the last four after their own line break
 * refusal). Looks at the name as Core trims it, so a NEL around it is
 * no refusal.
 */
export function controlCharacterError(name: string): string | null {
  return CONTROL.test(name.replace(CORE_TRIM, ""))
    ? "Name cannot contain control characters (line breaks, tabs, escapes)"
    : null;
}

/**
 * The name of what no grammar addresses by path, an encryption key or
 * a provider (`validate_plain_name`): not
 * empty, and no control character ({@link controlCharacterError}).
 */
export function plainNameError(name: string): string | null {
  const trimmed = name.trim();
  if (!trimmed) return "Name cannot be empty";
  return controlCharacterError(name);
}

/**
 * A label, the name of a device, an onboarding key, a policy or a
 * secret mapping (`validate_label`, `validate_mapping_name`): a plain
 * name of at most {@link MAX_NAME_BYTES}.
 */
export function labelError(name: string): string | null {
  return plainNameError(name) ?? nameLengthError(name.trim(), MAX_NAME_BYTES);
}

/**
 * A role's name (`custom_role_name`): a label ({@link labelError})
 * no other role has. A built-in role's name is reserved (400),
 * another custom role's taken (409). `roles` are the roles listed
 * (none known while they load), `own` the id of the role being
 * renamed, whose own name is no clash.
 */
export function roleNameError(
  name: string,
  roles: Types.RoleEntity[] | undefined,
  own?: string,
): string | null {
  const error = labelError(name);
  if (error) return error;
  const clash = roles?.find(
    (role) => role.name === name.trim() && role.id !== own,
  );
  if (!clash) return null;
  return clash.builtin
    ? "A built-in role has this name"
    : "A role of this name exists";
}

/**
 * A single path component (`validate_name`): a node's name, and the
 * rule filesystem and environment names build on. On a device each is
 * one directory entry, so not empty, not `.` or `..`, without `/` or
 * NUL, and at most {@link MAX_NAME_BYTES}.
 */
export function pathComponentError(name: string): string | null {
  const trimmed = name.trim();
  if (!trimmed) return "Name cannot be empty";
  if (trimmed === "." || trimmed === "..") {
    return "Name cannot be '.' or '..'";
  }
  if (trimmed.includes("/")) return "Name cannot contain '/'";
  if (trimmed.includes("\0")) return "Name cannot contain NUL characters";
  return nameLengthError(trimmed, MAX_NAME_BYTES);
}

/**
 * A node's name, a file's or a folder's (`validate_node_name`): a
 * path component ({@link pathComponentError}) without a control
 * character ({@link controlCharacterError}), other than `*`. In a
 * policy's path entry (`<filesystem id>/<path>/*`) a trailing `*` is
 * everything below the folder, so no node is named it. A filesystem
 * or an environment may still be.
 */
export function nodeNameError(name: string): string | null {
  const component = pathComponentError(name) ?? controlCharacterError(name);
  if (component) return component;
  if (name.trim() === "*") {
    return "Name cannot be '*' (in a policy's path entry a trailing '*' is everything below the folder)";
  }
  return null;
}

/**
 * Core's rule for the path of a policy's path entry
 * (`<filesystem id>/<path>`, see `ScopeInput::filesystems`): node
 * names ({@link nodeNameError}) joined by `/`, each as written. So no
 * empty component (no leading, trailing or doubled `/`), none `.`,
 * `..` or `*`, and none padded with whitespace, which Core refuses
 * rather than trims. The path need not exist. Returns the error
 * message to show, or null when Core takes the path.
 */
export function entryPathError(path: string): string | null {
  if (!path) return "Enter a path inside the filesystem, like certs/ca.pem";
  for (const component of path.split("/")) {
    if (!component) {
      return "A path cannot start or end with '/', nor repeat it";
    }
    if (component.trim() !== component) {
      return `The component '${component}' has surrounding whitespace`;
    }
    const error = nodeNameError(component);
    if (error) return `'${component}': ${error}`;
  }
  return null;
}

/**
 * The characters Core refuses in an environment name: the separators
 * of the grammars listing environments by path (`env=a+b` in mount
 * specs, `CICADA_ENVIRONMENTS`, `cicada://…?env=a+b&…`, spec
 * parameters), none of which has an escape. Core refuses line breaks
 * too (the spec lists' separator), checked on their own.
 */
export const ENVIRONMENT_NAME_RESERVED = ["+", ",", "&", "|", ";", "?", "="];

/**
 * Core's rule for an environment's leaf name, one path segment
 * ({@link pathComponentError}: at most 255 bytes too), without a line
 * break, a {@link ENVIRONMENT_NAME_RESERVED} separator or another
 * control character ({@link controlCharacterError}). Returns the
 * error message to show, or null when the name is valid. Like Core,
 * for new names: a rename re-sending the name is no rename.
 */
export function validateEnvironmentName(name: string): string | null {
  const component = pathComponentError(name);
  if (component) return component;
  const trimmed = name.trim();
  if (/[\r\n]/.test(trimmed)) return "Name cannot contain line breaks";
  const reserved = ENVIRONMENT_NAME_RESERVED.find((c) => trimmed.includes(c));
  if (reserved) {
    return `Name cannot contain '${reserved}' (${ENVIRONMENT_NAME_RESERVED.join(" ")} separate environment lists)`;
  }
  return controlCharacterError(name);
}

/** The characters Core refuses in a filesystem name: they separate
 * mount specs (`;`), their parameters (`|`), hook selectors and list
 * values (`,`), and start the query of a `cicada://` path (`?`).
 * Core refuses line breaks too, checked on their own. */
export const FILESYSTEM_NAME_RESERVED = [",", "|", ";", "?"];

/**
 * Core's filesystem name rule, the mount directory's single path
 * component ({@link pathComponentError}: at most 255 bytes too),
 * without a line break, a {@link FILESYSTEM_NAME_RESERVED} separator
 * or another control character ({@link controlCharacterError}).
 * Returns the error message to show, or null when the name is valid.
 * Like Core, for new names: a rename re-sending the name is no
 * rename.
 */
export function validateFilesystemName(name: string): string | null {
  const component = pathComponentError(name);
  if (component) return component;
  const trimmed = name.trim();
  if (/[\r\n]/.test(trimmed)) return "Name cannot contain line breaks";
  const reserved = FILESYSTEM_NAME_RESERVED.find((c) => trimmed.includes(c));
  if (reserved) {
    return `Name cannot contain '${reserved}' (${FILESYSTEM_NAME_RESERVED.join(" ")} separate mount specs)`;
  }
  return controlCharacterError(name);
}

/**
 * Core's secret name rule: what an env file can carry (trimmed, not
 * empty, no `=` or line breaks, not starting with `#`, `export ` or a
 * byte order mark), no `:`, which every interpolation mode reads
 * as the start of the missing value behaviour (`[[NAME:-default]]`),
 * and no other control character ({@link controlCharacterError}).
 * At most 1024 bytes (a Vault style path holds several components).
 * Returns the error message to show, or null when the name is valid.
 */
export function validateSecretName(name: string): string | null {
  const trimmed = name.trim();
  if (!trimmed) return "Name cannot be empty";
  const length = nameLengthError(trimmed, MAX_SECRET_NAME_BYTES);
  if (length) return length;
  if (trimmed.includes("=")) return "Name cannot contain '='";
  if (/[\r\n]/.test(trimmed)) return "Name cannot contain line breaks";
  // Unlike Core's, JS whitespace includes the byte order mark: one
  // among the leading whitespace is where Core's name would start.
  const leading = name.slice(0, name.length - name.trimStart().length);
  if (
    trimmed.startsWith("#") ||
    trimmed.startsWith("export ") ||
    leading.includes("\uFEFF")
  ) {
    return "Name cannot start with '#', 'export ' or a byte order mark";
  }
  if (trimmed.includes(":")) {
    return "Name cannot contain ':' (it separates the name from the missing value behaviour in templates)";
  }
  return controlCharacterError(name);
}

/** The longest username Core takes, in characters. */
export const MAX_USERNAME_LENGTH = 100;

/**
 * Core's username rule (the auth server's `validate_username`, which
 * Cicada's CreateUser and UpdateUsername apply): 1 to 100 characters
 * of `[a-zA-Z0-9._@-]`, and not 24 hex digits (an id's shape: a
 * lookup by id or name must not take one for the other). Unlike the
 * other names it is not trimmed: a space is refused like any other
 * character. Returns the message to show, or null when Core takes it.
 */
export function usernameError(username: string): string | null {
  if (!username) return "Username cannot be empty";
  if ([...username].length > MAX_USERNAME_LENGTH) {
    return `Username can be at most ${MAX_USERNAME_LENGTH} characters`;
  }
  if (!/^[a-zA-Z0-9._@-]+$/.test(username)) {
    return "Only alphanumeric characters, underscores, hyphens, dots, and @ are allowed";
  }
  if (/^[0-9a-fA-F]{24}$/.test(username)) {
    return "Username cannot be 24 hex digits, the shape of an id";
  }
  return null;
}
