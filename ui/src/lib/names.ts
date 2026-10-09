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

/**
 * The name of what no grammar addresses by path, an encryption key or
 * a key / secret / filesystem provider (`validate_plain_name`): not
 * empty, and no control character (the name reaches log lines).
 */
export function plainNameError(name: string): string | null {
  const trimmed = name.trim();
  if (!trimmed) return "Name cannot be empty";
  if (CONTROL.test(trimmed)) {
    return "Name cannot contain control characters (line breaks, tabs, escapes)";
  }
  return null;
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
 * break or a {@link ENVIRONMENT_NAME_RESERVED} separator. Returns the
 * error message to show, or null when the name is valid.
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
  return null;
}

/** The characters Core refuses in a filesystem name: they separate
 * mount specs (`;`), their parameters (`|`), hook selectors and list
 * values (`,`), and start the query of a `cicada://` path (`?`).
 * Core refuses line breaks too, checked on their own. */
export const FILESYSTEM_NAME_RESERVED = [",", "|", ";", "?"];

/**
 * Core's filesystem name rule, the mount directory's single path
 * component ({@link pathComponentError}: at most 255 bytes too),
 * without a line break or a {@link FILESYSTEM_NAME_RESERVED}
 * separator. Returns the error message to show, or null when the name
 * is valid.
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
  return null;
}

/**
 * Core's secret name rule: what an env file can carry (trimmed, not
 * empty, no `=` or line breaks, not starting with `#`, `export ` or a
 * byte order mark), and no `:`, which every interpolation mode reads
 * as the start of the missing value behaviour (`[[NAME:-default]]`).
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
  return null;
}
