/**
 * The parts of an environment path (`app/prod`): the ancestor
 * names root first, the leaf name, and the depth (a root's path is
 * its name, depth 1; the empty string has depth 0).
 */
export function splitPath(path: string): {
  ancestors: string[];
  leaf: string;
  depth: number;
} {
  if (!path) return { ancestors: [], leaf: "", depth: 0 };
  const segments = path.split("/");
  // `split` always yields at least one segment.
  const leaf = segments.pop() as string;
  return { ancestors: segments, leaf, depth: segments.length + 1 };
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
 * Core's rule for an environment's leaf name, one path segment:
 * trimmed, not empty, not `.` / `..`, without `/`, NUL or a
 * {@link ENVIRONMENT_NAME_RESERVED} separator. Returns the error
 * message to show, or null when the name is valid.
 */
export function validateEnvironmentName(name: string): string | null {
  const trimmed = name.trim();
  if (!trimmed) return "Name cannot be empty";
  if (trimmed === "." || trimmed === "..") {
    return "Name cannot be '.' or '..'";
  }
  if (trimmed.includes("/")) return "Name cannot contain '/'";
  if (trimmed.includes("\0")) return "Name cannot contain NUL characters";
  if (/[\r\n]/.test(trimmed)) return "Name cannot contain line breaks";
  const reserved = ENVIRONMENT_NAME_RESERVED.find((c) => trimmed.includes(c));
  if (reserved) {
    return `Name cannot contain '${reserved}' (${ENVIRONMENT_NAME_RESERVED.join(" ")} separate environment lists)`;
  }
  return null;
}

/** The longest name Core takes, in utf-8 bytes. */
export const MAX_NAME_BYTES = 255;

/**
 * Core's rule for a reference to an environment on another Cicada
 * Core (a Cicada secret mapping's path, a Cicada filesystem
 * source's remote environments): an id (`env_…`) or a path
 * (`app/prod`), trimmed of surrounding whitespace and `/`, each
 * segment an environment name without surrounding whitespace (Core
 * refuses rather than rewrites one). Returns the error message to
 * show, or null when the reference is valid.
 */
export function validateRemoteEnvironmentRef(reference: string): string | null {
  const trimmed = reference.trim().replace(/^\/+|\/+$/g, "");
  if (!trimmed) {
    return "Name a remote environment, by id (env_…) or path (app/prod)";
  }
  for (const segment of trimmed.split("/")) {
    if (!segment.trim()) return "A path segment cannot be empty";
    const error = validateEnvironmentName(segment);
    if (error) return `'${segment}': ${error}`;
    if (segment.trim() !== segment) {
      return `The segment '${segment}' carries surrounding whitespace`;
    }
    if (new TextEncoder().encode(segment).length > MAX_NAME_BYTES) {
      return `The segment '${segment.slice(0, 16)}…' is longer than ${MAX_NAME_BYTES} bytes`;
    }
  }
  return null;
}

/**
 * The link to an environment's page. The page reads the environment
 * with GetEnvironment, which takes an id or a path, so either routes;
 * a path is encoded into the route's single segment (the router
 * decodes it back to `app/prod`).
 */
export function environmentHref(environment: string): string {
  return `/environments/${encodeURIComponent(environment)}`;
}

/**
 * Whether `path` is `root` or one of its descendants: the subtree
 * the environment at `root` cannot move under.
 */
export function isInSubtree(path: string, root: string): boolean {
  return path === root || path.startsWith(root + "/");
}

/**
 * How many of the path's ancestors are in `listed`: the indentation
 * level of a row in a path-ordered listing that reads as a tree. A
 * row whose ancestors are not listed (not granted, or on another
 * page) sits at the left edge, and one with only some listed nests
 * under the nearest of them.
 */
export function listedAncestors(path: string, listed: Set<string>): number {
  const { ancestors } = splitPath(path);
  let count = 0;
  for (let i = 1; i <= ancestors.length; i++) {
    if (listed.has(ancestors.slice(0, i).join("/"))) count++;
  }
  return count;
}
