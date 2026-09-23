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
 * Core's rule for an environment's leaf name, one path segment:
 * trimmed, not empty, not `.` / `..`, without `/` or NUL. Returns
 * the error message to show, or null when the name is valid.
 */
export function validateEnvironmentName(name: string): string | null {
  const trimmed = name.trim();
  if (!trimmed) return "Name cannot be empty";
  if (trimmed === "." || trimmed === "..") {
    return "Name cannot be '.' or '..'";
  }
  if (trimmed.includes("/")) return "Name cannot contain '/'";
  if (trimmed.includes("\0")) return "Name cannot contain NUL characters";
  return null;
}
