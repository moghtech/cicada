import {
  type CapabilityHolder,
  type CapabilityName,
  capabilityList,
  type EnvironmentTree,
  has,
  impliedCapabilities,
} from "@/lib/capabilities";
import type { ImpliedGroupAccess } from "@/lib/hooks";
import {
  MAX_NAME_BYTES,
  nameBytes,
  validateEnvironmentName,
} from "@/lib/names";
import type { Types } from "cicada_client";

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
    // Before the name rule, whose message would repeat it whole.
    if (nameBytes(segment) > MAX_NAME_BYTES) {
      return `The segment '${segment.slice(0, 16)}…' is longer than ${MAX_NAME_BYTES} bytes`;
    }
    const error = validateEnvironmentName(segment);
    if (error) return `'${segment}': ${error}`;
    if (segment.trim() !== segment) {
      return `The segment '${segment}' carries surrounding whitespace`;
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
 * Whether the client may create an environment under `parent` (its
 * record, carrying the client's capabilities there). A child serves
 * its parent's secrets, and a group named like the new path reads it
 * while implied group access is on: Core takes `environment:attach`
 * on the parent, and the naming rule there, every capability implied
 * access hands out ([impliedCapabilities]).
 */
export function mayCreateUnder(
  parent: CapabilityHolder,
  implied: ImpliedGroupAccess,
) {
  return (
    has(parent, "environment:attach") &&
    impliedCapabilities("secret:read", implied).every((capability) =>
      has(parent, capability),
    )
  );
}

/** What a move takes on the moved environment and on every one
 * below it besides `environment:move`: `secret:read` in every
 * configuration, as a move hands them to the policies granting
 * everything below the new parent or one of its ancestors, and the
 * naming rule's capabilities while implied group access is on (the
 * new path is a name). */
function moveCapabilities(implied: ImpliedGroupAccess): CapabilityName[] {
  return [
    ...new Set<CapabilityName>([
      ...impliedCapabilities("secret:read", implied),
      "secret:read",
    ]),
  ];
}

/**
 * Whether the client may move the environment `moved` (its record):
 * Core takes `environment:move` and [moveCapabilities] on it and on
 * every environment below it. The record tells the environment's
 * own: Core checks the ones below.
 */
export function mayMove(moved: CapabilityHolder, implied: ImpliedGroupAccess) {
  return (
    has(moved, "environment:move") &&
    moveCapabilities(implied).every((capability) => has(moved, capability))
  );
}

/** Why [mayMove] refuses a move the client holds `environment:move`
 * for. */
export const moveRule = (implied: ImpliedGroupAccess) =>
  `Moving it takes ${capabilityList(moveCapabilities(implied))} on it and on every environment below it.`;

/**
 * Whether the client may move an environment under `parent` (its
 * record): Core takes `environment:attach` and `secret:read` on the
 * new parent in every configuration, as the moved environments'
 * readers start reading what it serves.
 */
export function mayMoveUnder(parent: CapabilityHolder) {
  return has(parent, "environment:attach") && has(parent, "secret:read");
}

/**
 * The environment tree as the client sees it (`environments`, its
 * listing), for the subset rule's look at subtree entries
 * ([EnvironmentTree]): whether an environment is another or below
 * it, by their paths. An anchor out of sight shows through its
 * children, as a subtree held on it lists every environment below
 * it. An environment out of sight (an archived one) is unknown.
 */
export function environmentTree(
  environments: Pick<Types.EnvironmentRecord, "id" | "parent" | "path">[],
): EnvironmentTree {
  const paths = new Map(environments.map(({ id, path }) => [id, path]));
  for (const { parent, path } of environments) {
    if (parent && !paths.has(parent)) {
      paths.set(parent, splitPath(path).ancestors.join("/"));
    }
  }
  return (id, anchor) => {
    if (id === anchor) return true;
    const path = paths.get(id);
    if (path === undefined) return undefined;
    const root = paths.get(anchor);
    return root !== undefined && isInSubtree(path, root);
  };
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
