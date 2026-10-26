import {
  type ImpliedGroupAccess,
  useNodeAncestors,
  useRead,
  useUser,
} from "@/lib/hooks";
import { Types } from "cicada_client";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useMemo } from "react";
import {
  type AreaName,
  areaOf,
  below,
  type CapabilityHolder,
  type CapabilityName,
  has,
  type PathEntry,
  pathEntry,
  SCOPE_ALL,
  verbOf,
} from "@/lib/capabilities";

/**
 * What the signed in client may do: the capabilities it holds and
 * where (`GetMyAccess`). An admin holds every capability on
 * everything, and the admin-only powers no capability grants. The
 * signed in user's admin flag says so before `GetMyAccess` answers,
 * so an admin's controls never wait on it.
 */
export interface MyAccess {
  /** An admin: every capability on everything, the admin-only
   * powers, and every user within reach, other admins included. */
  admin: boolean;
  /** The capabilities held, with where. */
  grants: Types.CapabilityGrant[];
  /** Whether `GetMyAccess` answered: until then a non-admin holds
   * nothing yet, which is not the same as holding nothing. */
  loaded: boolean;
}

/** The client's access, cached like the other reads. With `enabled`
 * false the read is not made (nothing held, not loaded): for a
 * component consulting the access only on some of its uses. */
export function useMyAccess(options?: { enabled?: boolean }): MyAccess {
  const user = useUser().data;
  const { data, isPending } = useRead(
    "GetMyAccess",
    {},
    { enabled: options?.enabled ?? true },
  );
  return useMemo(
    () => ({
      admin: !!user?.admin || !!data?.admin,
      grants: data?.grants ?? [],
      // A failed read settles too: nothing more is coming.
      loaded: !isPending,
    }),
    [user?.admin, data, isPending],
  );
}

/** Refetches the client's access: a policy write may change it (a
 * policy of the client's own groups). */
export function useInvalidateMyAccess() {
  const qc = useQueryClient();
  return useCallback(
    () => qc.invalidateQueries({ queryKey: ["GetMyAccess"] }),
    [qc],
  );
}

const grantOf = (access: MyAccess, capability: CapabilityName) =>
  access.grants.find((grant) => grant.capability === capability);

/**
 * Whether the client holds `capability` anywhere: a global one at
 * all, a scoped one on at least one entity (or group).
 */
export function holds(access: MyAccess, capability: CapabilityName) {
  return access.admin || !!grantOf(access, capability);
}

/** Whether the client holds `capability` on everything of its
 * scope's kind (a global capability: whether it holds it). */
export function holdsAll(access: MyAccess, capability: CapabilityName) {
  return access.admin || !!grantOf(access, capability)?.all;
}

const areaGrants = (access: MyAccess, area: AreaName) =>
  access.grants.filter((grant) => areaOf(grant.capability) === area);

/**
 * Whether the client holds any capability of `area` anywhere: the
 * gate of the reads any of them opens (Core's "any device
 * capability"). The device and onboarding key listings and pages
 * take one: acting on a principal needs seeing it.
 */
export function holdsArea(access: MyAccess, area: AreaName) {
  return access.admin || areaGrants(access, area).length > 0;
}

/** Whether the client holds a capability of `area` on everything of
 * its kind: every principal of an identity area shows to it. Held on
 * some groups alone, the principals of those groups show. */
export function holdsAreaAll(access: MyAccess, area: AreaName) {
  return access.admin || areaGrants(access, area).some((grant) => grant.all);
}

/** The container kind of an environment or filesystem id, by its
 * prefix. */
function containerKind(id: string): Types.ScopeKind | undefined {
  if (id.startsWith("env_")) return Types.ScopeKind.Environment;
  if (id.startsWith("fs_")) return Types.ScopeKind.Filesystem;
  return undefined;
}

/** Whether the client holds `capability` on the entity `id` (an
 * environment, filesystem, encryption key or provider id). A
 * checkpoint capability may be held on every environment or every
 * filesystem alone (`all_kinds`). */
export function allows(
  access: MyAccess,
  capability: CapabilityName,
  id: string,
) {
  if (access.admin) return true;
  const grant = grantOf(access, capability);
  if (!grant) return false;
  if (grant.all || grant.ids.includes(id)) return true;
  const kind = containerKind(id);
  return !!kind && (grant.all_kinds ?? []).includes(kind);
}

// ============== NODES BY PATH ==============

/** The path of the node `name` in the folder at `folder` (`""` for
 * the root): `conf/app.env`. */
export const nodePath = (folder: string, name: string) =>
  folder ? `${folder}/${name}` : name;

/** The path entries of `grant` on `filesystem`, parsed. */
function pathEntriesOn(
  grant: Types.CapabilityGrant,
  filesystem: string,
): PathEntry[] {
  return (grant.paths ?? [])
    .map(pathEntry)
    .filter(
      (entry): entry is PathEntry => !!entry && entry.filesystem === filesystem,
    );
}

/** Whether `grant` holds its capability on the whole `filesystem`:
 * on everything, on every filesystem (a checkpoint capability's
 * `all_kinds`), or on the filesystem by id. */
const wholeFilesystem = (grant: Types.CapabilityGrant, filesystem: string) =>
  grant.all ||
  grant.ids.includes(filesystem) ||
  (grant.all_kinds ?? []).includes(Types.ScopeKind.Filesystem);

/**
 * Whether the client holds `capability` on the node at `path` of
 * `filesystem` (`""` for the root), as Core decides it from the
 * client's grants: the filesystem held whole, the node's own path
 * entry, or a folder entry (`"<id>/<path>/*"`) on a folder above the
 * node. A folder entry never covers its folder itself.
 *
 * `file:list` is implied by every file capability (as Core grants
 * it), and a path entry's holder lists the way down to the entry:
 * `file:list` also holds on a folder above an entry of any file
 * capability, and on the folder a folder entry is anchored at (its
 * name shows, with nothing else of the folder's contents).
 */
export function allowsNode(
  access: MyAccess,
  capability: CapabilityName,
  filesystem: string,
  path: string,
): boolean {
  if (access.admin) return true;
  const list = verbOf(capability) === "list";
  const grants = list
    ? areaGrants(access, areaOf(capability) as AreaName)
    : access.grants.filter((grant) => grant.capability === capability);
  return grants.some((grant) => {
    if (wholeFilesystem(grant, filesystem)) return true;
    return pathEntriesOn(grant, filesystem).some((entry) =>
      entry.descendants
        ? below(path, entry.path) ||
          (list && (entry.path === path || below(entry.path, path)))
        : entry.path === path || (list && below(entry.path, path)),
    );
  });
}

/**
 * Whether the client holds `capability` on everything below the
 * folder at `path` of `filesystem`, current and future: the
 * filesystem held whole, or a folder entry at or above the folder.
 * What a create in the folder takes (`file:create` covering the new
 * node's path), and what a folder's rename, move, copy and delete
 * take on its contents besides the folder itself.
 */
export function allowsBelow(
  access: MyAccess,
  capability: CapabilityName,
  filesystem: string,
  path: string,
): boolean {
  if (access.admin) return true;
  return access.grants.some(
    (grant) =>
      grant.capability === capability &&
      (wholeFilesystem(grant, filesystem) ||
        pathEntriesOn(grant, filesystem).some(
          (entry) =>
            entry.descendants &&
            (entry.path === path || below(path, entry.path)),
        )),
  );
}

/**
 * Whether the client holds `capability` on the node at `path` of
 * `filesystem` and, for a folder, on everything below it
 * ([allowsNode], [allowsBelow]): what a folder's rename, move, copy
 * (its read), delete, restore and purge take, as they change every
 * descendant (Core's `allows_tree`). A folder entry at or above the
 * folder gives it, with the folder itself covered by an entry on it
 * or a folder entry above it; a plain entry on the folder alone does
 * not, as it covers nothing below.
 */
export function allowsSubtree(
  access: MyAccess,
  capability: CapabilityName,
  filesystem: string,
  path: string,
  kind: Types.NodeKind,
): boolean {
  return (
    allowsNode(access, capability, filesystem, path) &&
    (kind === Types.NodeKind.File ||
      allowsBelow(access, capability, filesystem, path))
  );
}

/**
 * Whether the client holds `capability` somewhere in `filesystem`:
 * whole, or on a path inside it (Core's `touches`). What opens a
 * filesystem's controls before any node is picked
 * ([FileAccess.anywhere]).
 */
export function touches(
  access: MyAccess,
  capability: CapabilityName,
  filesystem: string,
): boolean {
  if (access.admin) return true;
  return access.grants.some(
    (grant) =>
      grant.capability === capability &&
      (wholeFilesystem(grant, filesystem) ||
        pathEntriesOn(grant, filesystem).length > 0),
  );
}

/** The client's file capabilities on one filesystem, node by node
 * ([fileAccess]). A `path` is the node's (`""` the root), undefined
 * while it is unknown (its ancestors load), which holds nothing yet. */
export interface FileAccess {
  /** Whether the client holds `capability` on the node at `path`. */
  on: (capability: CapabilityName, path: string | undefined) => boolean;
  /** Whether it holds `capability` on everything below the folder at
   * `path`, current and future ([allowsBelow]). */
  below: (capability: CapabilityName, path: string | undefined) => boolean;
  /**
   * Whether it holds `capability` on the node at `path` and, for a
   * folder, on everything below it ([allowsSubtree]): what a folder's
   * rename, move, copy (its read), delete, restore and purge take, as
   * they change every descendant. A folder entry gives it; a plain
   * entry on a folder alone does not.
   */
  subtree: (
    capability: CapabilityName,
    path: string | undefined,
    kind: Types.NodeKind,
  ) => boolean;
  /** Whether it holds `capability` anywhere in the filesystem. */
  anywhere: (capability: CapabilityName) => boolean;
}

/**
 * The client's file capabilities on `filesystem`, node by node. The
 * record's capabilities mark what the client holds on the whole
 * filesystem (Core names them, implied group access included): the
 * fast path, known as soon as the record is. A path entry's holder
 * is marked with nothing there, so the grants (`GetMyAccess`) decide
 * by each node's path ([allowsNode], [allowsBelow]).
 */
export function fileAccess(
  access: MyAccess,
  filesystem: (CapabilityHolder & { id: string }) | undefined,
): FileAccess {
  const on: FileAccess["on"] = (capability, path) =>
    has(filesystem, capability) ||
    (!!filesystem &&
      path !== undefined &&
      allowsNode(access, capability, filesystem.id, path));
  const belowPath: FileAccess["below"] = (capability, path) =>
    has(filesystem, capability) ||
    (!!filesystem &&
      path !== undefined &&
      allowsBelow(access, capability, filesystem.id, path));
  return {
    on,
    below: belowPath,
    subtree: (capability, path, kind) =>
      on(capability, path) &&
      (kind === Types.NodeKind.File || belowPath(capability, path)),
    anywhere: (capability) =>
      has(filesystem, capability) ||
      (!!filesystem && touches(access, capability, filesystem.id)),
  };
}

/**
 * Core's rule for a rename or a move of a node, which lands it (a
 * folder's contents included) at a new path and so hands it to that
 * path's readers: besides `file:rename` / `file:move` on it, the
 * write takes `file:read` on it and `file:create` covering where it
 * lands. A copy likewise takes `file:read` on its source and
 * `file:create` where the copy lands. The pages say so where the
 * client holds the write's own capability and lacks the rest.
 */
export const NODE_LANDING_RULE =
  "A rename or a move takes file:read on the node (a folder's contents included) and file:create covering where it lands, and a copy file:read on its source: they hand the files to the new path's readers.";

/**
 * The node's path (`conf/app.env`) and its parent folder's (`conf`,
 * `""` at the root), from its ancestors ([useNodeAncestors], the
 * breadcrumbs' read): undefined while they load, and for good when
 * they fail (`settled` says the wait is over either way). The root
 * itself (no node) is `""` with no parent.
 */
export function useNodePath(
  node:
    | Pick<Types.NodeListItem, "filesystem" | "inode" | "parent" | "name">
    | undefined,
): { path: string | undefined; parent: string | undefined; settled: boolean } {
  const { data, error } = useNodeAncestors(node);
  return useMemo(() => {
    if (!node) return { path: "", parent: undefined, settled: true };
    // A node in the root has no ancestors to walk.
    const ancestors = Number(node.parent) <= 1 ? [] : data;
    if (!ancestors) {
      return { path: undefined, parent: undefined, settled: !!error };
    }
    const parent = ancestors.map((ancestor) => ancestor.name).join("/");
    return { path: nodePath(parent, node.name), parent, settled: true };
  }, [node, data, error]);
}

/**
 * The groups a device, onboarding key, user or policy write
 * `capability` reaches within: `"all"` for every group, otherwise
 * the managed groups' names (none without the capability).
 */
export function managedGroups(
  access: MyAccess,
  capability: CapabilityName,
): "all" | string[] {
  if (access.admin) return "all";
  const grant = grantOf(access, capability);
  return grant?.all ? "all" : (grant?.ids ?? []);
}

/** A principal a managed group capability may reach: a user, a
 * device or an onboarding key. */
export interface Principal {
  groups: string[];
  /** A user's admin flag: the identity capabilities never reach an
   * admin, only another admin does. */
  admin?: boolean;
}

/**
 * Whether `capability` reaches `principal`. An admin reaches every
 * principal. Anyone else reaches a principal whose groups all fall
 * within the client's managed groups, and never an admin user. A
 * principal without groups takes the capability on every group
 * ([groupsRequired]).
 */
export function manages(
  access: MyAccess,
  capability: CapabilityName,
  principal: Principal,
) {
  if (access.admin) return true;
  if (principal.admin || !holds(access, capability)) return false;
  const groups = managedGroups(access, capability);
  return (
    groups === "all" ||
    (principal.groups.length > 0 &&
      principal.groups.every((group) => groups.includes(group)))
  );
}

/**
 * Why `capability` (`user:create`, `device:update`, ...) may not
 * leave `principal` ("a user", "an onboarding key") without groups,
 * or null when it may. A principal of no group is reached only by
 * the capability on every group, so Core refuses one (403) to a
 * client holding it on some groups alone.
 */
export function groupsRequired(
  access: MyAccess,
  capability: CapabilityName,
): string | null {
  return managedGroups(access, capability) === "all"
    ? null
    : "Pick at least one of your managed groups.";
}

/**
 * Whether the policy write `capability` (`policy:create`,
 * `policy:update`, `policy:delete`) reaches a policy of `groups`.
 * An admin reaches every policy. Anyone else reaches a policy whose
 * groups all fall within the client's managed groups for the
 * capability. A policy of no group, or of every user (`"*"`), takes
 * the capability on every group.
 */
export function reachesPolicy(
  access: MyAccess,
  capability: CapabilityName,
  policy: { groups: string[] },
) {
  if (access.admin) return true;
  if (!holds(access, capability)) return false;
  const groups = managedGroups(access, capability);
  return (
    groups === "all" ||
    (policy.groups.length > 0 &&
      policy.groups.every(
        (group) => group !== SCOPE_ALL && groups.includes(group),
      ))
  );
}

/** The read a name gives a group through implied group access: an
 * environment's secrets, a filesystem's files, a kms key's WrapKey /
 * UnwrapKey (for users alone). */
export type NamedRead = "secret:read" | "file:read" | "encryption_key:wrap";

/**
 * Core's naming rule: a group reads the environment and the
 * filesystem named like it, and its users use the kms key named like
 * it, without a policy (implied group access). So a new name (a
 * rename) or a name coming back (a restore) takes `read` on the
 * entity `id`, while implied access is on: for users or devices, or
 * for users alone for a key's wrap. Core checks an environment's
 * descendants too, whose paths change with it. An environment's move
 * takes the read whatever the implied access ([mayMove]).
 */
export function mayName(
  access: MyAccess,
  read: NamedRead,
  id: string,
  implied: ImpliedGroupAccess,
) {
  const on =
    read === "encryption_key:wrap"
      ? implied.users
      : implied.users || implied.devices;
  return !on || allows(access, read, id);
}

/** Why the naming rule ([mayName]) refuses a rename, by the read
 * the name gives. */
export const RENAME_NAMING_RULE: Record<NamedRead, string> = {
  "secret:read":
    "A group named like the environment's path reads it without a policy: renaming it takes secret:read on it and on every environment below it.",
  "file:read":
    "A group named like the filesystem reads it without a policy: renaming it takes file:read on it.",
  "encryption_key:wrap":
    "Users in the group named like the key use it through WrapKey / UnwrapKey without a policy (kms flag): renaming it takes encryption_key:wrap on it.",
};

/** Why the naming rule ([mayName]) refuses a restore, by the read
 * the name gives. */
export const RESTORE_NAMING_RULE: Record<NamedRead, string> = {
  "secret:read":
    "A group named like the environment's path reads it without a policy: restoring it takes secret:read on it.",
  "file:read":
    "A group named like the filesystem reads it without a policy: restoring it takes file:read on it.",
  "encryption_key:wrap":
    "Users in the group named like the key use it through WrapKey / UnwrapKey without a policy (kms flag): restoring it takes encryption_key:wrap on it.",
};
