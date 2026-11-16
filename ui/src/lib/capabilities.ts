import { Types } from "cicada_client";

/** A capability by its `area:verb` name: the enum's values, so a
 * literal like `"secret:create"` is checked against the catalog. */
export type CapabilityName = `${Types.Capability}`;

/** Something carrying the capabilities its requester holds on it: an
 * environment or filesystem record (on its contents, its
 * checkpoints and itself). */
export type CapabilityHolder =
  { capabilities?: Types.Capability[] } | null | undefined;

/** The area of each capability name: its part before the `:`. */
type AreaOf<C> = C extends `${infer Area}:${string}` ? Area : never;

/** An area of the catalog by its name (`secret`, `device`, ...): a
 * literal is checked against the catalog. */
export type AreaName = AreaOf<CapabilityName>;

/** The entity a capability acts on: the name's part before the `:`. */
export const areaOf = (capability: string) => capability.split(":")[0];

/** The action: the name's part after the `:`. */
export const verbOf = (capability: string) => capability.split(":")[1] ?? "";

/**
 * Whether the requester holds `capability` on `record`, as Core
 * names the requester's capabilities on it. Nothing is implied: an
 * update implies no read, and no capability implies a list.
 */
export function has(record: CapabilityHolder, capability: CapabilityName) {
  return !!record?.capabilities?.includes(capability as Types.Capability);
}

/** A policy scope list holding this alone covers everything of its
 * kind, current and future. */
export const SCOPE_ALL = "*";

/** Whether a policy scope list covers everything of its kind. */
export const isScopeAll = (scope: string[] | undefined) =>
  scope?.length === 1 && scope[0] === SCOPE_ALL;

/**
 * The suffix of a subtree entry of a policy's environments:
 * `"<id>/*"` covers every environment below that one, at any depth,
 * current and future, but not that one. A policy lists both to cover
 * both. It follows the environment through renames and moves, as it
 * names its id. The managed groups take prefix entries ending the
 * same way (`"<prefix>/*"`, [groupPrefix]), the filesystems path
 * entries ([pathEntry]); the other scopes take ids alone.
 */
export const SUBTREE_SUFFIX = "/*";

/** The subtree entry of the environment `id`. */
export const subtreeEntry = (id: string) => id + SUBTREE_SUFFIX;

/**
 * The environment a subtree entry is anchored at: the id of
 * `"<id>/*"` (and the path of its name, `"<path>/*"`). Undefined for
 * any other entry. An environment may be named `*`, so only the
 * entry tells a subtree entry, not its name.
 */
export function subtreeAnchor(entry: string): string | undefined {
  return entry.length > SUBTREE_SUFFIX.length && entry.endsWith(SUBTREE_SUFFIX)
    ? entry.slice(0, -SUBTREE_SUFFIX.length)
    : undefined;
}

/** What a subtree entry anchored at the environment `path` covers. */
export const subtreeHint = (path: string) =>
  `Every environment below ${path}, current and future, but not ${path} itself.`;

// ============== PATH ENTRIES ==============

/**
 * A path entry of a policy's `filesystems`, parsed ([pathEntry]):
 * `"<filesystem id>/<path>"` covers the node at the path (a file, or
 * a folder itself: its modes and settings, not its contents nor its
 * name, as renaming, moving, archiving, restoring or copying a folder
 * changes everything below it and takes a folder entry at or above
 * it), and `"<filesystem id>/<path>/*"` everything below the folder
 * at the path, current and future, never the folder itself. The filesystem
 * is held by id, the path by its text: it need not exist, a renamed
 * or moved folder leaves its entry, and a new one at the path takes
 * it. Every file capability applies; the `filesystem:*` ones take
 * whole filesystems alone. Only the filesystems take path entries.
 */
export interface PathEntry {
  /** The filesystem id. */
  filesystem: string;
  /** The path inside it (`certs/ca.pem`), never empty. */
  path: string;
  /** Everything below the folder at the path, not the node itself. */
  descendants: boolean;
}

/**
 * The path entry `entry` of a filesystems scope states: undefined
 * for a filesystem id or `"*"` (and `"<id>/*"`, which Core refuses:
 * the whole filesystem is written as the id). A filesystem's name
 * resolved for a path entry (`"<name>/<path>"`, `"<name>/<path>/*"`)
 * parses the same way, as neither a filesystem nor a node name holds
 * a `/`.
 */
export function pathEntry(entry: string): PathEntry | undefined {
  const slash = entry.indexOf("/");
  if (slash < 0) return undefined;
  const filesystem = entry.slice(0, slash);
  const rest = entry.slice(slash + 1);
  // `<id>/*` would be everything below the root: the whole
  // filesystem, which is no path entry.
  if (rest === "*") return undefined;
  const descendants = rest.endsWith(SUBTREE_SUFFIX);
  const path = descendants ? rest.slice(0, -SUBTREE_SUFFIX.length) : rest;
  if (!path) return undefined;
  return { filesystem, path, descendants };
}

/** The entry of a filesystems scope a [PathEntry] is written as. */
export const pathEntryOf = ({ filesystem, path, descendants }: PathEntry) =>
  `${filesystem}/${path}${descendants ? SUBTREE_SUFFIX : ""}`;

/**
 * Whether `path` is below the folder `folder`: `certs/ca.pem` is
 * below `certs`, `certs2/x` and `certs` itself are not. Everything
 * is below the root (`""`).
 */
export function below(path: string, folder: string): boolean {
  if (!folder) return !!path;
  return path.startsWith(folder + "/");
}

/**
 * What a path entry covers, for the hints. `filesystem` is the
 * filesystem's name (its id when the name is unknown).
 */
export function pathEntryHint(entry: PathEntry, filesystem: string): string {
  return entry.descendants
    ? `Everything below the folder ${entry.path} of ${filesystem}, current and future, but not the folder itself.`
    : `The file or folder at ${entry.path} of ${filesystem} alone: a folder's modes and settings, not its contents nor its name.`;
}

// ============== GROUP PREFIX ENTRIES ==============

/**
 * The prefix of a prefix entry of a policy's managed groups:
 * `"<prefix>/*"` reaches every group named `<prefix>/...`, at any
 * depth, current and future, never the group `<prefix>` itself
 * (named on its own, like an environment next to its subtree
 * entry). Undefined for a group name, or `"/*"` alone, which Core
 * refuses. No principal is named like a prefix entry, and a
 * policy's `groups` take none: the managed groups alone do.
 */
export function groupPrefix(entry: string): string | undefined {
  return entry.length > SUBTREE_SUFFIX.length && entry.endsWith(SUBTREE_SUFFIX)
    ? entry.slice(0, -SUBTREE_SUFFIX.length)
    : undefined;
}

/**
 * Whether the managed group entries `entries` reach the group
 * `group`: named, or below a prefix entry (`team/*` reaches
 * `team/eu` and `team/eu/west`, not `team` or `teams`). Core's
 * `within` rule reads a principal's groups so.
 */
export function reachesGroup(entries: string[], group: string): boolean {
  return (
    entries.includes(group) ||
    entries.some((entry) => {
      const prefix = groupPrefix(entry);
      return prefix !== undefined && below(group, prefix);
    })
  );
}

/**
 * Whether the managed group entries `entries` cover `entry`, one
 * entry of a managed groups scope, as the subset rule asks it
 * (Core's `Scope::covers`): a group by its name or a prefix entry
 * above it ([reachesGroup]), a prefix entry by the same entry or a
 * prefix entry above it (`team/*` covers `team/eu/*`). A group name
 * never covers a prefix entry (`team` does not cover `team/*`), and
 * a prefix entry never covers the group of its name.
 */
export function coversGroupEntry(entries: string[], entry: string): boolean {
  const prefix = groupPrefix(entry);
  if (prefix === undefined) return reachesGroup(entries, entry);
  return entries.some((held) => {
    const above = groupPrefix(held);
    return above !== undefined && (above === prefix || below(prefix, above));
  });
}

/**
 * What an entry of the scope list `field` covers beyond the entity
 * it names, for the hints: an environment's subtree entry, a
 * filesystem's path entry. `name` is the entry as the record names
 * it (`app/*`, `configs/certs/*`). Undefined for an id or `"*"`.
 */
export function scopeEntryHint(
  field: ScopeField,
  entry: string,
  name: string,
): string | undefined {
  if (field === "environments") {
    // An environment may be named `*`: the entry tells, the name
    // reads.
    if (subtreeAnchor(entry) === undefined) return undefined;
    return subtreeHint(subtreeAnchor(name) ?? name);
  }
  if (field === "filesystems") {
    const parsed = pathEntry(entry);
    if (!parsed) return undefined;
    const named = pathEntry(name);
    return pathEntryHint(parsed, named?.filesystem ?? parsed.filesystem);
  }
  return undefined;
}

/** The scope lists of a policy. */
export interface PolicyScopes {
  environments: string[];
  filesystems: string[];
  encryption_keys: string[];
  providers: string[];
  managed_groups: string[];
}

/** The scope lists a policy can hold, in the editor's order. */
export const SCOPE_FIELDS = [
  "environments",
  "filesystems",
  "encryption_keys",
  "providers",
  "managed_groups",
] as const;
export type ScopeField = (typeof SCOPE_FIELDS)[number];

/** The scope lists serving each scope kind. A checkpoint capability
 * (`container`) reaches the environments and the filesystems alike.
 * The global capabilities need no scope. */
const SCOPE_KIND_FIELDS: Record<Types.ScopeKind, ScopeField[]> = {
  [Types.ScopeKind.Environment]: ["environments"],
  [Types.ScopeKind.Filesystem]: ["filesystems"],
  [Types.ScopeKind.Container]: ["environments", "filesystems"],
  [Types.ScopeKind.EncryptionKey]: ["encryption_keys"],
  [Types.ScopeKind.Provider]: ["providers"],
  [Types.ScopeKind.ManagedGroup]: ["managed_groups"],
  [Types.ScopeKind.Global]: [],
};

/** `capabilities` deduped, in catalog order (the order Core lists
 * them in). Those missing from the catalog follow, as given. */
export function inCatalogOrder(
  capabilities: Iterable<Types.Capability>,
  catalog: Types.CapabilityEntity[] | undefined,
): Types.Capability[] {
  const wanted = new Set(capabilities);
  const ordered = (catalog ?? [])
    .map((entry) => entry.capability)
    .filter((capability) => wanted.has(capability));
  const known = new Set(ordered);
  return [...ordered, ...[...wanted].filter((c) => !known.has(c))];
}

/** A role as a policy grants it: a built-in role by its name, a
 * custom role by its id. `PolicyRecord.roles` reads back so. */
export const roleRef = (
  role: Pick<Types.RoleEntity, "id" | "name" | "builtin">,
) => (role.builtin ? role.name : role.id);

/** A built-in role someone edited: Core no longer keeps it at its
 * built-in definition, until it is reset. */
export const roleModified = (
  role: Pick<Types.RoleEntity, "builtin" | "auto_update">,
) => role.builtin && !role.auto_update;

/** What a policy grants before its scopes are considered: its roles'
 * capabilities and its explicit ones, deduped, in catalog order.
 * `roles` are the policy's references ([roleRef]). */
export function grantedCapabilities(
  roles: string[],
  capabilities: Types.Capability[],
  roleCatalog: Types.RoleEntity[] | undefined,
  catalog: Types.CapabilityEntity[] | undefined,
): Types.Capability[] {
  const fromRoles = (roleCatalog ?? [])
    .filter((role) => roles.includes(roleRef(role)))
    .flatMap((role) => role.capabilities);
  return inCatalogOrder([...fromRoles, ...capabilities], catalog);
}

/** The scope kind of each capability in the catalog. */
const scopeKindOf = (
  capability: Types.Capability,
  catalog: Types.CapabilityEntity[] | undefined,
) => catalog?.find((entry) => entry.capability === capability)?.scope_kind;

/** Which scope lists the capabilities apply to: the pickers the
 * policy editor shows. */
export function scopesInUse(
  capabilities: Types.Capability[],
  catalog: Types.CapabilityEntity[] | undefined,
): Record<ScopeField, boolean> {
  const used = new Set(
    capabilities.flatMap((capability) => {
      const kind = scopeKindOf(capability, catalog);
      return kind ? SCOPE_KIND_FIELDS[kind] : [];
    }),
  );
  return Object.fromEntries(
    SCOPE_FIELDS.map((field) => [field, used.has(field)]),
  ) as Record<ScopeField, boolean>;
}

/** Whether the policy's scopes give `capability` anything to reach:
 * a scope list of its kind holding ids or `"*"`. */
export function hasScopeFor(
  capability: Types.Capability,
  scopes: PolicyScopes,
  catalog: Types.CapabilityEntity[] | undefined,
) {
  const kind = scopeKindOf(capability, catalog);
  if (!kind) return false;
  if (kind === Types.ScopeKind.Global) return true;
  return SCOPE_KIND_FIELDS[kind].some((field) => scopes[field].length > 0);
}

/**
 * What a policy grants, as Core derives its `effective_capabilities`:
 * the roles' capabilities and the explicit ones, deduped, in catalog
 * order, without those whose scope the policy lacks (they reach
 * nothing).
 */
export function effectiveCapabilities(
  granted: Types.Capability[],
  scopes: PolicyScopes,
  catalog: Types.CapabilityEntity[] | undefined,
): Types.Capability[] {
  return granted.filter((capability) =>
    hasScopeFor(capability, scopes, catalog),
  );
}

/** The explicit capabilities lacking a scope of their kind, which
 * Core refuses (400). A role's capability without a scope is inert
 * instead. None while the catalog is unknown. */
export function unscopedCapabilities(
  capabilities: Types.Capability[],
  scopes: PolicyScopes,
  catalog: Types.CapabilityEntity[] | undefined,
): Types.Capability[] {
  if (!catalog) return [];
  return capabilities.filter(
    (capability) => !hasScopeFor(capability, scopes, catalog),
  );
}

/** What a policy editor holds: the roles (by reference, [roleRef]),
 * the explicit capabilities and the scopes. */
export interface PolicyGrants extends PolicyScopes {
  roles: string[];
  capabilities: Types.Capability[];
}

/**
 * The policy editor's derived state, from its grants and the
 * catalogs:
 * - `granted`: the roles' capabilities and the explicit ones,
 * - `inUse`: the scope lists those apply to,
 * - `shown`: the scope pickers to show, those in use and those still
 *   holding something (to be cleared),
 * - `effective`: the preview of what the policy grants, as Core
 *   derives `effective_capabilities`,
 * - `unscoped`: the explicit capabilities Core would refuse for
 *   lacking a scope.
 */
export function policyGrantsState(
  grants: PolicyGrants,
  roleCatalog: Types.RoleEntity[] | undefined,
  catalog: Types.CapabilityEntity[] | undefined,
) {
  const granted = grantedCapabilities(
    grants.roles,
    grants.capabilities,
    roleCatalog,
    catalog,
  );
  const inUse = scopesInUse(granted, catalog);
  const shown = Object.fromEntries(
    SCOPE_FIELDS.map((field) => [
      field,
      inUse[field] || grants[field].length > 0,
    ]),
  ) as Record<ScopeField, boolean>;
  return {
    granted,
    inUse,
    shown,
    effective: effectiveCapabilities(granted, grants, catalog),
    unscoped: unscopedCapabilities(grants.capabilities, grants, catalog),
  };
}

/** How much of an area the capabilities reach, for the access
 * badges: reads and writes, reads alone, writes alone, or names
 * alone. Undefined without any capability of the area. */
export type AccessLevel = "Read / Write" | "Read" | "Write only" | "List";

export function accessLevel(
  capabilities: Types.Capability[] | undefined,
  area: string,
): AccessLevel | undefined {
  const verbs = (capabilities ?? [])
    .filter((capability) => areaOf(capability) === area)
    .map(verbOf);
  if (!verbs.length) return undefined;
  const read = verbs.includes("read");
  const write = verbs.some((verb) => verb !== "read" && verb !== "list");
  return read && write
    ? "Read / Write"
    : read
      ? "Read"
      : write
        ? "Write only"
        : "List";
}

// ============== IMPLIED GROUP ACCESS ==============

/** The read a name gives a group through implied group access: an
 * environment's secrets, a filesystem's files (no encryption key
 * use). It picks the kind of resource a name is given to, as the
 * capability Core's naming rule takes does. */
export type NamedRead = "secret:read" | "file:read";

/** The `reader` role's capabilities (`client/rs/src/entities/role.rs`)
 * by the kind of resource they act on: what implied group access
 * hands a group's principals on the environment or filesystem named
 * like the group. */
const READER_CAPABILITIES: Record<NamedRead, CapabilityName[]> = {
  "secret:read": [
    "secret:list",
    "secret:read",
    "environment:list",
    "mapping:list",
  ],
  "file:read": ["file:list", "file:read", "filesystem:list"],
};

/** Whether a grant can give `capability` to a device (Core's
 * `Capability::applies_to_devices`): the secret and file
 * capabilities, and `filesystem:list`. */
export const appliesToDevices = (capability: string) =>
  ["secret", "file"].includes(areaOf(capability)) ||
  capability === "filesystem:list";

/**
 * What implied group access hands the principals of a group on the
 * resource of `read`'s kind named like the group, as Core grants it:
 * the `reader` role's capabilities of that kind while it is on for
 * users, those of them applying to devices while it is on for devices
 * alone, none while it is off for both. Core's naming rule takes each
 * of them on a resource a write gives a name to.
 */
export function impliedCapabilities(
  read: NamedRead,
  implied: { users: boolean; devices: boolean },
): CapabilityName[] {
  if (implied.users) return READER_CAPABILITIES[read];
  if (implied.devices) {
    return READER_CAPABILITIES[read].filter(appliesToDevices);
  }
  return [];
}

/** Capability names for a sentence: `a`, `a and b`, `a, b and c`. */
export function capabilityList(capabilities: string[]): string {
  return capabilities.length < 2
    ? (capabilities[0] ?? "")
    : `${capabilities.slice(0, -1).join(", ")} and ${capabilities.at(-1)}`;
}

// ============== THE SUBSET RULE ==============

/** Where a capability is granted on one scope list: everything of
 * the list's kind, or the entries it names (ids, an environment's
 * subtree entries, a filesystem's path entries, group names and
 * prefix entries). */
type GrantTarget = "all" | Set<string>;

/** The scope lists a capability is granted on: those of its kind (a
 * checkpoint capability's: both containers'), `global` for a global
 * one. */
function grantFields(
  capability: Types.Capability,
  catalog: Types.CapabilityEntity[] | undefined,
): (ScopeField | "global")[] {
  const kind = scopeKindOf(capability, catalog);
  if (!kind) return [];
  return kind === Types.ScopeKind.Global ? ["global"] : SCOPE_KIND_FIELDS[kind];
}

/** A scope list as Core reads it: `"*"` covers everything. */
const targetOf = (scope: string[]): GrantTarget =>
  scope.includes(SCOPE_ALL) ? "all" : new Set(scope);

/** A capability granted on one scope list. */
interface Grant {
  capability: Types.Capability;
  field: ScopeField | "global";
  target: GrantTarget;
}

/**
 * Where a policy grants what, as Core's subset rule reads it: each
 * capability on the scope lists of its kind, keyed by capability and
 * list.
 */
function grantMap(
  capabilities: Types.Capability[],
  scopes: PolicyScopes,
  catalog: Types.CapabilityEntity[] | undefined,
): Map<string, Grant> {
  const map = new Map<string, Grant>();
  const add = (capability: Types.Capability) => {
    for (const field of grantFields(capability, catalog)) {
      const target = field === "global" ? "all" : targetOf(scopes[field]);
      const key = `${capability} ${field}`;
      const held = map.get(key)?.target;
      map.set(key, {
        capability,
        field,
        target:
          held === "all" || target === "all"
            ? "all"
            : new Set([...(held ?? []), ...target]),
      });
    }
  };
  capabilities.forEach(add);
  return map;
}

/**
 * Whether the entries `held` of the scope list `field` cover
 * `target`, one entry of it (Core's `Scope::covers` on a saved
 * policy's scope): the entry itself, for a path entry also the
 * filesystem held whole or a folder entry on a folder above its path
 * (`fs/a/*` covers `fs/a/b` and `fs/a/b/*`, not `fs/a`), and for a
 * managed group entry a prefix entry above a group, or at or above
 * a prefix entry ([coversGroupEntry]). Explicit entries on every
 * current child never cover a folder or a prefix entry.
 */
function entriesCover(
  held: Set<string>,
  field: ScopeField | "global",
  target: string,
): boolean {
  if (held.has(target)) return true;
  if (field === "managed_groups") return coversGroupEntry([...held], target);
  const wanted = field === "filesystems" ? pathEntry(target) : undefined;
  if (!wanted) return false;
  if (held.has(wanted.filesystem)) return true;
  for (const entry of held) {
    const folder = pathEntry(entry);
    if (
      folder?.descendants &&
      folder.filesystem === wanted.filesystem &&
      below(wanted.path, folder.path)
    ) {
      return true;
    }
  }
  return false;
}

/** What `wanted` covers beyond `before` (Core's `beyond`): nothing
 * past everything, everything past less, and of the entries those
 * `before` does not cover ([entriesCover]). */
function beyond(
  before: GrantTarget | undefined,
  wanted: GrantTarget,
  field: ScopeField | "global",
): GrantTarget {
  if (before === "all") return new Set();
  if (!before || wanted === "all") return wanted;
  return new Set([...wanted].filter((id) => !entriesCover(before, field, id)));
}

/** The container kind a scope list holds, for a checkpoint
 * capability held on every environment (or filesystem) alone. */
const FIELD_KINDS: Partial<Record<ScopeField, Types.ScopeKind>> = {
  environments: Types.ScopeKind.Environment,
  filesystems: Types.ScopeKind.Filesystem,
};

/**
 * The environment tree as the subset rule reads a subtree entry:
 * whether the environment `id` is `anchor` or below it, undefined
 * while `id` is out of sight ([environmentTree]).
 */
export type EnvironmentTree = (
  id: string,
  anchor: string,
) => boolean | undefined;

/**
 * Whether `grant` covers `target` (everything of the list's kind, or
 * one entry) on the scope list `field`. A subtree entry (`"<id>/*"`)
 * takes the grant on a subtree at or above its anchor, as `tree`
 * tells: grants on the environments below it cover none of those to
 * come. An anchor below a held subtree is among the grant's ids
 * (they list the environments below it), so one of them counts as
 * covered while `tree` is unknown or the anchor out of sight.
 *
 * A path entry of the filesystems takes the grant on the filesystem
 * whole (its `ids`), on the same entry, or on a folder entry above
 * its path (its `paths`: `fs/a/*` covers `fs/a/b` and `fs/a/b/*`, not
 * `fs/a`). Entries on every current child cover no folder entry, and
 * no entry covers the filesystem whole.
 *
 * A managed group takes the grant on it by name or on a prefix
 * entry above it, a prefix entry (`"<prefix>/*"`) the grant on the
 * same entry or on a prefix entry above it: the grant's `ids` list
 * both ([coversGroupEntry]).
 */
function covers(
  grant: Types.CapabilityGrant,
  field: ScopeField | "global",
  target: string,
  all: boolean,
  tree: EnvironmentTree | undefined,
) {
  if (field === "global" || grant.all) return true;
  const kind = FIELD_KINDS[field];
  if (kind && (grant.all_kinds ?? []).includes(kind)) return true;
  if (all) return false;
  if (field === "managed_groups") return coversGroupEntry(grant.ids, target);
  if (field === "filesystems") {
    return entriesCover(
      new Set([...grant.ids, ...(grant.paths ?? [])]),
      field,
      target,
    );
  }
  const anchor = field === "environments" ? subtreeAnchor(target) : undefined;
  if (anchor === undefined) return grant.ids.includes(target);
  const subtrees = grant.subtrees ?? [];
  if (subtrees.includes(anchor)) return true;
  return (
    grant.ids.includes(anchor) &&
    subtrees.some((root) => tree?.(anchor, root) ?? true)
  );
}

/** What the client holds, as `GetMyAccess` serves it (a `MyAccess`):
 * an admin holds everything; until `loaded`, a member holds nothing
 * known. */
export interface ClientGrants {
  admin: boolean;
  loaded: boolean;
  grants: Types.CapabilityGrant[];
}

/** A policy draft as the subset rule reads it: its state, its groups,
 * its scopes, and what it grants before the scopes are considered
 * (its roles' capabilities, of the roles the catalog lists, and its
 * explicit ones: [grantedCapabilities]). */
export interface SubsetDraft extends PolicyScopes {
  enabled: boolean;
  groups: string[];
  granted: Types.Capability[];
}

/** The saved policy an update edits, as Core derived it. */
export type SubsetSaved = Pick<
  Types.PolicyRecord,
  "enabled" | "groups" | "effective_capabilities" | ScopeField
>;

/** A capability a policy draft grants where the client does not hold
 * it. */
export interface LackedGrant {
  capability: Types.Capability;
  /** The scope list it is lacked on, `global` for a global one. */
  field: ScopeField | "global";
  /** Everything of the list's kind, or the entries (ids, subtree
   * entries, path entries, group names and prefix entries). */
  lacking: "all" | string[];
}

/** Core's subset rule over a policy draft ([policySubset]). */
export interface PolicySubset {
  /** The write grants the whole policy: a create, or an update
   * adding a group or enabling the policy (its grants reach new
   * principals). Otherwise only what it adds counts. */
  whole: boolean;
  /** What the draft grants beyond what the client holds, which Core
   * refuses (403). */
  lacks: LackedGrant[];
  /** Whether `entry` (an id, a group name or prefix entry, an
   * environment's subtree entry or a filesystem's path entry) may
   * join the scope list
   * `field`: the client holds there what the draft grants on the
   * list, where the saved policy did not grant it already. */
  mayPick: (field: ScopeField, entry: string) => boolean;
  /** Whether the scope list `field` may cover everything of its kind
   * (`["*"]`). */
  mayPickAll: (field: ScopeField) => boolean;
  /** What the draft grants on `field` that the client holds on some
   * of its kind alone: why options are disabled. */
  limiting: (field: ScopeField) => Types.Capability[];
  /** The managed group entries the client may pick: `"all"` for any
   * group, otherwise the group names and the prefix entries it holds
   * the capabilities on (a prefix entry fits itself), sorted. */
  groupsWithin: () => "all" | string[];
  /** The scope list where adding `capability` to the draft grants
   * what the client lacks, on what is picked there; undefined where
   * it may add it. */
  lacksOn: (capability: Types.Capability) => ScopeField | undefined;
}

/**
 * Core's subset rule on a policy write: a client grants nothing it
 * does not hold (403 otherwise). A create grants the whole policy, an
 * update what it adds over the saved policy (`saved`), or the whole
 * policy when it adds a group or enables it. A disabled policy grants
 * nothing. Each capability counts on the scope lists of its kind.
 * An admin holds everything; nothing is lacked before the client's
 * access or the catalog is known.
 *
 * A subtree entry (`"<id>/*"`) takes the capability held on that
 * subtree, on one above it (as `tree` tells), or on every
 * environment. A held subtree covers the environments below it.
 *
 * A path entry of the filesystems (`"<id>/<path>"`, `"<id>/<path>/*"`)
 * takes the capability held on the filesystem whole, on the same
 * entry, or on a folder entry above its path. A held filesystem
 * covers any entry in it.
 *
 * A prefix entry of the managed groups (`"<prefix>/*"`) takes the
 * capability held on the same entry, on a prefix entry above it, or
 * on every group. A held prefix entry covers the groups below it,
 * never the group of its name.
 */
export function policySubset(
  client: ClientGrants,
  draft: SubsetDraft,
  saved: SubsetSaved | undefined,
  catalog: Types.CapabilityEntity[] | undefined,
  tree?: EnvironmentTree,
): PolicySubset {
  const free = client.admin || !client.loaded || !catalog || !draft.enabled;
  // Core trims the group names it is given.
  const whole =
    !saved ||
    draft.groups.some(
      (group) => !!group.trim() && !saved.groups.includes(group.trim()),
    ) ||
    (draft.enabled && !saved.enabled);
  const before =
    whole || !saved
      ? undefined
      : grantMap(saved.effective_capabilities, saved, catalog);
  // Whether granting `capability` on `target` of `field` adds to what
  // the saved policy grants there (a path entry adds nothing within a
  // saved folder entry or filesystem, a group nothing below a saved
  // prefix entry, [entriesCover]).
  const adds = (
    capability: Types.Capability,
    field: ScopeField,
    target: string,
    all = false,
  ) => {
    const held = before?.get(`${capability} ${field}`)?.target;
    if (!held) return true;
    if (held === "all") return false;
    return all || !entriesCover(held, field, target);
  };
  // Whether the client holds `capability` there.
  const holds = (
    capability: Types.Capability,
    field: ScopeField | "global",
    target: string,
    all = false,
  ) =>
    client.grants.some(
      (grant) =>
        grant.capability === capability &&
        covers(grant, field, target, all, tree),
    );
  // What the draft grants on `field`, scope or not.
  const applying = (field: ScopeField) =>
    draft.granted.filter((capability) =>
      grantFields(capability, catalog).includes(field),
    );
  const fits = (
    capability: Types.Capability,
    field: ScopeField,
    target: string,
    all = false,
  ) =>
    !adds(capability, field, target, all) ||
    holds(capability, field, target, all);

  const lacks: LackedGrant[] = [];
  if (!free) {
    // What the draft grants.
    const after = grantMap(
      effectiveCapabilities(draft.granted, draft, catalog),
      draft,
      catalog,
    );
    for (const { capability, field, target } of after.values()) {
      const wanted = beyond(
        before?.get(`${capability} ${field}`)?.target,
        target,
        field,
      );
      if (wanted === "all") {
        if (!holds(capability, field, "", true)) {
          lacks.push({ capability, field, lacking: "all" });
        }
        continue;
      }
      const lacking = [...wanted].filter((id) => !holds(capability, field, id));
      if (lacking.length) lacks.push({ capability, field, lacking });
    }
  }

  const mayPickAll = (field: ScopeField) =>
    free ||
    applying(field).every((capability) => fits(capability, field, "", true));
  return {
    whole,
    lacks,
    mayPick: (field, entry) =>
      free ||
      applying(field).every((capability) => fits(capability, field, entry)),
    mayPickAll,
    limiting: (field) =>
      free
        ? []
        : applying(field).filter(
            (capability) => !fits(capability, field, "", true),
          ),
    groupsWithin: () => {
      const field = "managed_groups";
      if (mayPickAll(field)) return "all";
      // The entries (group names, prefix entries) the client holds
      // the capabilities on, and the saved policy's: the candidates,
      // of which those fitting every capability.
      const candidates = new Set<string>();
      for (const capability of applying(field)) {
        for (const grant of client.grants) {
          if (grant.capability === capability) {
            grant.ids.forEach((group) => candidates.add(group));
          }
        }
        const saved = before?.get(`${capability} ${field}`)?.target;
        if (saved instanceof Set)
          saved.forEach((group) => candidates.add(group));
      }
      return [...candidates]
        .filter((group) =>
          applying(field).every((capability) => fits(capability, field, group)),
        )
        .sort();
    },
    lacksOn: (capability) => {
      if (free) return undefined;
      for (const field of grantFields(capability, catalog)) {
        if (field === "global" || !draft[field].length) continue;
        const target = targetOf(draft[field]);
        const fitting =
          target === "all"
            ? fits(capability, field, "", true)
            : [...target].every((id) => fits(capability, field, id));
        if (!fitting) return field;
      }
      return undefined;
    },
  };
}
