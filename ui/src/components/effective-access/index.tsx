import CappedGroup from "@/components/capped-group";
import EnvironmentPath from "@/components/environment-path";
import { NodeTreeBrowser } from "@/components/path-entries-picker";
import {
  areaLabel,
  CapabilityBadges,
  capabilityColor,
} from "@/components/policy-grants";
import ResourceLink, {
  EnvironmentLink,
  PathEntryLink,
} from "@/components/resource-link";
import ResourceSelector, {
  type ResourceSelectorProps,
} from "@/components/resource-selector";
import { holds, useMyAccess } from "@/lib/access";
import { areaOf, subtreeEntry, verbOf } from "@/lib/capabilities";
import { isInSubtree } from "@/lib/environment";
import { forbiddenMessage, requestErrorMessage, useRead } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import {
  Accordion,
  Badge,
  Box,
  Button,
  Group,
  Loader,
  SegmentedControl,
  Select,
  Stack,
  Table,
  Text,
  Tooltip,
} from "@mantine/core";
import { Types } from "cicada_client";
import { StatusBadge } from "mogh_ui";
import { type ReactNode, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";

/** The principal kinds, as the sentences name them. */
export const NOUNS = { User: "user", Device: "device" } as const;
type Noun = (typeof NOUNS)[keyof typeof NOUNS];

/** What implied group access gives, users and devices alike: reads
 * of the environment and filesystem named like the group, and no
 * encryption key use (Core grants no key by a group's name). */
const IMPLIED_HINT =
  "A group reads the environment and filesystem named like it, without a policy.";

/** Where a capability reaches everything of its scope kind. */
const ALL_LABELS: Record<Types.ScopeKind, string> = {
  [Types.ScopeKind.Environment]: "All environments",
  [Types.ScopeKind.Filesystem]: "All filesystems",
  [Types.ScopeKind.Container]: "All environments and filesystems",
  [Types.ScopeKind.EncryptionKey]: "All encryption keys",
  [Types.ScopeKind.Provider]: "All providers",
  [Types.ScopeKind.ManagedGroup]: "All groups",
  [Types.ScopeKind.Global]: "Global",
};

/** A short capability list opens whole. A longer one shows its
 * areas, each a click away. */
const OPEN_UP_TO = 6;

/** The catalog's scope kind of `capability`, unknown until the
 * catalog is in. */
const scopeKindOf = (
  capability: Types.Capability,
  catalog: Types.CapabilityEntity[] | undefined,
) => catalog?.find((entry) => entry.capability === capability)?.scope_kind;

/** What an id of a grant names, to link it. */
type TargetType =
  "Environment" | "Filesystem" | "EncryptionKey" | "Provider" | "Group";

/** Core's ids name their kind (typeids: `env_…`, `fs_…`). A
 * checkpoint capability's ids mix environments and filesystems, and
 * without the catalog the kind is known from the id alone. */
const ID_PREFIXES: [string, TargetType][] = [
  ["env_", "Environment"],
  ["fs_", "Filesystem"],
  ["enckey_", "EncryptionKey"],
  ["prov_", "Provider"],
];

/** What `id` of a grant of scope `kind` names. The managed groups
 * are group names. */
function targetTypeOf(
  id: string,
  kind: Types.ScopeKind | undefined,
): TargetType {
  switch (kind) {
    case Types.ScopeKind.Environment:
      return "Environment";
    case Types.ScopeKind.Filesystem:
      return "Filesystem";
    case Types.ScopeKind.EncryptionKey:
      return "EncryptionKey";
    case Types.ScopeKind.Provider:
      return "Provider";
    case Types.ScopeKind.ManagedGroup:
      return "Group";
    default:
      return (
        ID_PREFIXES.find(([prefix]) => id.startsWith(prefix))?.[1] ??
        (kind === Types.ScopeKind.Container ? "Environment" : "Group")
      );
  }
}

/**
 * The reads the inspection views of the access section share
 * ([EffectiveAccess], [ExplainAccess]): the principal's access as
 * Core enforces it (`GetEffectiveAccess`), the catalog naming each
 * capability's scope kind and what it grants (every client reads
 * it), and whether the roles link to their pages (the role pages
 * take role:read: without it the roles show by name).
 *
 * The inspection reads take policy:read, so the access section
 * offers the views only to a viewer holding it. They also take the
 * principal in sight (user:read or device:read on its groups, an
 * admin's access an admin's), which Core decides: its refusal is
 * explained in place of either view ([Unread]).
 */
function useInspection(principal: Types.AccessPrincipal) {
  const access = useMyAccess();
  const catalog = useRead("ListCapabilities", {}).data;
  const { data: effective, error } = useRead("GetEffectiveAccess", {
    principal,
  });
  return {
    noun: NOUNS[principal.type],
    catalog,
    roleLinks: holds(access, "role:read"),
    // A refusal counts over the access read before it.
    effective: error ? undefined : effective,
    error,
  };
}

/** In place of an inspection view while the principal's access is
 * not in: a loader, or why Core refused the read. */
function Unread({ error, noun }: { error: unknown; noun: Noun }) {
  if (!error) return <Loader size="sm" />;
  return (
    <Text c="dimmed" fz="sm">
      {forbiddenMessage(error)
        ? `Viewing this ${noun}'s access takes policy:read and ${noun}:read on its groups.` +
          (noun === "user"
            ? " Only admins may view another admin's access."
            : "")
        : requestErrorMessage(error, "Request failed")}
    </Text>
  );
}

/**
 * What a user or device may do, as Core enforces it
 * (`GetEffectiveAccess`): every capability it holds, where, and the
 * grants it comes from (a policy's own capability, a role a policy
 * grants, implied group access), grouped by area. The capabilities
 * view of the access section.
 */
export function EffectiveAccess({
  principal,
}: {
  principal: Types.AccessPrincipal;
}) {
  const { noun, catalog, roleLinks, effective, error } =
    useInspection(principal);
  if (!effective) return <Unread error={error} noun={noun} />;
  return (
    <Stack>
      <AccessStatus effective={effective} noun={noun} />
      {!effective.admin && (
        <CapabilityAreas
          capabilities={effective.capabilities}
          catalog={catalog}
          roleLinks={roleLinks}
          empty={`This ${noun} holds no capability. No enabled policy${effective.implied_access ? " or implied group access" : ""} grants it one.`}
        />
      )}
    </Stack>
  );
}

/**
 * Whether a user or device holds one capability on one target, and
 * why (`ExplainAccess`, [ExplainAccessForm]). The explain view of
 * the access section. The form shows once the principal's access is
 * read: Core refuses to explain a principal it refuses to show.
 */
export function ExplainAccess({
  principal,
}: {
  principal: Types.AccessPrincipal;
}) {
  const { noun, catalog, roleLinks, effective, error } =
    useInspection(principal);
  if (!effective) return <Unread error={error} noun={noun} />;
  return (
    <ExplainAccessForm
      principal={principal}
      noun={noun}
      catalog={catalog}
      roleLinks={roleLinks}
    />
  );
}

/** The principal's state as its access stands on it: an admin
 * holds everything, a disabled principal nothing yet, and the
 * groups its grants derive from. */
function AccessStatus({
  effective,
  noun,
}: {
  effective: Types.GetEffectiveAccessResponse;
  noun: Noun;
}) {
  return (
    <Stack gap="xs">
      <Group gap="xs">
        {effective.admin && (
          <Badge variant="light" color="blue" tt="none">
            Admin
          </Badge>
        )}
        {!effective.enabled && (
          <Badge variant="light" color="red" tt="none">
            Disabled
          </Badge>
        )}
        <Text c="dimmed" fz="sm">
          Groups
        </Text>
        {effective.groups.length ? (
          effective.groups.map((group) => (
            <Badge key={group} variant="light" size="sm" tt="none">
              {group}
            </Badge>
          ))
        ) : (
          <Text fz="sm">None</Text>
        )}
      </Group>
      {effective.admin && (
        <Text fz="sm">
          This {noun} is an admin. An admin holds every capability on
          everything, without a policy.
        </Text>
      )}
      {!effective.enabled && (
        <Text fz="sm">
          This {noun} is disabled. Core refuses it before any capability counts.{" "}
          {effective.admin
            ? "Its admin powers return once it is enabled."
            : "The capabilities below apply once it is enabled."}
        </Text>
      )}
      {!effective.admin && !effective.implied_access && (
        <Text c="dimmed" fz="sm">
          Implied group access is off for {noun}s.
        </Text>
      )}
    </Stack>
  );
}

/**
 * The capabilities held, one item per area. Each item's control
 * names the area's verbs, its panel tells each capability's where
 * and sources. A short list opens whole, a long one stays one line
 * per area.
 */
function CapabilityAreas({
  capabilities,
  catalog,
  roleLinks,
  empty,
}: {
  capabilities: Types.EffectiveCapability[];
  catalog: Types.CapabilityEntity[] | undefined;
  roleLinks: boolean;
  empty: string;
}) {
  // Core lists them in catalog order, which groups each area.
  const areas = useMemo(() => {
    const areas = new Map<string, Types.EffectiveCapability[]>();
    for (const held of capabilities) {
      const area = areaOf(held.capability);
      areas.set(area, [...(areas.get(area) ?? []), held]);
    }
    return [...areas.entries()];
  }, [capabilities]);
  if (!areas.length) {
    return (
      <Text c="dimmed" fz="sm">
        {empty}
      </Text>
    );
  }
  return (
    <Accordion
      multiple
      variant="contained"
      keepMounted={false}
      defaultValue={
        capabilities.length <= OPEN_UP_TO ? areas.map(([area]) => area) : []
      }
    >
      {areas.map(([area, held]) => (
        <Accordion.Item key={area} value={area}>
          <Accordion.Control>
            <Group gap="sm" wrap="nowrap" align="start">
              <Text fz="sm" fw={500} w={130} style={{ flexShrink: 0 }}>
                {areaLabel(area)}
              </Text>
              <Group gap={4}>
                {held.map(({ capability }) => (
                  <Badge
                    key={capability}
                    variant="light"
                    color={capabilityColor(capability)}
                    size="sm"
                    tt="none"
                  >
                    {verbOf(capability)}
                  </Badge>
                ))}
              </Group>
            </Group>
          </Accordion.Control>
          <Accordion.Panel>
            <Table.ScrollContainer minWidth={560}>
              <Table fz="sm" verticalSpacing="xs">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Capability</Table.Th>
                    <Table.Th>Where</Table.Th>
                    <Table.Th>From</Table.Th>
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {held.map((held) => (
                    <CapabilityRow
                      key={held.capability}
                      held={held}
                      catalog={catalog}
                      roleLinks={roleLinks}
                    />
                  ))}
                </Table.Tbody>
              </Table>
            </Table.ScrollContainer>
          </Accordion.Panel>
        </Accordion.Item>
      ))}
    </Accordion>
  );
}

/** Whether two lists hold the same items. */
const sameItems = <T,>(a: T[] = [], b: T[] = []) =>
  a.length === b.length && a.every((item) => b.includes(item));

/** Whether a grant applies where the capability is held: then its
 * line needs no where of its own. */
const sameWhere = (
  source: Types.AccessSource,
  held: Types.EffectiveCapability,
) =>
  source.all === held.all &&
  sameItems(source.ids, held.ids) &&
  sameItems(source.subtrees, held.subtrees) &&
  sameItems(source.paths, held.paths) &&
  sameItems(source.all_kinds, held.all_kinds);

/** A capability held: where (the union of its grants'), and each
 * grant it comes from, with the grant's own where when it covers
 * part of it. */
function CapabilityRow({
  held,
  catalog,
  roleLinks,
}: {
  held: Types.EffectiveCapability;
  catalog: Types.CapabilityEntity[] | undefined;
  roleLinks: boolean;
}) {
  const kind = scopeKindOf(held.capability, catalog);
  return (
    <Table.Tr>
      <Table.Td style={{ whiteSpace: "nowrap" }}>
        <CapabilityBadges capabilities={[held.capability]} catalog={catalog} />
      </Table.Td>
      <Table.Td>
        <ScopeTargets {...held} kind={kind} />
      </Table.Td>
      <Table.Td>
        <Stack gap={6}>
          {held.sources.map((source, i) => (
            <SourceLine
              key={i}
              source={source}
              kind={kind}
              roleLinks={roleLinks}
              where={!sameWhere(source, held)}
            />
          ))}
        </Stack>
      </Table.Td>
    </Table.Tr>
  );
}

/**
 * Where a capability or a grant applies: everything of its scope
 * kind, or the entities it names. A checkpoint capability may cover
 * every environment or every filesystem alone (`all_kinds`), next to
 * the entities of the other kind. A subtree (`app/*`) covers every
 * environment below its anchor, now and later: the read lists those
 * environments too, which go unlisted beside it. A path entry of a
 * filesystem (`configs/certs/*`, `configs/certs/ca.pem`) covers a
 * folder's contents or a node inside it: it follows the entities.
 * Each links to its page by the name the read gives, so nothing is
 * fetched. A long list shows its first few. `inline` reads within a
 * sentence ("on all environments").
 */
function ScopeTargets({
  all,
  ids,
  names,
  subtrees = [],
  subtree_names = [],
  paths = [],
  path_names = [],
  all_kinds,
  kind,
  inline,
  max = 6,
}: Pick<
  Types.AccessSource,
  | "all"
  | "ids"
  | "names"
  | "subtrees"
  | "subtree_names"
  | "paths"
  | "path_names"
  | "all_kinds"
> & {
  kind: Types.ScopeKind | undefined;
  inline?: boolean;
  max?: number;
}) {
  const label = (text: string) => (inline ? text.toLowerCase() : text);
  if (all) {
    return <Text fz="sm">{label(kind ? ALL_LABELS[kind] : "All")}</Text>;
  }
  const whole = all_kinds ?? [];
  const roots = subtrees.map((id, i) => ({
    id,
    name: subtree_names[i] ?? id,
  }));
  const below = (id: string, name: string) =>
    targetTypeOf(id, kind) === "Environment" &&
    roots.some((root) => name !== root.name && isInSubtree(name, root.name));
  const shown = ids
    .map((id, i) => ({ id, name: names[i] ?? id }))
    .filter(({ id, name }) => !below(id, name));
  // In the read's order, a subtree right after its anchor (or last,
  // without it).
  const subtreesOf = (id?: string) =>
    roots
      .filter((root) =>
        id ? root.id === id : !shown.some((target) => target.id === root.id),
      )
      .map((root) => ({ ...root, subtree: true }));
  const targets = [
    ...shown.flatMap((target) => [
      { ...target, subtree: false },
      ...subtreesOf(target.id),
    ]),
    ...subtreesOf(),
  ];
  if (!targets.length && !whole.length && !paths.length) {
    return (
      <Text c="dimmed" fz="sm">
        None
      </Text>
    );
  }
  return (
    <CappedGroup
      max={max}
      items={[
        ...whole.map((kind) => (
          <Text key={kind} fz="sm">
            {label(ALL_LABELS[kind])}
          </Text>
        )),
        ...targets.map(({ id, name, subtree }) =>
          subtree ? (
            <EnvironmentLink
              key={subtreeEntry(id)}
              id={id}
              path={name}
              subtree
            />
          ) : (
            <ScopeTarget key={id} id={id} name={name} kind={kind} />
          ),
        ),
        ...paths.map((entry, i) => (
          <PathEntryLink key={entry} entry={entry} name={path_names[i]} />
        )),
      ]}
    />
  );
}

/** One entity a grant reaches, linked to its page. A managed group
 * shows by its name. */
function ScopeTarget({
  id,
  name,
  kind,
}: {
  id: string;
  name: string;
  kind: Types.ScopeKind | undefined;
}) {
  switch (targetTypeOf(id, kind)) {
    case "Environment":
      return <EnvironmentLink id={id} path={name} />;
    case "Filesystem":
      return <ResourceLink type="Filesystem" id={id} resource={{ name }} />;
    case "EncryptionKey":
      // The read names the key without its state.
      return (
        <ResourceLink
          type="EncryptionKey"
          id={id}
          resource={{ name }}
          intention="None"
        />
      );
    case "Provider":
      return <ResourceLink type="Provider" id={id} resource={{ name }} />;
    case "Group":
      return (
        <Badge variant="light" size="sm" tt="none">
          {name}
        </Badge>
      );
  }
}

/** A grant as one line: where it comes from, and with `where`, on
 * what. */
function SourceLine({
  source,
  kind,
  roleLinks,
  where,
}: {
  source: Types.AccessSource;
  kind: Types.ScopeKind | undefined;
  roleLinks: boolean;
  where: boolean;
}) {
  return (
    <Group gap={6}>
      <SourceLabel source={source} roleLinks={roleLinks} />
      {where && (
        <>
          <Text c="dimmed" fz="sm">
            on
          </Text>
          <ScopeTargets {...source} kind={kind} inline max={3} />
        </>
      )}
    </Group>
  );
}

/**
 * Where one grant comes from: the policy naming the capability
 * itself, a role a policy grants, or implied group access. The role
 * links to its page for a viewer holding role:read (the role pages
 * take it).
 */
function SourceLabel({
  source,
  roleLinks,
}: {
  source: Types.AccessSource;
  roleLinks: boolean;
}) {
  const role = source.role_name ?? source.role;
  return (
    <Group gap={6} wrap="nowrap">
      {source.kind === Types.AccessSourceKind.Implied ? (
        <>
          <Tooltip label={IMPLIED_HINT} multiline maw={300}>
            <Badge variant="outline" size="sm" tt="none">
              Implied
            </Badge>
          </Tooltip>
          <Text c="dimmed" fz="sm">
            by group name
          </Text>
        </>
      ) : source.policy ? (
        // Only enabled policies grant, so a granting policy is one.
        <ResourceLink
          type="Policy"
          id={source.policy}
          resource={{
            name: source.policy_name ?? source.policy,
            enabled: true,
          }}
        />
      ) : (
        <Text fz="sm">{source.policy_name ?? "Unknown policy"}</Text>
      )}
      {source.kind === Types.AccessSourceKind.Role && role && (
        <>
          <Text c="dimmed" fz="sm">
            role
          </Text>
          {roleLinks && source.role ? (
            // By id, or a built-in role by its name: as GetRole takes it.
            <ResourceLink
              type="Role"
              id={source.role}
              resource={{ name: role }}
            />
          ) : (
            <Text fz="sm">{role}</Text>
          )}
        </>
      )}
    </Group>
  );
}

/** The entity a managed group capability acts on, by its area: the
 * principal of an identity capability, the policy of a policy
 * write. */
const MANAGED_GROUP_TARGETS: Record<string, Types.AccessTarget["type"]> = {
  user: "User",
  device: "Device",
  onboarding_key: "OnboardingKey",
  policy: "Policy",
};

/**
 * What a checkpoint capability is checked on: an environment, a
 * filesystem whole, or one file or folder (`Node`). A file capability
 * takes the latter two.
 */
type Container = "Environment" | "Filesystem" | "Node";

/** The target kinds of the containers, as the control names them. */
const CONTAINER_OPTIONS: { value: Container; label: string }[] = [
  { value: "Environment", label: "Environment" },
  { value: "Filesystem", label: "Filesystem" },
  { value: "Node", label: "File or folder" },
];

/** What a file capability is checked on, by the target kind: the
 * whole filesystem (a path entry's holder is denied there, the entry
 * listed among the grants elsewhere), or one node by its path (the
 * filesystem held whole, the node's own path entry, or a folder
 * entry above it). */
const FILE_TARGET_HINTS: Record<"Filesystem" | "Node", string> = {
  Filesystem: "The capability on the whole filesystem.",
  Node: "The capability on that file or folder.",
};

/**
 * The target ExplainAccess takes for `entry`: none for a global
 * capability, the picked container for a checkpoint one, a
 * filesystem or a file or folder for a file capability, the user,
 * device or onboarding key an identity capability acts on, and the
 * policy a policy write acts on.
 */
function targetTypeFor(
  entry: Types.CapabilityEntity,
  container: Container,
): Types.AccessTarget["type"] | undefined {
  switch (entry.scope_kind) {
    case Types.ScopeKind.Global:
      return undefined;
    case Types.ScopeKind.Environment:
      return "Environment";
    case Types.ScopeKind.Filesystem:
      return container === "Node" ? "Node" : "Filesystem";
    case Types.ScopeKind.Container:
      return container;
    case Types.ScopeKind.EncryptionKey:
      return "EncryptionKey";
    case Types.ScopeKind.Provider:
      return "Provider";
    case Types.ScopeKind.ManagedGroup:
      return MANAGED_GROUP_TARGETS[entry.area] ?? "User";
  }
}

/** A file or folder picked as the target ([NodeTargetPicker]): the
 * node, and its path (`certs/ca.pem`) as the tree was browsed down
 * to it. */
interface PickedNode {
  node: Types.NodeListItem;
  path: string;
}

/**
 * The picker of a file or folder target: a filesystem, and its tree
 * browsed down to the node (what the viewer lists of it). The pick
 * shows as `<filesystem>/<path>` below the tree.
 */
function NodeTargetPicker({
  picked,
  onPick,
}: {
  picked: PickedNode | undefined;
  onPick: (picked: PickedNode) => void;
}) {
  const [filesystem, setFilesystem] = useState(picked?.node.filesystem);
  return (
    <Stack gap="xs" role="group" aria-label="File or folder">
      <ResourceSelector
        type="Filesystem"
        label="Filesystem"
        selected={filesystem}
        onSelect={setFilesystem}
        targetProps={{ w: { base: "100%", sm: "400" } }}
      />
      {filesystem && (
        <NodeTreeBrowser
          filesystem={filesystem}
          picked={picked?.node.id}
          onPick={(path, node) => onPick({ node, path })}
        />
      )}
      <Group gap="xs" wrap="nowrap">
        <Text c="dimmed" fz="sm">
          Target
        </Text>
        {picked ? (
          <NodeTarget {...picked} />
        ) : (
          <Text c="dimmed" fz="sm">
            {filesystem
              ? "Pick a file or folder above."
              : "Pick a filesystem, then a file or folder of it."}
          </Text>
        )}
      </Group>
    </Stack>
  );
}

/** A file or folder target as `<filesystem>/<path>`, linked to its
 * page. The filesystem is named by the read the tree browser made. */
function NodeTarget({ node, path }: PickedNode) {
  const filesystem = useRead("GetFilesystem", { id: node.filesystem }).data;
  const Icon = ICONS[node.kind];
  return (
    <Group
      renderRoot={(props) => (
        <Link to={`/filesystems/${node.filesystem}/${node.inode}`} {...props} />
      )}
      gap="xs"
      wrap="nowrap"
      w="fit-content"
      className="hover-underline"
      // Paths are case sensitive: keep their case.
      tt="none"
    >
      <Icon size="1rem" />
      <EnvironmentPath
        path={`${filesystem?.name ?? node.filesystem}/${path}`}
      />
    </Group>
  );
}

/**
 * Whether the principal holds one capability on one target, and
 * why. The capability comes from the catalog with what it grants.
 * Its scope kind decides the target. A global capability takes
 * none, a checkpoint capability an environment, a filesystem or a
 * file or folder, a file capability a filesystem (held whole) or a
 * file or folder (by its path), an identity capability the user,
 * device or onboarding key it acts on, a policy write the policy.
 * The answer shows once both are picked. Each kind keeps its own
 * pick, so one target can be checked against many capabilities.
 * Clear drops every pick, to check something else.
 */
function ExplainAccessForm({
  principal,
  noun,
  catalog,
  roleLinks,
}: {
  principal: Types.AccessPrincipal;
  noun: Noun;
  catalog: Types.CapabilityEntity[] | undefined;
  roleLinks: boolean;
}) {
  const [capability, setCapability] = useState<string | null>(null);
  const [container, setContainer] = useState<Container>("Environment");
  const [targets, setTargets] = useState<
    Partial<Record<Types.AccessTarget["type"], string>>
  >({});
  // The file or folder target, kept with its path to name it.
  const [node, setNode] = useState<PickedNode>();
  const capabilityInput = useRef<HTMLInputElement>(null);
  // The pickers below unmount with the capability, and their own
  // state with them. The capability takes the focus the button
  // loses, ready for the next pick.
  const clear = () => {
    setCapability(null);
    setContainer("Environment");
    setTargets({});
    setNode(undefined);
    capabilityInput.current?.focus();
  };
  const options = useMemo(() => {
    const groups = new Map<string, string[]>();
    for (const entry of catalog ?? []) {
      groups.set(entry.area, [
        ...(groups.get(entry.area) ?? []),
        entry.capability,
      ]);
    }
    return [...groups.entries()].map(([area, items]) => ({
      group: areaLabel(area),
      items,
    }));
  }, [catalog]);
  const entry = catalog?.find((entry) => entry.capability === capability);
  const targetType = entry && targetTypeFor(entry, container);
  const targetId =
    targetType === "Node" ? node?.node.id : targetType && targets[targetType];
  const request: Types.ExplainAccess | undefined = !entry
    ? undefined
    : !targetType
      ? { principal, capability: entry.capability }
      : targetId
        ? {
            principal,
            capability: entry.capability,
            target: { type: targetType, id: targetId } as Types.AccessTarget,
          }
        : undefined;
  // The container kinds a capability of the scope kind takes, for
  // the control: a checkpoint capability all three, a file capability
  // the filesystem whole or one node.
  const containers =
    entry?.scope_kind === Types.ScopeKind.Container
      ? CONTAINER_OPTIONS
      : entry?.scope_kind === Types.ScopeKind.Filesystem
        ? CONTAINER_OPTIONS.filter((option) => option.value !== "Environment")
        : undefined;
  const picked = containers?.some((option) => option.value === container)
    ? container
    : "Filesystem";

  return (
    <Stack gap="sm" maw={560}>
      <Select
        ref={capabilityInput}
        label="Capability"
        placeholder={catalog ? "Pick a capability" : "Loading..."}
        description={entry?.description}
        data={options}
        value={capability}
        onChange={setCapability}
        searchable
        disabled={!catalog}
      />
      {entry && entry.scope_kind === Types.ScopeKind.Global && (
        <Text c="dimmed" fz="sm">
          A global capability takes no target.
        </Text>
      )}
      {containers && (
        <>
          <SegmentedControl
            aria-label="Target kind"
            value={picked}
            onChange={(value) => setContainer(value as Container)}
            data={containers}
          />
          {picked !== "Environment" && (
            <Text c="dimmed" fz="xs">
              {FILE_TARGET_HINTS[picked]}
            </Text>
          )}
        </>
      )}
      {targetType === "Node" && (
        <NodeTargetPicker picked={node} onPick={setNode} />
      )}
      {targetType && targetType !== "Node" && (
        <ResourceSelector
          // A kind of its own each: the picker lists that kind.
          key={targetType}
          {...({ type: targetType } as ResourceSelectorProps)}
          label="Target"
          selected={targets[targetType]}
          onSelect={(id) =>
            setTargets((targets) => ({ ...targets, [targetType]: id }))
          }
          // Explaining references nothing: every key and provider
          // in sight is an option.
          attaches={false}
        />
      )}
      {request && entry && (
        <ExplainAnswer
          request={request}
          kind={entry.scope_kind}
          noun={noun}
          roleLinks={roleLinks}
          // The other targets read off their picker; a node's path
          // heads the answer, as the answer is about that path.
          target={
            targetType === "Node" && node ? <NodeTarget {...node} /> : undefined
          }
        />
      )}
      {entry && (
        <Button
          variant="default"
          size="xs"
          w="fit-content"
          leftSection={<ICONS.Clear size="0.9rem" />}
          onClick={clear}
        >
          Clear
        </Button>
      )}
    </Stack>
  );
}

/** Why ExplainAccess decided as it did, in a sentence. */
function answerReason(answer: Types.ExplainAccessResponse, noun: Noun) {
  if (answer.allowed) {
    return answer.admin
      ? `This ${noun} is an admin. An admin holds every capability on everything.`
      : "A grant gives it on the target.";
  }
  switch (answer.denial) {
    case Types.AccessDenial.DeviceCapability:
      return "A device holds the secret and file capabilities alone. No grant gives it another.";
    case Types.AccessDenial.AdminTarget:
      return "The target is an admin. Only admins act on admins.";
    case Types.AccessDenial.Disabled:
      return `${answer.admin ? `This ${noun} is an admin.` : "The grants give it."} But this ${noun} is disabled, and Core refuses it before any capability counts.`;
    case Types.AccessDenial.WorkloadCredential:
      return "The grants give it, but a workload user cannot create credentials.";
    default:
      return answer.outside_groups.length
        ? "No grant covers all of the target's groups."
        : "No grant gives it on the target.";
  }
}

/**
 * ExplainAccess's answer: allowed or denied and why, the grants
 * giving the capability on the target, those giving it elsewhere,
 * and for a managed group capability (an identity capability, a
 * policy write) the target's groups no grant covers. Core refuses a
 * target out of the viewer's sight (403): its message shows. With
 * `target` (a file or folder as `<filesystem>/<path>`), the answer
 * is headed by the capability on it.
 */
function ExplainAnswer({
  request,
  kind,
  noun,
  roleLinks,
  target,
}: {
  request: Types.ExplainAccess;
  kind: Types.ScopeKind;
  noun: Noun;
  roleLinks: boolean;
  target?: ReactNode;
}) {
  const { data: answer, error, isPending } = useRead("ExplainAccess", request);
  if (error) {
    return (
      <Text c="red" fz="sm">
        {requestErrorMessage(error, "Request failed")}
      </Text>
    );
  }
  if (isPending || !answer) return <Loader size="sm" />;
  const byGroups = kind === Types.ScopeKind.ManagedGroup;
  const global = kind === Types.ScopeKind.Global;
  return (
    <Stack gap="sm" role="group" aria-label="Answer">
      {target && (
        <Group gap={6} wrap="nowrap">
          <Badge
            variant="light"
            color={capabilityColor(request.capability)}
            size="sm"
            tt="none"
          >
            {request.capability}
          </Badge>
          <Text c="dimmed" fz="sm">
            on
          </Text>
          {target}
        </Group>
      )}
      <Group gap="sm" wrap="nowrap" align="start">
        <StatusBadge
          text={answer.allowed ? "Allowed" : "Denied"}
          intent={answer.allowed ? "Good" : "Critical"}
        />
        <Text fz="sm">{answerReason(answer, noun)}</Text>
      </Group>
      {answer.matched.length > 0 && (
        <GrantList
          title={
            global
              ? "Granted by"
              : byGroups
                ? "Grants covering the target's groups"
                : "Grants on the target"
          }
          sources={answer.matched}
          kind={kind}
          roleLinks={roleLinks}
        />
      )}
      {answer.elsewhere.length > 0 && (
        <GrantList
          title="Grants elsewhere"
          sources={answer.elsewhere}
          kind={kind}
          roleLinks={roleLinks}
        />
      )}
      {answer.outside_groups.length > 0 && (
        <Group gap="xs">
          <Text fz="sm" fw={500}>
            Groups no grant covers
          </Text>
          {answer.outside_groups.map((group) => (
            <Badge key={group} variant="light" color="red" size="sm" tt="none">
              {group}
            </Badge>
          ))}
        </Group>
      )}
    </Stack>
  );
}

/** Grants of the answer, one line each with where it applies (a
 * global capability applies everywhere). */
function GrantList({
  title,
  sources,
  kind,
  roleLinks,
}: {
  title: string;
  sources: Types.AccessSource[];
  kind: Types.ScopeKind;
  roleLinks: boolean;
}) {
  return (
    <Box>
      <Text fz="sm" fw={500} mb={4}>
        {title}
      </Text>
      <Stack gap={6}>
        {sources.map((source, i) => (
          <SourceLine
            key={i}
            source={source}
            kind={kind}
            roleLinks={roleLinks}
            where={kind !== Types.ScopeKind.Global}
          />
        ))}
      </Stack>
    </Box>
  );
}
