import {
  EffectiveAccess,
  ExplainAccess,
  NOUNS,
} from "@/components/effective-access";
import ResourceLink, {
  EnvironmentLink,
  PathEntryLink,
} from "@/components/resource-link";
import { holds, useMyAccess } from "@/lib/access";
import { useImpliedGroupAccess, useRead } from "@/lib/hooks";
import {
  accessLevel,
  areaOf,
  isScopeAll,
  pathEntry,
  subtreeAnchor,
} from "@/lib/capabilities";
import { ICONS } from "@/lib/icons";
import {
  Badge,
  Box,
  Group,
  SegmentedControl,
  Text,
  Tooltip,
} from "@mantine/core";
import { Types } from "cicada_client";
import { DataTable, Section } from "mogh_ui";
import { type ReactNode, useMemo, useState } from "react";

/**
 * A row of the access table: a policy applied through the groups,
 * or the access one of the groups implies by its name (read access
 * to the environment at the group's path and the filesystem of the
 * group's name).
 */
type AccessRow =
  | { kind: "Policy"; policy: Types.PolicyRecord }
  | { kind: "Implied"; group: Types.GroupEntity };

/** The views of the access section, as its switch names them. */
const VIEWS = ["Policies", "Capabilities", "Explain"] as const;
type View = (typeof VIEWS)[number];

/**
 * The access of a device / user, one view at a time:
 *
 * - Policies: the access it gets through its groups. The policies
 *   applied through them, then the read access the groups imply by
 *   their names. Only the enabled policies grant access; the
 *   disabled ones are listed (flagged) so the viewer sees why a
 *   policy does not apply.
 * - Capabilities: what the grants add up to, as Core enforces it
 *   ([EffectiveAccess]).
 * - Explain: one capability checked on one target ([ExplainAccess]).
 *
 * Listing the policies takes policy:read, and so do the reads of the
 * other two views: without it the section says so, and lists the
 * implied access alone, with no view to switch to. The policies show
 * first. Each of the other two makes its reads once it is picked
 * ([ViewPanel]).
 */
export function AccessSection({
  tableKey,
  groups,
  principal,
  description,
}: {
  tableKey: string;
  /** The groups the device / user belongs to. */
  groups: string[];
  /** The device / user. */
  principal: Types.AccessPrincipal;
  /** Overrides the default description of the policies. */
  description?: string;
}) {
  const entity = NOUNS[principal.type];
  const [picked, setView] = useState<View>("Policies");
  const impliedGroupAccess = useImpliedGroupAccess();
  // Core's config can turn implied group access off for users or
  // devices alone: the entity's own kind decides.
  const implied =
    entity === "user" ? impliedGroupAccess.users : impliedGroupAccess.devices;
  // The WrapKey / UnwrapKey api refuses devices, so the encryption
  // keys a policy grants only reach a user.
  const kms = entity === "user";
  // The policies naming the groups, and everyone's (`*`), which
  // reach a user and a device alike.
  const policyGroups = useMemo(() => [...groups, "*"], [groups]);
  // The policy reads take policy:read. Until the access is known it
  // is neither held nor lacked.
  const access = useMyAccess();
  const settled = access.admin || access.loaded;
  const policiesReadable = holds(access, "policy:read");
  const { data: listed } = useRead(
    "ListPolicies",
    { limit: 0, groups: policyGroups },
    { enabled: policiesReadable },
  );
  const policies = policiesReadable ? listed : undefined;
  // Core leaves out the groups' implied targets while implied group
  // access is off for users and devices alike, and lists them while
  // it is on for either, so they only make rows when it is on for
  // this entity's kind.
  const listGroups = implied && groups.length > 0;
  const { data: groupEntities } = useRead(
    "ListGroups",
    { limit: 0, names: groups },
    { enabled: listGroups },
  );
  const rows = useMemo(
    () => [
      ...(policyGroups.length > 0 ? (policies ?? []) : []).map(
        (policy): AccessRow => ({ kind: "Policy", policy }),
      ),
      ...(listGroups ? (groupEntities ?? []) : [])
        .filter((group) => !!(group.environment || group.filesystem))
        .map((group): AccessRow => ({ kind: "Implied", group })),
    ],
    [policies, groupEntities, policyGroups, listGroups],
  );
  // Without policy:read there is no view to switch to.
  const view = policiesReadable ? picked : "Policies";
  return (
    <Section
      title="Access"
      icon={<ICONS.Access size="1.3rem" />}
      // One header at every width, so the switch is one control.
      forceHeaderGroup
      titleRight={
        policiesReadable && (
          <SegmentedControl
            aria-label="Access view"
            size="xs"
            value={view}
            onChange={(view) => setView(view as View)}
            data={[...VIEWS]}
          />
        )
      }
      description={
        view === "Capabilities"
          ? `The capabilities this ${entity} holds.`
          : view === "Explain"
            ? "Check one capability on one target."
            : (description ??
              (settled && !policiesReadable
                ? // Without the policies it cannot tell the access is none.
                  `Listing the policies of this ${entity} takes policy:read.`
                : rows.length
                  ? `The access this ${entity} gets through its groups.`
                  : `This ${entity} gets no access through its groups.`))
      }
    >
      {rows.length > 0 && (
        <ViewPanel shown={view === "Policies"}>
          <PoliciesTable
            tableKey={tableKey}
            rows={rows}
            groups={groups}
            kms={kms}
          />
        </ViewPanel>
      )}
      <ViewPanel shown={view === "Capabilities"}>
        <EffectiveAccess principal={principal} />
      </ViewPanel>
      <ViewPanel shown={view === "Explain"}>
        <ExplainAccess principal={principal} />
      </ViewPanel>
    </Section>
  );
}

/**
 * One view of the access section. It renders once it is shown, so
 * its reads are made when it is picked, and stays mounted (hidden)
 * after: a view is found as it was left, the explain form with its
 * picks and the capability list with its open areas.
 */
function ViewPanel({
  shown,
  children,
}: {
  shown: boolean;
  children: ReactNode;
}) {
  // Latched by the first render showing it.
  const [opened, setOpened] = useState(shown);
  if (shown && !opened) setOpened(true);
  if (!shown && !opened) return null;
  return <Box display={shown ? undefined : "none"}>{children}</Box>;
}

/** The policies view: the policies applied through the groups, then
 * the access the groups imply by their names. */
function PoliciesTable({
  tableKey,
  rows,
  groups,
  kms,
}: {
  tableKey: string;
  rows: AccessRow[];
  /** The groups the device / user belongs to. */
  groups: string[];
  /** Whether the encryption keys a policy grants show (a user's). */
  kms: boolean;
}) {
  return (
    <DataTable
      tableKey={tableKey}
      data={rows}
      // Keyed by policy / group: a policy change reorders the
      // rows, and each row's grants are its own components.
      getRowId={(row) =>
        row.kind === "Policy"
          ? `policy:${row.policy.id}`
          : `implied:${row.group.name}`
      }
      columns={[
        {
          header: "Policy",
          id: "name",
          accessorFn: (row) =>
            row.kind === "Policy" ? row.policy.name : row.group.name,
          cell: ({ row: { original: row } }) =>
            row.kind === "Policy" ? (
              <Group gap="xs" wrap="nowrap">
                <ResourceLink
                  type="Policy"
                  id={row.policy.id}
                  resource={row.policy}
                />
                {!row.policy.enabled && (
                  <Badge variant="light" color="gray" size="sm" tt="none">
                    Disabled
                  </Badge>
                )}
                {/* Its roles and capabilities reach no scope (or
                        it has none). */}
                {row.policy.effective_capabilities.length === 0 && (
                  <Tooltip
                    label="The policy grants nothing. None of its roles and capabilities has a scope to apply to."
                    multiline
                    maw={300}
                  >
                    <Badge variant="light" color="gray" size="sm" tt="none">
                      No capabilities
                    </Badge>
                  </Tooltip>
                )}
              </Group>
            ) : (
              <Group gap="xs" wrap="nowrap">
                <Tooltip
                  label="The group reads the environment and filesystem named like it, without a policy."
                  multiline
                  maw={300}
                >
                  <Badge variant="outline" size="sm" tt="none">
                    Implied
                  </Badge>
                </Tooltip>
                <Text c="dimmed" fz="sm">
                  by group name
                </Text>
              </Group>
            ),
        },
        {
          header: "Matched Groups",
          id: "groups",
          cell: ({ row: { original: row } }) =>
            (row.kind === "Policy"
              ? isScopeAll(row.policy.groups)
                ? ["Everyone"]
                : row.policy.groups.filter((g) => groups.includes(g))
              : [row.group.name]
            ).map((group) => (
              <Badge key={group} variant="light" size="sm" fz="sm" tt="none">
                {group}
              </Badge>
            )),
        },
        {
          header: "Filesystems",
          id: "filesystems",
          cell: ({ row: { original: row } }) => <RowFilesystems row={row} />,
        },
        {
          header: "Environments",
          id: "environments",
          cell: ({ row: { original: row } }) => <RowEnvironments row={row} />,
        },
        kms && {
          header: "Encryption Keys",
          id: "encryption_keys",
          cell: ({ row: { original: row } }) => <RowEncryptionKeys row={row} />,
        },
      ]}
    />
  );
}

/** The filesystems a row grants, and the access to them. A path
 * entry (`"<id>/<path>"`, `"<id>/<path>/*"`, named
 * `<filesystem>/<path>`) links to the filesystem it is inside. */
function RowFilesystems({ row }: { row: AccessRow }) {
  if (row.kind === "Implied") {
    const { filesystem, name } = row.group;
    return filesystem ? (
      <Group>
        <ResourceLink type="Filesystem" id={filesystem} resource={{ name }} />
        <AccessBadge write={false} />
      </Group>
    ) : (
      <Text c="dimmed">None</Text>
    );
  }
  const { policy } = row;
  return (
    <Group>
      {isScopeAll(policy.filesystems) ? (
        <Text>All filesystems</Text>
      ) : policy.filesystems.length ? (
        policy.filesystems.map((entry, i) =>
          pathEntry(entry) ? (
            <PathEntryLink
              key={entry}
              entry={entry}
              name={policy.filesystem_names[i]}
            />
          ) : (
            <ResourceLink
              key={entry}
              type="Filesystem"
              id={entry}
              resource={{ name: policy.filesystem_names[i] }}
            />
          ),
        )
      ) : (
        <Text c="dimmed">None</Text>
      )}
      {policy.filesystems.length > 0 && (
        <PolicyAccessBadge policy={policy} area="file" />
      )}
    </Group>
  );
}

/** The environments a row grants, and the access to them. */
function RowEnvironments({ row }: { row: AccessRow }) {
  if (row.kind === "Implied") {
    const { environment, name } = row.group;
    return environment ? (
      <Group>
        {/* The environment whose path is the group's name. */}
        <EnvironmentLink id={environment} path={name} />
        <AccessBadge write={false} />
      </Group>
    ) : (
      <Text c="dimmed">None</Text>
    );
  }
  const { policy } = row;
  return (
    <Group>
      {isScopeAll(policy.environments) ? (
        <Text>All environments</Text>
      ) : policy.environments.length ? (
        <Group gap={4}>
          {policy.environments.map((entry, i) => {
            // A subtree entry (`"<id>/*"`, named `<path>/*`) links
            // to the environment it is anchored at.
            const anchor = subtreeAnchor(entry);
            const name = policy.environment_names[i];
            return (
              <EnvironmentLink
                key={entry}
                id={anchor ?? entry}
                path={anchor === undefined ? name : name && subtreeAnchor(name)}
                subtree={anchor !== undefined}
              />
            );
          })}
        </Group>
      ) : (
        <Text c="dimmed">None</Text>
      )}
      {policy.environments.length > 0 && (
        <PolicyAccessBadge policy={policy} area="secret" />
      )}
    </Group>
  );
}

/**
 * The encryption keys a policy row grants the use of through the
 * WrapKey / UnwrapKey api, each while it holds the kms flag: a key
 * without the flag is marked, since the api refuses it until an
 * admin flags it. A group's name grants no key.
 */
function RowEncryptionKeys({ row }: { row: AccessRow }) {
  if (row.kind === "Implied") {
    return <Text c="dimmed">None</Text>;
  }
  const { policy } = row;
  return (
    <Group>
      {isScopeAll(policy.encryption_keys) ? (
        <Text>All encryption keys</Text>
      ) : policy.encryption_keys.length ? (
        policy.encryption_keys.map((id) => <KeyLink key={id} id={id} />)
      ) : (
        <Text c="dimmed">None</Text>
      )}
      {policy.encryption_keys.length > 0 &&
        (policy.effective_capabilities.includes(
          Types.Capability.EncryptionKeyWrap,
        ) ? (
          <KmsBadge />
        ) : (
          <NoAccessBadge />
        ))}
    </Group>
  );
}

/**
 * A granted key's link, fetched as the key links of the list pages
 * are (its state colors the icon), marked while the key lacks the
 * kms flag. The read is the link's own, shared through the query
 * cache: one request per key.
 */
function KeyLink({ id }: { id: string }) {
  const key = useRead("GetEncryptionKey", { id }).data;
  return (
    <Group gap="xs" wrap="nowrap">
      <ResourceLink type="EncryptionKey" id={id} />
      {key && !key.kms && (
        <Text c="dimmed" fz="xs">
          No KMS flag
        </Text>
      )}
    </Group>
  );
}

/** The access a key grant gives: the WrapKey / UnwrapKey api. */
function KmsBadge() {
  return (
    <Badge variant="outline" color="gray" size="xs" w="fit-content">
      Wrap / Unwrap
    </Badge>
  );
}

/**
 * The access a policy's capabilities give over an area of its scope
 * (`secret` over its environments, `file` over its filesystems),
 * the capabilities on hover. Write does not imply read, so a policy
 * can write without reading.
 */
function PolicyAccessBadge({
  policy,
  area,
}: {
  policy: Types.PolicyRecord;
  area: string;
}) {
  const capabilities = policy.effective_capabilities.filter(
    (capability) => areaOf(capability) === area,
  );
  const level = accessLevel(capabilities, area);
  if (!level) return <NoAccessBadge />;
  return (
    <Tooltip label={capabilities.join(", ")} multiline maw={300}>
      <Badge
        variant="outline"
        color={level === "Read" || level === "List" ? "gray" : "orange"}
        size="xs"
        w="fit-content"
      >
        {level === "Read"
          ? "Read only"
          : level === "List"
            ? "List only"
            : level}
      </Badge>
    </Tooltip>
  );
}

/** A scope the policy's capabilities give nothing over. */
function NoAccessBadge() {
  return (
    <Badge variant="outline" color="gray" size="xs" w="fit-content">
      No capabilities
    </Badge>
  );
}

export function AccessBadge({ write }: { write: boolean }) {
  return (
    <Badge
      variant="outline"
      color={write ? "orange" : "gray"}
      size="xs"
      w="fit-content"
    >
      {write ? "Read / Write" : "Read only"}
    </Badge>
  );
}
