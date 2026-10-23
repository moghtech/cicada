import { ListToolbar, useEntityList } from "@/components/entity-list";
import ResourceLink from "@/components/resource-link";
import { DataTable, SortableHeader, StatusBadge, Page } from "mogh_ui";
import { useSetTitle } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { timestampColumns } from "@/lib/list";
import { Badge, Group, Pill, Tooltip } from "@mantine/core";
import { Types } from "cicada_client";
import { useMemo } from "react";
import CreatePolicy from "@/create/policy";
import {
  isScopeAll,
  type ScopeField,
  scopeEntryHint,
} from "@/lib/capabilities";
import { holds, reachesPolicy, useMyAccess } from "@/lib/access";

export default function PoliciesPage() {
  useSetTitle("Policies");
  // `policy:delete` reaches the policies whose groups all fall
  // within its managed groups (an admin's: every policy).
  const access = useMyAccess();
  const canCreate = holds(access, "policy:create");
  const canDelete = holds(access, "policy:delete");

  const list = useEntityList({
    list: "ListPolicies",
    tableKey: "policies-table-v3",
    sortKeys: Object.values(Types.PolicySortBy),
    batchDelete: "BatchDeletePolicies",
    noun: { singular: "Policy", plural: "Policies" },
    archives: false,
    // The roles list the policies granting them.
    invalidate: ["ListGroups", "ListRoles", "GetRole"],
  });
  const { table } = list;
  // Memoized on the (debounced) query result: search keystrokes
  // re-render the page, but the table only re-renders when its
  // rows or selection change.
  const Table = useMemo(
    () => (
      <DataTable
        {...table}
        selectOptions={{
          ...table.selectOptions,
          // The selection serves the batch delete: the policies the
          // client may delete.
          canSelectRow: (row) =>
            reachesPolicy(access, "policy:delete", row.original),
        }}
        columns={[
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Name" />
            ),
            id: Types.PolicySortBy.Name,
            accessorKey: "name",
            cell: ({ row }) => (
              <ResourceLink
                type="Policy"
                id={row.original.id}
                resource={row.original}
              />
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Enabled" sortDescFirst />
            ),
            id: Types.PolicySortBy.Enabled,
            accessorKey: "enabled",
            sortDescFirst: true,
            cell: ({ row }) => <EnabledBadge enabled={row.original.enabled} />,
          },
          {
            header: "Groups",
            accessorKey: "groups",
            cell: ({ row }) => (
              <NamePills names={row.original.groups} all="All users" />
            ),
          },
          {
            header: "Roles",
            accessorKey: "roles",
            cell: ({ row }) => <NamePills names={row.original.role_names} />,
          },
          {
            // No server sort key: a sortable header would show an
            // order the listing doesn't have.
            header: "Capabilities",
            accessorKey: "effective_capabilities",
            enableSorting: false,
            cell: ({ row }) => <CapabilityCount policy={row.original} />,
          },
          {
            header: "Environments",
            accessorKey: "environments",
            cell: ({ row }) => (
              <NamePills
                names={row.original.environment_names}
                entries={{
                  field: "environments",
                  entries: row.original.environments,
                }}
                all="All environments"
              />
            ),
          },
          {
            header: "Filesystems",
            accessorKey: "filesystems",
            cell: ({ row }) => (
              <NamePills
                names={row.original.filesystem_names}
                entries={{
                  field: "filesystems",
                  entries: row.original.filesystems,
                }}
                all="All filesystems"
              />
            ),
          },
          {
            header: "Encryption Keys",
            accessorKey: "encryption_keys",
            cell: ({ row }) => (
              <NamePills
                names={row.original.encryption_key_names}
                all="All encryption keys"
              />
            ),
          },
          {
            header: "Providers",
            accessorKey: "providers",
            cell: ({ row }) => (
              <NamePills
                names={row.original.provider_names}
                all="All providers"
              />
            ),
          },
          {
            header: "Managed Groups",
            accessorKey: "managed_groups",
            cell: ({ row }) => (
              <NamePills names={row.original.managed_groups} all="All groups" />
            ),
          },
          ...timestampColumns<Types.PolicyRecord>(Types.PolicySortBy),
        ]}
      />
    ),
    [table, access],
  );
  return (
    <Page title="Policies" icon={ICONS.Policy}>
      <ListToolbar
        list={list}
        create={canCreate && <CreatePolicy />}
        canDelete={canDelete}
        deleteNote="The groups lose the access the policies granted. This cannot be undone."
      />
      {Table}
    </Page>
  );
}

/**
 * The read only list of a policy row: role names, its groups, or a
 * scope's names. Names come resolved on the record, so no per-row lookup is
 * needed. A scope holding `"*"` alone covers everything of its kind:
 * it shows as the `all` pill. A subtree entry of the environments
 * (named `<path>/*`) and a path entry of the filesystems (named
 * `<filesystem>/<path>`, `<filesystem>/<path>/*`) tell what they
 * cover on hover.
 */
function NamePills({
  names,
  entries,
  all,
}: {
  names: string[];
  /** The scope list and the entries `names` name, index aligned:
   * they tell the subtree and path entries apart from the ids (an
   * environment may be named `*`). */
  entries?: { field: ScopeField; entries: string[] };
  all?: string;
}) {
  return (
    <Group gap="xs" wrap="nowrap">
      {all && isScopeAll(names) ? (
        <Pill>{all}</Pill>
      ) : (
        names.map((name, i) => {
          const entry = entries?.entries[i];
          const hint =
            entries && entry !== undefined
              ? scopeEntryHint(entries.field, entry, name)
              : undefined;
          return hint === undefined ? (
            <Pill key={entry ?? name}>{name}</Pill>
          ) : (
            <Tooltip key={entry} label={hint} multiline maw={300}>
              <Pill>{name}</Pill>
            </Tooltip>
          );
        })
      )}
    </Group>
  );
}

/** How many capabilities a policy grants (its effective ones), the
 * names on hover. */
function CapabilityCount({ policy }: { policy: Types.PolicyRecord }) {
  const count = policy.effective_capabilities.length;
  return (
    <Tooltip
      label={policy.effective_capabilities.join(", ")}
      disabled={!count}
      multiline
      maw={400}
    >
      <Badge variant="light" color={count ? "blue" : "gray"} tt="none">
        {count} capabilit{count === 1 ? "y" : "ies"}
      </Badge>
    </Tooltip>
  );
}

/** A policy flag. Editing moved to the policy page, so the table
 * only reads it. */
function EnabledBadge({ enabled }: { enabled: boolean }) {
  return (
    <StatusBadge
      text={enabled ? "Enabled" : "Disabled"}
      intent={enabled ? "Good" : "None"}
    />
  );
}
