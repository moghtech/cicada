import { ListToolbar, useEntityList } from "@/components/entity-list";
import ResourceLink from "@/components/resource-link";
import { DataTable, SortableHeader, StatusBadge, Page } from "mogh_ui";
import { useSetTitle } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { timestampColumns } from "@/lib/list";
import { Group, Pill } from "@mantine/core";
import { Types } from "cicada_client";
import { useMemo } from "react";
import CreatePolicy from "@/create/policy";

export default function PoliciesPage() {
  useSetTitle("Policies");

  const list = useEntityList({
    list: "ListPolicies",
    tableKey: "policies-table-v2",
    sortKeys: Object.values(Types.PolicySortBy),
    batchDelete: "BatchDeletePolicies",
    noun: { singular: "Policy", plural: "Policies" },
    archives: false,
    invalidate: ["ListGroups"],
  });
  const { table } = list;
  // Memoized on the (debounced) query result: search keystrokes
  // re-render the page, but the table only re-renders when its
  // rows or selection change.
  const Table = useMemo(
    () => (
      <DataTable
        {...table}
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
            cell: ({ row }) => <NamePills names={row.original.groups} />,
          },
          {
            header: "Environments",
            accessorKey: "environments",
            cell: ({ row }) => (
              <NamePills
                names={row.original.environment_names}
                all={
                  row.original.all_environments ? "All environments" : undefined
                }
              />
            ),
          },
          {
            // No server sort key: a sortable header would show an
            // order the listing doesn't have.
            header: "All Environments",
            accessorKey: "all_environments",
            enableSorting: false,
            cell: ({ row }) => (
              <EnabledBadge enabled={row.original.all_environments} />
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader
                column={column}
                title="Secret Write"
                sortDescFirst
              />
            ),
            id: Types.PolicySortBy.SecretWrite,
            accessorKey: "secret_write",
            sortDescFirst: true,
            cell: ({ row }) => (
              <EnabledBadge enabled={row.original.secret_write} />
            ),
          },
          {
            header: "Filesystems",
            accessorKey: "filesystems",
            cell: ({ row }) => (
              <NamePills
                names={row.original.filesystem_names}
                all={
                  row.original.all_filesystems ? "All filesystems" : undefined
                }
              />
            ),
          },
          {
            // No server sort key: a sortable header would show an
            // order the listing doesn't have.
            header: "All Filesystems",
            accessorKey: "all_filesystems",
            enableSorting: false,
            cell: ({ row }) => (
              <EnabledBadge enabled={row.original.all_filesystems} />
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader
                column={column}
                title="Filesystem Write"
                sortDescFirst
              />
            ),
            id: Types.PolicySortBy.FilesystemWrite,
            accessorKey: "filesystem_write",
            sortDescFirst: true,
            cell: ({ row }) => (
              <EnabledBadge enabled={row.original.filesystem_write} />
            ),
          },
          {
            header: "Encryption Keys",
            accessorKey: "encryption_keys",
            cell: ({ row }) => (
              <NamePills
                names={row.original.encryption_key_names}
                all={
                  row.original.all_encryption_keys
                    ? "All encryption keys"
                    : undefined
                }
              />
            ),
          },
          {
            // No server sort key: a sortable header would show an
            // order the listing doesn't have.
            header: "All Encryption Keys",
            accessorKey: "all_encryption_keys",
            enableSorting: false,
            cell: ({ row }) => (
              <EnabledBadge enabled={row.original.all_encryption_keys} />
            ),
          },
          ...timestampColumns<Types.PolicyRecord>(Types.PolicySortBy),
        ]}
      />
    ),
    [table],
  );
  return (
    <Page title="Policies" icon={ICONS.Policy}>
      <ListToolbar
        list={list}
        create={<CreatePolicy />}
        deleteNote="The groups lose the access the policies granted. This cannot be undone."
      />
      {Table}
    </Page>
  );
}

/**
 * The read only grant list of a policy row. Names come resolved
 * on the record, so no per-row lookup is needed. When the `all_*`
 * toggle is on the list is ignored by the server, so it is shown
 * struck through under the "All ..." pill.
 */
function NamePills({ names, all }: { names: string[]; all?: string }) {
  return (
    <Group gap="xs" wrap="nowrap">
      {all && <Pill>{all}</Pill>}
      {names.map((name) => (
        <Pill
          key={name}
          td={all ? "line-through" : undefined}
          c={all ? "dimmed" : undefined}
        >
          {name}
        </Pill>
      ))}
    </Group>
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
