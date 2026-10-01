import { TablePagination } from "@/components/pagination";
import { keepPreviousData } from "@tanstack/react-query";
import BatchDelete from "@/components/batch-delete";
import ResourceLink from "@/components/resource-link";
import {
  DataTable,
  SearchInput,
  SortableHeader,
  StatusBadge,
  Page,
} from "mogh_ui";
import { useInvalidate, useRead, useSetTitle, useWrite } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { timestampColumns, useListPage } from "@/lib/list";
import { Group, Pill } from "@mantine/core";
import { Types } from "cicada_client";
import { notifications } from "@mantine/notifications";
import { useMemo } from "react";
import CreatePolicy from "@/create/policy";

export default function PoliciesPage() {
  useSetTitle("Policies");

  const inv = useInvalidate();
  const {
    search,
    setSearch,
    page,
    setPage,
    params,
    tableSortProps,
    setSelected,
    selectedIds,
    selectOptions,
  } = useListPage({
    tableKey: "policies-table-v2",
    sortKeys: Object.values(Types.PolicySortBy),
  });
  const { data } = useRead("ListPolicies", params, {
    placeholderData: keepPreviousData,
  });
  const { mutateAsync: batchDelete } = useWrite("BatchDeletePolicies", {
    onSuccess: (deleted) => {
      notifications.show({
        message: `Deleted ${deleted.length} ${deleted.length === 1 ? "policy" : "policies"}.`,
        color: "green",
      });
      inv(["ListPolicies"], ["ListGroups"]);
      setSelected({});
    },
  });
  // Memoized on the (debounced) query result: search keystrokes
  // re-render the page, but the table only re-renders when its
  // rows or selection change.
  const Table = useMemo(
    () => (
      <DataTable
        tableKey="policies-table-v2"
        data={data ?? []}
        {...tableSortProps}
        selectOptions={selectOptions}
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
            header: ({ column }) => (
              <SortableHeader
                column={column}
                title="All Environments"
                sortDescFirst
              />
            ),
            accessorKey: "all_environments",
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
            header: ({ column }) => (
              <SortableHeader
                column={column}
                title="All Filesystems"
                sortDescFirst
              />
            ),
            accessorKey: "all_filesystems",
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
          ...timestampColumns<Types.PolicyRecord>(Types.PolicySortBy),
        ]}
      />
    ),
    [data, selectOptions, tableSortProps],
  );
  return (
    <Page title="Policies" icon={ICONS.Policy}>
      <Group>
        <CreatePolicy />
        <BatchDelete
          entity="Policy"
          plural="Policies"
          items={data}
          selectedIds={selectedIds}
          onDelete={(ids) => batchDelete({ ids })}
        />
        <SearchInput value={search} onSearch={setSearch} />

        <TablePagination page={page} setPage={setPage} count={data?.length} />
      </Group>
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
