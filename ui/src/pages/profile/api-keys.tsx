import { TablePagination } from "@/components/pagination";
import { keepPreviousData } from "@tanstack/react-query";
import { DataTable, EnableSwitch, SearchInput, SortableHeader } from "mogh_ui";
import { useInvalidate, useRead, useWrite } from "@/lib/hooks";
import { timestampColumns, useListPage } from "@/lib/list";
import { Types } from "cicada_client";
import { useMemo } from "react";
import { notifications } from "@mantine/notifications";
import { Group, Stack } from "@mantine/core";
import CreateApiKey from "@/create/api-key";
import BatchDelete from "@/components/batch-delete";
import ExpiresIn from "@/components/expires-in";
import { CidrWhitelistCell } from "@/components/cidr-whitelist-input";

/** The profile page's api keys list: the current user's keys. */
export default function ApiKeyTable({ noBorder }: { noBorder?: boolean }) {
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
    tableKey: "api-key-table-v2",
    sortKeys: Object.values(Types.ApiKeySortBy),
  });
  const { data } = useRead("ListApiKeys", params, {
    placeholderData: keepPreviousData,
  });

  const { mutate: update } = useWrite("UpdateApiKey", {
    onSuccess: () => {
      inv(["ListApiKeys"]);
    },
  });

  const { mutateAsync: batchDelete } = useWrite("BatchDeleteApiKeys", {
    onSuccess: (deleted) => {
      notifications.show({
        message: `Deleted ${deleted.length} api key${deleted.length === 1 ? "" : "s"}.`,
        color: "green",
      });
      inv(["ListApiKeys"]);
      setSelected({});
    },
  });

  // Memoized on the (debounced) query result: search keystrokes
  // re-render the page, but the table only re-renders when its
  // rows or selection change.
  const Table = useMemo(
    () => (
      <DataTable
        noBorder={noBorder}
        tableKey="api-key-table-v2"
        data={data ?? []}
        {...tableSortProps}
        selectOptions={selectOptions}
        columns={[
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Name" />
            ),
            id: Types.ApiKeySortBy.Name,
            accessorKey: "name",
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Key" />
            ),
            id: Types.ApiKeySortBy.Key,
            accessorKey: "key",
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Enabled" sortDescFirst />
            ),
            id: Types.ApiKeySortBy.Enabled,
            accessorKey: "enabled",
            sortDescFirst: true,
            cell: ({ row }) => (
              <EnableSwitch
                checked={row.original.enabled}
                onCheckedChange={(enabled) =>
                  update({ id: row.original.id, enabled })
                }
                redDisabled={false}
              />
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Expires In" />
            ),
            id: Types.ApiKeySortBy.ExpiresAt,
            accessorKey: "expires_at",
            cell: ({ row }) => (
              <ExpiresIn expires_at={row.original.expires_at} />
            ),
          },
          {
            header: "Source IPs",
            id: "cidr_whitelist",
            accessorKey: "cidr_whitelist",
            enableSorting: false,
            cell: ({ row }) => (
              <CidrWhitelistCell
                value={row.original.cidr_whitelist ?? []}
                onSave={(cidr_whitelist) =>
                  update({ id: row.original.id, cidr_whitelist })
                }
              />
            ),
          },
          ...timestampColumns<Types.ApiKeyRecord>(Types.ApiKeySortBy),
        ]}
      />
    ),
    [data, selectOptions, tableSortProps, update],
  );

  return (
    <Stack>
      <Group>
        <CreateApiKey />
        <BatchDelete
          entity="Api Key"
          items={data}
          selectedIds={selectedIds}
          onDelete={(ids) => batchDelete({ ids })}
        />

        <SearchInput value={search} onSearch={setSearch} />

        <TablePagination page={page} setPage={setPage} count={data?.length} />
      </Group>
      {Table}
    </Stack>
  );
}
