import { TablePagination } from "./pagination";
import { keepPreviousData } from "@tanstack/react-query";
import { DataTable, EnableSwitch, SearchInput, SortableHeader } from "mogh_ui";
import {
  useInvalidate,
  useListParams,
  useRead,
  useWrite,
} from "@/lib/hooks";
import { Types } from "cicada_client";
import { useMemo, useState } from "react";
import { RowSelectionState } from "@tanstack/react-table";
import { notifications } from "@mantine/notifications";
import { Group, List, Stack, Text } from "@mantine/core";
import CreateApiKey from "@/create/api-key";
import ConfirmDelete from "./confirm-delete";
import ExpiresIn from "./expires-in";

export interface ApiKeyTableProps {}

export default function ApiKeyTable({}: ApiKeyTableProps) {
  const inv = useInvalidate();

  const { search, setSearch, page, setPage, params, tableSortProps } =
    useListParams({
      sortKeys: Object.values(Types.ApiKeySortBy),
    });
  const { data } = useRead("ListApiKeys", params, {
    placeholderData: keepPreviousData,
  });

  const byId = useMemo(
    () => data && Object.fromEntries(data.map((ok) => [ok.id, ok.name])),
    [data],
  );
  const [selected, setSelected] = useState<RowSelectionState>({});
  // Drop ids whose keys are gone from the listing (paged or
  // searched away). The confirm modal's info list renders them by
  // byId lookup.
  const selectedIds = useMemo(
    () => Object.keys(selected).filter((id) => byId?.[id]),
    [selected, byId],
  );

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
        tableKey="api-key-table-v2"
        data={data ?? []}
        {...tableSortProps}
        selectOptions={{
          selectKey: (row) => row.id,
          state: [selected, setSelected],
        }}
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
            header: ({ column }) => (
              <SortableHeader
                column={column}
                title="Created At"
                sortDescFirst
              />
            ),
            id: Types.ApiKeySortBy.CreatedAt,
            accessorKey: "created_at",
            sortDescFirst: true,
            cell: ({ row }) =>
              new Date(row.original.created_at).toLocaleString(),
          },
          {
            header: ({ column }) => (
              <SortableHeader
                column={column}
                title="Updated At"
                sortDescFirst
              />
            ),
            id: Types.ApiKeySortBy.UpdatedAt,
            accessorKey: "updated_at",
            sortDescFirst: true,
            cell: ({ row }) =>
              new Date(row.original.updated_at).toLocaleString(),
          },
        ]}
      />
    ),
    [data, selected, tableSortProps],
  );

  return (
    <Stack>
      <Group>
        <CreateApiKey />
        <ConfirmDelete
          name=""
          entityType={selectedIds.length === 1 ? "Api Key" : "Api Keys"}
          onConfirm={async () => {
            if (selectedIds.length) {
              await batchDelete({ ids: selectedIds });
            }
          }}
          disabled={!selectedIds.length}
          info={
            <>
              <Text fw="bold" fz="lg">
                To Delete:
              </Text>
              <List>
                {selectedIds.map((id) => (
                  <List.Item key={id}>{byId?.[id]}</List.Item>
                ))}
              </List>
            </>
          }
        />

        <SearchInput value={search} onSearch={setSearch} />

        <TablePagination page={page} setPage={setPage} count={data?.length} />
      </Group>
      {Table}
    </Stack>
  );
}
