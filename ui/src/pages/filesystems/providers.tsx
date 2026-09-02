import { TablePagination } from "@/components/pagination";
import { keepPreviousData } from "@tanstack/react-query";
import { DataTable, SearchInput, SortableHeader } from "mogh_ui";
import CreateFilesystemProvider from "@/create/filesystem-provider";
import {
  useInvalidate,
  useListParams,
  useRead,
  useSetTitle,
  useUser,
  useWrite,
} from "@/lib/hooks";
import { Group, List, Text } from "@mantine/core";
import { Types } from "cicada_client";
import ResourceLink from "@/components/resource-link";
import { useMemo, useState } from "react";
import { RowSelectionState } from "@tanstack/react-table";
import { notifications } from "@mantine/notifications";
import ConfirmDelete from "@/components/confirm-delete";

const FilesystemProvidersPage = () => {
  useSetTitle("File Providers");

  const inv = useInvalidate();
  const isAdmin = useUser().data?.admin ?? false;

  const { search, setSearch, page, setPage, params, tableSortProps } =
    useListParams({
      sortKeys: Object.values(Types.FilesystemProviderSortBy),
    });
  const { data } = useRead("ListFilesystemProviders", params, {
    placeholderData: keepPreviousData,
  });
  const byId = useMemo(
    () => data && Object.fromEntries(data.map((p) => [p.id, p.name])),
    [data],
  );

  const [selected, setSelected] = useState<RowSelectionState>({});
  const selectedIds = useMemo(() => Object.keys(selected), [selected]);

  const { mutateAsync: batchDelete } = useWrite(
    "BatchDeleteFilesystemProviders",
    {
      onSuccess: (deleted) => {
        notifications.show({
          message: `Deleted ${deleted.length} filesystem provider${deleted.length === 1 ? "" : "s"}.`,
          color: "green",
        });
        inv(["ListFilesystemProviders"], ["ListFilesystems"], ["GetFilesystem"]);
        setSelected({});
      },
    },
  );

  // Memoized on the (debounced) query result: search keystrokes
  // re-render the page, but the table only re-renders when its
  // rows or selection change.
  const Table = useMemo(
    () => (
      <DataTable
        tableKey="filesystem-providers-table-v2"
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
            id: Types.FilesystemProviderSortBy.Name,
            accessorKey: "name",
            cell: ({ row }) => (
              <ResourceLink
                type="FilesystemProvider"
                id={row.original.id}
                resource={row.original}
              />
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Endpoint" />
            ),
            id: Types.FilesystemProviderSortBy.Endpoint,
            accessorKey: "endpoint",
            cell: ({ row }) => (
              <Text size="sm" className="text-ellipsis" maw={340}>
                {row.original.endpoint}
              </Text>
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Created At" />
            ),
            id: Types.FilesystemProviderSortBy.CreatedAt,
            accessorKey: "created_at",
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
            id: Types.FilesystemProviderSortBy.UpdatedAt,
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
    <>
      <Group>
        {isAdmin && <CreateFilesystemProvider />}
        {isAdmin && (
          <ConfirmDelete
            name=""
            entityType={
              "Filesystem Provider" + (selectedIds.length === 1 ? "" : "s")
            }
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
            note="The providers move to the Archive, where they can be restored or permanently deleted. Syncing stops, but the sourced filesystems stay locked until the provider is permanently deleted."
          />
        )}
        <SearchInput value={search} onSearch={setSearch} />

        <TablePagination page={page} setPage={setPage} count={data?.length} />
      </Group>
      {Table}
    </>
  );
};

export default FilesystemProvidersPage;
