import { TablePagination } from "@/components/pagination";
import { keepPreviousData } from "@tanstack/react-query";
import { DataTable, SearchInput, SortableHeader, Page } from "mogh_ui";
import CreateFilesystemProvider from "@/create/filesystem-provider";
import {
  useInvalidate,
  useRead,
  useSetTitle,
  useUser,
  useWrite,
} from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { timestampColumns, useListPage } from "@/lib/list";
import { Group, Text } from "@mantine/core";
import { Types } from "cicada_client";
import ResourceLink from "@/components/resource-link";
import { useMemo } from "react";
import { notifications } from "@mantine/notifications";
import BatchDelete from "@/components/batch-delete";
import { kindLabel } from "@/kinds/filesystem-provider";

const FilesystemProvidersPage = () => {
  useSetTitle("File Providers");

  const inv = useInvalidate();
  const isAdmin = useUser().data?.admin ?? false;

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
    tableKey: "filesystem-providers-table-v2",
    sortKeys: Object.values(Types.FilesystemProviderSortBy),
  });
  const { data } = useRead("ListFilesystemProviders", params, {
    placeholderData: keepPreviousData,
  });
  const { mutateAsync: batchDelete } = useWrite(
    "BatchDeleteFilesystemProviders",
    {
      onSuccess: (deleted) => {
        notifications.show({
          message: `Deleted ${deleted.length} filesystem provider${deleted.length === 1 ? "" : "s"}.`,
          color: "green",
        });
        inv(
          ["ListFilesystemProviders"],
          ["ListFilesystems"],
          ["GetFilesystem"],
        );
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
        selectOptions={selectOptions}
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
              <SortableHeader column={column} title="Kind" />
            ),
            id: Types.FilesystemProviderSortBy.Kind,
            accessorKey: "kind",
            cell: ({ row }) => kindLabel(row.original.kind),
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
          ...timestampColumns<Types.FilesystemProviderRecord>(
            Types.FilesystemProviderSortBy,
            { createdDescFirst: false },
          ),
        ]}
      />
    ),
    [data, selectOptions, tableSortProps],
  );

  return (
    <Page title="File Providers" icon={ICONS.FilesystemProvider}>
      <Group>
        {isAdmin && <CreateFilesystemProvider />}
        {isAdmin && (
          <BatchDelete
            entity="Filesystem Provider"
            items={data}
            selectedIds={selectedIds}
            onDelete={(ids) => batchDelete({ ids })}
            note="The providers move to the Archive, where they can be restored or permanently deleted. Syncing stops, but the sourced filesystems stay locked until the provider is permanently deleted."
          />
        )}
        <SearchInput value={search} onSearch={setSearch} />

        <TablePagination page={page} setPage={setPage} count={data?.length} />
      </Group>
      {Table}
    </Page>
  );
};

export default FilesystemProvidersPage;
