import { ListToolbar, useEntityList } from "@/components/entity-list";
import { DataTable, SortableHeader, Page } from "mogh_ui";
import CreateFilesystemProvider from "@/create/filesystem-provider";
import { useSetTitle, useUser } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { timestampColumns } from "@/lib/list";
import { Text } from "@mantine/core";
import { Types } from "cicada_client";
import ResourceLink from "@/components/resource-link";
import { useMemo } from "react";
import { kindLabel } from "@/kinds/filesystem-provider";

const FilesystemProvidersPage = () => {
  useSetTitle("File Providers");

  const isAdmin = useUser().data?.admin ?? false;

  const list = useEntityList({
    list: "ListFilesystemProviders",
    tableKey: "filesystem-providers-table-v2",
    sortKeys: Object.values(Types.FilesystemProviderSortBy),
    batchDelete: "BatchDeleteFilesystemProviders",
    noun: { singular: "Filesystem Provider" },
    archives: true,
    invalidate: ["ListFilesystems", "GetFilesystem"],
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
    [table],
  );

  return (
    <Page title="File Providers" icon={ICONS.FilesystemProvider}>
      <ListToolbar
        list={list}
        create={isAdmin && <CreateFilesystemProvider />}
        canDelete={isAdmin}
        deleteNote="Syncing stops, but the sourced filesystems stay locked until the provider is permanently deleted."
      />
      {Table}
    </Page>
  );
};

export default FilesystemProvidersPage;
