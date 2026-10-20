import { ListToolbar, useEntityList } from "@/components/entity-list";
import { DataTable, SortableHeader, Page } from "mogh_ui";
import CreateKeyProvider from "@/create/key-provider";
import { useSetTitle, useUser } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { createdAtColumn } from "@/lib/list";
import { Types } from "cicada_client";
import { Badge, Text } from "@mantine/core";
import ResourceLink from "@/components/resource-link";
import { useMemo } from "react";
import { kindLabel } from "@/kinds/key-provider";

const KeyProvidersPage = () => {
  useSetTitle("Key Providers");

  const isAdmin = useUser().data?.admin ?? false;

  const list = useEntityList({
    list: "ListKeyProviders",
    tableKey: "key-providers-table-v2",
    sortKeys: Object.values(Types.KeyProviderSortBy),
    batchDelete: "BatchDeleteKeyProviders",
    noun: { singular: "Key Provider" },
    archives: true,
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
            id: Types.KeyProviderSortBy.Name,
            accessorKey: "name",
            cell: ({ row }) => (
              <ResourceLink
                type="KeyProvider"
                id={row.original.id}
                resource={row.original}
              />
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Kind" />
            ),
            id: Types.KeyProviderSortBy.Kind,
            accessorKey: "kind",
            cell: ({ row }) => kindLabel(row.original.kind),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Endpoint" />
            ),
            id: Types.KeyProviderSortBy.Endpoint,
            accessorKey: "endpoint",
            cell: ({ row }) => (
              <Text size="sm" className="text-ellipsis" maw={340}>
                {row.original.endpoint}
              </Text>
            ),
          },
          {
            header: "Credential",
            accessorKey: "credential_set",
            cell: ({ row }) =>
              row.original.credential_set ? (
                <Badge variant="light">Encrypted on database</Badge>
              ) : row.original.jwt_path ? (
                <Badge variant="light" color="teal">
                  Workload identity
                </Badge>
              ) : (
                <Badge variant="light" color="gray">
                  Files on Core host
                </Badge>
              ),
          },
          createdAtColumn<Types.KeyProviderRecord>(
            Types.KeyProviderSortBy.CreatedAt,
            { sortDescFirst: false },
          ),
        ]}
      />
    ),
    [table],
  );

  return (
    <Page title="Key Providers" icon={ICONS.KeyProvider}>
      <ListToolbar
        list={list}
        create={isAdmin && <CreateKeyProvider />}
        canDelete={isAdmin}
        deleteNote="A provider with encryption keys on it cannot be deleted."
      />
      {Table}
    </Page>
  );
};

export default KeyProvidersPage;
