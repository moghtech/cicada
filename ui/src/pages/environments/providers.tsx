import { ListToolbar, useEntityList } from "@/components/entity-list";
import { kindLabel } from "@/kinds/secret-provider";
import { DataTable, SortableHeader, Page } from "mogh_ui";
import CreateSecretProvider from "@/create/secret-provider";
import { useSetTitle, useUser } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { createdAtColumn } from "@/lib/list";
import { Text } from "@mantine/core";
import { Types } from "cicada_client";
import ResourceLink from "@/components/resource-link";
import { useMemo } from "react";

const SecretProvidersPage = () => {
  useSetTitle("Secret Providers");

  const isAdmin = useUser().data?.admin ?? false;

  const list = useEntityList({
    list: "ListSecretProviders",
    tableKey: "secret-providers-table-v2",
    sortKeys: Object.values(Types.SecretProviderSortBy),
    batchDelete: "BatchDeleteSecretProviders",
    noun: { singular: "Secret Provider" },
    archives: true,
    invalidate: ["ListSecretMappings", "ListEnvironments"],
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
            id: Types.SecretProviderSortBy.Name,
            accessorKey: "name",
            cell: ({ row }) => (
              <ResourceLink
                type="SecretProvider"
                id={row.original.id}
                resource={row.original}
              />
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Kind" />
            ),
            id: Types.SecretProviderSortBy.Kind,
            accessorKey: "kind",
            cell: ({ row }) => kindLabel(row.original.kind),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Endpoint" />
            ),
            id: Types.SecretProviderSortBy.Endpoint,
            accessorKey: "endpoint",
            cell: ({ row }) => (
              <Text size="sm" className="text-ellipsis" maw={340}>
                {row.original.endpoint}
              </Text>
            ),
          },
          createdAtColumn<Types.SecretProviderRecord>(
            Types.SecretProviderSortBy.CreatedAt,
            { sortDescFirst: false },
          ),
        ]}
      />
    ),
    [table],
  );

  return (
    <Page title="Secret Providers" icon={ICONS.SecretProvider}>
      <ListToolbar
        list={list}
        create={isAdmin && <CreateSecretProvider />}
        canDelete={isAdmin}
        deleteNote="Their mappings stop resolving but stay configured until the provider is permanently deleted."
      />
      {Table}
    </Page>
  );
};

export default SecretProvidersPage;
