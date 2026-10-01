import { TablePagination } from "@/components/pagination";
import { kindLabel } from "@/kinds/secret-provider";
import { keepPreviousData } from "@tanstack/react-query";
import { DataTable, SearchInput, SortableHeader, Page } from "mogh_ui";
import CreateSecretProvider from "@/create/secret-provider";
import {
  useInvalidate,
  useRead,
  useSetTitle,
  useUser,
  useWrite,
} from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { createdAtColumn, useListPage } from "@/lib/list";
import { Group, Text } from "@mantine/core";
import { Types } from "cicada_client";
import ResourceLink from "@/components/resource-link";
import { useMemo } from "react";
import { notifications } from "@mantine/notifications";
import BatchDelete from "@/components/batch-delete";

const SecretProvidersPage = () => {
  useSetTitle("Secret Providers");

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
    tableKey: "secret-providers-table-v2",
    sortKeys: Object.values(Types.SecretProviderSortBy),
  });
  const { data } = useRead("ListSecretProviders", params, {
    placeholderData: keepPreviousData,
  });
  const { mutateAsync: batchDelete } = useWrite("BatchDeleteSecretProviders", {
    onSuccess: (deleted) => {
      notifications.show({
        message: `Deleted ${deleted.length} secret provider${deleted.length === 1 ? "" : "s"}.`,
        color: "green",
      });
      inv(
        ["ListSecretProviders"],
        ["ListSecretMappings"],
        ["ListEnvironments"],
      );
      setSelected({});
    },
  });

  // Memoized on the (debounced) query result: search keystrokes
  // re-render the page, but the table only re-renders when its
  // rows or selection change.
  const Table = useMemo(
    () => (
      <DataTable
        tableKey="secret-providers-table-v2"
        data={data ?? []}
        {...tableSortProps}
        selectOptions={selectOptions}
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
    [data, selectOptions, tableSortProps],
  );

  return (
    <Page title="Secret Providers" icon={ICONS.SecretProvider}>
      <Group>
        {isAdmin && <CreateSecretProvider />}
        {isAdmin && (
          <BatchDelete
            entity="Secret Provider"
            items={data}
            selectedIds={selectedIds}
            onDelete={(ids) => batchDelete({ ids })}
            note="The providers move to the Archive, where they can be restored or permanently deleted. Their mappings stop resolving but stay configured until the provider is permanently deleted."
          />
        )}
        <SearchInput value={search} onSearch={setSearch} />

        <TablePagination page={page} setPage={setPage} count={data?.length} />
      </Group>
      {Table}
    </Page>
  );
};

export default SecretProvidersPage;
