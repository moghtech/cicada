import { TablePagination } from "@/components/pagination";
import { keepPreviousData } from "@tanstack/react-query";
import { DataTable, SearchInput, SortableHeader, Page } from "mogh_ui";
import CreateKeyProvider from "@/create/key-provider";
import {
  useInvalidate,
  useRead,
  useSetTitle,
  useUser,
  useWrite,
} from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { createdAtColumn, useListPage } from "@/lib/list";
import { Types } from "cicada_client";
import { Badge, Group, Text } from "@mantine/core";
import ResourceLink from "@/components/resource-link";
import { useMemo } from "react";
import { notifications } from "@mantine/notifications";
import BatchDelete from "@/components/batch-delete";
import { kindLabel } from "@/kinds/key-provider";

const KeyProvidersPage = () => {
  useSetTitle("Key Providers");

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
    tableKey: "key-providers-table-v2",
    sortKeys: Object.values(Types.KeyProviderSortBy),
  });
  const { data } = useRead("ListKeyProviders", params, {
    placeholderData: keepPreviousData,
  });
  const { mutateAsync: batchDelete } = useWrite("BatchDeleteKeyProviders", {
    onSuccess: (deleted) => {
      notifications.show({
        message: `Deleted ${deleted.length} key provider${deleted.length === 1 ? "" : "s"}.`,
        color: "green",
      });
      inv(["ListKeyProviders"]);
      setSelected({});
    },
  });

  // Memoized on the (debounced) query result: search keystrokes
  // re-render the page, but the table only re-renders when its
  // rows or selection change.
  const Table = useMemo(
    () => (
      <DataTable
        tableKey="key-providers-table-v2"
        data={data ?? []}
        {...tableSortProps}
        selectOptions={selectOptions}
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
    [data, selectOptions, tableSortProps],
  );

  return (
    <Page title="Key Providers" icon={ICONS.KeyProvider}>
      <Group>
        {isAdmin && <CreateKeyProvider />}
        {isAdmin && (
          <BatchDelete
            entity="Key Provider"
            items={data}
            selectedIds={selectedIds}
            onDelete={(ids) => batchDelete({ ids })}
            note="The providers move to the Archive, where they can be restored or permanently deleted. A provider with encryption keys on it cannot be deleted."
          />
        )}
        <SearchInput value={search} onSearch={setSearch} />

        <TablePagination page={page} setPage={setPage} count={data?.length} />
      </Group>
      {Table}
    </Page>
  );
};

export default KeyProvidersPage;
