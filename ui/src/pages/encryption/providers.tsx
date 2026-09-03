import { TablePagination } from "@/components/pagination";
import { keepPreviousData } from "@tanstack/react-query";
import { DataTable, SearchInput, SortableHeader } from "mogh_ui";
import CreateKeyProvider from "@/create/key-provider";
import {
  useInvalidate,
  useRead,
  useSetTitle,
  useUser,
  useWrite,
} from "@/lib/hooks";
import { createdAtColumn, useListPage } from "@/lib/list";
import { Types } from "cicada_client";
import { Badge, Group, List, Text } from "@mantine/core";
import ResourceLink from "@/components/resource-link";
import { useMemo } from "react";
import { notifications } from "@mantine/notifications";
import ConfirmDelete from "@/components/confirm-delete";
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
  const byId = useMemo(
    () => data && Object.fromEntries(data.map((p) => [p.id, p.name])),
    [data],
  );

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
    <>
      <Group>
        {isAdmin && <CreateKeyProvider />}
        {isAdmin && (
          <ConfirmDelete
            name=""
            entityType={"Key Provider" + (selectedIds.length === 1 ? "" : "s")}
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
            note="The providers move to the Archive, where they can be restored or permanently deleted. A provider with encryption keys on it cannot be deleted."
          />
        )}
        <SearchInput value={search} onSearch={setSearch} />

        <TablePagination page={page} setPage={setPage} count={data?.length} />
      </Group>
      {Table}
    </>
  );
};

export default KeyProvidersPage;
