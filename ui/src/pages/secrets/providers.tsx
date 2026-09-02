import { TablePagination } from "@/components/pagination";
import { keepPreviousData } from "@tanstack/react-query";
import { DataTable, SearchInput, SortableHeader } from "mogh_ui";
import CreateSecretProvider from "@/create/secret-provider";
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

const SecretProvidersPage = () => {
  useSetTitle("Providers");

  const inv = useInvalidate();
  const isAdmin = useUser().data?.admin ?? false;

  const { search, setSearch, page, setPage, params, tableSortProps } =
    useListParams({
      sortKeys: Object.values(Types.SecretProviderSortBy),
    });
  const { data } = useRead("ListSecretProviders", params, {
    placeholderData: keepPreviousData,
  });
  const byId = useMemo(
    () => data && Object.fromEntries(data.map((p) => [p.id, p.name])),
    [data],
  );

  const [selected, setSelected] = useState<RowSelectionState>({});
  const selectedIds = useMemo(() => Object.keys(selected), [selected]);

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
        selectOptions={{
          selectKey: (row) => row.id,
          state: [selected, setSelected],
        }}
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
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Created At" />
            ),
            id: Types.SecretProviderSortBy.CreatedAt,
            accessorKey: "created_at",
            cell: ({ row }) =>
              new Date(row.original.created_at).toLocaleString(),
          },
        ]}
      />
    ),
    [data, selected, tableSortProps],
  );

  return (
    <>
      <Group>
        {isAdmin && <CreateSecretProvider />}
        {isAdmin && (
          <ConfirmDelete
            name=""
            entityType={
              "Secret Provider" + (selectedIds.length === 1 ? "" : "s")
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
            note="The providers move to the Archive, where they can be restored or permanently deleted. Their mappings stop resolving but stay configured until the provider is permanently deleted."
          />
        )}
        <SearchInput value={search} onSearch={setSearch} />

        <TablePagination page={page} setPage={setPage} count={data?.length} />
      </Group>
      {Table}
    </>
  );
};

export default SecretProvidersPage;
