import { TablePagination } from "@/components/pagination";
import { keepPreviousData } from "@tanstack/react-query";
import {
  DataTable,
  fmtUpperCamelcase,
  SearchInput,
  SortableHeader,
} from "mogh_ui";
import InitializeEncryptionKey from "@/components/initialize-encryption-key";
import CreateEncryptionKey from "@/create/encryption-key";
import {
  useInvalidate,
  useListParams,
  useRead,
  useSetTitle,
  useUser,
  useWrite,
} from "@/lib/hooks";
import { Types } from "cicada_client";
import { Badge, Group, List, Text } from "@mantine/core";
import ResourceLink from "@/components/resource-link";
import { useMemo, useState } from "react";
import { RowSelectionState } from "@tanstack/react-table";
import { notifications } from "@mantine/notifications";
import ConfirmDelete from "@/components/confirm-delete";

const EncryptionKeysPage = () => {
  useSetTitle("Encryption Keys");

  const inv = useInvalidate();
  const isAdmin = useUser().data?.admin ?? false;

  const { search, setSearch, page, setPage, params, tableSortProps } =
    useListParams({
      sortKeys: Object.values(Types.EncryptionKeySortBy),
    });
  const { data } = useRead("ListEncryptionKeys", params, {
    placeholderData: keepPreviousData,
  });
  const byId = useMemo(
    () => data && Object.fromEntries(data.map((ok) => [ok.id, ok.name])),
    [data],
  );

  const [selected, setSelected] = useState<RowSelectionState>({});
  const selectedIds = useMemo(() => Object.keys(selected), [selected]);

  const { mutateAsync: batchDelete } = useWrite("BatchDeleteEncryptionKeys", {
    onSuccess: (deleted) => {
      notifications.show({
        message: `Deleted ${deleted.length} encryption key${deleted.length === 1 ? "" : "s"}.`,
        color: "green",
      });
      inv(["ListEncryptionKeys"]);
      setSelected({});
    },
  });

  // Memoized on the (debounced) query result: search keystrokes
  // re-render the page, but the table only re-renders when its
  // rows or selection change.
  const Table = useMemo(
    () => (
      <DataTable
        tableKey="encryption-keys-table-v2"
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
            id: Types.EncryptionKeySortBy.Name,
            accessorKey: "name",
            cell: ({ row }) => (
              <Group gap="xs" wrap="nowrap">
                <ResourceLink
                  type="EncryptionKey"
                  id={row.original.id}
                  resource={row.original}
                />
                {row.original.default && <Badge variant="light">Default</Badge>}
              </Group>
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Kind" />
            ),
            id: Types.EncryptionKeySortBy.Kind,
            accessorKey: "kind",
            cell: ({ row }) => fmtUpperCamelcase(row.original.kind),
          },
          {
            header: "Provider",
            accessorKey: "provider",
            cell: ({ row }) =>
              row.original.provider ? (
                <ResourceLink type="KeyProvider" id={row.original.provider} />
              ) : (
                <Text size="sm" c="dimmed">
                  Local
                </Text>
              ),
          },
          {
            // Initialized comes from Core's in-memory key cache,
            // not a database column: no server sort key.
            header: ({ column }) => (
              <SortableHeader column={column} title="Status" />
            ),
            accessorKey: "initialized",
            enableSorting: false,
            cell: ({ row }) =>
              row.original.initialized ? (
                <Badge color="green.8">Ready</Badge>
              ) : (
                <InitializeEncryptionKey
                  key_id={row.original.id}
                  target={({ onClick }) => (
                    <Badge
                      color="red"
                      onClick={(e) => {
                        e.stopPropagation();
                        onClick?.();
                      }}
                      style={{ cursor: "pointer" }}
                    >
                      Uninitialized
                    </Badge>
                  )}
                />
              ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Created At" />
            ),
            id: Types.EncryptionKeySortBy.CreatedAt,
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
            id: Types.EncryptionKeySortBy.UpdatedAt,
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
        {isAdmin && <CreateEncryptionKey />}
        {isAdmin && (
          <ConfirmDelete
            name=""
            entityType={
              "Encryption Key" + (selectedIds.length === 1 ? "" : "s")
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
            note="The keys move to the Archive, where they can be restored or permanently deleted."
          />
        )}
        <SearchInput value={search} onSearch={setSearch} />

        <TablePagination page={page} setPage={setPage} count={data?.length} />
      </Group>
      {Table}
    </>
  );
};

export default EncryptionKeysPage;
