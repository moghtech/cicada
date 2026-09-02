import { TablePagination } from "@/components/pagination";
import { keepPreviousData } from "@tanstack/react-query";
import { DataTable, SearchInput, SortableHeader } from "mogh_ui";
import CreateEnvironment from "@/create/environment";
import {
  useInvalidate,
  useListParams,
  useRead,
  useSetTitle,
  useUser,
  useWrite,
} from "@/lib/hooks";
import { Badge, Group, List, Text } from "@mantine/core";
import { Types } from "cicada_client";
import ResourceLink, { EnvironmentLink } from "@/components/resource-link";
import { useMemo, useState } from "react";
import { RowSelectionState } from "@tanstack/react-table";
import { notifications } from "@mantine/notifications";
import ConfirmDelete from "@/components/confirm-delete";

const EnvironmentsPage = () => {
  useSetTitle("Environments");

  const inv = useInvalidate();
  const isAdmin = useUser().data?.admin ?? false;

  const { search, setSearch, page, setPage, params, tableSortProps } =
    useListParams({
      sortKeys: Object.values(Types.EnvironmentSortBy),
    });
  const { data } = useRead("ListEnvironments", params, {
    placeholderData: keepPreviousData,
  });
  const byId = useMemo(
    () => data && Object.fromEntries(data.map((e) => [e.id, e.name])),
    [data],
  );

  const [selected, setSelected] = useState<RowSelectionState>({});
  const selectedIds = useMemo(() => Object.keys(selected), [selected]);

  const { mutateAsync: batchDelete } = useWrite("BatchDeleteEnvironments", {
    onSuccess: (deleted) => {
      notifications.show({
        message: `Deleted ${deleted.length} environment${deleted.length === 1 ? "" : "s"}.`,
        color: "green",
      });
      inv(["ListEnvironments"], ["ListSecrets"]);
      setSelected({});
    },
  });

  // Memoized on the (debounced) query result: search keystrokes
  // re-render the page, but the table only re-renders when its
  // rows or selection change.
  const Table = useMemo(
    () => (
      <DataTable
        tableKey="environments-table-v2"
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
            id: Types.EnvironmentSortBy.Name,
            accessorKey: "name",
            cell: ({ row }) => (
              <EnvironmentLink
                id={row.original.id}
                name={row.original.name}
              />
            ),
          },
          {
            // The key column shows the key's name, which lives on
            // another table: no server sort key, so not sortable.
            header: ({ column }) => (
              <SortableHeader column={column} title="Encryption Key" />
            ),
            accessorKey: "encryption_key",
            enableSorting: false,
            cell: ({ row }) => (
              <Group gap="xs" wrap="nowrap">
                {row.original.encryption_key && (
                  <ResourceLink
                    type="EncryptionKey"
                    id={row.original.encryption_key}
                  />
                )}
                {Number(row.original.unrotated_secrets ?? 0) > 0 && (
                  <Badge color="yellow" variant="light">
                    {row.original.unrotated_secrets} unrotated
                  </Badge>
                )}
              </Group>
            ),
          },
          {
            header: "Access",
            accessorKey: "id",
            enableSorting: false,
            cell: ({ row }) =>
              row.original.write ? (
                <Badge variant="light" color="green">
                  Read / Write
                </Badge>
              ) : row.original.read ? (
                <Badge variant="light" color="blue">
                  Read
                </Badge>
              ) : (
                <Badge variant="light" color="gray">
                  None
                </Badge>
              ),
          },
          {
            header: "Description",
            accessorKey: "description",
            cell: ({ row }) => (
              <Text className="text-ellipsis" maw={{ base: 200, lg: 300 }}>
                {row.original.description || (
                  <Text c="dimmed" span>
                    No description
                  </Text>
                )}
              </Text>
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader
                column={column}
                title="Updated At"
                sortDescFirst
              />
            ),
            id: Types.EnvironmentSortBy.UpdatedAt,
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
        {isAdmin && <CreateEnvironment />}
        {isAdmin && (
          <ConfirmDelete
            name=""
            entityType={"Environment" + (selectedIds.length === 1 ? "" : "s")}
            note="The environments move to the Archive, where they can be restored or permanently deleted. An archived environment stops resolving; its secrets stay put."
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
          />
        )}
        <SearchInput value={search} onSearch={setSearch} />

        <TablePagination page={page} setPage={setPage} count={data?.length} />
      </Group>
      {Table}
    </>
  );
};

export default EnvironmentsPage;
