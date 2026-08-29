import { TablePagination } from "@/components/pagination";
import { keepPreviousData } from "@tanstack/react-query";
import { DataTable, SearchInput, SortableHeader } from "mogh_ui";
import CreateSecretMapping from "@/create/secret-mapping";
import {
  useInvalidate,
  useListParams,
  useRead,
  useSetTitle,
  useUser,
  useWrite,
} from "@/lib/hooks";
import { Badge, Group, List, Text } from "@mantine/core";
import ResourceLink from "@/components/resource-link";
import { useMemo, useState } from "react";
import { RowSelectionState } from "@tanstack/react-table";
import { notifications } from "@mantine/notifications";
import ConfirmDelete from "@/components/confirm-delete";

const SecretMappingsPage = () => {
  useSetTitle("Mappings");

  const inv = useInvalidate();
  const isAdmin = useUser().data?.admin ?? false;

  const { search, setSearch, page, setPage, params } = useListParams();
  const { data } = useRead("ListSecretMappings", params, {
    placeholderData: keepPreviousData,
  });
  const byId = useMemo(
    () => data && Object.fromEntries(data.map((m) => [m.id, m.name])),
    [data],
  );

  const [selected, setSelected] = useState<RowSelectionState>({});
  const selectedIds = useMemo(() => Object.keys(selected), [selected]);

  const { mutateAsync: batchDelete } = useWrite("BatchDeleteSecretMappings", {
    onSuccess: (deleted) => {
      notifications.show({
        message: `Deleted ${deleted.length} secret mapping${deleted.length === 1 ? "" : "s"}.`,
        color: "green",
      });
      inv(["ListSecretMappings"], ["ListEnvironments"]);
      setSelected({});
    },
  });

  // Memoized on the (debounced) query result: search keystrokes
  // re-render the page, but the table only re-renders when its
  // rows or selection change.
  const Table = useMemo(
    () => (
      <DataTable
        tableKey="secret-mappings-table-v1"
        data={data ?? []}
        selectOptions={{
          selectKey: (row) => row.id,
          state: [selected, setSelected],
        }}
        columns={[
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Name" />
            ),
            accessorKey: "name",
            cell: ({ row }) => (
              <ResourceLink
                type="SecretMapping"
                id={row.original.id}
                resource={row.original}
              />
            ),
          },
          {
            header: "Provider",
            accessorKey: "provider",
            enableSorting: false,
            cell: ({ row }) => (
              <ResourceLink
                type="SecretProvider"
                id={row.original.provider}
              />
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Mode" />
            ),
            accessorKey: "mode",
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Path" />
            ),
            accessorKey: "path",
            cell: ({ row }) => (
              <Text size="sm" className="text-ellipsis" maw={260}>
                {row.original.path}
              </Text>
            ),
          },
          {
            header: "Environments",
            accessorKey: "environments",
            cell: ({ row }) => (
              <Group gap="xs">
                {row.original.environments.map((environment) => (
                  <Badge key={environment} variant="light">
                    {environment}
                  </Badge>
                ))}
              </Group>
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Updated At" />
            ),
            accessorKey: "updated_at",
            cell: ({ row }) =>
              new Date(row.original.updated_at).toLocaleString(),
          },
        ]}
      />
    ),
    [data, selected],
  );

  return (
    <>
      <Group>
        {isAdmin && <CreateSecretMapping />}
        {isAdmin && (
          <ConfirmDelete
            name=""
            entityType={
              "Secret Mapping" + (selectedIds.length === 1 ? "" : "s")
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
            note="The mappings are deleted immediately and their claimed environments are freed. This cannot be undone."
          />
        )}
        <SearchInput value={search} onSearch={setSearch} />

        <TablePagination page={page} setPage={setPage} count={data?.length} />
      </Group>
      {Table}
    </>
  );
};

export default SecretMappingsPage;
