import { TablePagination } from "@/components/pagination";
import { keepPreviousData } from "@tanstack/react-query";
import { DataTable, SearchInput, SortableHeader } from "mogh_ui";
import CreateSecretMapping from "@/create/secret-mapping";
import {
  useInvalidate,
  useListParams,
  useRead,
  useUser,
  useWrite,
} from "@/lib/hooks";
import { Group, List, Text } from "@mantine/core";
import { Types } from "cicada_client";
import ResourceLink, { EnvironmentLink } from "@/components/resource-link";
import { useMemo, useState } from "react";
import { RowSelectionState } from "@tanstack/react-table";
import { notifications } from "@mantine/notifications";
import ConfirmDelete from "@/components/confirm-delete";

/** The secret mappings table: all mappings, or one environment's
 * fallback chain (the environment page passes `environment` and
 * creates are locked to it). */
const SecretMappingsTable = ({
  environment,
}: {
  environment?: string;
}) => {
  const inv = useInvalidate();
  const isAdmin = useUser().data?.admin ?? false;

  const { search, setSearch, page, setPage, params, tableSortProps } =
    useListParams({
      sortKeys: Object.values(Types.SecretMappingSortBy),
    });
  const { data } = useRead(
    "ListSecretMappings",
    { ...params, environment },
    {
      placeholderData: keepPreviousData,
    },
  );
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
      inv(["ListSecretMappings"]);
      setSelected({});
    },
  });

  // Memoized on the (debounced) query result: search keystrokes
  // re-render the page, but the table only re-renders when its
  // rows or selection change.
  const Table = useMemo(
    () => (
      <DataTable
        tableKey={
          environment
            ? "environment-mappings-table-v2"
            : "secret-mappings-table-v3"
        }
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
            id: Types.SecretMappingSortBy.Name,
            accessorKey: "name",
            cell: ({ row }) => (
              <ResourceLink
                type="SecretMapping"
                id={row.original.id}
                resource={row.original}
              />
            ),
          },
          // The environment page gives the environment by context.
          ...(environment
            ? []
            : [
                {
                  header: "Environment",
                  accessorKey: "environment_name",
                  cell: ({ row }: any) => (
                    <EnvironmentLink
                      id={row.original.environment}
                      name={row.original.environment_name}
                    />
                  ),
                },
              ]),
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Position" />
            ),
            id: Types.SecretMappingSortBy.Position,
            accessorKey: "position",
            cell: ({ row }) => (
              <Text size="sm">{String(row.original.position)}</Text>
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
            id: Types.SecretMappingSortBy.Mode,
            accessorKey: "mode",
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Path" />
            ),
            id: Types.SecretMappingSortBy.Path,
            accessorKey: "path",
            cell: ({ row }) => (
              <Text size="sm" className="text-ellipsis" maw={260}>
                {row.original.path}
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
            id: Types.SecretMappingSortBy.UpdatedAt,
            accessorKey: "updated_at",
            sortDescFirst: true,
            cell: ({ row }) =>
              new Date(row.original.updated_at).toLocaleString(),
          },
        ]}
      />
    ),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [data, selected, tableSortProps],
  );

  return (
    <>
      <Group>
        {isAdmin && <CreateSecretMapping environment={environment} />}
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
            note="The mappings are deleted immediately; their environments fall back to the remaining chain. This cannot be undone."
          />
        )}
        <SearchInput value={search} onSearch={setSearch} />

        <TablePagination page={page} setPage={setPage} count={data?.length} />
      </Group>
      {Table}
    </>
  );
};

export default SecretMappingsTable;
