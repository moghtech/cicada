import { TablePagination } from "@/components/pagination";
import { keepPreviousData } from "@tanstack/react-query";
import { DataTable, SearchInput, SortableHeader } from "mogh_ui";
import CreateSecretMapping from "@/create/secret-mapping";
import { useInvalidate, useRead, useUser, useWrite } from "@/lib/hooks";
import { updatedAtColumn, useListPage } from "@/lib/list";
import { Group, Text } from "@mantine/core";
import { Types } from "cicada_client";
import ResourceLink, { EnvironmentLink } from "@/components/resource-link";
import { useMemo } from "react";
import { notifications } from "@mantine/notifications";
import BatchDelete from "@/components/batch-delete";

/** The mappings of one environment (its fallback chain, on the
 * environment page: creates are locked to it) or of one provider
 * (the provider page). The filter is fixed to the given one, and
 * the table shows the other as a column. */
const SecretMappingsTable = ({
  environment,
  provider,
  disableCreateShortcut,
}: {
  environment?: string;
  provider?: string;
  /** Passed through to the create button's Shift+N, for a page
   * where another create button holds the shortcut. */
  disableCreateShortcut?: boolean;
}) => {
  const inv = useInvalidate();
  const isAdmin = useUser().data?.admin ?? false;

  const tableKey = environment
    ? "environment-mappings-table-v2"
    : "provider-mappings-table-v1";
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
    tableKey,
    sortKeys: Object.values(Types.SecretMappingSortBy),
    // The page reuses this table from one environment (or provider)
    // to the next: the page and selection belong to one listing.
    deps: [environment, provider],
  });
  const { data } = useRead(
    "ListSecretMappings",
    { ...params, environment, provider },
    {
      placeholderData: keepPreviousData,
    },
  );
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
        tableKey={tableKey}
        data={data ?? []}
        {...tableSortProps}
        selectOptions={selectOptions}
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
          environment
            ? {
                header: "Provider",
                accessorKey: "provider",
                enableSorting: false,
                cell: ({ row }) => (
                  <ResourceLink
                    type="SecretProvider"
                    id={row.original.provider}
                  />
                ),
              }
            : {
                header: "Environment",
                accessorKey: "environment",
                enableSorting: false,
                cell: ({ row }) => (
                  <EnvironmentLink
                    id={row.original.environment}
                    path={row.original.environment_name}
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
              <SortableHeader column={column} title="Position" />
            ),
            id: Types.SecretMappingSortBy.Position,
            accessorKey: "position",
            cell: ({ row }) => (
              <Text size="sm">{String(row.original.position)}</Text>
            ),
          },
          updatedAtColumn<Types.SecretMappingRecord>(
            Types.SecretMappingSortBy.UpdatedAt,
          ),
        ]}
      />
    ),
    [data, environment, selectOptions, tableSortProps],
  );

  return (
    <>
      <Group>
        {isAdmin && (
          <CreateSecretMapping
            environment={environment}
            disableKeyboardShortcut={disableCreateShortcut}
          />
        )}
        {isAdmin && (
          <BatchDelete
            entity="Secret Mapping"
            items={data}
            selectedIds={selectedIds}
            onDelete={(ids) => batchDelete({ ids })}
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
