import { ListToolbar, useEntityList } from "@/components/entity-list";
import { DataTable, SortableHeader } from "mogh_ui";
import CreateSecretMapping from "@/create/secret-mapping";
import { allows, holds, useMyAccess } from "@/lib/access";
import { updatedAtColumn } from "@/lib/list";
import { Text } from "@mantine/core";
import { Types } from "cicada_client";
import ResourceLink, { EnvironmentLink } from "@/components/resource-link";
import { useMemo } from "react";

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
  // The mapping capabilities are held per environment: creating in
  // the locked one (or any), deleting each row's.
  const access = useMyAccess();
  const canCreate = environment
    ? allows(access, "mapping:create", environment)
    : holds(access, "mapping:create");

  const list = useEntityList({
    list: "ListSecretMappings",
    params: { environment, provider },
    tableKey: environment
      ? "environment-mappings-table-v2"
      : "provider-mappings-table-v1",
    sortKeys: Object.values(Types.SecretMappingSortBy),
    // The page reuses this table from one environment (or provider)
    // to the next: the page and selection belong to one listing.
    deps: [environment, provider],
    batchDelete: "BatchDeleteSecretMappings",
    noun: { singular: "Secret Mapping" },
    archives: false,
  });
  const { table } = list;

  // Memoized on the (debounced) query result: search keystrokes
  // re-render the page, but the table only re-renders when its
  // rows or selection change.
  const Table = useMemo(
    () => (
      <DataTable
        {...table}
        selectOptions={
          table.selectOptions && {
            ...table.selectOptions,
            // The selection serves the batch delete.
            canSelectRow: (row) =>
              allows(access, "mapping:delete", row.original.environment),
          }
        }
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
                    type="Provider"
                    id={row.original.provider}
                    name={row.original.provider_name}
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
    [table, environment, access],
  );

  return (
    <>
      <ListToolbar
        list={list}
        create={
          canCreate && (
            <CreateSecretMapping
              environment={environment}
              disableKeyboardShortcut={disableCreateShortcut}
            />
          )
        }
        canDelete={holds(access, "mapping:delete")}
        deleteNote="The mappings are deleted immediately; their environments fall back to the remaining chain. This cannot be undone."
      />
      {Table}
    </>
  );
};

export default SecretMappingsTable;
