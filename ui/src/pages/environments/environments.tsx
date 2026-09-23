import { TablePagination } from "@/components/pagination";
import { keepPreviousData } from "@tanstack/react-query";
import { DataTable, SearchInput, SortableHeader } from "mogh_ui";
import CreateEnvironment from "@/create/environment";
import {
  useInvalidate,
  useRead,
  useSetTitle,
  useUser,
  useWrite,
} from "@/lib/hooks";
import { updatedAtColumn, useListPage } from "@/lib/list";
import { Badge, Group, Text } from "@mantine/core";
import { Types } from "cicada_client";
import ResourceLink, { EnvironmentLink } from "@/components/resource-link";
import { useMemo } from "react";
import { notifications } from "@mantine/notifications";
import BatchDelete from "@/components/batch-delete";
import EnvironmentPath from "@/components/environment-path";
import { listedAncestors } from "@/lib/environment";

const EnvironmentsPage = () => {
  useSetTitle("Environments");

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
    tableKey: "environments-table-v2",
    sortKeys: Object.values(Types.EnvironmentSortBy),
  });
  const { data } = useRead("ListEnvironments", params, {
    placeholderData: keepPreviousData,
  });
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

  // Path order without a search reads as a tree, each parent right
  // above its children, so the rows indent under their listed
  // ancestors. Any other order, or a search, lists flat full paths.
  const tree =
    params.terms.length === 0 &&
    (params.sort_by === undefined ||
      (params.sort_by === Types.EnvironmentSortBy.Name && !params.sort_desc));

  // Memoized on the (debounced) query result: search keystrokes
  // re-render the page, but the table only re-renders when its
  // rows or selection change.
  const Table = useMemo(() => {
    // Indent by the ancestors actually listed, not by depth: a
    // scoped client lists only its granted environments, often
    // without their ancestors, and pages split subtrees.
    const listed = new Set((data ?? []).map((e) => e.path ?? e.name));
    return (
      <DataTable
        tableKey="environments-table-v2"
        data={data ?? []}
        {...tableSortProps}
        selectOptions={selectOptions}
        columns={[
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Name" />
            ),
            id: Types.EnvironmentSortBy.Name,
            accessorKey: "path",
            cell: ({ row }) => (
              <EnvironmentLink
                id={row.original.id}
                path={row.original.path ?? row.original.name}
                indent={
                  tree
                    ? listedAncestors(
                        row.original.path ?? row.original.name,
                        listed,
                      )
                    : undefined
                }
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
              // Only granted environments are listed, so every
              // row is at least readable.
              row.original.write ? (
                <Badge variant="light" color="green">
                  Read / Write
                </Badge>
              ) : (
                <Badge variant="light" color="blue">
                  Read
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
          updatedAtColumn<Types.EnvironmentRecord>(
            Types.EnvironmentSortBy.UpdatedAt,
          ),
        ]}
      />
    );
  }, [data, selectOptions, tableSortProps, tree]);

  return (
    <>
      <Group>
        {isAdmin && <CreateEnvironment />}
        {isAdmin && (
          <BatchDelete
            entity="Environment"
            items={data}
            selectedIds={selectedIds}
            onDelete={(ids) => batchDelete({ ids })}
            // Leaf names repeat across the tree: list full paths.
            label={(environment) => (
              <EnvironmentPath path={environment.path ?? environment.name} />
            )}
            note="The environments move to the Archive, where they can be restored or permanently deleted. An archived environment stops resolving; its secrets stay put."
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
