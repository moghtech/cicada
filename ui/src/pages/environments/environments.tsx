import { DataTable, SortableHeader, Page } from "mogh_ui";
import CreateEnvironment from "@/create/environment";
import { useSetTitle, useUser } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { type ListColumn, updatedAtColumn } from "@/lib/list";
import { Badge, Group, Text } from "@mantine/core";
import { Types } from "cicada_client";
import ResourceLink, { EnvironmentLink } from "@/components/resource-link";
import { useMemo } from "react";
import { ListToolbar, useEntityList } from "@/components/entity-list";
import EnvironmentPath from "@/components/environment-path";
import { listedAncestors } from "@/lib/environment";

/** How the environment lists name their rows. */
export const ENVIRONMENT_NOUN = { singular: "Environment" };

/** What archiving environments does, beyond the Archive's note. */
export const ENVIRONMENT_ARCHIVE_NOTE =
  "An archived environment stops resolving; its secrets stay put.";

const EnvironmentsPage = () => {
  useSetTitle("Environments");

  const isAdmin = useUser().data?.admin ?? false;

  const list = useEntityList({
    list: "ListEnvironments",
    tableKey: "environments-table-v2",
    sortKeys: Object.values(Types.EnvironmentSortBy),
    batchDelete: "BatchDeleteEnvironments",
    noun: ENVIRONMENT_NOUN,
    archives: true,
    invalidate: ["ListSecrets"],
  });
  const { data, params, table } = list;

  // Path order without a search reads as a tree, each parent right
  // above its children, so the rows indent under their listed
  // ancestors. Any other order, or a search, lists flat full paths.
  const tree =
    !params.terms?.length &&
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
        {...table}
        columns={environmentColumns(
          tree
            ? (environment) =>
                listedAncestors(environment.path ?? environment.name, listed)
            : undefined,
        )}
      />
    );
  }, [data, table, tree]);

  return (
    <Page title="Environments" icon={ICONS.Environment}>
      <ListToolbar
        list={list}
        create={isAdmin && <CreateEnvironment />}
        canDelete={isAdmin}
        // Leaf names repeat across the tree: list full paths.
        deleteLabel={(environment) => (
          <EnvironmentPath path={environment.path ?? environment.name} />
        )}
        deleteNote={ENVIRONMENT_ARCHIVE_NOTE}
      />
      {Table}
    </Page>
  );
};

export default EnvironmentsPage;

/** The columns of an environments table, shared by the list page and
 * the environment page's children: the path link (indented by
 * `indent`, for a tree), the encryption key with its unrotated
 * count, the access, the description and the update time. The name
 * (path order) and the update time sort through the server's keys. */
export function environmentColumns(
  indent?: (environment: Types.EnvironmentRecord) => number,
): ListColumn<Types.EnvironmentRecord>[] {
  return [
    {
      header: ({ column }) => <SortableHeader column={column} title="Name" />,
      id: Types.EnvironmentSortBy.Name,
      accessorKey: "path",
      cell: ({ row }) => (
        <EnvironmentLink
          id={row.original.id}
          path={row.original.path ?? row.original.name}
          indent={indent?.(row.original)}
        />
      ),
    },
    {
      header: "Encryption Key",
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
        // Only granted environments are listed, so every row is at
        // least readable.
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
      enableSorting: false,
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
    updatedAtColumn<Types.EnvironmentRecord>(Types.EnvironmentSortBy.UpdatedAt),
  ];
}
