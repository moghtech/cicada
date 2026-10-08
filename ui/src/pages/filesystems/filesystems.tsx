import { TablePagination } from "@/components/pagination";
import { keepPreviousData } from "@tanstack/react-query";
import { DataTable, SearchInput, SortableHeader, Page } from "mogh_ui";
import CreateFilesystem from "@/create/filesystem";
import {
  useInvalidate,
  useRead,
  useSetTitle,
  useUser,
  useWrite,
} from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { timestampColumns, useListPage } from "@/lib/list";
import ResourceLink from "@/components/resource-link";
import { useMemo } from "react";
import BatchDelete from "@/components/batch-delete";
import { notifications } from "@mantine/notifications";
import { Badge, Group, Text, Tooltip } from "@mantine/core";
import { Types } from "cicada_client";
import FilesystemSourceSyncStatus from "@/components/filesystem-source-sync-status";
import { Link } from "react-router-dom";

export default function FilesystemsPage() {
  useSetTitle("Filesystems");
  return (
    <Page title="Filesystems" icon={ICONS.Filesystem}>
      <FilesystemsTable />
    </Page>
  );
}

/** The filesystems list, optionally narrowed to the ones sourced
 * from one provider (the provider page's filesystems section). */
export function FilesystemsTable({ provider }: { provider?: string }) {
  const inv = useInvalidate();
  const isAdmin = useUser().data?.admin ?? false;

  const tableKey = provider
    ? "provider-filesystems-table-v1"
    : "filesystems-table-v2";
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
    sortKeys: Object.values(Types.FilesystemSortBy),
    // The page and selection belong to one provider's listing.
    deps: [provider],
  });
  const { data } = useRead(
    "ListFilesystems",
    { ...params, provider },
    {
      placeholderData: keepPreviousData,
    },
  );
  const { mutateAsync: batchDelete } = useWrite("BatchDeleteFilesystems", {
    onSuccess: (deleted) => {
      notifications.show({
        message: `Deleted ${deleted.length} filesystem${deleted.length === 1 ? "" : "s"}.`,
        color: "green",
      });
      inv(["ListFilesystems"]);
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
            id: Types.FilesystemSortBy.Name,
            accessorKey: "name",
            cell: ({ row }) => (
              <ResourceLink
                type="Filesystem"
                id={row.original.id}
                resource={row.original}
              />
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Source" />
            ),
            id: Types.FilesystemSortBy.Repo,
            // The accessor's value is unused under manualSorting,
            // but getCanSort() requires one: without it the header
            // renders unsortable.
            accessorFn: (row) => row.repo ?? "",
            cell: ({ row }) => <SourceCell filesystem={row.original} />,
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
                {Number(row.original.unrotated_nodes ?? 0) > 0 && (
                  <Badge color="yellow" variant="light">
                    {row.original.unrotated_nodes} unrotated
                  </Badge>
                )}
              </Group>
            ),
          },
          ...timestampColumns<Types.FilesystemRecord>(Types.FilesystemSortBy),
        ]}
      />
    ),
    [data, selectOptions, tableKey, tableSortProps],
  );

  return (
    <>
      <Group>
        {isAdmin && <CreateFilesystem />}
        <BatchDelete
          entity="Filesystem"
          items={data}
          selectedIds={selectedIds}
          onDelete={(ids) => batchDelete({ ids })}
          note="The filesystems move to the Archive, where they can be restored or permanently deleted."
        />
        <SearchInput value={search} onSearch={setSearch} />

        <TablePagination page={page} setPage={setPage} count={data?.length} />
      </Group>
      {Table}
    </>
  );
}

/** Where the filesystem's files come from: "Local" (hand-managed
 * through the API), or the source it syncs from (a git repository,
 * or a remote Cicada filesystem) — linked out to the source for
 * https providers, with a rendered Cicada source marked and the
 * source's sync status alongside. */
function SourceCell({ filesystem }: { filesystem: Types.FilesystemRecord }) {
  if (!filesystem.provider) {
    return <Text size="sm">Local</Text>;
  }
  const label = filesystem.git_ref
    ? `${filesystem.repo} @ ${filesystem.git_ref}`
    : filesystem.repo;
  // file:// (and other non-https) endpoints aren't browsable.
  const url = /^https:\/\//i.test(filesystem.link ?? "")
    ? filesystem.link!
    : undefined;
  return (
    <Group gap="xs" wrap="nowrap">
      {url ? (
        <Text
          component={Link}
          to={url}
          target="_blank"
          rel="noreferrer"
          size="sm"
          onClick={(e) => e.stopPropagation()}
        >
          {label}
        </Text>
      ) : (
        <Text size="sm">{label}</Text>
      )}
      {!!filesystem.source_environments?.length && (
        <Tooltip
          label={`Rendered by the remote Cicada Core with ${filesystem.source_environments.join(", ")}: the files hold remote secrets.`}
          multiline
          maw={400}
        >
          <Badge color="yellow" variant="light">
            Rendered
          </Badge>
        </Tooltip>
      )}
      <FilesystemSourceSyncStatus source={filesystem} />
    </Group>
  );
}
