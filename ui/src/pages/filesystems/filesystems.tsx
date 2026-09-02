import { TablePagination } from "@/components/pagination";
import { keepPreviousData } from "@tanstack/react-query";
import { DataTable, SearchInput, SortableHeader } from "mogh_ui";
import CreateFilesystem from "@/create/filesystem";
import {
  useInvalidate,
  useListParams,
  useRead,
  useSetTitle,
  useWrite,
} from "@/lib/hooks";
import ResourceLink from "@/components/resource-link";
import { useMemo, useState } from "react";
import ConfirmDelete from "@/components/confirm-delete";
import { notifications } from "@mantine/notifications";
import { RowSelectionState } from "@tanstack/react-table";
import { Anchor, Badge, Group, List, Text } from "@mantine/core";
import { Types } from "cicada_client";
import FilesystemSourceSyncStatus from "@/components/filesystem-source-sync-status";

export default function FilesystemsPage() {
  useSetTitle("Filesystems");

  const inv = useInvalidate();

  const { search, setSearch, page, setPage, params, tableSortProps } =
    useListParams({
      sortKeys: Object.values(Types.FilesystemSortBy),
    });
  const { data } = useRead("ListFilesystems", params, {
    placeholderData: keepPreviousData,
  });
  const byId = useMemo(
    () => data && Object.fromEntries(data.map((ok) => [ok.id, ok.name])),
    [data],
  );

  const [selected, setSelected] = useState<RowSelectionState>({});
  const selectedIds = useMemo(() => Object.keys(selected), [selected]);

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
        tableKey="filesystems-table-v2"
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
          {
            header: ({ column }) => (
              <SortableHeader
                column={column}
                title="Created At"
                sortDescFirst
              />
            ),
            id: Types.FilesystemSortBy.CreatedAt,
            accessorKey: "created_at",
            sortDescFirst: true,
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
            id: Types.FilesystemSortBy.UpdatedAt,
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
        <CreateFilesystem />
        <ConfirmDelete
          name=""
          entityType={"Filesystem" + (selectedIds.length === 1 ? "" : "s")}
          note="The filesystems move to the Archive, where they can be restored or permanently deleted."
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
        <SearchInput value={search} onSearch={setSearch} />

        <TablePagination page={page} setPage={setPage} count={data?.length} />
      </Group>
      {Table}
    </>
  );
}

/** Where the filesystem's files come from: "Local" (hand-managed
 * through the API), or the git repository it syncs from — linked
 * out to the repository for https providers, with the source's
 * sync status alongside. */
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
        <Anchor
          href={url}
          target="_blank"
          rel="noreferrer"
          size="sm"
          onClick={(e) => e.stopPropagation()}
        >
          {label}
        </Anchor>
      ) : (
        <Text size="sm">{label}</Text>
      )}
      <FilesystemSourceSyncStatus source={filesystem} />
    </Group>
  );
}
