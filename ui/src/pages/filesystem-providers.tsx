import { TablePagination } from "@/components/pagination";
import { keepPreviousData } from "@tanstack/react-query";
import { DataTable, Page, SearchInput, SortableHeader } from "mogh_ui";
import CreateFilesystemProvider from "@/create/filesystem-provider";
import {
  useInvalidate,
  useListParams,
  useRead,
  useSetTitle,
  useUser,
  useWrite,
} from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { Group, List, Text, Tooltip } from "@mantine/core";
import ResourceLink from "@/components/resource-link";
import { useMemo, useState } from "react";
import { RowSelectionState } from "@tanstack/react-table";
import { notifications } from "@mantine/notifications";
import ConfirmDelete from "@/components/confirm-delete";

const FilesystemProvidersPage = () => {
  useSetTitle("File Providers");

  const inv = useInvalidate();
  const isAdmin = useUser().data?.admin ?? false;

  const { search, setSearch, page, setPage, params } = useListParams();
  const { data } = useRead("ListFilesystemProviders", params, {
    placeholderData: keepPreviousData,
  });
  const byId = useMemo(
    () => data && Object.fromEntries(data.map((p) => [p.id, p.name])),
    [data],
  );

  const [selected, setSelected] = useState<RowSelectionState>({});
  const selectedIds = useMemo(() => Object.keys(selected), [selected]);

  const { mutateAsync: batchDelete } = useWrite(
    "BatchDeleteFilesystemProviders",
    {
      onSuccess: (deleted) => {
        notifications.show({
          message: `Deleted ${deleted.length} filesystem provider${deleted.length === 1 ? "" : "s"}.`,
          color: "green",
        });
        inv(["ListFilesystemProviders"], ["ListFilesystems"], ["GetFilesystem"]);
        setSelected({});
      },
    },
  );

  // Memoized on the (debounced) query result: search keystrokes
  // re-render the page, but the table only re-renders when its
  // rows or selection change.
  const Table = useMemo(
    () => (
      <DataTable
        tableKey="filesystem-providers-table-v1"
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
                type="FilesystemProvider"
                id={row.original.id}
                resource={row.original}
              />
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Repository" />
            ),
            accessorKey: "endpoint",
            cell: ({ row }) => (
              <Text size="sm" className="text-ellipsis" maw={340}>
                {row.original.endpoint}
              </Text>
            ),
          },
          {
            header: "Filesystems",
            accessorKey: "filesystems",
            enableSorting: false,
            cell: ({ row }) => (
              <Group gap="xs">
                {row.original.filesystems.map((claim) => (
                  <ResourceLink
                    key={claim.filesystem}
                    type="Filesystem"
                    id={claim.filesystem}
                  />
                ))}
              </Group>
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Last Fetch" />
            ),
            accessorKey: "last_fetch",
            cell: ({ row }) =>
              row.original.last_error ? (
                <Tooltip label={row.original.last_error} multiline maw={400}>
                  <Text c="red" size="sm">
                    Fetch Error
                  </Text>
                </Tooltip>
              ) : row.original.last_fetch ? (
                new Date(row.original.last_fetch).toLocaleString()
              ) : (
                <Text c="dimmed" span>
                  —
                </Text>
              ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Created At" />
            ),
            accessorKey: "created_at",
            cell: ({ row }) =>
              new Date(row.original.created_at).toLocaleString(),
          },
        ]}
      />
    ),
    [data, selected],
  );

  return (
    <Page
      title="Filesystem Providers"
      icon={ICONS.FilesystemProvider}
      actions={
        <>
          {isAdmin && <CreateFilesystemProvider />}
          {isAdmin && (
            <ConfirmDelete
              name=""
              entityType={
                "Filesystem Provider" + (selectedIds.length === 1 ? "" : "s")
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
              note="The providers move to the Archive, where they can be restored or permanently deleted. Syncing stops, but the claimed filesystems stay locked until the provider is permanently deleted."
            />
          )}
          <SearchInput value={search} onSearch={setSearch} />

          <TablePagination page={page} setPage={setPage} count={data?.length} />
        </>
      }
    >
      {Table}
    </Page>
  );
};

export default FilesystemProvidersPage;
