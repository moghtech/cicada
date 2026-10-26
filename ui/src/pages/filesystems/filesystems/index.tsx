import { ListToolbar, useEntityList } from "@/components/entity-list";
import { DataTable, SortableHeader, Page } from "mogh_ui";
import CreateFilesystem from "@/create/filesystem";
import { useSetTitle } from "@/lib/hooks";
import { holds, useMyAccess } from "@/lib/access";
import { has } from "@/lib/capabilities";
import { ICONS } from "@/lib/icons";
import { timestampColumns } from "@/lib/list";
import ResourceLink from "@/components/resource-link";
import { useMemo } from "react";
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
  // Creating takes `filesystem:create` (global), archiving
  // `filesystem:delete` on each filesystem.
  const access = useMyAccess();

  const list = useEntityList({
    list: "ListFilesystems",
    params: { provider },
    tableKey: provider
      ? "provider-filesystems-table-v1"
      : "filesystems-table-v2",
    sortKeys: Object.values(Types.FilesystemSortBy),
    // The page and selection belong to one provider's listing.
    deps: [provider],
    batchDelete: "BatchDeleteFilesystems",
    noun: { singular: "Filesystem" },
    archives: true,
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
            canSelectRow: (row) => has(row.original, "filesystem:delete"),
          }
        }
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
                    name={row.original.encryption_key_name}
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
    [table],
  );

  return (
    <>
      <ListToolbar
        list={list}
        create={holds(access, "filesystem:create") && <CreateFilesystem />}
        canDelete={holds(access, "filesystem:delete")}
      />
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
