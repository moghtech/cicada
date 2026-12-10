import { keepPreviousData } from "@tanstack/react-query";
import { DataTable, SearchInput, SortableHeader, ExpiresIn } from "mogh_ui";
import { Button, Group, Stack, Text } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { useMemo, useState } from "react";
import { useInvalidate, useRead, useWrite } from "@/lib/hooks";
import { timestampColumns, useListPage } from "@/lib/list";
import { TablePagination } from "@/components/pagination";
import ConfirmDelete from "@/components/confirm-delete";

/**
 * The profile page's api tokens list: the live tokens minted from the
 * current user's api keys and signing keys (Core lists the caller's
 * own, admins included), each revocable. Tokens are minted over the
 * api with a key (`CreateApiToken`), which shows the token string
 * once: the list holds only what is known about them.
 */
export default function ApiTokenTable({ noBorder }: { noBorder?: boolean }) {
  const inv = useInvalidate();

  const list = useListPage({
    tableKey: "api-token-table-v1",
    sortKeys: Object.values(Types.ApiTokenSortBy),
  });
  const { data } = useRead("ListApiTokens", list.params, {
    placeholderData: keepPreviousData,
  });

  // The token whose revoke is being confirmed.
  const [revoking, setRevoking] = useState<Types.ApiTokenRecord | null>(null);
  const { mutateAsync: revoke, isPending: revokePending } = useWrite(
    "RevokeApiToken",
    {
      onSuccess: () => {
        notifications.show({ message: "Revoked api token.", color: "green" });
        inv(["ListApiTokens"]);
      },
    },
  );

  const { tableSortProps } = list;
  // Memoized on the (debounced) query result: search keystrokes
  // re-render the page, but the table only re-renders when its rows
  // change.
  const Table = useMemo(
    () => (
      <DataTable
        noBorder={noBorder}
        tableKey="api-token-table-v1"
        data={data ?? []}
        // Keyed by token: a mint or revoke shifts the rows.
        getRowId={(token) => token.id}
        {...tableSortProps}
        columns={[
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Name" />
            ),
            id: Types.ApiTokenSortBy.Name,
            accessorKey: "name",
            cell: ({ row }) =>
              row.original.name || (
                <Text c="dimmed" fz="sm">
                  No name
                </Text>
              ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Key" />
            ),
            id: Types.ApiTokenSortBy.Key,
            accessorKey: "key_name",
            cell: ({ row }) => (
              <Group gap="xs" wrap="nowrap">
                <Text fz="sm">{row.original.key_name}</Text>
                <Text c="dimmed" fz="xs">
                  {row.original.signing_key ? "Signing key" : "API key"}
                </Text>
              </Group>
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Expires In" />
            ),
            id: Types.ApiTokenSortBy.ExpiresAt,
            accessorKey: "expires_at",
            cell: ({ row }) => <ExpiresIn expires={row.original.expires_at} />,
          },
          {
            // Renewals extend `expires_at` up to here.
            header: "Renewable Until",
            id: "max_expires_at",
            accessorKey: "max_expires_at",
            enableSorting: false,
            cell: ({ row }) =>
              new Date(row.original.max_expires_at).toLocaleString(),
          },
          ...timestampColumns<Types.ApiTokenRecord>(Types.ApiTokenSortBy),
          {
            header: "",
            id: "revoke",
            enableSorting: false,
            cell: ({ row }) => (
              <Button
                size="compact-sm"
                variant="light"
                color="red"
                onClick={() => setRevoking(row.original)}
              >
                Revoke
              </Button>
            ),
          },
        ]}
      />
    ),
    [data, noBorder, tableSortProps],
  );

  return (
    <Stack>
      <Group>
        <SearchInput value={list.search} onSearch={list.setSearch} />
        <TablePagination
          page={list.page}
          setPage={list.setPage}
          count={data?.length}
        />
      </Group>
      {Table}
      <ConfirmDelete
        action="Revoke"
        entityType="Api Token"
        name={revoking ? revoking.name || `from ${revoking.key_name}` : ""}
        note="The token stops working at once. This cannot be undone."
        onConfirm={async () => revoking && revoke({ id: revoking.id })}
        loading={revokePending}
        opened={revoking !== null}
        onClose={() => setRevoking(null)}
      />
    </Stack>
  );
}
