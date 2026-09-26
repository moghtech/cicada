import { TablePagination } from "@/components/pagination";
import { keepPreviousData } from "@tanstack/react-query";
import {
  CopyButton,
  DataTable,
  EnableSwitch,
  SearchInput,
  SortableHeader,
} from "mogh_ui";
import { useInvalidate, useRead, useWrite } from "@/lib/hooks";
import { timestampColumns, useListPage } from "@/lib/list";
import { publicKeyExcerpt } from "@/lib/signing-key";
import { Types } from "cicada_client";
import { useMemo } from "react";
import { notifications } from "@mantine/notifications";
import { Group, Stack, Text, Tooltip } from "@mantine/core";
import CreateSigningKey from "@/create/signing-key";
import BatchDelete from "@/components/batch-delete";
import ExpiresIn from "@/components/expires-in";
import { CidrWhitelistCell } from "@/components/cidr-whitelist-input";

/** The profile page's signing keys list: the current user's keys,
 * managed like the api keys next to it. */
export default function SigningKeyTable({ noBorder }: { noBorder?: boolean }) {
  const inv = useInvalidate();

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
    tableKey: "signing-key-table-v1",
    sortKeys: Object.values(Types.SigningKeySortBy),
  });
  const { data } = useRead("ListSigningKeys", params, {
    placeholderData: keepPreviousData,
  });

  const { mutate: update } = useWrite("UpdateSigningKey", {
    onSuccess: () => {
      inv(["ListSigningKeys"]);
    },
  });

  const { mutateAsync: batchDelete } = useWrite("BatchDeleteSigningKeys", {
    onSuccess: (deleted) => {
      notifications.show({
        message: `Deleted ${deleted.length} signing key${deleted.length === 1 ? "" : "s"}.`,
        color: "green",
      });
      inv(["ListSigningKeys"], ["GetCounts"]);
      setSelected({});
    },
  });

  // Memoized on the (debounced) query result: search keystrokes
  // re-render the page, but the table only re-renders when its
  // rows or selection change.
  const Table = useMemo(
    () => (
      <DataTable
        noBorder={noBorder}
        tableKey="signing-key-table-v1"
        data={data ?? []}
        {...tableSortProps}
        selectOptions={selectOptions}
        columns={[
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Name" />
            ),
            id: Types.SigningKeySortBy.Name,
            accessorKey: "name",
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Public Key" />
            ),
            id: Types.SigningKeySortBy.PublicKey,
            accessorKey: "public_key",
            cell: ({ row }) => (
              <Group gap="xs" wrap="nowrap">
                <Tooltip
                  label={row.original.public_key}
                  openDelay={500}
                  ff="monospace"
                >
                  <Text ff="monospace" fz="sm">
                    {publicKeyExcerpt(row.original.public_key)}
                  </Text>
                </Tooltip>
                <CopyButton
                  content={row.original.public_key}
                  label="public key"
                  buttonSize="sm"
                  size="0.9rem"
                />
              </Group>
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Enabled" sortDescFirst />
            ),
            id: Types.SigningKeySortBy.Enabled,
            accessorKey: "enabled",
            sortDescFirst: true,
            cell: ({ row }) => (
              <EnableSwitch
                checked={row.original.enabled}
                onCheckedChange={(enabled) =>
                  update({ id: row.original.id, enabled })
                }
                redDisabled={false}
              />
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Expires In" />
            ),
            id: Types.SigningKeySortBy.ExpiresAt,
            accessorKey: "expires_at",
            cell: ({ row }) => (
              <ExpiresIn expires_at={row.original.expires_at} />
            ),
          },
          {
            header: "Source IPs",
            id: "cidr_whitelist",
            accessorKey: "cidr_whitelist",
            enableSorting: false,
            cell: ({ row }) => (
              <CidrWhitelistCell
                value={row.original.cidr_whitelist ?? []}
                onSave={(cidr_whitelist) =>
                  update({ id: row.original.id, cidr_whitelist })
                }
              />
            ),
          },
          ...timestampColumns<Types.SigningKeyRecord>(Types.SigningKeySortBy),
        ]}
      />
    ),
    [data, selectOptions, tableSortProps, update],
  );

  return (
    <Stack>
      <Group>
        <CreateSigningKey />
        <BatchDelete
          entity="Signing Key"
          items={data}
          selectedIds={selectedIds}
          onDelete={(ids) => batchDelete({ ids })}
        />

        <SearchInput value={search} onSearch={setSearch} />

        <TablePagination page={page} setPage={setPage} count={data?.length} />
      </Group>
      {Table}
    </Stack>
  );
}
