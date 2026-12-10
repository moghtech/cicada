import { keepPreviousData } from "@tanstack/react-query";
import {
  CopyButton,
  CredentialKeysTable,
  type CredentialKeyColumn,
  publicKeyExcerpt,
  SortableHeader,
} from "mogh_ui";
import { TablePagination } from "@/components/pagination";
import { useInvalidate, useRead, useWrite } from "@/lib/hooks";
import { useListPage } from "@/lib/list";
import { Types } from "cicada_client";
import { notifications } from "@mantine/notifications";
import { Group, Text, Tooltip } from "@mantine/core";
import CreateSigningKey from "@/create/signing-key";

/** The public key: an excerpt telling the keys apart, the whole key
 * on hover and to copy. */
const PUBLIC_KEY_COLUMN: CredentialKeyColumn<Types.SigningKeyRecord> = {
  header: ({ column }) => <SortableHeader column={column} title="Public Key" />,
  id: Types.SigningKeySortBy.PublicKey,
  accessorKey: "public_key",
  cell: ({ row }) => (
    <Group gap="xs" wrap="nowrap">
      <Tooltip label={row.original.public_key} openDelay={500} ff="monospace">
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
};

/** The profile page's signing keys list: the current user's keys,
 * managed like the api keys next to it, with whether each is enrolled
 * with its post-quantum key (its `post_quantum`). */
export default function SigningKeyTable({ noBorder }: { noBorder?: boolean }) {
  const inv = useInvalidate();

  const list = useListPage({
    tableKey: "signing-key-table-v1",
    sortKeys: Object.values(Types.SigningKeySortBy),
  });
  const { data } = useRead("ListSigningKeys", list.params, {
    placeholderData: keepPreviousData,
  });

  const { mutateAsync: update } = useWrite("UpdateSigningKey", {
    onSuccess: () => {
      // The token list shows the key's name.
      inv(["ListSigningKeys"], ["ListApiTokens"]);
    },
  });

  const { mutateAsync: batchDelete } = useWrite("BatchDeleteSigningKeys", {
    onSuccess: (deleted) => {
      notifications.show({
        message: `Deleted ${deleted.length} signing key${deleted.length === 1 ? "" : "s"}.`,
        color: "green",
      });
      // The delete of a key deletes its api tokens.
      inv(["ListSigningKeys"], ["ListApiTokens"], ["GetCounts"]);
    },
  });

  return (
    <CredentialKeysTable
      entity="Signing Key"
      tableKey="signing-key-table-v1"
      noBorder={noBorder}
      data={data}
      keyColumn={PUBLIC_KEY_COLUMN}
      postQuantumColumn
      // Paged, sorted and searched by Core.
      sortBy={Types.SigningKeySortBy}
      tableSortProps={list.tableSortProps}
      selection={list.selectOptions.state}
      search={{ value: list.search, onSearch: list.setSearch }}
      toolbar={
        <TablePagination
          page={list.page}
          setPage={list.setPage}
          count={data?.length}
        />
      }
      update={update}
      onDelete={(ids) => batchDelete({ ids })}
      create={<CreateSigningKey />}
    />
  );
}
