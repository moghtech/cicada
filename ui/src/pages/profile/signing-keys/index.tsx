import { keepPreviousData } from "@tanstack/react-query";
import { CopyButton, SortableHeader } from "mogh_ui";
import { useInvalidate, useRead, useWrite } from "@/lib/hooks";
import { type ListColumn, useListPage } from "@/lib/list";
import { publicKeyExcerpt } from "@/lib/signing-key";
import { Types } from "cicada_client";
import { notifications } from "@mantine/notifications";
import { Group, Text, Tooltip } from "@mantine/core";
import CreateSigningKey from "@/create/signing-key";
import { CredentialKeyTable } from "../credential-keys";

/** The public key: an excerpt telling the keys apart, the whole key
 * on hover and to copy. */
const PUBLIC_KEY_COLUMN: ListColumn<Types.SigningKeyRecord> = {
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
 * managed like the api keys next to it. */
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
      list.setSelected({});
    },
  });

  return (
    <CredentialKeyTable
      entity="Signing Key"
      tableKey="signing-key-table-v1"
      noBorder={noBorder}
      list={list}
      data={data}
      sortBy={Types.SigningKeySortBy}
      keyColumn={PUBLIC_KEY_COLUMN}
      update={update}
      onDelete={(ids) => batchDelete({ ids })}
      create={<CreateSigningKey />}
    />
  );
}
