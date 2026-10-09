import { ListToolbar, useEntityList } from "@/components/entity-list";
import { DataTable, fmtUpperCamelcase, SortableHeader, Page } from "mogh_ui";
import InitializeEncryptionKey from "@/components/initialize-encryption-key";
import CreateEncryptionKey from "@/create/encryption-key";
import { useSetTitle, useUser } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { ListColumn, timestampColumns } from "@/lib/list";
import { Types } from "cicada_client";
import { Badge, Group, Text } from "@mantine/core";
import ResourceLink from "@/components/resource-link";
import { useMemo } from "react";

const EncryptionKeysPage = () => {
  useSetTitle("Encryption Keys");
  return (
    <Page title="Encryption Keys" icon={ICONS.EncryptionKey}>
      <EncryptionKeysTable />
    </Page>
  );
};

export default EncryptionKeysPage;

/** The encryption keys list, optionally narrowed to the ones on
 * one key provider (the provider page's keys section). */
export function EncryptionKeysTable({
  provider,
}: {
  provider?: Types.KeyProviderRecord;
}) {
  const isAdmin = useUser().data?.admin ?? false;

  const list = useEntityList({
    list: "ListEncryptionKeys",
    params: { provider: provider?.id },
    tableKey: provider
      ? "provider-encryption-keys-table-v2"
      : "encryption-keys-table-v3",
    sortKeys: Object.values(Types.EncryptionKeySortBy),
    // The page and selection belong to one provider's listing.
    deps: [provider?.id],
    batchDelete: "BatchDeleteEncryptionKeys",
    noun: { singular: "Encryption Key" },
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
        columns={[
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Name" />
            ),
            id: Types.EncryptionKeySortBy.Name,
            accessorKey: "name",
            cell: ({ row }) => (
              <Group gap="xs" wrap="nowrap">
                <ResourceLink
                  type="EncryptionKey"
                  id={row.original.id}
                  resource={row.original}
                />
                {row.original.default && <Badge variant="light">Default</Badge>}
                {row.original.app && <Badge variant="light">App</Badge>}
                {row.original.kms && <Badge variant="light">KMS</Badge>}
                {Number(row.original.unrotated_app_secrets ?? 0) > 0 && (
                  <Badge color="yellow" variant="light">
                    {row.original.unrotated_app_secrets} unrotated
                  </Badge>
                )}
              </Group>
            ),
          },
          // Where the key lives: the key provider of an External
          // key, else the local kind. Says nothing on a provider's
          // own page, where every key is External on that provider.
          ...(provider
            ? []
            : [
                {
                  header: ({ column }) => (
                    <SortableHeader column={column} title="Provider" />
                  ),
                  id: Types.EncryptionKeySortBy.Kind,
                  accessorKey: "kind",
                  cell: ({ row }) =>
                    row.original.provider ? (
                      <ResourceLink
                        type="KeyProvider"
                        id={row.original.provider}
                      />
                    ) : (
                      <Text size="sm" c="dimmed">
                        {fmtUpperCamelcase(row.original.kind)}
                      </Text>
                    ),
                } satisfies ListColumn<Types.EncryptionKeyEntity>,
              ]),
          {
            // Initialized comes from Core's in-memory key cache,
            // not a database column: no server sort key.
            header: ({ column }) => (
              <SortableHeader column={column} title="Status" />
            ),
            accessorKey: "initialized",
            enableSorting: false,
            cell: ({ row }) =>
              row.original.initialized ? (
                <Badge color="green.8">Ready</Badge>
              ) : !isAdmin ? (
                // Initializing is admin only.
                <Badge color="red">Uninitialized</Badge>
              ) : (
                <InitializeEncryptionKey
                  key_id={row.original.id}
                  target={({ onClick }) => (
                    <Badge
                      color="red"
                      onClick={(e) => {
                        e.stopPropagation();
                        onClick?.();
                      }}
                      style={{ cursor: "pointer" }}
                    >
                      Uninitialized
                    </Badge>
                  )}
                />
              ),
          },
          ...timestampColumns<Types.EncryptionKeyEntity>(
            Types.EncryptionKeySortBy,
            { createdDescFirst: false },
          ),
        ]}
      />
    ),
    [table, isAdmin, provider],
  );

  return (
    <>
      <ListToolbar
        list={list}
        // An archived provider takes no new keys (restore it first).
        create={
          isAdmin &&
          !provider?.archived && <CreateEncryptionKey provider={provider} />
        }
        canDelete={isAdmin}
      />
      {Table}
    </>
  );
}
