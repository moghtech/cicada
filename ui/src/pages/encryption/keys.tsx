import { TablePagination } from "@/components/pagination";
import { keepPreviousData } from "@tanstack/react-query";
import {
  DataTable,
  fmtUpperCamelcase,
  SearchInput,
  SortableHeader,
  Page,
} from "mogh_ui";
import InitializeEncryptionKey from "@/components/initialize-encryption-key";
import CreateEncryptionKey from "@/create/encryption-key";
import {
  useInvalidate,
  useRead,
  useSetTitle,
  useUser,
  useWrite,
} from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { ListColumn, timestampColumns, useListPage } from "@/lib/list";
import { Types } from "cicada_client";
import { Badge, Group, Text } from "@mantine/core";
import ResourceLink from "@/components/resource-link";
import { useMemo } from "react";
import { notifications } from "@mantine/notifications";
import BatchDelete from "@/components/batch-delete";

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
  const inv = useInvalidate();
  const isAdmin = useUser().data?.admin ?? false;

  const tableKey = provider
    ? "provider-encryption-keys-table-v2"
    : "encryption-keys-table-v3";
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
    sortKeys: Object.values(Types.EncryptionKeySortBy),
    // The page and selection belong to one provider's listing.
    deps: [provider?.id],
  });
  const { data } = useRead(
    "ListEncryptionKeys",
    { ...params, provider: provider?.id },
    {
      placeholderData: keepPreviousData,
    },
  );
  const { mutateAsync: batchDelete } = useWrite("BatchDeleteEncryptionKeys", {
    onSuccess: (deleted) => {
      notifications.show({
        message: `Deleted ${deleted.length} encryption key${deleted.length === 1 ? "" : "s"}.`,
        color: "green",
      });
      inv(["ListEncryptionKeys"]);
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
    [data, isAdmin, provider, selectOptions, tableKey, tableSortProps],
  );

  return (
    <>
      <Group>
        {/* An archived provider takes no new keys (restore it first). */}
        {isAdmin && !provider?.archived && (
          <CreateEncryptionKey provider={provider} />
        )}
        {isAdmin && (
          <BatchDelete
            entity="Encryption Key"
            items={data}
            selectedIds={selectedIds}
            onDelete={(ids) => batchDelete({ ids })}
            note="The keys move to the Archive, where they can be restored or permanently deleted."
          />
        )}
        <SearchInput value={search} onSearch={setSearch} />

        <TablePagination page={page} setPage={setPage} count={data?.length} />
      </Group>
      {Table}
    </>
  );
}
