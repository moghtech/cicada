import { ListToolbar, useEntityList } from "@/components/entity-list";
import { DataTable, fmtUpperCamelcase, SortableHeader, Page } from "mogh_ui";
import InitializeEncryptionKey from "@/components/initialize-encryption-key";
import PartLink from "@/components/part-link";
import CreateEncryptionKey from "@/create/encryption-key";
import { kindInitializable } from "@/kinds/encryption-key";
import { useSetTitle, useSplitKeyParts, waitingParts } from "@/lib/hooks";
import { allows, holds, useMyAccess } from "@/lib/access";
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
 * one provider (the provider page's keys section). */
export function EncryptionKeysTable({
  provider,
}: {
  provider?: Types.ProviderRecord;
}) {
  // The client's capabilities decide the actions (admins hold them
  // all).
  const access = useMyAccess();
  // A key on a provider references it: creating one there takes
  // `provider:attach` on it too. An archived provider takes no new
  // keys (restore it first).
  const canCreate =
    holds(access, "encryption_key:create") &&
    (!provider ||
      (!provider.archived && allows(access, "provider:attach", provider.id)));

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
        selectOptions={{
          ...table.selectOptions,
          // The selection serves the batch archive: the keys the
          // client may archive. The app key is an admin's, a key
          // holding the kms flag takes custody of it (Core refuses a
          // batch holding one, 403).
          canSelectRow: (row) =>
            allows(access, "encryption_key:delete", row.original.id) &&
            (access.admin || !row.original.app) &&
            (!row.original.kms ||
              allows(access, "encryption_key:custody", row.original.id)),
        }}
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
          // Where the key lives: the provider of an External key,
          // else the local kind. Says nothing on a provider's own
          // page, where every key is External on that provider.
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
                        type="Provider"
                        id={row.original.provider}
                        name={row.original.provider_name}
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
              ) : (
                <UninitializedStatus encryptionKey={row.original} />
              ),
          },
          ...timestampColumns<Types.EncryptionKeyEntity>(
            Types.EncryptionKeySortBy,
            { createdDescFirst: false },
          ),
        ]}
      />
    ),
    [table, access, provider],
  );

  return (
    <>
      <ListToolbar
        list={list}
        create={canCreate && <CreateEncryptionKey provider={provider} />}
        canDelete={holds(access, "encryption_key:delete")}
      />
      {Table}
    </>
  );
}

/** An uninitialized key's status: a badge opening its Initialize, to
 * a client holding `encryption_key:initialize` on it, for a kind that
 * takes key material (a Disk or Database key that failed to load, eg.
 * its file gone, shows the plain badge: no Initialize changes it). A
 * Split key names the parts it waits for instead, each linking to its
 * page (which offers its Initialize); its combined key is the
 * fallback. */
function UninitializedStatus({
  encryptionKey,
}: {
  encryptionKey: Types.EncryptionKeyEntity;
}) {
  const access = useMyAccess();
  const { parts, pending } = useSplitKeyParts(encryptionKey);
  const waiting = waitingParts(parts);
  if (pending) return <Badge color="red">Uninitialized</Badge>;
  if (waiting.length > 0) {
    return (
      <Group gap="xs" wrap="nowrap">
        <Badge color="red">Uninitialized</Badge>
        <Text size="sm" c="dimmed">
          awaits
        </Text>
        {waiting.map((part) => (
          <PartLink key={part.id} part={part} />
        ))}
      </Group>
    );
  }
  return kindInitializable(encryptionKey.kind) &&
    allows(access, "encryption_key:initialize", encryptionKey.id) ? (
    <InitializeEncryptionKey
      encryptionKey={encryptionKey}
      target={UninitializedTarget}
    />
  ) : (
    <Badge color="red">Uninitialized</Badge>
  );
}

/** An uninitialized key's badge, opening its Initialize. */
function UninitializedTarget({ onClick }: { onClick?: () => void }) {
  return (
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
  );
}
