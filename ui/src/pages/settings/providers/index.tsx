import { ListToolbar, useEntityList } from "@/components/entity-list";
import { DataTable, SortableHeader } from "mogh_ui";
import CreateProvider from "@/create/provider";
import ServesBadges from "@/components/provider-serves";
import { kindLabel, SERVES_LABELS } from "@/kinds/provider";
import { useSetTitle } from "@/lib/hooks";
import { allows, holds, useMyAccess } from "@/lib/access";
import { timestampColumns } from "@/lib/list";
import { providerServes } from "@/lib/provider";
import { Badge, Select, Stack, Text } from "@mantine/core";
import { Types } from "cicada_client";
import ResourceLink from "@/components/resource-link";
import { useMemo, useState } from "react";

/** The Kind filter's options. */
const KINDS = Object.values(Types.ProviderKind).map((value) => ({
  value,
  label: kindLabel(value),
}));

/** The Serves filter's options. */
const SERVES = Object.values(Types.ProviderResource).map((value) => ({
  value,
  label: SERVES_LABELS[value],
}));

/** The Providers tab of the Settings page: the connections to
 * external systems, listed to the clients holding `provider:list`
 * (the tab's gate). */
const SettingsProviders = () => {
  useSetTitle("Providers");

  const access = useMyAccess();

  // The server side filters: one kind, or the kinds serving one
  // resource type.
  const [kind, setKind] = useState<Types.ProviderKind | undefined>();
  const [serves, setServes] = useState<Types.ProviderResource | undefined>();

  const list = useEntityList({
    list: "ListProviders",
    params: { kind, serves },
    tableKey: "providers-table-v1",
    sortKeys: Object.values(Types.ProviderSortBy),
    // The page and selection belong to one filtered listing.
    deps: [kind, serves],
    batchDelete: "BatchDeleteProviders",
    noun: { singular: "Provider" },
    archives: true,
    invalidate: [
      "ListEncryptionKeys",
      "ListSecretMappings",
      "ListEnvironments",
      "ListFilesystems",
      "GetFilesystem",
    ],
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
          // The selection serves the batch archive: the providers the
          // client may archive.
          canSelectRow: (row) =>
            allows(access, "provider:delete", row.original.id),
        }}
        columns={[
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Name" />
            ),
            id: Types.ProviderSortBy.Name,
            accessorKey: "name",
            cell: ({ row }) => (
              <ResourceLink
                type="Provider"
                id={row.original.id}
                resource={row.original}
              />
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Kind" />
            ),
            id: Types.ProviderSortBy.Kind,
            accessorKey: "kind",
            cell: ({ row }) => kindLabel(row.original.kind),
          },
          {
            // Derived from the kind: no server sort key of its own.
            header: "Serves",
            accessorKey: "serves",
            enableSorting: false,
            cell: ({ row }) => (
              <ServesBadges serves={providerServes(row.original)} size="xs" />
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Endpoint" />
            ),
            id: Types.ProviderSortBy.Endpoint,
            accessorKey: "endpoint",
            cell: ({ row }) => (
              <Text size="sm" className="text-ellipsis" maw={340}>
                {row.original.endpoint}
              </Text>
            ),
          },
          {
            header: "Credential",
            accessorKey: "credential_set",
            enableSorting: false,
            cell: ({ row }) =>
              row.original.credential_set ? (
                <Badge variant="light">Encrypted on database</Badge>
              ) : row.original.jwt_path ? (
                <Badge variant="light" color="teal">
                  Workload identity
                </Badge>
              ) : row.original.token_path || row.original.certificate_path ? (
                <Badge variant="light" color="gray">
                  Files on Core host
                </Badge>
              ) : (
                <Badge variant="light" color="gray">
                  None
                </Badge>
              ),
          },
          ...timestampColumns<Types.ProviderRecord>(Types.ProviderSortBy, {
            createdDescFirst: false,
          }),
        ]}
      />
    ),
    [table, access],
  );

  return (
    <Stack>
      <ListToolbar
        list={list}
        create={holds(access, "provider:create") && <CreateProvider />}
        canDelete={holds(access, "provider:delete")}
        deleteNote="A provider with encryption keys on it cannot be deleted. Its mappings stop resolving and its sourced filesystems stop syncing until it is permanently deleted."
      >
        <Select
          aria-label="Kind"
          placeholder="Any kind"
          data={KINDS}
          value={kind ?? null}
          onChange={(value) =>
            setKind((value as Types.ProviderKind | null) ?? undefined)
          }
          clearable
          w={170}
        />
        <Select
          aria-label="Serves"
          placeholder="Serves anything"
          data={SERVES}
          value={serves ?? null}
          onChange={(value) =>
            setServes((value as Types.ProviderResource | null) ?? undefined)
          }
          clearable
          w={190}
        />
      </ListToolbar>
      {Table}
    </Stack>
  );
};

export default SettingsProviders;
