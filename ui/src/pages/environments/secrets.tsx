import {
  CopyButton,
  DataTable,
  SharedTextUpdate,
  SortableHeader,
  useSharedTextUpdateData,
} from "mogh_ui";
import CreateSecret from "@/create/secret";
import EditSecretModal from "@/components/edit-secret-modal";
import EnvFileModal from "@/components/env-file-modal";
import { ListToolbar, useEntityList } from "@/components/entity-list";
import { useInvalidate, useWrite } from "@/lib/hooks";
import { timestampColumns } from "@/lib/list";
import { Button, Group, Text } from "@mantine/core";
import { Types } from "cicada_client";
import { useMemo } from "react";
import { notifications } from "@mantine/notifications";
import ResourceLink from "@/components/resource-link";

/** The local secrets table of one environment (the environment
 * page's secrets section): the filter is fixed to the environment,
 * and creates are locked to it. */
export default function SecretsTable({
  environment,
  write,
}: {
  /** The environment id. */
  environment: string;
  /** The user's write access to the environment (the page's
   * `GetEnvironment` record carries it): every listed secret is in
   * it. */
  write: boolean;
}) {
  const inv = useInvalidate();

  const list = useEntityList({
    list: "ListSecrets",
    params: { environments: [environment] },
    tableKey: "environment-secrets-table-v2",
    sortKeys: Object.values(Types.SecretSortBy),
    deps: [environment],
    batchDelete: "BatchDeleteSecrets",
    noun: { singular: "Secret" },
    archives: true,
  });
  const { table } = list;
  const { mutate: updateSecret } = useWrite("UpdateSecret", {
    onSuccess: (secret) => {
      notifications.show({ message: "Updated secret.", color: "green" });
      inv(
        ["ListSecrets"],
        ["ListEnvironments"],
        ["GetSecret", { id: secret.id }],
      );
    },
  });

  const [updateMenuData, setUpdateMenuData] = useSharedTextUpdateData();

  // Memoized on the (debounced) query result: search keystrokes
  // re-render the page, but the table only re-renders when its
  // rows, selection, or environment access change.
  const Table = useMemo(
    () => (
      <DataTable
        {...table}
        selectOptions={{
          ...table.selectOptions,
          // Only rows the user can write (delete) are selectable.
          canSelectRow: () => write,
        }}
        columns={[
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Name" />
            ),
            id: Types.SecretSortBy.Name,
            accessorKey: "name",
            cell: ({ row }) => (
              <Group gap="xs" wrap="nowrap" justify="space-between">
                <ResourceLink
                  type="Secret"
                  id={row.original.id}
                  resource={row.original}
                />
                <CopyButton content={row.original.name} label="secret name" />
              </Group>
            ),
          },
          {
            header: "Data",
            accessorKey: "id",
            cell: ({ row }) => (
              <EditSecretModal
                id={row.original.id}
                name={row.original.name}
                environment={row.original.environment_name ?? ""}
                write={write}
              />
            ),
          },
          {
            // The key column shows the key's name, which lives on
            // another table: no server sort key, so not sortable.
            header: ({ column }) => (
              <SortableHeader column={column} title="Encryption Key" />
            ),
            accessorKey: "encryption_key",
            enableSorting: false,
            cell: ({ row }) =>
              row.original.encryption_key ? (
                <ResourceLink
                  type="EncryptionKey"
                  id={row.original.encryption_key}
                />
              ) : (
                ""
              ),
          },
          {
            header: "Description",
            accessorKey: "description",
            cell: ({ row }) => {
              if (!write) {
                return (
                  <Text className="text-ellipsis" maw={{ base: 200, lg: 300 }}>
                    {row.original.description || (
                      <Text c="dimmed" span>
                        No description
                      </Text>
                    )}
                  </Text>
                );
              }
              return (
                <Button
                  className="text-ellipsis"
                  onClick={() => {
                    setUpdateMenuData({
                      title: `${row.original.name} - Description`,
                      value: row.original.description ?? "",
                      placeholder: "Input description...",
                      onUpdate: (description) => {
                        if (row.original.description === description) {
                          return;
                        }
                        updateSecret({
                          id: row.original.id,
                          description,
                        });
                      },
                    });
                  }}
                  w={{ base: 200, lg: 300 }}
                  justify="start"
                >
                  {row.original.description || (
                    <Text c="dimmed">Add a description</Text>
                  )}
                </Button>
              );
            },
          },
          ...timestampColumns<Types.SecretListItem>(Types.SecretSortBy),
        ]}
      />
    ),
    [table, write],
  );

  return (
    <>
      <ListToolbar
        list={list}
        create={write && <CreateSecret environment={environment} />}
      >
        <EnvFileModal environment={environment} write={write} />
      </ListToolbar>
      {Table}

      <SharedTextUpdate data={updateMenuData} setData={setUpdateMenuData} />
    </>
  );
}
