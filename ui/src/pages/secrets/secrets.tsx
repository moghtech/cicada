import {
  CopyButton,
  DataTable,
  type DataTableFeatures,
  SearchInput,
  SharedTextUpdate,
  SortableHeader,
  useSharedTextUpdateData,
} from "mogh_ui";
import CreateSecret from "@/create/secret";
import EditSecretModal from "@/components/edit-secret-modal";
import EnvFileModal from "@/components/env-file-modal";
import { useInvalidate, useRead, useSetTitle, useWrite } from "@/lib/hooks";
import { timestampColumns, useListPage } from "@/lib/list";
import { Button, Group, List, Text } from "@mantine/core";
import { Types } from "cicada_client";
import { useMemo } from "react";
import { useSearchParams } from "react-router-dom";
import type { ColumnDef } from "@tanstack/react-table";
import ConfirmDelete from "@/components/confirm-delete";
import { notifications } from "@mantine/notifications";
import ResourceLink from "@/components/resource-link";
import { EnvironmentMultiSelector } from "@/components/environment-selector";
import { TablePagination } from "@/components/pagination";
import { keepPreviousData } from "@tanstack/react-query";

/** The environment column of the standalone secrets tab (on an
 * environment page the environment is given by context). */
const ENVIRONMENT_COLUMN: ColumnDef<
  DataTableFeatures,
  Types.SecretListItem,
  unknown
> = {
  header: ({ column }) => (
    <SortableHeader column={column} title="Environment" />
  ),
  id: Types.SecretSortBy.Environment,
  accessorKey: "environment_name",
  cell: ({ row }) => (
    <ResourceLink
      type="Environment"
      id={row.original.environment}
      // The derived name is empty when the listing skipped the
      // lookup; the link then reads the environment itself.
      resource={
        row.original.environment_name
          ? { name: row.original.environment_name }
          : undefined
      }
    />
  ),
};

export default function SecretsPage({
  environment,
}: {
  /** Restrict the table to one environment (the environment
   * page's local secrets list): the filter is fixed, and creates
   * are locked to it. */
  environment?: string;
}) {
  useSetTitle(environment ? undefined : "Secrets");

  const inv = useInvalidate();

  // Environment filter (by id), synced to the url query
  // (`/secrets?environments=a,b`) — except on an environment page,
  // where the filter is the page's environment. Empty shows all.
  const [searchParams, setSearchParams] = useSearchParams();
  const environments = useMemo(
    () =>
      environment
        ? [environment]
        : (searchParams.get("environments")?.split(",").filter(Boolean) ?? []),
    [searchParams, environment],
  );
  const setEnvironments = (environments: string[]) =>
    setSearchParams(
      (params) => {
        if (environments.length) {
          params.set("environments", environments.join(","));
        } else {
          params.delete("environments");
        }
        return params;
      },
      { replace: true },
    );
  const tableKey = environment
    ? "environment-secrets-table-v2"
    : "secrets-table-v2";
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
    sortKeys: Object.values(Types.SecretSortBy),
    deps: [environments],
  });
  const { data } = useRead(
    "ListSecrets",
    { environments, ...params },
    { placeholderData: keepPreviousData },
  );
  // Per environment read / write access of the current user.
  const { data: environmentAccess } = useRead("ListEnvironments", { limit: 0 });
  const canWrite = (environment: string) =>
    environmentAccess?.find((e) => e.id === environment)?.write ?? false;
  const byId = useMemo(
    () => data && Object.fromEntries(data.map((ok) => [ok.id, ok.name])),
    [data],
  );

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

  const { mutateAsync: batchDelete } = useWrite("BatchDeleteSecrets", {
    onSuccess: (deleted) => {
      notifications.show({
        message: `Deleted ${deleted.length} secret${deleted.length === 1 ? "" : "s"}.`,
        color: "green",
      });
      inv(["ListSecrets"]);
      setSelected({});
    },
  });

  const [updateMenuData, setUpdateMenuData] = useSharedTextUpdateData();

  // Memoized on the (debounced) query result: search keystrokes
  // re-render the page, but the table only re-renders when its
  // rows, selection, or environment access change.
  const Table = useMemo(
    () => (
      <DataTable
        tableKey={tableKey}
        data={data ?? []}
        {...tableSortProps}
        selectOptions={{
          ...selectOptions,
          // Despite the name, this is tanstack's `enableRowSelection`:
          // only rows the user can write (delete) are selectable.
          disableRow: (row) => canWrite(row.original.environment),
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
          ...(environment ? [] : [ENVIRONMENT_COLUMN]),
          {
            header: "Data",
            accessorKey: "id",
            cell: ({ row }) => (
              <EditSecretModal
                id={row.original.id}
                name={row.original.name}
                environment={row.original.environment_name ?? ""}
                write={canWrite(row.original.environment)}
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
              if (!canWrite(row.original.environment)) {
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
    [data, selectOptions, environmentAccess, tableSortProps],
  );

  return (
    <>
      <Group>
        <CreateSecret environment={environment} />
        <ConfirmDelete
          name=""
          entityType="Secrets"
          note="The secrets move to the Archive, where they can be restored or permanently deleted."
          onConfirm={async () => {
            if (selectedIds.length) {
              await batchDelete({ ids: selectedIds });
            }
          }}
          disabled={!selectedIds.length}
          info={
            <>
              <Text fw="bold" fz="lg">
                To Delete:
              </Text>
              <List>
                {selectedIds.map((id) => (
                  <List.Item key={id}>{byId?.[id]}</List.Item>
                ))}
              </List>
            </>
          }
        />

        {environment ? (
          <EnvFileModal
            environment={environment}
            write={canWrite(environment)}
          />
        ) : (
          <EnvironmentMultiSelector
            value={environments}
            onChange={setEnvironments}
            placeholder="All environments"
            w={{ base: "100%", sm: 300 }}
          />
        )}
        <SearchInput value={search} onSearch={setSearch} />

        <TablePagination page={page} setPage={setPage} count={data?.length} />
      </Group>
      {Table}

      <SharedTextUpdate data={updateMenuData} setData={setUpdateMenuData} />
    </>
  );
}
