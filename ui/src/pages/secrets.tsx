import {
  DataTable,
  filterBySplit,
  Page,
  SearchInput,
  SharedTextUpdate,
  SortableHeader,
  useSharedTextUpdateData,
} from "mogh_ui";
import CreateSecret from "@/create/secret";
import EditSecretModal from "@/components/edit-secret-modal";
import { useInvalidate, useRead, useSetTitle, useWrite } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { Button, List, Text } from "@mantine/core";
import { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { RowSelectionState } from "@tanstack/react-table";
import ConfirmDelete from "@/components/confirm-delete";
import { notifications } from "@mantine/notifications";
import ResourceLink from "@/components/resource-link";
import EnvironmentSelector, {
  EnvironmentMultiSelector,
} from "@/components/environment-selector";

export default function SecretsPage() {
  useSetTitle("Secrets");

  const inv = useInvalidate();

  // Environment filter, synced to the url query
  // (`/secrets?environments=a,b`). Empty shows all.
  const [searchParams, setSearchParams] = useSearchParams();
  const environments = useMemo(
    () => searchParams.get("environments")?.split(",").filter(Boolean) ?? [],
    [searchParams],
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
  const { data } = useRead("ListSecrets", { environments });
  // Per environment read / write access of the current user.
  const { data: environmentAccess } = useRead("ListEnvironments", {});
  const canWrite = (environment: string) =>
    environmentAccess?.find((e) => e.name === environment)?.write ?? false;
  const byId = useMemo(
    () => data && Object.fromEntries(data.map((ok) => [ok.id, ok.name])),
    [data],
  );

  const [selected, setSelected] = useState<RowSelectionState>({});
  const selectedIds = useMemo(() => Object.keys(selected), [selected]);

  const { mutate: updateSecret } = useWrite("UpdateSecret", {
    onSuccess: (secret) => {
      notifications.show({ message: "Updated secret.", color: "green" });
      inv(["ListSecrets"], ["GetSecret", { id: secret.id }]);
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

  const [search, setSearch] = useState("");
  const secrets = filterBySplit(
    data,
    search,
    (secret) => `${secret.name} ${secret.environment}`,
  );
  const [updateMenuData, setUpdateMenuData] = useSharedTextUpdateData();

  return (
    <Page
      title="Secrets"
      icon={ICONS.Secret}
      actions={
        <>
          <CreateSecret />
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
          <EnvironmentMultiSelector
            value={environments}
            onChange={setEnvironments}
            placeholder="All environments"
            w={{ base: "100%", sm: 300 }}
          />
          <SearchInput value={search} onSearch={setSearch} />
        </>
      }
    >
      <DataTable
        tableKey="secrets-table-v1"
        data={secrets}
        selectOptions={{
          selectKey: (row) => row.id,
          state: [selected, setSelected],
          // Despite the name, this is tanstack's `enableRowSelection`:
          // only rows the user can write (delete) are selectable.
          disableRow: (row) => canWrite(row.original.environment),
        }}
        columns={[
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Name" />
            ),
            accessorKey: "name",
            cell: ({ row }) => (
              <ResourceLink type="Secret" id={row.original.id} />
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Environment" />
            ),
            accessorKey: "environment",
            cell: ({ row }) =>
              !canWrite(row.original.environment) ? (
                <Text>{row.original.environment}</Text>
              ) : (
                <EnvironmentSelector
                  // Uncontrolled: typing edits locally, the change is
                  // committed on select / Enter / blur. The key resets
                  // the field when the secret's environment updates.
                  key={row.original.environment}
                  defaultValue={row.original.environment}
                  onOptionSubmit={(environment) =>
                    environment !== row.original.environment &&
                    updateSecret({ id: row.original.id, environment })
                  }
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      const environment = e.currentTarget.value.trim();
                      if (
                        environment &&
                        environment !== row.original.environment
                      ) {
                        updateSecret({ id: row.original.id, environment });
                      }
                    }
                  }}
                  onBlur={(e) => {
                    const environment = e.currentTarget.value.trim();
                    if (
                      environment &&
                      environment !== row.original.environment
                    ) {
                      updateSecret({ id: row.original.id, environment });
                    }
                  }}
                  onClick={(e) => e.stopPropagation()}
                  styles={{ input: { width: 150 } }}
                />
              ),
          },
          {
            header: "Data",
            accessorKey: "id",
            cell: ({ row }) => (
              <EditSecretModal
                id={row.original.id}
                name={row.original.name}
                environment={row.original.environment}
                write={canWrite(row.original.environment)}
              />
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Encryption Key" />
            ),
            accessorKey: "encryption_key",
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
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Created At" />
            ),
            accessorKey: "created_at",
            cell: ({ row }) =>
              new Date(row.original.created_at).toLocaleString(),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Updated At" />
            ),
            accessorKey: "updated_at",
            cell: ({ row }) =>
              new Date(row.original.updated_at).toLocaleString(),
          },
        ]}
      />

      <SharedTextUpdate data={updateMenuData} setData={setUpdateMenuData} />
    </Page>
  );
}
