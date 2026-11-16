import {
  CopyButton,
  DataTable,
  hexColorByIntention,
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
import { ENTITY_PATHS } from "@/lib/entity-paths";
import { ICONS } from "@/lib/icons";
import {
  Anchor,
  Badge,
  Button,
  Group,
  Stack,
  Text,
  Tooltip,
} from "@mantine/core";
import { Types } from "cicada_client";
import { useMemo } from "react";
import { Link } from "react-router-dom";
import { notifications } from "@mantine/notifications";
import ResourceLink from "@/components/resource-link";
import { has } from "@/lib/capabilities";

/** A row's key in the table. A mapped name has no id (Core leaves it
 * empty: it is no stored secret), so it is keyed by its name, unique
 * among the environment's rows (a stored secret outranks a mapped
 * name it shares, which is then listed once, stored). */
export function secretRowKey(row: Types.SecretListItem): string {
  return row.mapped ? `mapped:${row.environment}/${row.name}` : row.id;
}

/** The page of `ListSecrets`' answer. */
const listedSecrets = (response: Types.ListSecretsResponse) => response.secrets;

/**
 * The local secrets table of one environment (the environment
 * page's secrets section): the filter is fixed to the environment,
 * and creates are locked to it.
 *
 * Besides the stored secrets, it lists the names the environment's
 * own secret mappings serve (`mapped`) in the order and pages Core
 * gives them. Such a row is read only: it has no id to edit, delete,
 * checkpoint or select it by, and its value lives in the remote
 * store (the full environment's env file shows it). A badge names
 * the mapping serving it. A mapping Core could not read is named
 * above the table: its names are missing from the rows.
 */
export default function SecretsTable({
  environment,
  capabilities,
}: {
  /** The environment id. */
  environment: string;
  /** The capabilities the client holds on the environment (the
   * page's `GetEnvironment` record carries them): every listed
   * secret is in it. */
  capabilities: Types.Capability[];
}) {
  const inv = useInvalidate();
  const access = { capabilities };
  const read = has(access, "secret:read");
  const create = has(access, "secret:create");
  const update = has(access, "secret:update");
  const remove = has(access, "secret:delete");
  // A mapping's page takes `mapping:list` on its environment, this
  // one (an environment lists its own mappings' names only).
  const openMappings = has(access, "mapping:list");

  const list = useEntityList({
    list: "ListSecrets",
    params: { environments: [environment] },
    rows: listedSecrets,
    tableKey: "environment-secrets-table-v2",
    sortKeys: Object.values(Types.SecretSortBy),
    deps: [environment],
    batchDelete: "BatchDeleteSecrets",
    noun: { singular: "Secret" },
    archives: true,
  });
  const { table } = list;
  const unread = list.response?.unread_mappings ?? [];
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
          selectKey: secretRowKey,
          // The selection serves the batch delete: only rows the
          // client can delete are selectable, never a mapped name
          // (no id: it is no stored secret).
          canSelectRow: (row) => remove && !row.original.mapped,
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
                {row.original.mapped ? (
                  <MappedName secret={row.original} link={openMappings} />
                ) : (
                  <ResourceLink
                    type="Secret"
                    id={row.original.id}
                    resource={row.original}
                  />
                )}
                <CopyButton content={row.original.name} label="secret name" />
              </Group>
            ),
          },
          {
            header: "Data",
            accessorKey: "id",
            // A mapped value lives in the remote store.
            cell: ({ row }) =>
              !row.original.mapped && (
                <EditSecretModal
                  id={row.original.id}
                  name={row.original.name}
                  environment={row.original.environment_name ?? ""}
                  encryptionKey={row.original.encryption_key}
                  encryptionKeyName={row.original.encryption_key_name}
                  read={read}
                  update={update}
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
                  name={row.original.encryption_key_name}
                />
              ) : (
                ""
              ),
          },
          {
            header: "Description",
            accessorKey: "description",
            cell: ({ row }) => {
              // A mapped name has no description of its own.
              if (row.original.mapped) return null;
              if (!update) {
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
    [table, read, update, remove, openMappings],
  );

  return (
    <>
      <ListToolbar
        list={list}
        create={create && <CreateSecret environment={environment} />}
        canDelete={remove}
      >
        {/* The env file shows the values: it takes `secret:read`. */}
        {read && (
          <EnvFileModal
            environment={environment}
            // Saving creates and updates secrets, and archives the
            // ones left out when asked to.
            write={create && update}
            deleteUnlisted={remove}
          />
        )}
      </ListToolbar>
      {unread.length > 0 && (
        <Stack gap={4}>
          {unread.map((mapping) => (
            <UnreadMapping
              key={mapping.mapping}
              mapping={mapping}
              link={openMappings}
            />
          ))}
        </Stack>
      )}
      {Table}

      <SharedTextUpdate data={updateMenuData} setData={setUpdateMenuData} />
    </>
  );
}

/** A mapping's page, where the client may open it. */
const mappingPath = (id: string) => `${ENTITY_PATHS.SecretMapping}/${id}`;

/** A mapped name: the name (no link, it has no page of its own) and
 * a badge naming the mapping serving it, a link to the mapping
 * where the client may open it. */
function MappedName({
  secret,
  link,
}: {
  secret: Types.SecretListItem;
  link: boolean;
}) {
  const name = secret.mapping_name || "Mapping";
  const badge = {
    variant: "light",
    color: "gray",
    size: "sm",
    tt: "none",
    leftSection: <ICONS.SecretMapping size="0.8rem" />,
  } as const;
  return (
    <Group gap="xs" wrap="nowrap">
      <Group gap="xs" wrap="nowrap">
        <ICONS.Secret size="1rem" color={hexColorByIntention("None")} />
        <Text span>{secret.name}</Text>
      </Group>
      <Tooltip label="Served by this secret mapping (read only).">
        {link && secret.mapping ? (
          <Badge
            {...badge}
            component={Link}
            to={mappingPath(secret.mapping)}
            style={{ cursor: "pointer" }}
          >
            {name}
          </Badge>
        ) : (
          <Badge {...badge}>{name}</Badge>
        )}
      </Tooltip>
    </Group>
  );
}

/** A mapping Core could not read, in one sentence (its failure on
 * hover): its names are missing from the rows. */
function UnreadMapping({
  mapping,
  link,
}: {
  mapping: Types.UnreadSecretMapping;
  link: boolean;
}) {
  return (
    <Tooltip label={mapping.error} multiline maw={400}>
      <Text c="red" fz="sm" w="fit-content">
        Mapping{" "}
        {link ? (
          <Anchor component={Link} to={mappingPath(mapping.mapping)} inherit>
            {mapping.mapping_name}
          </Anchor>
        ) : (
          <b>{mapping.mapping_name}</b>
        )}{" "}
        could not be read.
      </Text>
    </Tooltip>
  );
}
