import {
  DataTable,
  filterBySplit,
  Page,
  SearchInput,
  SortableHeader,
} from "mogh_ui";
import { useInvalidate, useRead, useSetTitle, useWrite } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import ConfirmDelete from "@/components/confirm-delete";
import { Box, Button, Group, List, Menu, Text } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { RowSelectionState } from "@tanstack/react-table";
import { Types } from "cicada_client";
import { ReactNode, useMemo, useState } from "react";
import { Link } from "react-router-dom";

type ArchivedType =
  | "Filesystem"
  | "Folder"
  | "File"
  | "Environment"
  | "Secret"
  | "Secret Provider"
  | "Filesystem Provider"
  | "Key Provider"
  | "Encryption Key";

/** One row of the unified archive: an archived filesystem, the root
 * of an archived node subtree, an archived secret, or an archived
 * encryption key. */
type ArchivedRow = {
  type: ArchivedType;
  id: string;
  name: string;
  /** Where the item lives: the filesystem name for nodes, the
   * environment for secrets, empty for filesystems. */
  location: string;
  /** The archived node itself, to link the location
   * to the parent folder. */
  node?: Types.NodeListItem;
  /** Name of the folder containing an archived node,
   * unset for nodes at the filesystem root. */
  parentName?: string;
  archived?: string;
  /** What restores / deletes along with the item: for folders the
   * archived folders / files nested underneath, for filesystems all
   * the nodes on the filesystem. */
  folders?: number;
  files?: number;
  /** Secrets in an archived environment (restored / deleted with it). */
  secrets?: number;
};

/** What an archived item carries along, e.g. `2 folders, 3 files`. */
const containsLabel = (row: ArchivedRow) => {
  if (row.type === "Environment") {
    return row.secrets
      ? `${row.secrets} secret${row.secrets === 1 ? "" : "s"}`
      : "Empty";
  }
  if (row.type !== "Folder" && row.type !== "Filesystem") {
    return undefined;
  }
  const parts = [];
  if (row.folders) {
    parts.push(`${row.folders} folder${row.folders === 1 ? "" : "s"}`);
  }
  if (row.files) {
    parts.push(`${row.files} file${row.files === 1 ? "" : "s"}`);
  }
  return parts.length ? parts.join(", ") : "Empty";
};

const TYPE_ICONS: Record<ArchivedType, (props: { size: string }) => ReactNode> =
  {
    Filesystem: ICONS.Filesystem,
    Folder: ICONS.Folder,
    File: ICONS.File,
    Environment: ICONS.Environment,
    Secret: ICONS.Secret,
    "Secret Provider": ICONS.SecretProvider,
    "Filesystem Provider": ICONS.FilesystemProvider,
    "Key Provider": ICONS.KeyProvider,
    "Encryption Key": ICONS.EncryptionKey,
  };

/** Location of an archived node, linking to the parent folder it would
 * restore into, eg. `fs1 / configs`, or to the filesystem root. The
 * parent name ships with the archive listing itself, so no extra
 * request is needed per row. */
function NodeLocationLink({
  node,
  parentName,
  filesystem,
}: {
  node: Types.NodeListItem;
  parentName: string | undefined;
  filesystem: string;
}) {
  const toFolder = node.parent !== 1 && !!parentName;
  const Icon = toFolder ? ICONS.Folder : ICONS.Filesystem;
  return (
    <Group
      renderRoot={(props) => (
        <Link
          to={`/filesystems/${node.filesystem}${toFolder ? `/${node.parent}` : ""}`}
          {...props}
        />
      )}
      gap="xs"
      wrap="nowrap"
      w="fit-content"
      className="hover-underline"
    >
      <Icon size="1rem" />
      <Text>
        {filesystem}
        {toFolder ? ` / ${parentName}` : ""}
      </Text>
    </Group>
  );
}

export default function ArchivePage() {
  useSetTitle("Archive");

  const inv = useInvalidate();

  // One request for the whole archive: names, locations and
  // counts resolve server side, the admin-only sections are
  // included only for admins, and the listing arrives sorted
  // most recently archived first.
  const { data: archive } = useRead("ListArchive", {});

  const rows: ArchivedRow[] = useMemo(
    () =>
      archive?.map((entry): ArchivedRow => {
        switch (entry.type) {
          case "Filesystem": {
            const { filesystem, folders, files } = entry.item;
            return {
              type: "Filesystem",
              id: filesystem.id,
              name: filesystem.name,
              location: "",
              archived: filesystem.archived,
              folders,
              files,
            };
          }
          case "Node": {
            const { node, filesystem_name, parent_name, folders, files } =
              entry.item;
            return {
              type: node.kind,
              id: node.id,
              name: node.name,
              location: filesystem_name,
              node,
              parentName: parent_name,
              archived: node.archived,
              folders,
              files,
            };
          }
          case "Environment": {
            const { environment, secrets } = entry.item;
            return {
              type: "Environment",
              id: environment.id,
              name: environment.name,
              location: "",
              archived: environment.archived,
              secrets: Number(secrets),
            };
          }
          case "Secret":
            return {
              type: "Secret",
              id: entry.item.id,
              name: entry.item.name,
              location: entry.item.environment_name ?? "",
              archived: entry.item.archived,
            };
          case "SecretProvider":
            return {
              type: "Secret Provider",
              id: entry.item.id,
              name: entry.item.name,
              location: entry.item.kind,
              archived: entry.item.archived,
            };
          case "FilesystemProvider":
            return {
              type: "Filesystem Provider",
              id: entry.item.id,
              name: entry.item.name,
              location: entry.item.kind,
              archived: entry.item.archived,
            };
          case "KeyProvider":
            return {
              type: "Key Provider",
              id: entry.item.id,
              name: entry.item.name,
              location: entry.item.kind,
              archived: entry.item.archived,
            };
          case "EncryptionKey":
            return {
              type: "Encryption Key",
              id: entry.item.id,
              name: entry.item.name,
              location: entry.item.kind,
              archived: entry.item.archived,
            };
        }
      }) ?? [],
    [archive],
  );

  const invalidateArchive = () =>
    inv(
      ["ListArchive"],
      ["ListFilesystems"],
      ["ListNodes"],
      ["ListSecrets"],
      ["ListEnvironments"],
      ["ListEncryptionKeys"],
      ["ListSecretProviders"],
      ["ListSecretMappings"],
      ["ListFilesystemProviders"],
      ["ListKeyProviders"],
      ["GetFilesystem"],
    );

  const { mutate: restoreFilesystem, isPending: restoreFilesystemPending } =
    useWrite("RestoreFilesystem", {
      onSuccess: (filesystem) => {
        notifications.show({
          message: `Restored filesystem ${filesystem.name}.`,
          color: "green",
        });
        invalidateArchive();
      },
    });
  const { mutate: restoreNode, isPending: restoreNodePending } = useWrite(
    "RestoreNode",
    {
      onSuccess: (restored) => {
        notifications.show({
          message: `Restored ${restored.length} node${restored.length === 1 ? "" : "s"}.`,
          color: "green",
        });
        invalidateArchive();
      },
    },
  );
  const { mutate: restoreEnvironment, isPending: restoreEnvironmentPending } =
    useWrite("RestoreEnvironment", {
      onSuccess: (environment) => {
        notifications.show({
          message: `Restored environment ${environment.name}.`,
          color: "green",
        });
        invalidateArchive();
      },
    });
  const { mutate: restoreSecret, isPending: restoreSecretPending } = useWrite(
    "RestoreSecret",
    {
      onSuccess: (secret) => {
        notifications.show({
          message: `Restored secret ${secret.name}.`,
          color: "green",
        });
        invalidateArchive();
      },
    },
  );

  const {
    mutate: restoreSecretProvider,
    isPending: restoreSecretProviderPending,
  } = useWrite("RestoreSecretProvider", {
    onSuccess: (provider) => {
      notifications.show({
        message: `Restored secret provider ${provider.name}.`,
        color: "green",
      });
      invalidateArchive();
    },
  });

  const {
    mutate: restoreFilesystemProvider,
    isPending: restoreFilesystemProviderPending,
  } = useWrite("RestoreFilesystemProvider", {
    onSuccess: (provider) => {
      notifications.show({
        message: `Restored filesystem provider ${provider.name}.`,
        color: "green",
      });
      invalidateArchive();
    },
  });

  const { mutate: restoreKeyProvider, isPending: restoreKeyProviderPending } =
    useWrite("RestoreKeyProvider", {
      onSuccess: (provider) => {
        notifications.show({
          message: `Restored key provider ${provider.name}.`,
          color: "green",
        });
        invalidateArchive();
      },
    });

  const {
    mutate: restoreEncryptionKey,
    isPending: restoreEncryptionKeyPending,
  } = useWrite("RestoreEncryptionKey", {
    onSuccess: (key) => {
      notifications.show({
        message: `Restored encryption key ${key.name}.`,
        color: "green",
      });
      invalidateArchive();
    },
  });

  const purged = (name: string) => {
    notifications.show({
      message: `Permanently deleted ${name}.`,
      color: "green",
    });
    invalidateArchive();
  };
  const { mutateAsync: purgeFilesystem, isPending: purgeFilesystemPending } =
    useWrite("DeleteFilesystem", {
      onSuccess: (filesystem) => purged(`filesystem ${filesystem.name}`),
    });
  const { mutateAsync: purgeNode, isPending: purgeNodePending } = useWrite(
    "DeleteNode",
    {
      onSuccess: (deleted) =>
        purged(`${deleted.length} node${deleted.length === 1 ? "" : "s"}`),
    },
  );
  const { mutateAsync: purgeEnvironment, isPending: purgeEnvironmentPending } =
    useWrite("DeleteEnvironment", {
      onSuccess: (environment) => purged(`environment ${environment.name}`),
    });
  const { mutateAsync: purgeSecret, isPending: purgeSecretPending } = useWrite(
    "DeleteSecret",
    {
      onSuccess: (secret) => purged(`secret ${secret.name}`),
    },
  );
  const {
    mutateAsync: purgeSecretProvider,
    isPending: purgeSecretProviderPending,
  } = useWrite("DeleteSecretProvider", {
    onSuccess: (provider) => purged(`secret provider ${provider.name}`),
  });
  const {
    mutateAsync: purgeFilesystemProvider,
    isPending: purgeFilesystemProviderPending,
  } = useWrite("DeleteFilesystemProvider", {
    onSuccess: (provider) => purged(`filesystem provider ${provider.name}`),
  });
  const { mutateAsync: purgeKeyProvider, isPending: purgeKeyProviderPending } =
    useWrite("DeleteKeyProvider", {
      onSuccess: (provider) => purged(`key provider ${provider.name}`),
    });
  const {
    mutateAsync: purgeEncryptionKey,
    isPending: purgeEncryptionKeyPending,
  } = useWrite("DeleteEncryptionKey", {
    onSuccess: (key) => purged(`encryption key ${key.name}`),
  });
  const purgePending =
    purgeFilesystemPending ||
    purgeNodePending ||
    purgeEnvironmentPending ||
    purgeSecretPending ||
    purgeSecretProviderPending ||
    purgeFilesystemProviderPending ||
    purgeKeyProviderPending ||
    purgeEncryptionKeyPending;

  // Scopes the loading spinner to the row actually being restored.
  const [restoringId, setRestoringId] = useState<string | null>(null);
  const restore = (row: ArchivedRow) => {
    setRestoringId(row.id);
    switch (row.type) {
      case "Filesystem":
        return restoreFilesystem({ id: row.id });
      case "Environment":
        return restoreEnvironment({ id: row.id });
      case "Secret":
        return restoreSecret({ id: row.id });
      case "Secret Provider":
        return restoreSecretProvider({ id: row.id });
      case "Filesystem Provider":
        return restoreFilesystemProvider({ id: row.id });
      case "Key Provider":
        return restoreKeyProvider({ id: row.id });
      case "Encryption Key":
        return restoreEncryptionKey({ id: row.id });
      default:
        return restoreNode({ id: row.id });
    }
  };
  const restorePending =
    restoreFilesystemPending ||
    restoreNodePending ||
    restoreEnvironmentPending ||
    restoreSecretPending ||
    restoreSecretProviderPending ||
    restoreFilesystemProviderPending ||
    restoreKeyProviderPending ||
    restoreEncryptionKeyPending;

  const purge = async (row: ArchivedRow) => {
    switch (row.type) {
      case "Filesystem":
        return await purgeFilesystem({ id: row.id });
      case "Environment":
        return await purgeEnvironment({ id: row.id });
      case "Secret":
        return await purgeSecret({ id: row.id });
      case "Secret Provider":
        return await purgeSecretProvider({ id: row.id });
      case "Filesystem Provider":
        return await purgeFilesystemProvider({ id: row.id });
      case "Key Provider":
        return await purgeKeyProvider({ id: row.id });
      case "Encryption Key":
        return await purgeEncryptionKey({ id: row.id });
      default:
        return await purgeNode({ id: row.id });
    }
  };

  const purgeInfo = (row: ArchivedRow) => {
    switch (row.type) {
      case "Filesystem": {
        const count = (row.folders ?? 0) + (row.files ?? 0);
        return count ? (
          <Text>
            The {count} item{count === 1 ? "" : "s"} on the filesystem will be
            permanently deleted with it.
          </Text>
        ) : undefined;
      }
      case "Folder": {
        const count = (row.folders ?? 0) + (row.files ?? 0);
        return count ? (
          <Text>
            The {count} archived item{count === 1 ? "" : "s"} inside the folder
            will be permanently deleted with it.
          </Text>
        ) : undefined;
      }
      case "Environment": {
        return row.secrets ? (
          <Text>
            The {row.secrets} secret{row.secrets === 1 ? "" : "s"} in the
            environment (and its mappings) will be permanently deleted with it.
          </Text>
        ) : (
          <Text>The environment's mappings are deleted with it.</Text>
        );
      }
      case "Secret Provider":
        return (
          <Text>
            The provider's mappings are deleted with it; their environments fall
            back to the remaining chain.
          </Text>
        );
      case "Filesystem Provider":
        return (
          <Text>
            The sourced filesystems are released and become editable through the
            API again. Their files remain.
          </Text>
        );
      default:
        return undefined;
    }
  };

  // Batch actions on the selected rows: the batch endpoint for each
  // archived type, hit once per type present in the selection.
  const batchRestoreNodes = useWrite("BatchRestoreNodes").mutateAsync;
  const batchRestores: Record<
    ArchivedType,
    (params: { ids: string[] }) => Promise<unknown>
  > = {
    Filesystem: useWrite("BatchRestoreFilesystems").mutateAsync,
    Folder: batchRestoreNodes,
    File: batchRestoreNodes,
    Environment: useWrite("BatchRestoreEnvironments").mutateAsync,
    Secret: useWrite("BatchRestoreSecrets").mutateAsync,
    "Secret Provider": useWrite("BatchRestoreSecretProviders").mutateAsync,
    "Filesystem Provider": useWrite("BatchRestoreFilesystemProviders")
      .mutateAsync,
    "Key Provider": useWrite("BatchRestoreKeyProviders").mutateAsync,
    "Encryption Key": useWrite("BatchRestoreEncryptionKeys").mutateAsync,
  };
  const batchDeleteNodes = useWrite("BatchDeleteNodes").mutateAsync;
  const batchDeletes: typeof batchRestores = {
    Filesystem: useWrite("BatchDeleteFilesystems").mutateAsync,
    Folder: batchDeleteNodes,
    File: batchDeleteNodes,
    Environment: useWrite("BatchDeleteEnvironments").mutateAsync,
    Secret: useWrite("BatchDeleteSecrets").mutateAsync,
    "Secret Provider": useWrite("BatchDeleteSecretProviders").mutateAsync,
    "Filesystem Provider": useWrite("BatchDeleteFilesystemProviders")
      .mutateAsync,
    "Key Provider": useWrite("BatchDeleteKeyProviders").mutateAsync,
    "Encryption Key": useWrite("BatchDeleteEncryptionKeys").mutateAsync,
  };

  /** Cross-type order for batch actions: providers restore before
   * their dependents (an encryption key restore requires its key
   * provider active). Purges reuse the order, though theirs is
   * order-independent (already-cascaded ids are tolerated).
   * MUST list every ArchivedType — the compiler does not enforce
   * completeness, and a missing type's ids are silently never
   * sent. */
  const TYPE_ORDER: ArchivedType[] = [
    "Filesystem Provider",
    "Key Provider",
    "Secret Provider",
    "Encryption Key",
    "Filesystem",
    "Environment",
    "Folder",
    "File",
    "Secret",
  ];

  const [selected, setSelected] = useState<RowSelectionState>({});
  const selectedRows = useMemo(
    () => rows.filter((row) => selected[row.id]),
    [rows, selected],
  );
  const [batchPending, setBatchPending] = useState(false);
  const batch = async (
    endpoints: typeof batchRestores,
    message: (count: number) => string,
  ) => {
    const byType = new Map<ArchivedType, string[]>();
    for (const row of selectedRows) {
      byType.set(row.type, [...(byType.get(row.type) ?? []), row.id]);
    }
    setBatchPending(true);
    try {
      for (const type of TYPE_ORDER) {
        const ids = byType.get(type);
        if (ids) {
          await endpoints[type]({ ids });
        }
      }
      // The count is the selection size: for non-admins the batch
      // endpoints silently filter unauthorized ids, so this can
      // overstate what actually happened. Exact counting is not
      // possible anyway — node restores return whole subtrees.
      notifications.show({
        message: message(selectedRows.length),
        color: "green",
      });
      setSelected({});
    } catch {
      // The failing request already raised its own notification;
      // the invalidation below picks up whatever went through.
    } finally {
      setBatchPending(false);
      invalidateArchive();
    }
  };

  const [search, setSearch] = useState("");
  const filtered = filterBySplit(
    rows,
    search,
    (row) => `${row.name} ${row.location} ${row.parentName ?? ""} ${row.type}`,
  );

  // Right click context menu on archive rows.
  const [contextMenu, setContextMenu] = useState<{
    row: ArchivedRow;
    x: number;
    y: number;
  } | null>(null);
  const [purgeTarget, setPurgeTarget] = useState<ArchivedRow | null>(null);

  return (
    <Page
      title="Archive"
      icon={ICONS.Archive}
      actions={
        <Group>
          <Button
            onClick={() =>
              batch(
                batchRestores,
                (count) => `Restored ${count} item${count === 1 ? "" : "s"}.`,
              )
            }
            loading={batchPending}
            disabled={!selectedRows.length}
            leftSection={<ICONS.Restore size="1rem" />}
            variant="light"
          >
            Restore
          </Button>
          <ConfirmDelete
            action="Permanently Delete"
            entityType={selectedRows.length === 1 ? "Item" : "Items"}
            name=""
            info={
              <>
                <Text fw="bold" fz="lg">
                  To Delete:
                </Text>
                <List>
                  {selectedRows.map((row) => (
                    <List.Item key={row.id}>
                      {row.type}: {row.name}
                    </List.Item>
                  ))}
                </List>
              </>
            }
            onConfirm={() =>
              batch(
                batchDeletes,
                (count) =>
                  `Permanently deleted ${count} item${count === 1 ? "" : "s"}.`,
              )
            }
            loading={batchPending}
            disabled={!selectedRows.length}
          />
          <SearchInput value={search} onSearch={setSearch} />
        </Group>
      }
    >
      <DataTable
        tableKey="archive-table-v1"
        data={filtered}
        selectOptions={{
          selectKey: (row) => row.id,
          state: [selected, setSelected],
        }}
        onRowContextMenu={(row, e) => {
          e.preventDefault();
          setContextMenu({ row, x: e.clientX, y: e.clientY });
        }}
        columns={[
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Name" />
            ),
            accessorKey: "name",
            cell: ({ row }) => {
              const Icon = TYPE_ICONS[row.original.type];
              return (
                <Group gap="sm" wrap="nowrap">
                  <Icon size="1rem" />
                  <Text>{row.original.name}</Text>
                </Group>
              );
            },
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Type" />
            ),
            accessorKey: "type",
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Location" />
            ),
            accessorKey: "location",
            cell: ({ row }) =>
              row.original.node ? (
                <NodeLocationLink
                  node={row.original.node}
                  parentName={row.original.parentName}
                  filesystem={row.original.location}
                />
              ) : (
                row.original.location || (
                  <Text c="dimmed" span>
                    —
                  </Text>
                )
              ),
          },
          {
            header: "Contains",
            accessorKey: "folders",
            enableSorting: false,
            cell: ({ row }) => {
              const label = containsLabel(row.original);
              return (
                label &&
                (label === "Empty" ? (
                  <Text c="dimmed" span>
                    Empty
                  </Text>
                ) : (
                  label
                ))
              );
            },
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Archived At" />
            ),
            accessorKey: "archived",
            cell: ({ row }) =>
              row.original.archived &&
              new Date(row.original.archived).toLocaleString(),
          },
          {
            header: "Actions",
            accessorKey: "id",
            cell: ({ row }) => (
              <Group wrap="nowrap">
                <Button
                  onClick={() => restore(row.original)}
                  loading={restorePending && restoringId === row.original.id}
                  disabled={restorePending && restoringId !== row.original.id}
                  leftSection={<ICONS.Restore size="1rem" />}
                  variant="light"
                >
                  Restore
                </Button>
                <ConfirmDelete
                  iconOnly
                  action="Permanently Delete"
                  entityType={row.original.type}
                  name={row.original.name}
                  info={purgeInfo(row.original)}
                  onConfirm={() => purge(row.original)}
                  loading={purgePending}
                />
              </Group>
            ),
          },
        ]}
      />

      <Menu
        opened={contextMenu !== null}
        onClose={() => setContextMenu(null)}
        position="bottom-start"
        shadow="md"
      >
        <Menu.Target>
          {/* Invisible anchor placed at the cursor position of the right click. */}
          <Box
            pos="fixed"
            left={contextMenu?.x ?? 0}
            top={contextMenu?.y ?? 0}
          />
        </Menu.Target>
        <Menu.Dropdown>
          <Menu.Item
            leftSection={<ICONS.Restore size="1rem" />}
            onClick={() => contextMenu && restore(contextMenu.row)}
          >
            Restore
          </Menu.Item>
          <Menu.Item
            color="red"
            leftSection={<ICONS.Delete size="1rem" />}
            onClick={() => contextMenu && setPurgeTarget(contextMenu.row)}
          >
            Permanently Delete
          </Menu.Item>
        </Menu.Dropdown>
      </Menu>

      <ConfirmDelete
        action="Permanently Delete"
        entityType={purgeTarget?.type}
        name={purgeTarget?.name ?? ""}
        info={purgeTarget ? purgeInfo(purgeTarget) : undefined}
        onConfirm={async () => purgeTarget && (await purge(purgeTarget))}
        loading={purgePending}
        opened={purgeTarget !== null}
        onClose={() => setPurgeTarget(null)}
      />
    </Page>
  );
}
