import {
  DataTable,
  filterBySplit,
  Page,
  SearchInput,
  SortableHeader,
} from "mogh_ui";
import {
  useInvalidate,
  useRead,
  useSetTitle,
  useUser,
  useWrite,
} from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import ConfirmDelete from "@/components/confirm-delete";
import { Box, Button, Group, Menu, Text } from "@mantine/core";
import { notifications } from "@mantine/notifications";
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

  const { data: archivedFilesystems } = useRead("ListArchivedFilesystems", { limit: 0 });
  const { data: archivedNodes } = useRead("ListArchivedNodes", { limit: 0 });
  const { data: archivedEnvironments } = useRead("ListArchivedEnvironments", { limit: 0 });
  const { data: archivedSecrets } = useRead("ListArchivedSecrets", { limit: 0 });
  const isAdmin = useUser().data?.admin ?? false;
  const { data: archivedEncryptionKeys } = useRead(
    "ListArchivedEncryptionKeys",
    { limit: 0 },
    { enabled: isAdmin },
  );
  const { data: archivedSecretProviders } = useRead(
    "ListArchivedSecretProviders",
    { limit: 0 },
    { enabled: isAdmin },
  );
  const { data: archivedFilesystemProviders } = useRead(
    "ListArchivedFilesystemProviders",
    { limit: 0 },
    { enabled: isAdmin },
  );
  const { data: archivedKeyProviders } = useRead(
    "ListArchivedKeyProviders",
    { limit: 0 },
    { enabled: isAdmin },
  );
  const filesystems = useRead("ListFilesystems", { limit: 0 }).data;
  const filesystemName = useMemo(
    () =>
      filesystems && Object.fromEntries(filesystems.map((f) => [f.id, f.name])),
    [filesystems],
  );

  const rows: ArchivedRow[] = useMemo(() => {
    const rows: ArchivedRow[] = [
      ...(archivedFilesystems?.map(({ filesystem, folders, files }) => ({
        type: "Filesystem" as const,
        id: filesystem.id,
        name: filesystem.name,
        location: "",
        archived: filesystem.archived,
        folders,
        files,
      })) ?? []),
      ...(archivedNodes?.map(({ node, parent_name, folders, files }) => ({
        type: node.kind,
        id: node.id,
        name: node.name,
        location: filesystemName?.[node.filesystem] ?? "",
        node,
        parentName: parent_name,
        archived: node.archived,
        folders,
        files,
      })) ?? []),
      ...(archivedEnvironments?.map(({ environment, secrets }) => ({
        type: "Environment" as const,
        id: environment.id,
        name: environment.name,
        location: "",
        archived: environment.archived,
        secrets: Number(secrets),
      })) ?? []),
      ...(archivedSecrets?.map((secret) => ({
        type: "Secret" as const,
        id: secret.id,
        name: secret.name,
        location: secret.environment_name ?? "",
        archived: secret.archived,
      })) ?? []),
      ...(archivedSecretProviders?.map((provider) => ({
        type: "Secret Provider" as const,
        id: provider.id,
        name: provider.name,
        location: provider.kind,
        archived: provider.archived,
      })) ?? []),
      ...(archivedFilesystemProviders?.map((provider) => ({
        type: "Filesystem Provider" as const,
        id: provider.id,
        name: provider.name,
        location: provider.kind,
        archived: provider.archived,
      })) ?? []),
      ...(archivedKeyProviders?.map((provider) => ({
        type: "Key Provider" as const,
        id: provider.id,
        name: provider.name,
        location: provider.kind,
        archived: provider.archived,
      })) ?? []),
      ...(archivedEncryptionKeys?.map((key) => ({
        type: "Encryption Key" as const,
        id: key.id,
        name: key.name,
        location: key.kind,
        archived: key.archived,
      })) ?? []),
    ];
    // Most recently archived first
    return rows.sort((a, b) =>
      (b.archived ?? "").localeCompare(a.archived ?? ""),
    );
  }, [
    archivedFilesystems,
    archivedNodes,
    archivedEnvironments,
    archivedSecrets,
    archivedSecretProviders,
    archivedFilesystemProviders,
    archivedKeyProviders,
    archivedEncryptionKeys,
    filesystemName,
  ]);

  const invalidateArchive = () =>
    inv(
      ["ListArchivedFilesystems"],
      ["ListArchivedNodes"],
      ["ListArchivedEnvironments"],
      ["ListArchivedSecrets"],
      ["ListArchivedEncryptionKeys"],
      ["ListArchivedSecretProviders"],
      ["ListArchivedFilesystemProviders"],
      ["ListArchivedKeyProviders"],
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

  const {
    mutate: restoreKeyProvider,
    isPending: restoreKeyProviderPending,
  } = useWrite("RestoreKeyProvider", {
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
  const {
    mutateAsync: purgeKeyProvider,
    isPending: purgeKeyProviderPending,
  } = useWrite("DeleteKeyProvider", {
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
            environment (and its mappings) will be permanently deleted with
            it.
          </Text>
        ) : (
          <Text>The environment's mappings are deleted with it.</Text>
        );
      }
      case "Secret Provider":
        return (
          <Text>
            The provider's mappings are deleted with it; their environments
            fall back to the remaining chain.
          </Text>
        );
      case "Filesystem Provider":
        return (
          <Text>
            The sourced filesystems are released and become editable through
            the API again. Their files remain.
          </Text>
        );
      default:
        return undefined;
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
      actions={<SearchInput value={search} onSearch={setSearch} />}
    >
      <DataTable
        tableKey="archive-table-v1"
        data={filtered}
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
