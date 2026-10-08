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
  useWriteAny,
  type WriteAny,
} from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { splitPath } from "@/lib/environment";
import BatchDelete from "@/components/batch-delete";
import EnvironmentPath from "@/components/environment-path";
import ConfirmDelete from "@/components/confirm-delete";
import { Box, Button, Group, Menu, Text } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { RowSelectionState } from "@tanstack/react-table";
import { Types, type WriteResponses } from "cicada_client";
import { ReactNode, useMemo, useState } from "react";
import { Link } from "react-router-dom";

export type ArchivedType =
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
   * environment path for secrets, the parent environment's path
   * for environments (empty for roots), empty for filesystems. */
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
  /** The key provider an archived External key lives on (see
   * [BATCH_ORDER]). */
  keyProvider?: string;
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

type WriteType = Types.WriteRequest["type"];
type WriteParams<T extends WriteType> = Extract<
  Types.WriteRequest,
  { type: T }
>["params"];
/** The write requests taking a list of ids: the batch endpoints. */
type BatchWrite = {
  [T in WriteType]: WriteParams<T> extends { ids: string[] } ? T : never;
}[WriteType];
/** The by-id write requests answering with the named record. */
type NamedWrite = {
  [T in WriteType]: WriteParams<T> extends { id: string }
    ? WriteResponses[T] extends { name: string }
      ? T
      : never
    : never;
}[WriteType];

/** The requests behind an archived type's actions. */
interface ArchiveKind {
  /** Restores one item, resolving to the success message (built
   * from the response: a restore may rename on collision, a node
   * restore returns the subtree). */
  restore: (write: WriteAny, id: string) => Promise<string>;
  /** Permanently deletes one item, resolving to what was deleted
   * (`filesystem foo`) for the `Permanently deleted ...` message. */
  purge: (write: WriteAny, id: string) => Promise<string>;
  /** The batch endpoints for the selection. */
  batchRestore: BatchWrite;
  batchDelete: BatchWrite;
}

/** The actions of a kind whose restore / purge answer with the
 * named record. */
function namedKind({
  label,
  restore,
  purge,
  batchRestore,
  batchDelete,
}: {
  /** The kind in the messages, eg. `filesystem`. */
  label: string;
  restore: NamedWrite;
  purge: NamedWrite;
  batchRestore: BatchWrite;
  batchDelete: BatchWrite;
}): ArchiveKind {
  return {
    restore: async (write, id) =>
      `Restored ${label} ${(await write(restore, { id })).name}.`,
    purge: async (write, id) => `${label} ${(await write(purge, { id })).name}`,
    batchRestore,
    batchDelete,
  };
}

/** Folders and files: node restores / purges cover the subtree. */
const NODE_KIND: ArchiveKind = {
  restore: async (write, id) => {
    const restored = await write("RestoreNode", { id });
    return `Restored ${restored.length} node${restored.length === 1 ? "" : "s"}.`;
  },
  purge: async (write, id) => {
    const deleted = await write("DeleteNode", { id });
    return `${deleted.length} node${deleted.length === 1 ? "" : "s"}`;
  },
  batchRestore: "BatchRestoreNodes",
  batchDelete: "BatchDeleteNodes",
};

export const ARCHIVE_KINDS: Record<ArchivedType, ArchiveKind> = {
  Filesystem: namedKind({
    label: "filesystem",
    restore: "RestoreFilesystem",
    purge: "DeleteFilesystem",
    batchRestore: "BatchRestoreFilesystems",
    batchDelete: "BatchDeleteFilesystems",
  }),
  Folder: NODE_KIND,
  File: NODE_KIND,
  Environment: namedKind({
    label: "environment",
    restore: "RestoreEnvironment",
    purge: "DeleteEnvironment",
    batchRestore: "BatchRestoreEnvironments",
    batchDelete: "BatchDeleteEnvironments",
  }),
  Secret: namedKind({
    label: "secret",
    restore: "RestoreSecret",
    purge: "DeleteSecret",
    batchRestore: "BatchRestoreSecrets",
    batchDelete: "BatchDeleteSecrets",
  }),
  "Secret Provider": namedKind({
    label: "secret provider",
    restore: "RestoreSecretProvider",
    purge: "DeleteSecretProvider",
    batchRestore: "BatchRestoreSecretProviders",
    batchDelete: "BatchDeleteSecretProviders",
  }),
  "Filesystem Provider": namedKind({
    label: "filesystem provider",
    restore: "RestoreFilesystemProvider",
    purge: "DeleteFilesystemProvider",
    batchRestore: "BatchRestoreFilesystemProviders",
    batchDelete: "BatchDeleteFilesystemProviders",
  }),
  "Key Provider": namedKind({
    label: "key provider",
    restore: "RestoreKeyProvider",
    purge: "DeleteKeyProvider",
    batchRestore: "BatchRestoreKeyProviders",
    batchDelete: "BatchDeleteKeyProviders",
  }),
  "Encryption Key": namedKind({
    label: "encryption key",
    restore: "RestoreEncryptionKey",
    purge: "DeleteEncryptionKey",
    batchRestore: "BatchRestoreEncryptionKeys",
    batchDelete: "BatchDeleteEncryptionKeys",
  }),
};

/** One step of the batch actions: the selected rows of `type`
 * (for encryption keys, `onProvider` picks the External keys living
 * on a key provider, or the others). */
type BatchStep = { type: ArchivedType; onProvider?: boolean };

/**
 * The cross-type order of the batch actions, as the references
 * between archived items require. Restores walk it forwards: what
 * an item references comes back first (a provider's credential
 * needs its key active, an External key its key provider, a
 * filesystem its provider and key, a node its filesystem, a secret
 * its environment). Purges walk it backwards: what references an
 * item goes first (the foreign keys hold a key until everything
 * under it is purged and a filesystem provider until its
 * filesystems are, and a key provider refuses to go while keys
 * live on it).
 *
 * Keys and key providers reference each other (an External key
 * lives on a key provider, a provider's credential rests under a
 * bootstrap key), so the keys are split: the ones on a provider
 * restore after the key providers, the others before every
 * provider. A key provider whose bootstrap key is an External key
 * of the same selection still takes a second batch.
 */
const BATCH_ORDER = completeSteps([
  { type: "Encryption Key", onProvider: false },
  { type: "Key Provider" },
  { type: "Encryption Key", onProvider: true },
  { type: "Filesystem Provider" },
  { type: "Secret Provider" },
  { type: "Filesystem" },
  { type: "Environment" },
  { type: "Folder" },
  { type: "File" },
  { type: "Secret" },
]);

type MissingFrom<T extends readonly BatchStep[]> = Exclude<
  ArchivedType,
  T[number]["type"]
>;
/** Checks at compile time that the order lists every ArchivedType:
 * a missing type's ids would silently never be sent. */
function completeSteps<const T extends readonly BatchStep[]>(
  order: T &
    ([MissingFrom<T>] extends [never] ? unknown : { missing: MissingFrom<T> }),
): readonly BatchStep[] {
  return order;
}

/** The batch requests of `action` over the selected rows: one per
 * step of [BATCH_ORDER] holding any (restores forwards, purges
 * backwards). */
export function batchRequests(
  action: "batchRestore" | "batchDelete",
  rows: { type: ArchivedType; id: string; keyProvider?: string }[],
): { type: ArchivedType; ids: string[] }[] {
  const steps =
    action === "batchRestore" ? BATCH_ORDER : [...BATCH_ORDER].reverse();
  return steps.flatMap(({ type, onProvider }) => {
    const ids = rows
      .filter(
        (row) =>
          row.type === type &&
          (onProvider === undefined || !!row.keyProvider === onProvider),
      )
      .map((row) => row.id);
    return ids.length ? [{ type, ids }] : [];
  });
}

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
  // Permanent deletes take an admin (Core refuses anyone else's): a
  // policy writer archives and restores only.
  const isAdmin = useUser().data?.admin ?? false;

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
            const path = environment.path ?? environment.name;
            return {
              type: "Environment",
              id: environment.id,
              name: path,
              // The parent it restores under (refused while the
              // parent is archived itself).
              location: splitPath(path).ancestors.join("/"),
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
              keyProvider: entry.item.provider,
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

  // The request type varies per row, so it is a mutation variable:
  // one mutation each for the row restores, the row purges and
  // the batch actions.
  const restoreWrite = useWriteAny();
  const purgeWrite = useWriteAny();
  const batchWrite = useWriteAny();

  // Scopes the loading spinners to the row actually being acted on.
  const [restoringId, setRestoringId] = useState<string | null>(null);
  const restorePending = restoreWrite.isPending;
  const restore = async (row: ArchivedRow) => {
    setRestoringId(row.id);
    try {
      const message = await ARCHIVE_KINDS[row.type].restore(
        restoreWrite.write,
        row.id,
      );
      notifications.show({ message, color: "green" });
      invalidateArchive();
    } catch {
      // The failing request already raised its own notification.
    }
  };

  const [purgingId, setPurgingId] = useState<string | null>(null);
  const purgePending = purgeWrite.isPending;
  /** Rejects on failure, keeping the confirm modal open. */
  const purge = async (row: ArchivedRow) => {
    setPurgingId(row.id);
    const deleted = await ARCHIVE_KINDS[row.type].purge(
      purgeWrite.write,
      row.id,
    );
    notifications.show({
      message: `Permanently deleted ${deleted}.`,
      color: "green",
    });
    invalidateArchive();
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

  const [search, setSearch] = useState("");
  const filtered = useMemo(
    () =>
      filterBySplit(
        rows,
        search,
        (row) =>
          `${row.name} ${row.location} ${row.parentName ?? ""} ${row.type}`,
      ),
    [rows, search],
  );

  // The selection over the rows the table shows: a search can hide
  // selected rows, which the batch actions must not touch.
  const [selected, setSelected] = useState<RowSelectionState>({});
  const selectedRows = useMemo(
    () => filtered.filter((row) => selected[row.id]),
    [filtered, selected],
  );

  // Batch actions on the selected rows: the batch endpoint for each
  // archived type, hit once per step of the selection in the
  // action's order (see [BATCH_ORDER]).
  const [batchPending, setBatchPending] = useState(false);
  const batch = async (
    action: "batchRestore" | "batchDelete",
    message: (count: number) => string,
  ) => {
    setBatchPending(true);
    try {
      for (const { type, ids } of batchRequests(action, selectedRows)) {
        await batchWrite.write(ARCHIVE_KINDS[type][action], { ids });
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
                "batchRestore",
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
          {isAdmin && (
            <BatchDelete
              action="Permanently Delete"
              entity="Item"
              items={selectedRows}
              selectedIds={selectedRows.map((row) => row.id)}
              label={(row) => `${row.type}: ${row.name}`}
              onDelete={() =>
                batch(
                  "batchDelete",
                  (count) =>
                    `Permanently deleted ${count} item${count === 1 ? "" : "s"}.`,
                )
              }
              loading={batchPending}
            />
          )}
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
                  {row.original.type === "Environment" ? (
                    <EnvironmentPath path={row.original.name} />
                  ) : (
                    <Text>{row.original.name}</Text>
                  )}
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
                {isAdmin && (
                  <ConfirmDelete
                    iconOnly
                    action="Permanently Delete"
                    entityType={row.original.type}
                    name={row.original.name}
                    info={purgeInfo(row.original)}
                    onConfirm={() => purge(row.original)}
                    loading={purgePending && purgingId === row.original.id}
                  />
                )}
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
          {isAdmin && (
            <Menu.Item
              color="red"
              leftSection={<ICONS.Delete size="1rem" />}
              onClick={() => contextMenu && setPurgeTarget(contextMenu.row)}
            >
              Permanently Delete
            </Menu.Item>
          )}
        </Menu.Dropdown>
      </Menu>

      <ConfirmDelete
        action="Permanently Delete"
        entityType={purgeTarget?.type}
        name={purgeTarget?.name ?? ""}
        info={purgeTarget ? purgeInfo(purgeTarget) : undefined}
        onConfirm={async () => purgeTarget && (await purge(purgeTarget))}
        loading={purgePending && purgingId === purgeTarget?.id}
        opened={purgeTarget !== null}
        onClose={() => setPurgeTarget(null)}
      />
    </Page>
  );
}
