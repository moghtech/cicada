import {
  DataTable,
  filterBySplit,
  Page,
  SearchInput,
  SortableHeader,
} from "mogh_ui";
import {
  useImpliedGroupAccess,
  useInvalidate,
  useRead,
  useSetTitle,
  useWriteAny,
  type WriteAny,
} from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import type { CapabilityName } from "@/lib/capabilities";
import {
  allows,
  allowsSubtree,
  mayName,
  type NamedRead,
  RESTORE_NAMING_RULE,
  useMyAccess,
} from "@/lib/access";
import { kindLabel } from "@/kinds/provider";
import { splitPath } from "@/lib/environment";
import BatchDelete from "@/components/batch-delete";
import EnvironmentPath from "@/components/environment-path";
import ConfirmDelete from "@/components/confirm-delete";
import { Box, Button, Group, Menu, Text, Tooltip } from "@mantine/core";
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
  | "Provider"
  | "Encryption Key";

/** One row of the unified archive: an archived filesystem, the root
 * of an archived node subtree, an archived environment or secret, an
 * archived provider, or an archived encryption key. */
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
  /** The path an archived node had (`certs/ca.pem`), and comes back
   * to on a restore: what its restore and purge are decided by. */
  path?: string;
  archived?: string;
  /** What restores / deletes along with the item: for folders the
   * archived folders / files nested underneath, for filesystems all
   * the nodes on the filesystem. */
  folders?: number;
  files?: number;
  /** Secrets in an archived environment (restored / deleted with it). */
  secrets?: number;
  /** The provider an archived External key lives on (see
   * [BATCH_ORDER]). */
  provider?: string;
  /** An archived key's kms flag: its restore takes the wrap its
   * name gives ([NAMED_READS]). */
  kms?: boolean;
  /** What the capabilities restoring and purging the item are held
   * on: a secret's environment, a node's filesystem, the item itself
   * otherwise. */
  scope: string;
};

/** The capabilities restoring and permanently deleting each archived
 * type take. */
const ARCHIVE_CAPABILITIES: Record<
  ArchivedType,
  { restore: CapabilityName; purge: CapabilityName }
> = {
  Filesystem: { restore: "filesystem:restore", purge: "filesystem:purge" },
  Folder: { restore: "file:restore", purge: "file:purge" },
  File: { restore: "file:restore", purge: "file:purge" },
  Environment: { restore: "environment:restore", purge: "environment:purge" },
  Secret: { restore: "secret:restore", purge: "secret:purge" },
  Provider: { restore: "provider:restore", purge: "provider:purge" },
  "Encryption Key": {
    restore: "encryption_key:restore",
    purge: "encryption_key:purge",
  },
};

/** The read a restore gives a group by the item's name (Core's
 * naming rule, [mayName]): an environment's secrets, a filesystem's
 * files, a kms key's wrap. */
const NAMED_READS: Partial<Record<ArchivedType, NamedRead>> = {
  Environment: "secret:read",
  Filesystem: "file:read",
  "Encryption Key": "encryption_key:wrap",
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
    Provider: ICONS.Provider,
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
  Provider: namedKind({
    label: "provider",
    restore: "RestoreProvider",
    purge: "DeleteProvider",
    batchRestore: "BatchRestoreProviders",
    batchDelete: "BatchDeleteProviders",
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
 * on a provider, or the others). */
type BatchStep = { type: ArchivedType; onProvider?: boolean };

/**
 * The cross-type order of the batch actions, as the references
 * between archived items require. Restores walk it forwards: what
 * an item references comes back first (a provider's credential
 * needs its bootstrap key active, an External key its provider, a
 * filesystem its provider and key, a node its filesystem, a secret
 * its environment). Purges walk it backwards: what references an
 * item goes first (the foreign keys hold a key until everything
 * under it is purged and a provider until its filesystems are, and
 * a provider refuses to go while keys live on it).
 *
 * Keys and providers reference each other (an External key lives on
 * a provider, a provider's credential rests under a bootstrap key),
 * so the keys are split: the ones on a provider restore after the
 * providers, the others before every provider. A provider whose
 * bootstrap key is an External key of the same selection still
 * takes a second batch.
 */
const BATCH_ORDER = completeSteps([
  { type: "Encryption Key", onProvider: false },
  { type: "Provider" },
  { type: "Encryption Key", onProvider: true },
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
  rows: { type: ArchivedType; id: string; provider?: string }[],
): { type: ArchivedType; ids: string[] }[] {
  const steps =
    action === "batchRestore" ? BATCH_ORDER : [...BATCH_ORDER].reverse();
  return steps.flatMap(({ type, onProvider }) => {
    const ids = rows
      .filter(
        (row) =>
          row.type === type &&
          (onProvider === undefined || !!row.provider === onProvider),
      )
      .map((row) => row.id);
    return ids.length ? [{ type, ids }] : [];
  });
}

/** Where an archived node comes back to: its filesystem and the
 * folder it restores into, as `<filesystem>/<folder path>` (eg.
 * `configs/certs`), linking to that folder, or to the filesystem root.
 * The path ships with the archive listing itself, so no extra request
 * is needed per row. */
function NodeLocationLink({
  node,
  path,
  filesystem,
}: {
  node: Types.NodeListItem;
  /** The node's path: its folder is the path without its name. */
  path: string;
  filesystem: string;
}) {
  const folder = splitPath(path).ancestors.join("/");
  const toFolder = node.parent !== 1 && !!folder;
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
      <Text>{toFolder ? `${filesystem}/${folder}` : filesystem}</Text>
    </Group>
  );
}

export default function ArchivePage() {
  useSetTitle("Archive");

  const inv = useInvalidate();
  // Each row's restore and permanent delete take its type's
  // `:restore` / `:purge` where the item lives, `:purge` alone (admins
  // hold them everywhere). An archived node takes them on the path it
  // had, which it comes back to (the filesystem held whole, the
  // node's own path entry, or a folder entry above it), and a folder
  // on everything below it too, as its subtree comes back or goes
  // with it ([allowsSubtree], Core's `allows_tree`).
  const access = useMyAccess();
  const where = (row: ArchivedRow, capability: CapabilityName) =>
    row.node && row.path !== undefined
      ? allowsSubtree(access, capability, row.scope, row.path, row.node.kind)
      : allows(access, capability, row.scope);
  const canRestore = (row: ArchivedRow) =>
    where(row, ARCHIVE_CAPABILITIES[row.type].restore);
  // Purging a key holding the kms flag pauses the Cores wrapped
  // under it for good: an admin's (Core refuses a batch holding one,
  // 403).
  const canPurge = (row: ArchivedRow) =>
    where(row, ARCHIVE_CAPABILITIES[row.type].purge) &&
    (access.admin || row.type !== "Encryption Key" || !row.kms);
  // Why the naming rule refuses the row's restore, if it does: an
  // environment, a filesystem or a kms key coming back gives a group
  // of its name the read, which the client must hold there while
  // implied group access is on.
  const implied = useImpliedGroupAccess();
  const restoreLock = (row: ArchivedRow) => {
    const read = NAMED_READS[row.type];
    if (!read || (row.type === "Encryption Key" && !row.kms)) return undefined;
    return mayName(access, read, row.scope, implied)
      ? undefined
      : RESTORE_NAMING_RULE[read];
  };
  const mayRestore = (row: ArchivedRow) => canRestore(row) && !restoreLock(row);

  // One request for the whole archive: names, locations and
  // counts resolve server side, each kind holds what the client
  // lists of it (Core narrows them), and the listing arrives
  // sorted most recently archived first.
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
              scope: filesystem.id,
            };
          }
          case "Node": {
            const { node, filesystem_name, path, folders, files } = entry.item;
            return {
              type: node.kind,
              id: node.id,
              name: node.name,
              location: filesystem_name,
              node,
              path,
              archived: node.archived,
              folders,
              files,
              scope: node.filesystem,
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
              scope: environment.id,
            };
          }
          case "Secret":
            return {
              type: "Secret",
              id: entry.item.id,
              name: entry.item.name,
              location: entry.item.environment_name ?? "",
              archived: entry.item.archived,
              scope: entry.item.environment,
            };
          case "Provider":
            return {
              type: "Provider",
              id: entry.item.id,
              name: entry.item.name,
              location: kindLabel(entry.item.kind),
              archived: entry.item.archived,
              scope: entry.item.id,
            };
          case "EncryptionKey":
            return {
              type: "Encryption Key",
              id: entry.item.id,
              name: entry.item.name,
              location: entry.item.kind,
              archived: entry.item.archived,
              scope: entry.item.id,
              provider: entry.item.provider,
              kms: entry.item.kms,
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
      ["ListProviders"],
      ["ListSecretMappings"],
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
      case "Provider":
        return (
          <Text>
            The provider's mappings are deleted with it (their environments fall
            back to the remaining chain), and its sourced filesystems are
            released and become editable through the API again (their files
            remain).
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
        (row) => `${row.name} ${row.location} ${row.path ?? ""} ${row.type}`,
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
  // The batch restores leave out the rows the naming rule refuses
  // (Core would skip them too).
  const restorable = selectedRows.filter(mayRestore);
  const purgeable = selectedRows.filter(canPurge);
  const batch = async (
    action: "batchRestore" | "batchDelete",
    message: (count: number) => string,
  ) => {
    // The rows the client can act on alone.
    const rows = action === "batchRestore" ? restorable : purgeable;
    setBatchPending(true);
    try {
      for (const { type, ids } of batchRequests(action, rows)) {
        await batchWrite.write(ARCHIVE_KINDS[type][action], { ids });
      }
      // The count is the rows the client may act on: for non-admins
      // the batch endpoints silently filter unauthorized ids, so this
      // can overstate what actually happened. Exact counting is not
      // possible anyway — node restores return whole subtrees.
      notifications.show({
        message: message(rows.length),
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
            disabled={!restorable.length}
            leftSection={<ICONS.Restore size="1rem" />}
            variant="light"
          >
            Restore
          </Button>
          {rows.some(canPurge) && (
            <BatchDelete
              action="Permanently Delete"
              entity="Item"
              items={purgeable}
              selectedIds={purgeable.map((row) => row.id)}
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
          // Nothing to offer: no empty menu.
          if (mayRestore(row) || canPurge(row)) {
            setContextMenu({ row, x: e.clientX, y: e.clientY });
          }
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
                  path={row.original.path ?? row.original.name}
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
            cell: ({ row }) => {
              const lock = restoreLock(row.original);
              return (
                <Group wrap="nowrap">
                  {canRestore(row.original) && (
                    <Tooltip label={lock} disabled={!lock} multiline maw={300}>
                      {/* A disabled button fires no mouse events: the
                        wrapper carries the tooltip. */}
                      <div>
                        <Button
                          onClick={() => restore(row.original)}
                          loading={
                            restorePending && restoringId === row.original.id
                          }
                          disabled={
                            !!lock ||
                            (restorePending && restoringId !== row.original.id)
                          }
                          leftSection={<ICONS.Restore size="1rem" />}
                          variant="light"
                        >
                          Restore
                        </Button>
                      </div>
                    </Tooltip>
                  )}
                  {canPurge(row.original) && (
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
              );
            },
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
          {contextMenu && mayRestore(contextMenu.row) && (
            <Menu.Item
              leftSection={<ICONS.Restore size="1rem" />}
              onClick={() => restore(contextMenu.row)}
            >
              Restore
            </Menu.Item>
          )}
          {contextMenu && canPurge(contextMenu.row) && (
            <Menu.Item
              color="red"
              leftSection={<ICONS.Delete size="1rem" />}
              onClick={() => setPurgeTarget(contextMenu.row)}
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
