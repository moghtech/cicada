import FilesystemSourceLink from "@/components/filesystem-source-link";
import BatchDelete from "@/components/batch-delete";
import ConfirmDelete from "@/components/confirm-delete";
import SyncFilesystem from "@/components/sync-filesystem";
import {
  Config,
  ConfigItem,
  DataTable,
  EntityHeader,
  EntityPage,
  SortableHeader,
} from "mogh_ui";
import CreateNode from "@/create/node";
import {
  parsePerm,
  permError,
  permString,
  RENDERED_SECRETS_WARNING,
  syncFailing,
  validateRemoteEnvironments,
} from "@/lib/filesystem";
import { type SourceLabels, sourceLabels } from "@/kinds/provider";
import RemoteEnvironmentsInput from "@/components/remote-environments-input";
import {
  impliedGroupAccessSubjects,
  useImpliedGroupAccess,
  useInvalidate,
  useRead,
  useSetTitle,
  useWrite,
} from "@/lib/hooks";
import { timestampColumns, useListPage } from "@/lib/list";
import { formatBytes } from "@/lib/format";
import { ICONS } from "@/lib/icons";
import {
  Alert,
  Badge,
  Button,
  Flex,
  Group,
  Select,
  Stack,
  Text,
  TextInput,
} from "@mantine/core";
import { useDraft } from "@/lib/drafts";
import { nodeNameError, validateFilesystemName } from "@/lib/names";
import { checkedRename } from "@/lib/rename";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { useMemo } from "react";
import { useNavigate } from "react-router-dom";
import InterpolationModeSelector from "@/components/interpolation-mode-selector";
import ResourceSelector from "@/components/resource-selector";
import ResourceLink from "@/components/resource-link";
import CheckpointingModeSelector from "@/components/checkpointing-mode-selector";
import {
  CheckpointRetentionInput,
  retentionUpdate,
  retentionValue,
  type RetentionValue,
  useDefaultRetentionInherit,
  useNodeRetentionInherit,
} from "@/components/checkpoint-retention";
import NodeLink from "@/components/node-link";
import NodeBreadcrumbs from "@/components/node-breadcrumbs";
import { useNodeContextMenu } from "@/components/node-context-menu";
import { type CapabilityName, has } from "@/lib/capabilities";
import {
  fileAccess,
  holds,
  mayName,
  NODE_LANDING_RULE,
  nodePath,
  renameNamingRule,
  useMyAccess,
  useNodePath,
} from "@/lib/access";
import { nodeDragSourceProps, nodeDropTargetProps } from "@/lib/node-drag";
import { TablePagination } from "@/components/pagination";
import LogsSection from "@/components/logs-table";
import { keepPreviousData } from "@tanstack/react-query";

/** Marks a pending "back to Local" in the filesystem config
 * draft (the record's provider field has no null); the save
 * handler maps it to `clear_source`. */
const CLEAR_SOURCE = "__clear__";

/** The source rows while the provider's kind is unknown: named for
 * neither kind, and locked (see `kindUnknown`). */
const UNKNOWN_KIND_SOURCE: SourceLabels = {
  repo: {
    label: "Source",
    description: "The repository or remote filesystem.",
    placeholder: "",
  },
  subpath: {
    label: "Path",
    description: "The folder or file to sync. Empty: the root.",
    placeholder: "",
  },
  gitRef: false,
};

/** Why the source rows are locked to a client without
 * `provider:list` (which GetProvider takes, as the docs say). */
const KIND_HIDDEN = "Locked while the provider's kind is hidden.";

/**
 * View model for a folder's Config.
 * `perm` is edited as an octal string like `0o755`.
 */
interface FolderConfig {
  perm: string;
  checkpoint_retention: RetentionValue;
}

/** View model for a filesystem's Config: the record, its retention
 * as its field holds it. */
type FilesystemConfig = Omit<Types.FilesystemRecord, "checkpoint_retention"> & {
  checkpoint_retention: RetentionValue;
};

const FolderPage = ({
  filesystem,
  node,
}: {
  filesystem: Types.FilesystemRecord | undefined;
  /** The folder's metadata (FindNodeMetadata), none on the root. */
  node: Types.NodeListItem | undefined;
}) => {
  useSetTitle((node ? node?.name + " | " : "") + filesystem?.name);

  const nav = useNavigate();
  const inv = useInvalidate();
  const access = useMyAccess();
  const implied = useImpliedGroupAccess();
  const impliedSubjects = impliedGroupAccessSubjects(implied);
  const { mutateAsync: deleteFilesystem, isPending: deleteFilesystemPending } =
    useWrite("DeleteFilesystem", {
      onSuccess: () => {
        inv(["ListFilesystems"], ["ListNodes"]);
        notifications.show({
          message: "Moved filesystem to the Archive.",
          color: "green",
        });
        nav("/filesystems");
      },
    });
  const { mutateAsync: updateFilesystem } = useWrite("UpdateFilesystem", {
    onSuccess: (updated) => {
      // A key change rotates every node, so node reads refresh too.
      inv(
        ["ListFilesystems"],
        ["GetFilesystem"],
        ["ListNodes"],
        ["FindNode"],
        ["FindNodeMetadata"],
      );
      notifications.show({
        message: `Updated filesystem '${updated.name}'.`,
        color: "green",
      });
    },
  });

  // The user's unsaved edits, kept across reloads (`lib/drafts.ts`).
  const [update, setUpdate] = useDraft<Partial<FilesystemConfig>>(
    filesystem && `filesystem-config:${filesystem.id}`,
    {},
  );
  const filesystemOriginal = useMemo<FilesystemConfig | undefined>(
    () =>
      filesystem && {
        ...filesystem,
        checkpoint_retention: retentionValue(filesystem.checkpoint_retention),
      },
    [filesystem],
  );

  const {
    page,
    setPage,
    params: pageParams,
    tableSortProps,
    selected,
    setSelected,
    selectOptions,
  } = useListPage({
    tableKey: "folder-table-v2",
    sortKeys: Object.values(Types.NodeSortBy),
    deps: [filesystem?.id, node?.inode],
    search: false,
  });
  const children =
    useRead(
      "ListNodes",
      {
        filesystem: filesystem?.id!,
        parent: node?.inode ?? 1,
        ...pageParams,
      },
      { enabled: !!filesystem?.id, placeholderData: keepPreviousData },
    ).data ?? [];
  const byId = useMemo(
    () =>
      children && Object.fromEntries(children.map((node) => [node.id, node])),
    [children],
  );
  const { mutateAsync: updateNode } = useWrite("UpdateNode", {
    onSuccess: () => {
      inv(["ListNodes"], ["FindNode"], ["FindNodeMetadata"]);
      notifications.show({
        message: "Saved changes to folder.",
        color: "green",
      });
    },
  });

  // The folder's own config (a folder page, not the root).
  const [folderUpdate, setFolderUpdate] = useDraft<Partial<FolderConfig>>(
    node && `node-config:${node.id}`,
    {},
  );
  const folderOriginal = useMemo<FolderConfig>(
    () => ({
      perm: permString(node?.perm),
      checkpoint_retention: retentionValue(node?.checkpoint_retention),
    }),
    [node],
  );
  // What the folder's empty retention takes: a folder above, the
  // filesystem, or Cicada's default.
  const folderRetentionInherit = useNodeRetentionInherit(node, filesystem);
  // What the filesystem's empty retention takes: Cicada's default.
  const filesystemRetentionInherit = useDefaultRetentionInherit();
  const { mutateAsync: deleteFolder, isPending: deleteFolderPending } =
    useWrite("DeleteNode", {
      onSuccess: () => {
        inv(["ListNodes"]);
        nav(`/filesystems/${node?.filesystem}/${node?.parent ?? 1}`);
      },
    });

  // Drop ids whose nodes are gone from the listing (deleted / moved
  // via the context menu, which doesn't touch the selection state).
  const selectedIds = useMemo(
    () => Object.keys(selected).filter((id) => byId?.[id]),
    [selected, byId],
  );

  const { mutateAsync: batchDelete } = useWrite("BatchDeleteNodes", {
    onSuccess: (deleted) => {
      notifications.show({
        message: `Moved ${deleted.length} node${deleted.length === 1 ? "" : "s"} to the Archive.`,
        color: "green",
      });
      inv(["ListNodes"]);
      setSelected({});
    },
  });

  const nodeContextMenu = useNodeContextMenu();

  const { mutateAsync: moveNode } = useWrite("MoveNode", {
    onSuccess: () => {
      notifications.show({ message: "Moved node.", color: "green" });
      inv(["ListNodes"], ["FindNode"], ["FindNodeMetadata"]);
    },
  });

  // The capabilities the client holds decide what the page offers,
  // node by node ([fileAccess]): the filesystem record marks the
  // whole-filesystem grants, the client's path entries the rest, by
  // each node's path (the folder's own, its children's below it).
  // Without any file write the page is view only.
  const files = fileAccess(access, filesystem);
  const { path, parent: parentPath } = useNodePath(node);
  const childPath = (child: Types.NodeListItem) =>
    path === undefined ? undefined : nodePath(path, child.name);
  // A create in the folder takes `file:create` covering what lands
  // in it.
  const canCreate = files.below("file:create", path);
  const canUpdate = files.on("file:update", path);
  // The folder's own rename takes `file:rename` and `file:read` on
  // it and everything below it, and `file:create` covering its new
  // path, in the same parent folder (Core's landing rule).
  const holdsRename =
    !!node && files.subtree("file:rename", path, Types.NodeKind.Folder);
  const canRename =
    holdsRename &&
    files.subtree("file:read", path, Types.NodeKind.Folder) &&
    files.below("file:create", parentPath);
  // A child's move (drag and drop) takes `file:move` and `file:read`
  // on it (a folder's contents included), and `file:create` covering
  // the folder it is dropped into; its delete `file:delete` on it
  // and its contents.
  const mayDrag = (child: Types.NodeListItem) =>
    files.subtree("file:move", childPath(child), child.kind) &&
    files.subtree("file:read", childPath(child), child.kind);
  const mayDropIn = (child: Types.NodeListItem) =>
    files.below("file:create", childPath(child));
  const mayDelete = (child: Types.NodeListItem) =>
    files.subtree("file:delete", childPath(child), child.kind);
  // Any node tree write anywhere in the filesystem opens the context
  // menu, which decides each action by the node; any delete offers
  // the batch delete over the children it reaches.
  const NODE_WRITES: CapabilityName[] = [
    "file:create",
    "file:rename",
    "file:move",
    "file:delete",
  ];
  const anyWrite = NODE_WRITES.some((capability) => files.anywhere(capability));
  const anyDelete = files.anywhere("file:delete");
  // A filesystem sourced from a provider changes at the source: the
  // node write controls are disabled.
  const managed = !!filesystem?.provider;
  // The node tree takes writes: create and copy (`file:create`),
  // rename (`file:rename`), move, drag and drop included
  // (`file:move`), delete (`file:delete`), permissions
  // (`file:update`).
  const local = !managed;
  // The root page deletes the filesystem itself, a folder page the
  // folder, with everything below it.
  const canDeleteHere = node
    ? files.subtree("file:delete", path, Types.NodeKind.Folder) && local
    : has(filesystem, "filesystem:delete");
  // The filesystem's own settings: its name (devices mount it by
  // name) takes `filesystem:rename`, its key and its defaults
  // `filesystem:update`, its source and a manual sync
  // `filesystem:source` (the file capabilities are not enough). A
  // group named like the filesystem reads it without a policy, so
  // while implied group access is on a new name takes what that
  // group gets there too (Core's naming rule, [mayName]).
  const named =
    !!filesystem && mayName(access, "file:read", filesystem.id, implied);
  const canRenameFilesystem = has(filesystem, "filesystem:rename") && named;
  // Said once the client's access is in: until then its read is
  // unknown.
  const renameLocked =
    has(filesystem, "filesystem:rename") &&
    !named &&
    (access.loaded || access.admin);
  const canUpdateFilesystem = has(filesystem, "filesystem:update");
  const canSource = has(filesystem, "filesystem:source");
  // Files still encrypted under a key other than the filesystem's:
  // an unfinished / failed filesystem key rotation, an unhealthy
  // state finished by saving the filesystem's key again.
  const unrotated = Number(filesystem?.unrotated_nodes ?? 0);
  // The page's resource for the logs: the folder, or on the root page
  // the filesystem itself (whose logs include every node's).
  const logsTarget = node?.id ?? filesystem?.id;
  // Whether the source config rows show: the draft provider (an
  // explicit null in the update marks a pending "back to Local").
  const showSource =
    update.provider === undefined
      ? !!filesystem?.provider
      : update.provider !== CLEAR_SOURCE;
  // The draft provider's kind decides the source rows: a git ref,
  // or a Cicada source's remote environments. Read on the root page
  // alone (the one holding the source rows), and only with
  // `provider:list`, which GetProvider takes: a client without it
  // never learns the kind.
  const draftProvider = showSource
    ? (update.provider ?? filesystem?.provider)
    : undefined;
  const kind = useRead(
    "GetProvider",
    { id: draftProvider ?? "" },
    {
      enabled:
        !!draftProvider && node === undefined && holds(access, "provider:list"),
    },
  ).data?.kind;
  // Without the kind (hidden, or still loading) the rows of one kind
  // are locked: neither a git ref nor remote environments are
  // offered, and the shared rows are named for neither kind.
  const kindUnknown = showSource && kind === undefined;
  const kindHidden =
    kindUnknown && access.loaded && !holds(access, "provider:list");
  const source = kindUnknown ? UNKNOWN_KIND_SOURCE : sourceLabels(kind);
  const cicada = kind === Types.ProviderKind.Cicada;
  const environments =
    update.source_environments ?? filesystem?.source_environments ?? [];
  const environmentsError = cicada
    ? validateRemoteEnvironments(environments)
    : null;
  // Rendered files hold secrets and never interpolate here.
  const rendered = cicada && environments.length > 0;

  return (
    <EntityPage
      backTo={
        node
          ? `/filesystems/${node.filesystem}${node.parent === 1 ? "" : "/" + node.parent}`
          : "/filesystems"
      }
      breadcrumbs={<NodeBreadcrumbs filesystem={filesystem} node={node} />}
    >
      <EntityHeader
        name={node?.name ?? filesystem?.name}
        state={node ? "Folder" : "Filesystem"}
        status={<FilesystemSourceLink filesystem={filesystem} />}
        icon={node ? ICONS.Folder : ICONS.Filesystem}
        intent={unrotated > 0 || syncFailing(filesystem) ? "Warning" : "Good"}
        onRename={
          node
            ? canRename && local
              ? checkedRename(nodeNameError, (name) =>
                  updateNode({ id: node.id, name }),
                )
              : undefined
            : canRenameFilesystem && filesystem
              ? checkedRename(validateFilesystemName, (name) =>
                  updateFilesystem({ id: filesystem.id, name }),
                )
              : undefined
        }
        action={
          canDeleteHere && (
            <ConfirmDelete
              entityType={node ? "Folder" : "Filesystem"}
              name={node ? node.name : (filesystem?.name ?? "")}
              note="The item moves to the Archive."
              onConfirm={async () =>
                node
                  ? deleteFolder({ id: node.id })
                  : filesystem && deleteFilesystem({ id: filesystem.id })
              }
              loading={node ? deleteFolderPending : deleteFilesystemPending}
              iconOnly
            />
          )
        }
      />
      {renameLocked && (
        <Text c="dimmed" fz="sm">
          {renameNamingRule("file:read", implied)}
        </Text>
      )}
      {/* The folder's rename held, the rest of its rule lacked. */}
      {holdsRename && !canRename && local && (
        <Text c="dimmed" fz="sm">
          {NODE_LANDING_RULE}
        </Text>
      )}
      {filesystem && unrotated > 0 && (
        <Alert color="yellow" title="Encryption key rotation unfinished">
          <Stack gap="xs" align="start">
            <Text size="sm">
              {unrotated} file{unrotated === 1 ? " is" : "s are"} still
              encrypted under a different key than the filesystem's
              {filesystem.encryption_key
                ? ". Finish the rotation to bring them onto the filesystem key."
                : ". Set the filesystem's encryption key below to rotate them onto it."}
            </Text>
            {/* Saving the key again takes `filesystem:update`, like
                any key change. */}
            {filesystem.encryption_key && canUpdateFilesystem && (
              <Button
                size="xs"
                color="yellow"
                variant="light"
                onClick={() =>
                  updateFilesystem({
                    id: filesystem.id,
                    encryption_key: filesystem.encryption_key!,
                  })
                }
              >
                Finish Rotation
              </Button>
            )}
          </Stack>
        </Alert>
      )}
      <Group>
        {filesystem && managed && canSource && (
          <SyncFilesystem filesystem={filesystem.id} />
        )}
        {filesystem &&
          canCreate &&
          local &&
          Object.values(Types.NodeKind).map((kind) => (
            <CreateNode
              key={kind}
              filesystem={filesystem.id}
              kind={kind}
              parent={node?.inode ?? 1}
            />
          ))}
        {anyDelete && (
          <BatchDelete
            entity="File"
            items={children}
            selectedIds={selectedIds}
            label={(node) => {
              const Icon = ICONS[node.kind];
              return (
                <Flex align="center" gap="0.4rem">
                  <Icon size="1rem" />
                  <Text fw="bold">{node.name}</Text>
                  <Text opacity={0.6}>({node.kind})</Text>
                </Flex>
              );
            }}
            note="The files move to the Archive."
            onDelete={(ids) => batchDelete({ ids })}
            disabled={managed}
          />
        )}

        <TablePagination
          page={page}
          setPage={setPage}
          count={children.length}
        />
      </Group>

      <DataTable
        tableKey="folder-table-v2"
        data={children}
        // Keyed by node (the selection keys them too, for writers):
        // a create, rename or move shifts the rows.
        getRowId={(node) => node.id}
        {...tableSortProps}
        onRowClick={(node) =>
          nav(`/filesystems/${filesystem?.id}/${node.inode}`)
        }
        // Copy, rename, move and delete, and moves by drag and drop:
        // node tree writes. The menu offers each the client holds on
        // the node.
        onRowContextMenu={local && anyWrite ? nodeContextMenu.open : undefined}
        rowProps={
          local
            ? (node) => ({
                ...(mayDrag(node) ? nodeDragSourceProps(node.id) : {}),
                ...(node.kind === Types.NodeKind.Folder && mayDropIn(node)
                  ? nodeDropTargetProps({
                      targetNodeId: node.id,
                      highlight: (row, on) => {
                        row.style.background = on
                          ? "var(--mantine-color-blue-light)"
                          : "";
                      },
                      // Within the filesystem: no destination
                      // `filesystem`. Core checks `file:create` at
                      // the destination either way.
                      onMoveNode: (id) => moveNode({ id, parent: node.inode }),
                    })
                  : {}),
              })
            : undefined
        }
        // The selection serves the batch delete: the children the
        // client may delete.
        selectOptions={
          anyDelete
            ? {
                ...selectOptions,
                canSelectRow: (row) => mayDelete(row.original),
              }
            : undefined
        }
        columns={[
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Name" />
            ),
            id: Types.NodeSortBy.Name,
            accessorKey: "name",
            cell: ({ row: { original: node } }) => (
              <NodeLink node={node} path={childPath(node)} />
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Kind" sortDescFirst />
            ),
            id: Types.NodeSortBy.Kind,
            accessorKey: "kind",
            // Descending groups folders before files, the natural
            // direction for this sort.
            sortDescFirst: true,
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Size" sortDescFirst />
            ),
            id: Types.NodeSortBy.Size,
            accessorKey: "size",
            // Largest first, the natural direction for this sort.
            sortDescFirst: true,
            cell: ({ row }) =>
              row.original.kind === Types.NodeKind.Folder
                ? ""
                : formatBytes(Number(row.original.size)),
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
              row.original.kind === Types.NodeKind.Folder ? (
                ""
              ) : row.original.encryption_key ? (
                <Group gap="xs" wrap="nowrap">
                  <ResourceLink
                    type="EncryptionKey"
                    id={row.original.encryption_key}
                    name={row.original.encryption_key_name}
                  />
                  {filesystem &&
                    row.original.encryption_key !==
                      filesystem.encryption_key && (
                      <Badge color="yellow" variant="light">
                        Unrotated
                      </Badge>
                    )}
                </Group>
              ) : (
                ""
              ),
          },
          ...timestampColumns<Types.NodeListItem>(Types.NodeSortBy),
        ]}
      />

      {nodeContextMenu.element}

      {node === undefined && filesystem && filesystemOriginal && (
        <Config
          title="Config"
          icon={<ICONS.Config size="1.2rem" />}
          description={
            impliedSubjects
              ? `${impliedSubjects} in the group ${filesystem.name} read it without a policy.`
              : undefined
          }
          original={filesystemOriginal}
          update={update}
          setUpdate={setUpdate}
          onSave={async () => {
            const {
              provider,
              repo,
              git_ref,
              subpath,
              source_environments,
              checkpoint_retention,
              ...rest
            } = update;
            if (environmentsError) {
              notifications.show({ message: environmentsError, color: "red" });
              throw new Error(environmentsError);
            }
            const retention = retentionUpdate(checkpoint_retention);
            await updateFilesystem(
              provider === CLEAR_SOURCE
                ? // Back to Local: release the source.
                  {
                    id: filesystem.id,
                    ...rest,
                    ...retention,
                    clear_source: true,
                  }
                : {
                    id: filesystem.id,
                    ...rest,
                    ...retention,
                    provider,
                    repo,
                    // Each kind's own fields only: an edit left from
                    // the other kind (hidden since), or kept while the
                    // kind is unknown (not shown), is dropped.
                    git_ref: source.gitRef ? git_ref : undefined,
                    subpath,
                    source_environments: cicada
                      ? source_environments
                      : undefined,
                  },
            );
          }}
          // Either part saves: the source, or the rest.
          disabled={!canUpdateFilesystem && !canSource}
          groups={{
            "": [
              {
                label: "Source",
                labelHidden: true,
                fields: {
                  ["source" as any]: () => (
                    <ConfigItem
                      label="Source"
                      description="Local files, or files synced from a provider."
                    >
                      <Select
                        value={showSource ? "Provider" : "Local"}
                        data={["Local", "Provider"]}
                        disabled={!canSource}
                        onChange={(mode) =>
                          setUpdate({
                            ...update,
                            provider:
                              mode === "Local"
                                ? CLEAR_SOURCE
                                : (filesystem.provider ?? ""),
                          })
                        }
                        w={{ base: "85%", lg: 400 }}
                      />
                    </ConfigItem>
                  ),
                  provider:
                    showSource &&
                    ((provider, set) => (
                      <ConfigItem
                        label="Provider"
                        description="The provider the files sync from."
                      >
                        <ResourceSelector
                          type="Provider"
                          serves={Types.ProviderResource.Filesystems}
                          selected={provider}
                          onSelect={(provider) => set({ provider })}
                          disabled={!canSource}
                          targetProps={{
                            w: { base: "85%", lg: 400 },
                          }}
                        />
                      </ConfigItem>
                    )),
                  repo: {
                    hidden: !showSource,
                    disabled: !canSource || kindUnknown,
                    label: source.repo.label,
                    description: kindHidden
                      ? KIND_HIDDEN
                      : source.repo.description,
                    placeholder: source.repo.placeholder,
                    type: "string",
                  },
                  git_ref: {
                    hidden: !showSource || !source.gitRef,
                    disabled: !canSource,
                    label: "Branch / Tag",
                    description: "Branch or tag. Empty: the remote HEAD.",
                    placeholder: "Ref (remote HEAD)",
                    type: "string",
                  },
                  subpath: {
                    hidden: !showSource,
                    disabled: !canSource || kindUnknown,
                    label: source.subpath.label,
                    description: source.subpath.description,
                    placeholder: source.subpath.placeholder,
                    type: "string",
                  },
                  // Cicada only: empty = raw templates.
                  source_environments:
                    showSource &&
                    cicada &&
                    ((source_environments, set) => (
                      <ConfigItem
                        label="Remote Environments"
                        description="Remote environments to render the files with. Empty: raw templates."
                      >
                        <Stack gap="xs" w={{ base: "85%", lg: 400 }}>
                          <RemoteEnvironmentsInput
                            value={source_environments ?? []}
                            onChange={(source_environments) =>
                              set({ source_environments })
                            }
                            error={environmentsError}
                            disabled={!canSource}
                          />
                          {rendered && (
                            <Alert
                              color="yellow"
                              title="Rendered files hold remote secrets"
                            >
                              {RENDERED_SECRETS_WARNING}
                            </Alert>
                          )}
                        </Stack>
                      </ConfigItem>
                    )),
                },
              },
              {
                label: "Encryption Key",
                labelHidden: true,
                fields: {
                  encryption_key: (encryption_key, set) => (
                    <ConfigItem
                      label="Encryption Key"
                      description="The key every file encrypts under."
                    >
                      {/* No auto select: a keyless filesystem adopts the
                          default key on its first file write, and a
                          preselected key would be an unsaved change. */}
                      <ResourceSelector
                        type="EncryptionKey"
                        selected={encryption_key || undefined}
                        onSelect={(encryption_key) => set({ encryption_key })}
                        disabled={!canUpdateFilesystem}
                        targetProps={{ w: { base: "100%", sm: "400" } }}
                      />
                    </ConfigItem>
                  ),
                },
              },
              {
                label: "Checkpointing",
                labelHidden: true,
                fields: {
                  // A sourced filesystem's files change at the source,
                  // and the sync writes no checkpoints: the source is
                  // the history. Follows the draft source so switching
                  // to a provider shows the effect.
                  checkpointing: showSource
                    ? () => (
                        <ConfigItem
                          label="Checkpointing"
                          description="Sourced files are not checkpointed: the source is the history."
                        >
                          <Text c="dimmed">Disabled while sourced</Text>
                        </ConfigItem>
                      )
                    : (checkpointing, set) => (
                        <ConfigItem
                          label="Checkpointing"
                          description="The default checkpointing of the files."
                        >
                          <CheckpointingModeSelector
                            value={checkpointing}
                            onChange={(checkpointing) => set({ checkpointing })}
                            excludeInherit
                            disabled={!canUpdateFilesystem}
                            w={{ base: "100%", sm: "400" }}
                          />
                        </ConfigItem>
                      ),
                  // Nothing to keep while sourced.
                  checkpoint_retention:
                    !showSource &&
                    ((checkpoint_retention, set) => (
                      <ConfigItem
                        label="Checkpoint Retention"
                        description="Unnamed checkpoints each file keeps. 0 keeps all."
                      >
                        <CheckpointRetentionInput
                          value={checkpoint_retention}
                          onChange={(checkpoint_retention) =>
                            set({ checkpoint_retention })
                          }
                          inherit={filesystemRetentionInherit}
                          disabled={!canUpdateFilesystem}
                          keepAllOnly={
                            canUpdateFilesystem &&
                            !has(filesystem, "checkpoint:delete")
                          }
                          w={{ base: "100%", sm: "400" }}
                        />
                      </ConfigItem>
                    )),
                },
              },
              {
                label: "Interpolation",
                labelHidden: true,
                fields: {
                  interpolation: (interpolation, set) => (
                    <ConfigItem
                      label="Interpolation"
                      description={
                        rendered
                          ? "The default interpolation syntax of the files. Rendered files never interpolate here."
                          : "The default interpolation syntax of the files."
                      }
                    >
                      <InterpolationModeSelector
                        value={interpolation}
                        onChange={(interpolation) => set({ interpolation })}
                        excludeInherit
                        disabled={!canUpdateFilesystem}
                        w={{ base: "100%", sm: "400" }}
                      />
                    </ConfigItem>
                  ),
                },
              },
            ],
          }}
        />
      )}

      {node && (
        <Config
          title="Config"
          icon={<ICONS.Config size="1.2rem" />}
          original={folderOriginal}
          update={folderUpdate}
          setUpdate={setFolderUpdate}
          onSave={async () => {
            const { perm, checkpoint_retention } = folderUpdate;
            // Throwing keeps the draft (and its inline error), like
            // a failed request would.
            if (perm && permError(perm)) {
              notifications.show({
                message: "Fix the folder permission before saving.",
                color: "red",
              });
              throw new Error("Invalid folder permission");
            }
            if (perm || checkpoint_retention !== undefined) {
              await updateNode({
                id: node.id,
                ...(perm ? { perm: parsePerm(perm) } : {}),
                ...retentionUpdate(checkpoint_retention),
              });
            }
          }}
          // The permission comes from the source on a managed
          // filesystem.
          disabled={!(canUpdate && local)}
          groups={{
            "": [
              {
                label: "Permission",
                labelHidden: true,
                fields: {
                  perm: (perm, set) => (
                    <ConfigItem
                      label="Permission"
                      description={
                        managed
                          ? "The folder permission, set by the source."
                          : "The folder permission, as an octal like 0o755."
                      }
                    >
                      {canUpdate && local ? (
                        <TextInput
                          aria-label="Permission"
                          value={perm}
                          onChange={(e) => set({ perm: e.currentTarget.value })}
                          placeholder="0o755"
                          error={permError(perm)}
                          w={{ base: "100%", sm: "400" }}
                        />
                      ) : (
                        <Text c="dimmed">{perm || "Default"}</Text>
                      )}
                    </ConfigItem>
                  ),
                },
              },
              {
                label: "Checkpoint Retention",
                labelHidden: true,
                // Sourced files keep no checkpoints.
                hidden: managed,
                fields: {
                  checkpoint_retention: (checkpoint_retention, set) => (
                    <ConfigItem
                      label="Checkpoint Retention"
                      description="Unnamed checkpoints each file below keeps. 0 keeps all."
                    >
                      <CheckpointRetentionInput
                        value={checkpoint_retention}
                        onChange={(checkpoint_retention) =>
                          set({ checkpoint_retention })
                        }
                        inherit={folderRetentionInherit}
                        disabled={!canUpdate}
                        // A folder's count reaches every file below it:
                        // `checkpoint:delete` on them all.
                        keepAllOnly={
                          canUpdate &&
                          !files.subtree(
                            "checkpoint:delete",
                            path,
                            Types.NodeKind.Folder,
                          )
                        }
                        w={{ base: "100%", sm: "400" }}
                      />
                    </ConfigItem>
                  ),
                },
              },
            ],
          }}
        />
      )}

      {logsTarget && <LogsSection lock={{ target: logsTarget }} />}
    </EntityPage>
  );
};

export default FolderPage;
