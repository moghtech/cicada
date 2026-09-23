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
import { syncFailing } from "@/lib/filesystem";
import { useInvalidate, useRead, useSetTitle, useWrite } from "@/lib/hooks";
import { timestampColumns, useListPage } from "@/lib/list";
import { formatBytes } from "@/lib/format";
import { ICONS } from "@/lib/icons";
import { Alert, Badge, Button, Flex, Group, Select, Text } from "@mantine/core";
import { useLocalStorage } from "@mantine/hooks";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { useMemo } from "react";
import { useNavigate } from "react-router-dom";
import InterpolationModeSelector from "@/components/interpolation-mode-selector";
import ResourceSelector from "@/components/resource-selector";
import ResourceLink from "@/components/resource-link";
import CheckpointingModeSelector from "@/components/checkpointing-mode-selector";
import NodeLink from "@/components/node-link";
import NodeBreadcrumbs from "@/components/node-breadcrumbs";
import { useNodeContextMenu } from "@/components/node-context-menu";
import { nodeDragSourceProps, nodeDropTargetProps } from "@/lib/node-drag";
import { TablePagination } from "@/components/pagination";
import LogsSection from "@/components/logs-table";
import { keepPreviousData } from "@tanstack/react-query";

/** Marks a pending "back to Local" in the filesystem config
 * draft (the record's provider field has no null); the save
 * handler maps it to `clear_source`. */
const CLEAR_SOURCE = "__clear__";

const FolderPage = ({
  filesystem,
  node,
}: {
  filesystem: Types.FilesystemRecord | undefined;
  node: Types.NodeEntity | undefined;
}) => {
  useSetTitle((node ? node?.name + " | " : "") + filesystem?.name);

  const nav = useNavigate();
  const inv = useInvalidate();
  const { mutateAsync: deleteFilesystem, isPending: deleteFilesystemPending } =
    useWrite("DeleteFilesystem", {
      onSuccess: () => {
        inv(["ListFilesystems"], ["ListNodes"]);
        notifications.show({
          message: "Moved filesystem to the Archive.",
          color: "green",
        });
        nav("/");
      },
    });
  const { mutateAsync: updateFilesystem } = useWrite("UpdateFilesystem", {
    onSuccess: (updated) => {
      // A key change rotates every node, so node reads refresh too.
      inv(["ListFilesystems"], ["GetFilesystem"], ["ListNodes"], ["FindNode"]);
      notifications.show({
        message: `Updated filesystem '${updated.name}'.`,
        color: "green",
      });
    },
  });

  const [update, setUpdate] = useLocalStorage<Partial<Types.FilesystemRecord>>({
    key: `filesystem-${filesystem?.id}-config-v1`,
    defaultValue: {},
  });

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
    onSuccess: () => inv(["ListNodes"], ["FindNode"]),
  });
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
      inv(["ListNodes"]);
    },
  });

  // A filesystem sourced from a filesystem provider changes
  // through the repository: the node write controls are disabled.
  const managed = !!filesystem?.provider;
  // Files still encrypted under a key other than the filesystem's:
  // an unfinished / failed filesystem key rotation, an unhealthy
  // state finished by saving the filesystem's key again.
  const unrotated = Number(filesystem?.unrotated_nodes ?? 0);
  // The page's resource for the logs: the folder, or on the root page
  // the filesystem itself (whose logs include every node's).
  const logsTarget = node?.id ?? filesystem?.id;
  // Whether the source config rows show: the draft provider (an
  // explicit null in the update marks a pending "back to Local").
  const showGitSource =
    update.provider === undefined
      ? !!filesystem?.provider
      : update.provider !== CLEAR_SOURCE;

  return (
    <EntityPage
      backTo={
        node
          ? `/filesystems/${node.filesystem}${node.parent === 1 ? "" : "/" + node.parent}`
          : "/filesystems?tab=filesystems"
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
          node && managed
            ? undefined
            : async (name) =>
                node
                  ? await updateNode({ id: node?.id, name })
                  : filesystem &&
                    (await updateFilesystem({ id: filesystem?.id, name }))
        }
        action={
          !(node && managed) && (
            <ConfirmDelete
              entityType={node ? "Folder" : "Filesystem"}
              name={node ? node.name : (filesystem?.name ?? "")}
              note="The item moves to the Archive, where it can be restored or permanently deleted."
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
      {filesystem && unrotated > 0 && (
        <Alert color="yellow" title="Encryption key rotation unfinished">
          <Group justify="space-between">
            <Text size="sm">
              {unrotated} file{unrotated === 1 ? " is" : "s are"} still
              encrypted under a different key than the filesystem's
              {filesystem.encryption_key
                ? ". Finish the rotation to bring them onto the filesystem key."
                : ". Set the filesystem's encryption key below to rotate them onto it."}
            </Text>
            {filesystem.encryption_key && (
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
          </Group>
        </Alert>
      )}
      <Group>
        {filesystem && managed && <SyncFilesystem filesystem={filesystem.id} />}
        {filesystem &&
          !managed &&
          Object.values(Types.NodeKind).map((kind) => (
            <CreateNode
              key={kind}
              filesystem={filesystem.id}
              kind={kind}
              parent={node?.inode ?? 1}
            />
          ))}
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
          note="The files move to the Archive, where they can be restored or permanently deleted."
          onDelete={(ids) => batchDelete({ ids })}
          disabled={managed}
        />

        <TablePagination
          page={page}
          setPage={setPage}
          count={children.length}
        />
      </Group>

      <DataTable
        tableKey="folder-table-v2"
        data={children}
        {...tableSortProps}
        onRowClick={(node) =>
          nav(`/filesystems/${filesystem?.id}/${node.inode}`)
        }
        onRowContextMenu={nodeContextMenu.open}
        rowProps={(node) => ({
          ...nodeDragSourceProps(node.id),
          ...(node.kind === Types.NodeKind.Folder
            ? nodeDropTargetProps({
                targetNodeId: node.id,
                highlight: (row, on) => {
                  row.style.background = on
                    ? "var(--mantine-color-blue-light)"
                    : "";
                },
                onMoveNode: (id) =>
                  moveNode({
                    id,
                    filesystem: node.filesystem,
                    parent: node.inode,
                  }),
              })
            : {}),
        })}
        selectOptions={selectOptions}
        columns={[
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Name" />
            ),
            id: Types.NodeSortBy.Name,
            accessorKey: "name",
            cell: ({ row: { original: node } }) => <NodeLink node={node} />,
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

      {node === undefined && filesystem && (
        <Config
          title="Config"
          icon={<ICONS.Config size="1.2rem" />}
          original={filesystem}
          update={update}
          setUpdate={setUpdate}
          onSave={async () => {
            const { provider, repo, git_ref, subpath, ...rest } = update;
            await updateFilesystem(
              provider === CLEAR_SOURCE
                ? // Back to Local: release the source.
                  { id: filesystem.id, ...rest, clear_source: true }
                : {
                    id: filesystem.id,
                    ...rest,
                    provider,
                    repo,
                    git_ref,
                    subpath,
                  },
            );
          }}
          disabled={false}
          groups={{
            "": [
              {
                label: "Source",
                labelHidden: true,
                fields: {
                  ["source" as any]: () => (
                    <ConfigItem
                      label="Source"
                      description="Files can be stored locally, or sourced from a git repository on a filesystem provider."
                    >
                      <Select
                        value={showGitSource ? "Git Repository" : "Local"}
                        data={["Local", "Git Repository"]}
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
                    showGitSource &&
                    ((provider, set) => (
                      <ConfigItem
                        label="Git Provider"
                        description="The git provider for the repository containing the files."
                      >
                        <ResourceSelector
                          type="FilesystemProvider"
                          selected={provider}
                          onSelect={(provider) => set({ provider })}
                          targetProps={{
                            w: { base: "85%", lg: 400 },
                          }}
                        />
                      </ConfigItem>
                    )),
                  repo: {
                    hidden: !showGitSource,
                    label: "Repository",
                    description: "The repository containing the files.",
                    placeholder: "Repository (org/configs)",
                    type: "string",
                  },
                  git_ref: {
                    hidden: !showGitSource,
                    label: "Branch / Tag",
                    description:
                      "The specific branch or tag to use. Empty: the remote HEAD.",
                    placeholder: "Ref (remote HEAD)",
                    type: "string",
                  },
                  subpath: {
                    hidden: !showGitSource,
                    label: "Repo Subpath",
                    description:
                      "Sync a specific folder or file inside the repository. A file becomes the only file at the filesystem root.",
                    placeholder: "Subpath (repo root)",
                    type: "string",
                  },
                },
              },
              {
                label: "Encryption Key",
                labelHidden: true,
                fields: {
                  encryption_key: (encryption_key, set) => (
                    <ConfigItem
                      label="Encryption Key"
                      description="The filesystem-wide encryption key. Every file encrypts under this key; saving a change rotates all files (and their checkpoints) onto it."
                    >
                      <ResourceSelector
                        type="EncryptionKey"
                        selected={encryption_key || undefined}
                        onSelect={(encryption_key) => set({ encryption_key })}
                        autoSelect="default"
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
                  // A sourced filesystem's files change through the
                  // repository, and the sync writes no checkpoints:
                  // git is the history. Follows the draft source so
                  // switching to Git Repository shows the effect.
                  checkpointing: showGitSource
                    ? () => (
                        <ConfigItem
                          label="Checkpointing"
                          description="Files sourced from a git repository are not checkpointed: the repository is the history. The default checkpointing mode applies again if the filesystem returns to Local."
                        >
                          <Text c="dimmed">Disabled while sourced</Text>
                        </ConfigItem>
                      )
                    : (checkpointing, set) => (
                        <ConfigItem
                          label="Checkpointing"
                          description="The default checkpointing mode for files in this filesystem."
                        >
                          <CheckpointingModeSelector
                            value={checkpointing}
                            onChange={(checkpointing) => set({ checkpointing })}
                            excludeInherit
                            w={{ base: "100%", sm: "400" }}
                          />
                        </ConfigItem>
                      ),
                },
              },
              {
                label: "Interpolation",
                labelHidden: true,
                fields: {
                  interpolation: (interpolation, set) => (
                    <ConfigItem
                      label="Interpolation"
                      description="The default secret interpolation syntax for files in this filesystem."
                    >
                      <InterpolationModeSelector
                        value={interpolation}
                        onChange={(interpolation) => set({ interpolation })}
                        excludeInherit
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
