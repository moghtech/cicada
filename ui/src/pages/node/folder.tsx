import FilesystemSourceLink from "@/components/filesystem-source-link";
import ConfirmDelete from "@/components/confirm-delete";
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
  useInvalidate,
  usePagination,
  useRead,
  useSetTitle,
  useWrite,
} from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { Alert, Badge, Button, Flex, Group, List, Select, Text } from "@mantine/core";
import { useLocalStorage } from "@mantine/hooks";
import { notifications } from "@mantine/notifications";
import { RowSelectionState } from "@tanstack/react-table";
import { Types } from "cicada_client";
import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import InterpolationModeSelector from "@/components/interpolation-mode-selector";
import EncryptionKeySelector from "@/components/encryption-key-selector";
import ResourceLink from "@/components/resource-link";
import CheckpointingModeSelector from "@/components/checkpointing-mode-selector";
import NodeLink from "@/components/node-link";
import NodeBreadcrumbs from "@/components/node-breadcrumbs";
import { useNodeContextMenu } from "@/components/node-context-menu";
import { nodeDragSourceProps, nodeDropTargetProps } from "@/lib/node-drag";
import { TablePagination } from "@/components/pagination";
import { keepPreviousData } from "@tanstack/react-query";
import FilesystemProviderSelector from "@/components/filesystem-provider-selector";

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
      inv(
        ["ListFilesystems"],
        ["GetFilesystem"],
        ["ListNodes"],
        ["FindNode"],
      );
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
  } = usePagination({
    sortKeys: Object.values(Types.NodeSortBy),
    deps: [filesystem?.id, node?.inode],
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

  const [selected, setSelected] = useState<RowSelectionState>({});
  // Drop ids whose nodes are gone from the listing (deleted / moved
  // via the context menu, which doesn't touch the selection state).
  // The confirm modal's info list renders them by byId lookup.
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
        intent={unrotated > 0 ? "Warning" : "Good"}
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
            disabled={!!node && managed}
            iconOnly
          />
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
        <ConfirmDelete
          name=""
          entityType="Files"
          note="The files move to the Archive, where they can be restored or permanently deleted."
          onConfirm={async () => {
            if (selectedIds.length) {
              await batchDelete({ ids: selectedIds });
            }
          }}
          disabled={managed || !selectedIds.length}
          info={
            <>
              <Text fw="bold" fz="lg">
                To Delete:
              </Text>
              <List>
                {selectedIds.map((id) => {
                  const Icon = byId?.[id] && ICONS[byId?.[id].kind];
                  return (
                    <List.Item key={id}>
                      <Flex align="center" gap="0.4rem">
                        <Icon size="1rem" />
                        <Text fw="bold">{byId?.[id]?.name}</Text>
                        <Text opacity={0.6}>({byId?.[id].kind})</Text>
                      </Flex>
                    </List.Item>
                  );
                })}
              </List>
            </>
          }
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
        selectOptions={{
          selectKey: (row) => row.id,
          state: [selected, setSelected],
        }}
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
          {
            header: ({ column }) => (
              <SortableHeader
                column={column}
                title="Created At"
                sortDescFirst
              />
            ),
            id: Types.NodeSortBy.CreatedAt,
            accessorKey: "created_at",
            sortDescFirst: true,
            cell: ({ row }) =>
              new Date(row.original.created_at).toLocaleString(),
          },
          {
            header: ({ column }) => (
              <SortableHeader
                column={column}
                title="Updated At"
                sortDescFirst
              />
            ),
            id: Types.NodeSortBy.UpdatedAt,
            accessorKey: "updated_at",
            sortDescFirst: true,
            cell: ({ row }) =>
              new Date(row.original.updated_at).toLocaleString(),
          },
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
                        <FilesystemProviderSelector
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
                      <EncryptionKeySelector
                        selected={encryption_key || undefined}
                        onSelect={(encryption_key) => set({ encryption_key })}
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
                  checkpointing: (checkpointing, set) => (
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
    </EntityPage>
  );
};

export default FolderPage;
