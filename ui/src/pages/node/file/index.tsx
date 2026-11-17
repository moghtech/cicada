import FilesystemSourceLink from "@/components/filesystem-source-link";
import RotateEnvelopeButton from "@/components/rotate-envelope";
import {
  parsePerm,
  permError,
  permString,
  syncFailing,
} from "@/lib/filesystem";
import { has } from "@/lib/capabilities";
import {
  fileAccess,
  holds,
  NODE_LANDING_RULE,
  useMyAccess,
  useNodePath,
} from "@/lib/access";
import {
  requestErrorMessage,
  useInvalidate,
  useRead,
  useSetTitle,
  useWrite,
} from "@/lib/hooks";
import {
  Alert,
  Badge,
  Button,
  Center,
  Group,
  HoverCard,
  Stack,
  Tabs,
  Text,
  TextInput,
} from "@mantine/core";
import { useNavigate } from "react-router-dom";
import { History } from "lucide-react";
import { useDraft } from "@/lib/drafts";
import { useLeaveGuard } from "@/lib/leave-guard";
import { nodeNameError } from "@/lib/names";
import { checkedRename } from "@/lib/rename";
import ConfirmDelete from "@/components/confirm-delete";
import SyncFilesystem from "@/components/sync-filesystem";
import { Types } from "cicada_client";
import { notifications } from "@mantine/notifications";
import UnreadContents from "@/components/unread-contents";
import { useDecryptedContents } from "@/lib/decrypted-contents";
import {
  Config,
  ConfigItem,
  EntityHeader,
  EntityPage,
  languageFromPath,
  MonacoEditor,
} from "mogh_ui";
import { useMemo, useState } from "react";
import InterpolationModeSelector from "@/components/interpolation-mode-selector";
import ResourceLink from "@/components/resource-link";
import { ICONS } from "@/lib/icons";
import CheckpointingModeSelector from "@/components/checkpointing-mode-selector";
import CheckpointTable from "@/components/checkpoint-table";
import {
  CheckpointRetentionInput,
  retentionUpdate,
  retentionValue,
  type RetentionValue,
  useNodeRetentionInherit,
} from "@/components/checkpoint-retention";
import ConfirmCheckpointSave from "@/components/confirm-checkpoint-save";
import EnvironmentNameMultiSelector from "@/components/environment-name-multi-selector";
import NodeBreadcrumbs from "@/components/node-breadcrumbs";
import LogsSection from "@/components/logs-table";

/**
 * View model for the file Config component.
 * `perm` is edited as an octal string like `0o644`.
 */
interface FileConfig {
  perm: string;
  checkpointing: Types.CheckpointingMode;
  checkpoint_retention: RetentionValue;
  interpolation: Types.InterpolationMode;
}

export default function FilePage({
  filesystem,
  node,
  nodeError,
  interpolated,
  toggleInterpolated,
  environments,
  setEnvironments,
}: {
  filesystem: Types.FilesystemRecord | undefined;
  /** The file's metadata (FindNodeMetadata). */
  node: Types.NodeListItem | undefined;
  /** The metadata's failed read. */
  nodeError: { result?: unknown } | undefined;
  interpolated: boolean;
  toggleInterpolated: () => void;
  environments: string[];
  setEnvironments: (environments: string[]) => void;
}) {
  useSetTitle((node ? node?.name + " | " : "") + filesystem?.name);

  const inv = useInvalidate();
  const nav = useNavigate();
  // The capabilities the client holds on the file, by its path
  // ([fileAccess]): the filesystem record marks the whole-filesystem
  // grants, the client's path entries the rest.
  const access = useMyAccess();
  const files = fileAccess(access, filesystem);
  const { path, parent: parentPath, settled } = useNodePath(node);
  // Write does not imply read: a client may replace contents it
  // cannot see.
  const canRead = files.on("file:read", path);
  // A path entry's holder is marked with nothing on the record: its
  // read is known once the file's path is in. (Not gated on the
  // access read itself: a page remounting on it would refetch a
  // failed one without end.)
  const unsettled = !canRead && !settled && files.anywhere("file:read");
  // The raw contents where the client holds `file:read` on the file:
  // on the filesystem whole (the record's marks), or through a path
  // entry covering its path ([fileAccess]); and the state of their
  // key. The interpolated contents are a separate read below, so an
  // interpolation failure (a missing secret or environment) leaves
  // these on the page.
  const contents = useDecryptedContents(
    {
      type: "FindNode",
      params: {
        filesystem: node?.filesystem ?? "",
        inode: node?.inode,
        interpolated: false,
      },
    },
    {
      readable: !!node && canRead,
      pending: unsettled,
      encryptionKey: node?.encryption_key,
      encryptionKeyName: node?.encryption_key_name,
    },
  );

  // The contents draft lives only in memory: file contents can
  // hold secret material, which never sits in localStorage (see
  // create/encryption-key.tsx). Gated on the id so a different
  // node gets a fresh draft.
  const [draft, setDraft] = useState<{
    id: string;
    data: string | undefined;
  }>();
  const data = draft && draft.id === node?.id ? draft.data : undefined;
  const setEdit = ({ data }: { data: string | undefined }) =>
    node && setDraft({ id: node.id, data });
  // Nothing brings an unsaved edit back after a reload.
  useLeaveGuard(data !== undefined);

  // The user's unsaved edits, kept across reloads (`lib/drafts.ts`).
  const [update, setUpdate] = useDraft<Partial<FileConfig>>(
    node && `node-config:${node.id}`,
    {},
  );
  const original = useMemo<FileConfig>(
    () => ({
      perm: permString(node?.perm),
      checkpointing: node?.checkpointing ?? Types.CheckpointingMode.Inherit,
      checkpoint_retention: retentionValue(node?.checkpoint_retention),
      interpolation: node?.interpolation ?? Types.InterpolationMode.Inherit,
    }),
    [node],
  );
  // What an empty retention takes: a folder above, the filesystem,
  // or Cicada's default.
  const retentionInherit = useNodeRetentionInherit(node, filesystem);

  // Interpolated contents, fetched separately so failures
  // (missing secrets / environments not granted) show inline. They
  // read the contents: `file:read`.
  const { data: interpolatedNode, error: interpolatedError } = useRead(
    "FindNode",
    {
      filesystem: node?.filesystem ?? "",
      inode: node?.inode,
      interpolated: true,
      environments,
    },
    {
      enabled: interpolated && !!node && contents.state === "ready",
      retry: false,
    },
  );
  const interpolatedErrorMessage = interpolatedError
    ? requestErrorMessage(interpolatedError, "Failed to interpolate the file.")
    : undefined;

  const keyMissing = contents.state === "keyMissing";

  const { mutateAsync: updateNode } = useWrite("UpdateNode", {
    onSuccess: () => {
      inv(["ListNodes"], ["FindNode"], ["FindNodeMetadata"]);
      notifications.show({ message: "Saved changes to node.", color: "green" });
    },
  });

  const { mutateAsync: updateNodeData } = useWrite("UpdateNodeData", {
    onSuccess: () => {
      // A save moves the file onto the filesystem's key.
      inv(["FindNode"], ["GetNode"], ["FindNodeMetadata"], ["ListCheckpoints"]);
      notifications.show({ message: "Saved changes to file.", color: "green" });
      setEdit({ data: undefined });
    },
  });

  // A fresh data key, with the key's current cipher: the contents
  // stay as they are.
  const { mutate: rotateEnvelope, isPending: rotateEnvelopePending } = useWrite(
    "RotateNodeEnvelopeKey",
    {
      onSuccess: () => {
        inv(["ListNodes"], ["FindNode"], ["GetNode"], ["FindNodeMetadata"]);
        notifications.show({
          message: "Rotated the file's envelope.",
          color: "green",
        });
      },
    },
  );

  const { mutateAsync: deleteNode, isPending: deleteNodePending } = useWrite(
    "DeleteNode",
    {
      onSuccess: () => {
        notifications.show({
          message: "Moved file to the Archive.",
          color: "green",
        });
        inv(["ListNodes"], ["ListArchive"]);
        nav(`/filesystems/${node?.filesystem}/${node?.parent}`);
      },
    },
  );

  const useInterpolatedNode =
    interpolated && !interpolatedErrorMessage && !!interpolatedNode;

  // The capabilities the client holds on the file decide what the
  // page offers: `file:update` the contents and settings,
  // `file:rename` the name, `file:delete` the delete.
  const canUpdate = files.on("file:update", path);
  // A retention other than 0, or its clear, lets the next writes
  // remove the file's checkpoints: `checkpoint:delete` on its path too.
  const canDeleteCheckpoints = files.on("checkpoint:delete", path);
  // A filesystem sourced from a provider changes at the source: the
  // file's contents, name and permission are read only here.
  const managed = !!filesystem?.provider;
  // The node tree takes writes: contents, permission.
  const editable = canUpdate && !managed;
  // A rename lands the file at a new path, which hands it to that
  // path's readers: it takes `file:read` on the file and
  // `file:create` covering the new path too (Core's landing rule).
  const holdsRename = files.on("file:rename", path) && !managed;
  const renamable =
    holdsRename && canRead && files.below("file:create", parentPath);
  const deletable = files.on("file:delete", path);
  // A manual sync takes `filesystem:source` (the file capabilities
  // are not enough), as on the folder page.
  const canSync = has(filesystem, "filesystem:source");
  // Another Cicada Core also sets the files' interpolation modes
  // (the remote file's own, or Disabled for rendered files): the
  // server refuses a change here.
  const providerKind = useRead(
    "GetProvider",
    { id: filesystem?.provider ?? "" },
    // A client holding nothing on providers reads none: the source
    // provider's kind stays unknown to it.
    { enabled: managed && holds(access, "provider:list") },
  ).data?.kind;
  const remoteModes = providerKind === Types.ProviderKind.Cicada;
  // Whether the source's kind stays hidden (no provider:list): the
  // mode is locked rather than offered where a Cicada source would
  // refuse the save.
  const kindHidden =
    managed && access.loaded && !holds(access, "provider:list");
  // Locked while the kind is unknown too (hidden, or still loading).
  const modesLocked = managed && providerKind === undefined;
  const rendered = remoteModes && !!filesystem?.source_environments?.length;

  // The in-use encryption key is filesystem-wide; a node still on
  // another key marks an unfinished filesystem key rotation.
  const pendingRotation =
    !!node?.encryption_key &&
    !!filesystem &&
    node.encryption_key !== filesystem.encryption_key;

  return (
    <EntityPage
      backTo={
        node &&
        `/filesystems/${node.filesystem}${node.parent === 1 ? "" : "/" + node.parent}`
      }
      breadcrumbs={<NodeBreadcrumbs filesystem={filesystem} node={node} />}
    >
      <EntityHeader
        name={node?.name}
        state="File"
        status={<FilesystemSourceLink filesystem={filesystem} />}
        icon={ICONS.File}
        intent={
          keyMissing || contents.state === "error"
            ? "Critical"
            : pendingRotation || syncFailing(filesystem)
              ? "Warning"
              : "Good"
        }
        onRename={
          renamable && node
            ? checkedRename(nodeNameError, (name) =>
                updateNode({ id: node.id, name }),
              )
            : undefined
        }
        action={
          deletable && (
            <ConfirmDelete
              entityType="File"
              name={node?.name ?? "Unknown"}
              note="The file moves to the Archive."
              onConfirm={async () => node && deleteNode({ id: node.id })}
              loading={deleteNodePending}
              disabled={managed}
              iconOnly
            />
          )
        }
      />
      {/* The rename held, the rest of its rule lacked. */}
      {holdsRename && !renamable && (
        <Text c="dimmed" fz="sm">
          {NODE_LANDING_RULE}
        </Text>
      )}
      <Group>
        {filesystem && managed && canSync && (
          <SyncFilesystem filesystem={filesystem.id} />
        )}
        {editable && (
          <>
            <Button
              leftSection={<History size="1rem" />}
              // An empty string is a real draft (the user cleared the
              // file), so only `undefined` means there is nothing to reset.
              disabled={!node || data === undefined}
              onClick={() => setEdit({ data: undefined })}
            >
              Reset
            </Button>
            <ConfirmCheckpointSave
              name={node?.name}
              // The diff shows the contents only to a reader, and only
              // once read: never against contents unknown.
              original={contents.data}
              data={data}
              onSave={async (save) =>
                node && (await updateNodeData({ id: node.id, ...save }))
              }
              disabled={canRead && contents.state !== "ready"}
            />
          </>
        )}
        {/* Interpolating reads the contents: `file:read`. */}
        {canRead && (
          <>
            <EnvironmentNameMultiSelector
              value={environments}
              onChange={setEnvironments}
              placeholder="Interpolate Envs"
              leftSection={
                <HoverCard position="bottom-start" offset={12}>
                  <HoverCard.Target>
                    <Badge px="0.15rem" py="0.1rem">
                      <Center>
                        <ICONS.Environment size="0.9rem" />
                      </Center>
                    </Badge>
                  </HoverCard.Target>
                  <HoverCard.Dropdown>
                    <Text>Select the environments for interpolation</Text>
                  </HoverCard.Dropdown>
                </HoverCard>
              }
            />

            <Tabs
              value={interpolated ? "Interpolated" : "Raw"}
              onChange={(value) =>
                (value === "Interpolated" ? !interpolated : interpolated) &&
                toggleInterpolated()
              }
              w="fit-content"
              color="orange"
            >
              <Tabs.List>
                <Tabs.Tab value="Raw" w="110">
                  Before
                </Tabs.Tab>
                <Tabs.Tab value="Interpolated" w="110">
                  After
                </Tabs.Tab>
              </Tabs.List>
            </Tabs>
            <HoverCard position="bottom" offset={12}>
              <HoverCard.Target>
                <Badge px="0.25rem" py="0.8rem">
                  <Center>
                    <ICONS.Info size="1rem" />
                  </Center>
                </Badge>
              </HoverCard.Target>
              <HoverCard.Dropdown>
                <Text>Show before or after secret interpolation.</Text>
                <Text>
                  Environments are applied in order: on secret name collisions,
                  later environments win.
                </Text>
              </HoverCard.Dropdown>
            </HoverCard>
          </>
        )}
      </Group>

      {nodeError ? (
        <Stack>
          <Text fz="h2">Failed to read data:</Text>
          <MonacoEditor
            value={JSON.stringify(
              nodeError.result ? nodeError.result : nodeError,
              undefined,
              2,
            )}
            language="json"
            readOnly
          />
        </Stack>
      ) : keyMissing ? (
        <UnreadContents contents={contents} />
      ) : (
        node && (
          <>
            {interpolated && interpolatedErrorMessage && (
              <Alert color="red">
                <Text style={{ whiteSpace: "pre-wrap" }}>
                  {interpolatedErrorMessage}
                </Text>
                <Text c="dimmed" size="sm">
                  Check the selected environments. Showing the raw contents
                  below.
                </Text>
              </Alert>
            )}

            {contents.state === "ready" ||
            (contents.state === "hidden" && editable) ? (
              <MonacoEditor
                key={useInterpolatedNode ? "after" : "before"}
                language={languageFromPath(node.name)}
                // Write-only (no `file:read`): new contents replace the
                // hidden ones, so the editor starts empty.
                value={
                  useInterpolatedNode
                    ? (interpolatedNode.data ?? "")
                    : (data ?? contents.data ?? "")
                }
                onValueChange={
                  useInterpolatedNode || !editable
                    ? undefined
                    : (data) => setEdit({ data })
                }
                readOnly={useInterpolatedNode || !editable}
              />
            ) : contents.state === "hidden" ? (
              <Text c="dimmed">
                The contents stay hidden: reading them takes file:read.
              </Text>
            ) : (
              <UnreadContents contents={contents} />
            )}

            <CheckpointTable target={{ type: "Node", id: node.id }} mt="md" />
          </>
        )
      )}

      {node && (
        <Config
          mt="md"
          title="Config"
          icon={<ICONS.Config size="1.2rem" />}
          original={original}
          update={update}
          setUpdate={setUpdate}
          onSave={async () => {
            const { perm, checkpoint_retention, ...rest } = update;
            // Throwing keeps the draft (and its inline error), like
            // a failed request would.
            if (perm && permError(perm)) {
              notifications.show({
                message: "Fix the file permission before saving.",
                color: "red",
              });
              throw new Error("Invalid file permission");
            }
            if (
              perm ||
              checkpoint_retention !== undefined ||
              Object.keys(rest).length > 0
            ) {
              await updateNode({
                id: node.id,
                ...rest,
                ...retentionUpdate(checkpoint_retention),
                perm: perm ? parsePerm(perm) : undefined,
              });
            }
          }}
          disabled={!canUpdate}
          groups={{
            "": [
              // The permission comes from the source (the git
              // executable bit, or the remote Cicada file's) on a
              // managed filesystem.
              ...(managed
                ? []
                : [
                    {
                      label: "Permission",
                      labelHidden: true,
                      fields: {
                        perm: (
                          perm: string,
                          set: (value: Partial<FileConfig>) => void,
                        ) => (
                          <ConfigItem
                            label="Permission"
                            description="The file permission, as an octal like 0o644."
                          >
                            <TextInput
                              value={perm}
                              onChange={(e) =>
                                set({ perm: e.currentTarget.value })
                              }
                              placeholder="0o644"
                              error={permError(perm)}
                              disabled={!canUpdate}
                              w={{ base: "100%", sm: "400" }}
                            />
                          </ConfigItem>
                        ),
                      },
                    },
                  ]),
              {
                label: "Checkpointing",
                labelHidden: true,
                fields: {
                  // A managed filesystem's files change at the source,
                  // and the sync writes no checkpoints: the source is
                  // the history. The mode is not editable.
                  checkpointing: managed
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
                          description="Save checkpoints as the file changes."
                        >
                          <CheckpointingModeSelector
                            value={checkpointing}
                            onChange={(checkpointing) => set({ checkpointing })}
                            inherit={filesystem?.checkpointing}
                            disabled={!canUpdate}
                            w={{ base: "100%", sm: "400" }}
                          />
                        </ConfigItem>
                      ),
                  // Nothing to keep while sourced.
                  checkpoint_retention:
                    !managed &&
                    ((checkpoint_retention, set) => (
                      <ConfigItem
                        label="Checkpoint Retention"
                        description="Unnamed checkpoints the file keeps. 0 keeps all."
                      >
                        <CheckpointRetentionInput
                          value={checkpoint_retention}
                          onChange={(checkpoint_retention) =>
                            set({ checkpoint_retention })
                          }
                          inherit={retentionInherit}
                          disabled={!canUpdate}
                          keepAllOnly={canUpdate && !canDeleteCheckpoints}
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
                          ? "Rendered remotely: interpolation stays Disabled."
                          : remoteModes
                            ? "Set by the remote Core."
                            : kindHidden
                              ? "Locked while the source provider's kind is hidden."
                              : "The secret interpolation syntax."
                      }
                    >
                      <InterpolationModeSelector
                        value={interpolation}
                        onChange={(interpolation) => set({ interpolation })}
                        inherit={filesystem?.interpolation}
                        disabled={remoteModes || modesLocked || !canUpdate}
                        w={{ base: "100%", sm: "400" }}
                      />
                    </ConfigItem>
                  ),
                },
              },
              {
                label: "Encryption Key",
                labelHidden: true,
                fields: {
                  ["encryption_key" as any]: () => (
                    <ConfigItem
                      label="Encryption Key"
                      description="The key the contents are encrypted under: the filesystem's."
                    >
                      <Group gap="sm">
                        {node.encryption_key ? (
                          <ResourceLink
                            type="EncryptionKey"
                            id={node.encryption_key}
                            name={node.encryption_key_name}
                          />
                        ) : (
                          <Text c="dimmed">None</Text>
                        )}
                        {pendingRotation && (
                          <Badge color="yellow" variant="light">
                            Pending rotation to the filesystem key
                          </Badge>
                        )}
                        {/* Nothing to rotate without contents, nor
                            while the key is not loaded. */}
                        {canUpdate &&
                          node.encryption_key &&
                          contents.key.loaded && (
                            <RotateEnvelopeButton
                              target="file"
                              onRotate={() => rotateEnvelope({ id: node.id })}
                              loading={rotateEnvelopePending}
                            />
                          )}
                      </Group>
                    </ConfigItem>
                  ),
                },
              },
            ],
          }}
        />
      )}

      {node && <LogsSection lock={{ target: node.id }} />}
    </EntityPage>
  );
}
