import { type CapabilityName, has } from "@/lib/capabilities";
import { fileAccess, useMyAccess, useNodePath } from "@/lib/access";
import { useInvalidate, useRead, useSetTitle, useWrite } from "@/lib/hooks";
import { Group, Text, Tooltip } from "@mantine/core";
import { useNavigate, useParams } from "react-router-dom";
import ConfirmDelete from "@/components/confirm-delete";
import { Types } from "cicada_client";
import { notifications } from "@mantine/notifications";
import UnreadContents from "@/components/unread-contents";
import { useDecryptedContents } from "@/lib/decrypted-contents";
import {
  EntityHeader,
  EntityPage,
  InfoRow,
  languageFromPath,
  MonacoDiffEditor,
  MonacoEditor,
  PageBreadcrumbs,
  PageGuard,
} from "mogh_ui";
import { ICONS } from "@/lib/icons";
import ResourceSelector from "@/components/resource-selector";
import ConfirmCheckpointSave from "@/components/confirm-checkpoint-save";
import { useState } from "react";
import CheckpointTable from "@/components/checkpoint-table";
import NodeBreadcrumbs from "@/components/node-breadcrumbs";
import LogsSection from "@/components/logs-table";
import DescriptionInput from "@/components/description-input";

export default function CheckpointPage() {
  const { checkpoint: _checkpoint } = useParams() as {
    checkpoint: string;
  };
  const inv = useInvalidate();
  const nav = useNavigate();

  // The checkpoint's and its target's metadata (the target's
  // `:list`): the contents are reads of their own, below.
  const { data: checkpoint, isPending } = useRead("GetCheckpointInfo", {
    id: _checkpoint,
  });
  const secret = checkpoint?.target.type === "Secret";

  const { data: target, isPending: targetPending } = useRead(
    `Get${checkpoint?.target.type ?? "Node"}Info`,
    {
      id: checkpoint?.target.id!,
    },
    { enabled: !!checkpoint?.target.id },
  );

  // An unnamed checkpoint is titled as its header names it.
  useSetTitle(
    checkpoint
      ? (checkpoint.name || "Checkpoint") + (target ? " | " + target.name : "")
      : undefined,
  );

  // The containing filesystem, for the Node breadcrumb path, or the
  // secret's environment: the client's capabilities there decide
  // what the page offers.
  const targetFilesystem = !secret
    ? (target as Types.NodeListItem | undefined)?.filesystem
    : undefined;
  const { data: filesystem, isPending: filesystemPending } = useRead(
    "GetFilesystem",
    { id: targetFilesystem! },
    { enabled: !!targetFilesystem },
  );
  const secretEnvironment = secret
    ? (target as Types.SecretListItem | undefined)?.environment
    : undefined;
  const { data: environment, isPending: environmentPending } = useRead(
    "GetEnvironment",
    { environment: secretEnvironment! },
    { enabled: !!secretEnvironment },
  );
  // A file checkpoint's capabilities are the file's, by its path
  // ([fileAccess]): the filesystem record marks the whole-filesystem
  // grants, the client's path entries the rest.
  const access = useMyAccess();
  const files = fileAccess(access, filesystem);
  const { path, settled } = useNodePath(
    secret ? undefined : (target as Types.NodeListItem | undefined),
  );
  // The capability on the target: a secret's on its environment, a
  // file's by its path.
  const onTarget = (
    environmentCapability: CapabilityName,
    fileCapability: CapabilityName,
  ) =>
    secret
      ? has(environment, environmentCapability)
      : files.on(fileCapability, path);
  // The contents (the checkpoint's, the target's, another
  // checkpoint's to compare with) take `secret:read` / `file:read`
  // there.
  const canRead = onTarget("secret:read", "file:read");
  // Whether that is still unknown: the target and its container load,
  // and a path entry's holder waits for the file's path.
  const accessPending =
    !target ||
    (secret
      ? environmentPending
      : filesystemPending ||
        (!canRead && !settled && files.anywhere("file:read")));
  // A restore writes the checkpoint's contents back to the file or
  // secret: it takes reading them, and `file:update` /
  // `secret:update` there. A filesystem sourced from a provider
  // takes no file writes. An archived target takes no writes (Core
  // answers them 400) until it is restored, a rollback included.
  const targetArchived = !!target?.archived;
  const canRestore =
    canRead &&
    !targetArchived &&
    onTarget("secret:update", "file:update") &&
    (secret || !filesystem?.provider);
  // Renaming, describing and re-keying a checkpoint take
  // `checkpoint:update` on its container (the environment, or the
  // filesystem by the file's path), deleting it `checkpoint:delete`.
  const canUpdate = onTarget("checkpoint:update", "checkpoint:update");
  const canDelete = onTarget("checkpoint:delete", "checkpoint:delete");

  // The checkpoint's contents, and the state of their key.
  const contents = useDecryptedContents(
    { type: "GetCheckpoint", params: { id: _checkpoint } },
    {
      readable: canRead,
      pending: accessPending,
      encryptionKey: checkpoint?.encryption_key,
      encryptionKeyName: checkpoint?.encryption_key_name,
    },
  );
  // The target's current contents, the restore's diff: a restore
  // waits for them, never diffing against contents unknown.
  const targetId = checkpoint?.target.id ?? "";
  const targetContents = useDecryptedContents(
    secret
      ? { type: "GetSecret", params: { id: targetId } }
      : { type: "GetNode", params: { id: targetId } },
    {
      readable: canRestore && !!targetId,
      pending: accessPending,
      encryptionKey: target?.encryption_key,
      encryptionKeyName: target?.encryption_key_name,
    },
  );

  const { mutateAsync: updateCheckpoint, isPending: updateCheckpointPending } =
    useWrite("UpdateCheckpoint", {
      onSuccess: () => {
        inv(["ListCheckpoints"], ["GetCheckpointInfo"], ["GetCheckpoint"]);
        notifications.show({
          message: "Saved changes to checkpoint.",
          color: "green",
        });
      },
    });

  // A restore writes the checkpoint contents back to its target.
  const { mutateAsync: updateNodeData } = useWrite("UpdateNodeData", {
    onSuccess: () => {
      inv(
        ["FindNode"],
        ["GetNode"],
        ["FindNodeMetadata"],
        ["GetNodeInfo"],
        ["ListCheckpoints"],
      );
      notifications.show({ message: "Saved changes to file.", color: "green" });
    },
  });
  const { mutateAsync: updateSecretData } = useWrite("UpdateSecretData", {
    onSuccess: () => {
      inv(
        ["FindSecret"],
        ["GetSecret"],
        ["GetSecretInfo"],
        ["ListCheckpoints"],
      );
      notifications.show({
        message: "Saved changes to secret.",
        color: "green",
      });
    },
  });

  // Where the restore cannot read the target (its key awaits
  // initialization, or the read failed), the page says so.
  const targetUnread =
    targetContents.state === "keyMissing" || targetContents.state === "error";

  const {
    mutate: updateCheckpointEncryptionKey,
    isPending: updateEncryptionKeyPending,
  } = useWrite("UpdateCheckpointEncryptionKey", {
    onSuccess: () => {
      inv(
        ["ListCheckpoints"],
        ["GetCheckpointInfo", { id: _checkpoint }],
        ["GetCheckpoint", { id: _checkpoint }],
      );
      notifications.show({
        message: "Saved changes to checkpoint encryption key.",
        color: "green",
      });
    },
  });

  // The target's newest checkpoint records its current value (the
  // version the Vault API serves), so Core refuses to delete it:
  // deleting it would rewind the version numbers.
  const newestCheckpoint = useRead(
    "ListCheckpoints",
    { target: checkpoint?.target!, limit: 1 },
    { enabled: !!checkpoint },
  ).data?.[0];
  const isNewest = !!checkpoint && newestCheckpoint?.id === checkpoint.id;

  /** The target's page (the file or the secret). */
  const targetPath =
    target &&
    (checkpoint?.target.type === "Node"
      ? `/filesystems/${(target as Types.NodeListItem)?.filesystem}/${(target as Types.NodeListItem)?.inode}`
      : `/secrets/${target.id}`);

  const { mutateAsync: deleteCheckpoint, isPending: deleteCheckpointPending } =
    useWrite("DeleteCheckpoint", {
      onSuccess: () => {
        notifications.show({ message: "Checkpoint deleted.", color: "green" });
        inv(["ListCheckpoints"]);
        // To the target, not back: a page opened directly (a link,
        // the search) has no history entry in the app to go back to.
        if (targetPath) nav(targetPath);
        else nav(-1);
      },
    });

  const [compare, setCompare] = useState<string | undefined>(undefined);

  // The other checkpoint's contents, compared with: never as empty
  // when they cannot be read.
  const compared = useDecryptedContents(
    { type: "GetCheckpoint", params: { id: compare ?? "" } },
    { readable: !!compare && canRead, encryptionKey: undefined },
  );
  const comparedUnread =
    compared.state === "keyMissing" || compared.state === "error";

  return (
    <PageGuard
      // The initial loads only: a background refetch (a refocus, an
      // invalidation) keeps the page, its editors and their scroll.
      // The target's read waits for the checkpoint's: a missing
      // checkpoint is the 404, not a load.
      isPending={isPending || (!!checkpoint && targetPending)}
      error={
        !checkpoint
          ? "404: No checkpoint found"
          : !target
            ? "404: No target found associated with checkpoint"
            : undefined
      }
    >
      {checkpoint && (
        <EntityPage
          backTo={targetPath}
          breadcrumbs={
            target && (
              <Group gap="xs">
                {checkpoint.target.type === "Node" ? (
                  <NodeBreadcrumbs
                    filesystem={filesystem}
                    node={target as Types.NodeListItem}
                    includeFinalNodeTo
                  />
                ) : (
                  <PageBreadcrumbs
                    items={[
                      {
                        // The environment's path, falling back to its id.
                        label:
                          (target as Types.SecretListItem).environment_name ||
                          (target as Types.SecretListItem).environment,
                        to: `/environments/${(target as Types.SecretListItem).environment}`,
                      },
                      {
                        label: target.name,
                        to: `/secrets/${target.id}`,
                      },
                    ]}
                  />
                )}
                <Text c="dimmed">/</Text>
                <Text>{checkpoint.name || "Checkpoint"}</Text>
                <Text c="dimmed" fz="sm">
                  {new Date(checkpoint.created_at).toLocaleString()}
                </Text>
              </Group>
            )
          }
        >
          <EntityHeader
            name={checkpoint?.name || "Checkpoint"}
            state="Checkpoint"
            status={new Date(checkpoint.created_at).toLocaleString()}
            icon={ICONS.Checkpoint}
            intent={
              contents.state === "keyMissing" || contents.state === "error"
                ? "Critical"
                : "Good"
            }
            onRename={
              canUpdate
                ? async (name) =>
                    await updateCheckpoint({ id: checkpoint.id, name })
                : undefined
            }
            action={
              canDelete && (
                <Tooltip
                  label={`The newest checkpoint records the ${checkpoint.target.type === "Node" ? "file's" : "secret's"} current value and cannot be deleted.`}
                  disabled={!isNewest}
                  multiline
                  maw={300}
                >
                  {/* A disabled button fires no mouse events: the
                    wrapper carries the tooltip. */}
                  <div>
                    <ConfirmDelete
                      entityType="Checkpoint"
                      name={checkpoint?.name ?? "Unknown"}
                      onConfirm={async () =>
                        deleteCheckpoint({ id: checkpoint.id })
                      }
                      loading={deleteCheckpointPending}
                      disabled={isNewest}
                      iconOnly
                    />
                  </div>
                </Tooltip>
              )
            }
          />

          <InfoRow label="Description" align="center">
            <DescriptionInput
              // The page stays mounted from one checkpoint to the next
              // (the table below links them): each gets its own draft.
              key={checkpoint.id}
              description={checkpoint.description}
              editable={canUpdate}
              onSave={(description) =>
                updateCheckpoint({ id: checkpoint.id, description })
              }
              saving={updateCheckpointPending}
            />
          </InfoRow>

          <Group>
            {targetArchived && (
              <Text c="dimmed">
                The {checkpoint.target.type === "Node" ? "file" : "secret"} is
                archived: restore it first to roll it back.
              </Text>
            )}
            {/* An empty checkpoint restores too: "" is contents. */}
            {contents.state === "ready" &&
              canRestore &&
              (checkpoint.target.type === "Node" ? (
                <ConfirmCheckpointSave
                  name={target?.name}
                  original={targetContents.data}
                  data={contents.data}
                  onSave={(save) =>
                    updateNodeData({ id: checkpoint.target.id, ...save })
                  }
                  initDescription={`Restored contents at checkpoint "${checkpoint.name || checkpoint.id}"`}
                  disabled={
                    targetContents.state !== "ready" ||
                    targetContents.data === contents.data
                  }
                  restore
                />
              ) : (
                <ConfirmCheckpointSave
                  name={target?.name}
                  original={targetContents.data}
                  data={contents.data}
                  onSave={(save) =>
                    updateSecretData({ id: checkpoint.target.id, ...save })
                  }
                  initDescription={`Restored contents at checkpoint "${checkpoint.name || checkpoint.id}"`}
                  disabled={
                    targetContents.state !== "ready" ||
                    targetContents.data === contents.data
                  }
                  restore
                />
              ))}
            <ResourceSelector
              type="EncryptionKey"
              selected={checkpoint.encryption_key}
              onSelect={(encryption_key) =>
                updateCheckpointEncryptionKey({
                  id: checkpoint.id,
                  encryption_key,
                })
              }
              disabled={!canUpdate}
              targetProps={{
                w: { base: "100%", xs: 260 },
                loading: updateEncryptionKeyPending,
              }}
            />
            {/* Comparing reads the other checkpoint's contents. */}
            {canRead && (
              <ResourceSelector
                type="Checkpoint"
                target={checkpoint.target}
                selected={compare}
                onSelect={setCompare}
                placeholder="Compare"
                targetProps={{
                  w: { base: "100%", xs: 260 },
                }}
                excludeId={checkpoint.id}
                clearable
              />
            )}
          </Group>

          {contents.state === "hidden" ? (
            <Text c="dimmed">
              The contents stay hidden: reading them takes{" "}
              {secret ? "secret:read" : "file:read"}.
            </Text>
          ) : contents.state !== "ready" ? (
            <UnreadContents contents={contents} />
          ) : targetUnread ? (
            <UnreadContents contents={targetContents} />
          ) : comparedUnread ? (
            <UnreadContents contents={compared} />
          ) : compared.state === "ready" ? (
            <MonacoDiffEditor
              language={
                target?.name ? languageFromPath(target?.name) : undefined
              }
              original={contents.data ?? ""}
              modified={compared.data ?? ""}
              readOnly
            />
          ) : (
            <MonacoEditor
              language={
                target?.name ? languageFromPath(target?.name) : undefined
              }
              value={contents.data ?? ""}
              readOnly
            />
          )}

          <CheckpointTable target={checkpoint.target} />

          <LogsSection lock={{ target: checkpoint.id }} />
        </EntityPage>
      )}
    </PageGuard>
  );
}
