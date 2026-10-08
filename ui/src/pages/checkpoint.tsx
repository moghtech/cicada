import {
  useInvalidate,
  useRead,
  useSetTitle,
  useUser,
  useWrite,
} from "@/lib/hooks";
import { Group, Text, Tooltip } from "@mantine/core";
import { useNavigate, useParams } from "react-router-dom";
import ConfirmDelete from "@/components/confirm-delete";
import { Types } from "cicada_client";
import { notifications } from "@mantine/notifications";
import InitializeEncryptionKey from "@/components/initialize-encryption-key";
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
  // Renaming, describing, deleting and re-keying a checkpoint are
  // admin only.
  const isAdmin = useUser().data?.admin ?? false;

  const { data: checkpoint, isPending } = useRead("GetCheckpoint", {
    id: _checkpoint,
  });

  const { data: target, isPending: targetPending } = useRead(
    `Get${checkpoint?.target.type ?? "Node"}`,
    {
      id: checkpoint?.target.id!,
    },
    { enabled: !!checkpoint?.target.id },
  );

  useSetTitle(
    checkpoint
      ? checkpoint.name + (target ? " | " + target.name : "")
      : undefined,
  );

  // The containing filesystem, for the Node breadcrumb path and the
  // client's write access to the file.
  const targetFilesystem = (target as Types.NodeEntity | undefined)?.filesystem;
  const filesystem = useRead(
    "GetFilesystem",
    { id: targetFilesystem! },
    { enabled: !!targetFilesystem },
  ).data;

  // A restore writes the file or secret: it takes write access to its
  // filesystem or environment, and a filesystem sourced from a
  // provider takes no file writes.
  const secretEnvironment =
    checkpoint?.target.type === "Secret"
      ? (target as Types.SecretEntity | undefined)?.environment
      : undefined;
  const environment = useRead(
    "GetEnvironment",
    { environment: secretEnvironment! },
    { enabled: !!secretEnvironment },
  ).data;
  // An archived target takes no writes (Core answers them 400)
  // until it is restored, a rollback included.
  const targetArchived = !!target?.archived;
  const canRestore =
    !targetArchived &&
    (checkpoint?.target.type === "Secret"
      ? !!environment?.write
      : !!filesystem?.write && !filesystem.provider);

  const { mutateAsync: updateCheckpoint, isPending: updateCheckpointPending } =
    useWrite("UpdateCheckpoint", {
      onSuccess: () => {
        inv(["ListCheckpoints"], ["GetCheckpoint"]);
        notifications.show({
          message: "Saved changes to checkpoint.",
          color: "green",
        });
      },
    });

  // A restore writes the checkpoint contents back to its target.
  const { mutateAsync: updateNodeData } = useWrite("UpdateNodeData", {
    onSuccess: () => {
      inv(["FindNode"], ["GetNode"], ["ListCheckpoints"]);
      notifications.show({ message: "Saved changes to file.", color: "green" });
    },
  });
  const { mutateAsync: updateSecretData } = useWrite("UpdateSecretData", {
    onSuccess: () => {
      inv(["FindSecret"], ["GetSecret"], ["ListCheckpoints"]);
      notifications.show({
        message: "Saved changes to secret.",
        color: "green",
      });
    },
  });

  const encryptionKeys = useRead("ListEncryptionKeys", { limit: 0 }).data;
  const missingKey = encryptionKeys?.find(
    (key) => checkpoint?.data === null && key.id === checkpoint?.encryption_key,
  );
  const missingTargetKey = encryptionKeys?.find(
    (key) => target?.data === null && key.id === target?.encryption_key,
  );

  const {
    mutate: updateCheckpointEncryptionKey,
    isPending: updateEncryptionKeyPending,
  } = useWrite("UpdateCheckpointEncryptionKey", {
    onSuccess: () => {
      inv(["ListCheckpoints"], ["GetCheckpoint", { id: _checkpoint }]);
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
      ? `/filesystems/${(target as Types.NodeEntity)?.filesystem}/${(target as Types.NodeEntity)?.inode}`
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

  const { data: compareCheckpoint } = useRead(
    "GetCheckpoint",
    {
      id: compare!,
    },
    { enabled: !!compare },
  );

  return (
    <PageGuard
      // The initial loads only: a background refetch (a refocus, an
      // invalidation) keeps the page, its editors and their scroll.
      isPending={isPending || targetPending}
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
                    node={target as Types.NodeEntity}
                    includeFinalNodeTo
                  />
                ) : (
                  <PageBreadcrumbs
                    items={[
                      {
                        // The environment's path, falling back to its id.
                        label:
                          (target as Types.SecretEntity).environment_name ||
                          (target as Types.SecretEntity).environment,
                        to: `/environments/${(target as Types.SecretEntity).environment}`,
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
            intent={missingKey ? "Critical" : "Good"}
            onRename={
              isAdmin
                ? async (name) =>
                    await updateCheckpoint({ id: checkpoint.id, name })
                : undefined
            }
            action={
              isAdmin && (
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
              editable={isAdmin}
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
            {checkpoint.data &&
              canRestore &&
              (checkpoint.target.type === "Node" ? (
                <ConfirmCheckpointSave
                  name={target?.name}
                  original={target?.data}
                  data={checkpoint.data}
                  onSave={(save) =>
                    updateNodeData({ id: checkpoint.target.id, ...save })
                  }
                  initName="Restore checkpoint"
                  initDescription={`Restored contents at checkpoint "${checkpoint.name || checkpoint.id}"`}
                  disabled={target?.data === checkpoint.data}
                  restore
                />
              ) : (
                <ConfirmCheckpointSave
                  name={target?.name}
                  original={target?.data}
                  data={checkpoint.data}
                  onSave={(save) =>
                    updateSecretData({ id: checkpoint.target.id, ...save })
                  }
                  initName="Restore checkpoint"
                  initDescription={`Restored contents at checkpoint "${checkpoint.name || checkpoint.id}"`}
                  disabled={target?.data === checkpoint.data}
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
              disabled={!isAdmin}
              targetProps={{
                w: { base: "100%", xs: 260 },
                loading: updateEncryptionKeyPending,
              }}
            />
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
          </Group>

          {missingKey ? (
            <>
              <Text fz="h2">
                Failed to read data: missing encryption key{" "}
                <b>{missingKey.name}</b>
              </Text>
              {isAdmin &&
                missingKey?.kind === Types.EncryptionKeyKind.Memory && (
                  <Group>
                    <InitializeEncryptionKey
                      key_id={missingKey.id}
                      onInit={() => inv(["GetCheckpoint", { id: _checkpoint }])}
                    />
                  </Group>
                )}
            </>
          ) : missingTargetKey ? (
            <>
              <Text fz="h2">
                Failed to read data: missing encryption key{" "}
                <b>{missingTargetKey.name}</b>
              </Text>
              {isAdmin &&
                missingTargetKey?.kind === Types.EncryptionKeyKind.Memory && (
                  <Group>
                    <InitializeEncryptionKey
                      key_id={missingTargetKey.id}
                      onInit={() => inv([`Get${checkpoint.target.type}`])}
                    />
                  </Group>
                )}
            </>
          ) : compareCheckpoint ? (
            <MonacoDiffEditor
              language={
                target?.name ? languageFromPath(target?.name) : undefined
              }
              original={checkpoint.data ?? ""}
              modified={compareCheckpoint?.data ?? ""}
              readOnly
            />
          ) : (
            <MonacoEditor
              language={
                target?.name ? languageFromPath(target?.name) : undefined
              }
              value={checkpoint.data ?? ""}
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
