import {
  useInvalidate,
  useRead,
  useSetTitle,
  useUser,
  useWrite,
} from "@/lib/hooks";
import { Button, Group, Text } from "@mantine/core";
import { useNavigate, useParams } from "react-router-dom";
import { History } from "lucide-react";
import { useState } from "react";
import ConfirmDelete from "@/components/confirm-delete";
import { Types } from "cicada_client";
import { notifications } from "@mantine/notifications";
import InitializeEncryptionKey from "@/components/initialize-encryption-key";
import {
  EntityHeader,
  EntityPage,
  languageFromPath,
  MonacoEditor,
  PageBreadcrumbs,
  PageGuard,
} from "mogh_ui";
import { ICONS } from "@/lib/icons";
import ResourceSelector from "@/components/resource-selector";
import { EnvironmentLink } from "@/components/resource-link";
import CheckpointTable from "@/components/checkpoint-table";
import ConfirmCheckpointSave from "@/components/confirm-checkpoint-save";
import LogsSection from "@/components/logs-table";
import { validateSecretName } from "@/create/secret";
import { keyedByParam } from "@/lib/keyed-page";
import { RestoreButton } from "@/components/record-details";
import RotateEnvelopeButton from "@/components/rotate-envelope";

/** Keyed by the secret id ([keyedByParam]): the value draft and a
 * picked move target belong to one secret. */
export default keyedByParam("secret", SecretPage);

function SecretPage() {
  const { secret: _secret } = useParams() as {
    secret: string;
  };

  const inv = useInvalidate();
  const nav = useNavigate();

  const { data: secret, isPending } = useRead("GetSecret", {
    id: _secret,
  });

  useSetTitle(secret ? secret.name + " | Secret" : undefined);

  // Without write access on the environment, the page is view only.
  const environment = useRead(
    "GetEnvironment",
    { environment: secret?.environment! },
    { enabled: !!secret?.environment },
  ).data;
  const write = environment?.write ?? false;
  // An archived secret takes no edits (Core answers them 400) until
  // it is restored: view only, offering the restore.
  const archived = !!secret?.archived;
  const editable = write && !archived;
  // Deleting an archived secret is permanent, which takes an admin.
  const isAdmin = useUser().data?.admin ?? false;

  // The value draft lives only in memory: secret material never
  // sits in localStorage (see create/encryption-key.tsx). Gated on
  // the id so a different secret gets a fresh draft.
  const [draft, setDraft] = useState<{
    id: string;
    data: string | undefined;
  }>();
  const data = draft && draft.id === secret?.id ? draft.data : undefined;
  const setEdit = ({ data }: { data: string | undefined }) =>
    secret && setDraft({ id: secret.id, data });

  const missingKey = useRead("ListEncryptionKeys", { limit: 0 }).data?.find(
    (key) =>
      !!secret &&
      typeof secret.data !== "string" &&
      key.id === secret.encryption_key,
  );

  const [newEnvironment, setNewEnvironment] = useState<string>();

  const { mutateAsync: updateSecretData } = useWrite("UpdateSecretData", {
    onSuccess: () => {
      inv(["FindSecret"], ["GetSecret"], ["ListCheckpoints"]);
      notifications.show({
        message: "Saved changes to secret.",
        color: "green",
      });
      setEdit({ data: undefined });
    },
  });

  const { mutateAsync: updateSecret } = useWrite("UpdateSecret", {
    onSuccess: () => {
      inv(["ListSecrets"], ["GetSecret"]);
      notifications.show({
        message: "Saved changes to secret.",
        color: "green",
      });
    },
  });

  // A fresh data key, with the key's current cipher: the value stays
  // as it is.
  const { mutate: rotateEnvelope, isPending: rotateEnvelopePending } = useWrite(
    "RotateSecretEnvelopeKey",
    {
      onSuccess: () => {
        inv(["GetSecret"], ["FindSecret"], ["ListSecrets"]);
        notifications.show({
          message: "Rotated the secret's envelope.",
          color: "green",
        });
      },
    },
  );

  const { mutate: restoreSecret, isPending: restorePending } = useWrite(
    "RestoreSecret",
    {
      onSuccess: () => {
        notifications.show({ message: "Restored secret.", color: "green" });
        inv(["GetSecret"], ["ListSecrets"], ["ListArchive"]);
      },
    },
  );

  const { mutateAsync: deleteSecret, isPending: deleteSecretPending } =
    useWrite("DeleteSecret", {
      onSuccess: () => {
        notifications.show({
          message: archived
            ? "Permanently deleted secret."
            : "Moved secret to the Archive.",
          color: "green",
        });
        inv(["ListSecrets"], ["ListArchive"]);
        nav(`/environments/${secret?.environment ?? ""}`);
      },
    });

  return (
    <PageGuard
      isPending={isPending}
      error={!secret ? "404: No secret found" : undefined}
    >
      {secret && (
        <EntityPage
          backTo={`/environments/${secret.environment}`}
          breadcrumbs={
            <PageBreadcrumbs
              items={[
                {
                  label: environment?.path ?? secret.environment_name,
                  to: `/environments/${secret.environment}`,
                },
                {
                  label: secret.name,
                },
              ]}
            />
          }
        >
          <EntityHeader
            name={secret?.name}
            state="Secret"
            status={
              <EnvironmentLink
                id={secret.environment}
                path={secret.environment_name || undefined}
              />
            }
            icon={ICONS.Secret}
            intent={missingKey || archived ? "Critical" : "Good"}
            onRename={
              editable
                ? async (name) => {
                    // Core's name rule, checked before the request
                    // like the create form does.
                    const error = validateSecretName(name);
                    if (error) {
                      notifications.show({
                        title: "Invalid name",
                        message: error,
                        color: "red",
                      });
                      return;
                    }
                    await updateSecret({ id: secret.id, name });
                  }
                : undefined
            }
            action={
              write &&
              (!archived || isAdmin) && (
                <ConfirmDelete
                  entityType="Secret"
                  name={secret?.name ?? "Unknown"}
                  action={archived ? "Permanently Delete" : undefined}
                  note={
                    archived
                      ? "The secret and its checkpoints are deleted for good."
                      : "The secret moves to the Archive, where it can be restored or permanently deleted."
                  }
                  onConfirm={async () => deleteSecret({ id: secret.id })}
                  loading={deleteSecretPending}
                  disabled={false}
                  iconOnly
                />
              )
            }
          />

          {editable ? (
            <Group>
              <Button
                leftSection={<History size="1rem" />}
                disabled={data === undefined}
                onClick={() => setEdit({ data: undefined })}
              >
                Reset
              </Button>
              <ConfirmCheckpointSave
                name={secret.name}
                original={secret.data}
                data={data}
                onSave={(save) => updateSecretData({ id: secret.id, ...save })}
              />
              <ResourceSelector
                type="Environment"
                selected={newEnvironment ?? secret.environment}
                onSelect={setNewEnvironment}
                targetProps={{ w: { base: "100%", xs: 250 } }}
              />
              <Button
                onClick={() =>
                  updateSecret({ id: secret.id, environment: newEnvironment })
                }
                disabled={
                  !newEnvironment || newEnvironment === secret.environment
                }
              >
                Move Secret
              </Button>
              {/* Nothing to rotate while the key is not loaded. */}
              {typeof secret.data === "string" && (
                <RotateEnvelopeButton
                  target="secret"
                  onRotate={() => rotateEnvelope({ id: secret.id })}
                  loading={rotateEnvelopePending}
                />
              )}
            </Group>
          ) : (
            <Group gap="xs">
              <Text c="dimmed">Environment:</Text>
              <Text fw="bold">
                {environment?.path ?? secret.environment_name}
              </Text>
              <Text c="dimmed" ml="md">
                {archived
                  ? "Archived: restore it first to edit it"
                  : "View only"}
              </Text>
              {archived && write && (
                <RestoreButton
                  onClick={() => restoreSecret({ id: secret.id })}
                  loading={restorePending}
                />
              )}
            </Group>
          )}

          {missingKey ? (
            <>
              <Text fz="h2">
                Failed to read data: missing encryption key{" "}
                <b>{missingKey.name}</b>
              </Text>
              {missingKey?.kind === Types.EncryptionKeyKind.Memory && (
                <Group>
                  <InitializeEncryptionKey
                    key_id={missingKey.id}
                    onInit={() => inv(["GetSecret", { id: _secret }])}
                  />
                </Group>
              )}
            </>
          ) : (
            <>
              <MonacoEditor
                language={languageFromPath(secret.name)}
                value={
                  editable ? (data ?? secret.data ?? "") : (secret.data ?? "")
                }
                onValueChange={
                  editable ? (data) => setEdit({ data }) : undefined
                }
                readOnly={!editable}
              />
              <CheckpointTable target={{ type: "Secret", id: secret.id }} />
            </>
          )}

          <LogsSection lock={{ target: secret.id }} />
        </EntityPage>
      )}
    </PageGuard>
  );
}
