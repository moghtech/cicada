import { useInvalidate, useRead, useSetTitle, useWrite } from "@/lib/hooks";
import { has } from "@/lib/capabilities";
import { Types } from "cicada_client";
import { Button, Center, Group, Loader, Text } from "@mantine/core";
import { useNavigate, useParams } from "react-router-dom";
import { History } from "lucide-react";
import { useState } from "react";
import ConfirmDelete from "@/components/confirm-delete";
import { notifications } from "@mantine/notifications";
import MissingKeyNotice from "@/components/missing-key-notice";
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
import { validateSecretName } from "@/lib/names";
import { checkedRename } from "@/lib/rename";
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

  // The secret's metadata (`secret:list`): the value is a read of
  // its own, below.
  const { data: secret, isPending } = useRead("GetSecretInfo", {
    id: _secret,
  });

  useSetTitle(secret ? secret.name + " | Secret" : undefined);

  // The capabilities the client holds on the environment decide what
  // the page offers: the value takes `secret:update`, the name
  // `secret:rename`, a move to another environment `secret:move`.
  // Without any of them it is view only.
  const { data: environment, isPending: environmentPending } = useRead(
    "GetEnvironment",
    { environment: secret?.environment! },
    { enabled: !!secret?.environment },
  );
  // Write does not imply read: a client may set a value it cannot
  // see. The value is read only with `secret:read`.
  const canRead = has(environment, "secret:read");
  const { data: value, isPending: valuePending } = useRead(
    "GetSecret",
    { id: _secret },
    { enabled: canRead },
  );
  // The value's place waits for the environment's capabilities, and
  // a reader's for the value: a writer's draft never starts from an
  // empty editor in place of the value.
  const valueLoading =
    !!secret && (environmentPending || (canRead && valuePending));
  // An archived secret takes no edits (Core answers them 400) until
  // it is restored: view only, offering the restore.
  const archived = !!secret?.archived;
  const editable = has(environment, "secret:update") && !archived;
  const renamable = has(environment, "secret:rename") && !archived;
  // A move hands the value to the other environment's readers: Core
  // takes `secret:read` here too (and `secret:create` there).
  const movable =
    has(environment, "secret:move") &&
    has(environment, "secret:read") &&
    !archived;
  // Deleting an active secret archives it; deleting an archived one
  // is for good, which takes `secret:purge`.
  const canDelete = has(
    environment,
    archived ? "secret:purge" : "secret:delete",
  );
  const canRestore = has(environment, "secret:restore");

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

  // The secret's key, and whether it is loaded: a reader learns it
  // from the value read (no data while the key awaits
  // initialization), anyone else from the key listing.
  const encryptionKey = useRead("ListEncryptionKeys", { limit: 0 }).data?.find(
    (key) => !!secret && key.id === secret.encryption_key,
  );
  const keyLoaded = canRead
    ? typeof value?.data === "string"
    : encryptionKey?.initialized === true;
  const keyMissing = canRead
    ? !!value && typeof value.data !== "string"
    : encryptionKey?.initialized === false;

  const [newEnvironment, setNewEnvironment] = useState<string>();

  const { mutateAsync: updateSecretData } = useWrite("UpdateSecretData", {
    onSuccess: () => {
      // A save moves the secret onto the environment's key.
      inv(
        ["FindSecret"],
        ["GetSecretInfo"],
        ["GetSecret"],
        ["ListCheckpoints"],
      );
      notifications.show({
        message: "Saved changes to secret.",
        color: "green",
      });
      setEdit({ data: undefined });
    },
  });

  const { mutateAsync: updateSecret } = useWrite("UpdateSecret", {
    onSuccess: () => {
      inv(["ListSecrets"], ["GetSecretInfo"], ["GetSecret"]);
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
        inv(["GetSecretInfo"], ["GetSecret"], ["FindSecret"], ["ListSecrets"]);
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
        inv(["GetSecretInfo"], ["GetSecret"], ["ListSecrets"], ["ListArchive"]);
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
            intent={keyMissing || archived ? "Critical" : "Good"}
            onRename={
              renamable
                ? checkedRename(validateSecretName, (name) =>
                    updateSecret({ id: secret.id, name }),
                  )
                : undefined
            }
            action={
              canDelete && (
                <ConfirmDelete
                  entityType="Secret"
                  name={secret?.name ?? "Unknown"}
                  action={archived ? "Permanently Delete" : undefined}
                  note={
                    archived
                      ? "The secret and its checkpoints are permanently deleted."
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

          {editable || movable ? (
            <Group>
              {editable && (
                <>
                  <Button
                    leftSection={<History size="1rem" />}
                    disabled={data === undefined}
                    onClick={() => setEdit({ data: undefined })}
                  >
                    Reset
                  </Button>
                  <ConfirmCheckpointSave
                    name={secret.name}
                    // The diff shows the value only to a reader.
                    original={value?.data}
                    data={data}
                    onSave={(save) =>
                      updateSecretData({ id: secret.id, ...save })
                    }
                  />
                </>
              )}
              {movable && (
                <>
                  <ResourceSelector
                    type="Environment"
                    selected={newEnvironment ?? secret.environment}
                    onSelect={setNewEnvironment}
                    // A move creates the secret in the target
                    // environment.
                    filter={(option) =>
                      option.id === secret.environment ||
                      has(option as Types.EnvironmentRecord, "secret:create")
                    }
                    targetProps={{ w: { base: "100%", xs: 250 } }}
                  />
                  <Button
                    onClick={() =>
                      updateSecret({
                        id: secret.id,
                        environment: newEnvironment,
                      })
                    }
                    disabled={
                      !newEnvironment || newEnvironment === secret.environment
                    }
                  >
                    Move Secret
                  </Button>
                </>
              )}
              {/* Nothing to rotate while the key is not loaded. */}
              {editable && keyLoaded && (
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
              {archived && canRestore && (
                <RestoreButton
                  onClick={() => restoreSecret({ id: secret.id })}
                  loading={restorePending}
                />
              )}
            </Group>
          )}

          {keyMissing ? (
            <MissingKeyNotice
              encryptionKey={encryptionKey}
              onInit={() => inv(["GetSecret", { id: _secret }])}
            />
          ) : (
            <>
              {valueLoading ? (
                <Center>
                  <Loader />
                </Center>
              ) : canRead || editable ? (
                <MonacoEditor
                  language={languageFromPath(secret.name)}
                  // Write-only (no `secret:read`): a new value replaces
                  // the hidden one, so the editor starts empty.
                  value={data ?? value?.data ?? ""}
                  onValueChange={
                    editable ? (data) => setEdit({ data }) : undefined
                  }
                  readOnly={!editable}
                />
              ) : (
                <Text c="dimmed">
                  The value stays hidden: reading it takes secret:read.
                </Text>
              )}
              <CheckpointTable target={{ type: "Secret", id: secret.id }} />
            </>
          )}

          <LogsSection lock={{ target: secret.id }} />
        </EntityPage>
      )}
    </PageGuard>
  );
}
