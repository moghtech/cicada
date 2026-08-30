import {
  useInvalidate,
  useRead,
  useSetTitle,
  useUser,
  useWrite,
} from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { Badge, Button, Group } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { EntityHeader, EntityPage, PageGuard, Section } from "mogh_ui";
import { useNavigate, useParams } from "react-router-dom";
import ConfirmDelete from "@/components/confirm-delete";
import EncryptionKeySelector from "@/components/encryption-key-selector";
import ResourceLink from "@/components/resource-link";
import { InfoRow } from "@/secret-provider";
import SecretsPage from "@/pages/secrets/secrets";
import SecretMappingsTable from "@/pages/secrets/mappings";
import { useState } from "react";

export default function EnvironmentPage() {
  const { environment: _environment } = useParams() as {
    environment: string;
  };

  const isAdmin = useUser().data?.admin ?? false;

  const inv = useInvalidate();
  const nav = useNavigate();

  const { data: environment, isPending } = useRead("GetEnvironment", {
    environment: _environment,
  });

  useSetTitle(environment?.name + " | Environment");

  const invalidate = () =>
    inv(["ListEnvironments"], ["GetEnvironment"], ["ListSecrets"]);

  const { mutateAsync: updateEnvironment, isPending: updatePending } = useWrite(
    "UpdateEnvironment",
    {
      onSuccess: () => {
        invalidate();
        notifications.show({
          message: "Saved changes to environment.",
          color: "green",
        });
      },
    },
  );

  const { mutateAsync: deleteEnvironment, isPending: deletePending } = useWrite(
    "DeleteEnvironment",
    {
      onSuccess: () => {
        invalidate();
        notifications.show({
          message: "Environment deleted.",
          color: "green",
        });
        nav("/secrets?tab=environments");
      },
    },
  );

  const unrotated = Number(environment?.unrotated_secrets ?? 0);

  return (
    <PageGuard
      isPending={isPending}
      error={!environment ? "Environment could not be found." : undefined}
    >
      {environment && (
        <EntityPage title={environment.name} backTo="/secrets?tab=environments">
          <EntityHeader
            name={environment.name}
            state="Environment"
            icon={ICONS.Environment}
            intent={unrotated > 0 ? "Critical" : "Good"}
            onRename={
              isAdmin
                ? async (name) =>
                    await updateEnvironment({ id: environment.id, name })
                : undefined
            }
            action={
              isAdmin && (
                <ConfirmDelete
                  entityType="Environment"
                  name={environment.name}
                  note="The environment moves to the Archive, where it can be restored or permanently deleted. While archived it stops resolving; its secrets stay put."
                  onConfirm={async () =>
                    deleteEnvironment({ id: environment.id })
                  }
                  loading={deletePending}
                  iconOnly
                />
              )
            }
          />

          <Config
            environment={environment}
            editable={isAdmin}
            onSave={async (update) =>
              await updateEnvironment({ id: environment.id, ...update })
            }
            saving={updatePending}
          />

          <Section
            title="Secrets"
            icon={<ICONS.Secret size="1.3rem" />}
            description="The local secrets in the environment. Interpolation resolves them first, before the external secret mapping chain below."
            mt="md"
          >
            <SecretsPage environment={environment.id} />
          </Section>

          <Section
            title="External Mappings"
            icon={<ICONS.SecretMapping size="1.3rem" />}
            description="External sources for the environment. Secrets not defined locally fall through to the external mappings. The first mapping holding a matching secret name wins."
            mt="md"
          >
            <SecretMappingsTable environment={environment.id} />
          </Section>
        </EntityPage>
      )}
    </PageGuard>
  );
}

/** The environment-wide configuration: the encryption key every
 * secret in the environment encrypts under, and the description. */
function Config({
  environment,
  editable,
  onSave,
  saving,
}: {
  environment: Types.EnvironmentRecord;
  editable: boolean;
  onSave: (update: {
    description?: string;
    encryption_key?: string;
  }) => Promise<unknown>;
  saving: boolean;
}) {
  // const [description, setDescription] = useState<string | undefined>(undefined);
  const [newKey, setNewKey] = useState<string>();
  const unrotated = Number(environment.unrotated_secrets ?? 0);
  return (
    <Section
      title="Encryption Key"
      icon={<ICONS.EncryptionKey size="1.3rem" />}
      description="Every local secret in the environment encrypts under this key. Changing it rotates all secrets onto the new key."
    >
      <Group align="end" gap="md" wrap="wrap">
        {editable ? (
          <Group>
            <EncryptionKeySelector
              selected={newKey ?? environment.encryption_key}
              onSelect={setNewKey}
              targetProps={{
                w: { base: "100%", xs: 260 },
                loading: saving,
              }}
            />
            <Button
              leftSection={<ICONS.Save size="1rem" />}
              disabled={!newKey || newKey === environment.encryption_key}
              onClick={() =>
                newKey &&
                newKey !== environment.encryption_key &&
                onSave({ encryption_key: newKey })
              }
            >
              Save
            </Button>
          </Group>
        ) : (
          environment.encryption_key && (
            <InfoRow label="Encryption Key">
              <ResourceLink
                type="EncryptionKey"
                id={environment.encryption_key}
              />
            </InfoRow>
          )
        )}
        {unrotated > 0 && (
          <Group gap="xs">
            <Badge color="yellow" variant="light">
              {unrotated} unrotated secret{unrotated === 1 ? "" : "s"}
            </Badge>
            {editable && environment.encryption_key && (
              <Button
                variant="light"
                color="yellow"
                loading={saving}
                onClick={() =>
                  onSave({
                    encryption_key: environment.encryption_key!,
                  })
                }
              >
                Finish rotation
              </Button>
            )}
          </Group>
        )}
      </Group>
      {/* {editable ? (
        <Group align="end" gap="md" maw={{ base: "100%", sm: 600 }}>
          <TextInput
            label="Description"
            placeholder="Enter description"
            value={description ?? environment.description}
            onChange={(e) => setDescription(e.currentTarget.value)}
            style={{ flex: 1 }}
          />
          <Button
            leftSection={<ICONS.Save size="1rem" />}
            disabled={
              description === undefined ||
              description === environment.description
            }
            loading={saving}
            onClick={async () => {
              await onSave({ description });
              setDescription(undefined);
            }}
          >
            Save
          </Button>
        </Group>
      ) : (
        environment.description && (
          <Text c="dimmed">{environment.description}</Text>
        )
      )} */}
    </Section>
  );
}
