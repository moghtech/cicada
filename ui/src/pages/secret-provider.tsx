import {
  InfoRow,
  MODE_DESCRIPTIONS,
  SecretProviderKindInfo,
  kindDescription,
} from "@/secret-provider";
import { EnvironmentMultiSelector } from "@/components/environment-selector";
import {
  useInvalidate,
  useRead,
  useSetTitle,
  useUser,
  useWrite,
} from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { Badge, Button, Group, Stack, Text } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import {
  EntityHeader,
  EntityPage,
  fmtUpperCamelcase,
  PageGuard,
  Section,
} from "mogh_ui";
import { useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import ConfirmDelete from "@/components/confirm-delete";
import EncryptionKeySelector from "@/components/encryption-key-selector";

export default function SecretProviderPage() {
  const { secretProvider: _secretProvider } = useParams() as {
    secretProvider: string;
  };

  const isAdmin = useUser().data?.admin ?? false;

  const inv = useInvalidate();
  const nav = useNavigate();

  const { data: provider, isPending } = useRead("GetSecretProvider", {
    id: _secretProvider,
  });

  useSetTitle(provider?.name + " | Providers");

  const archived = !!provider?.archived;

  const invalidate = () =>
    inv(
      ["ListSecretProviders"],
      ["GetSecretProvider"],
      ["ListEnvironments"],
    );

  const { mutateAsync: updateProvider } = useWrite("UpdateSecretProvider", {
    onSuccess: () => {
      invalidate();
      notifications.show({
        message: "Saved changes to secret provider.",
        color: "green",
      });
    },
  });

  const {
    mutate: updateProviderEncryptionKey,
    isPending: updateEncryptionKeyPending,
  } = useWrite("UpdateSecretProviderEncryptionKey", {
    onSuccess: () => {
      invalidate();
      inv(["GetEncryptionKeyUsage"]);
      notifications.show({
        message: "Moved the stored credential to the encryption key.",
        color: "green",
      });
    },
  });

  const { mutate: test, isPending: testPending } = useWrite(
    "TestSecretProvider",
    {
      onSuccess: ({ names }) => {
        notifications.show({
          message:
            provider?.mode === Types.SecretProviderMode.Map
              ? `Provider is reachable, the map holds ${names.length} name${names.length === 1 ? "" : "s"}.`
              : "Provider is reachable and authenticated.",
          color: "green",
        });
      },
    },
  );

  const { mutate: restore, isPending: restorePending } = useWrite(
    "RestoreSecretProvider",
    {
      onSuccess: () => {
        invalidate();
        inv(["ListArchivedSecretProviders"]);
        notifications.show({
          message: "Restored secret provider.",
          color: "green",
        });
      },
    },
  );

  const { mutateAsync: deleteProvider, isPending: deletePending } = useWrite(
    "DeleteSecretProvider",
    {
      onSuccess: () => {
        notifications.show({
          message: archived
            ? "Permanently deleted secret provider."
            : "Moved secret provider to the Archive.",
          color: "green",
        });
        nav("/providers?tab=secret-providers");
      },
    },
  );

  return (
    <PageGuard
      isPending={isPending}
      error={!provider ? "Secret Provider could not be found." : undefined}
    >
      {provider && (
        <EntityPage title={provider.name} backTo="/providers?tab=secret-providers">
          <EntityHeader
            name={provider.name}
            state="Secret Provider"
            status={fmtUpperCamelcase(provider.kind)}
            icon={ICONS.SecretProvider}
            intent={archived ? "Critical" : "Good"}
            onRename={
              isAdmin && !archived
                ? async (name) =>
                    await updateProvider({ id: provider.id, name })
                : undefined
            }
            action={
              isAdmin && (
                <ConfirmDelete
                  entityType="Secret Provider"
                  name={provider.name}
                  action={archived ? "Permanently Delete" : undefined}
                  note={
                    archived
                      ? undefined
                      : "The provider moves to the Archive, releasing its environments, where it can be restored or permanently deleted."
                  }
                  onConfirm={async () => deleteProvider({ id: provider.id })}
                  loading={deletePending}
                  iconOnly
                />
              )
            }
          />

          <Section
            title="Details"
            icon={<ICONS.Info size="1.3rem" />}
            description={kindDescription(provider.kind)}
            actions={
              isAdmin &&
              (archived ? (
                <Button
                  leftSection={<ICONS.Restore size="1rem" />}
                  onClick={() => restore({ id: provider.id })}
                  loading={restorePending}
                  variant="light"
                >
                  Restore
                </Button>
              ) : (
                <Button
                  leftSection={<ICONS.Search size="1rem" />}
                  onClick={() => test({ id: provider.id })}
                  loading={testPending}
                  variant="light"
                >
                  Test Provider
                </Button>
              ))
            }
          >
            <Stack gap="xs">
              <InfoRow label="Status">
                {archived ? (
                  <Badge color="orange" variant="light">
                    Archived
                  </Badge>
                ) : (
                  <Badge color="green.8" variant="light">
                    Active
                  </Badge>
                )}
              </InfoRow>
              <InfoRow label="Mode">
                <Group gap="md" wrap="nowrap" align="baseline">
                  <Text>{fmtUpperCamelcase(provider.mode)}</Text>
                  <Text c="dimmed" size="sm">
                    {MODE_DESCRIPTIONS[provider.mode]}
                  </Text>
                </Group>
              </InfoRow>
              <SecretProviderKindInfo provider={provider} />
              {provider.credential_set && (
                <InfoRow label="Credential Encryption Key">
                  {isAdmin && !archived ? (
                    <EncryptionKeySelector
                      selected={provider.encryption_key ?? undefined}
                      onSelect={(encryption_key) =>
                        updateProviderEncryptionKey({
                          id: provider.id,
                          encryption_key,
                        })
                      }
                      targetProps={{
                        w: { base: "100%", xs: 260 },
                        loading: updateEncryptionKeyPending,
                      }}
                    />
                  ) : (
                    <Text>{provider.encryption_key}</Text>
                  )}
                </InfoRow>
              )}
              <InfoRow label="Cache TTL">
                {`${provider.cache_ttl_secs} second${provider.cache_ttl_secs === 1 ? "" : "s"}`}
              </InfoRow>
              {provider.archived && (
                <InfoRow label="Archived At">
                  {new Date(provider.archived).toLocaleString()}
                </InfoRow>
              )}
              <InfoRow label="Created At">
                {new Date(provider.created_at).toLocaleString()}
              </InfoRow>
            </Stack>
          </Section>

          <Environments
            provider={provider}
            editable={isAdmin && !archived}
            onSave={async (environments) =>
              await updateProvider({ id: provider.id, environments })
            }
          />
        </EntityPage>
      )}
    </PageGuard>
  );
}

/** The environments the provider serves, editable for admins.
 * Interpolation resolves names in a claimed environment through
 * the provider whenever no local secret in it matches. */
function Environments({
  provider,
  editable,
  onSave,
}: {
  provider: Types.SecretProviderRecord;
  editable: boolean;
  onSave: (environments: string[]) => Promise<unknown>;
}) {
  const [environments, setEnvironments] = useState<string[] | null>(null);
  const [saving, setSaving] = useState(false);
  const dirty =
    environments !== null &&
    JSON.stringify(environments) !== JSON.stringify(provider.environments);

  return (
    <Section
      title="Environments"
      icon={<ICONS.Interpolation size="1.3rem" />}
      description="Names interpolated with a claimed environment resolve through this provider, unless a local secret in the environment matches first. An environment can only be served by one provider."
      actions={
        editable && (
          <Button
            leftSection={<ICONS.Save size="1rem" />}
            disabled={!dirty}
            loading={saving}
            onClick={async () => {
              if (!environments) return;
              setSaving(true);
              try {
                await onSave(environments);
                setEnvironments(null);
              } finally {
                setSaving(false);
              }
            }}
          >
            Save
          </Button>
        )
      }
    >
      {editable ? (
        <EnvironmentMultiSelector
          value={environments ?? provider.environments}
          onChange={setEnvironments}
          w={{ base: "100%", xs: 500 }}
        />
      ) : (
        <Group gap="xs">
          {provider.environments.length ? (
            provider.environments.map((environment) => (
              <Badge key={environment} variant="light">
                {environment}
              </Badge>
            ))
          ) : (
            <Text c="dimmed">No environments claimed.</Text>
          )}
        </Group>
      )}
    </Section>
  );
}
