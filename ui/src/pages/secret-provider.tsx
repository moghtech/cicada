import {
  InfoRow,
  SecretProviderKindInfo,
  kindDescription,
} from "@/secret-provider";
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
import { useNavigate, useParams } from "react-router-dom";
import ConfirmDelete from "@/components/confirm-delete";
import EncryptionKeySelector from "@/components/encryption-key-selector";
import ResourceLink from "@/components/resource-link";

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
      ["ListSecretMappings"],
      ["GetSecretMapping"],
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
      onSuccess: () => {
        notifications.show({
          message: "Provider is reachable, credentials verified.",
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
        nav("/secrets?tab=providers");
      },
    },
  );

  return (
    <PageGuard
      isPending={isPending}
      error={!provider ? "Secret Provider could not be found." : undefined}
    >
      {provider && (
        <EntityPage title={provider.name} backTo="/secrets?tab=providers">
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
                      ? "The provider's mappings are deleted with it, freeing their environments."
                      : "The provider moves to the Archive, where it can be restored or permanently deleted. Its mappings stop resolving but keep their environment claims until the provider is permanently deleted."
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

          <Mappings provider={provider} />
        </EntityPage>
      )}
    </PageGuard>
  );
}

/** The mappings resolving through the provider. Read-only here:
 * each mapping configures its remote location and environments on
 * its own page. */
function Mappings({ provider }: { provider: Types.SecretProviderRecord }) {
  // Server-side filter: only this provider's mappings come over
  // the wire.
  const { data } = useRead("ListSecretMappings", {
    limit: 0,
    provider: provider.id,
  });
  const mappings = data ?? [];
  return (
    <Section
      title="Mappings"
      icon={<ICONS.SecretMapping size="1.3rem" />}
      description={
        provider.archived
          ? "The provider is archived: its mappings stop resolving but keep their environment claims until it is restored or permanently deleted."
          : "The resolution rules on this provider: which remote location serves which environments. Each mapping is configured on its own page."
      }
    >
      <Stack gap="xs">
        {mappings.length === 0 && (
          <Text c="dimmed">No mappings on this provider.</Text>
        )}
        {mappings.map((mapping) => (
          <Group key={mapping.id} gap="md" wrap="wrap" align="center">
            <ResourceLink
              type="SecretMapping"
              id={mapping.id}
              resource={mapping}
            />
            <Text size="sm" c="dimmed">
              {fmtUpperCamelcase(mapping.mode)}
              {mapping.path ? ` — ${mapping.path}` : ""}
            </Text>
            <Group gap="xs">
              {mapping.environments.map((environment) => (
                <Badge key={environment} variant="light">
                  {environment}
                </Badge>
              ))}
            </Group>
          </Group>
        ))}
      </Stack>
    </Section>
  );
}
