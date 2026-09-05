import InfoRow from "@/components/info-row";
import { KIND_MODULES, kindDescription } from "@/kinds/secret-provider";
import {
  useInvalidate,
  useRead,
  useSetTitle,
  useUser,
  useWrite,
} from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { Badge, Button, PasswordInput, Stack, Text } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import {
  Config,
  ConfigItem,
  EntityHeader,
  EntityPage,
  fmtUpperCamelcase,
  PageGuard,
  Section,
} from "mogh_ui";
import { useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import ConfirmDelete from "@/components/confirm-delete";
import ResourceSelector from "@/components/resource-selector";
import SecretMappingsTable from "@/pages/environments/mappings";

/** The record plus the write-only fields UpdateSecretProvider
 * takes, so the Config can edit them next to the stored ones. */
type ProviderConfig = Types.SecretProviderRecord & {
  /** A new inline credential to store (never returned by the API). */
  credential: string;
};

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

  useSetTitle(provider ? provider.name + " | Providers" : undefined);

  const archived = !!provider?.archived;

  // Not persisted like the other pages' config drafts: the draft
  // may hold a credential, which must not land in localStorage.
  const [update, setUpdate] = useState<Partial<ProviderConfig>>({});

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
      inv(["GetEncryptionKeyUsage"]);
      notifications.show({
        message: "Saved changes to secret provider.",
        color: "green",
      });
    },
  });

  const { mutateAsync: updateProviderEncryptionKey } = useWrite(
    "UpdateSecretProviderEncryptionKey",
    {
      onSuccess: () => {
        invalidate();
        inv(["GetEncryptionKeyUsage"]);
        notifications.show({
          message: "Moved the stored credential to the encryption key.",
          color: "green",
        });
      },
    },
  );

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
        inv(["ListArchive"]);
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
        invalidate();
        inv(["ListArchive"]);
        notifications.show({
          message: archived
            ? "Permanently deleted secret provider."
            : "Moved secret provider to the Archive.",
          color: "green",
        });
        nav("/environments?tab=providers");
      },
    },
  );

  /** Translate the config draft into the update requests: a new
   * credential (with its key) or a new token path, never both. An
   * encryption key change without a new credential moves the
   * stored credential to that key, its own request. */
  const save = async () => {
    if (!provider) return;
    const { credential, encryption_key, token_path, ...rest } = update;
    if (credential && token_path) {
      notifications.show({
        message:
          "Set either a new credential or a credential file path, not both.",
        color: "red",
      });
      throw new Error("Conflicting credential update");
    }
    const moveKey =
      !credential &&
      !token_path &&
      provider.credential_set &&
      encryption_key !== undefined;
    if (Object.keys(rest).length || credential || token_path) {
      await updateProvider({
        id: provider.id,
        ...rest,
        ...(credential ? { credential, encryption_key } : {}),
        ...(token_path ? { token_path } : {}),
      });
    }
    if (moveKey) {
      await updateProviderEncryptionKey({ id: provider.id, encryption_key });
    }
    setUpdate({});
  };

  return (
    <PageGuard
      isPending={isPending}
      error={!provider ? "Secret Provider could not be found." : undefined}
    >
      {provider && (
        <EntityPage title={provider.name} backTo="/environments?tab=providers">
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
                      ? "The provider's mappings are deleted with it; their environments fall back to the remaining chain."
                      : "The provider moves to the Archive, where it can be restored or permanently deleted. Its mappings stop resolving but stay configured until the provider is permanently deleted."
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
          >
            <Stack gap="xs">
              <InfoRow label="Status" align="center">
                {archived ? (
                  <Badge color="orange" variant="light">
                    Archived
                  </Badge>
                ) : (
                  <Badge color="green.8" variant="light">
                    Active
                  </Badge>
                )}
                {isAdmin &&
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
                  ))}
              </InfoRow>
              <InfoRow label="Credential">
                {provider.credential_set ? (
                  "Encrypted on database"
                ) : provider.token_path ? (
                  `File on the Core host: ${provider.token_path}`
                ) : (
                  <Text c="dimmed" span>
                    None set
                  </Text>
                )}
              </InfoRow>
              {provider.archived && (
                <InfoRow label="Archived At">
                  {new Date(provider.archived).toLocaleString()}
                </InfoRow>
              )}
              <InfoRow label="Created At">
                {new Date(provider.created_at).toLocaleString()}
              </InfoRow>
              <InfoRow label="Updated At">
                {new Date(provider.updated_at).toLocaleString()}
              </InfoRow>
            </Stack>
          </Section>

          <Section
            title="Mappings"
            icon={<ICONS.SecretMapping size="1.3rem" />}
            description={
              archived
                ? "The provider is archived: its mappings stop resolving until it is restored (a permanent delete removes them)."
                : "The resolution rules on this provider: which remote location serves which environment. Each mapping is configured on its own page."
            }
          >
            <SecretMappingsTable provider={provider.id} />
          </Section>

          <ProviderConfig
            provider={provider}
            update={update}
            setUpdate={setUpdate}
            disabled={!isAdmin || archived}
            onSave={save}
          />
        </EntityPage>
      )}
    </PageGuard>
  );
}

/** The connection, credential and cache settings, with the kind
 * specific labels of the create form. */
function ProviderConfig({
  provider,
  update,
  setUpdate,
  disabled,
  onSave,
}: {
  provider: Types.SecretProviderRecord;
  update: Partial<ProviderConfig>;
  setUpdate: React.Dispatch<React.SetStateAction<Partial<ProviderConfig>>>;
  disabled: boolean;
  onSave: () => Promise<unknown>;
}) {
  const vault = provider.kind === Types.SecretProviderKind.Vault;
  const module = KIND_MODULES[provider.kind];
  const original: ProviderConfig = {
    ...provider,
    auth_endpoint: provider.auth_endpoint ?? "",
    credential_id: provider.credential_id ?? "",
    token_path: provider.token_path ?? "",
    credential: "",
  };
  return (
    <Config
      title="Config"
      icon={<ICONS.Config size="1.2rem" />}
      original={original}
      update={update}
      setUpdate={setUpdate}
      onSave={onSave}
      disabled={disabled}
      groups={{
        "": [
          {
            label: "Connection",
            fields: {
              endpoint: {
                label: vault ? "Vault Address" : "Key Manager Endpoint",
                placeholder: vault
                  ? "https://vault.example.com:8200"
                  : "https://keymanager.example.com:9311",
                description: vault
                  ? "The Vault / OpenBao server address."
                  : "The OpenStack Key Manager (Barbican) endpoint.",
              },
              auth_endpoint: {
                label: "Keystone Auth Endpoint",
                placeholder: "https://keystone.example.com:5000",
                description:
                  "The Keystone identity endpoint the application credential authenticates against.",
                type: "string",
                hidden: vault,
              },
              credential_id: {
                label: vault ? "AppRole Role ID" : "Application Credential ID",
                placeholder: vault
                  ? "Log in via AppRole instead of a static token"
                  : "The Keystone application credential id (UUID)",
                description: vault
                  ? "Optional. When set, the credential is the AppRole secret id and the provider logs in through auth/approle/login. Empty: a static token."
                  : "Required for Barbican providers.",
                type: "string",
              },
            },
          },
          {
            label: "Credential",
            description:
              "The credential is write-only: it is never returned by the API. Set a new one to store it encrypted on the database, or point the provider at a file on the Core host. Setting one clears the other.",
            fields: {
              encryption_key: (_, set) =>
                update.credential || provider.credential_set ? (
                  <ConfigItem
                    label="Encryption Key"
                    description={
                      update.credential
                        ? "The key the new credential is encrypted under. Empty: the provider's current key, else the instance default."
                        : "The key the stored credential is encrypted under. Changing it re-encrypts the credential under the new key."
                    }
                  >
                    <ResourceSelector
                      type="EncryptionKey"
                      selected={
                        update.encryption_key ??
                        provider.encryption_key ??
                        undefined
                      }
                      onSelect={(encryption_key) => set({ encryption_key })}
                      disabled={disabled || !!update.token_path}
                      targetProps={{ w: { base: "100%", sm: 400 } }}
                    />
                  </ConfigItem>
                ) : null,
              credential: (_, set) => (
                <ConfigItem
                  label={`New ${module.credential.inline}`}
                  description="Stored encrypted under the encryption key selected above. Leave empty to keep the current credential."
                >
                  <PasswordInput
                    value={update.credential ?? ""}
                    onChange={(e) => set({ credential: e.currentTarget.value })}
                    placeholder={module.credential.inlinePlaceholder}
                    disabled={disabled}
                    w={{ base: "100%", sm: 400 }}
                  />
                </ConfigItem>
              ),
              token_path: {
                label: module.credential.file,
                placeholder: module.credential.filePlaceholder,
                description:
                  "Read the credential from this file on the Core host instead of the database.",
                type: "string",
              },
            },
          },
          {
            label: "Cache",
            fields: {
              cache_ttl_secs: {
                label: "Cache TTL (seconds)",
                description:
                  "How long fetched values are served from the Core memory cache before being fetched again.",
              },
            },
          },
        ],
      }}
    />
  );
}
