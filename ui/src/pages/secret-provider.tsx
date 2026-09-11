import {
  KIND_MODULES,
  kindDescription,
  kindLabel,
} from "@/kinds/secret-provider";
import {
  useInvalidate,
  useRead,
  useSetTitle,
  useUser,
  useWrite,
} from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { Button, PasswordInput, Stack } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import {
  Config,
  ConfigItem,
  EntityHeader,
  EntityPage,
  PageGuard,
  Section,
} from "mogh_ui";
import { useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import ConfirmDelete from "@/components/confirm-delete";
import {
  ArchiveStatusRow,
  CredentialRow,
  TimestampRows,
} from "@/components/record-details";
import ResourceSelector from "@/components/resource-selector";
import LogsSection from "@/components/logs-table";
import SecretMappingsTable from "@/pages/environments/mappings";

/** The record plus the write-only fields UpdateSecretProvider
 * takes, so the Config can edit them next to the stored ones. */
type ProviderConfig = Types.SecretProviderRecord & {
  /** A new inline credential to store (never returned by the API). */
  credential: string;
  /** Bitwarden only: a new master password to store with the
   * client secret. */
  password: string;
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

  /** Translate the config draft into the update requests: new
   * inline credential material (with its key) or a new token
   * path, never both. An encryption key change without new
   * material moves the stored credential to that key, its own
   * request. */
  const save = async () => {
    if (!provider) return;
    const { credential, password, encryption_key, token_path, ...rest } =
      update;
    const inline = !!(credential || password);
    if (inline && token_path) {
      notifications.show({
        message:
          "Set either a new credential or a credential file path, not both.",
        color: "red",
      });
      throw new Error("Conflicting credential update");
    }
    const moveKey =
      !inline &&
      !token_path &&
      provider.credential_set &&
      encryption_key !== undefined;
    if (Object.keys(rest).length || inline || token_path) {
      await updateProvider({
        id: provider.id,
        ...rest,
        // Only the filled parts are sent: a partial two-part
        // update keeps the other stored part.
        ...(inline
          ? {
              credential: credential || undefined,
              password: password || undefined,
              encryption_key,
            }
          : {}),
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
            status={kindLabel(provider.kind)}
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
              <ArchiveStatusRow
                archived={archived}
                isAdmin={isAdmin}
                onRestore={() => restore({ id: provider.id })}
                restorePending={restorePending}
                actions={
                  <Button
                    leftSection={<ICONS.Search size="1rem" />}
                    onClick={() => test({ id: provider.id })}
                    loading={testPending}
                    variant="light"
                  >
                    Test Provider
                  </Button>
                }
              />
              <CredentialRow
                credentialSet={provider.credential_set}
                paths={[provider.token_path]}
              />
              <TimestampRows record={provider} />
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

          <LogsSection lock={{ target: provider.id }} />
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
  const { labels } = KIND_MODULES[provider.kind];
  const authEndpoint = labels.authEndpoint;
  const credentialId = labels.credentialId;
  const original: ProviderConfig = {
    ...provider,
    auth_endpoint: provider.auth_endpoint ?? "",
    credential_id: provider.credential_id ?? "",
    token_path: provider.token_path ?? "",
    credential: "",
    password: "",
  };
  // New inline credential material typed into either part.
  const inline = !!(update.credential || update.password);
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
                label: labels.endpoint,
                placeholder: labels.endpointPlaceholder,
                description: labels.endpointDescription,
              },
              auth_endpoint: {
                label: authEndpoint?.label,
                placeholder: authEndpoint?.placeholder,
                description: authEndpoint?.description,
                type: "string",
                hidden: !authEndpoint,
              },
              credential_id: {
                label: credentialId?.label,
                placeholder: credentialId?.placeholder,
                description: credentialId?.description,
                type: "string",
                hidden: !credentialId,
              },
            },
          },
          {
            label: "Credential",
            description:
              "The credential is write-only: it is never returned by the API. Set a new one to store it encrypted on the database, or point the provider at a file on the Core host. Setting one clears the other.",
            fields: {
              encryption_key: (_, set) =>
                inline || provider.credential_set ? (
                  <ConfigItem
                    label="Encryption Key"
                    description={
                      inline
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
                  label={`New ${labels.credential}`}
                  description="Stored encrypted under the encryption key selected above. Leave empty to keep the current credential."
                >
                  <PasswordInput
                    value={update.credential ?? ""}
                    onChange={(e) => set({ credential: e.currentTarget.value })}
                    placeholder={labels.credentialPlaceholder}
                    disabled={disabled}
                    w={{ base: "100%", sm: 400 }}
                  />
                </ConfigItem>
              ),
              password: (_, set) =>
                labels.password ? (
                  <ConfigItem
                    label={`New ${labels.password.label}`}
                    description="Stored encrypted alongside the client secret. Setting only one of the two keeps the other stored part."
                  >
                    <PasswordInput
                      value={update.password ?? ""}
                      onChange={(e) => set({ password: e.currentTarget.value })}
                      placeholder={labels.password.placeholder}
                      disabled={disabled}
                      w={{ base: "100%", sm: 400 }}
                    />
                  </ConfigItem>
                ) : null,
              token_path: {
                label: labels.tokenPath,
                placeholder: labels.tokenPathPlaceholder,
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
