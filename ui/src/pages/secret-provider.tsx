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
import { Alert, Button, PasswordInput, Stack } from "@mantine/core";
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
import { hostPathDescription } from "@/lib/host-paths";
import {
  planSecretProviderSave,
  type SecretProviderConfig as ProviderConfig,
} from "@/lib/secret-provider";
import EndpointReentryNotice from "@/components/endpoint-reentry";
import InfoRow from "@/components/info-row";
import ConfirmDelete from "@/components/confirm-delete";
import {
  ArchiveStatusRow,
  CredentialRow,
  TimestampRows,
} from "@/components/record-details";
import ResourceSelector from "@/components/resource-selector";
import LogsSection from "@/components/logs-table";
import SecretMappingsTable from "@/pages/environments/mappings";
import { AUTH_MODE_LABELS, authModeOf, labelsFor } from "@/lib/kind-modules";
import { cicadaCredentialError, httpEndpointWarning } from "@/lib/cicada";

export default function SecretProviderPage() {
  const { secretProvider: _secretProvider } = useParams() as {
    secretProvider: string;
  };

  const user = useUser().data;
  const isAdmin = user?.admin ?? false;
  // The credential file path is a path on the Core host: only a
  // super admin sets it.
  const superAdmin = user?.super_admin ?? false;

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

  /** See [planSecretProviderSave]. */
  const save = async () => {
    if (!provider) return;
    const plan = planSecretProviderSave(provider, update);
    if (plan.error) {
      notifications.show({ message: plan.error, color: "red" });
      throw new Error(plan.error);
    }
    if (plan.update) await updateProvider(plan.update);
    if (plan.moveKey) await updateProviderEncryptionKey(plan.moveKey);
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
              {/* Records are redacted for non-admins: the auth mode
                  reads as signing key there, so it shows to admins. */}
              {isAdmin && KIND_MODULES[provider.kind]?.auth && (
                <InfoRow label="Auth">
                  {provider.credential_id
                    ? `${AUTH_MODE_LABELS.ApiKey} ${provider.credential_id}`
                    : AUTH_MODE_LABELS.SigningKey}
                </InfoRow>
              )}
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
            isAdmin={isAdmin}
            superAdmin={superAdmin}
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
  isAdmin,
  superAdmin,
  onSave,
}: {
  provider: Types.SecretProviderRecord;
  update: Partial<ProviderConfig>;
  setUpdate: React.Dispatch<React.SetStateAction<Partial<ProviderConfig>>>;
  disabled: boolean;
  /** The auth mode (Cicada) is only known from an admin's
   * (unredacted) record. */
  isAdmin: boolean;
  /** Only a super admin sets the credential file path. */
  superAdmin: boolean;
  onSave: () => Promise<unknown>;
}) {
  const barbican = provider.kind === Types.SecretProviderKind.Barbican;
  const module = KIND_MODULES[provider.kind];
  const auth = module.auth;
  const storedMode = authModeOf(provider.credential_id);
  const mode = update.auth_mode ?? storedMode;
  // The credential inputs follow the draft auth mode (Cicada).
  const labels = labelsFor(module, auth ? mode : undefined);
  const credentialId = labels.credentialId;
  const original: ProviderConfig = {
    ...provider,
    auth_endpoint: provider.auth_endpoint ?? "",
    credential_id: provider.credential_id ?? "",
    token_path: provider.token_path ?? "",
    credential: "",
    resend_credential_files: false,
    auth_mode: storedMode,
  };
  // An endpoint (or Cicada credential id) change needs the
  // credential again: the notice says so, and the resend switch
  // greys out the other inputs.
  const { reentry } = planSecretProviderSave(provider, update);
  const resend = reentry.required && !!update.resend_credential_files;
  const httpWarning = auth
    ? httpEndpointWarning(update.endpoint ?? provider.endpoint, mode, "secret")
    : null;
  const credentialError =
    auth && update.credential
      ? cicadaCredentialError(update.credential, mode)
      : null;
  return (
    <Config
      title="Config"
      icon={<ICONS.Config size="1.2rem" />}
      original={original}
      update={update}
      setUpdate={setUpdate}
      onSave={onSave}
      disabled={disabled}
      secretKeys={["credential"]}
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
              ["http_warning" as any]: () =>
                httpWarning && (
                  <Alert color="yellow" title="Unencrypted endpoint">
                    {httpWarning}
                  </Alert>
                ),
              auth_endpoint: {
                label: "Keystone Auth Endpoint",
                placeholder: "https://keystone.example.com:5000",
                description:
                  "The Keystone identity endpoint the application credential authenticates against.",
                type: "string",
                hidden: !barbican,
              },
              // Admins only: the record is redacted for anyone else.
              auth_mode: {
                label: "Auth",
                description: auth?.descriptions[mode],
                options: Object.entries(AUTH_MODE_LABELS).map(
                  ([value, label]) => ({ value, label }),
                ),
                hidden: !auth || !isAdmin,
              },
              credential_id: {
                label: credentialId?.label,
                placeholder: credentialId?.placeholder,
                description: credentialId?.description,
                type: "string",
                hidden: !credentialId || (!!auth && !isAdmin),
              },
            },
          },
          {
            label: "Credential",
            description:
              "The credential is write-only: it is never returned by the API. Set a new one to store it encrypted on the database, or point the provider at a file on the Core host. Setting one clears the other.",
            fields: {
              resend_credential_files: (_, set) => (
                <EndpointReentryNotice
                  reentry={reentry}
                  credential={labels.credential}
                  storedFiles={
                    !provider.credential_set && !!provider.token_path
                  }
                  superAdmin={superAdmin}
                  resend={resend}
                  onResend={(resend_credential_files) =>
                    set({ resend_credential_files })
                  }
                  resendDisabled={
                    disabled || !!update.credential || !!update.token_path
                  }
                />
              ),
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
                      disabled={disabled || !!update.token_path || resend}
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
                    disabled={disabled || resend}
                    error={credentialError}
                    w={{ base: "100%", sm: 400 }}
                  />
                </ConfigItem>
              ),
              token_path: {
                label: labels.tokenPath,
                placeholder: labels.tokenPathPlaceholder,
                description: hostPathDescription(
                  "Read the credential from this file on the Core host instead of the database.",
                  superAdmin,
                ),
                type: "string",
                disabled: !superAdmin || resend,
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
