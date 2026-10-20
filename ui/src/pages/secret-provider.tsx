import {
  KIND_MODULES,
  kindDescription,
  kindLabel,
} from "@/kinds/secret-provider";
import { useRead, useSetTitle, useWrite } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { Button } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { Config, EntityPage, PageGuard, Section } from "mogh_ui";
import { useParams } from "react-router-dom";
import {
  planSecretProviderSave,
  type SecretProviderConfig as ProviderConfig,
} from "@/lib/secret-provider";
import { providerConnectionFields } from "@/components/provider-config";
import {
  credentialFields,
  identityFields,
  ProviderDetails,
  ProviderPageHeader,
  useProviderPage,
} from "@/components/provider-page";
import LogsSection from "@/components/logs-table";
import SecretMappingsTable from "@/pages/environments/mappings";
import { KEYSTONE_AUTH_ENDPOINT } from "@/kinds/shared/connections";
import { credentialModeOf, labelsFor } from "@/lib/kind-modules";
import { cicadaCredentialError, httpEndpointWarning } from "@/lib/cicada";
import { keyedByParam } from "@/lib/keyed-page";
import { planIdentity } from "@/lib/provider-save";
import { vaultSettingErrors } from "@/lib/vault";

/** Keyed by the provider id ([keyedByParam]): the config draft (a
 * typed credential included) and the mappings table's selection
 * belong to one provider. */
export default keyedByParam("secretProvider", SecretProviderPage);

function SecretProviderPage() {
  const { secretProvider: _secretProvider } = useParams() as {
    secretProvider: string;
  };

  const { data: provider, isPending } = useRead("GetSecretProvider", {
    id: _secretProvider,
  });

  useSetTitle(provider ? provider.name + " | Providers" : undefined);

  const page = useProviderPage({
    provider,
    noun: "secret provider",
    writes: {
      update: "UpdateSecretProvider",
      moveKey: "UpdateSecretProviderEncryptionKey",
      restore: "RestoreSecretProvider",
      delete: "DeleteSecretProvider",
    },
    invalidate: [
      "ListSecretProviders",
      "GetSecretProvider",
      "ListSecretMappings",
      "GetSecretMapping",
      "ListEnvironments",
    ],
    listPath: "/secret-providers",
    plan: planSecretProviderSave,
  });
  const { isAdmin, archived } = page;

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

  return (
    <PageGuard
      isPending={isPending}
      error={!provider ? "Secret Provider could not be found." : undefined}
    >
      {provider && (
        <EntityPage title={provider.name} backTo="/secret-providers">
          <ProviderPageHeader
            page={page}
            provider={provider}
            entityType="Secret Provider"
            kind={kindLabel(provider.kind)}
            icon={ICONS.SecretProvider}
            notes={{
              archive:
                "Its mappings stop resolving but stay configured until the provider is permanently deleted.",
              purge:
                "The provider's mappings are deleted with it; their environments fall back to the remaining chain.",
            }}
          />

          <ProviderDetails
            page={page}
            provider={provider}
            description={kindDescription(provider.kind)}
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
            auth={!!KIND_MODULES[provider.kind]?.auth}
            credentialPaths={[provider.token_path]}
            identity={provider.jwt_path}
          />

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
            update={page.update}
            setUpdate={page.setUpdate}
            disabled={!isAdmin || archived}
            isAdmin={isAdmin}
            superAdmin={page.superAdmin}
            onSave={page.save}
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
  /** Only a super admin sets the credential file path (and the
   * workload identity token file path). */
  superAdmin: boolean;
  onSave: () => Promise<unknown>;
}) {
  const barbican = provider.kind === Types.SecretProviderKind.Barbican;
  const vault = provider.kind === Types.SecretProviderKind.Vault;
  const module = KIND_MODULES[provider.kind];
  const auth = module.auth;
  const storedMode = credentialModeOf(provider.credential_id);
  const mode = update.auth_mode ?? storedMode;
  const original: ProviderConfig = {
    ...provider,
    auth_endpoint: provider.auth_endpoint ?? "",
    credential_id: provider.credential_id ?? "",
    namespace: provider.namespace ?? "",
    kv_mount: provider.kv_mount ?? "",
    auth_mount: provider.auth_mount ?? "",
    role: provider.role ?? "",
    token_path: provider.token_path ?? "",
    federation_idp: provider.federation_idp ?? "",
    federation_protocol: provider.federation_protocol ?? "",
    project_id: provider.project_id ?? "",
    jwt_path: provider.jwt_path ?? "",
    credential: "",
    resend_credential_files: false,
    auth_mode: storedMode,
  };
  // An endpoint (or Cicada credential id) change needs the
  // credential again: the notice says so, and the resend switch
  // greys out the other inputs.
  const { reentry } = planSecretProviderSave(provider, update, superAdmin);
  const resend = reentry.required && !!update.resend_credential_files;
  // The inline, file and identity inputs are exclusive: typing into
  // one greys the others out.
  const inline = !!update.credential;
  const files = !!update.token_path || (resend && !!provider.token_path);
  const identity = planIdentity({
    stored: provider.jwt_path,
    draft: update.jwt_path,
    credentialSent: inline || files,
    resend,
    superAdmin,
  });
  const identityEntered =
    !!update.jwt_path?.trim() || (resend && !!provider.jwt_path);
  // The credential inputs follow the draft auth mode (Cicada; neutral
  // while on the workload identity).
  const labels = labelsFor(module, auth ? mode : undefined, identity.on);
  const httpWarning = auth
    ? httpEndpointWarning(
        update.endpoint ?? provider.endpoint,
        identity.on ? "Identity" : mode,
        "secret",
      )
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
            fields: providerConnectionFields<ProviderConfig>({
              labels,
              httpWarning,
              authEndpoint: barbican ? KEYSTONE_AUTH_ENDPOINT : false,
              auth,
              mode,
              identity: identity.on,
              isAdmin,
              vault: vault
                ? {
                    errors: vaultSettingErrors(update),
                    moves:
                      "Every mapping on the provider is read under the new value: their paths are not rewritten.",
                  }
                : undefined,
            }),
          },
          {
            label: "Credential",
            description:
              "The credential is write-only: it is never returned by the API. Set a new one to store it encrypted on the database, point the provider at a file on the Core host, or switch it to a workload identity (a token file the platform issues: nothing is stored). Setting one clears the others.",
            fields: {
              ...credentialFields<ProviderConfig>({
                provider,
                update,
                labels,
                reentry,
                resend,
                superAdmin,
                notice: {
                  credential: labels.credential,
                  storedFiles:
                    !provider.credential_set && !!provider.token_path,
                  identity: !!provider.jwt_path,
                  resendDisabled:
                    disabled ||
                    inline ||
                    !!update.token_path ||
                    !!update.jwt_path?.trim(),
                },
                key: {
                  shown: inline || provider.credential_set,
                  inline,
                  disabled: disabled || files || identityEntered,
                },
                credential: {
                  description: provider.jwt_path
                    ? "Stored encrypted under the encryption key selected above, replacing the workload identity. Leave empty to keep the identity."
                    : undefined,
                  disabled: disabled || files || identityEntered,
                  error: credentialError,
                },
                tokenPathDisabled:
                  inline || identityEntered || !superAdmin || resend,
              }),
              ...(module.identity
                ? identityFields<ProviderConfig>({
                    identity: module.identity,
                    on: identity.on,
                    stored: provider.jwt_path,
                    superAdmin,
                    disabled: disabled || inline || files,
                    error: identity.error,
                  })
                : {}),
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
