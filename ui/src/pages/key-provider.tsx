import { providerConnectionFields } from "@/components/provider-config";
import {
  credentialFields,
  identityFields,
  ProviderDetails,
  ProviderPageHeader,
  useProviderPage,
} from "@/components/provider-page";
import { KIND_MODULES, kindDescription, kindLabel } from "@/kinds/key-provider";
import { OVH_TOKEN_ENDPOINT, ovhKmsLabels } from "@/kinds/key-provider/ovh";
import { OVH_CERTIFICATE_HIDDEN } from "@/lib/ovh-kms";
import { KEYSTONE_AUTH_ENDPOINT } from "@/kinds/shared/connections";
import { useRead, useSetTitle, useWrite } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { hostPathDescription } from "@/lib/host-paths";
import {
  appKeyLoadChain,
  KEYS_LIVE_ON_SUPER_ADMIN,
  keysLiveOn,
  kmsHttpWarning,
  planKeyProviderSave,
  type ProviderConfig,
} from "@/lib/key-provider";
import { Alert, Button, Text, Textarea } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import {
  Config,
  ConfigItem,
  CopyText,
  EntityPage,
  PageGuard,
  Section,
  InfoRow,
} from "mogh_ui";
import { useState } from "react";
import { useParams } from "react-router-dom";
import LogsSection from "@/components/logs-table";
import { EncryptionKeysTable } from "@/pages/encryption/keys";
import { forbiddenMessage } from "@/lib/hooks";
import { credentialModeOf, labelsFor } from "@/lib/kind-modules";
import { cicadaCredentialError, httpEndpointWarning } from "@/lib/cicada";
import { keyedByParam } from "@/lib/keyed-page";
import { planIdentity } from "@/lib/provider-save";
import { vaultSettingErrors } from "@/lib/vault";

/** Keyed by the provider id ([keyedByParam]): the config draft (a
 * typed credential included), a 403 lock and the keys table's
 * selection belong to one provider. */
export default keyedByParam("keyProvider", KeyProviderPage);

function KeyProviderPage() {
  const { keyProvider: _keyProvider } = useParams() as {
    keyProvider: string;
  };

  const { data: provider, isPending } = useRead("GetKeyProvider", {
    id: _keyProvider,
  });

  useSetTitle(provider ? provider.name + " | Key Providers" : undefined);

  // Why the connection and credential can't be changed: a 403 the
  // lists could not foresee, kept until the page reloads.
  const [forbidden, setForbidden] = useState<string>();
  const page = useProviderPage({
    provider,
    noun: "key provider",
    writes: {
      update: "UpdateKeyProvider",
      moveKey: "UpdateKeyProviderEncryptionKey",
      restore: "RestoreKeyProvider",
      delete: "DeleteKeyProvider",
    },
    invalidate: ["ListKeyProviders", "GetKeyProvider", "ListEncryptionKeys"],
    listPath: "/key-providers",
    plan: planKeyProviderSave,
    keyNoun: "bootstrap key",
    /** A 403 on the connection / credential: say why, drop the draft
     * (it cannot be saved) and lock the config. */
    onError: (e, dropDraft) => {
      const message = forbiddenMessage(e);
      if (!message) return;
      setForbidden(message);
      dropDraft();
    },
  });
  const { isAdmin, superAdmin, archived } = page;

  // Whether any active key lives on the provider (the delete
  // guard); archived keys still pin it, surfaced by the server.
  const { data: keys } = useRead(
    "ListEncryptionKeys",
    { limit: 1, provider: _keyProvider },
    { enabled: !!provider },
  );

  // Only a super admin changes the connection or credential of a
  // provider the app secrets (TOTP, login provider client secrets)
  // load through. The app key's chain shows in the lists; the rest
  // (keys a client secret still rests under, archived rows) only
  // in the server's 403, kept here to say so until the page reloads.
  const walkChain = isAdmin && !superAdmin;
  const { data: allKeys } = useRead(
    "ListEncryptionKeys",
    { limit: 0 },
    { enabled: walkChain },
  );
  const { data: allProviders } = useRead(
    "ListKeyProviders",
    { limit: 0 },
    { enabled: walkChain },
  );
  const chain = appKeyLoadChain(allKeys, allProviders);
  const guardedBy =
    walkChain && provider && chain.providers.has(provider.id)
      ? chain.appKey?.name
      : undefined;
  // Only a super admin changes the connection or credential of a
  // provider encryption keys live on, archived ones included: every
  // load of them goes through its endpoint. Renaming it and moving
  // its stored credential to another bootstrap key stay any admin's.
  const { data: archivedKeys } = useRead(
    "ListArchivedEncryptionKeys",
    { limit: 0 },
    { enabled: !!provider && walkChain },
  );
  const connectionLocked =
    walkChain && !!provider && keysLiveOn(provider, keys, archivedKeys);
  const superAdminOnly = guardedBy
    ? `The app key '${guardedBy}' loads through this provider: only a super admin can change its connection or credential, or move its credential to another bootstrap key. Renaming and testing it stay any admin's.`
    : forbidden;

  const { mutate: test, isPending: testPending } = useWrite("TestKeyProvider", {
    onSuccess: () => {
      notifications.show({
        message: "Provider is reachable, credentials verified.",
        color: "green",
      });
    },
  });

  return (
    <PageGuard
      isPending={isPending}
      error={!provider ? "Key Provider could not be found." : undefined}
    >
      {provider && (
        <EntityPage title={provider.name} backTo="/key-providers">
          <ProviderPageHeader
            page={page}
            provider={provider}
            entityType="Key Provider"
            kind={kindLabel(provider.kind)}
            icon={ICONS.KeyProvider}
            notes={{}}
            deleteDisabled={(keys?.length ?? 0) > 0}
          />

          <ProviderDetails
            page={page}
            provider={provider}
            description={kindDescription(provider.kind)}
            alert={
              isAdmin &&
              !archived &&
              superAdminOnly && (
                <Alert color="yellow" title="Super admin only">
                  {superAdminOnly}
                </Alert>
              )
            }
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
            rows={
              provider.kms_id && (
                <InfoRow label="KMS ID">
                  <CopyText content={provider.kms_id} />
                </InfoRow>
              )
            }
            auth={!!KIND_MODULES[provider.kind]?.auth}
            credentialPaths={[
              provider.token_path,
              provider.certificate_path,
              provider.certificate_key_path,
            ]}
            identity={provider.jwt_path}
          />

          <Section
            title="Encryption Keys"
            icon={<ICONS.EncryptionKey size="1.3rem" />}
            description="The keys reached through this provider. A provider cannot be deleted while active keys live on it; archived keys block its permanent deletion and cannot be restored while it is archived."
          >
            <EncryptionKeysTable provider={provider} />
          </Section>

          <ProviderConfig
            provider={provider}
            update={page.update}
            setUpdate={page.setUpdate}
            disabled={!isAdmin || archived || !!superAdminOnly}
            locked={connectionLocked ? KEYS_LIVE_ON_SUPER_ADMIN : undefined}
            isAdmin={isAdmin}
            superAdmin={superAdmin}
            onSave={page.save}
          />

          <LogsSection lock={{ target: provider.id }} />
        </EntityPage>
      )}
    </PageGuard>
  );
}

/** The connection and credential settings, with the kind specific
 * labels of the create form. */
function ProviderConfig({
  provider,
  update,
  setUpdate,
  disabled,
  locked,
  isAdmin,
  superAdmin,
  onSave,
}: {
  provider: Types.KeyProviderRecord;
  update: Partial<ProviderConfig>;
  setUpdate: React.Dispatch<React.SetStateAction<Partial<ProviderConfig>>>;
  disabled: boolean;
  /** Why the viewer may not change the connection or credential
   * (the bootstrap key of the stored credential stays open). */
  locked?: string;
  /** The auth mode (Cicada) is only known from an admin's
   * (unredacted) record. */
  isAdmin: boolean;
  /** Only a super admin sets the credential file paths (and the
   * workload identity token file path). */
  superAdmin: boolean;
  onSave: () => Promise<unknown>;
}) {
  const kind = provider.kind;
  const ovh = kind === Types.KeyProviderKind.OvhKms;
  const barbican = kind === Types.KeyProviderKind.Barbican;
  const vault = kind === Types.KeyProviderKind.Vault;
  const module = KIND_MODULES[kind];
  const auth = module.auth;
  const storedMode = credentialModeOf(provider.credential_id);
  const mode = update.auth_mode ?? storedMode;
  // An OVH KMS service account (its client id, draft or stored): the
  // credential is then its client secret, and no certificate goes
  // with it.
  const clientId = ovh
    ? (update.credential_id ?? provider.credential_id)?.trim()
    : undefined;
  const original: ProviderConfig = {
    ...provider,
    auth_endpoint: provider.auth_endpoint ?? "",
    credential_id: provider.credential_id ?? "",
    namespace: provider.namespace ?? "",
    kv_mount: provider.kv_mount ?? "",
    auth_mount: provider.auth_mount ?? "",
    role: provider.role ?? "",
    token_path: provider.token_path ?? "",
    certificate_path: provider.certificate_path ?? "",
    certificate_key_path: provider.certificate_key_path ?? "",
    federation_idp: provider.federation_idp ?? "",
    federation_protocol: provider.federation_protocol ?? "",
    project_id: provider.project_id ?? "",
    jwt_path: provider.jwt_path ?? "",
    credential: "",
    certificate: "",
    certificate_key: "",
    resend_credential_files: false,
    auth_mode: storedMode,
  };
  // An endpoint (or Cicada credential id) change needs the
  // credential again: the notice says so (and which stored file
  // paths new ones leave behind), and resending the stored file
  // paths (or the identity token file path) counts as files below.
  const plan = planKeyProviderSave(provider, update, superAdmin);
  const { reentry } = plan;
  const resend = reentry.required && !!update.resend_credential_files;
  // The inline, file and identity inputs are exclusive: typing
  // into one side greys the others out.
  const inline = !!(
    update.credential ||
    update.certificate ||
    update.certificate_key
  );
  const storedFiles = !!(
    provider.token_path ||
    provider.certificate_path ||
    provider.certificate_key_path
  );
  const files = !!(
    update.token_path ||
    update.certificate_path ||
    update.certificate_key_path ||
    (resend && storedFiles)
  );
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
  // while on the workload identity), or the OVH KMS service account.
  const labels = ovh
    ? ovhKmsLabels(clientId)
    : labelsFor(module, auth ? mode : undefined, identity.on);
  const httpWarning = auth
    ? httpEndpointWarning(
        update.endpoint ?? provider.endpoint,
        identity.on ? "Identity" : mode,
        "key",
      )
    : kmsHttpWarning(
        update.endpoint ?? provider.endpoint,
        update.auth_endpoint ?? provider.auth_endpoint,
      );
  const credentialError =
    auth && update.credential
      ? cicadaCredentialError(update.credential, mode)
      : null;
  /** A credential input's description, with why it is disabled. */
  const withLock = (description: string) =>
    locked ? `${description} ${locked}` : description;
  const pem = (
    key: "certificate" | "certificate_key",
    set: (value: Partial<ProviderConfig>) => void,
    label: string,
    description: string,
    placeholder: string,
  ) => (
    <ConfigItem label={label} description={withLock(description)}>
      <Textarea
        value={update[key] ?? ""}
        onChange={(e) => set({ [key]: e.currentTarget.value })}
        placeholder={placeholder}
        autosize
        minRows={2}
        maxRows={6}
        disabled={disabled || files || identityEntered || !!locked}
        w={{ base: "100%", sm: 400 }}
      />
    </ConfigItem>
  );
  // The certificate inputs make no sense next to a service account.
  const certificateHidden = !ovh || !!clientId;
  const credentialDescription = ovh
    ? "The credential is write-only: it is never returned by the API. Store a bearer token (or a service account's client secret) and / or an mTLS certificate encrypted on the database, or point the provider at files on the Core host. Setting one side clears the other."
    : module.identity
      ? "The credential is write-only: it is never returned by the API. Set a new one to store it encrypted on the database, point the provider at a file on the Core host, or switch it to a workload identity (a token file the platform issues: nothing is stored). Setting one clears the others."
      : "The credential is write-only: it is never returned by the API. Set a new one to store it encrypted on the database, or point the provider at a file on the Core host. Setting one clears the other.";
  return (
    <Config
      title="Config"
      icon={<ICONS.Config size="1.2rem" />}
      original={original}
      update={update}
      setUpdate={setUpdate}
      onSave={onSave}
      disabled={disabled}
      secretKeys={["credential", "certificate", "certificate_key"]}
      groups={{
        "": [
          {
            label: "Connection",
            fields: providerConnectionFields<ProviderConfig>({
              labels,
              httpWarning,
              authEndpoint: barbican
                ? KEYSTONE_AUTH_ENDPOINT
                : ovh && clientId
                  ? OVH_TOKEN_ENDPOINT
                  : false,
              auth,
              mode,
              identity: identity.on,
              isAdmin,
              vault: vault
                ? {
                    errors: vaultSettingErrors(update),
                    moves:
                      "Every key on the provider is read under the new value: their stored paths are not rewritten.",
                  }
                : undefined,
              locked,
            }),
          },
          {
            label: "Credential",
            description: credentialDescription,
            fields: {
              ...credentialFields<ProviderConfig>({
                provider,
                update,
                labels,
                reentry,
                resend,
                superAdmin,
                notice: {
                  credential: ovh
                    ? clientId
                      ? "client secret"
                      : "bearer token and / or certificate"
                    : labels.credential,
                  storedFiles: !provider.credential_set && storedFiles,
                  identity: !!provider.jwt_path,
                  resendDisabled:
                    disabled ||
                    inline ||
                    !!(
                      update.token_path ||
                      update.certificate_path ||
                      update.certificate_key_path ||
                      update.jwt_path?.trim()
                    ),
                  hint: plan.missingPaths ? plan.error : undefined,
                  note:
                    ovh && !resend
                      ? "The new endpoint gets only the parts entered below: a stored token or certificate left empty is dropped, not sent on."
                      : undefined,
                },
                key: {
                  shown: inline || provider.credential_set,
                  inline,
                  disabled: disabled || files || identityEntered,
                  descriptions: {
                    new: "The bootstrap key the new credential is encrypted under, any kind (an External key chains this provider behind its provider; one whose chain leads back here is refused). Empty: the provider's current key.",
                    stored:
                      "The bootstrap key the stored credential is encrypted under, any kind (an External key chains this provider behind its provider; one whose chain leads back here is refused). Changing it re-encrypts the credential under the new key.",
                  },
                },
                credential: {
                  description: withLock(
                    provider.jwt_path
                      ? "Stored encrypted under the bootstrap key selected above, replacing the workload identity. Leave empty to keep the identity."
                      : "Stored encrypted under the bootstrap key selected above. Leave empty to keep the current credential.",
                  ),
                  disabled: disabled || files || identityEntered || !!locked,
                  error: credentialError,
                },
                tokenPathDisabled:
                  inline || identityEntered || !superAdmin || resend,
              }),
              // With a service account the certificate inputs give
              // way to a note.
              certificate: (_, set) =>
                !ovh ? null : certificateHidden ? (
                  <Text size="sm" c="dimmed">
                    {OVH_CERTIFICATE_HIDDEN}
                  </Text>
                ) : (
                  pem(
                    "certificate",
                    set,
                    "New mTLS Certificate (PEM)",
                    "Stored alongside (or instead of) the bearer token. May include the private key; a partial update keeps the other stored part.",
                    "-----BEGIN CERTIFICATE-----",
                  )
                ),
              certificate_key: (_, set) =>
                ovh && !certificateHidden
                  ? pem(
                      "certificate_key",
                      set,
                      "New mTLS Certificate Key (PEM)",
                      "The private key for the certificate, if not combined into it.",
                      "-----BEGIN PRIVATE KEY-----",
                    )
                  : null,
              certificate_path: {
                label: "Certificate File Path",
                placeholder: "Path to certificate PEM on the Core host",
                description: hostPathDescription(
                  "The mTLS access certificate PEM on the Core host. May include the private key.",
                  superAdmin,
                ),
                type: "string",
                hidden: certificateHidden,
                disabled: inline || !superAdmin || resend,
              },
              certificate_key_path: {
                label: "Certificate Key File Path",
                placeholder:
                  "Path to private key PEM, if not combined into certificate",
                description: hostPathDescription(
                  "The private key PEM for the certificate on the Core host.",
                  superAdmin,
                ),
                type: "string",
                hidden: certificateHidden,
                disabled: inline || !superAdmin || resend,
              },
              ...(module.identity
                ? identityFields<ProviderConfig>({
                    identity: module.identity,
                    on: identity.on,
                    stored: provider.jwt_path,
                    superAdmin,
                    disabled: disabled || inline || files,
                    locked,
                    error: identity.error,
                  })
                : {}),
            },
          },
        ],
      }}
    />
  );
}
