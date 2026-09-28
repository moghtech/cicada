import InfoRow from "@/components/info-row";
import { KIND_MODULES, kindDescription, kindLabel } from "@/kinds/key-provider";
import {
  useInvalidate,
  useRead,
  useSetTitle,
  useUser,
  useWrite,
} from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { hostPathDescription } from "@/lib/host-paths";
import {
  appKeyLoadChain,
  planKeyProviderSave,
  type ProviderConfig,
} from "@/lib/key-provider";
import { Alert, Button, PasswordInput, Stack, Textarea } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import {
  Config,
  ConfigItem,
  CopyText,
  EntityHeader,
  EntityPage,
  PageGuard,
  Section,
} from "mogh_ui";
import { useEffect, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import ConfirmDelete from "@/components/confirm-delete";
import {
  ArchiveStatusRow,
  CredentialRow,
  TimestampRows,
} from "@/components/record-details";
import ResourceSelector from "@/components/resource-selector";
import LogsSection from "@/components/logs-table";
import EndpointReentryNotice from "@/components/endpoint-reentry";
import { EncryptionKeysTable } from "@/pages/encryption/keys";
import { forbiddenMessage } from "@/lib/hooks";
import { AUTH_MODE_LABELS, authModeOf, labelsFor } from "@/lib/kind-modules";
import { cicadaCredentialError, httpEndpointWarning } from "@/lib/cicada";

export default function KeyProviderPage() {
  const { keyProvider: _keyProvider } = useParams() as {
    keyProvider: string;
  };

  const user = useUser().data;
  const isAdmin = user?.admin ?? false;
  // The credential file paths are paths on the Core host: only a
  // super admin sets them.
  const superAdmin = user?.super_admin ?? false;

  const inv = useInvalidate();
  const nav = useNavigate();

  const { data: provider, isPending } = useRead("GetKeyProvider", {
    id: _keyProvider,
  });

  useSetTitle(provider ? provider.name + " | Key Providers" : undefined);

  const archived = !!provider?.archived;

  // Whether any active key lives on the provider (the delete
  // guard); archived keys still pin it, surfaced by the server.
  const { data: keys } = useRead(
    "ListEncryptionKeys",
    { limit: 1, provider: _keyProvider },
    { enabled: !!provider },
  );

  // Not persisted like the other pages' config drafts: the draft
  // may hold a credential, which must not land in localStorage.
  const [update, setUpdate] = useState<Partial<ProviderConfig>>({});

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
  const [forbidden, setForbidden] = useState<string>();
  useEffect(() => setForbidden(undefined), [_keyProvider]);
  const superAdminOnly = guardedBy
    ? `The app key '${guardedBy}' loads through this provider: only a super admin can change its connection or credential, or move its credential to another bootstrap key. Renaming and testing it stay any admin's.`
    : forbidden;
  /** A 403 on the connection / credential: say why, drop the draft
   * (it cannot be saved) and lock the config. */
  const onForbidden = (e: unknown) => {
    const message = forbiddenMessage(e);
    if (!message) return;
    setForbidden(message);
    setUpdate({});
  };

  const invalidate = () =>
    inv(["ListKeyProviders"], ["GetKeyProvider"], ["ListEncryptionKeys"]);

  const { mutateAsync: updateProvider } = useWrite("UpdateKeyProvider", {
    onError: onForbidden,
    onSuccess: () => {
      invalidate();
      inv(["GetEncryptionKeyUsage"]);
      notifications.show({
        message: "Saved changes to key provider.",
        color: "green",
      });
    },
  });

  const { mutateAsync: updateProviderEncryptionKey } = useWrite(
    "UpdateKeyProviderEncryptionKey",
    {
      onError: onForbidden,
      onSuccess: () => {
        invalidate();
        inv(["GetEncryptionKeyUsage"]);
        notifications.show({
          message: "Moved the stored credential to the bootstrap key.",
          color: "green",
        });
      },
    },
  );

  const { mutate: test, isPending: testPending } = useWrite("TestKeyProvider", {
    onSuccess: () => {
      notifications.show({
        message: "Provider is reachable, credentials verified.",
        color: "green",
      });
    },
  });

  const { mutate: restore, isPending: restorePending } = useWrite(
    "RestoreKeyProvider",
    {
      onSuccess: () => {
        invalidate();
        inv(["ListArchive"]);
        notifications.show({
          message: "Restored key provider.",
          color: "green",
        });
      },
    },
  );

  const { mutateAsync: deleteProvider, isPending: deletePending } = useWrite(
    "DeleteKeyProvider",
    {
      onSuccess: () => {
        invalidate();
        inv(["ListArchive"]);
        notifications.show({
          message: archived
            ? "Permanently deleted key provider."
            : "Moved key provider to the Archive.",
          color: "green",
        });
        nav("/encryption-keys?tab=providers");
      },
    },
  );

  /** See [planKeyProviderSave]. */
  const save = async () => {
    if (!provider) return;
    const plan = planKeyProviderSave(provider, update);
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
      error={!provider ? "Key Provider could not be found." : undefined}
    >
      {provider && (
        <EntityPage
          title={provider.name}
          backTo="/encryption-keys?tab=providers"
        >
          <EntityHeader
            name={provider.name}
            state="Key Provider"
            status={kindLabel(provider.kind)}
            icon={ICONS.KeyProvider}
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
                  entityType="Key Provider"
                  name={provider.name}
                  action={archived ? "Permanently Delete" : undefined}
                  note={
                    archived
                      ? undefined
                      : "The provider moves to the Archive, where it can be restored or permanently deleted."
                  }
                  onConfirm={async () => deleteProvider({ id: provider.id })}
                  loading={deletePending}
                  disabled={(keys?.length ?? 0) > 0}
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
              {isAdmin && !archived && superAdminOnly && (
                <Alert color="yellow" title="Super admin only">
                  {superAdminOnly}
                </Alert>
              )}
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
              {provider.kms_id && (
                <InfoRow label="KMS ID">
                  <CopyText content={provider.kms_id} />
                </InfoRow>
              )}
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
                paths={[
                  provider.token_path,
                  provider.certificate_path,
                  provider.certificate_key_path,
                ]}
              />
              <TimestampRows record={provider} />
            </Stack>
          </Section>

          <Section
            title="Encryption Keys"
            icon={<ICONS.EncryptionKey size="1.3rem" />}
            description="The keys reached through this provider. A provider cannot be deleted while active keys live on it; archived keys block its permanent deletion and cannot be restored while it is archived."
          >
            <EncryptionKeysTable provider={provider} />
          </Section>

          <ProviderConfig
            provider={provider}
            update={update}
            setUpdate={setUpdate}
            disabled={!isAdmin || archived || !!superAdminOnly}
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

/** The connection and credential settings, with the kind specific
 * labels of the create form. */
function ProviderConfig({
  provider,
  update,
  setUpdate,
  disabled,
  isAdmin,
  superAdmin,
  onSave,
}: {
  provider: Types.KeyProviderRecord;
  update: Partial<ProviderConfig>;
  setUpdate: React.Dispatch<React.SetStateAction<Partial<ProviderConfig>>>;
  disabled: boolean;
  /** The auth mode (Cicada) is only known from an admin's
   * (unredacted) record. */
  isAdmin: boolean;
  /** Only a super admin sets the credential file paths. */
  superAdmin: boolean;
  onSave: () => Promise<unknown>;
}) {
  const kind = provider.kind;
  const ovh = kind === Types.KeyProviderKind.OvhKms;
  const barbican = kind === Types.KeyProviderKind.Barbican;
  const module = KIND_MODULES[kind];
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
    certificate_path: provider.certificate_path ?? "",
    certificate_key_path: provider.certificate_key_path ?? "",
    credential: "",
    certificate: "",
    certificate_key: "",
    resend_credential_files: false,
    auth_mode: storedMode,
  };
  // An endpoint (or Cicada credential id) change needs the
  // credential again: the notice says so (and which stored file
  // paths new ones leave behind), and resending the stored file
  // paths counts as files below.
  const plan = planKeyProviderSave(provider, update);
  const { reentry } = plan;
  const resend = reentry.required && !!update.resend_credential_files;
  const httpWarning = auth
    ? httpEndpointWarning(update.endpoint ?? provider.endpoint, mode, "key")
    : null;
  const credentialError =
    auth && update.credential
      ? cicadaCredentialError(update.credential, mode)
      : null;
  // The inline and file credential inputs are exclusive: typing
  // into one side greys the other out.
  const inline = !!(
    update.credential ||
    update.certificate ||
    update.certificate_key
  );
  const files = !!(
    update.token_path ||
    update.certificate_path ||
    update.certificate_key_path ||
    resend
  );
  const pem = (
    key: "certificate" | "certificate_key",
    set: (value: Partial<ProviderConfig>) => void,
    label: string,
    description: string,
    placeholder: string,
  ) => (
    <ConfigItem label={label} description={description}>
      <Textarea
        value={update[key] ?? ""}
        onChange={(e) => set({ [key]: e.currentTarget.value })}
        placeholder={placeholder}
        autosize
        minRows={2}
        maxRows={6}
        disabled={disabled || files}
        w={{ base: "100%", sm: 400 }}
      />
    </ConfigItem>
  );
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
            description: ovh
              ? "The credential is write-only: it is never returned by the API. Store a bearer token and / or an mTLS certificate encrypted on the database, or point the provider at files on the Core host. Setting one side clears the other."
              : "The credential is write-only: it is never returned by the API. Set a new one to store it encrypted on the database, or point the provider at a file on the Core host. Setting one clears the other.",
            fields: {
              resend_credential_files: (_, set) => (
                <EndpointReentryNotice
                  reentry={reentry}
                  credential={
                    ovh
                      ? "bearer token and / or certificate"
                      : labels.credential
                  }
                  storedFiles={
                    !provider.credential_set &&
                    !!(
                      provider.token_path ||
                      provider.certificate_path ||
                      provider.certificate_key_path
                    )
                  }
                  superAdmin={superAdmin}
                  resend={resend}
                  onResend={(resend_credential_files) =>
                    set({ resend_credential_files })
                  }
                  resendDisabled={
                    disabled ||
                    inline ||
                    !!(
                      update.token_path ||
                      update.certificate_path ||
                      update.certificate_key_path
                    )
                  }
                  hint={plan.missingPaths ? plan.error : undefined}
                  note={
                    ovh && !resend
                      ? "The new endpoint gets only the parts entered below: a stored token or certificate left empty is dropped, not sent on."
                      : undefined
                  }
                />
              ),
              encryption_key: (_, set) =>
                inline || provider.credential_set ? (
                  <ConfigItem
                    label="Encryption Key"
                    description={
                      inline
                        ? "The bootstrap key the new credential is encrypted under, any kind (an External key chains this provider behind its provider; one whose chain leads back here is refused). Empty: the provider's current key."
                        : "The bootstrap key the stored credential is encrypted under, any kind (an External key chains this provider behind its provider; one whose chain leads back here is refused). Changing it re-encrypts the credential under the new key."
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
                      disabled={disabled || files}
                      targetProps={{ w: { base: "100%", sm: 400 } }}
                    />
                  </ConfigItem>
                ) : null,
              credential: (_, set) => (
                <ConfigItem
                  label={`New ${labels.credential}`}
                  description="Stored encrypted under the bootstrap key selected above. Leave empty to keep the current credential."
                >
                  <PasswordInput
                    value={update.credential ?? ""}
                    onChange={(e) => set({ credential: e.currentTarget.value })}
                    placeholder={labels.credentialPlaceholder}
                    disabled={disabled || files}
                    error={credentialError}
                    w={{ base: "100%", sm: 400 }}
                  />
                </ConfigItem>
              ),
              certificate: (_, set) =>
                ovh
                  ? pem(
                      "certificate",
                      set,
                      "New mTLS Certificate (PEM)",
                      "Stored alongside (or instead of) the bearer token. May include the private key; a partial update keeps the other stored part.",
                      "-----BEGIN CERTIFICATE-----",
                    )
                  : null,
              certificate_key: (_, set) =>
                ovh
                  ? pem(
                      "certificate_key",
                      set,
                      "New mTLS Certificate Key (PEM)",
                      "The private key for the certificate, if not combined into it.",
                      "-----BEGIN PRIVATE KEY-----",
                    )
                  : null,
              token_path: {
                label: labels.tokenPath,
                placeholder: labels.tokenPathPlaceholder,
                description: hostPathDescription(
                  "Read the credential from this file on the Core host instead of the database.",
                  superAdmin,
                ),
                type: "string",
                disabled: inline || !superAdmin || resend,
              },
              certificate_path: {
                label: "Certificate File Path",
                placeholder: "Path to certificate PEM on the Core host",
                description: hostPathDescription(
                  "The mTLS access certificate PEM on the Core host. May include the private key.",
                  superAdmin,
                ),
                type: "string",
                hidden: !ovh,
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
                hidden: !ovh,
                disabled: inline || !superAdmin || resend,
              },
            },
          },
        ],
      }}
    />
  );
}
