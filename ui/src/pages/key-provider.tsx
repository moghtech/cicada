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
import {
  Badge,
  Button,
  PasswordInput,
  Stack,
  Text,
  Textarea,
} from "@mantine/core";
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
import { useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import ConfirmDelete from "@/components/confirm-delete";
import ResourceSelector from "@/components/resource-selector";
import { EncryptionKeysTable } from "@/pages/encryption/keys";

/** The record plus the write-only fields UpdateKeyProvider takes,
 * so the Config can edit them next to the stored ones. */
type ProviderConfig = Types.KeyProviderRecord & {
  /** A new inline credential to store (never returned by the API). */
  credential: string;
  /** OVH KMS only: a new mTLS access certificate PEM to store. */
  certificate: string;
  /** OVH KMS only: the private key PEM for `certificate`. */
  certificate_key: string;
};

export default function KeyProviderPage() {
  const { keyProvider: _keyProvider } = useParams() as {
    keyProvider: string;
  };

  const isAdmin = useUser().data?.admin ?? false;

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

  const invalidate = () =>
    inv(["ListKeyProviders"], ["GetKeyProvider"], ["ListEncryptionKeys"]);

  const { mutateAsync: updateProvider } = useWrite("UpdateKeyProvider", {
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

  /** Translate the config draft into the update requests: new
   * inline credential material (with its bootstrap key) or new
   * file paths, never both. A bootstrap key change without new
   * material moves the stored credential to that key, its own
   * request. */
  const save = async () => {
    if (!provider) return;
    const {
      credential,
      certificate,
      certificate_key,
      encryption_key,
      token_path,
      certificate_path,
      certificate_key_path,
      ...rest
    } = update;
    const inline = !!(credential || certificate || certificate_key);
    const files = !!(token_path || certificate_path || certificate_key_path);
    if (inline && files) {
      notifications.show({
        message:
          "Set either a new inline credential or credential file paths, not both.",
        color: "red",
      });
      throw new Error("Conflicting credential update");
    }
    const moveKey =
      !inline &&
      !files &&
      provider.credential_set &&
      encryption_key !== undefined;
    if (Object.keys(rest).length || inline || files) {
      await updateProvider({
        id: provider.id,
        ...rest,
        ...(inline
          ? {
              credential: credential || undefined,
              certificate: certificate || undefined,
              certificate_key: certificate_key || undefined,
              encryption_key,
            }
          : {}),
        ...(files
          ? {
              token_path: token_path || undefined,
              certificate_path: certificate_path || undefined,
              certificate_key_path: certificate_key_path || undefined,
            }
          : {}),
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
              {provider.kms_id && (
                <InfoRow label="KMS ID">
                  <CopyText content={provider.kms_id} />
                </InfoRow>
              )}
              <InfoRow label="Credential">
                {provider.credential_set ? (
                  "Encrypted on database"
                ) : provider.token_path || provider.certificate_path ? (
                  `Files on the Core host: ${[
                    provider.token_path,
                    provider.certificate_path,
                    provider.certificate_key_path,
                  ]
                    .filter(Boolean)
                    .join(", ")}`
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
            disabled={!isAdmin || archived}
            onSave={save}
          />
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
  onSave,
}: {
  provider: Types.KeyProviderRecord;
  update: Partial<ProviderConfig>;
  setUpdate: React.Dispatch<React.SetStateAction<Partial<ProviderConfig>>>;
  disabled: boolean;
  onSave: () => Promise<unknown>;
}) {
  const kind = provider.kind;
  const ovh = kind === Types.KeyProviderKind.OvhKms;
  const barbican = kind === Types.KeyProviderKind.Barbican;
  const { labels } = KIND_MODULES[kind];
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
  };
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
    update.certificate_key_path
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
      groups={{
        "": [
          {
            label: "Connection",
            fields: {
              endpoint: {
                label: labels.endpoint,
                placeholder: labels.endpointPlaceholder,
              },
              auth_endpoint: {
                label: "Keystone Auth Endpoint",
                placeholder: "https://keystone.example.com:5000",
                description:
                  "The Keystone identity endpoint the application credential authenticates against.",
                type: "string",
                hidden: !barbican,
              },
              credential_id: {
                label: barbican
                  ? "Application Credential ID"
                  : "AppRole Role ID",
                placeholder: barbican
                  ? "The Keystone application credential id (UUID)"
                  : "Log in via AppRole instead of a static token",
                description: barbican
                  ? "Required for Barbican providers."
                  : "Optional. When set, the credential is the AppRole secret id and the provider logs in through auth/approle/login. Empty: a static token.",
                type: "string",
                hidden: ovh,
              },
            },
          },
          {
            label: "Credential",
            description: ovh
              ? "The credential is write-only: it is never returned by the API. Store a bearer token and / or an mTLS certificate encrypted on the database, or point the provider at files on the Core host. Setting one side clears the other."
              : "The credential is write-only: it is never returned by the API. Set a new one to store it encrypted on the database, or point the provider at a file on the Core host. Setting one clears the other.",
            fields: {
              encryption_key: (_, set) =>
                inline || provider.credential_set ? (
                  <ConfigItem
                    label="Encryption Key"
                    description={
                      inline
                        ? "The local Disk or Memory key the new credential is encrypted under. Empty: the provider's current key."
                        : "The local Disk or Memory key the stored credential is encrypted under. Changing it re-encrypts the credential under the new key."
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
                      kinds={[
                        Types.EncryptionKeyKind.Disk,
                        Types.EncryptionKeyKind.Memory,
                      ]}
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
                description:
                  "Read the credential from this file on the Core host instead of the database.",
                type: "string",
                disabled: inline,
              },
              certificate_path: {
                label: "Certificate File Path",
                placeholder: "Path to certificate PEM on the Core host",
                description:
                  "The mTLS access certificate PEM on the Core host. May include the private key.",
                type: "string",
                hidden: !ovh,
                disabled: inline,
              },
              certificate_key_path: {
                label: "Certificate Key File Path",
                placeholder:
                  "Path to private key PEM, if not combined into certificate",
                description:
                  "The private key PEM for the certificate on the Core host.",
                type: "string",
                hidden: !ovh,
                disabled: inline,
              },
            },
          },
        ],
      }}
    />
  );
}
