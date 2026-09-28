import InfoRow from "@/components/info-row";
import {
  useInvalidate,
  useRead,
  useSetTitle,
  useUser,
  useWrite,
} from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import {
  Alert,
  Button,
  Group,
  PasswordInput,
  Popover,
  Stack,
  Text,
  TextInput,
} from "@mantine/core";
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
import { FilesystemsTable } from "@/pages/filesystems/filesystems";
import { hostPathDescription } from "@/lib/host-paths";
import {
  planFilesystemProviderSave,
  type FilesystemProviderConfig as ProviderConfig,
} from "@/lib/filesystem-provider";
import EndpointReentryNotice from "@/components/endpoint-reentry";
import {
  endpointDescription,
  kindLabel,
  kindModule,
} from "@/kinds/filesystem-provider";
import { AUTH_MODE_LABELS, authModeOf, labelsFor } from "@/lib/kind-modules";
import { cicadaCredentialError, httpEndpointWarning } from "@/lib/cicada";

export default function FilesystemProviderPage() {
  const { filesystemProvider: _filesystemProvider } = useParams() as {
    filesystemProvider: string;
  };

  const user = useUser().data;
  const isAdmin = user?.admin ?? false;
  // The token file path and a local path endpoint are locations on
  // the Core host: only a super admin sets them.
  const superAdmin = user?.super_admin ?? false;

  const inv = useInvalidate();
  const nav = useNavigate();

  const { data: provider, isPending } = useRead("GetFilesystemProvider", {
    id: _filesystemProvider,
  });

  useSetTitle(provider ? provider.name + " | File Providers" : undefined);

  const archived = !!provider?.archived;

  // Not persisted like the other pages' config drafts: the draft
  // may hold a credential, which must not land in localStorage.
  const [update, setUpdate] = useState<Partial<ProviderConfig>>({});

  const invalidate = () =>
    inv(
      ["ListFilesystemProviders"],
      ["GetFilesystemProvider"],
      ["ListFilesystems"],
      ["GetFilesystem"],
      ["ListNodes"],
      ["FindNode"],
    );

  const { mutateAsync: updateProvider } = useWrite("UpdateFilesystemProvider", {
    onSuccess: () => {
      invalidate();
      inv(["GetEncryptionKeyUsage"]);
      notifications.show({
        message: "Saved changes to filesystem provider.",
        color: "green",
      });
    },
  });

  const { mutateAsync: updateProviderEncryptionKey } = useWrite(
    "UpdateFilesystemProviderEncryptionKey",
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

  const { mutate: refresh, isPending: refreshPending } = useWrite(
    "RefreshFilesystemProvider",
    {
      onSuccess: () => {
        invalidate();
        notifications.show({
          message: "Synced the sourced filesystems from their sources.",
          color: "green",
        });
      },
    },
  );

  const { mutate: restore, isPending: restorePending } = useWrite(
    "RestoreFilesystemProvider",
    {
      onSuccess: () => {
        invalidate();
        inv(["ListArchive"]);
        notifications.show({
          message: "Restored filesystem provider.",
          color: "green",
        });
      },
    },
  );

  const { mutateAsync: deleteProvider, isPending: deletePending } = useWrite(
    "DeleteFilesystemProvider",
    {
      onSuccess: () => {
        invalidate();
        inv(["ListArchive"]);
        notifications.show({
          message: archived
            ? "Permanently deleted filesystem provider."
            : "Moved filesystem provider to the Archive.",
          color: "green",
        });
        nav("/filesystems?tab=providers");
      },
    },
  );

  /** See [planFilesystemProviderSave]. */
  const save = async () => {
    if (!provider) return;
    const plan = planFilesystemProviderSave(provider, update, superAdmin);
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
      error={!provider ? "Filesystem Provider could not be found." : undefined}
    >
      {provider && (
        <EntityPage title={provider.name} backTo="/filesystems?tab=providers">
          <EntityHeader
            name={provider.name}
            state="Filesystem Provider"
            status={kindLabel(provider.kind)}
            icon={ICONS.FilesystemProvider}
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
                  entityType="Filesystem Provider"
                  name={provider.name}
                  action={archived ? "Permanently Delete" : undefined}
                  note={
                    archived
                      ? "The sourced filesystems are released and become editable through the API again. Their files remain."
                      : "The provider moves to the Archive, where it can be restored or permanently deleted. Syncing stops, but the sourced filesystems stay locked until the provider is permanently deleted."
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
            description={kindModule(provider.kind).description}
          >
            <Stack gap="xs">
              <ArchiveStatusRow
                archived={archived}
                isAdmin={isAdmin}
                onRestore={() => restore({ id: provider.id })}
                restorePending={restorePending}
                actions={
                  <>
                    <TestProvider provider={provider} />
                    <Button
                      leftSection={<ICONS.Restore size="1rem" />}
                      onClick={() => refresh({ id: provider.id })}
                      loading={refreshPending}
                      variant="light"
                    >
                      Refresh
                    </Button>
                  </>
                }
              />
              {/* Records are redacted for non-admins: the auth mode
                  reads as signing key there, so it shows to admins. */}
              {isAdmin && kindModule(provider.kind).auth && (
                <InfoRow label="Auth">
                  {provider.credential_id
                    ? `${AUTH_MODE_LABELS.ApiKey} ${provider.credential_id}`
                    : AUTH_MODE_LABELS.SigningKey}
                </InfoRow>
              )}
              <CredentialRow
                credentialSet={provider.credential_set}
                paths={[provider.token_path]}
                none={
                  kindModule(provider.kind).credentialSources.includes("None")
                    ? "None (public repositories)"
                    : undefined
                }
              />
              {provider.last_sync && (
                <InfoRow label="Last Sync">
                  {new Date(provider.last_sync).toLocaleString()}
                </InfoRow>
              )}
              <TimestampRows record={provider} />
            </Stack>
          </Section>

          <Section
            title="Filesystems"
            icon={<ICONS.Filesystem size="1.3rem" />}
            description="The filesystems populated from this provider's sources. Each filesystem configures its source on its own page; while sourced, its files change at the source, not through the API."
          >
            <FilesystemsTable provider={provider.id} />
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

/** The connection, credential and sync settings, with the kind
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
  provider: Types.FilesystemProviderRecord;
  update: Partial<ProviderConfig>;
  setUpdate: React.Dispatch<React.SetStateAction<Partial<ProviderConfig>>>;
  disabled: boolean;
  /** The auth mode (Cicada) is only known from an admin's
   * (unredacted) record. */
  isAdmin: boolean;
  /** Only a super admin sets the token file path or a local path
   * endpoint. */
  superAdmin: boolean;
  onSave: () => Promise<unknown>;
}) {
  const module = kindModule(provider.kind);
  const auth = module.auth;
  const storedMode = authModeOf(provider.credential_id);
  const mode = update.auth_mode ?? storedMode;
  // The credential inputs follow the draft auth mode (Cicada).
  const labels = labelsFor(module, auth ? mode : undefined);
  const credentialId = labels.credentialId;
  // Git: no credential at all is valid (public repositories).
  const clearable = module.credentialSources.includes("None");
  const original: ProviderConfig = {
    ...provider,
    credential_id: provider.credential_id ?? "",
    token_path: provider.token_path ?? "",
    credential: "",
    clear_credential: false,
    resend_credential_files: false,
    auth_mode: storedMode,
  };
  // An endpoint (or Cicada credential id) change needs the
  // credential again: the notice says so, and resending the stored
  // token path greys out the rest.
  const { reentry } = planFilesystemProviderSave(provider, update, superAdmin);
  const resend = reentry.required && !!update.resend_credential_files;
  // The credential inputs are exclusive: setting one greys the
  // others out.
  const clearing = !!update.clear_credential;
  // Cicada over plain http: allowed, but what travels unencrypted
  // (per auth mode) is spelled out.
  const httpWarning = auth
    ? httpEndpointWarning(
        update.endpoint ?? provider.endpoint,
        mode,
        "filesystem",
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
            fields: {
              endpoint: {
                label: labels.endpoint,
                placeholder: labels.endpointPlaceholder,
                description: endpointDescription(provider.kind, superAdmin),
              },
              ["http_warning" as any]: () =>
                httpWarning && (
                  <Alert color="yellow" title="Unencrypted endpoint">
                    {httpWarning}
                  </Alert>
                ),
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
                hidden: !credentialId || !isAdmin,
              },
            },
          },
          {
            label: "Credential",
            description: clearable
              ? "The https token is write-only: it is never returned by the API. Set a new one to store it encrypted on the database, point the provider at a token file on the Core host, or clear the credential for public repositories. Setting one clears the others."
              : "The credential is write-only: it is never returned by the API. Set a new one to store it encrypted on the database, or point the provider at a file on the Core host. Setting one clears the other. A remote Core always needs one.",
            fields: {
              resend_credential_files: (_, set) => (
                <EndpointReentryNotice
                  reentry={reentry}
                  credential={auth ? labels.credential : module.credentialNoun}
                  storedFiles={
                    !provider.credential_set && !!provider.token_path
                  }
                  superAdmin={superAdmin}
                  resend={resend}
                  onResend={(resend_credential_files) =>
                    set({ resend_credential_files })
                  }
                  resendDisabled={
                    disabled ||
                    clearing ||
                    !!update.credential ||
                    !!update.token_path
                  }
                  hint={
                    clearable
                      ? "Or clear the credential, if the repositories there are public."
                      : undefined
                  }
                />
              ),
              encryption_key: (_, set) => (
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
                    disabled={
                      disabled || clearing || !!update.token_path || resend
                    }
                    targetProps={{ w: { base: "100%", sm: 400 } }}
                  />
                </ConfigItem>
              ),
              credential: (_, set) => (
                <ConfigItem
                  label={`New ${labels.credential}`}
                  description="Stored encrypted under the encryption key selected above. Leave empty to keep the current credential."
                >
                  <PasswordInput
                    value={update.credential ?? ""}
                    onChange={(e) => set({ credential: e.currentTarget.value })}
                    placeholder={labels.credentialPlaceholder}
                    disabled={
                      disabled || clearing || !!update.token_path || resend
                    }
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
                disabled:
                  clearing || !!update.credential || !superAdmin || resend,
              },
              clear_credential: {
                label: "Clear Credential",
                description:
                  "Drop the stored token and the token file path: the repositories are public.",
                hidden:
                  !clearable ||
                  (!provider.credential_set && !provider.token_path),
                disabled: !!update.credential || !!update.token_path || resend,
              },
            },
          },
          {
            label: "Sync",
            fields: {
              poll_interval_secs: {
                label: "Poll Interval (seconds)",
                description:
                  "How often the sourced filesystems sync from their sources. 0 syncs only on manual Refresh. At most 3153600000 (100 years).",
              },
            },
          },
        ],
      }}
    />
  );
}

/** Test the provider. Git: lists a repository's refs, verifying the
 * endpoint, credential and repository. Cicada: verifies the
 * endpoint and credential against the remote Core, and a remote
 * filesystem when one is named. */
function TestProvider({
  provider,
}: {
  provider: Types.FilesystemProviderRecord;
}) {
  const test = kindModule(provider.kind).test;
  const [repo, setRepo] = useState("");
  const [refs, setRefs] = useState<string[] | null>(null);
  const { mutate: runRemoteTest, isPending: testPending } = useWrite(
    "TestFilesystemProvider",
    {
      onSuccess: ({ refs }) => {
        setRefs(refs);
        notifications.show({
          message: test.required
            ? `Repository is reachable with ${refs.length} ref${refs.length === 1 ? "" : "s"}.`
            : "Connected: the remote Core accepts the credential.",
          color: "green",
        });
      },
    },
  );
  const ready = !test.required || !!repo.trim();
  const runTest = () =>
    ready && runRemoteTest({ id: provider.id, repo: repo.trim() });
  return (
    <Popover width={340} position="bottom-end" shadow="md">
      <Popover.Target>
        <Button leftSection={<ICONS.Search size="1rem" />} variant="light">
          {test.button}
        </Button>
      </Popover.Target>
      <Popover.Dropdown>
        <Stack gap="xs">
          <Text size="sm" c="dimmed">
            {test.description}
          </Text>
          <Group gap="0.5rem" wrap="nowrap">
            <TextInput
              value={repo}
              onChange={(e) => {
                setRepo(e.currentTarget.value);
                setRefs(null);
              }}
              onKeyDown={(e) => e.key === "Enter" && runTest()}
              placeholder={test.placeholder}
              style={{ flex: 1 }}
            />
            <Button onClick={runTest} loading={testPending} disabled={!ready}>
              Test
            </Button>
          </Group>
          {refs &&
            (test.required ? (
              <Stack gap={4} mah={200} style={{ overflowY: "auto" }}>
                {refs.map((ref) => (
                  <Text key={ref} size="sm">
                    {ref}
                  </Text>
                ))}
                {refs.length === 0 && <Text c="dimmed">No refs.</Text>}
              </Stack>
            ) : (
              <Text size="sm" c="green">
                Connected
                {repo.trim() ? `: '${repo.trim()}' is readable.` : "."}
              </Text>
            ))}
        </Stack>
      </Popover.Dropdown>
    </Popover>
  );
}
