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
          message: "Synced the sourced filesystems from their repositories.",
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
            status={provider.kind}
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
            description="The git host filesystems source their repositories from: the base URL and the access token. Each filesystem names its repository on its own page."
          >
            <Stack gap="xs">
              <ArchiveStatusRow
                archived={archived}
                isAdmin={isAdmin}
                onRestore={() => restore({ id: provider.id })}
                restorePending={restorePending}
                actions={
                  <>
                    <TestRepository provider={provider} />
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
              <CredentialRow
                credentialSet={provider.credential_set}
                paths={[provider.token_path]}
                none="None (public repositories)"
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
            description="The filesystems populated from this provider's repositories. Each filesystem configures its source on its own page; while sourced, its files change through commits, not the API."
          >
            <FilesystemsTable provider={provider.id} />
          </Section>

          <ProviderConfig
            provider={provider}
            update={update}
            setUpdate={setUpdate}
            disabled={!isAdmin || archived}
            superAdmin={superAdmin}
            onSave={save}
          />

          <LogsSection lock={{ target: provider.id }} />
        </EntityPage>
      )}
    </PageGuard>
  );
}

/** The connection, credential and sync settings. */
function ProviderConfig({
  provider,
  update,
  setUpdate,
  disabled,
  superAdmin,
  onSave,
}: {
  provider: Types.FilesystemProviderRecord;
  update: Partial<ProviderConfig>;
  setUpdate: React.Dispatch<React.SetStateAction<Partial<ProviderConfig>>>;
  disabled: boolean;
  /** Only a super admin sets the token file path or a local path
   * endpoint. */
  superAdmin: boolean;
  onSave: () => Promise<unknown>;
}) {
  const original: ProviderConfig = {
    ...provider,
    token_path: provider.token_path ?? "",
    credential: "",
    clear_credential: false,
    resend_credential_files: false,
  };
  // An endpoint change needs the credential again: the notice says
  // so, and resending the stored token path greys out the rest.
  const { reentry } = planFilesystemProviderSave(provider, update, superAdmin);
  const resend = reentry.required && !!update.resend_credential_files;
  // The credential inputs are exclusive: setting one greys the
  // others out.
  const clearing = !!update.clear_credential;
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
                label: "Endpoint",
                placeholder: "https://github.com",
                description: `The base https URL of the git host. Filesystems name their repository (appended to this URL) on their own page.${
                  superAdmin
                    ? ""
                    : " Only a super admin can use a local path on the Core host instead."
                }`,
              },
            },
          },
          {
            label: "Credential",
            description:
              "The https token is write-only: it is never returned by the API. Set a new one to store it encrypted on the database, point the provider at a token file on the Core host, or clear the credential for public repositories. Setting one clears the others.",
            fields: {
              resend_credential_files: (_, set) => (
                <EndpointReentryNotice
                  reentry={reentry}
                  credential="https token"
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
                  hint="Or clear the credential, if the repositories there are public."
                />
              ),
              encryption_key: (_, set) => (
                <ConfigItem
                  label="Encryption Key"
                  description={
                    update.credential
                      ? "The key the new token is encrypted under. Empty: the provider's current key, else the instance default."
                      : "The key the stored token is encrypted under. Changing it re-encrypts the token under the new key."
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
                  label="New Https Token"
                  description="Stored encrypted under the encryption key selected above. Leave empty to keep the current credential."
                >
                  <PasswordInput
                    value={update.credential ?? ""}
                    onChange={(e) => set({ credential: e.currentTarget.value })}
                    placeholder="github_pat_..."
                    disabled={
                      disabled || clearing || !!update.token_path || resend
                    }
                    w={{ base: "100%", sm: 400 }}
                  />
                </ConfigItem>
              ),
              token_path: {
                label: "Token File Path",
                placeholder: "/path/to/token",
                description: hostPathDescription(
                  "Read the token from this file on the Core host instead of the database.",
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
                hidden: !provider.credential_set && !provider.token_path,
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
                  "How often the sourced filesystems sync from their repositories. 0 syncs only on manual Refresh. At most 3153600000 (100 years).",
              },
            },
          },
        ],
      }}
    />
  );
}

/** Test the provider against a repository: lists the remote's
 * refs, verifying the endpoint, credential and repository. */
function TestRepository({
  provider,
}: {
  provider: Types.FilesystemProviderRecord;
}) {
  const [repo, setRepo] = useState("");
  const [refs, setRefs] = useState<string[] | null>(null);
  const { mutate: test, isPending: testPending } = useWrite(
    "TestFilesystemProvider",
    {
      onSuccess: ({ refs }) => {
        setRefs(refs);
        notifications.show({
          message: `Repository is reachable with ${refs.length} ref${refs.length === 1 ? "" : "s"}.`,
          color: "green",
        });
      },
    },
  );
  const runTest = () =>
    repo.trim() && test({ id: provider.id, repo: repo.trim() });
  return (
    <Popover width={340} position="bottom-end" shadow="md">
      <Popover.Target>
        <Button leftSection={<ICONS.Search size="1rem" />} variant="light">
          Test Repository
        </Button>
      </Popover.Target>
      <Popover.Dropdown>
        <Stack gap="xs">
          <Text size="sm" c="dimmed">
            Lists the remote's refs for a repository on this provider, verifying
            the endpoint, credential and repository.
          </Text>
          <Group gap="0.5rem" wrap="nowrap">
            <TextInput
              value={repo}
              onChange={(e) => {
                setRepo(e.currentTarget.value);
                setRefs(null);
              }}
              onKeyDown={(e) => e.key === "Enter" && runTest()}
              placeholder="org/configs"
              style={{ flex: 1 }}
            />
            <Button
              onClick={runTest}
              loading={testPending}
              disabled={!repo.trim()}
            >
              Test
            </Button>
          </Group>
          {refs && (
            <Stack gap={4} mah={200} style={{ overflowY: "auto" }}>
              {refs.map((ref) => (
                <Text key={ref} size="sm">
                  {ref}
                </Text>
              ))}
              {refs.length === 0 && <Text c="dimmed">No refs.</Text>}
            </Stack>
          )}
        </Stack>
      </Popover.Dropdown>
    </Popover>
  );
}
