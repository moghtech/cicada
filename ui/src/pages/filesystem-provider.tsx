import { InfoRow } from "@/encryption-key";
import FilesystemSourceSyncStatus from "@/components/filesystem-source-sync-status";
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
  Group,
  Popover,
  Stack,
  Text,
  TextInput,
} from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { EntityHeader, EntityPage, PageGuard, Section } from "mogh_ui";
import { useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import ConfirmDelete from "@/components/confirm-delete";
import EncryptionKeySelector from "@/components/encryption-key-selector";
import ResourceLink from "@/components/resource-link";

export default function FilesystemProviderPage() {
  const { filesystemProvider: _filesystemProvider } = useParams() as {
    filesystemProvider: string;
  };

  const isAdmin = useUser().data?.admin ?? false;

  const inv = useInvalidate();
  const nav = useNavigate();

  const { data: provider, isPending } = useRead("GetFilesystemProvider", {
    id: _filesystemProvider,
  });

  useSetTitle(provider ? provider.name + " | File Providers" : undefined);

  const archived = !!provider?.archived;

  const invalidate = () =>
    inv(
      ["ListFilesystemProviders"],
      ["GetFilesystemProvider"],
      ["ListFilesystems"],
      ["GetFilesystem"],
      ["ListNodes"],
      ["FindNode"],
    );

  const { mutateAsync: updateProvider } = useWrite(
    "UpdateFilesystemProvider",
    {
      onSuccess: () => {
        invalidate();
        notifications.show({
          message: "Saved changes to filesystem provider.",
          color: "green",
        });
      },
    },
  );

  const {
    mutate: updateProviderEncryptionKey,
    isPending: updateEncryptionKeyPending,
  } = useWrite("UpdateFilesystemProviderEncryptionKey", {
    onSuccess: () => {
      invalidate();
      inv(["GetEncryptionKeyUsage"]);
      notifications.show({
        message: "Moved the stored credential to the encryption key.",
        color: "green",
      });
    },
  });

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
        inv(["ListArchivedFilesystemProviders"]);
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
        inv(["ListArchivedFilesystemProviders"]);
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
              <InfoRow label="Endpoint">{provider.endpoint}</InfoRow>
              <InfoRow label="Poll Interval">
                {provider.poll_interval_secs === 0
                  ? "Manual Refresh only"
                  : `${provider.poll_interval_secs} second${provider.poll_interval_secs === 1 ? "" : "s"}`}
              </InfoRow>
              {provider.credential_set ? (
                <InfoRow label="Credential">Encrypted on database</InfoRow>
              ) : provider.token_path ? (
                <InfoRow label="Token File Path">
                  {provider.token_path}
                </InfoRow>
              ) : (
                <InfoRow label="Credential">
                  <Text c="dimmed" span>
                    None (public repositories)
                  </Text>
                </InfoRow>
              )}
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
              {provider.last_sync && (
                <InfoRow label="Last Sync">
                  {new Date(provider.last_sync).toLocaleString()}
                </InfoRow>
              )}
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

          <SourcedFilesystems provider={provider} />
        </EntityPage>
      )}
    </PageGuard>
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
        <Button
          leftSection={<ICONS.Search size="1rem" />}
          variant="light"
        >
          Test Repository
        </Button>
      </Popover.Target>
      <Popover.Dropdown>
        <Stack gap="xs">
          <Text size="sm" c="dimmed">
            Lists the remote's refs for a repository on this provider,
            verifying the endpoint, credential and repository.
          </Text>
          <Group gap="xs" wrap="nowrap">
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

/** The filesystems sourcing a repository from the provider.
 * Read-only here: each filesystem configures its source on its
 * own page. */
function SourcedFilesystems({
  provider,
}: {
  provider: Types.FilesystemProviderRecord;
}) {
  // Server-side filter: only the filesystems sourced from this
  // provider come over the wire.
  const { data: filesystems } = useRead("ListFilesystems", {
    limit: 0,
    provider: provider.id,
  });
  const sourced = filesystems ?? [];
  return (
    <Section
      title="Filesystems"
      icon={<ICONS.Filesystem size="1.3rem" />}
      description="The filesystems populated from this provider's repositories. Each filesystem configures its source on its own page; while sourced, its files change through commits, not the API."
    >
      <Stack gap="xs">
        {sourced.length === 0 && (
          <Text c="dimmed">No filesystems source from this provider.</Text>
        )}
        {sourced.map((filesystem) => (
          <Group key={filesystem.id} gap="md" wrap="wrap" align="center">
            <ResourceLink
              type="Filesystem"
              id={filesystem.id}
              resource={filesystem}
            />
            <Text size="sm" c="dimmed">
              {filesystem.repo}
              {filesystem.git_ref ? ` @ ${filesystem.git_ref}` : ""}
              {filesystem.subpath ? ` — /${filesystem.subpath}` : ""}
            </Text>
            <FilesystemSourceSyncStatus source={filesystem} />
          </Group>
        ))}
      </Stack>
    </Section>
  );
}
