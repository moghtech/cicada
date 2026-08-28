import { InfoRow } from "@/encryption-key";
import FilesystemClaimsEditor from "@/components/filesystem-claims-editor";
import {
  useInvalidate,
  useRead,
  useSetTitle,
  useUser,
  useWrite,
} from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { Badge, Button, Group, Stack, Text } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { EntityHeader, EntityPage, PageGuard, Section } from "mogh_ui";
import { useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import ConfirmDelete from "@/components/confirm-delete";
import EncryptionKeySelector from "@/components/encryption-key-selector";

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

  useSetTitle(provider?.name + " | File Providers");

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
      onSuccess: (provider) => {
        invalidate();
        const failed = provider.filesystems.filter(
          (claim) => claim.last_error,
        ).length;
        notifications.show({
          message: failed
            ? `Synced, but ${failed} claim${failed === 1 ? "" : "s"} failed. See the claim statuses.`
            : "Synced the claimed filesystems from the repository.",
          color: failed ? "orange" : "green",
        });
      },
    },
  );

  const { mutate: test, isPending: testPending } = useWrite(
    "TestFilesystemProvider",
    {
      onSuccess: ({ refs }) => {
        notifications.show({
          message: `Repository is reachable with ${refs.length} ref${refs.length === 1 ? "" : "s"}.`,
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
        nav("/filesystems?tab=file-providers");
      },
    },
  );

  return (
    <PageGuard
      isPending={isPending}
      error={!provider ? "Filesystem Provider could not be found." : undefined}
    >
      {provider && (
        <EntityPage title={provider.name} backTo="/filesystems?tab=file-providers">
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
                      ? "The claimed filesystems are released and become editable through the API again. Their files remain."
                      : "The provider moves to the Archive, where it can be restored or permanently deleted. Syncing stops, but the claimed filesystems stay locked until the provider is permanently deleted."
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
            description="Claimed filesystems are synced from the git repository: their files change through commits, not the API."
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
                  <Button
                    leftSection={<ICONS.Search size="1rem" />}
                    onClick={() => test({ id: provider.id })}
                    loading={testPending}
                    variant="light"
                  >
                    Test Provider
                  </Button>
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
                ) : provider.last_error ? (
                  <Badge color="red" variant="light">
                    Fetch Error
                  </Badge>
                ) : (
                  <Badge color="green.8" variant="light">
                    Active
                  </Badge>
                )}
              </InfoRow>
              {provider.last_error && (
                <InfoRow label="Last Error">
                  <Text c="red">{provider.last_error}</Text>
                </InfoRow>
              )}
              <InfoRow label="Repository">{provider.endpoint}</InfoRow>
              <InfoRow label="Branch / Tag">
                {provider.git_ref ?? (
                  <Text c="dimmed" span>
                    Remote HEAD
                  </Text>
                )}
              </InfoRow>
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
                    None (public repository)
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
              {provider.last_fetch && (
                <InfoRow label="Last Fetch">
                  {new Date(provider.last_fetch).toLocaleString()}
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

          <Claims
            provider={provider}
            editable={isAdmin && !archived}
            onSave={async (filesystems) =>
              await updateProvider({ id: provider.id, filesystems })
            }
          />
        </EntityPage>
      )}
    </PageGuard>
  );
}

/** The filesystems the provider populates, editable for admins.
 * Each claim materializes one repo subfolder into its filesystem
 * on sync. */
function Claims({
  provider,
  editable,
  onSave,
}: {
  provider: Types.FilesystemProviderRecord;
  editable: boolean;
  onSave: (filesystems: Types.FilesystemClaim[]) => Promise<unknown>;
}) {
  const [claims, setClaims] = useState<Types.FilesystemClaim[] | null>(null);
  const [saving, setSaving] = useState(false);
  // Normalized (missing ref -> null, row order ignored) so a
  // cleared input or a reordered row never reads as a change:
  // saving a no-op would trigger a full server resync.
  const normalize = (claims: Types.FilesystemClaim[]) =>
    JSON.stringify(
      claims
        .map(({ filesystem, subpath, git_ref }) => ({
          filesystem,
          subpath: subpath ?? "",
          git_ref: git_ref ?? null,
        }))
        .sort(
          (a, b) =>
            a.filesystem.localeCompare(b.filesystem) ||
            a.subpath.localeCompare(b.subpath),
        ),
    );
  const dirty =
    claims !== null && normalize(claims) !== normalize(provider.filesystems);
  const incomplete =
    claims !== null && claims.some((claim) => !claim.filesystem);

  return (
    <Section
      title="Filesystems"
      icon={<ICONS.Filesystem size="1.3rem" />}
      description="Each claimed filesystem materializes one repo subfolder. A filesystem can only be claimed by one provider; while claimed, its files change through the repository, not the API."
      actions={
        editable && (
          <Button
            leftSection={<ICONS.Save size="1rem" />}
            disabled={!dirty || incomplete}
            loading={saving}
            onClick={async () => {
              if (!claims) return;
              setSaving(true);
              try {
                await onSave(claims);
                setClaims(null);
              } finally {
                setSaving(false);
              }
            }}
          >
            Save
          </Button>
        )
      }
    >
      {editable ? (
        <FilesystemClaimsEditor
          value={claims ?? provider.filesystems}
          onChange={setClaims}
          showStatus={claims === null}
        />
      ) : (
        <Group gap="xs">
          {provider.filesystems.length ? (
            <FilesystemClaimsEditor
              value={provider.filesystems}
              onChange={() => {}}
              disabled
              showStatus
            />
          ) : (
            <Text c="dimmed">No filesystems claimed.</Text>
          )}
        </Group>
      )}
    </Section>
  );
}
