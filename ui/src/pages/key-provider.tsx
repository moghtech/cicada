import { InfoRow } from "@/components/info-row";
import {
  KeyProviderKindInfo,
  kindDescription,
  kindLabel,
} from "@/kinds/key-provider";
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
import {
  DataTable,
  EntityHeader,
  EntityPage,
  PageGuard,
  Section,
  SortableHeader,
} from "mogh_ui";
import { useNavigate, useParams } from "react-router-dom";
import ConfirmDelete from "@/components/confirm-delete";
import ResourceSelector from "@/components/resource-selector";
import ResourceLink from "@/components/resource-link";
import InitializeEncryptionKey from "@/components/initialize-encryption-key";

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

  // Keys on the provider (active ones; archived keys still pin the
  // provider, surfaced by the delete guard).
  const { data: keys } = useRead(
    "ListEncryptionKeys",
    { limit: 0, provider: _keyProvider },
    { enabled: !!provider },
  );

  const invalidate = () =>
    inv(["ListKeyProviders"], ["GetKeyProvider"], ["ListEncryptionKeys"]);

  const { mutateAsync: updateProvider } = useWrite("UpdateKeyProvider", {
    onSuccess: () => {
      invalidate();
      notifications.show({
        message: "Saved changes to key provider.",
        color: "green",
      });
    },
  });

  const {
    mutate: updateProviderEncryptionKey,
    isPending: updateEncryptionKeyPending,
  } = useWrite("UpdateKeyProviderEncryptionKey", {
    onSuccess: () => {
      invalidate();
      inv(["GetEncryptionKeyUsage"]);
      notifications.show({
        message: "Moved the stored credential to the bootstrap key.",
        color: "green",
      });
    },
  });

  const { mutate: test, isPending: testPending } = useWrite(
    "TestKeyProvider",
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
                <Button
                  leftSection={<ICONS.Search size="1rem" />}
                  onClick={() => test({ id: provider.id })}
                  loading={testPending}
                  variant="light"
                >
                  Test Provider
                </Button>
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
              <KeyProviderKindInfo provider={provider} />
              {provider.credential_set && (
                <InfoRow label="Bootstrap Key">
                  <Group gap="md" wrap="nowrap" align="center">
                    {isAdmin && !archived ? (
                      <ResourceSelector
                        type="EncryptionKey"
                        selected={provider.encryption_key ?? undefined}
                        onSelect={(encryption_key) =>
                          updateProviderEncryptionKey({
                            id: provider.id,
                            encryption_key,
                          })
                        }
                        kinds={[
                          Types.EncryptionKeyKind.Disk,
                          Types.EncryptionKeyKind.Memory,
                        ]}
                        targetProps={{
                          w: { base: "100%", xs: 260 },
                          loading: updateEncryptionKeyPending,
                        }}
                      />
                    ) : (
                      <Text>{provider.encryption_key}</Text>
                    )}
                    <Text c="dimmed" size="sm">
                      The local key the stored credential is encrypted under.
                    </Text>
                  </Group>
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

          <Section
            title="Encryption Keys"
            icon={<ICONS.EncryptionKey size="1.3rem" />}
            titleRight={
              !!keys?.length && <Badge variant="light">{keys.length}</Badge>
            }
            description="The keys reached through this provider. A provider cannot be deleted while active keys live on it; archived keys block its permanent deletion and cannot be restored while it is archived."
          >
            {keys?.length ? (
              <DataTable
                tableKey="key-provider-keys-v1"
                data={keys}
                columns={[
                  {
                    header: ({ column }) => (
                      <SortableHeader column={column} title="Name" />
                    ),
                    accessorKey: "name",
                    cell: ({ row }) => (
                      <ResourceLink
                        type="EncryptionKey"
                        id={row.original.id}
                        resource={row.original}
                      />
                    ),
                  },
                  {
                    header: "Status",
                    accessorKey: "initialized",
                    cell: ({ row }) =>
                      row.original.initialized ? (
                        <Badge color="green.8">Ready</Badge>
                      ) : (
                        <InitializeEncryptionKey
                          key_id={row.original.id}
                          target={({ onClick }) => (
                            <Badge
                              color="red"
                              onClick={(e) => {
                                e.stopPropagation();
                                onClick?.();
                              }}
                              style={{ cursor: "pointer" }}
                            >
                              Uninitialized
                            </Badge>
                          )}
                        />
                      ),
                  },
                  {
                    header: ({ column }) => (
                      <SortableHeader column={column} title="Created At" />
                    ),
                    accessorKey: "created_at",
                    cell: ({ row }) =>
                      new Date(row.original.created_at).toLocaleString(),
                  },
                ]}
              />
            ) : (
              <Text c="dimmed">No encryption keys on this provider.</Text>
            )}
          </Section>
        </EntityPage>
      )}
    </PageGuard>
  );
}
