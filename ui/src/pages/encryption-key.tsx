import InitializeEncryptionKey from "@/components/initialize-encryption-key";
import {
  EncryptionKeyKindInfo,
  InfoRow,
  kindDescription,
  kindInitializable,
} from "@/encryption-key";
import CheckpointLink from "@/components/checkpoint-link";
import EncryptionKeySelector from "@/components/encryption-key-selector";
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
  ConfirmButton,
  DataTable,
  EntityHeader,
  EntityPage,
  fmtUpperCamelcase,
  PageGuard,
  Section,
  SortableHeader,
} from "mogh_ui";
import { ReactNode, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import ConfirmDelete from "@/components/confirm-delete";

export default function EncryptionKeyPage() {
  const { encryptionKey: _encryptionKey } = useParams() as {
    encryptionKey: string;
  };

  const isAdmin = useUser().data?.admin ?? false;

  const inv = useInvalidate();
  const nav = useNavigate();

  const { data: encryptionKey, isPending } = useRead("GetEncryptionKey", {
    id: _encryptionKey,
  });

  const { data: usage } = useRead(
    "GetEncryptionKeyUsage",
    {
      id: _encryptionKey,
    },
    { enabled: isAdmin },
  );

  useSetTitle(encryptionKey?.name + " | Encryption");

  const archived = !!encryptionKey?.archived;

  const { mutateAsync: updateEncryptionKey } = useWrite("UpdateEncryptionKey", {
    onSuccess: () => {
      inv(["ListEncryptionKeys"], ["GetEncryptionKey"]);
      notifications.show({
        message: "Saved changes to encryption key.",
        color: "green",
      });
    },
  });

  const { mutate: updateCredentialKey, isPending: updateCredentialKeyPending } =
    useWrite("UpdateEncryptionKeyCredentialKey", {
      onSuccess: () => {
        inv(["GetEncryptionKey"], ["GetEncryptionKeyUsage"]);
        notifications.show({
          message: "Moved the KMS credential to the bootstrap key.",
          color: "green",
        });
      },
    });

  const { mutate: uninit, isPending: uninitPending } = useWrite(
    "UninitializeEncryptionKey",
    {
      onSuccess: () => {
        inv(["GetEncryptionKey"], ["ListEncryptionKeys"]);
        notifications.show({
          message: "Uninitialized encryption key",
          color: "green",
        });
      },
    },
  );

  const { mutate: restore, isPending: restorePending } = useWrite(
    "RestoreEncryptionKey",
    {
      onSuccess: () => {
        inv(
          ["GetEncryptionKey"],
          ["ListEncryptionKeys"],
          ["ListArchivedEncryptionKeys"],
        );
        notifications.show({
          message: "Restored encryption key.",
          color: "green",
        });
      },
    },
  );

  const {
    mutateAsync: deleteEncryptionKey,
    isPending: deleteEncryptionKeyPending,
  } = useWrite("DeleteEncryptionKey", {
    onSuccess: () => {
      notifications.show({
        message: archived
          ? "Permanently deleted encryption key."
          : "Moved encryption key to the Archive.",
        color: "green",
      });
      nav("/encryption-keys");
    },
  });

  const manageable = !!encryptionKey && kindInitializable(encryptionKey.kind);

  return (
    <PageGuard
      isPending={isPending}
      error={!encryptionKey ? "Encryption Key could not be found." : undefined}
    >
      {encryptionKey && (
        <EntityPage title={encryptionKey.name} backTo="/encryption-keys">
          <EntityHeader
            name={encryptionKey.name}
            state="Encryption Key"
            status={fmtUpperCamelcase(encryptionKey.kind)}
            icon={ICONS.EncryptionKey}
            intent={
              !archived && encryptionKey.initialized ? "Good" : "Critical"
            }
            onRename={
              isAdmin && !archived
                ? async (name) =>
                    await updateEncryptionKey({ id: encryptionKey.id, name })
                : undefined
            }
            action={
              <ConfirmDelete
                entityType="Encryption Key"
                name={encryptionKey?.name ?? "Unknown"}
                action={archived ? "Permanently Delete" : undefined}
                note={
                  archived
                    ? undefined
                    : "The key moves to the Archive, where it can be restored or permanently deleted."
                }
                onConfirm={async () =>
                  encryptionKey && deleteEncryptionKey({ id: encryptionKey.id })
                }
                loading={deleteEncryptionKeyPending}
                disabled={usage ? usageTotal(usage) > 0 : true}
                iconOnly
              />
            }
          />

          <Section
            title="Details"
            icon={<ICONS.Info size="1.3rem" />}
            description={kindDescription(encryptionKey.kind)}
            actions={
              isAdmin &&
              (archived ? (
                <Button
                  leftSection={<ICONS.Restore size="1rem" />}
                  onClick={() => restore({ id: encryptionKey.id })}
                  loading={restorePending}
                  variant="light"
                >
                  Restore
                </Button>
              ) : (
                manageable &&
                (encryptionKey.initialized ? (
                  <ConfirmButton
                    icon={<ICONS.Clear size="1rem" />}
                    onClick={() => uninit({ id: encryptionKey.id })}
                    loading={uninitPending}
                    confirmProps={{ variant: "filled", color: "red" }}
                  >
                    Uninitialize
                  </ConfirmButton>
                ) : (
                  <InitializeEncryptionKey key_id={encryptionKey.id} />
                ))
              ))
            }
          >
            <Stack gap="xs">
              <InfoRow label="Status">
                <StatusBadge encryptionKey={encryptionKey} />
              </InfoRow>
              {!archived && (
                <InfoRow label="Default">
                  <Group gap="md" wrap="nowrap" align="center">
                    {encryptionKey.default ? (
                      <>
                        <Badge color="Good" variant="light">
                          Default
                        </Badge>
                        <Text c="dimmed" size="sm">
                          Used for newly encrypted data when no key is picked.
                        </Text>
                      </>
                    ) : (
                      <Text c="dimmed" size="sm">
                        Not the default key.
                      </Text>
                    )}
                    {isAdmin &&
                      (encryptionKey.default ? (
                        <Button
                          size="compact-sm"
                          variant="light"
                          onClick={() =>
                            updateEncryptionKey({
                              id: encryptionKey.id,
                              default: false,
                            })
                          }
                        >
                          Unset
                        </Button>
                      ) : (
                        <Button
                          size="compact-sm"
                          variant="light"
                          onClick={() =>
                            updateEncryptionKey({
                              id: encryptionKey.id,
                              default: true,
                            })
                          }
                        >
                          Make Default
                        </Button>
                      ))}
                  </Group>
                </InfoRow>
              )}
              {encryptionKey.kind === Types.EncryptionKeyKind.Disk &&
                encryptionKey.path && (
                  <InfoRow label="Key File">{encryptionKey.path}</InfoRow>
                )}
              <EncryptionKeyKindInfo encryptionKey={encryptionKey} />
              {encryptionKey.credential_set && (
                <InfoRow label="KMS Credential">
                  <Group gap="md" wrap="nowrap" align="center">
                    <Text>Encrypted on database</Text>
                    {isAdmin && !archived ? (
                      <EncryptionKeySelector
                        selected={
                          encryptionKey.credential_encryption_key ?? undefined
                        }
                        onSelect={(credential_encryption_key) =>
                          updateCredentialKey({
                            id: encryptionKey.id,
                            credential_encryption_key,
                          })
                        }
                        kinds={[
                          Types.EncryptionKeyKind.Disk,
                          Types.EncryptionKeyKind.Memory,
                        ]}
                        targetProps={{
                          w: { base: "100%", xs: 260 },
                          loading: updateCredentialKeyPending,
                        }}
                      />
                    ) : (
                      <Text c="dimmed" size="sm">
                        Bootstrap key: {encryptionKey.credential_encryption_key}
                      </Text>
                    )}
                  </Group>
                </InfoRow>
              )}
              {encryptionKey.archived && (
                <InfoRow label="Archived At">
                  {new Date(encryptionKey.archived).toLocaleString()}
                </InfoRow>
              )}
              <InfoRow label="Created At">
                {new Date(encryptionKey.created_at).toLocaleString()}
              </InfoRow>
            </Stack>
          </Section>

          {isAdmin && !archived && (
            <EncryptionKeyUsage encryptionKey={encryptionKey} usage={usage} />
          )}
        </EntityPage>
      )}
    </PageGuard>
  );
}

function StatusBadge({
  encryptionKey,
}: {
  encryptionKey: Types.EncryptionKeyEntity;
}) {
  if (encryptionKey.archived) {
    return (
      <Badge color="Warning" variant="light">
        Archived
      </Badge>
    );
  }
  return encryptionKey.initialized ? (
    <Badge color="Good" variant="light">
      Ready
    </Badge>
  ) : (
    <Badge color="Critical" variant="light">
      Uninitialized
    </Badge>
  );
}

/** Everything the usage response counts toward "in use". */
function usageTotal(usage: Types.GetEncryptionKeyUsageResponse) {
  return (
    usage.filesystems.length +
    usage.environments.length +
    usage.nodes.length +
    usage.secrets.length +
    usage.checkpoints.length +
    usage.secret_providers.length +
    usage.encryption_keys.length
  );
}

/** An extra column of a [UsageTable]: enough structure to type
 * the call sites, erased to the DataTable's own column defs when
 * rendered. */
type UsageColumn<T> = {
  header: string | ((props: { column: never }) => ReactNode);
  accessorKey: string;
  cell?: (props: { row: { original: T } }) => ReactNode;
};

/** The shared shape of the usage tables: a sortable name column
 * linking to the entity, optional extra columns, and the archive
 * status badge. Renders nothing when the data is empty. */
function UsageTable<T extends { name: string; archived?: string | null }>({
  title,
  tableKey,
  data,
  link,
  extra,
}: {
  title: string;
  tableKey: string;
  data: T[];
  link: (row: T) => { to: string; icon: ReactNode };
  extra?: UsageColumn<T>[];
}) {
  if (data.length === 0) return null;
  return (
    <UsageSection title={title} count={data.length}>
      <DataTable
        tableKey={tableKey}
        data={data}
        columns={[
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Name" />
            ),
            accessorKey: "name",
            cell: ({ row }) => {
              const { to, icon } = link(row.original);
              return <UsageLink to={to} icon={icon} name={row.original.name} />;
            },
          },
          // Erased: the structural UsageColumn shape matches the
          // DataTable column defs but not their nominal generics.
          ...((extra ?? []) as never[]),
          {
            header: "Status",
            accessorKey: "archived",
            cell: ({ row }) => <ArchivedBadge item={row.original} />,
          },
        ]}
      />
    </UsageSection>
  );
}

function EncryptionKeyUsage({
  encryptionKey,
  usage,
}: {
  encryptionKey: Types.EncryptionKeyEntity;
  usage: Types.GetEncryptionKeyUsageResponse | undefined;
}) {
  if (!usage) return null;

  const total = usageTotal(usage);

  return (
    <>
      <BulkMove encryptionKey={encryptionKey} inUse={total > 0} />

      <Section
        title="Encrypted with this key"
        icon={<ICONS.Permission size="1.3rem" />}
        titleRight={total > 0 && <Badge variant="light">{total}</Badge>}
        description={
          total === 0
            ? "Nothing uses this key yet. Assign it to a filesystem, file, or secret, or bulk move another key's items onto it."
            : "Everything holding ciphertext under this key, including archived items, plus filesystems and environments using it as their entity-wide key."
        }
      >
        <UsageTable
          title="Filesystems (filesystem key)"
          tableKey="enckey-usage-filesystems-v1"
          data={usage.filesystems}
          link={(filesystem) => ({
            to: `/filesystems/${filesystem.id}`,
            icon: <ICONS.Filesystem size="1rem" />,
          })}
        />

        <UsageTable
          title="Environments (environment key)"
          tableKey="enckey-usage-environments-v1"
          data={usage.environments}
          link={(environment) => ({
            to: `/environments/${environment.id}`,
            icon: <ICONS.Environment size="1rem" />,
          })}
        />

        <UsageTable
          title="Files"
          tableKey="enckey-usage-nodes-v1"
          data={usage.nodes}
          link={(node) => ({
            to: `/filesystems/${node.filesystem}/${node.inode}`,
            icon:
              node.kind === Types.NodeKind.Folder ? (
                <ICONS.Folder size="1rem" />
              ) : (
                <ICONS.File size="1rem" />
              ),
          })}
          extra={[
            {
              header: ({ column }) => (
                <SortableHeader column={column} title="Filesystem" />
              ),
              accessorKey: "filesystem",
              cell: ({ row }) => (
                <FilesystemName id={row.original.filesystem} />
              ),
            },
          ]}
        />

        <UsageTable
          title="Secrets"
          tableKey="enckey-usage-secrets-v1"
          data={usage.secrets}
          link={(secret) => ({
            to: `/secrets/${secret.id}`,
            icon: <ICONS.Secret size="1rem" />,
          })}
          extra={[
            {
              header: ({ column }) => (
                <SortableHeader column={column} title="Environment" />
              ),
              accessorKey: "environment_name",
            },
          ]}
        />

        {usage.checkpoints.length > 0 && (
          <UsageSection title="Checkpoints" count={usage.checkpoints.length}>
            <DataTable
              tableKey="enckey-usage-checkpoints-v1"
              data={usage.checkpoints}
              columns={[
                {
                  header: ({ column }) => (
                    <SortableHeader column={column} title="Name" />
                  ),
                  accessorKey: "name",
                  cell: ({ row }) => (
                    <CheckpointLink
                      id={row.original.id}
                      checkpoint={row.original}
                    />
                  ),
                },
                {
                  header: "Target",
                  accessorKey: "target.type",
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
          </UsageSection>
        )}

        <UsageTable
          title="Encryption Key Credentials (bootstrapped)"
          tableKey="enckey-usage-encryption-keys-v1"
          data={usage.encryption_keys}
          link={(key) => ({
            to: `/encryption-keys/${key.id}`,
            icon: <ICONS.EncryptionKey size="1rem" />,
          })}
          extra={[{ header: "Kind", accessorKey: "kind" }]}
        />

        <UsageTable
          title="Secret Provider Credentials"
          tableKey="enckey-usage-secret-providers-v1"
          data={usage.secret_providers}
          link={(provider) => ({
            to: `/secret-providers/${provider.id}`,
            icon: <ICONS.SecretProvider size="1rem" />,
          })}
          extra={[{ header: "Kind", accessorKey: "kind" }]}
        />

        <UsageTable
          title="Filesystem Provider Credentials"
          tableKey="enckey-usage-filesystem-providers-v1"
          data={usage.filesystem_providers}
          link={(provider) => ({
            to: `/filesystem-providers/${provider.id}`,
            icon: <ICONS.FilesystemProvider size="1rem" />,
          })}
          extra={[{ header: "Kind", accessorKey: "kind" }]}
        />
      </Section>
    </>
  );
}

function BulkMove({
  encryptionKey,
  inUse,
}: {
  encryptionKey: Types.EncryptionKeyEntity;
  inUse: boolean;
}) {
  const inv = useInvalidate();
  const [target, setTarget] = useState<string | undefined>(undefined);
  const [source, setSource] = useState<string | undefined>(undefined);

  const { mutate: rotate, isPending } = useWrite("RotateEncryptionKey", {
    onSuccess: (moved) => {
      notifications.show({
        message:
          `Moved ${moved.filesystems} filesystems and environments, ${moved.nodes} files, ` +
          `${moved.secrets} secrets, ${moved.checkpoints} checkpoints, ` +
          `${moved.secret_providers + moved.filesystem_providers} provider credentials ` +
          `and ${moved.encryption_keys} key credentials.`,
        color: "green",
      });
      inv(
        ["GetEncryptionKeyUsage"],
        ["ListFilesystems"],
        ["ListNodes"],
        ["ListSecrets"],
        ["ListEnvironments"],
        ["GetEnvironment"],
        ["ListCheckpoints"],
        ["ListSecretProviders"],
        ["ListFilesystemProviders"],
        ["ListEncryptionKeys"],
        ["GetEncryptionKey"],
      );
      setTarget(undefined);
      setSource(undefined);
    },
  });

  return (
    <Section
      title="Bulk Move"
      icon={<ICONS.Move size="1.3rem" />}
      description="Move everything between this key and another one. Only the wrapped data keys are re-encrypted, not the data itself, so moves are cheap."
    >
      <Group gap="md">
        <Text w="16rem">Move everything on this key to:</Text>
        <EncryptionKeySelector
          selected={target}
          onSelect={setTarget}
          placeholder="Select target key"
          disabled={!inUse}
          targetProps={{ w: { base: "100%", xs: 300 } }}
        />
        <ConfirmButton
          icon={<ICONS.Move size="1rem" />}
          onClick={() =>
            target && rotate({ from: encryptionKey.id, to: target })
          }
          loading={isPending}
          disabled={!inUse || !target || target === encryptionKey.id}
        >
          Move
        </ConfirmButton>
      </Group>
      <Group gap="md">
        <Text w="16rem">Move everything onto this key from:</Text>
        <EncryptionKeySelector
          selected={source}
          onSelect={setSource}
          placeholder="Select source key"
          targetProps={{ w: { base: "100%", xs: 300 } }}
        />
        <ConfirmButton
          icon={<ICONS.Move size="1rem" />}
          onClick={() =>
            source && rotate({ from: source, to: encryptionKey.id })
          }
          loading={isPending}
          disabled={!source || source === encryptionKey.id}
        >
          Move
        </ConfirmButton>
      </Group>
    </Section>
  );
}

function UsageSection({
  title,
  count,
  children,
}: {
  title: string;
  count: number;
  children: ReactNode;
}) {
  return (
    <Stack gap="xs">
      <Group gap="xs">
        <Text fw="600">{title}</Text>
        <Badge variant="light">{count}</Badge>
      </Group>
      {children}
    </Stack>
  );
}

function UsageLink({
  to,
  icon,
  name,
}: {
  to: string;
  icon: ReactNode;
  name: string;
}) {
  return (
    <Group
      renderRoot={(props) => <Link to={to} {...props} />}
      gap="xs"
      wrap="nowrap"
      w="fit-content"
      className="hover-underline"
      onClick={(e) => e.stopPropagation()}
    >
      {icon}
      {name}
    </Group>
  );
}

function FilesystemName({ id }: { id: string }) {
  const filesystem = useRead("GetFilesystem", { id }).data;
  return (
    <UsageLink
      to={`/filesystems/${id}`}
      icon={<ICONS.Filesystem size="1rem" />}
      name={filesystem?.name ?? "Unknown"}
    />
  );
}

function ArchivedBadge({ item }: { item: { archived?: string | null } }) {
  return item.archived ? (
    <Badge color="orange" variant="light">
      Archived
    </Badge>
  ) : (
    <Badge color="green.8" variant="light">
      Active
    </Badge>
  );
}
