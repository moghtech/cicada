import InitializeEncryptionKey from "@/components/initialize-encryption-key";
import { EncryptionKeyKindInfo } from "@/create/encryption-key";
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
import { Badge, Group, Stack, Text } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import {
  ConfirmButton,
  DataTable,
  EntityHeader,
  EntityPage,
  PageGuard,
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

  const { mutateAsync: updateEncryptionKey } = useWrite("UpdateEncryptionKey", {
    onSuccess: () => {
      inv(["ListEncryptionKeys"], ["GetEncryptionKey"]);
      notifications.show({
        message: "Saved changes to encryption key.",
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

  const {
    mutateAsync: deleteEncryptionKey,
    isPending: deleteEncryptionKeyPending,
  } = useWrite("DeleteEncryptionKey", {
    onSuccess: () => {
      notifications.show({
        message: "Moved encryption key to the Archive.",
        color: "green",
      });
      nav("/encryption-keys");
    },
  });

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
            status={encryptionKey.kind}
            icon={ICONS.EncryptionKey}
            intent={encryptionKey.initialized ? "Good" : "Critical"}
            onRename={
              isAdmin
                ? async (name) =>
                    await updateEncryptionKey({ id: encryptionKey.id, name })
                : undefined
            }
            action={
              <ConfirmDelete
                entityType="Encryption Key"
                name={encryptionKey?.name ?? "Unknown"}
                note="The key moves to the Archive, where it can be restored or permanently deleted."
                onConfirm={async () =>
                  encryptionKey && deleteEncryptionKey({ id: encryptionKey.id })
                }
                loading={deleteEncryptionKeyPending}
                disabled={
                  usage
                    ? usage.filesystems.length +
                        usage.nodes.length +
                        usage.secrets.length +
                        usage.checkpoints.length >
                      0
                    : true
                }
                iconOnly
              />
            }
          />

          <Group>
            {isAdmin &&
              (encryptionKey.kind === Types.EncryptionKeyKind.Memory ||
                encryptionKey.kind === Types.EncryptionKeyKind.OvhKms) &&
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
              ))}
          </Group>

          {encryptionKey.kind === Types.EncryptionKeyKind.Disk &&
            encryptionKey.path && (
              <Text c="dimmed">Key file path: {encryptionKey.path}</Text>
            )}

          <EncryptionKeyKindInfo encryptionKey={encryptionKey} />

          {isAdmin && (
            <EncryptionKeyUsage encryptionKey={encryptionKey} usage={usage} />
          )}
        </EntityPage>
      )}
    </PageGuard>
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

  const total =
    usage.filesystems.length +
    usage.nodes.length +
    usage.secrets.length +
    usage.checkpoints.length;

  return (
    <Stack gap="xl">
      <BulkMove encryptionKey={encryptionKey} inUse={total > 0} />

      <Stack gap="md">
        <Group gap="md">
          <Text fw="600" fz="lg">
            Encrypted with this key
          </Text>
          {total === 0 && <Text c="dimmed">Nothing uses this key.</Text>}
        </Group>

        {usage.filesystems.length > 0 && (
          <UsageSection
            title="Filesystems (default key)"
            count={usage.filesystems.length}
          >
            <DataTable
              tableKey="enckey-usage-filesystems-v1"
              data={usage.filesystems}
              columns={[
                {
                  header: ({ column }) => (
                    <SortableHeader column={column} title="Name" />
                  ),
                  accessorKey: "name",
                  cell: ({ row }) => (
                    <UsageLink
                      to={`/filesystems/${row.original.id}`}
                      icon={<ICONS.Filesystem size="1rem" />}
                      name={row.original.name}
                    />
                  ),
                },
                {
                  header: "Status",
                  accessorKey: "archived",
                  cell: ({ row }) => <ArchivedBadge item={row.original} />,
                },
              ]}
            />
          </UsageSection>
        )}

        {usage.nodes.length > 0 && (
          <UsageSection title="Files" count={usage.nodes.length}>
            <DataTable
              tableKey="enckey-usage-nodes-v1"
              data={usage.nodes}
              columns={[
                {
                  header: ({ column }) => (
                    <SortableHeader column={column} title="Name" />
                  ),
                  accessorKey: "name",
                  cell: ({ row }) => (
                    <UsageLink
                      to={`/filesystems/${row.original.filesystem}/${row.original.inode}`}
                      icon={
                        row.original.kind === Types.NodeKind.Folder ? (
                          <ICONS.Folder size="1rem" />
                        ) : (
                          <ICONS.File size="1rem" />
                        )
                      }
                      name={row.original.name}
                    />
                  ),
                },
                {
                  header: ({ column }) => (
                    <SortableHeader column={column} title="Filesystem" />
                  ),
                  accessorKey: "filesystem",
                  cell: ({ row }) => (
                    <FilesystemName id={row.original.filesystem} />
                  ),
                },
                {
                  header: "Status",
                  accessorKey: "archived",
                  cell: ({ row }) => <ArchivedBadge item={row.original} />,
                },
              ]}
            />
          </UsageSection>
        )}

        {usage.secrets.length > 0 && (
          <UsageSection title="Secrets" count={usage.secrets.length}>
            <DataTable
              tableKey="enckey-usage-secrets-v1"
              data={usage.secrets}
              columns={[
                {
                  header: ({ column }) => (
                    <SortableHeader column={column} title="Name" />
                  ),
                  accessorKey: "name",
                  cell: ({ row }) => (
                    <UsageLink
                      to={`/secrets/${row.original.id}`}
                      icon={<ICONS.Secret size="1rem" />}
                      name={row.original.name}
                    />
                  ),
                },
                {
                  header: ({ column }) => (
                    <SortableHeader column={column} title="Environment" />
                  ),
                  accessorKey: "environment",
                },
                {
                  header: "Status",
                  accessorKey: "archived",
                  cell: ({ row }) => <ArchivedBadge item={row.original} />,
                },
              ]}
            />
          </UsageSection>
        )}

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
                      target={row.original.target}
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
      </Stack>
    </Stack>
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
          `Moved ${moved.filesystems} filesystems, ${moved.nodes} files, ` +
          `${moved.secrets} secrets and ${moved.checkpoints} checkpoints.`,
        color: "green",
      });
      inv(
        ["GetEncryptionKeyUsage"],
        ["ListFilesystems"],
        ["ListNodes"],
        ["ListSecrets"],
        ["ListCheckpoints"],
      );
      setTarget(undefined);
      setSource(undefined);
    },
  });

  return (
    <Stack gap="md">
      <Text fw="600" fz="lg">
        Bulk Move
      </Text>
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
    </Stack>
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
  const filesystem = useRead("ListFilesystems", {}).data?.find(
    (f) => f.id === id,
  );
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
