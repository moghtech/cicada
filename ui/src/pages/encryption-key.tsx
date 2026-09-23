import InfoRow from "@/components/info-row";
import InitializeEncryptionKey from "@/components/initialize-encryption-key";
import {
  CIPHER_OPTIONS,
  EncryptionKeyKindInfo,
  kindDescription,
  kindInitializable,
} from "@/kinds/encryption-key";
import { kindLabel } from "@/kinds/key-provider";
import ResourceSelector from "@/components/resource-selector";
import ResourceLink from "@/components/resource-link";
import {
  useInvalidate,
  useRead,
  useSetTitle,
  useUser,
  useWrite,
} from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { Badge, Group, Stack, Text } from "@mantine/core";
import { useLocalStorage } from "@mantine/hooks";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import {
  Config,
  ConfigItem,
  ConfirmButton,
  DataTable,
  EntityHeader,
  EntityPage,
  fmtUpperCamelcase,
  PageGuard,
  Section,
  SortableHeader,
} from "mogh_ui";
import { ReactNode, useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import ConfirmDelete from "@/components/confirm-delete";
import {
  ArchivedBadge,
  RestoreButton,
  TimestampRows,
} from "@/components/record-details";
import LogsSection from "@/components/logs-table";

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

  const total = useMemo(() => (usage ? usageTotal(usage) : 0), [usage]);

  // An External key's provider: its kind decides which KMS the
  // key lives in, and so the description, the kind specific
  // details and which providers it can move to.
  const { data: provider } = useRead(
    "GetKeyProvider",
    { id: encryptionKey?.provider ?? "" },
    { enabled: !!encryptionKey?.provider },
  );
  const providerKind = provider?.kind;
  const external = encryptionKey?.kind === Types.EncryptionKeyKind.External;

  const [update, setUpdate] = useLocalStorage<
    Partial<Types.EncryptionKeyEntity>
  >({
    key: `${encryptionKey?.id}-update-v1`,
    defaultValue: {},
  });

  useSetTitle(encryptionKey ? encryptionKey.name + " | Encryption" : undefined);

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
        inv(["GetEncryptionKey"], ["ListEncryptionKeys"], ["ListArchive"]);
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
      nav("/encryption-keys?tab=keys");
    },
  });

  const manageable = !!encryptionKey && kindInitializable(encryptionKey.kind);

  return (
    <PageGuard
      isPending={isPending}
      error={!encryptionKey ? "Encryption Key could not be found." : undefined}
    >
      {encryptionKey && (
        <EntityPage
          title={encryptionKey.name}
          backTo="/encryption-keys?tab=keys"
        >
          <EntityHeader
            name={encryptionKey.name}
            state="Encryption Key"
            status={
              external && providerKind
                ? `External · ${kindLabel(providerKind)}`
                : fmtUpperCamelcase(encryptionKey.kind)
            }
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
              isAdmin && (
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
                    encryptionKey &&
                    deleteEncryptionKey({ id: encryptionKey.id })
                  }
                  loading={deleteEncryptionKeyPending}
                  // Archiving waits only on active items (usage
                  // lists archived ones too); the purge of an
                  // archived key on anything still referencing it.
                  disabled={
                    usage ? (archived ? total > 0 : usage.in_use) : true
                  }
                  iconOnly
                />
              )
            }
          />

          <Section
            title="Details"
            icon={<ICONS.Info size="1.3rem" />}
            description={kindDescription(encryptionKey.kind, providerKind)}
          >
            <Stack gap="xs">
              <InfoRow label="Status" align="center">
                <StatusBadge encryptionKey={encryptionKey} />
                {encryptionKey.default && !archived && (
                  <Badge color="Good" variant="light">
                    Default
                  </Badge>
                )}
                {isAdmin &&
                  (archived ? (
                    <RestoreButton
                      onClick={() => restore({ id: encryptionKey.id })}
                      loading={restorePending}
                    />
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
                  ))}
              </InfoRow>
              <EncryptionKeyKindInfo
                encryptionKey={encryptionKey}
                providerKind={providerKind}
              />
              {encryptionKey.provider && (
                <InfoRow label="Key Provider">
                  <ResourceLink
                    type="KeyProvider"
                    id={encryptionKey.provider}
                  />
                </InfoRow>
              )}
              <TimestampRows record={encryptionKey} />
            </Stack>
          </Section>

          {isAdmin && !archived && usage && (
            <BulkMove encryptionKey={encryptionKey} inUse={total > 0} />
          )}

          <EncryptionKeyConfig
            encryptionKey={encryptionKey}
            providerKind={providerKind}
            update={update}
            setUpdate={setUpdate}
            disabled={!isAdmin || archived}
            onSave={() =>
              updateEncryptionKey({ id: encryptionKey.id, ...update })
            }
          />

          {isAdmin && !archived && usage && (
            <EncryptionKeyUsage usage={usage} total={total} />
          )}

          <LogsSection lock={{ target: encryptionKey.id }} mt="md" />
        </EntityPage>
      )}
    </PageGuard>
  );
}

/** The editable settings: the default flag, the cipher, and the
 * kind specific location (Disk key file, External key provider).
 * Only edited fields land in `update`, so the draft is a valid
 * UpdateEncryptionKey body as is. */
function EncryptionKeyConfig({
  encryptionKey,
  providerKind,
  update,
  setUpdate,
  disabled,
  onSave,
}: {
  encryptionKey: Types.EncryptionKeyEntity;
  /** The current provider's kind (External keys), once loaded:
   * the server only moves a key between providers of one kind. */
  providerKind: Types.KeyProviderKind | undefined;
  update: Partial<Types.EncryptionKeyEntity>;
  setUpdate: React.Dispatch<
    React.SetStateAction<Partial<Types.EncryptionKeyEntity>>
  >;
  disabled: boolean;
  onSave: () => Promise<unknown>;
}) {
  const disk = encryptionKey.kind === Types.EncryptionKeyKind.Disk;
  const external = encryptionKey.kind === Types.EncryptionKeyKind.External;
  const providerLabel = providerKind && kindLabel(providerKind);
  const original: Types.EncryptionKeyEntity = {
    ...encryptionKey,
    path: encryptionKey.path ?? "",
  };
  return (
    <Config
      mt="md"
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
            label: "Default",
            labelHidden: true,
            fields: {
              default: {
                label: "Default Key",
                description:
                  "Used for newly encrypted data when no key is picked. Turning it on takes the flag off the current default key; off goes back to the most recently created key.",
              },
            },
          },
          {
            label: "Cipher",
            labelHidden: true,
            fields: {
              cipher: {
                label: "Cipher",
                description:
                  "New data under the key uses this cipher. Existing data keeps its own until its envelope is rotated.",
                options: CIPHER_OPTIONS,
              },
            },
          },
          {
            label: "Location",
            labelHidden: true,
            hidden: !disk,
            fields: {
              path: {
                label: "Key File",
                placeholder: "/path/to/key",
                description:
                  "Path to the key file on the Core host's local disk.",
                type: "string",
                hidden: !disk,
              },
            },
          },
          {
            label: "Provider",
            labelHidden: true,
            hidden: !external,
            fields: {
              provider: (_, set) =>
                external ? (
                  <ConfigItem
                    label="Key Provider"
                    description={
                      providerLabel
                        ? `Move key initialization to another ${providerLabel} provider's credentials.`
                        : "Move key initialization to another provider of the same kind's credentials."
                    }
                  >
                    <ResourceSelector
                      type="KeyProvider"
                      kind={providerKind}
                      selected={update.provider ?? encryptionKey.provider}
                      onSelect={(provider) => set({ provider })}
                      emptyText={`No ${providerLabel} providers.`}
                      // Unfiltered until the current provider's
                      // kind is known.
                      disabled={disabled || !providerKind}
                      targetProps={{ w: { base: "100%", sm: 400 } }}
                    />
                  </ConfigItem>
                ) : null,
            },
          },
        ],
      }}
    />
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
    usage.filesystem_providers.length +
    usage.key_providers.length +
    usage.login_providers.length +
    usage.users.length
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
  /** `to` is left out for resources without a page of their own. */
  link: (row: T) => { to?: string; icon: ReactNode };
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
            cell: ({ row }) => (
              <ArchivedBadge archived={!!row.original.archived} />
            ),
          },
        ]}
      />
    </UsageSection>
  );
}

function EncryptionKeyUsage({
  usage,
  total,
}: {
  usage: Types.GetEncryptionKeyUsageResponse;
  total: number;
}) {
  return (
    <Section
      title="Encrypted with this key"
      icon={<ICONS.Permission size="1.3rem" />}
      titleRight={total > 0 && <Badge variant="light">{total}</Badge>}
      description={
        total === 0
          ? "Nothing uses this key yet. Assign it to a filesystem, file, or secret, or bulk move another key's items onto it."
          : "Everything holding ciphertext under this key, including archived items, plus filesystems and environments using it as their entity-wide key, and key providers bootstrapped by it."
      }
      mt="md"
    >
      <UsageTable
        title="Environments"
        tableKey="enckey-usage-environments-v1"
        // Named (and sorted) by path: leaf names repeat across the
        // tree.
        data={usage.environments.map((environment) => ({
          ...environment,
          name: environment.path ?? environment.name,
        }))}
        link={(environment) => ({
          to: `/environments/${environment.id}`,
          icon: <ICONS.Environment size="1rem" />,
        })}
      />

      <UsageTable
        title="Filesystems"
        tableKey="enckey-usage-filesystems-v1"
        data={usage.filesystems}
        link={(filesystem) => ({
          to: `/filesystems/${filesystem.id}`,
          icon: <ICONS.Filesystem size="1rem" />,
        })}
      />

      <UsageTable
        title="Key Provider Credentials (bootstrapped)"
        tableKey="enckey-usage-key-providers-v1"
        data={usage.key_providers}
        link={(provider) => ({
          to: `/key-providers/${provider.id}`,
          icon: <ICONS.KeyProvider size="1rem" />,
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

      <UsageTable
        title="Login Provider Client Secrets"
        tableKey="enckey-usage-login-providers-v1"
        data={usage.login_providers}
        link={(provider) => ({
          to: `/login-providers/${provider.provider_id}`,
          icon: <ICONS.LoginProvider size="1rem" />,
        })}
        extra={[{ header: "Kind", accessorKey: "kind" }]}
      />

      <UsageTable
        title="User TOTP Secrets"
        tableKey="enckey-usage-users-v1"
        data={usage.users.map((user) => ({ ...user, name: user.username }))}
        link={(user) => ({
          to: `/users/${user.id}`,
          icon: <ICONS.User size="1rem" />,
        })}
      />
    </Section>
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
          `Moved ${moved.filesystems} filesystems, ${moved.environments} environments, ${moved.nodes} files, ` +
          `${moved.secrets} secrets, ${moved.checkpoints} checkpoints, ` +
          `${moved.secret_providers + moved.filesystem_providers + moved.login_providers} provider credentials, ` +
          `${moved.key_providers} key provider credentials and ${moved.users} user TOTP secrets.`,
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
        ["ListKeyProviders"],
        ["GetKeyProvider"],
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
      mt="md"
    >
      <Group gap="md">
        <Text w="16rem">Move everything on this key to:</Text>
        <ResourceSelector
          type="EncryptionKey"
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
        <ResourceSelector
          type="EncryptionKey"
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
  to?: string;
  icon: ReactNode;
  name: string;
}) {
  if (!to) {
    return (
      <Group gap="xs" wrap="nowrap" w="fit-content">
        {icon}
        {name}
      </Group>
    );
  }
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
