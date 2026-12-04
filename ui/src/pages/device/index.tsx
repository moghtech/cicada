import BatchDelete from "@/components/batch-delete";
import ConfirmDelete from "@/components/confirm-delete";
import { AccessBadge, AccessSection } from "@/components/access-section";
import PrincipalGroupsField from "@/components/principal-groups-field";
import DeleteAfterDisconnectSelector from "@/components/delete-after-disconnect-selector";
import KeyMaxAgeSelector from "@/components/key-max-age-selector";
import ResourceLink, { EnvironmentLink } from "@/components/resource-link";
import HookRunsSection from "@/components/hook-runs-table";
import LogsSection from "@/components/logs-table";
import CreateRecoveryKey from "@/create/recovery-key";
import { useInvalidate, useRead, useSetTitle, useWrite } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { holds, manages, type MyAccess, useMyAccess } from "@/lib/access";
import { refuseNoGroups } from "@/lib/principal-groups";
import { keyedByParam } from "@/lib/keyed-page";
import { draftPublicKey, KEY_HINTS } from "@/lib/signing-key";
import {
  ActionIcon,
  Badge,
  Button,
  Group,
  Stack,
  Text,
  TextInput,
  Tooltip,
} from "@mantine/core";
import { useDraft } from "@/lib/drafts";
import { notifications } from "@mantine/notifications";
import { RowSelectionState } from "@tanstack/react-table";
import { Types } from "cicada_client";
import { Cable, KeyRound, Plus, RefreshCw, Trash2 } from "lucide-react";
import {
  Config,
  ConfigItem,
  DataTable,
  EntityHeader,
  EntityPage,
  PageGuard,
  Section,
  StatusBadge,
  CidrWhitelistInput,
  ExpiresIn,
  PostQuantumStatus,
  publicKeyError,
  publicKeyValue,
  splitHybridPublicKey,
} from "mogh_ui";
import { useMemo, useState, type SetStateAction } from "react";
import { useNavigate, useParams } from "react-router-dom";

/** Keyed by the device id ([keyedByParam]): a typed public key the
 * draft does not keep (see `refusedKeys`) belongs to one device. */
export default keyedByParam("device", DevicePage);

/** The unsaved edits of the Config: the public keys as their rows
 * read. */
type DeviceUpdate = Partial<
  Omit<Types.DeviceRecord, "public_keys"> & { public_keys: string[] }
>;

/** An update never leaves a device without a key: Core refuses a
 * list of none (blanks dropped). Only a device created without one
 * holds none, until a recovery key gives it its first. */
const NO_KEY = "A device needs at least one public key";

function DevicePage() {
  const { device: _device } = useParams() as {
    device: string;
  };
  const inv = useInvalidate();
  const nav = useNavigate();

  const { data: device, isPending } = useRead("GetDevice", { id: _device });
  // Each capability reaches the device while its groups all fall
  // within the capability's managed groups (an admin's: every
  // device): `device:update` its settings, `device:credential` its
  // public and recovery keys, `device:command` the commands.
  const access = useMyAccess();
  // The public keys and the recovery keys are the record's read:
  // Core clears the keys and refuses the recovery keys without
  // device:read on the device.
  const canRead = !!device && manages(access, "device:read", device);
  const canUpdate = !!device && manages(access, "device:update", device);
  const canCredential =
    !!device && manages(access, "device:credential", device);
  const canCommand = !!device && manages(access, "device:command", device);
  const canDelete = !!device && manages(access, "device:delete", device);
  // Created without a key, and not given one yet (its keys are known
  // with device:read alone): nothing connects as it.
  const keyless = canRead && device.public_keys.length === 0;

  // The user's unsaved edits, kept across reloads (`lib/drafts.ts`).
  // A public key row joins them once it is a key: a private key
  // pasted in its place (which the row refuses) stays with the page
  // (`refusedKeys`, the typed text by row), never reaches
  // localStorage, and is never sent.
  const [draft, setDraft] = useDraft<DeviceUpdate>(
    device && `device:${device.id}`,
    {},
  );
  const [refusedKeys, setRefusedKeys] = useState<(string | undefined)[]>();
  const update = useMemo<DeviceUpdate>(() => {
    if (!refusedKeys || !draft.public_keys) return draft;
    return {
      ...draft,
      // The draft holds a refused row blank (`draftPublicKey`): a key
      // there since (another tab's) wins over the refused text.
      public_keys: draft.public_keys.map((key, i) =>
        key === "" ? (refusedKeys[i] ?? key) : key,
      ),
    };
  }, [draft, refusedKeys]);
  const setUpdate = (next: SetStateAction<DeviceUpdate>) => {
    const value = typeof next === "function" ? next(update) : next;
    const { public_keys } = value;
    const refused = public_keys?.map((key) =>
      publicKeyError(key, KEY_HINTS.device) ? key : undefined,
    );
    setRefusedKeys(
      refused?.some((key) => key !== undefined) ? refused : undefined,
    );
    setDraft(
      public_keys
        ? {
            ...value,
            public_keys: public_keys.map((key) =>
              draftPublicKey(key, KEY_HINTS.device),
            ),
          }
        : value,
    );
  };

  useSetTitle(device ? device.name + " | Device" : undefined);

  const { mutateAsync: updateDevice } = useWrite("UpdateDevice", {
    onSuccess: () => {
      // Its groups and enabled state decide its effective access.
      inv(
        ["ListDevices"],
        ["GetDevice"],
        ["ListGroups"],
        ["GetEffectiveAccess"],
        ["ExplainAccess"],
      );
      notifications.show({
        message: "Device updated.",
        color: "green",
      });
    },
  });

  const { mutateAsync: deleteDevice, isPending: deleteDevicePending } =
    useWrite("DeleteDevice", {
      onSuccess: () => {
        notifications.show({
          message: "Device deleted.",
          color: "green",
        });
        inv(["ListDevices"]);
        nav("/devices");
      },
    });

  const { mutate: sendCommand, isPending: forceSyncPending } = useWrite(
    "SendDeviceCommand",
    {
      onSuccess: ({ delivered }) => {
        notifications.show({
          message: delivered
            ? "Sync requested: the device syncs every mount now."
            : "The device is not connected, the command was not delivered.",
          color: delivered ? "green" : "yellow",
        });
      },
    },
  );

  const { mutate: rotateKey, isPending: rotateKeyPending } = useWrite(
    "SendDeviceCommand",
    {
      onSuccess: ({ delivered }) => {
        notifications.show({
          message: delivered
            ? "Rotation requested: the device generates a new key pair, registers it, and retires the old key (skipped if its private key is not a writable file)."
            : "The device is not connected, the command was not delivered.",
          color: delivered ? "green" : "yellow",
        });
        if (delivered) {
          setTimeout(() => inv(["GetDevice"], ["ListDevices"]), 3000);
        }
      },
    },
  );

  return (
    <PageGuard
      isPending={isPending}
      error={!device ? "404: No device found" : undefined}
    >
      {device && (
        <EntityPage backTo="/devices">
          <EntityHeader
            name={device?.name}
            state="Device"
            status={new Date(device.created_at).toLocaleString()}
            icon={ICONS.Device}
            intent={device.enabled ? "Good" : "Critical"}
            onRename={
              canUpdate
                ? (name) => updateDevice({ id: device.id, name })
                : undefined
            }
            action={
              holds(access, "device:delete") && (
                <ConfirmDelete
                  entityType="Device"
                  name={device?.name ?? "Unknown"}
                  onConfirm={async () => deleteDevice({ id: device.id })}
                  loading={deleteDevicePending}
                  disabled={!canDelete}
                  iconOnly
                />
              )
            }
          />

          <Stack gap="xl">
            <Section
              title="Connection"
              icon={<Cable size="1.3rem" />}
              description={
                device.connected
                  ? `Connected to Core${
                      device.periphery_version
                        ? ` | ${device.agent ?? "periphery"} v${device.periphery_version}`
                        : ""
                    }`
                  : device.last_seen_at
                    ? `Not connected | last seen ${new Date(
                        device.last_seen_at,
                      ).toLocaleString()}`
                    : keyless
                      ? "This device has no key yet. A recovery key gives it its first."
                      : "This device has never connected to Core."
              }
            >
              <Group>
                <Badge
                  variant="light"
                  color={device.connected ? "green" : "gray"}
                  tt="none"
                >
                  {device.connected ? "Connected" : "Disconnected"}
                </Badge>
                <Button
                  variant="default"
                  size="xs"
                  leftSection={<RefreshCw size="1rem" />}
                  disabled={!device.connected || !canCommand}
                  loading={forceSyncPending}
                  onClick={() =>
                    sendCommand({
                      device: device.id,
                      command: { type: "ForceSync", params: {} },
                    })
                  }
                >
                  Force sync
                </Button>
                <Button
                  variant="default"
                  size="xs"
                  leftSection={<KeyRound size="1rem" />}
                  disabled={!device.connected || !canCommand}
                  loading={rotateKeyPending}
                  onClick={() =>
                    rotateKey({
                      device: device.id,
                      command: { type: "RotateKey", params: {} },
                    })
                  }
                >
                  Rotate key
                </Button>
              </Group>
              {device.connected &&
                device.mounts &&
                device.mounts.length > 0 && (
                  <DataTable
                    tableKey={`${device.id}-mounts-table-v1`}
                    data={device.mounts}
                    columns={[
                      {
                        header: "Mountpoint",
                        accessorKey: "mountpoint",
                        cell: ({ row }) => (
                          <Text ff="monospace" fz="sm">
                            {row.original.mountpoint}
                          </Text>
                        ),
                      },
                      {
                        header: "Kind",
                        accessorKey: "kind",
                        cell: ({ row }) => (
                          <Badge variant="outline" color="gray" size="sm">
                            {row.original.kind === "EnvFile"
                              ? "Env File"
                              : row.original.kind === "SecretDir"
                                ? "Secret Dir"
                                : row.original.kind === "KubernetesSecret"
                                  ? "Kubernetes Secret"
                                  : row.original.kind === "KubernetesConfigMap"
                                    ? "Kubernetes ConfigMap"
                                    : row.original.kind === "Loader"
                                      ? "Loader"
                                      : row.original.kind}
                          </Badge>
                        ),
                      },
                      {
                        header: "Filesystem",
                        accessorKey: "filesystem",
                        cell: ({ row }) =>
                          row.original.filesystem ? (
                            <ResourceLink
                              type="Filesystem"
                              id={row.original.filesystem}
                            />
                          ) : (
                            <Text c="dimmed">-</Text>
                          ),
                      },
                      {
                        header: "Environments",
                        accessorKey: "environments",
                        cell: ({ row }) =>
                          row.original.environments?.length ? (
                            <Group gap={4}>
                              {row.original.environments.map((environment) => (
                                <EnvironmentLink
                                  key={environment}
                                  id={environment}
                                />
                              ))}
                            </Group>
                          ) : (
                            <Text c="dimmed">-</Text>
                          ),
                      },
                      {
                        header: "Access",
                        accessorKey: "rw",
                        cell: ({ row }) => (
                          <AccessBadge write={row.original.rw} />
                        ),
                      },
                    ]}
                  />
                )}
            </Section>

            <RecoveryKeysSection
              device={device}
              access={access}
              readable={canRead}
            />

            <AccessSection
              tableKey={`${device.id}-policy-table-v1`}
              groups={device.groups}
              principal={{ type: "Device", id: device.id }}
            />

            <Config
              title="Config"
              icon={<ICONS.Config size="1.2rem" />}
              original={{
                ...device,
                public_keys: device.public_keys.map((key) => key.public_key),
                key_max_age_secs: device.key_max_age_secs ?? 0,
                delete_after_disconnect_secs:
                  device.delete_after_disconnect_secs ?? 0,
              }}
              update={update}
              setUpdate={setUpdate}
              onSave={async () => {
                // Throwing keeps the draft (and the field's error).
                const refuse = (message: string) => {
                  notifications.show({ message, color: "red" });
                  throw new Error(message);
                };
                const { groups, public_keys } = update;
                // Without device:update on every group, the device
                // keeps a group: Core refuses one of no group (403).
                if (refuseNoGroups(access, "device:update", groups)) {
                  throw new Error("No groups");
                }
                // A refused row (a private key) is never sent.
                const keyError = public_keys
                  ?.map((key) => publicKeyError(key, KEY_HINTS.device))
                  .find((error) => error !== null);
                if (keyError) refuse(keyError);
                // As Core stores them: blank rows dropped, a pasted PEM
                // by its body.
                const keys = public_keys
                  ?.filter((key) => key.trim())
                  .map(publicKeyValue);
                // A device without a key stays one while none is
                // entered: no keys are sent, and blank rows alone are
                // nothing to save.
                if (keys?.length === 0 && !keyless) refuse(NO_KEY);
                const { public_keys: _rows, ...settings } = update;
                const changes = {
                  ...settings,
                  ...(keys?.length && { public_keys: keys }),
                };
                if (Object.keys(changes).length === 0) return;
                await updateDevice({ id: device.id, ...changes });
              }}
              // The public keys take `device:credential`, the rest
              // `device:update`: each field is disabled without its own.
              disabled={!canUpdate && !canCredential}
              groups={{
                "": [
                  {
                    label: "Enabled",
                    labelHidden: true,
                    fields: {
                      enabled: {
                        description:
                          "Disabled devices cannot access any files.",
                        disabled: !canUpdate,
                      },
                    },
                  },
                  {
                    label: "Groups",
                    labelHidden: true,
                    fields: {
                      groups: (groups, set) => (
                        <PrincipalGroupsField
                          capability="device:update"
                          value={groups}
                          onChange={(groups) => set({ groups })}
                          disabled={!canUpdate}
                          description="The groups the device belongs to."
                        />
                      ),
                    },
                  },
                  {
                    label: "Public keys",
                    labelHidden: true,
                    fields: {
                      public_keys: (public_keys, set) => (
                        <ConfigItem
                          label="Public keys"
                          description="The public keys the device's requests are signed with. Followed by . and the fingerprint of its post-quantum key, as the device logs it, a key is enrolled at once."
                        >
                          {canRead ? (
                            <PublicKeysInput
                              value={public_keys}
                              added={device.public_keys}
                              keyless={keyless}
                              onChange={(public_keys) => set({ public_keys })}
                              disabled={!canCredential}
                            />
                          ) : (
                            <Text c="dimmed" fz="sm">
                              Seeing the keys takes device:read.
                            </Text>
                          )}
                        </ConfigItem>
                      ),
                    },
                  },
                  {
                    label: "Key max age",
                    labelHidden: true,
                    fields: {
                      key_max_age_secs: (key_max_age_secs, set) => (
                        <ConfigItem
                          label="Key max age"
                          description="How long each public key authenticates."
                        >
                          <KeyMaxAgeSelector
                            value={key_max_age_secs ?? 0}
                            saved={device.key_max_age_secs ?? 0}
                            onChange={(key_max_age_secs) =>
                              set({ key_max_age_secs })
                            }
                            w={{ base: "100%", sm: "400" }}
                            disabled={!canUpdate}
                          />
                        </ConfigItem>
                      ),
                    },
                  },
                  {
                    label: "Delete after disconnect",
                    labelHidden: true,
                    fields: {
                      delete_after_disconnect_secs: (
                        delete_after_disconnect_secs,
                        set,
                      ) => (
                        <ConfigItem
                          label="Delete after disconnect"
                          description="Delete the device after this long without a sign of life."
                        >
                          <DeleteAfterDisconnectSelector
                            value={delete_after_disconnect_secs ?? 0}
                            saved={device.delete_after_disconnect_secs ?? 0}
                            onChange={(delete_after_disconnect_secs) =>
                              set({ delete_after_disconnect_secs })
                            }
                            w={{ base: "100%", sm: "400" }}
                            disabled={!canUpdate}
                          />
                        </ConfigItem>
                      ),
                    },
                  },
                  {
                    label: "Source IPs",
                    labelHidden: true,
                    fields: {
                      cidr_whitelist: (cidr_whitelist, set) => (
                        <ConfigItem
                          label="Source IP whitelist"
                          description="IP ranges the device may connect from. Empty allows all."
                        >
                          <CidrWhitelistInput
                            value={cidr_whitelist}
                            onChange={(cidr_whitelist) =>
                              set({ cidr_whitelist })
                            }
                            w={{ base: "100%", sm: "400" }}
                            disabled={!canUpdate}
                          />
                        </ConfigItem>
                      ),
                    },
                  },
                ],
              }}
            />

            <HookRunsSection device={device} readable={canRead} />

            <LogsSection lock={{ involving: device.id }} />
          </Stack>
        </EntityPage>
      )}
    </PageGuard>
  );
}

/** The device's public keys: any of them authenticates it. The
 * list is edited as a whole (UpdateDevice replaces it), so the
 * Config save applies the adds and removes together. Keys kept
 * keep their `created_at`, shown (with the saved expiry and whether
 * the key is enrolled with its post-quantum key) under the ones
 * already on the device. A row takes `<public key>.<fingerprint>`
 * too: a saved key given with the fingerprint it has none of is
 * enrolled, one given with another is refused (409). */
function PublicKeysInput({
  value,
  added,
  keyless,
  onChange,
  disabled,
}: {
  value: string[];
  added: Types.DevicePublicKey[];
  /** The device holds no key: it may stay so. */
  keyless: boolean;
  onChange: (public_keys: string[]) => void;
  /** View only (without `device:credential`). */
  disabled?: boolean;
}) {
  // Blank rows are dropped on save: the first says when none is left
  // of a device which holds a key. One without a key may stay so.
  const none = !disabled && !keyless && value.every((key) => !key.trim());
  // The last row stays, unless the device holds no key to keep.
  const last = value.length === 1 && !keyless;
  return (
    <Stack gap="md" w={{ base: "100%", md: 580 }}>
      {disabled && value.length === 0 && (
        <Text c="dimmed" fz="sm">
          No keys.
        </Text>
      )}
      {value.map((key, i) => {
        // By the public key: the row may carry its fingerprint.
        const { publicKey } = splitHybridPublicKey(publicKeyValue(key));
        const saved = added.find((k) => k.public_key === publicKey);
        return (
          <TextInput
            key={i}
            value={key}
            placeholder="Enter public key"
            ff="monospace"
            readOnly={disabled}
            error={
              publicKeyError(key, KEY_HINTS.device) ??
              (none && i === 0 ? NO_KEY : null)
            }
            description={saved && <SavedKeyDetails publicKey={saved} />}
            // The description holds the enrollment badge (a div).
            descriptionProps={{ component: "div" }}
            // The error is listed too: Mantine renders only these.
            inputWrapperOrder={["input", "description", "error"]}
            onChange={(e) =>
              onChange(
                value.map((k, index) => (index === i ? e.target.value : k)),
              )
            }
            rightSection={
              !disabled && (
                <Tooltip
                  label={
                    last
                      ? "A device must have at least one key"
                      : "Remove this key"
                  }
                >
                  <ActionIcon
                    variant="subtle"
                    color="red"
                    disabled={last}
                    onClick={() =>
                      onChange(value.filter((_, index) => index !== i))
                    }
                    aria-label="Remove this key"
                  >
                    <Trash2 size="1rem" />
                  </ActionIcon>
                </Tooltip>
              )
            }
          />
        );
      })}
      {!disabled && (
        <Button
          variant="default"
          leftSection={<Plus size="1rem" />}
          onClick={() => onChange([...value, ""])}
        >
          Add key
        </Button>
      )}
    </Stack>
  );
}

/** When a saved device key was added, and when it expires (or
 * expired, in the warning color) when the device's keys expire, and
 * whether it is enrolled with its post-quantum key. */
function SavedKeyDetails({ publicKey }: { publicKey: Types.DevicePublicKey }) {
  const { created_at, expires_at, post_quantum } = publicKey;
  const expired = !!expires_at && new Date(expires_at).getTime() <= Date.now();
  return (
    <Group gap="xs" wrap="nowrap">
      <PostQuantumStatus fingerprint={post_quantum} />
      <span>
        Added {new Date(created_at).toLocaleString()}
        {expires_at && (
          <>
            {" | "}
            <Text span inherit c={expired ? "Warning" : undefined}>
              {expired ? "Expired" : "Expires"}{" "}
              {new Date(expires_at).toLocaleString()}
            </Text>
          </>
        )}
      </span>
    </Group>
  );
}

/** Whether a recovery key can still recover its device. */
function recoveryKeyStatus(
  key: Types.RecoveryKeyRecord,
): "Active" | "Expired" | "Consumed" {
  if (key.consumed_at) return "Consumed";
  if (key.expires_at && new Date(key.expires_at).getTime() <= Date.now()) {
    return "Expired";
  }
  return "Active";
}

const RECOVERY_KEY_INTENTS = {
  Active: "Good",
  Expired: "Critical",
  Consumed: "Neutral",
} as const;

/** The device's recovery keys (consumed and expired ones included),
 * newest first, with create and batch delete (`device:credential`). */
function RecoveryKeysSection({
  device,
  access,
  readable,
}: {
  device: Types.DeviceRecord;
  access: MyAccess;
  /** device:read reaches the device: the keys are its read. */
  readable: boolean;
}) {
  const canCredential = manages(access, "device:credential", device);
  const inv = useInvalidate();
  const { data } = useRead(
    "ListRecoveryKeys",
    { device: device.id },
    { enabled: readable },
  );
  const [selected, setSelected] = useState<RowSelectionState>({});
  // Only the listed keys: one deleted meanwhile has no row to
  // name it in the delete confirm.
  const selectedIds = useMemo(
    () => data?.filter((key) => selected[key.id]).map((key) => key.id) ?? [],
    [data, selected],
  );
  const { mutateAsync: batchDelete, isPending: batchDeletePending } = useWrite(
    "BatchDeleteRecoveryKeys",
    {
      onSuccess: (deleted) => {
        notifications.show({
          message: `Deleted ${deleted.length} recovery key${deleted.length === 1 ? "" : "s"}.`,
          color: "green",
        });
        inv(["ListRecoveryKeys"]);
        setSelected({});
      },
    },
  );
  return (
    <Section
      title="Recovery Keys"
      icon={<ICONS.RecoveryKey size="1.3rem" />}
      description="Single-use keys to recover access on this device."
    >
      {canCredential && (
        <Group>
          <CreateRecoveryKey device={device} />
          <BatchDelete
            entity="Recovery Key"
            items={data}
            selectedIds={selectedIds}
            label={(key) =>
              `Created ${new Date(key.created_at).toLocaleString()} (${recoveryKeyStatus(key)})`
            }
            onDelete={(ids) => batchDelete({ ids })}
            loading={batchDeletePending}
          />
        </Group>
      )}
      {!!data?.length && (
        <DataTable
          tableKey={`${device.id}-recovery-keys-table-v1`}
          data={data}
          // The selection serves the batch delete.
          selectOptions={
            canCredential
              ? {
                  selectKey: (key) => key.id,
                  state: [selected, setSelected],
                }
              : undefined
          }
          columns={[
            {
              header: "Status",
              id: "status",
              accessorFn: recoveryKeyStatus,
              cell: ({ row: { original: key } }) => {
                const status = recoveryKeyStatus(key);
                return (
                  <Group gap="xs" wrap="nowrap">
                    <StatusBadge
                      text={status}
                      intent={RECOVERY_KEY_INTENTS[status]}
                    />
                    {key.consumed_at && (
                      <Text fz="sm" c="dimmed">
                        {new Date(key.consumed_at).toLocaleString()}
                      </Text>
                    )}
                  </Group>
                );
              },
            },
            {
              header: "Created",
              accessorKey: "created_at",
              cell: ({ row }) =>
                new Date(row.original.created_at).toLocaleString(),
            },
            {
              header: "Expires In",
              accessorKey: "expires_at",
              cell: ({ row }) => (
                <ExpiresIn expires={row.original.expires_at} />
              ),
            },
            {
              // Core generates the pair, and stores it enrolled.
              header: () => (
                <span style={{ whiteSpace: "nowrap" }}>Post-Quantum</span>
              ),
              id: "post_quantum",
              cell: ({ row }) => (
                <PostQuantumStatus fingerprint={row.original.post_quantum} />
              ),
            },
          ]}
        />
      )}
    </Section>
  );
}
