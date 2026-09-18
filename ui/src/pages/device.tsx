import ConfirmDelete from "@/components/confirm-delete";
import { AccessBadge, GroupPoliciesSection } from "@/components/group-policies";
import CidrWhitelistInput from "@/components/cidr-whitelist-input";
import GroupMultiSelector from "@/components/group-multi-selector";
import ResourceLink, { EnvironmentLink } from "@/components/resource-link";
import LogsSection from "@/components/logs-table";
import { useInvalidate, useRead, useSetTitle, useWrite } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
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
import { useLocalStorage } from "@mantine/hooks";
import { notifications } from "@mantine/notifications";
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
} from "mogh_ui";
import { useNavigate, useParams } from "react-router-dom";

export default function DevicePage() {
  const { device: _device } = useParams() as {
    device: string;
  };
  const inv = useInvalidate();
  const nav = useNavigate();

  const { data: device, isPending } = useRead("GetDevice", { id: _device });

  const [update, setUpdate] = useLocalStorage({
    key: `${device?.id}-update-v1`,
    defaultValue: {},
  });

  useSetTitle(device ? device.name + " | Device" : undefined);

  const { mutateAsync: updateDevice } = useWrite("UpdateDevice", {
    onSuccess: () => {
      inv(["ListDevices"], ["GetDevice"], ["ListGroups"]);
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
        nav("/access?tab=devices");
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
        <EntityPage backTo="/access?tab=devices">
          <EntityHeader
            name={device?.name}
            state="Device"
            status={new Date(device.created_at).toLocaleString()}
            icon={ICONS.Device}
            intent={device.enabled ? "Good" : "Critical"}
            onRename={(name) => updateDevice({ id: device.id, name })}
            action={
              <ConfirmDelete
                entityType="Device"
                name={device?.name ?? "Unknown"}
                onConfirm={async () => deleteDevice({ id: device.id })}
                loading={deleteDevicePending}
                disabled={false}
                iconOnly
              />
            }
          />

          <Section
            title="Connection"
            icon={<Cable size="1.3rem" />}
            description={
              device.connected
                ? `Connected to Core${
                    device.periphery_version
                      ? ` | periphery v${device.periphery_version}`
                      : ""
                  }`
                : device.last_seen_at
                  ? `Not connected | last seen ${new Date(
                      device.last_seen_at,
                    ).toLocaleString()}`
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
                disabled={!device.connected}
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
                disabled={!device.connected}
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
            {device.connected && device.mounts && device.mounts.length > 0 && (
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
                    cell: ({ row }) => <AccessBadge write={row.original.rw} />,
                  },
                ]}
              />
            )}
          </Section>

          <GroupPoliciesSection
            tableKey={`${device.id}-policy-table-v1`}
            groups={device.groups}
            entity="device"
          />

          <Config
            title="Config"
            icon={<ICONS.Config size="1.2rem" />}
            original={{
              ...device,
              public_keys: device.public_keys.map((key) => key.public_key),
            }}
            update={update}
            setUpdate={setUpdate}
            onSave={() => updateDevice({ id: device.id, ...update })}
            disabled={false}
            groups={{
              "": [
                {
                  label: "Enabled",
                  labelHidden: true,
                  fields: {
                    enabled: {
                      description: "Disabled devices cannot access any files.",
                    },
                  },
                },
                {
                  label: "Groups",
                  labelHidden: true,
                  fields: {
                    groups: (groups, set) => (
                      <ConfigItem
                        label="Groups"
                        description="Add the device to a group to inherit its filesystem and secret access policies."
                      >
                        <GroupMultiSelector
                          value={groups}
                          onChange={(groups) => set({ groups })}
                          w={{ base: "100%", sm: "400" }}
                        />
                      </ConfigItem>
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
                        description="A request signed with any of these keys is this device. More than one may exist while the device rotates its key pair, or when a replacement key is staged here. A rotation keeps only the device's new key."
                      >
                        <PublicKeysInput
                          value={public_keys}
                          added={device.public_keys}
                          onChange={(public_keys) => set({ public_keys })}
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
                        description="CIDR ranges (10.0.0.0/8) or ips the device's requests are accepted from. Empty allows all ips."
                      >
                        <CidrWhitelistInput
                          value={cidr_whitelist}
                          onChange={(cidr_whitelist) => set({ cidr_whitelist })}
                          w={{ base: "100%", sm: "400" }}
                        />
                      </ConfigItem>
                    ),
                  },
                },
              ],
            }}
          />

          <LogsSection lock={{ actor: device.id }} />
        </EntityPage>
      )}
    </PageGuard>
  );
}

/** The device's public keys: any of them authenticates it. The
 * list is edited as a whole (UpdateDevice replaces it), so the
 * Config save applies the adds and removes together. Keys kept
 * keep their `created_at`, shown under the ones already on the
 * device. */
function PublicKeysInput({
  value,
  added,
  onChange,
}: {
  value: string[];
  added: Types.DevicePublicKey[];
  onChange: (public_keys: string[]) => void;
}) {
  return (
    <Stack gap="md" w={{ base: "100%", md: 580 }}>
      {value.map((key, i) => {
        const added_at = added.find((k) => k.public_key === key)?.created_at;
        return (
          <TextInput
            key={i}
            value={key}
            placeholder="Enter public key"
            ff="monospace"
            description={
              added_at && `Added ${new Date(added_at).toLocaleString()}`
            }
            inputWrapperOrder={["input", "description"]}
            onChange={(e) =>
              onChange(
                value.map((k, index) => (index === i ? e.target.value : k)),
              )
            }
            rightSection={
              <Tooltip
                label={
                  value.length === 1
                    ? "A device must have at least one key"
                    : "Remove this key"
                }
              >
                <ActionIcon
                  variant="subtle"
                  color="red"
                  disabled={value.length === 1}
                  onClick={() =>
                    onChange(value.filter((_, index) => index !== i))
                  }
                >
                  <Trash2 size="1rem" />
                </ActionIcon>
              </Tooltip>
            }
          />
        );
      })}
      <Button
        variant="default"
        leftSection={<Plus size="1rem" />}
        onClick={() => onChange([...value, ""])}
      >
        Add key
      </Button>
    </Stack>
  );
}
