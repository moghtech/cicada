import ConfirmDelete from "@/components/confirm-delete";
import { AccessBadge, GroupPoliciesSection } from "@/components/group-policies";
import CidrWhitelistInput from "@/components/cidr-whitelist-input";
import GroupMultiSelector from "@/components/group-multi-selector";
import ResourceLink, { EnvironmentLink } from "@/components/resource-link";
import LogsSection from "@/components/logs-table";
import { useInvalidate, useRead, useSetTitle, useWrite } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { Badge, Button, Group, Text } from "@mantine/core";
import { useLocalStorage } from "@mantine/hooks";
import { notifications } from "@mantine/notifications";
import { Cable, RefreshCw } from "lucide-react";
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
            original={device}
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
                {
                  label: "Public Key",
                  labelHidden: true,
                  fields: {
                    public_key: {
                      description:
                        "Set the device public key. Devices sign requests using their configured key-pair.",
                    },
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
