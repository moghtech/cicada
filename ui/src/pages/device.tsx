import ConfirmDelete from "@/components/confirm-delete";
import GroupMultiSelector from "@/components/group-multi-selector";
import ResourceLink from "@/components/resource-link";
import { useInvalidate, useRead, useSetTitle, useWrite } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { Badge, Group, Text } from "@mantine/core";
import { useLocalStorage } from "@mantine/hooks";
import { notifications } from "@mantine/notifications";
import {
  Config,
  ConfigItem,
  DataTable,
  EntityHeader,
  EntityPage,
  PageGuard,
  Section,
} from "mogh_ui";
import { useMemo } from "react";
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

  useSetTitle(device?.name + " | Device");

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
        nav("/devices");
      },
    });

  // The policies which apply to this device through its groups.
  const { data: policies } = useRead("ListPolicies", {});
  const appliedPolicies = useMemo(
    () =>
      policies?.filter((policy) =>
        policy.groups.some((group) => device?.groups.includes(group)),
      ) ?? [],
    [policies, device?.groups],
  );

  return (
    <PageGuard
      isPending={isPending}
      error={!device ? "404: No device found" : undefined}
    >
      {device && (
        <EntityPage backTo="/access">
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
            title="Access"
            icon={<ICONS.Policy size="1.3rem" />}
            description={
              appliedPolicies.length
                ? "Policies applied to this device through its groups."
                : "No policies apply to this device. Add it to a group with a policy."
            }
            withBorder
          >
            {appliedPolicies.length > 0 && (
              <DataTable
                tableKey={`${device.id}-policy-table-v1`}
                data={appliedPolicies}
                columns={[
                  {
                    header: "Policy",
                    id: "name",
                    accessorKey: "name",
                  },
                  {
                    header: "Matched Groups",
                    id: "groups",
                    cell: ({ row: { original: policy } }) =>
                      policy.groups
                        .filter((g) => device.groups.includes(g))
                        .map((group) => (
                          <Badge
                            key={group}
                            variant="light"
                            size="sm"
                            fz="sm"
                            tt="none"
                          >
                            {group}
                          </Badge>
                        )),
                  },
                  {
                    header: "Filesystems",
                    id: "filesystems",
                    cell: ({ row: { original: policy } }) => (
                      <Group>
                        {policy.filesystems.length ? (
                          policy.filesystems.map((id) => (
                            <ResourceLink key={id} type="Filesystem" id={id} />
                          ))
                        ) : (
                          <Text c="dimmed">None</Text>
                        )}
                        {policy.filesystems.length > 0 && (
                          <AccessBadge write={policy.filesystem_write} />
                        )}
                      </Group>
                    ),
                  },
                  {
                    header: "Secret Environments",
                    id: "environments",
                    cell: ({ row: { original: policy } }) => (
                      <Group>
                        {policy.environments.length ? (
                          <Group gap={4}>
                            {policy.environments.map((environment) => (
                              <Badge
                                key={environment}
                                variant="light"
                                size="sm"
                                fz="sm"
                                tt="none"
                              >
                                {environment}
                              </Badge>
                            ))}
                          </Group>
                        ) : (
                          <Text c="dimmed">None</Text>
                        )}
                        {policy.environments.length > 0 && (
                          <AccessBadge write={policy.secret_write} />
                        )}
                      </Group>
                    ),
                  },
                ]}
              />
            )}
          </Section>

          <Config
            withBorder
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
                  label: "Public Key",
                  labelHidden: true,
                  fields: {
                    public_key: {
                      description:
                        "Set the device public key. Devices sign requests using their configured key-pair.",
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
              ],
            }}
          />
        </EntityPage>
      )}
    </PageGuard>
  );
}

function AccessBadge({ write }: { write: boolean }) {
  return (
    <Badge
      variant="outline"
      color={write ? "orange" : "gray"}
      size="xs"
      w="fit-content"
    >
      {write ? "Read / Write" : "Read only"}
    </Badge>
  );
}
