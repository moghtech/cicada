import { ListToolbar, useEntityList } from "@/components/entity-list";
import { DataTable, EnableSwitch, SortableHeader, Page } from "mogh_ui";
import { useInvalidate, useSetTitle, useWrite } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { timestampColumns } from "@/lib/list";
import { Badge, Text } from "@mantine/core";
import { Types } from "cicada_client";
import { notifications } from "@mantine/notifications";
import { useMemo } from "react";
import CidrWhitelistInput from "@/components/cidr-whitelist-input";
import GroupMultiSelector from "@/components/group-multi-selector";
import ResourceLink from "@/components/resource-link";
import CreateDevice from "@/create/device";
import {
  groupsRequired,
  holds,
  managedGroups,
  manages,
  useMyAccess,
} from "@/lib/access";

export default function DevicesPage() {
  useSetTitle("Devices");

  const inv = useInvalidate();
  const access = useMyAccess();
  const list = useEntityList({
    list: "ListDevices",
    tableKey: "devices-table-v2",
    sortKeys: Object.values(Types.DeviceSortBy),
    batchDelete: "BatchDeleteDevices",
    noun: { singular: "Device" },
    archives: false,
    invalidate: ["ListGroups"],
  });
  const { table } = list;
  const { mutate: updateDevice } = useWrite("UpdateDevice", {
    onSuccess: (device) => {
      notifications.show({
        message: `Updated device '${device.name}'.`,
        color: "green",
      });
      inv(["ListDevices"], ["ListGroups"]);
    },
  });
  // Memoized on the (debounced) query result: search keystrokes
  // re-render the page, but the table only re-renders when its
  // rows or selection change.
  const Table = useMemo(() => {
    // `device:update` / `device:delete` reach the devices whose groups
    // all fall within their managed groups (an admin's: every
    // device).
    const locked = (device: Types.DeviceRecord) =>
      !manages(access, "device:update", device);
    return (
      <DataTable
        {...table}
        selectOptions={{
          ...table.selectOptions,
          // The selection serves the batch delete.
          canSelectRow: (row) => manages(access, "device:delete", row.original),
        }}
        columns={[
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Name" />
            ),
            id: Types.DeviceSortBy.Name,
            accessorKey: "name",
            cell: ({ row }) => (
              <ResourceLink
                type="Device"
                id={row.original.id}
                resource={row.original}
              />
            ),
          },
          {
            // Live websocket state: the server derives the sort
            // column from its connection registry, connected
            // first, then most recently seen.
            header: ({ column }) => (
              <SortableHeader
                column={column}
                title="Connection"
                sortDescFirst
              />
            ),
            id: Types.DeviceSortBy.Connected,
            accessorKey: "connected",
            sortDescFirst: true,
            cell: ({ row }) =>
              row.original.connected ? (
                <Badge variant="light" color="green" size="sm" tt="none">
                  Connected
                </Badge>
              ) : (
                <Text c="dimmed" fz="sm">
                  {row.original.last_seen_at
                    ? `Last seen ${new Date(
                        row.original.last_seen_at,
                      ).toLocaleString()}`
                    : "Never connected"}
                </Text>
              ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Enabled" sortDescFirst />
            ),
            id: Types.DeviceSortBy.Enabled,
            accessorKey: "enabled",
            sortDescFirst: true,
            cell: ({ row }) => (
              <EnableSwitch
                checked={row.original.enabled}
                onCheckedChange={(enabled) =>
                  updateDevice({ id: row.original.id, enabled })
                }
                disabled={locked(row.original)}
                redDisabled={false}
              />
            ),
          },
          {
            header: "Groups",
            accessorKey: "groups",
            cell: ({ row }) => (
              <GroupMultiSelector
                value={row.original.groups}
                onChange={(groups) => {
                  // Core refuses a device of no group without
                  // device:update on every group.
                  const refused = groups.length
                    ? null
                    : groupsRequired(access, "device:update", "a device");
                  if (refused) {
                    notifications.show({ message: refused, color: "red" });
                    return;
                  }
                  updateDevice({ id: row.original.id, groups });
                }}
                onClick={(e) => e.stopPropagation()}
                disabled={locked(row.original)}
                // Only into groups the client manages: Core refuses
                // a device outside them.
                within={managedGroups(access, "device:update")}
              />
            ),
          },
          {
            header: "Source IPs",
            id: "cidr_whitelist",
            accessorKey: "cidr_whitelist",
            enableSorting: false,
            cell: ({ row }) => (
              <CidrWhitelistInput
                value={row.original.cidr_whitelist ?? []}
                onChange={(cidr_whitelist) =>
                  updateDevice({ id: row.original.id, cidr_whitelist })
                }
                onClick={(e) => e.stopPropagation()}
                disabled={locked(row.original)}
              />
            ),
          },
          ...timestampColumns<Types.DeviceRecord>(Types.DeviceSortBy),
        ]}
      />
    );
  }, [table, access]);
  return (
    <Page title="Devices" icon={ICONS.Device}>
      <ListToolbar
        list={list}
        create={holds(access, "device:create") && <CreateDevice />}
        canDelete={holds(access, "device:delete")}
      />
      {Table}
    </Page>
  );
}
