import { TablePagination } from "@/components/pagination";
import { keepPreviousData } from "@tanstack/react-query";
import BatchDelete from "@/components/batch-delete";
import {
  DataTable,
  EnableSwitch,
  SearchInput,
  SortableHeader,
  Page,
} from "mogh_ui";
import { useInvalidate, useRead, useSetTitle, useWrite } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { timestampColumns, useListPage } from "@/lib/list";
import { Badge, Group, Text } from "@mantine/core";
import { Types } from "cicada_client";
import { notifications } from "@mantine/notifications";
import { useMemo } from "react";
import CidrWhitelistInput from "@/components/cidr-whitelist-input";
import GroupMultiSelector from "@/components/group-multi-selector";
import ResourceLink from "@/components/resource-link";
import CreateDevice from "@/create/device";

export default function DevicesPage() {
  useSetTitle("Devices");

  const inv = useInvalidate();
  const {
    search,
    setSearch,
    page,
    setPage,
    params,
    tableSortProps,
    setSelected,
    selectedIds,
    selectOptions,
  } = useListPage({
    tableKey: "devices-table-v2",
    sortKeys: Object.values(Types.DeviceSortBy),
  });
  const { data } = useRead("ListDevices", params, {
    placeholderData: keepPreviousData,
  });
  const { mutateAsync: batchDelete } = useWrite("BatchDeleteDevices", {
    onSuccess: (deleted) => {
      notifications.show({
        message: `Deleted ${deleted.length} device${deleted.length === 1 ? "" : "s"}.`,
        color: "green",
      });
      inv(["ListDevices"], ["ListGroups"]);
      setSelected({});
    },
  });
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
  const Table = useMemo(
    () => (
      <DataTable
        tableKey="devices-table-v2"
        data={data ?? []}
        {...tableSortProps}
        selectOptions={selectOptions}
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
                onChange={(groups) =>
                  updateDevice({ id: row.original.id, groups })
                }
                onClick={(e) => e.stopPropagation()}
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
              />
            ),
          },
          ...timestampColumns<Types.DeviceRecord>(Types.DeviceSortBy),
        ]}
      />
    ),
    [data, selectOptions, tableSortProps],
  );
  return (
    <Page title="Devices" icon={ICONS.Device}>
      <Group>
        <CreateDevice />
        <BatchDelete
          entity="Device"
          items={data}
          selectedIds={selectedIds}
          onDelete={(ids) => batchDelete({ ids })}
        />
        <SearchInput value={search} onSearch={setSearch} />

        <TablePagination page={page} setPage={setPage} count={data?.length} />
      </Group>
      {Table}
    </Page>
  );
}
