import { TablePagination } from "@/components/pagination";
import { keepPreviousData } from "@tanstack/react-query";
import ConfirmDelete from "@/components/confirm-delete";
import { DataTable, EnableSwitch, SearchInput, SortableHeader } from "mogh_ui";
import {
  useInvalidate,
  useListParams,
  useRead,
  useSetTitle,
  useWrite,
} from "@/lib/hooks";
import { Badge, Group, List, Text } from "@mantine/core";
import { Types } from "cicada_client";
import { notifications } from "@mantine/notifications";
import { RowSelectionState } from "@tanstack/react-table";
import { useMemo, useState } from "react";
import GroupMultiSelector from "@/components/group-multi-selector";
import ResourceLink from "@/components/resource-link";
import CreateDevice from "@/create/device";

export default function DevicesPage() {
  useSetTitle("Devices");

  const inv = useInvalidate();
  const { search, setSearch, page, setPage, params, tableSortProps } =
    useListParams({
      sortKeys: Object.values(Types.DeviceSortBy),
    });
  const { data } = useRead("ListDevices", params, {
    placeholderData: keepPreviousData,
  });
  const byId = useMemo(
    () =>
      data &&
      Object.fromEntries(data.map((device) => [device.id, device.name])),
    [data],
  );
  const [selected, setSelected] = useState<RowSelectionState>({});
  const selectedIds = useMemo(() => Object.keys(selected), [selected]);
  const { mutateAsync: batchDelete } = useWrite("BatchDeleteDevices", {
    onSuccess: (deleted) => {
      notifications.show({
        message: `Deleted ${deleted.length} device${deleted.length === 1 ? "" : "s"}.`,
        color: "green",
      });
      inv(["ListDevices"]);
      setSelected({});
    },
  });
  const { mutate: updateDevice } = useWrite("UpdateDevice", {
    onSuccess: (device) => {
      notifications.show({
        message: `Updated device '${device.name}'.`,
        color: "green",
      });
      inv(["ListDevices"]);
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
        selectOptions={{
          selectKey: (row) => row.id,
          state: [selected, setSelected],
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
            // Live websocket state, not a database column: no
            // server sort key, so not sortable.
            header: ({ column }) => (
              <SortableHeader column={column} title="Connection" />
            ),
            accessorKey: "connected",
            enableSorting: false,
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
            header: ({ column }) => (
              <SortableHeader
                column={column}
                title="Created At"
                sortDescFirst
              />
            ),
            id: Types.DeviceSortBy.CreatedAt,
            accessorKey: "created_at",
            sortDescFirst: true,
            cell: ({ row }) =>
              new Date(row.original.created_at).toLocaleString(),
          },
          {
            header: ({ column }) => (
              <SortableHeader
                column={column}
                title="Updated At"
                sortDescFirst
              />
            ),
            id: Types.DeviceSortBy.UpdatedAt,
            accessorKey: "updated_at",
            sortDescFirst: true,
            cell: ({ row }) =>
              new Date(row.original.updated_at).toLocaleString(),
          },
        ]}
      />
    ),
    [data, selected, tableSortProps],
  );
  return (
    <>
      <Group>
        <CreateDevice />
        <ConfirmDelete
          name=""
          entityType={"Device" + (selectedIds.length === 1 ? "" : "s")}
          info={
            <>
              <Text fw="bold" fz="lg">
                To Delete:
              </Text>
              <List>
                {selectedIds.map((id) => (
                  <List.Item key={id}>{byId?.[id]}</List.Item>
                ))}
              </List>
            </>
          }
          onConfirm={async () => {
            if (selectedIds.length) {
              await batchDelete({ ids: selectedIds });
            }
          }}
          disabled={!selectedIds.length}
        />
        <SearchInput value={search} onSearch={setSearch} />

        <TablePagination page={page} setPage={setPage} count={data?.length} />
      </Group>
      {Table}
    </>
  );
}
