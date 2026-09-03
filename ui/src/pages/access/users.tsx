import { TablePagination } from "@/components/pagination";
import { keepPreviousData } from "@tanstack/react-query";
import {
  DataTable,
  EnableSwitch,
  SearchInput,
  SortableHeader,
  useLoginOptions,
} from "mogh_ui";
import {
  useInvalidate,
  useRead,
  useSetTitle,
  useUser,
  useWrite,
} from "@/lib/hooks";
import { timestampColumns, useListPage } from "@/lib/list";
import { Types } from "cicada_client";
import { useMemo } from "react";
import GroupMultiSelector from "@/components/group-multi-selector";
import { Group, List, Text } from "@mantine/core";
import ConfirmDelete from "@/components/confirm-delete";
import { notifications } from "@mantine/notifications";
import CreateUser from "@/create/user";

export default function UsersPage() {
  useSetTitle("Users");

  const client = useUser().data;
  const loginOptions = useLoginOptions().data;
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
    tableKey: "users-table-v2",
    sortKeys: Object.values(Types.UserSortBy),
  });
  const { data } = useRead("ListUsers", params, {
    placeholderData: keepPreviousData,
  });
  const byId = useMemo(
    () =>
      data && Object.fromEntries(data.map((user) => [user.id, user.username])),
    [data],
  );
  const { mutateAsync: batchDelete } = useWrite("BatchDeleteUsers", {
    onSuccess: (deleted) => {
      notifications.show({
        message: `Deleted ${deleted.length} user${deleted.length === 1 ? "" : "s"}.`,
        color: "green",
      });
      inv(["ListUsers"]);
      setSelected({});
    },
  });
  const { mutate: updateUser } = useWrite("UpdateUser", {
    onSuccess: () => inv(["ListUsers"]),
  });
  // Memoized on the (debounced) query result: search keystrokes
  // re-render the page, but the table only re-renders when its
  // rows or selection change.
  const Table = useMemo(
    () => (
      <DataTable
        tableKey="users-table-v2"
        data={data ?? []}
        {...tableSortProps}
        selectOptions={selectOptions}
        columns={[
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Username" />
            ),
            id: Types.UserSortBy.Username,
            accessorKey: "username",
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Enabled" sortDescFirst />
            ),
            id: Types.UserSortBy.Enabled,
            accessorKey: "enabled",
            sortDescFirst: true,
            cell: ({ row }) => (
              <EnableSwitch
                checked={row.original.enabled}
                onCheckedChange={(enabled) =>
                  updateUser({ id: row.original.id, enabled })
                }
                redDisabled={false}
              />
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Admin" sortDescFirst />
            ),
            id: Types.UserSortBy.Admin,
            accessorKey: "admin",
            sortDescFirst: true,
            cell: ({ row }) => (
              <EnableSwitch
                checked={row.original.admin}
                onCheckedChange={(admin) =>
                  updateUser({ id: row.original.id, admin })
                }
                redDisabled={false}
              />
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader
                column={column}
                title="Super Admin"
                sortDescFirst
              />
            ),
            id: Types.UserSortBy.SuperAdmin,
            accessorKey: "super_admin",
            sortDescFirst: true,
            cell: ({ row }) => (
              <EnableSwitch
                checked={row.original.super_admin}
                onCheckedChange={(super_admin) =>
                  updateUser({ id: row.original.id, super_admin })
                }
                disabled={!client?.super_admin}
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
                  updateUser({ id: row.original.id, groups })
                }
                onClick={(e) => e.stopPropagation()}
              />
            ),
          },
          ...timestampColumns<Types.UserListItem>(Types.UserSortBy),
        ]}
      />
    ),
    [data, selectOptions, client?.super_admin, tableSortProps],
  );
  return (
    <>
      <Group>
        {loginOptions?.local && <CreateUser />}

        <ConfirmDelete
          name=""
          entityType={"User" + (selectedIds.length === 1 ? "" : "s")}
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
