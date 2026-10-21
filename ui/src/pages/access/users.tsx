import { ListToolbar, useEntityList } from "@/components/entity-list";
import {
  DataTable,
  EnableSwitch,
  SortableHeader,
  useLoginOptions,
  Page,
} from "mogh_ui";
import { useInvalidate, useSetTitle, useUser, useWrite } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { timestampColumns } from "@/lib/list";
import { Types } from "cicada_client";
import { useMemo } from "react";
import CidrWhitelistInput from "@/components/cidr-whitelist-input";
import GroupMultiSelector from "@/components/group-multi-selector";
import CreateUser from "@/create/user";
import ResourceLink from "@/components/resource-link";

export default function UsersPage() {
  useSetTitle("Users");

  const client = useUser().data;
  const loginOptions = useLoginOptions().data;
  const inv = useInvalidate();
  const list = useEntityList({
    list: "ListUsers",
    tableKey: "users-table-v2",
    sortKeys: Object.values(Types.UserSortBy),
    batchDelete: "BatchDeleteUsers",
    noun: { singular: "User" },
    archives: false,
    invalidate: ["ListGroups"],
  });
  const { table } = list;
  const { mutate: updateUser } = useWrite("UpdateUser", {
    onSuccess: () => inv(["ListUsers"], ["ListGroups"]),
  });
  // Memoized on the (debounced) query result: search keystrokes
  // re-render the page, but the table only re-renders when its
  // rows or selection change.
  const Table = useMemo(() => {
    // The server side rules, mirrored so the switches read as they
    // behave (as on the user page): users cannot disable or demote
    // themselves, only a super admin changes admin flags or edits
    // another admin at all (admins manage the users without admin),
    // and the groups, admin flag and enabled state of a workload
    // user are its rule's.
    const isSelf = (user: Types.UserListItem) => user.id === client?.id;
    const locked = (user: Types.UserListItem) =>
      (user.admin || user.super_admin) && !client?.super_admin && !isSelf(user);
    return (
      <DataTable
        {...table}
        columns={[
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Username" />
            ),
            id: Types.UserSortBy.Username,
            accessorKey: "username",
            cell: ({ row }) => (
              <ResourceLink
                type="User"
                id={row.original.id}
                resource={row.original}
              />
            ),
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
                disabled={
                  isSelf(row.original) ||
                  locked(row.original) ||
                  !!row.original.workload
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
                disabled={
                  !client?.super_admin ||
                  isSelf(row.original) ||
                  !!row.original.workload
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
                disabled={
                  !client?.super_admin ||
                  isSelf(row.original) ||
                  !!row.original.workload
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
                  updateUser({ id: row.original.id, groups })
                }
                onClick={(e) => e.stopPropagation()}
                disabled={locked(row.original) || !!row.original.workload}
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
                  updateUser({ id: row.original.id, cidr_whitelist })
                }
                onClick={(e) => e.stopPropagation()}
                disabled={locked(row.original)}
              />
            ),
          },
          ...timestampColumns<Types.UserListItem>(Types.UserSortBy),
        ]}
      />
    );
  }, [table, client?.id, client?.super_admin]);
  return (
    <Page title="Users" icon={ICONS.User}>
      <ListToolbar
        list={list}
        create={loginOptions?.local && <CreateUser />}
        deleteLabel={(user) => user.username}
      />
      {Table}
    </Page>
  );
}
