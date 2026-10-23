import { ListToolbar, useEntityList } from "@/components/entity-list";
import {
  DataTable,
  EnableSwitch,
  SortableHeader,
  useLoginOptions,
  Page,
} from "mogh_ui";
import { useInvalidate, useSetTitle, useUser, useWrite } from "@/lib/hooks";
import {
  groupsRequired,
  holds,
  managedGroups,
  manages,
  useMyAccess,
} from "@/lib/access";
import { ICONS } from "@/lib/icons";
import { timestampColumns } from "@/lib/list";
import { Types } from "cicada_client";
import { notifications } from "@mantine/notifications";
import { useMemo } from "react";
import CidrWhitelistInput from "@/components/cidr-whitelist-input";
import GroupMultiSelector from "@/components/group-multi-selector";
import CreateUser from "@/create/user";
import ResourceLink from "@/components/resource-link";

export default function UsersPage() {
  useSetTitle("Users");

  const client = useUser().data;
  const access = useMyAccess();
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
    // themselves, only an admin changes the admin flag or edits
    // another admin at all, `user:update` reaches the users without
    // admin whose groups all fall within its managed groups, and the
    // groups and enabled state of a workload user are its rule's (it
    // is never an admin).
    const isSelf = (user: Types.UserListItem) => user.id === client?.id;
    const locked = (user: Types.UserListItem) =>
      !manages(access, "user:update", user);
    return (
      <DataTable
        {...table}
        selectOptions={{
          ...table.selectOptions,
          // The selection serves the batch delete: the users the
          // client may delete, never itself.
          canSelectRow: (row) =>
            !isSelf(row.original) &&
            manages(access, "user:delete", row.original),
        }}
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
                  !access.admin ||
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
                onChange={(groups) => {
                  // Core refuses a user of no group without
                  // user:update on every group.
                  const refused = groups.length
                    ? null
                    : groupsRequired(access, "user:update", "a user");
                  if (refused) {
                    notifications.show({ message: refused, color: "red" });
                    return;
                  }
                  updateUser({ id: row.original.id, groups });
                }}
                onClick={(e) => e.stopPropagation()}
                disabled={locked(row.original) || !!row.original.workload}
                // Only into groups the client manages: Core refuses
                // a user outside them.
                within={managedGroups(access, "user:update")}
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
  }, [table, client?.id, access]);
  return (
    <Page title="Users" icon={ICONS.User}>
      <ListToolbar
        list={list}
        create={
          loginOptions?.local && holds(access, "user:create") && <CreateUser />
        }
        canDelete={holds(access, "user:delete")}
        deleteLabel={(user) => user.username}
      />
      {Table}
    </Page>
  );
}
