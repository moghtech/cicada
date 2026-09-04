import { TablePagination } from "@/components/pagination";
import { keepPreviousData } from "@tanstack/react-query";
import BatchDelete from "@/components/batch-delete";
import IdMultiSelector from "@/components/id-multi-selector";
import GroupMultiSelector from "@/components/group-multi-selector";
import { DataTable, EnableSwitch, SearchInput, SortableHeader } from "mogh_ui";
import { useInvalidate, useRead, useSetTitle, useWrite } from "@/lib/hooks";
import { timestampColumns, useListPage } from "@/lib/list";
import { Group, TextInput } from "@mantine/core";
import { Types } from "cicada_client";
import { notifications } from "@mantine/notifications";
import { useEffect, useMemo, useState } from "react";
import CreatePolicy from "@/create/policy";

export default function PoliciesPage() {
  useSetTitle("Policies");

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
    tableKey: "policies-table-v2",
    sortKeys: Object.values(Types.PolicySortBy),
  });
  const { data } = useRead("ListPolicies", params, {
    placeholderData: keepPreviousData,
  });
  const { mutateAsync: batchDelete } = useWrite("BatchDeletePolicies", {
    onSuccess: (deleted) => {
      notifications.show({
        message: `Deleted ${deleted.length} ${deleted.length === 1 ? "policy" : "policies"}.`,
        color: "green",
      });
      inv(["ListPolicies"], ["ListGroups"]);
      setSelected({});
    },
  });
  const { mutate: updatePolicy, mutateAsync: updatePolicyAsync } = useWrite(
    "UpdatePolicy",
    {
      onSuccess: (policy) => {
        notifications.show({
          message: `Updated policy '${policy.name}'.`,
          color: "green",
        });
        inv(["ListPolicies"], ["ListGroups"]);
      },
    },
  );
  // Memoized on the (debounced) query result: search keystrokes
  // re-render the page, but the table only re-renders when its
  // rows or selection change.
  const Table = useMemo(
    () => (
      <DataTable
        tableKey="policies-table-v2"
        data={data ?? []}
        {...tableSortProps}
        selectOptions={selectOptions}
        columns={[
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Name" />
            ),
            id: Types.PolicySortBy.Name,
            accessorKey: "name",
            cell: ({ row }) => (
              <PolicyNameCell
                policy={row.original}
                onRename={(name) =>
                  updatePolicyAsync({ id: row.original.id, name })
                }
              />
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Enabled" sortDescFirst />
            ),
            id: Types.PolicySortBy.Enabled,
            accessorKey: "enabled",
            sortDescFirst: true,
            cell: ({ row }) => (
              <EnableSwitch
                checked={row.original.enabled}
                onCheckedChange={(enabled) =>
                  updatePolicy({ id: row.original.id, enabled })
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
                  updatePolicy({ id: row.original.id, groups })
                }
                onClick={(e) => e.stopPropagation()}
              />
            ),
          },
          {
            header: "Environments",
            accessorKey: "environments",
            cell: ({ row }) => (
              <Group
                gap="sm"
                wrap="nowrap"
                onClick={(e) => e.stopPropagation()}
              >
                <IdMultiSelector
                  type="Environment"
                  value={row.original.environments}
                  onChange={(environments) =>
                    updatePolicy({ id: row.original.id, environments })
                  }
                  disabled={row.original.all_environments}
                  placeholder={
                    row.original.all_environments
                      ? "All environments"
                      : "Select environments"
                  }
                />
                <EnableSwitch
                  checked={row.original.all_environments}
                  onCheckedChange={(all_environments) =>
                    updatePolicy({ id: row.original.id, all_environments })
                  }
                  label="All environments"
                  redDisabled={false}
                />
              </Group>
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader
                column={column}
                title="Secret Write"
                sortDescFirst
              />
            ),
            id: Types.PolicySortBy.SecretWrite,
            accessorKey: "secret_write",
            sortDescFirst: true,
            cell: ({ row }) => (
              <EnableSwitch
                checked={row.original.secret_write}
                onCheckedChange={(secret_write) =>
                  updatePolicy({ id: row.original.id, secret_write })
                }
                redDisabled={false}
              />
            ),
          },
          {
            header: "Filesystems",
            accessorKey: "filesystems",
            cell: ({ row }) => (
              <Group
                gap="sm"
                wrap="nowrap"
                onClick={(e) => e.stopPropagation()}
              >
                <IdMultiSelector
                  type="Filesystem"
                  value={row.original.filesystems}
                  onChange={(filesystems) =>
                    updatePolicy({ id: row.original.id, filesystems })
                  }
                  disabled={row.original.all_filesystems}
                  placeholder={
                    row.original.all_filesystems
                      ? "All filesystems"
                      : "Select filesystems"
                  }
                />
                <EnableSwitch
                  checked={row.original.all_filesystems}
                  onCheckedChange={(all_filesystems) =>
                    updatePolicy({ id: row.original.id, all_filesystems })
                  }
                  label="All filesystems"
                  redDisabled={false}
                />
              </Group>
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader
                column={column}
                title="Filesystem Write"
                sortDescFirst
              />
            ),
            id: Types.PolicySortBy.FilesystemWrite,
            accessorKey: "filesystem_write",
            sortDescFirst: true,
            cell: ({ row }) => (
              <EnableSwitch
                checked={row.original.filesystem_write}
                onCheckedChange={(filesystem_write) =>
                  updatePolicy({ id: row.original.id, filesystem_write })
                }
                redDisabled={false}
              />
            ),
          },
          ...timestampColumns<Types.PolicyRecord>(Types.PolicySortBy),
        ]}
      />
    ),
    [data, selectOptions, tableSortProps],
  );
  return (
    <>
      <Group>
        <CreatePolicy />
        <BatchDelete
          entity="Policy"
          plural="Policies"
          items={data}
          selectedIds={selectedIds}
          onDelete={(ids) => batchDelete({ ids })}
        />
        <SearchInput value={search} onSearch={setSearch} />

        <TablePagination page={page} setPage={setPage} count={data?.length} />
      </Group>
      {Table}
    </>
  );
}

/** The inline rename of a policy row. The draft follows the server
 * name, and reverts to it when a rename fails. */
function PolicyNameCell({
  policy,
  onRename,
}: {
  policy: Types.PolicyRecord;
  onRename: (name: string) => Promise<unknown>;
}) {
  const [name, setName] = useState(policy.name);
  useEffect(() => setName(policy.name), [policy.name]);
  return (
    <TextInput
      value={name}
      onChange={(e) => setName(e.target.value)}
      onBlur={(e) => {
        const name = e.target.value;
        if (name && name !== policy.name) {
          onRename(name).catch(() => setName(policy.name));
        }
      }}
      onKeyDown={(e) => {
        if (e.key === "Enter") {
          e.currentTarget.blur();
        }
      }}
      onClick={(e) => e.stopPropagation()}
    />
  );
}
