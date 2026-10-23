import BatchDelete from "@/components/batch-delete";
import {
  batchDeleteMessage,
  countOf,
  type EntityNoun,
} from "@/components/entity-list";
import { RoleBadges } from "@/components/policy-grants";
import ResourceLink from "@/components/resource-link";
import CreateRole from "@/create/role";
import { holds, useMyAccess } from "@/lib/access";
import { roleModified } from "@/lib/capabilities";
import { useInvalidate, useRead, useSetTitle, useWrite } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { cappedSearchInput, searchTerms } from "@/lib/search";
import { Badge, Group, Text, Tooltip } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import type { RowSelectionState } from "@tanstack/react-table";
import { Types } from "cicada_client";
import { DataTable, Page, SearchInput, SortableHeader } from "mogh_ui";
import { useMemo, useState } from "react";

const NOUN: EntityNoun = { singular: "Role" };

/** Whether Core deletes the role: a custom role no policy grants
 * (a built-in role is a 400, one a policy grants a 409). */
export const deletable = (role: Types.RoleEntity) =>
  !role.builtin && !role.policies.length;

/**
 * The roles, built-in and custom, in one listing: `ListRoles` takes
 * no page, sort or search, so the table sorts and searches the rows
 * itself.
 */
export default function RolesPage() {
  useSetTitle("Roles");
  const access = useMyAccess();
  const canCreate = holds(access, "role:create");
  const canDelete = holds(access, "role:delete");
  const inv = useInvalidate();

  const { data: roles, isPending } = useRead("ListRoles", {});
  const [search, setSearch] = useState("");
  // The selection is per listing, as on the paged lists: a search
  // clears it.
  const [selected, setSelected] = useState<RowSelectionState>({});
  const shown = useMemo(() => {
    const terms = searchTerms(search.toLowerCase());
    return (roles ?? []).filter((role) =>
      terms.every((term) => role.name.toLowerCase().includes(term)),
    );
  }, [roles, search]);

  const { mutateAsync: batchDelete, isPending: deleting } = useWrite(
    "BatchDeleteRoles",
    {
      onSuccess: (deleted) => {
        notifications.show({
          message: batchDeleteMessage(NOUN, deleted.length, false),
          color: "green",
        });
        inv(["ListRoles"]);
        setSelected({});
      },
      // A policy granting one of them since the list loaded refuses
      // the whole batch (409): the list learns which.
      onError: () => inv(["ListRoles"]),
    },
  );

  // Memoized on what it shows: the rows, the selection, and whether
  // rows can be selected.
  const Table = useMemo(
    () => (
      <DataTable
        tableKey="roles-table-v1"
        data={shown}
        loading={isPending}
        selectOptions={{
          selectKey: (role) => role.id,
          state: [selected, setSelected],
          // The batch delete takes what Core deletes: the custom roles
          // no policy grants.
          canSelectRow: canDelete ? (row) => deletable(row.original) : false,
        }}
        columns={[
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Name" />
            ),
            accessorKey: "name",
            cell: ({ row }) => (
              <ResourceLink
                type="Role"
                id={row.original.id}
                resource={row.original}
              />
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Type" />
            ),
            id: "type",
            // The built-in roles first, the modified ones after them.
            accessorFn: (role) =>
              role.builtin ? (roleModified(role) ? 1 : 0) : 2,
            cell: ({ row }) => (
              <Group gap="xs" wrap="nowrap">
                <RoleBadges role={row.original} withBuiltin />
              </Group>
            ),
          },
          {
            header: "Description",
            accessorKey: "description",
            enableSorting: false,
            cell: ({ row }) => (
              <Tooltip
                label={row.original.description}
                disabled={!row.original.description}
                multiline
                maw={400}
                openDelay={500}
              >
                <Text size="sm" className="text-ellipsis" maw={360}>
                  {row.original.description}
                </Text>
              </Tooltip>
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Capabilities" />
            ),
            id: "capabilities",
            accessorFn: (role) => role.capabilities.length,
            cell: ({ row }) => (
              <CapabilityCount capabilities={row.original.capabilities} />
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Policies" sortDescFirst />
            ),
            id: "policies",
            accessorFn: (role) => role.policies.length,
            sortDescFirst: true,
            cell: ({ row }) => {
              const count = row.original.policies.length;
              return (
                <Badge
                  variant="light"
                  color={count ? "blue" : "gray"}
                  tt="none"
                >
                  {countOf({ singular: "Policy", plural: "Policies" }, count)}
                </Badge>
              );
            },
          },
          {
            header: ({ column }) => (
              <SortableHeader
                column={column}
                title="Created At"
                sortDescFirst
              />
            ),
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
            accessorKey: "updated_at",
            sortDescFirst: true,
            cell: ({ row }) =>
              new Date(row.original.updated_at).toLocaleString(),
          },
        ]}
      />
    ),
    [shown, isPending, selected, canDelete],
  );

  return (
    <Page
      title="Roles"
      icon={ICONS.Role}
      description="Named sets of capabilities a policy grants over its scopes. Built-in roles come with Cicada and cannot be deleted. A custom role can be deleted once no policy grants it."
    >
      <Group>
        {canCreate && <CreateRole />}
        {canDelete && (
          <BatchDelete
            entity="Role"
            items={shown}
            selectedIds={Object.keys(selected)}
            note="This cannot be undone."
            onDelete={(ids) => batchDelete({ ids })}
            loading={deleting}
          />
        )}
        <SearchInput
          value={search}
          onSearch={(search) => {
            setSearch(cappedSearchInput(search));
            setSelected({});
          }}
        />
      </Group>
      {Table}
    </Page>
  );
}

/** How many capabilities a role holds, the names on hover. */
function CapabilityCount({
  capabilities,
}: {
  capabilities: Types.Capability[];
}) {
  const count = capabilities.length;
  return (
    <Tooltip
      label={capabilities.join(", ")}
      disabled={!count}
      multiline
      maw={400}
    >
      <Badge variant="light" color={count ? "blue" : "gray"} tt="none">
        {countOf({ singular: "Capability", plural: "Capabilities" }, count)}
      </Badge>
    </Tooltip>
  );
}
