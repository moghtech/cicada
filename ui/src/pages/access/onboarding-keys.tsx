import { TablePagination } from "@/components/pagination";
import { keepPreviousData } from "@tanstack/react-query";
import ConfirmDelete from "@/components/confirm-delete";
import { DataTable, SortableHeader } from "mogh_ui";
import CreateOnboardingKey from "@/create/onboarding-key";
import {
  useInvalidate,
  usePagination,
  useRead,
  useSetTitle,
  useWrite,
} from "@/lib/hooks";
import { Group, List, Text } from "@mantine/core";
import { Types } from "cicada_client";
import { notifications } from "@mantine/notifications";
import { RowSelectionState } from "@tanstack/react-table";
import { useMemo, useState } from "react";
import GroupMultiSelector from "@/components/group-multi-selector";
import ResourceLink from "@/components/resource-link";
import ExpiresIn from "@/components/expires-in";

export default function OnboardingKeysPage() {
  useSetTitle("Onboarding");

  const inv = useInvalidate();
  const { page, setPage, params, tableSortProps } = usePagination({
    sortKeys: Object.values(Types.OnboardingKeySortBy),
  });
  const { data } = useRead("ListOnboardingKeys", params, {
    placeholderData: keepPreviousData,
  });
  const byId = useMemo(
    () => data && Object.fromEntries(data.map((ok) => [ok.id, ok.name])),
    [data],
  );
  const [selected, setSelected] = useState<RowSelectionState>({});
  const selectedIds = useMemo(() => Object.keys(selected), [selected]);
  const { mutate: updateOnboardingKey } = useWrite("UpdateOnboardingKey", {
    onSuccess: () => inv(["ListOnboardingKeys"]),
  });
  const { mutateAsync: batchDelete } = useWrite("BatchDeleteOnboardingKeys", {
    onSuccess: (deleted) => {
      notifications.show({
        message: `Deleted ${deleted.length} onboarding key${deleted.length === 1 ? "" : "s"}.`,
        color: "green",
      });
      inv(["ListOnboardingKeys"]);
      setSelected({});
    },
  });
  return (
    <>
      <Group>
        <CreateOnboardingKey />
        <ConfirmDelete
          name=""
          entityType={"Onboarding Key" + (selectedIds.length === 1 ? "" : "s")}
          onConfirm={async () => {
            if (selectedIds.length) {
              await batchDelete({ ids: selectedIds });
            }
          }}
          disabled={!selectedIds.length}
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
        />

        <TablePagination page={page} setPage={setPage} count={data?.length} />
      </Group>
      <DataTable
        tableKey="onboarding-keys-table-v2"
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
            id: Types.OnboardingKeySortBy.Name,
            accessorKey: "name",
            cell: ({ row }) => (
              <ResourceLink
                type="OnboardingKey"
                id={row.original.id}
                resource={row.original}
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
                  updateOnboardingKey({ id: row.original.id, groups })
                }
                onClick={(e) => e.stopPropagation()}
              />
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Expires In" />
            ),
            id: Types.OnboardingKeySortBy.ExpiresAt,
            accessorKey: "expires_at",
            cell: ({ row }) => (
              <ExpiresIn expires_at={row.original.expires_at} />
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
            id: Types.OnboardingKeySortBy.CreatedAt,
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
            id: Types.OnboardingKeySortBy.UpdatedAt,
            accessorKey: "updated_at",
            sortDescFirst: true,
            cell: ({ row }) =>
              new Date(row.original.updated_at).toLocaleString(),
          },
        ]}
      />
    </>
  );
}
