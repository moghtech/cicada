import { TablePagination } from "@/components/pagination";
import { keepPreviousData } from "@tanstack/react-query";
import BatchDelete from "@/components/batch-delete";
import { DataTable, SortableHeader, Page } from "mogh_ui";
import CreateOnboardingKey from "@/create/onboarding-key";
import { useInvalidate, useRead, useSetTitle, useWrite } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { timestampColumns, useListPage } from "@/lib/list";
import { Group } from "@mantine/core";
import { Types } from "cicada_client";
import { notifications } from "@mantine/notifications";
import CidrWhitelistInput from "@/components/cidr-whitelist-input";
import GroupMultiSelector from "@/components/group-multi-selector";
import ResourceLink from "@/components/resource-link";
import ExpiresIn from "@/components/expires-in";

export default function OnboardingKeysPage() {
  useSetTitle("Onboarding Keys");

  const inv = useInvalidate();
  const {
    page,
    setPage,
    params,
    tableSortProps,
    setSelected,
    selectedIds,
    selectOptions,
  } = useListPage({
    tableKey: "onboarding-keys-table-v2",
    sortKeys: Object.values(Types.OnboardingKeySortBy),
    search: false,
  });
  const { data } = useRead("ListOnboardingKeys", params, {
    placeholderData: keepPreviousData,
  });
  const { mutate: updateOnboardingKey } = useWrite("UpdateOnboardingKey", {
    onSuccess: () => inv(["ListOnboardingKeys"], ["ListGroups"]),
  });
  const { mutateAsync: batchDelete } = useWrite("BatchDeleteOnboardingKeys", {
    onSuccess: (deleted) => {
      notifications.show({
        message: `Deleted ${deleted.length} onboarding key${deleted.length === 1 ? "" : "s"}.`,
        color: "green",
      });
      inv(["ListOnboardingKeys"], ["ListGroups"]);
      setSelected({});
    },
  });
  return (
    <Page title="Onboarding Keys" icon={ICONS.OnboardingKey}>
      <Group>
        <CreateOnboardingKey />
        <BatchDelete
          entity="Onboarding Key"
          items={data}
          selectedIds={selectedIds}
          onDelete={(ids) => batchDelete({ ids })}
        />

        <TablePagination page={page} setPage={setPage} count={data?.length} />
      </Group>
      <DataTable
        tableKey="onboarding-keys-table-v2"
        data={data ?? []}
        {...tableSortProps}
        selectOptions={selectOptions}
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
            header: "Source IPs",
            id: "cidr_whitelist",
            accessorKey: "cidr_whitelist",
            enableSorting: false,
            cell: ({ row }) => (
              <CidrWhitelistInput
                value={row.original.cidr_whitelist ?? []}
                onChange={(cidr_whitelist) =>
                  updateOnboardingKey({ id: row.original.id, cidr_whitelist })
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
          ...timestampColumns<Types.OnboardingKeyRecord>(
            Types.OnboardingKeySortBy,
          ),
        ]}
      />
    </Page>
  );
}
