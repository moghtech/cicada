import { ListToolbar, useEntityList } from "@/components/entity-list";
import { DataTable, SortableHeader, Page } from "mogh_ui";
import CreateOnboardingKey from "@/create/onboarding-key";
import { useInvalidate, useSetTitle, useWrite } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { timestampColumns } from "@/lib/list";
import { Types } from "cicada_client";
import CidrWhitelistInput from "@/components/cidr-whitelist-input";
import GroupMultiSelector from "@/components/group-multi-selector";
import ResourceLink from "@/components/resource-link";
import ExpiresIn from "@/components/expires-in";

export default function OnboardingKeysPage() {
  useSetTitle("Onboarding Keys");

  const inv = useInvalidate();
  const list = useEntityList({
    list: "ListOnboardingKeys",
    tableKey: "onboarding-keys-table-v2",
    sortKeys: Object.values(Types.OnboardingKeySortBy),
    search: false,
    batchDelete: "BatchDeleteOnboardingKeys",
    noun: { singular: "Onboarding Key" },
    archives: false,
    invalidate: ["ListGroups"],
  });
  const { mutate: updateOnboardingKey } = useWrite("UpdateOnboardingKey", {
    onSuccess: () => inv(["ListOnboardingKeys"], ["ListGroups"]),
  });
  return (
    <Page title="Onboarding Keys" icon={ICONS.OnboardingKey}>
      <ListToolbar list={list} create={<CreateOnboardingKey />} />
      <DataTable
        {...list.table}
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
            header: "Credential",
            id: "credential",
            enableSorting: false,
            cell: ({ row }) =>
              row.original.public_key
                ? "Key pair"
                : `${row.original.issuer_id} / ${row.original.rule_id}`,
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
