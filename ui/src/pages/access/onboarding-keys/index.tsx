import { ListToolbar, useEntityList } from "@/components/entity-list";
import {
  DataTable,
  SortableHeader,
  Page,
  CidrWhitelistInput,
  ExpiresIn,
  PostQuantumStatus,
} from "mogh_ui";
import CreateOnboardingKey from "@/create/onboarding-key";
import { useInvalidate, useSetTitle, useWrite } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { timestampColumns } from "@/lib/list";
import { postQuantumLabel } from "@/lib/signing-key";
import { Types } from "cicada_client";
import GroupMultiSelector from "@/components/group-multi-selector";
import ResourceLink from "@/components/resource-link";
import { holds, managedGroups, manages, useMyAccess } from "@/lib/access";
import { Group } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { refuseNoGroups } from "@/lib/principal-groups";
import { useMemo } from "react";

export default function OnboardingKeysPage() {
  useSetTitle("Onboarding Keys");

  const inv = useInvalidate();
  const access = useMyAccess();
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
  const { table } = list;
  const { mutate: updateOnboardingKey } = useWrite("UpdateOnboardingKey", {
    onSuccess: (key) => {
      notifications.show({
        message: `Updated onboarding key '${key.name}'.`,
        color: "green",
      });
      inv(["ListOnboardingKeys"], ["ListGroups"]);
    },
  });
  // Memoized on the query result, as the other lists: a cell built
  // anew on each page render is a new component, which would remount
  // (an open groups picker included).
  const Table = useMemo(() => {
    // `onboarding_key:update` / `:delete` reach the keys whose groups
    // all fall within their managed groups (an admin's: every key).
    const locked = (key: Types.OnboardingKeyRecord) =>
      !manages(access, "onboarding_key:update", key);
    return (
      <DataTable
        {...table}
        selectOptions={{
          ...table.selectOptions,
          // The selection serves the batch delete.
          canSelectRow: (row) =>
            manages(access, "onboarding_key:delete", row.original),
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
            header: "Credential",
            id: "credential",
            enableSorting: false,
            cell: ({ row }) =>
              row.original.rule_id ? (
                `${row.original.issuer_id} / ${row.original.rule_id}`
              ) : (
                <Group gap="xs" wrap="nowrap">
                  Key pair
                  {/* Whether it is enrolled with its post-quantum key,
                      which Core tells with onboarding_key:read (the
                      public key and its fingerprint cleared without). */}
                  {row.original.public_key && (
                    <PostQuantumStatus fingerprint={row.original.post_quantum}>
                      {postQuantumLabel(row.original.post_quantum)}
                    </PostQuantumStatus>
                  )}
                </Group>
              ),
          },
          {
            header: "Groups",
            accessorKey: "groups",
            cell: ({ row }) => (
              <GroupMultiSelector
                value={row.original.groups}
                onChange={(groups) => {
                  // Core refuses a key of no group without
                  // onboarding_key:update on every group.
                  if (refuseNoGroups(access, "onboarding_key:update", groups))
                    return;
                  updateOnboardingKey({ id: row.original.id, groups });
                }}
                onClick={(e) => e.stopPropagation()}
                disabled={locked(row.original)}
                // Only groups the client manages: Core refuses a key
                // handing out others.
                within={managedGroups(access, "onboarding_key:update")}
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
                disabled={locked(row.original)}
              />
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Expires In" />
            ),
            id: Types.OnboardingKeySortBy.ExpiresAt,
            accessorKey: "expires_at",
            cell: ({ row }) => <ExpiresIn expires={row.original.expires_at} />,
          },
          ...timestampColumns<Types.OnboardingKeyRecord>(
            Types.OnboardingKeySortBy,
          ),
        ]}
      />
    );
  }, [table, access]);
  return (
    <Page title="Onboarding Keys" icon={ICONS.OnboardingKey}>
      <ListToolbar
        list={list}
        create={
          holds(access, "onboarding_key:create") && <CreateOnboardingKey />
        }
        canDelete={holds(access, "onboarding_key:delete")}
      />
      {Table}
    </Page>
  );
}
