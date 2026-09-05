import ResourceLink, { EnvironmentLink } from "@/components/resource-link";
import { useRead } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { Badge, Group, Text } from "@mantine/core";
import { DataTable, Section } from "mogh_ui";
import { useMemo } from "react";

/**
 * The policies applied to a device / user through its groups.
 * Only the enabled ones grant access; the disabled ones are listed
 * (flagged) so an admin sees why a policy does not apply.
 */
export function GroupPoliciesSection({
  tableKey,
  groups,
  entity,
  description,
}: {
  tableKey: string;
  /** The groups the device / user belongs to. */
  groups: string[];
  /** Used in the default descriptions. */
  entity: "device" | "user";
  /** Overrides the default description. */
  description?: string;
}) {
  const { data: policies } = useRead("ListPolicies", { limit: 0 });
  const applied = useMemo(
    () =>
      policies?.filter((policy) =>
        policy.groups.some((group) => groups.includes(group)),
      ) ?? [],
    [policies, groups],
  );
  return (
    <Section
      title="Access"
      icon={<ICONS.Policy size="1.3rem" />}
      description={
        description ??
        (applied.length
          ? `All the policies applied to this ${entity} through its groups. Only enabled policies grant access.`
          : `No policies apply to this ${entity}. Add it to a group with a policy.`)
      }
    >
      {applied.length > 0 && (
        <DataTable
          tableKey={tableKey}
          data={applied}
          columns={[
            {
              header: "Policy",
              id: "name",
              accessorKey: "name",
              cell: ({ row: { original: policy } }) => (
                <Group gap="xs" wrap="nowrap">
                  <ResourceLink
                    type="Policy"
                    id={policy.id}
                    resource={policy}
                  />
                  {!policy.enabled && (
                    <Badge variant="light" color="gray" size="sm" tt="none">
                      Disabled
                    </Badge>
                  )}
                </Group>
              ),
            },
            {
              header: "Matched Groups",
              id: "groups",
              cell: ({ row: { original: policy } }) =>
                policy.groups
                  .filter((g) => groups.includes(g))
                  .map((group) => (
                    <Badge
                      key={group}
                      variant="light"
                      size="sm"
                      fz="sm"
                      tt="none"
                    >
                      {group}
                    </Badge>
                  )),
            },
            {
              header: "Filesystems",
              id: "filesystems",
              cell: ({ row: { original: policy } }) => (
                <Group>
                  {policy.all_filesystems ? (
                    <Text>All filesystems</Text>
                  ) : policy.filesystems.length ? (
                    policy.filesystems.map((id, i) => (
                      <ResourceLink
                        key={id}
                        type="Filesystem"
                        id={id}
                        resource={{ name: policy.filesystem_names[i] }}
                      />
                    ))
                  ) : (
                    <Text c="dimmed">None</Text>
                  )}
                  {(policy.all_filesystems ||
                    policy.filesystems.length > 0) && (
                    <AccessBadge write={policy.filesystem_write} />
                  )}
                </Group>
              ),
            },
            {
              header: "Secret Environments",
              id: "environments",
              cell: ({ row: { original: policy } }) => (
                <Group>
                  {policy.all_environments ? (
                    <Text>All environments</Text>
                  ) : policy.environments.length ? (
                    <Group gap={4}>
                      {policy.environments.map((environment, i) => (
                        <EnvironmentLink
                          key={environment}
                          id={environment}
                          name={policy.environment_names[i]}
                        />
                      ))}
                    </Group>
                  ) : (
                    <Text c="dimmed">None</Text>
                  )}
                  {(policy.all_environments ||
                    policy.environments.length > 0) && (
                    <AccessBadge write={policy.secret_write} />
                  )}
                </Group>
              ),
            },
          ]}
        />
      )}
    </Section>
  );
}

export function AccessBadge({ write }: { write: boolean }) {
  return (
    <Badge
      variant="outline"
      color={write ? "orange" : "gray"}
      size="xs"
      w="fit-content"
    >
      {write ? "Read / Write" : "Read only"}
    </Badge>
  );
}
