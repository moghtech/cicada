import ResourceLink, { EnvironmentLink } from "@/components/resource-link";
import { useImpliedGroupAccess, useRead } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { Badge, Group, Text, Tooltip } from "@mantine/core";
import { Types } from "cicada_client";
import { DataTable, Section } from "mogh_ui";
import { useMemo } from "react";

/**
 * A row of the access table: a policy applied through the groups,
 * or the access one of the groups implies by its name (read access
 * to the environment at the group's path and the filesystem of the
 * group's name, and for a user the WrapKey / UnwrapKey api of the
 * encryption key of the group's name).
 */
type AccessRow =
  | { kind: "Policy"; policy: Types.PolicyRecord }
  | { kind: "Implied"; group: Types.GroupEntity };

/**
 * The access a device / user gets through its groups: the policies
 * applied through them, then the read access the groups imply by
 * their names. Only the enabled policies grant access; the disabled
 * ones are listed (flagged) so an admin sees why a policy does not
 * apply.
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
  const impliedGroupAccess = useImpliedGroupAccess();
  // Core's config can turn implied group access off for users or
  // devices alone: the entity's own kind decides.
  const implied =
    entity === "user" ? impliedGroupAccess.users : impliedGroupAccess.devices;
  // The WrapKey / UnwrapKey api refuses devices, so the encryption
  // keys a policy grants, or a group implies by its name, only
  // reach a user.
  const kms = entity === "user";
  const { data: policies } = useRead("ListPolicies", { limit: 0 });
  // Core leaves out the groups' implied targets while implied group
  // access is off for users and devices alike, and lists them while
  // it is on for either, so they only make rows when it is on for
  // this entity's kind.
  const { data: groupEntities } = useRead("ListGroups", { limit: 0 });
  const rows = useMemo(
    () => [
      ...(policies ?? [])
        .filter((policy) =>
          policy.groups.some((group) => groups.includes(group)),
        )
        .map((policy): AccessRow => ({ kind: "Policy", policy })),
      ...(implied ? (groupEntities ?? []) : [])
        .filter(
          (group) =>
            groups.includes(group.name) &&
            !!(
              group.environment ||
              group.filesystem ||
              (kms && group.encryption_key)
            ),
        )
        .map((group): AccessRow => ({ kind: "Implied", group })),
    ],
    [policies, groupEntities, groups, implied, kms],
  );
  return (
    <Section
      title="Access"
      icon={<ICONS.Policy size="1.3rem" />}
      description={
        description ??
        (implied
          ? rows.length
            ? `The access this ${entity} gets through its groups: their policies (only enabled ones grant access), and read access to the environment and filesystem named like each group${
                kms
                  ? ", plus the WrapKey / UnwrapKey API of the encryption key named like it"
                  : ""
              }.`
            : `This ${entity} gets no access through its groups. Add it to a group with a policy, or to a group named like an environment${
                kms ? ", filesystem or encryption key" : " or filesystem"
              }.`
          : rows.length
            ? `All the policies applied to this ${entity} through its groups. Only enabled policies grant access.`
            : `No policies apply to this ${entity}. Add it to a group with a policy.`)
      }
    >
      {rows.length > 0 && (
        <DataTable
          tableKey={tableKey}
          data={rows}
          // Keyed by policy / group: a policy change reorders the
          // rows, and each row's grants are its own components.
          getRowId={(row) =>
            row.kind === "Policy"
              ? `policy:${row.policy.id}`
              : `implied:${row.group.name}`
          }
          columns={[
            {
              header: "Policy",
              id: "name",
              accessorFn: (row) =>
                row.kind === "Policy" ? row.policy.name : row.group.name,
              cell: ({ row: { original: row } }) =>
                row.kind === "Policy" ? (
                  <Group gap="xs" wrap="nowrap">
                    <ResourceLink
                      type="Policy"
                      id={row.policy.id}
                      resource={row.policy}
                    />
                    {!row.policy.enabled && (
                      <Badge variant="light" color="gray" size="sm" tt="none">
                        Disabled
                      </Badge>
                    )}
                  </Group>
                ) : (
                  <Group gap="xs" wrap="nowrap">
                    <Tooltip
                      label={`The group reads the environment and filesystem named like it${
                        kms
                          ? ", and uses the encryption key named like it through the WrapKey / UnwrapKey API"
                          : ""
                      }, without a policy.`}
                      multiline
                      maw={300}
                    >
                      <Badge variant="outline" size="sm" tt="none">
                        Implied
                      </Badge>
                    </Tooltip>
                    <Text c="dimmed" fz="sm">
                      by group name
                    </Text>
                  </Group>
                ),
            },
            {
              header: "Matched Groups",
              id: "groups",
              cell: ({ row: { original: row } }) =>
                (row.kind === "Policy"
                  ? row.policy.groups.filter((g) => groups.includes(g))
                  : [row.group.name]
                ).map((group) => (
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
              cell: ({ row: { original: row } }) => (
                <RowFilesystems row={row} />
              ),
            },
            {
              header: "Environments",
              id: "environments",
              cell: ({ row: { original: row } }) => (
                <RowEnvironments row={row} />
              ),
            },
            kms && {
              header: "Encryption Keys",
              id: "encryption_keys",
              cell: ({ row: { original: row } }) => (
                <RowEncryptionKeys row={row} />
              ),
            },
          ]}
        />
      )}
    </Section>
  );
}

/** The filesystems a row grants, and the access to them. */
function RowFilesystems({ row }: { row: AccessRow }) {
  if (row.kind === "Implied") {
    const { filesystem, name } = row.group;
    return filesystem ? (
      <Group>
        <ResourceLink type="Filesystem" id={filesystem} resource={{ name }} />
        <AccessBadge write={false} />
      </Group>
    ) : (
      <Text c="dimmed">None</Text>
    );
  }
  const { policy } = row;
  return (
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
      {(policy.all_filesystems || policy.filesystems.length > 0) && (
        <AccessBadge write={policy.filesystem_write} />
      )}
    </Group>
  );
}

/** The environments a row grants, and the access to them. */
function RowEnvironments({ row }: { row: AccessRow }) {
  if (row.kind === "Implied") {
    const { environment, name } = row.group;
    return environment ? (
      <Group>
        {/* The environment whose path is the group's name. */}
        <EnvironmentLink id={environment} path={name} />
        <AccessBadge write={false} />
      </Group>
    ) : (
      <Text c="dimmed">None</Text>
    );
  }
  const { policy } = row;
  return (
    <Group>
      {policy.all_environments ? (
        <Text>All environments</Text>
      ) : policy.environments.length ? (
        <Group gap={4}>
          {policy.environments.map((environment, i) => (
            <EnvironmentLink
              key={environment}
              id={environment}
              path={policy.environment_names[i]}
            />
          ))}
        </Group>
      ) : (
        <Text c="dimmed">None</Text>
      )}
      {(policy.all_environments || policy.environments.length > 0) && (
        <AccessBadge write={policy.secret_write} />
      )}
    </Group>
  );
}

/**
 * The encryption keys a row grants the use of through the WrapKey /
 * UnwrapKey api, each while it holds the kms flag: a key without
 * the flag is marked, since the api refuses it until a super admin
 * flags it.
 */
function RowEncryptionKeys({ row }: { row: AccessRow }) {
  if (row.kind === "Implied") {
    const { encryption_key } = row.group;
    return encryption_key ? (
      <Group>
        {/* The key whose name is the group's name. */}
        <KeyLink id={encryption_key} />
        <KmsBadge />
      </Group>
    ) : (
      <Text c="dimmed">None</Text>
    );
  }
  const { policy } = row;
  return (
    <Group>
      {policy.all_encryption_keys ? (
        <Text>All encryption keys</Text>
      ) : policy.encryption_keys.length ? (
        policy.encryption_keys.map((id) => <KeyLink key={id} id={id} />)
      ) : (
        <Text c="dimmed">None</Text>
      )}
      {(policy.all_encryption_keys || policy.encryption_keys.length > 0) && (
        <KmsBadge />
      )}
    </Group>
  );
}

/**
 * A granted key's link, fetched as the key links of the list pages
 * are (its state colors the icon), marked while the key lacks the
 * kms flag. The read is the link's own, shared through the query
 * cache: one request per key.
 */
function KeyLink({ id }: { id: string }) {
  const key = useRead("GetEncryptionKey", { id }).data;
  return (
    <Group gap="xs" wrap="nowrap">
      <ResourceLink type="EncryptionKey" id={id} />
      {key && !key.kms && (
        <Text c="dimmed" fz="xs">
          No KMS flag
        </Text>
      )}
    </Group>
  );
}

/** The access a key grant gives: the WrapKey / UnwrapKey api. */
function KmsBadge() {
  return (
    <Badge variant="outline" color="gray" size="xs" w="fit-content">
      Wrap / Unwrap
    </Badge>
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
