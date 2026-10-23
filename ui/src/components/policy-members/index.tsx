import CappedGroup from "@/components/capped-group";
import ResourceLink from "@/components/resource-link";
import {
  holds,
  holdsAll,
  holdsArea,
  holdsAreaAll,
  useMyAccess,
} from "@/lib/access";
import { isScopeAll } from "@/lib/capabilities";
import { requestErrorMessage, useRead } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { Badge, Group, Loader, Stack, Text } from "@mantine/core";
import { Types } from "cicada_client";
import { Section, SectionProps } from "mogh_ui";
import { type ReactNode } from "react";

/**
 * The users and devices a policy applies to: those in one of its
 * groups, or every user and no device for `["*"]`. Core keeps no
 * member list: the user and device listings filter by the groups.
 * Each listing takes its own (user:read, any device capability) and
 * holds what the viewer reaches. The user listing leaves the admins
 * out for a viewer without admin.
 */
export function PolicyMembersSection({
  policy,
  ...props
}: {
  policy: Pick<Types.PolicyRecord, "groups" | "enabled">;
} & SectionProps) {
  const access = useMyAccess();
  const usersReadable = holds(access, "user:read");
  // Any device capability lists the devices it is held over.
  const devicesReadable = holdsArea(access, "device");
  const everyUser = isScopeAll(policy.groups);
  const nobody = policy.groups.length === 0;
  // Every user: no group filter. An empty filter lists everyone, so
  // a policy naming no group queries nothing.
  const users = useRead(
    "ListUsers",
    { limit: 0, groups: everyUser ? [] : policy.groups },
    { enabled: usersReadable && !nobody },
  );
  // A policy for every user applies to no device.
  const devices = useRead(
    "ListDevices",
    { limit: 0, groups: policy.groups },
    { enabled: devicesReadable && !everyUser && !nobody },
  );
  const members = { users: users.data, devices: devices.data };

  const description = nobody
    ? "This policy names no group. It applies to nobody."
    : (everyUser
        ? "This policy applies to every user, current and future. It applies to no device."
        : "The users and devices in one of this policy's groups. The policy applies to them.") +
      (policy.enabled ? "" : " It is disabled, so it grants them nothing.");

  // Until GetMyAccess answers, a member's reads are unknown.
  const settled = access.admin || access.loaded;

  return (
    <Section
      title="Members"
      icon={<ICONS.User size="1.2rem" />}
      description={description}
      {...props}
    >
      {!nobody && (
        <Stack gap="sm">
          <MemberRow
            label="Users"
            count={members.users?.length}
            body={
              !settled ? (
                <Loader size="xs" />
              ) : !usersReadable ? (
                <Text c="dimmed" fz="sm">
                  Listing the users takes user:read.
                </Text>
              ) : (
                <Members
                  query={users}
                  members={members.users?.map((user) => (
                    <Group key={user.id} gap={4} wrap="nowrap">
                      <ResourceLink type="User" id={user.id} resource={user} />
                      {user.admin && (
                        <Badge variant="light" size="xs" tt="none">
                          Admin
                        </Badge>
                      )}
                    </Group>
                  ))}
                />
              )
            }
            note={
              settled && usersReadable && !access.admin
                ? holdsAll(access, "user:read")
                  ? "Admins show to admins only."
                  : "You see the users without admin in your managed groups."
                : undefined
            }
          />
          <MemberRow
            label="Devices"
            count={everyUser ? undefined : members.devices?.length}
            body={
              everyUser ? (
                <Text fz="sm">None</Text>
              ) : !settled ? (
                <Loader size="xs" />
              ) : !devicesReadable ? (
                <Text c="dimmed" fz="sm">
                  Listing the devices takes a device capability.
                </Text>
              ) : (
                <Members
                  query={devices}
                  members={members.devices?.map((device) => (
                    <ResourceLink
                      key={device.id}
                      type="Device"
                      id={device.id}
                      resource={device}
                    />
                  ))}
                />
              )
            }
            note={
              !everyUser &&
              settled &&
              devicesReadable &&
              !holdsAreaAll(access, "device")
                ? "You see the devices in your managed groups."
                : undefined
            }
          />
        </Stack>
      )}
    </Section>
  );
}

/** One kind of member: its label and count (none shows for no
 * member), the members, and what the viewer does not see of them. */
function MemberRow({
  label,
  count,
  body,
  note,
}: {
  label: string;
  /** Unknown until listed. */
  count?: number;
  body: ReactNode;
  note?: string;
}) {
  return (
    <Group
      gap="sm"
      wrap="nowrap"
      align="start"
      role="group"
      // The policy editor's capability areas are "Users" and "Devices".
      aria-label={`Member ${label.toLowerCase()}`}
    >
      <Group gap={6} w={130} style={{ flexShrink: 0 }}>
        <Text fz="sm">{label}</Text>
        {!!count && (
          <Badge variant="light" color="gray" size="sm">
            {count}
          </Badge>
        )}
      </Group>
      <Stack gap={4}>
        {body}
        {note && (
          <Text c="dimmed" fz="xs">
            {note}
          </Text>
        )}
      </Stack>
    </Group>
  );
}

/** A listing's members as links, or why there are none to show. */
function Members({
  query,
  members,
}: {
  query: { isPending: boolean; error: unknown };
  members: ReactNode[] | undefined;
}) {
  if (query.error) {
    return (
      <Text c="dimmed" fz="sm">
        {requestErrorMessage(query.error, "Request failed")}
      </Text>
    );
  }
  if (query.isPending || !members) return <Loader size="xs" />;
  if (!members.length) return <Text fz="sm">None</Text>;
  return <CappedGroup items={members} max={12} gap="sm" />;
}
