import CappedGroup from "@/components/capped-group";
import ResourceLink from "@/components/resource-link";
import {
  holds,
  holdsAll,
  managesGroup,
  useInvalidateMyAccess,
  useMyAccess,
} from "@/lib/access";
import { isScopeAll } from "@/lib/capabilities";
import {
  requestErrorMessage,
  useInvalidate,
  useRead,
  useUser,
  useWrite,
} from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import {
  ActionIcon,
  Badge,
  Button,
  Group,
  Loader,
  Stack,
  Text,
  TextInput,
} from "@mantine/core";
import { Types } from "cicada_client";
import { Section, SectionProps } from "mogh_ui";
import { type ReactNode, useState } from "react";

/**
 * The users and devices a policy applies to: those in one of its
 * groups, or every user and device for `["*"]`. Core keeps no
 * member list: the user and device listings filter by the groups.
 * Each listing takes its own (user:read, any device capability) and
 * holds what the viewer reaches. The user listing leaves the admins
 * out for a viewer without admin.
 *
 * A group the viewer holds `user:assign` on is listed by its
 * membership instead ([GroupMembersRow]): every user in it whatever
 * else they belong to, with the controls adding and removing them.
 * The user listing then covers the policy's other groups alone, so
 * no group lists twice. An admin keeps the full listing, admins
 * included, and reaches every user through its page.
 */
export function PolicyMembersSection({
  policy,
  ...props
}: {
  policy: Pick<Types.PolicyRecord, "groups" | "enabled">;
} & SectionProps) {
  const access = useMyAccess();
  const usersReadable = holds(access, "user:read");
  const devicesReadable = holds(access, "device:list");
  const everyone = isScopeAll(policy.groups);
  const nobody = policy.groups.length === 0;
  // Until GetMyAccess answers, a member's reads are unknown.
  const settled = access.admin || access.loaded;
  // Everyone: no group filter. An empty filter lists everyone, so a
  // policy naming no group queries nothing.
  const groups = everyone ? [] : policy.groups;
  // The groups listed by membership, and the rest by the user
  // listing. For everyone there is no group to assign.
  const assigned =
    settled && !access.admin
      ? groups.filter((group) => managesGroup(access, "user:assign", group))
      : [];
  const rest = groups.filter((group) => !assigned.includes(group));
  // Whether the user listing has anything to list.
  const usersListed = everyone || rest.length > 0;
  const users = useRead(
    "ListUsers",
    { limit: 0, groups: rest },
    { enabled: usersReadable && !nobody && usersListed },
  );
  const devices = useRead(
    "ListDevices",
    { limit: 0, groups },
    { enabled: devicesReadable && !nobody },
  );
  const members = { users: users.data, devices: devices.data };

  const description = nobody
    ? "This policy names no group. It applies to nobody."
    : (everyone
        ? "This policy applies to every user and every device, current and future."
        : "The users and devices in one of this policy's groups. The policy applies to them.") +
      (policy.enabled ? "" : " It is disabled, so it grants them nothing.");

  const usersNote =
    [
      settled && usersReadable && !access.admin
        ? holdsAll(access, "user:read")
          ? "Admins show to admins only."
          : "You see the users without admin in your managed groups."
        : undefined,
      assigned.length ? "The groups you assign are listed below." : undefined,
    ]
      .filter(Boolean)
      .join(" ") || undefined;

  return (
    <Section
      title="Members"
      icon={<ICONS.User size="1.2rem" />}
      description={description}
      {...props}
    >
      {!nobody && (
        <Stack gap="sm">
          {usersListed && (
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
                        <ResourceLink
                          type="User"
                          id={user.id}
                          resource={user}
                        />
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
              note={usersNote}
            />
          )}
          {assigned.map((group) => (
            <GroupMembersRow key={group} group={group} />
          ))}
          <MemberRow
            label="Devices"
            count={members.devices?.length}
            body={
              !settled ? (
                <Loader size="xs" />
              ) : !devicesReadable ? (
                <Text c="dimmed" fz="sm">
                  Listing the devices takes device:list.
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
              settled && devicesReadable && !holdsAll(access, "device:list")
                ? "You see the devices in your managed groups."
                : undefined
            }
          />
        </Stack>
      )}
    </Section>
  );
}

/**
 * One of the policy's groups the viewer holds `user:assign` on: its
 * members at the membership tier (`ListGroupMembers`: every user in
 * the group whatever else they belong to, admins left out), each
 * with a control removing it from the group, and a control adding a
 * user by username or id (`AssignUserGroups`). A refused write says
 * why under the controls, until the next write.
 */
function GroupMembersRow({ group }: { group: string }) {
  const members = useRead("ListGroupMembers", { group });
  const me = useUser().data;
  const inv = useInvalidate();
  const invalidateAccess = useInvalidateMyAccess();
  const [draft, setDraft] = useState("");
  const [error, setError] = useState<unknown>();
  const {
    mutate: assign,
    isPending,
    variables,
  } = useWrite("AssignUserGroups", {
    onMutate: () => setError(undefined),
    onSuccess: (membership, { add }) => {
      if (add?.length) setDraft("");
      // The user's groups decide its effective access, and the
      // viewer's own when it assigned itself.
      inv(
        ["ListGroupMembers", { group }],
        ["ListUsers"],
        ["GetUser"],
        ["ListGroups"],
        ["GetEffectiveAccess"],
        ["ExplainAccess"],
      );
      if (membership.id === me?.id) invalidateAccess();
    },
    onError: setError,
  });
  const user = draft.trim();
  const add = () => {
    if (user && !isPending) assign({ user, add: [group] });
  };
  return (
    <MemberRow
      label={group}
      name={`Members of ${group}`}
      count={members.data?.length}
      body={
        <Stack gap={6}>
          <Members
            query={members}
            members={members.data?.map((member) => (
              <Group key={member.id} gap={2} wrap="nowrap">
                <ResourceLink type="User" id={member.id} resource={member} />
                <ActionIcon
                  variant="subtle"
                  color="gray"
                  size="xs"
                  aria-label={`Remove ${member.username} from ${group}`}
                  disabled={isPending}
                  onClick={() => assign({ user: member.id, remove: [group] })}
                >
                  <ICONS.Clear size="0.8rem" />
                </ActionIcon>
              </Group>
            ))}
          />
          <Group gap="xs" wrap="nowrap">
            <TextInput
              size="xs"
              w={200}
              placeholder="Username"
              aria-label={`Add a member of ${group}`}
              value={draft}
              onChange={(e) => setDraft(e.currentTarget.value)}
              onKeyDown={(e) => e.key === "Enter" && add()}
            />
            <Button
              size="xs"
              variant="light"
              leftSection={<ICONS.Add size="0.9rem" />}
              disabled={!user}
              loading={isPending && !!variables?.add?.length}
              onClick={add}
            >
              Add
            </Button>
          </Group>
          {error !== undefined && (
            <Text c="dimmed" fz="sm">
              {requestErrorMessage(error, "Request failed")}
            </Text>
          )}
        </Stack>
      }
      note="Add a user to the group by username."
    />
  );
}

/** One kind of member: its label and count (none shows for no
 * member), the members, and what the viewer does not see of them. */
function MemberRow({
  label,
  // The policy editor's capability areas are "Users" and "Devices".
  name = `Member ${label.toLowerCase()}`,
  count,
  body,
  note,
}: {
  label: string;
  /** The row's accessible name. */
  name?: string;
  /** Unknown until listed. */
  count?: number;
  body: ReactNode;
  note?: string;
}) {
  return (
    <Group gap="sm" wrap="nowrap" align="start" role="group" aria-label={name}>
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
