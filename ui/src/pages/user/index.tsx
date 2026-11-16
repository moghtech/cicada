import ConfirmDelete from "@/components/confirm-delete";
import { EffectiveAccessSection } from "@/components/effective-access";
import { GroupPoliciesSection } from "@/components/group-policies";
import PrincipalGroupsField from "@/components/principal-groups-field";
import LogsSection from "@/components/logs-table";
import {
  useInvalidate,
  useRead,
  useSetTitle,
  useUser,
  useWrite,
} from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { holds, manages, useMyAccess } from "@/lib/access";
import { Badge, Group, Stack, Text } from "@mantine/core";
import { useDraft } from "@/lib/drafts";
import { refuseNoGroups } from "@/lib/principal-groups";
import { usernameError } from "@/lib/names";
import { checkedRename } from "@/lib/rename";
import { notifications } from "@mantine/notifications";
import { KeyRound } from "lucide-react";
import {
  Config,
  ConfigItem,
  EntityHeader,
  EntityPage,
  PageGuard,
  Section,
  CidrWhitelistInput,
} from "mogh_ui";
import { useNavigate, useParams } from "react-router-dom";

export default function UserPage() {
  const { user: _user } = useParams() as {
    user: string;
  };
  const inv = useInvalidate();
  const nav = useNavigate();

  const client = useUser().data;
  const access = useMyAccess();
  const { data: user, isPending } = useRead("GetUser", { id: _user });

  // The user's unsaved edits, kept across reloads (`lib/drafts.ts`).
  const [update, setUpdate] = useDraft(user && `user:${user.id}`, {});

  useSetTitle(user ? user.username + " | User" : undefined);

  const { mutateAsync: updateUser } = useWrite("UpdateUser", {
    onSuccess: () => {
      // Its groups and enabled state decide its effective access.
      inv(
        ["ListUsers"],
        ["GetUser"],
        ["ListGroups"],
        ["GetEffectiveAccess"],
        ["ExplainAccess"],
      );
      notifications.show({
        message: "User updated.",
        color: "green",
      });
    },
  });

  const { mutateAsync: deleteUser, isPending: deleteUserPending } = useWrite(
    "DeleteUser",
    {
      onSuccess: () => {
        notifications.show({
          message: "User deleted.",
          color: "green",
        });
        inv(["ListUsers"], ["ListGroups"]);
        nav("/users");
      },
    },
  );

  // The server side rules, mirrored so the controls read as they
  // behave: users cannot disable / demote / delete themselves, only
  // an admin can change the admin flag or edit or delete another
  // admin at all, and `user:update` / `user:delete` reach the users
  // without admin whose groups all fall within their managed groups.
  const isSelf = !!user && client?.id === user.id;
  const locked = !!user && !manages(access, "user:update", user);
  const deletable = !!user && !isSelf && manages(access, "user:delete", user);

  return (
    <PageGuard
      isPending={isPending}
      error={!user ? "404: No user found" : undefined}
    >
      {user && (
        <EntityPage backTo="/users">
          <EntityHeader
            name={user.username}
            state="User"
            status={new Date(user.created_at).toLocaleString()}
            icon={ICONS.User}
            intent={user.enabled ? "Good" : "Critical"}
            onRename={
              locked
                ? undefined
                : checkedRename(usernameError, (username) =>
                    updateUser({ id: user.id, username }),
                  )
            }
            action={
              holds(access, "user:delete") && (
                <ConfirmDelete
                  entityType="User"
                  name={user.username}
                  onConfirm={async () => deleteUser({ id: user.id })}
                  loading={deleteUserPending}
                  disabled={!deletable}
                  iconOnly
                />
              )
            }
          />

          <Stack gap="xl">
            <Section
              title="Login"
              icon={<KeyRound size="1.3rem" />}
              description={
                user.workload
                  ? "The user of a workload identity rule: no login of its own." +
                    (user.enabled ? "" : " Disabled with its rule.")
                  : user.enabled
                    ? "The user's login methods and two factor enrollment."
                    : "Disabled: no login, no API access."
              }
            >
              {user.workload && (
                <Group gap="xs">
                  <Badge variant="light" color="blue" tt="none">
                    Workload identity
                  </Badge>
                  <Badge variant="light" color="gray" tt="none">
                    Issuer {user.workload.issuer_id}
                  </Badge>
                  <Badge variant="light" color="gray" tt="none">
                    Rule {user.workload.rule_id}
                  </Badge>
                  {user.workload.last_subject && (
                    <Text c="dimmed" fz="sm">
                      Last used by {user.workload.last_subject}
                    </Text>
                  )}
                </Group>
              )}
              <Group gap="xs" display={user.workload ? "none" : undefined}>
                <Badge
                  variant="light"
                  color={user.password ? "green" : "gray"}
                  tt="none"
                >
                  {user.password ? "Password set" : "No password"}
                </Badge>
                {user.external_logins.map((login) => (
                  <Badge key={login.id} variant="light" color="blue" tt="none">
                    {login.kind}
                  </Badge>
                ))}
                <Badge
                  variant="light"
                  color={user.passkey ? "green" : "gray"}
                  tt="none"
                >
                  {user.passkey ? "Passkey 2FA" : "No passkey"}
                </Badge>
                <Badge
                  variant="light"
                  color={user.totp ? "green" : "gray"}
                  tt="none"
                >
                  {user.totp ? "TOTP 2FA" : "No TOTP"}
                </Badge>
                {user.external_skip_2fa && (
                  <Badge variant="light" color="yellow" tt="none">
                    External logins skip 2FA
                  </Badge>
                )}
              </Group>
              {user.external_logins.length === 0 &&
                !user.password &&
                !user.workload && (
                  <Text c="dimmed" fz="sm">
                    This user has no way to log in.
                  </Text>
                )}
            </Section>

            <GroupPoliciesSection
              tableKey={`${user.id}-policy-table-v1`}
              groups={user.groups}
              entity="user"
              description={
                user.admin
                  ? "An admin: full access, whatever the groups grant."
                  : undefined
              }
            />

            <EffectiveAccessSection principal={{ type: "User", id: user.id }} />

            <Config
              title="Config"
              icon={<ICONS.Config size="1.2rem" />}
              original={user}
              update={update}
              setUpdate={setUpdate}
              onSave={async () => {
                // Throwing keeps the draft (and the field's error).
                // Without user:update on every group, the user keeps a
                // group: Core refuses one of no group (403).
                const { groups } = update as { groups?: string[] };
                if (refuseNoGroups(access, "user:update", groups)) {
                  throw new Error("No groups");
                }
                await updateUser({ id: user.id, ...update });
              }}
              disabled={locked}
              groups={{
                "": [
                  {
                    label: "Enabled",
                    labelHidden: true,
                    fields: {
                      enabled: {
                        // Core refuses it for a workload user: the next
                        // save of its issuer would set it back.
                        description: user.workload
                          ? "Enabled and disabled with its workload identity rule."
                          : "A disabled user cannot log in." +
                            (isSelf ? " You cannot disable yourself." : ""),
                        disabled: isSelf || !!user.workload,
                      },
                    },
                  },
                  {
                    label: "Permissions",
                    labelHidden: true,
                    fields: {
                      admin: {
                        // What the flag is, or why it is locked.
                        description: user.workload
                          ? "A workload user is never an admin."
                          : isSelf
                            ? "You cannot change your own flag."
                            : access.admin
                              ? "Holds every capability on everything."
                              : "Holds every capability on everything. Admins only.",
                        disabled: isSelf || !access.admin || !!user.workload,
                      },
                    },
                  },
                  {
                    label: "Groups",
                    labelHidden: true,
                    fields: {
                      groups: (groups, set) => (
                        <PrincipalGroupsField
                          capability="user:update"
                          value={groups}
                          onChange={(groups) => set({ groups })}
                          disabled={locked || !!user.workload}
                          description={
                            user.workload
                              ? "Set by its workload identity rule."
                              : "The groups the user belongs to."
                          }
                        />
                      ),
                    },
                  },
                  {
                    label: "Source IPs",
                    labelHidden: true,
                    fields: {
                      cidr_whitelist: (cidr_whitelist, set) => (
                        <ConfigItem
                          label="Source IP whitelist"
                          description="IP ranges the user may log in and call the API from. Empty allows all."
                        >
                          <CidrWhitelistInput
                            value={cidr_whitelist}
                            onChange={(cidr_whitelist) =>
                              set({ cidr_whitelist })
                            }
                            w={{ base: "100%", sm: "400" }}
                            disabled={locked}
                          />
                        </ConfigItem>
                      ),
                    },
                  },
                ],
              }}
            />

            <LogsSection lock={{ actor: user.id }} />
          </Stack>
        </EntityPage>
      )}
    </PageGuard>
  );
}
